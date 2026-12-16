// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package managedaid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/push"
	"github.com/google/uuid"
)

const (
	skillScanPath           = "/api/v1/defenseclaw/skills"
	maxSkillScanZIP         = 64 << 20
	maxSkillScanResponse    = 16 << 10
	skillScanGatewayTimeout = 75 * time.Second
	skillScanUploadTimeout  = 2 * time.Minute
)

var (
	ErrSkillScanInvalid            = errors.New("invalid managed skill scan input or response")
	ErrSkillScanUnavailable        = errors.New("managed skill scan gateway unavailable")
	ErrSkillScanAuth               = errors.New("managed skill scan authorization required")
	ErrSkillScanUpload             = errors.New("managed skill scan upload failed")
	ErrSkillScanUploadExpired      = errors.New("managed skill scan upload expired")
	ErrSkillScanAssessmentRejected = errors.New("managed skill scan assessment rejected")
	ErrSkillScanProjectionPending  = errors.New("managed skill inventory projection pending")
)

// SkillScanClient submits only packages explicitly provided by its caller.
type SkillScanClient struct {
	gateway       url.URL
	storage       url.URL
	gatewayClient *http.Client
	storageClient *http.Client
	resolver      ProviderResolver
}

// SkillScanDiscovery identifies the Inventory component and version being scanned.
type SkillScanDiscovery struct {
	ComponentKey string `json:"component_key"`
	ContentHash  string `json:"content_hash"`
}

func (d SkillScanDiscovery) Valid() bool {
	component, ok := strings.CutPrefix(d.ComponentKey, "endpoint-skill-entry-")
	return ok && ValidManifestSHA256("sha256:"+component) && ValidManifestSHA256(d.ContentHash)
}

// SkillScanRun identifies one scan of a resource. The resource and scan IDs
// are used together for status reads, even when the skill has a newer run.
type SkillScanRun struct {
	ResourceID string
	ScanID     string
	Status     string
}

// NewSkillScanClient uses the managed ingest gateway's origin and a separately
// approved upload origin. It resolves no credential and starts no work.
func NewSkillScanClient(ctx context.Context, ingestEndpoint, uploadOrigin string, resolver ProviderResolver, network push.NetworkOptions, warnings push.WarningObserver) (*SkillScanClient, error) {
	base, valid := validEndpoint(ingestEndpoint)
	storage, validStorage := parseSkillScanHTTPSURL(uploadOrigin)
	if ctx == nil || resolver == nil || !valid || !validStorage ||
		(storage.Path != "" && storage.Path != "/") || storage.RawPath != "" ||
		storage.RawQuery != "" || storage.ForceQuery {
		return nil, ErrSkillScanInvalid
	}
	gateway, err := url.Parse(base)
	if err != nil {
		return nil, ErrSkillScanInvalid
	}
	gateway.Path = skillScanPath + "/uploads"
	deadline, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()
	_, gatewayClient, err := prepareAuthenticatedTransport(deadline, "managed-skill-scan", gateway.String(), network, warnings)
	if err != nil || gatewayClient == nil {
		return nil, ErrSkillScanUnavailable
	}
	_, storageClient, err := prepareAuthenticatedTransport(deadline, "managed-skill-scan-storage", storage.String(), network, warnings)
	if err != nil || storageClient == nil {
		return nil, ErrSkillScanUpload
	}
	return &SkillScanClient{gateway: *gateway, storage: *storage, gatewayClient: gatewayClient, storageClient: storageClient, resolver: resolver}, nil
}

// RegisterAndUpload binds the size and digest of one ZIP snapshot, PUTs exactly
// that snapshot to the registered URL and returns its upload ID.
func (c *SkillScanClient) RegisterAndUpload(ctx context.Context, fileName string, skillZIP []byte, discovery *SkillScanDiscovery) (string, error) {
	if c == nil || ctx == nil || !validSkillScanZIPName(fileName) || (discovery != nil && !discovery.Valid()) ||
		len(skillZIP) > maxSkillScanZIP || !bytes.HasPrefix(skillZIP, []byte("PK\x03\x04")) {
		return "", ErrSkillScanInvalid
	}
	archive := bytes.Clone(skillZIP)
	digest := sha256.Sum256(archive)
	body, err := json.Marshal(struct {
		FileName       string              `json:"file_name"`
		Size           int                 `json:"size"`
		ArtifactSHA256 string              `json:"artifact_sha256"`
		Discovery      *SkillScanDiscovery `json:"discovery,omitempty"`
	}{fileName, len(archive), hex.EncodeToString(digest[:]), discovery})
	if err != nil {
		return "", ErrSkillScanInvalid
	}
	result, err := c.gatewayRequest(ctx, http.MethodPost, skillScanPath+"/uploads", "", body)
	if err != nil {
		return "", err
	}
	uploadID, _ := result["upload_id"].(string)
	uploadURL, _ := result["upload_url"].(string)
	target, valid := parseSkillScanHTTPSURL(uploadURL)
	if len(result) != 2 || !validSkillScanUUID(uploadID) || !valid ||
		target.Path == "" || target.Host != c.storage.Host {
		return "", ErrSkillScanInvalid
	}
	if err := c.putZIP(ctx, target, archive); err != nil {
		return "", err
	}
	return uploadID, nil
}

// Start starts the owned upload or returns the existing run on a replay.
func (c *SkillScanClient) Start(ctx context.Context, uploadID string) (SkillScanRun, error) {
	if c == nil || ctx == nil || !validSkillScanUUID(uploadID) {
		return SkillScanRun{}, ErrSkillScanInvalid
	}
	result, err := c.gatewayRequest(ctx, http.MethodPost, skillScanPath+"/uploads/"+uploadID+"/scan", "", nil)
	if err != nil {
		return SkillScanRun{}, err
	}
	resource, _ := result["resource_id"].(string)
	scan, _ := result["scan_id"].(string)
	state, _ := result["status"].(string)
	if len(result) != 3 || !validSkillScanUUID(resource) || !validSkillScanUUID(scan) || !validSkillScanState(state) {
		return SkillScanRun{}, ErrSkillScanInvalid
	}
	return SkillScanRun{ResourceID: resource, ScanID: scan, Status: state}, nil
}

// Status gets the exact requested run without polling or fetching findings.
func (c *SkillScanClient) Status(ctx context.Context, resourceID, scanID string) (SkillScanRun, error) {
	if c == nil || ctx == nil || !validSkillScanUUID(resourceID) || !validSkillScanUUID(scanID) {
		return SkillScanRun{}, ErrSkillScanInvalid
	}
	result, err := c.gatewayRequest(ctx, http.MethodGet, skillScanPath+"/"+resourceID, scanID, nil)
	if err != nil {
		return SkillScanRun{}, err
	}
	resource, _ := result["resource_id"].(string)
	last, _ := result["last_scan"].(map[string]any)
	scan, _ := last["scan_id"].(string)
	state, _ := last["status"].(string)
	if len(result) != 2 || len(last) != 2 || resource != resourceID || scan != scanID || !validSkillScanState(state) {
		return SkillScanRun{}, ErrSkillScanInvalid
	}
	return SkillScanRun{ResourceID: resource, ScanID: scan, Status: state}, nil
}

func (c *SkillScanClient) gatewayRequest(ctx context.Context, method, path, scanID string, body []byte) (map[string]any, error) {
	if c.gatewayClient == nil || c.resolver == nil {
		return nil, ErrSkillScanUnavailable
	}
	deadline, cancel := context.WithTimeout(ctx, skillScanGatewayTimeout)
	defer cancel()
	provider, err := resolveProvider(deadline, c.resolver)
	if err != nil || provider == nil {
		return nil, ErrSkillScanAuth
	}
	token, err := providerToken(deadline, provider)
	if err != nil || !validToken(token) {
		return nil, ErrSkillScanAuth
	}
	target := c.gateway
	target.Path = path
	if scanID != "" {
		target.RawQuery = url.Values{"scan_id": {scanID}}.Encode()
	}
	request, err := http.NewRequestWithContext(deadline, method, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, ErrSkillScanInvalid
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	if len(body) != 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.gatewayClient.Do(request)
	if err != nil {
		return nil, ErrSkillScanUnavailable
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusUnauthorized:
		invalidateProvider(provider)
		return nil, ErrSkillScanAuth
	case http.StatusForbidden:
		return nil, ErrSkillScanAuth
	case http.StatusOK:
	case http.StatusTooEarly:
		if method == http.MethodPost && strings.HasSuffix(path, "/scan") {
			return nil, ErrSkillScanProjectionPending
		}
		return nil, ErrSkillScanUnavailable
	case http.StatusGone:
		if method == http.MethodPost && strings.HasSuffix(path, "/scan") {
			return nil, ErrSkillScanUploadExpired
		}
		return nil, ErrSkillScanUnavailable
	case http.StatusUnprocessableEntity:
		if method == http.MethodPost && strings.HasSuffix(path, "/scan") {
			return nil, ErrSkillScanAssessmentRejected
		}
		return nil, ErrSkillScanUnavailable
	default:
		return nil, fmt.Errorf("%w (HTTP %d)", ErrSkillScanUnavailable, response.StatusCode)
	}

	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return nil, ErrSkillScanInvalid
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxSkillScanResponse+1))
	if err != nil || len(data) > maxSkillScanResponse {
		return nil, ErrSkillScanInvalid
	}
	value, err := observability.ParseValue(data)
	if err != nil {
		return nil, ErrSkillScanInvalid
	}
	object, err := value.Object()
	if err != nil {
		return nil, ErrSkillScanInvalid
	}
	return object, nil
}

func (c *SkillScanClient) putZIP(ctx context.Context, target *url.URL, archive []byte) error {
	deadline, cancel := context.WithTimeout(ctx, skillScanUploadTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(deadline, http.MethodPut, target.String(), bytes.NewReader(archive))
	if err != nil {
		return ErrSkillScanUpload
	}
	// The URL is already scoped to the approved storage origin. A fresh
	// request carries only the signed URL and its exact Content-Length.
	response, err := c.storageClient.Do(request)
	if err != nil {
		return ErrSkillScanUpload
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("%w (HTTP %d)", ErrSkillScanUpload, response.StatusCode)
	}
	return nil
}

func parseSkillScanHTTPSURL(raw string) (*url.URL, bool) {
	if raw == "" || len(raw) > maxSkillScanResponse || !utf8.ValidString(raw) ||
		strings.Contains(raw, "#") || strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
		return nil, false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.Hostname() == "" ||
		parsed.User != nil || strings.HasSuffix(parsed.Host, ":") {
		return nil, false
	}
	if port := parsed.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65_535 {
			return nil, false
		}
	}
	return parsed, true
}

func validSkillScanZIPName(name string) bool {
	base, zip := strings.CutSuffix(name, ".zip")
	return zip && base != "" && len(name) <= 255 && utf8.ValidString(name) &&
		!strings.ContainsAny(base, "./\\") && strings.IndexFunc(name, unicode.IsControl) < 0
}

func validSkillScanUUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func validSkillScanState(state string) bool {
	switch state {
	case "PENDING", "IN_PROGRESS", "COMPLETED", "FAILED":
		return true
	default:
		return false
	}
}
