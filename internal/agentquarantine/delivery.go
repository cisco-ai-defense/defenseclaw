// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxDirectiveDeliveryBody = 64 << 10
	directiveDeliveryTimeout = 15 * time.Second
)

// DeliveryConfig is supplied by the privileged Secure Client integration. The
// enrollment, approved routes, CMID credential source, and issuer verifier
// must come from the authenticated installation rather than an agent hook or
// user configuration. The transport may supply the installed TLS/egress
// policy. A nil transport uses the standard HTTPS client transport.
type DeliveryConfig struct {
	Enrollment Enrollment
	OfferURL   string
	ReceiptURL string
	Transport  http.RoundTripper

	// CMIDBearer returns a credential for the exact enrollment passed to
	// it. It must honor cancellation and reject a retired enrollment.
	CMIDBearer func(context.Context, Enrollment) (string, error)

	// VerifyOffer authenticates the original payload bytes for this
	// enrollment and operation using the approved quarantine issuer and
	// signing policy. It must honor cancellation. The transport supplies
	// no signing algorithm, key, trust anchor, or unsigned fallback.
	VerifyOffer func(ctx context.Context, enrollment Enrollment, payload, signature []byte) error
}

// DeliveryClient provides the source and reporter for DirectiveApplier.SyncVerified.
// One client is bound to one authenticated enrollment.
type DeliveryClient struct {
	enrollment Enrollment
	offerURL   string
	receiptURL string
	client     http.Client
	credential func(context.Context, Enrollment) (string, error)
	verify     func(context.Context, Enrollment, []byte, []byte) error
}

func NewDeliveryClient(config DeliveryConfig) (*DeliveryClient, error) {
	if !validApplyEnrollment(config.Enrollment) || config.CMIDBearer == nil || config.VerifyOffer == nil {
		return nil, errors.New("quarantine delivery requires authenticated enrollment, CMID credentials, and an issuer verifier")
	}
	offer, receipt := deliveryURL(config.OfferURL), deliveryURL(config.ReceiptURL)
	if offer == nil || receipt == nil || !strings.EqualFold(offer.Host, receipt.Host) || offer.Path == receipt.Path {
		return nil, errors.New("quarantine delivery requires distinct approved HTTPS routes on one origin")
	}
	return &DeliveryClient{
		enrollment: config.Enrollment,
		offerURL:   offer.String(),
		receiptURL: receipt.String(),
		client: http.Client{
			Transport: config.Transport,
			Timeout:   directiveDeliveryTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		credential: config.CMIDBearer,
		verify:     config.VerifyOffer,
	}, nil
}

func deliveryURL(raw string) *url.URL {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.Opaque != "" || parsed.Path == "" || parsed.Path == "/" ||
		parsed.RawPath != "" || parsed.ForceQuery || parsed.RawQuery != "" || strings.Contains(raw, "#") {
		return nil
	}
	return parsed
}

// FetchVerified implements VerifiedDirectiveSource. It returns an entire
// verified offer set, or an error without returning any directives.
func (c *DeliveryClient) FetchVerified(ctx context.Context, enrollment Enrollment) ([]Directive, error) {
	ctx, cancel := context.WithTimeout(ctx, directiveDeliveryTimeout)
	defer cancel()

	response, err := c.request(ctx, enrollment, http.MethodGet, c.offerURL, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	contentType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		return nil, errors.New("quarantine offer set did not return JSON")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxDirectiveDeliveryBody+1))
	if err != nil || len(body) > maxDirectiveDeliveryBody {
		return nil, deliveryError(ctx, "quarantine offer set is unreadable or exceeds its size limit")
	}
	var offers []json.RawMessage
	if err := decodeDeliveryObject(body, map[string]any{"offers": &offers}); err != nil ||
		offers == nil || len(offers) > int(productCount) {
		return nil, errors.New("invalid quarantine offer set")
	}
	directives := make([]Directive, 0, len(offers))
	seen := make(map[string]struct{}, len(offers))
	for _, offer := range offers {
		directive, err := c.verifyDirective(ctx, enrollment, offer)
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[directive.SurfaceID]; duplicate {
			return nil, errors.New("quarantine offer set repeats a product")
		}
		seen[directive.SurfaceID] = struct{}{}
		directives = append(directives, directive)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return directives, nil
}

func (c *DeliveryClient) verifyDirective(ctx context.Context, enrollment Enrollment, offer []byte) (Directive, error) {
	var payload, signature []byte
	if err := decodeDeliveryObject(offer, map[string]any{"payload": &payload, "signature": &signature}); err != nil ||
		len(payload) == 0 || len(signature) == 0 {
		return Directive{}, errors.New("invalid signed quarantine offer")
	}
	if err := ctx.Err(); err != nil {
		return Directive{}, err
	}
	if err := c.verify(ctx, enrollment, payload, signature); err != nil {
		return Directive{}, deliveryError(ctx, "quarantine offer signature was not accepted")
	}
	var directive Directive
	var cmid string
	var enabled *bool
	if err := decodeDeliveryObject(payload, map[string]any{
		"tenant_id": &directive.TenantID, "cmid": &cmid, "surface_id": &directive.SurfaceID,
		"revision": &directive.Revision, "enabled": &enabled,
	}); err != nil || enabled == nil {
		return Directive{}, errors.New("invalid verified quarantine control")
	}
	if cmid != enrollment.CMID {
		return Directive{}, errors.New("quarantine offer has a different device enrollment")
	}
	directive.Engaged = *enabled
	if _, err := (State{}).Apply(enrollment, directive); err != nil {
		return Directive{}, err
	}
	return directive, nil
}

// ReportReceipt implements DirectiveReceiptReporter. The body's fields
// confirm durable publication only. No enforcement status or device clock is
// sent, and the tenant and device identities come from the CMID credential.
func (c *DeliveryClient) ReportReceipt(ctx context.Context, enrollment Enrollment, receipt DirectiveReceipt) error {
	ctx, cancel := context.WithTimeout(ctx, directiveDeliveryTimeout)
	defer cancel()

	if _, err := (State{}).Apply(enrollment, Directive{
		TenantID: enrollment.TenantID, SurfaceID: receipt.SurfaceID, Revision: receipt.Revision, Engaged: receipt.Engaged,
	}); err != nil {
		return err
	}
	type projectionReceipt struct {
		SurfaceID string `json:"surface_id"`
		Revision  uint64 `json:"revision"`
		Enabled   bool   `json:"enabled"`
	}
	body, err := json.Marshal(projectionReceipt{SurfaceID: receipt.SurfaceID, Revision: receipt.Revision, Enabled: receipt.Engaged})
	if err != nil {
		return err
	}
	response, err := c.request(ctx, enrollment, http.MethodPost, c.receiptURL, body, http.StatusNoContent)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	return nil
}

// request is the only credential-bearing network boundary. It does not
// retry offers or receipts, so SyncVerified can replay the same revision
// after a lost acknowledgment without changing the receipt.
func (c *DeliveryClient) request(ctx context.Context, enrollment Enrollment, method, endpoint string, body []byte, wantStatus int) (*http.Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.enrollment != enrollment {
		return nil, errors.New("quarantine delivery enrollment does not match")
	}
	token, err := c.credential(ctx, enrollment)
	if err != nil || token == "" || strings.IndexFunc(token, func(r rune) bool { return r <= ' ' || r >= 127 }) >= 0 {
		return nil, deliveryError(ctx, "quarantine CMID credential is unavailable")
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, deliveryError(ctx, "could not build quarantine delivery request")
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	} else {
		request.Header.Set("Accept", "application/json")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := c.client.Do(request)
	if err != nil {
		return nil, deliveryError(ctx, "quarantine delivery request failed")
	}
	if response.StatusCode != wantStatus {
		_ = response.Body.Close()
		return nil, fmt.Errorf("quarantine delivery %s returned HTTP %d", method, response.StatusCode)
	}
	return response, nil
}

func deliveryError(ctx context.Context, message string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.New(message)
}

// Decode the three fixed wire objects using exact required field names. The
// object cannot contain unknown, duplicate or case-folded keys. Values are
// decoded into their bounded wire types by the standard library.
func decodeDeliveryObject(raw []byte, fields map[string]any) error {
	invalid := errors.New("invalid quarantine delivery JSON object")
	if !utf8.Valid(raw) {
		return invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return invalid
	}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		field, present := fields[key]
		if err != nil || !ok || !present || decoder.Decode(field) != nil {
			return invalid
		}
		delete(fields, key)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || len(fields) != 0 {
		return invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return invalid
	}
	return nil
}
