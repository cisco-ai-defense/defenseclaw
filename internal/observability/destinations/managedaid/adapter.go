// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

// Package managedaid owns the generated managed-enterprise Cisco AI Defense
// log transport. It consumes only destination-projected immutable v8 bytes.
package managedaid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed/cloudreg"
	"github.com/defenseclaw/defenseclaw/internal/netguard"
	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/otlp"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/push"
	collectorlogpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
)

const (
	defaultTimeout        = 10 * time.Second
	remintMinimumInterval = 30 * time.Second
	// perCredentialRemintBurst caps how often distinct rejected credentials
	// may drop the shared CMID cache in one remintMinimumInterval. A rotation
	// needs one or two; a proxy that rejects every token would otherwise drop
	// the cache inspection shares on every batch.
	perCredentialRemintBurst = 2
	// AI Defense returns one result per record (about 173 bytes), so a full
	// 512-record batch is acknowledged with about 89 KB.
	maxResponseBytes     = 1 << 20
	jsonEscapeFactor     = 6
	jsonRequestBaseBytes = 256 * 1024
)

var payloadPrefix = []byte(`{"payload":`)

// ProviderResolver is a process-stable, lazy seam. The sidecar binds it to
// ensureCMIDProvider so the inspection and telemetry lanes share one cache and
// Invalidate operation without making credentials a destination-plan field.
type ProviderResolver interface {
	ResolveCMIDProvider(context.Context) (cloudreg.Provider, error)
}

type ProviderResolverFunc func(context.Context) (cloudreg.Provider, error)

func (function ProviderResolverFunc) ResolveCMIDProvider(ctx context.Context) (cloudreg.Provider, error) {
	return function(ctx)
}

// Config contains only release-owned effective-plan fields and the canonical
// OTLP resource snapshot. No credential or source-record field is accepted.
type Config struct {
	Destination string
	Endpoint    string
	LoggerName  string
	ContentHash string
	Timeout     time.Duration
	Resource    otlp.LogResourceSnapshot
	// DeploymentAliases adds deployment.environment and deployment.mode to
	// the resource (config.ObservabilityV8ManagedAIDDeploymentAliases).
	DeploymentAliases bool
	// DiscoveryV2 sends ai.discovery batches to the AI Defense 2.0 discovery
	// route (config.ObservabilityV8ManagedAIDDiscoveryV2).
	DiscoveryV2 bool
	Network     push.NetworkOptions
	Warnings    push.WarningObserver
}

// Adapter is synchronous; the common generation dispatcher owns its bounded
// queue, batching, retries, health, activation, and drain lifecycle.
type Adapter struct {
	endpoint    string
	timeout     time.Duration
	resolver    ProviderResolver
	builder     *otlp.CanonicalLogRequestBuilder
	client      *http.Client
	deviceID    string
	hostname    string
	contentHash string
	// discoveryEndpoint is the v2 discovery route on the origin of endpoint,
	// or empty when this generation sends every batch to endpoint.
	discoveryEndpoint string
	// discoveryFallback is set when the v2 route refused a batch (404 or
	// 403 not_aid2). This adapter then sends ai.discovery to the v1 route
	// until the next accepted endpoint config response
	// (ClearDiscoveryFallback) or its replacement.
	discoveryFallback atomic.Bool

	cmidReminter
	closed    atomic.Bool
	available bool
}

var (
	_ delivery.Adapter          = (*Adapter)(nil)
	_ delivery.BatchLaner       = (*Adapter)(nil)
	_ delivery.ActivatedAdapter = (*Adapter)(nil)
)

const (
	discoveryBucket = "ai.discovery"
	// discoveryRefusedMessage is the AFS apigateway message on a 403 from the
	// v2 discovery route for a tenant that is not on AI Defense 2.0.
	discoveryRefusedMessage = "not_aid2"
)

var (
	// current is the most recently activated available adapter, which
	// /health reports. A replaced generation that is still draining is not
	// reported.
	current atomic.Pointer[Adapter]
	// live holds every activated adapter that is not yet closed, including
	// replaced generations that are still draining.
	liveMu sync.Mutex
	live   = map[*Adapter]struct{}{}
)

// New creates no worker, performs no request, and never resolves CMID. An
// unavailable endpoint or provider is represented by a drop-only adapter so a
// managed sink failure cannot reject the v8 graph or user destinations.
func New(ctx context.Context, source Config, resolver ProviderResolver) (*Adapter, error) {
	timeout := source.Timeout
	if timeout <= 0 || timeout > defaultTimeout {
		timeout = defaultTimeout
	}
	resourceValues, deviceID, hostname, resourceOK := managedResourceSnapshot(source.Resource.Values, source.DeploymentAliases)
	contentHashOK := validManagedContentHash(source.ContentHash)
	resource := source.Resource
	if resourceOK {
		resource.Values = resourceValues
	}
	builder, err := otlp.NewCanonicalLogRequestBuilder(
		source.Destination, source.LoggerName, resource,
	)
	if err != nil {
		return nil, err
	}
	endpoint, endpointOK := validEndpoint(source.Endpoint)
	client := &http.Client{}
	if endpointOK && ctx != nil {
		preparedEndpoint, preparedClient, prepareErr := prepareAuthenticatedTransport(
			ctx, source.Destination, endpoint, source.Network, source.Warnings,
		)
		if prepareErr == nil && preparedClient != nil {
			endpoint, client = preparedEndpoint, preparedClient
		} else {
			endpointOK = false
		}
	} else {
		endpointOK = false
	}
	discoveryEndpoint := ""
	if source.DiscoveryV2 && endpointOK {
		discoveryEndpoint, endpointOK = discoveryIngestEndpoint(endpoint)
	}
	adapter := &Adapter{
		endpoint: endpoint, timeout: timeout, resolver: resolver, builder: builder,
		client: client, available: endpointOK && resolver != nil && resourceOK && contentHashOK,
		deviceID: deviceID, hostname: hostname, contentHash: source.ContentHash,
		discoveryEndpoint: discoveryEndpoint,
	}
	return adapter, nil
}

// AdapterActivated publishes this generation to /health once its runtime
// graph is active.
func (adapter *Adapter) AdapterActivated() {
	if adapter == nil || !adapter.available {
		return
	}
	liveMu.Lock()
	defer liveMu.Unlock()
	if adapter.closed.Load() {
		return
	}
	live[adapter] = struct{}{}
	current.Store(adapter)
}

// discoveryIngestEndpoint replaces only the path of the validated v1 endpoint,
// so the v2 route shares its origin, client, and network policy.
func discoveryIngestEndpoint(endpoint string) (string, bool) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", false
	}
	parsed.Path = config.ObservabilityV8ManagedAIDDiscoveryIngestPath
	parsed.RawPath = ""
	return parsed.String(), true
}

// DiscoveryIngestRoute is the route the active managed adapter sends
// ai.discovery batches to.
type DiscoveryIngestRoute struct {
	Path string
	// Fallback reports that the v2 route refused a batch and this
	// generation now sends ai.discovery to the v1 route.
	Fallback bool
}

// CurrentDiscoveryIngestRoute reports the route of the active managed
// adapter; ok is false while no managed adapter is available.
func CurrentDiscoveryIngestRoute() (route DiscoveryIngestRoute, ok bool) {
	adapter := current.Load()
	if adapter == nil {
		return DiscoveryIngestRoute{}, false
	}
	if adapter.discoveryEndpoint == "" {
		return DiscoveryIngestRoute{Path: config.ObservabilityV8ManagedAIDIngestPath}, true
	}
	if adapter.discoveryFallback.Load() {
		return DiscoveryIngestRoute{Path: config.ObservabilityV8ManagedAIDIngestPath, Fallback: true}, true
	}
	return DiscoveryIngestRoute{Path: config.ObservabilityV8ManagedAIDDiscoveryIngestPath}, true
}

// ClearDiscoveryFallback returns ai.discovery batches to the v2 route on every
// live adapter, including replaced generations that are still draining. The
// gateway calls it on every accepted endpoint config response; an adapter
// without a v2 route is unaffected.
func ClearDiscoveryFallback() {
	liveMu.Lock()
	defer liveMu.Unlock()
	for adapter := range live {
		adapter.discoveryFallback.Store(false)
	}
}

// BatchLane keeps ai.discovery records in their own batches while this
// generation has a v2 discovery route.
func (adapter *Adapter) BatchLane(identity delivery.RoutingIdentity) string {
	if adapter == nil || adapter.discoveryEndpoint == "" || identity.Bucket != discoveryBucket {
		return ""
	}
	return discoveryBucket
}

// discoveryBatch reports whether batch goes to the v2 discovery route. A
// batch with any other bucket stays on the v1 route.
func (adapter *Adapter) discoveryBatch(items []delivery.BatchItem) bool {
	if adapter.discoveryEndpoint == "" || adapter.discoveryFallback.Load() || len(items) == 0 {
		return false
	}
	for index := range items {
		if items[index].Identity().Bucket != discoveryBucket {
			return false
		}
	}
	return true
}

func prepareAuthenticatedTransport(
	ctx context.Context,
	destination string,
	endpoint string,
	network push.NetworkOptions,
	warnings push.WarningObserver,
) (preparedEndpoint string, client *http.Client, err error) {
	defer func() {
		if recover() != nil {
			preparedEndpoint, client, err = "", nil, errors.New("managed transport unavailable")
		}
	}()
	preparedEndpoint, client, _, err = push.PrepareAuthenticatedHTTPTransport(
		ctx, destination, endpoint, network, warnings,
	)
	return preparedEndpoint, client, err
}

func validEndpoint(raw string) (string, bool) {
	if len(raw) == 0 || len(raw) > 2_048 || !utf8.ValidString(raw) ||
		strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
		return "", false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.Host == "" ||
		parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery ||
		parsed.Fragment != "" || parsed.RawFragment != "" || strings.Contains(raw, "#") ||
		parsed.Path != config.ObservabilityV8ManagedAIDIngestPath ||
		parsed.EscapedPath() != config.ObservabilityV8ManagedAIDIngestPath ||
		parsed.RawPath != "" || strings.HasSuffix(parsed.Host, ":") {
		return "", false
	}
	if port := parsed.Port(); port != "" {
		value, portErr := strconv.Atoi(port)
		if portErr != nil || value < 1 || value > 65_535 {
			return "", false
		}
	}
	return parsed.String(), true
}

// EncodedSize is a conservative OTLP/JSON upper bound. JSON may escape each
// projected byte; the dispatcher uses this result to split before retention.
func (adapter *Adapter) EncodedSize(projectedSizes []int) (int, bool) {
	if adapter == nil || adapter.builder == nil {
		return 0, false
	}
	total := jsonRequestBaseBytes + len(payloadPrefix) + 1
	for _, size := range projectedSizes {
		if size < 0 || size > (int(^uint(0)>>1)-65_536)/jsonEscapeFactor {
			return 0, false
		}
		addition := size*jsonEscapeFactor + 65_536
		if total > int(^uint(0)>>1)-addition {
			return 0, false
		}
		total += addition
	}
	return total, true
}

func (adapter *Adapter) Deliver(ctx context.Context, batch delivery.Batch) delivery.DeliveryResult {
	if adapter == nil || ctx == nil || adapter.closed.Load() || !adapter.available {
		return delivery.DeliveryResult{Outcome: delivery.OutcomeAuthentication}
	}
	estimate, ok := adapter.EncodedSize(batchSizes(batch))
	if !ok || estimate != batch.EncodedSize() {
		return delivery.DeliveryResult{Outcome: delivery.OutcomePermanentPayload}
	}
	items := batch.Items()
	compatibility := make([]managedCompatibilityProjection, len(items))
	applied := make([]bool, len(items))
	for index := range items {
		projected, useProjection, valid := projectManagedCompatibility(
			items[index], adapter.deviceID, adapter.hostname, adapter.contentHash,
		)
		if !valid {
			return delivery.DeliveryResult{Outcome: delivery.OutcomePermanentPayload}
		}
		compatibility[index], applied[index] = projected, useProjection
	}
	request, ok := adapter.builder.Build(batch)
	if !ok {
		return delivery.DeliveryResult{Outcome: delivery.OutcomePermanentPayload}
	}
	if !applyManagedCompatibilityRequest(request, compatibility, applied) {
		return delivery.DeliveryResult{Outcome: delivery.OutcomePermanentPayload}
	}
	inner, err := otlp.MarshalCanonicalLogRequestJSON(request)
	if err != nil || len(inner) > estimate-len(payloadPrefix)-1 {
		return delivery.DeliveryResult{Outcome: delivery.OutcomePermanentPayload}
	}
	body := make([]byte, 0, len(payloadPrefix)+len(inner)+1)
	body = append(body, payloadPrefix...)
	body = append(body, inner...)
	body = append(body, '}')

	deadline, cancel := context.WithTimeout(ctx, adapter.timeout)
	defer cancel()
	provider, err := resolveProvider(deadline, adapter.resolver)
	if err != nil {
		return delivery.DeliveryResult{Outcome: classifyCredentialError(err)}
	}
	if provider == nil {
		return delivery.DeliveryResult{Outcome: delivery.OutcomeAuthentication}
	}
	token, err := providerToken(deadline, provider)
	if err != nil {
		return delivery.DeliveryResult{Outcome: delivery.OutcomeTransient}
	}
	if !validToken(token) {
		return delivery.DeliveryResult{Outcome: delivery.OutcomeAuthentication}
	}
	endpoint := adapter.endpoint
	discovery := adapter.discoveryBatch(items)
	if discovery {
		endpoint = adapter.discoveryEndpoint
	}
	status, response, token, outcome := adapter.send(deadline, provider, endpoint, body, token)
	// A 404 refuses the route without a body, so it falls back even when the
	// body could not be read.
	if outcome != "" && (!discovery || status != http.StatusNotFound) {
		return delivery.DeliveryResult{Outcome: outcome}
	}
	if discovery && discoveryRouteRefused(status, response) {
		adapter.discoveryFallback.Store(true)
		fmt.Fprintf(os.Stderr, "[managedaid] AI DEFENSE discovery route refused status=%d; sending discovery to v1 until the next accepted config\n",
			status)
		status, _, _, outcome = adapter.send(deadline, provider, adapter.endpoint, body, token)
		if outcome != "" {
			return delivery.DeliveryResult{Outcome: outcome}
		}
	}
	return delivery.DeliveryResult{Outcome: classifyStatus(status)}
}

// send posts body and, on 401, remints the CMID token once and posts again.
// It returns the token of the last post.
func (adapter *Adapter) send(
	ctx context.Context,
	provider cloudreg.Provider,
	endpoint string,
	body []byte,
	token string,
) (int, []byte, string, delivery.DeliveryOutcome) {
	status, response, outcome := adapter.post(ctx, endpoint, body, token)
	if outcome != "" || status != http.StatusUnauthorized {
		return status, response, token, outcome
	}
	fresh, outcome := adapter.remint(ctx, provider, token)
	if outcome != "" {
		return 0, nil, token, outcome
	}
	status, response, outcome = adapter.post(ctx, endpoint, body, fresh)
	return status, response, fresh, outcome
}

// discoveryRouteRefused reports a v2 discovery route that is not served (404)
// or that refuses this tenant as not on AI Defense 2.0 (403 not_aid2). Any
// other 403 is an authentication failure and keeps its classification.
func discoveryRouteRefused(status int, response []byte) bool {
	switch status {
	case http.StatusNotFound:
		return true
	case http.StatusForbidden:
		var refusal struct {
			Message string `json:"message"`
		}
		return json.Unmarshal(response, &refusal) == nil && refusal.Message == discoveryRefusedMessage
	default:
		return false
	}
}

func applyManagedCompatibilityRequest(
	request *collectorlogpb.ExportLogsServiceRequest,
	projections []managedCompatibilityProjection,
	applied []bool,
) bool {
	if request == nil || len(projections) != len(applied) {
		return false
	}
	index := 0
	for _, resourceLogs := range request.ResourceLogs {
		if resourceLogs == nil {
			return false
		}
		for _, scopeLogs := range resourceLogs.ScopeLogs {
			if scopeLogs == nil {
				return false
			}
			for _, record := range scopeLogs.LogRecords {
				if index >= len(projections) {
					return false
				}
				if applied[index] && !applyManagedCompatibility(record, projections[index]) {
					return false
				}
				index++
			}
		}
	}
	return index == len(projections)
}

func classifyCredentialError(err error) delivery.DeliveryOutcome {
	if errors.Is(err, cloudreg.ErrNoProviderRegistered) {
		return delivery.OutcomeAuthentication
	}
	return delivery.OutcomeTransient
}

func batchSizes(batch delivery.Batch) []int {
	items := batch.Items()
	result := make([]int, len(items))
	for index := range items {
		result[index] = items[index].Size()
	}
	return result
}

func resolveProvider(ctx context.Context, resolver ProviderResolver) (provider cloudreg.Provider, err error) {
	defer func() {
		if recover() != nil {
			provider, err = nil, errors.New("managed provider unavailable")
		}
	}()
	return resolver.ResolveCMIDProvider(ctx)
}

func providerToken(ctx context.Context, provider cloudreg.Provider) (token string, err error) {
	defer func() {
		if recover() != nil {
			token, err = "", errors.New("managed token unavailable")
		}
	}()
	return provider.Token(ctx)
}

func validToken(token string) bool {
	return token != "" && strings.TrimSpace(token) == token && len(token) <= 64*1024 &&
		utf8.ValidString(token) && !strings.ContainsAny(token, "\x00\r\n")
}

func (adapter *Adapter) post(ctx context.Context, endpoint string, body []byte, token string) (int, []byte, delivery.DeliveryOutcome) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, delivery.OutcomePermanentPayload
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	var wrote atomic.Bool
	request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { wrote.Store(true) },
	}))
	postStart := time.Now()
	response, err := adapter.client.Do(request)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		// Transport-level failure info line so an operator tailing
		// gateway.err.log / gateway.log can see when the AI Defense POST
		// couldn't complete at all (DNS, TCP, TLS, cancel, deadline).
		// One line per attempt; low-frequency because managed_enterprise
		// inventory publishing is change-gated behind a 30-min full-scan
		// ceiling, so a steady-state endpoint POSTs only the per-scan liveness
		// summary plus one complete bundle a day.
		// The endpoint URL is deliberately redacted to "AI DEFENSE" — the
		// configured host is release-owned and static across a deployment
		// so operators don't need it in every log line, and omitting it
		// keeps regionalized endpoint labels out of log-forwarder pipelines
		// that may not be scoped to the DefenseClaw tenant.
		//
		// `err` is unwrapped via sanitizeTransportError before formatting:
		// net/http.Client.Do returns transport failures as *url.Error, and
		// (*url.Error).Error() prints the full request URL, which would
		// leak the endpoint we just redacted from the same log line.
		// Unwrapping to url.Error.Err preserves the diagnostic (e.g.
		// "dial tcp: connection refused", "context deadline exceeded")
		// without exposing the URL.
		fmt.Fprintf(os.Stderr, "[managedaid] POST AI DEFENSE bytes=%d elapsed=%s err=%v\n",
			len(body), time.Since(postStart), sanitizeTransportError(err))
		return 0, nil, classifyTransportError(err, wrote.Load())
	}
	if response == nil {
		fmt.Fprintf(os.Stderr, "[managedaid] POST AI DEFENSE bytes=%d elapsed=%s status=nil\n",
			len(body), time.Since(postStart))
		return 0, nil, delivery.OutcomeAmbiguous
	}
	defer response.Body.Close()
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if readErr != nil {
		// Genuine read/network failure while draining the response body.
		// Same *url.Error-unwrap treatment as the transport branch above:
		// io.ReadAll on response.Body can surface transport errors that
		// still carry the request URL when wrapped by net/http internals.
		fmt.Fprintf(os.Stderr, "[managedaid] POST AI DEFENSE bytes=%d elapsed=%s status=%d body-read-err=%v\n",
			len(body), time.Since(postStart), response.StatusCode, sanitizeTransportError(readErr))
		return response.StatusCode, nil, delivery.OutcomeAmbiguous
	}
	if len(responseBody) > maxResponseBytes {
		// io.LimitReader was set to maxResponseBytes+1 exactly to detect
		// this — a response body larger than the cap. Distinct from a
		// read error so operators can tell "AI Defense returned a huge
		// payload" from "the connection was cut mid-body".
		fmt.Fprintf(os.Stderr, "[managedaid] POST AI DEFENSE bytes=%d elapsed=%s status=%d body-too-large=%d\n",
			len(body), time.Since(postStart), response.StatusCode, len(responseBody))
		return response.StatusCode, nil, delivery.OutcomeAmbiguous
	}
	// Success (or well-formed error response) info line — status + latency
	// only. Full response body is deliberately NOT logged here; operators
	// can enable the delivery-diagnostics destination or inspect
	// gateway.jsonl for per-event `inserted`/`rejectCode` details.
	fmt.Fprintf(os.Stderr, "[managedaid] POST AI DEFENSE bytes=%d elapsed=%s status=%d resp_bytes=%d\n",
		len(body), time.Since(postStart), response.StatusCode, len(responseBody))
	return response.StatusCode, responseBody, ""
}

type cmidReminter struct {
	mu            sync.Mutex
	lastRemint    time.Time
	perCredential bool
	lastRejected  [sha256.Size]byte
	// windowStart and windowRemints bound the invalidations of a
	// perCredential reminter to perCredentialRemintBurst per
	// remintMinimumInterval, whichever credential was rejected.
	windowStart   time.Time
	windowRemints int
}

func (remint *cmidReminter) remint(
	ctx context.Context,
	provider cloudreg.Provider,
	current string,
) (string, delivery.DeliveryOutcome) {
	var rejected [sha256.Size]byte
	if remint.perCredential {
		rejected = sha256.Sum256([]byte(current))
	}
	shouldInvalidate := false
	remint.mu.Lock()
	now := time.Now()
	if remint.lastRejected == rejected && now.Sub(remint.lastRemint) < remintMinimumInterval {
		// Same rejected credential within the cooldown window: reuse cached token.
	} else if remint.perCredential && now.Sub(remint.windowStart) < remintMinimumInterval && remint.windowRemints >= perCredentialRemintBurst {
		// Per-credential burst cap hit within the cooldown window: reuse cached token.
	} else {
		if remint.perCredential && now.Sub(remint.windowStart) >= remintMinimumInterval {
			remint.windowStart, remint.windowRemints = now, 0
		}
		shouldInvalidate = true
		if remint.perCredential {
			remint.windowRemints++
		}
		remint.lastRemint, remint.lastRejected = now, rejected
	}
	remint.mu.Unlock()

	if shouldInvalidate && !invalidateProvider(provider) {
		return "", delivery.OutcomeTransient
	}
	token, err := providerToken(ctx, provider)
	return classifyRemintedToken(token, current, err)
}

func classifyRemintedToken(token, current string, err error) (string, delivery.DeliveryOutcome) {
	if err != nil {
		return "", delivery.OutcomeTransient
	}
	if !validToken(token) || token == current {
		return "", delivery.OutcomeAuthentication
	}
	return token, ""
}

func invalidateProvider(provider cloudreg.Provider) (ok bool) {
	defer func() { ok = recover() == nil }()
	provider.Invalidate()
	return true
}

func classifyStatus(status int) delivery.DeliveryOutcome {
	switch {
	case status >= 200 && status < 300:
		return delivery.OutcomeDelivered
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return delivery.OutcomeAuthentication
	case status == http.StatusRequestTimeout || status == http.StatusTooEarly ||
		status == http.StatusTooManyRequests || status >= 500:
		return delivery.OutcomeTransient
	default:
		return delivery.OutcomePermanentPayload
	}
}

// sanitizeTransportError returns an error safe to include in stderr
// log lines that deliberately redact the AI Defense endpoint URL and
// resolved socket address. net/http.Client.Do wraps transport
// failures in *url.Error whose Error() method prints the request URL
// verbatim (documented in net/url; format is
// `<Op> "<URL>": <inner>`). Formatting that raw error with %v
// defeats the URL redaction on the `[managedaid] POST AI DEFENSE
// ...` info lines. But the wrapped inner cause is often itself a
// *net.OpError whose Error() includes the resolved remote Addr
// (source [-> ]addr) — logging that verbatim would leak the same
// endpoint we deliberately redacted at the URL layer. Map the error
// to a short, address-free category label so the operator still
// gets diagnostic signal (dial vs. read vs. TLS vs. context) without
// disclosing endpoint or address details. A nil error passes
// through unchanged.
func sanitizeTransportError(err error) error {
	if err == nil {
		return nil
	}
	inner := err
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		inner = urlErr.Err
	}
	return errors.New(transportErrorCategory(inner))
}

// transportErrorCategory maps a transport error to a short label
// safe to log. The label is chosen from a fixed set — none of them
// contain the endpoint URL, resolved address, or SNI hostname.
func transportErrorCategory(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "context canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "context deadline exceeded"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "connection closed"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		// opErr.Op describes the operation (dial/read/write/tls) and is
		// a fixed set of Go-emitted strings; it never contains the
		// remote address. Combine it with the closest safe classifier
		// we can extract without falling back to opErr.Error() (which
		// would re-inject the address).
		op := opErr.Op
		switch {
		case opErr.Timeout():
			return op + " timeout"
		case op != "":
			return op + " error"
		}
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return "network timeout"
		}
		return "network error"
	}
	return "transport error"
}

func classifyTransportError(err error, wrote bool) delivery.DeliveryOutcome {
	var networkError net.Error
	switch {
	case errors.Is(err, netguard.ErrV8AddressProhibited),
		errors.Is(err, netguard.ErrV8EndpointInvalid),
		errors.Is(err, netguard.ErrV8RedirectBlocked):
		return delivery.OutcomeUnsafeEndpoint
	case wrote:
		return delivery.OutcomeAmbiguous
	case errors.Is(err, netguard.ErrV8ResolutionFailed),
		errors.Is(err, netguard.ErrV8ConnectionFailed),
		errors.Is(err, context.Canceled),
		errors.Is(err, context.DeadlineExceeded),
		errors.As(err, &networkError):
		return delivery.OutcomeTransient
	default:
		return delivery.OutcomeAmbiguous
	}
}

// CloseIdleConnections releases only this generation's transport pool.
func (adapter *Adapter) CloseIdleConnections() {
	if adapter == nil || adapter.closed.Swap(true) {
		return
	}
	liveMu.Lock()
	delete(live, adapter)
	current.CompareAndSwap(adapter, nil)
	liveMu.Unlock()
	if adapter.client != nil {
		adapter.client.CloseIdleConnections()
	}
}
