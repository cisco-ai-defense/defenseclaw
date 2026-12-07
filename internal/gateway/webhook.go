// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/envvars"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
)

// WebhookDispatcher sends structured JSON payloads to configured webhook
// endpoints when enforcement events occur. Modeled after the SplunkForwarder.
type WebhookDispatcher struct {
	endpoints []webhookEndpoint

	// connectorEndpoints holds per-connector webhook endpoints (D5b). An
	// event whose Connector has an override (see connectorOverride) is
	// dispatched only to these, never to the global endpoints above; events
	// for connectors absent here inherit the global endpoints. Keyed by
	// normalized connector name.
	connectorEndpoints map[string][]webhookEndpoint

	// connectorOverride records connectors with an explicit per-connector
	// webhooks dimension (a present list, possibly empty). A connector
	// present here with no connectorEndpoints SUPPRESSES global dispatch for
	// its events (the tri-state's empty-list case); a connector absent here
	// INHERITS the global endpoints (the safety default — no silent drop).
	connectorOverride map[string]bool

	client            *http.Client
	retryBackoff      time.Duration
	sem               chan struct{} // bounded concurrency
	logger            *log.Logger
	debug             bool
	wg                sync.WaitGroup
	done              chan struct{}
	observabilityV8Mu sync.RWMutex
	observabilityV8   hookLifecycleMetricV8Runtime
	lifecycleMu       sync.Mutex
	closed            bool
}

type webhookEndpoint struct {
	url         string
	logURL      string // redactWebhookURL(url): the only form that may be logged
	channelType string // slack, pagerduty, webex, generic
	secret      string
	roomID      string
	timeout     time.Duration
	minSeverity int
	events      map[string]bool
	cooldown    time.Duration
	mu          sync.Mutex
	lastSent    map[string]time.Time // key: "target\x00action" (a closed ask adds its details)

	// Circuit breaker (per-endpoint): 5 consecutive delivery failures → open 60s.
	brkMu               sync.Mutex
	consecutiveFailures int
	circuitOpenUntil    time.Time
	breakerTripped      bool // latched until a successful delivery emits circuit-closed
}

const (
	webhookMaxRetries      = 3
	webhookRetryBackoff    = 2 * time.Second
	webhookMaxConcurrency  = 20
	webhookDefaultTimeout  = 10 * time.Second
	webhookDefaultCooldown = 300 * time.Second // 5 minutes

)

// Tuned for production; tests may override (see webhook_test.go init).
var (
	webhookCircuitFailureThreshold = 5
	webhookCircuitOpenDuration     = 60 * time.Second
)

// NewWebhookDispatcher creates a dispatcher from the global webhook config
// slice. Endpoints with enabled=false, empty URL, or unsafe URLs are skipped.
//
// The optional obs argument carries the per-connector observability routing
// overrides (D5b): for each connector whose webhooks dimension is set, its
// endpoints are built so that connector's events dispatch only to them
// (override), and an explicit empty list suppresses the global endpoints for
// that connector. A connector with no override inherits the global endpoints.
// obs is variadic so existing call sites that route everything globally keep
// compiling; pass cfg.Observability to activate per-connector routing.
//
// Returns nil only when there are no global endpoints AND no per-connector
// endpoints — a global-empty install that routes a connector to its own
// webhook still yields a live dispatcher.
func NewWebhookDispatcher(cfgs []config.WebhookConfig, obs ...config.ObservabilityConfig) *WebhookDispatcher {
	// currentStderrWriter keeps the line on the time-stamped log even when
	// os.Stderr is replaced after the dispatcher is built (GAP-1696).
	logger := log.New(currentStderrWriter{}, "[webhook] ", 0)
	endpoints := buildWebhookEndpoints(cfgs, logger)

	var connectorEndpoints map[string][]webhookEndpoint
	var connectorOverride map[string]bool
	connEndpointCount := 0
	if len(obs) > 0 {
		o := obs[0]
		for _, name := range o.ConnectorNames() {
			if !o.HasConnectorWebhooksOverride(name) {
				continue // webhooks dimension unset → inherit global.
			}
			key := normalizeWebhookConnector(name)
			if key == "" {
				continue
			}
			if connectorOverride == nil {
				connectorOverride = make(map[string]bool)
				connectorEndpoints = make(map[string][]webhookEndpoint)
			}
			// Mark the override first so the empty-list suppress case holds
			// even when the override builds zero endpoints.
			connectorOverride[key] = true
			eps := buildWebhookEndpoints(o.EffectiveWebhooks(name, nil), logger)
			if len(eps) > 0 {
				connectorEndpoints[key] = eps
				connEndpointCount += len(eps)
			}
		}
	}

	if len(endpoints) == 0 && connEndpointCount == 0 {
		return nil
	}
	allowLoopback := envvars.Getenv("DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST") == "1"
	return &WebhookDispatcher{
		endpoints:          endpoints,
		connectorEndpoints: connectorEndpoints,
		connectorOverride:  connectorOverride,
		client:             newWebhookHTTPClient(allowLoopback, logger),
		retryBackoff:       webhookRetryBackoff,
		sem:                make(chan struct{}, webhookMaxConcurrency),
		logger:             logger,
		debug:              envvars.Getenv("DEFENSECLAW_WEBHOOK_DEBUG") == "1",
		done:               make(chan struct{}),
	}
}

// buildWebhookEndpoints translates a webhook config slice into the runtime
// endpoint structs, skipping disabled / empty-URL / SSRF-unsafe entries.
// Shared by the global and per-connector (D5b) construction paths so both
// apply identical validation, cooldown, and severity handling.
func buildWebhookEndpoints(cfgs []config.WebhookConfig, logger *log.Logger) []webhookEndpoint {
	var endpoints []webhookEndpoint
	for _, c := range cfgs {
		if !c.Enabled || c.URL == "" {
			continue
		}
		if err := validateWebhookURL(c.URL); err != nil {
			logger.Printf("rejected endpoint %s: %s", redactWebhookURL(c.URL), scrubWebhookErr(err, c.URL))
			continue
		}
		evts := make(map[string]bool)
		for _, e := range c.Events {
			evts[strings.ToLower(e)] = true
		}
		timeout := time.Duration(c.TimeoutSeconds) * time.Second
		if timeout <= 0 {
			timeout = webhookDefaultTimeout
		}
		var cooldown time.Duration
		switch {
		case c.CooldownSeconds == nil:
			cooldown = webhookDefaultCooldown
		case *c.CooldownSeconds <= 0:
			cooldown = 0
		default:
			cooldown = time.Duration(*c.CooldownSeconds) * time.Second
		}
		endpoints = append(endpoints, webhookEndpoint{
			url:         c.URL,
			logURL:      redactWebhookURL(c.URL),
			channelType: strings.ToLower(c.Type),
			secret:      c.ResolvedSecret(),
			roomID:      c.RoomID,
			minSeverity: audit.SeverityRank(c.MinSeverity),
			events:      evts,
			timeout:     timeout,
			cooldown:    cooldown,
			lastSent:    make(map[string]time.Time),
		})
	}
	return endpoints
}

// normalizeWebhookConnector canonicalizes a connector name for per-connector
// webhook routing (trim + lowercase + hyphen/underscore alias fold). Mirrors
// config.normalizeConnectorKey and sinks.normalizeConnector — kept local so
// the routing key matches whether the operator wrote the canonical name or an
// alias under observability.connectors.
func normalizeWebhookConnector(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	default:
		return n
	}
}

// endpointsForConnector returns the endpoint slice an event with the given
// connector dispatches to, honoring the per-connector tri-state: the global
// endpoints when the connector has no override (inherit), or the connector's
// own endpoints (possibly empty = suppress) when it does. The returned slice
// shares its backing array with the dispatcher's stored endpoints — callers
// index it by pointer (&eps[i]) exactly like the global path, never copy it.
func (d *WebhookDispatcher) endpointsForConnector(connector string) []webhookEndpoint {
	if connector != "" && len(d.connectorOverride) > 0 {
		key := normalizeWebhookConnector(connector)
		if d.connectorOverride[key] {
			return d.connectorEndpoints[key]
		}
	}
	return d.endpoints
}

// newWebhookHTTPClient builds the http.Client used to deliver webhooks. It
// installs:
//
//   - secureDialContext: every TCP dial re-resolves the destination and
//     rejects private/loopback/link-local/cloud-metadata addresses. This
//     defeats the F-1306 DNS-rebinding window where validateWebhookURL
//     saw a public IP at config time but Go's default dialer later
//     resolved a private IP.
//
//   - CheckRedirect: every redirect target is re-validated through
//     validateWebhookURL. Pre-fix, an attacker-controlled webhook
//     endpoint could 302 the dispatcher to http://127.0.0.1:6379/
//     (Redis) or http://169.254.169.254/ (cloud IMDS) and have Go's
//     default redirect policy follow it.
//
// allowLoopback is wired from DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST=1 so dev
// workflows that intentionally point at 127.0.0.1 still work.
func newWebhookHTTPClient(allowLoopback bool, logger *log.Logger) *http.Client {
	transport := &http.Transport{
		DialContext:           secureDialContext(allowLoopback, 10*time.Second),
		MaxIdleConns:          10,
		MaxIdleConnsPerHost:   5,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Conservative cap (Go's default is 10) and cheap.
			if len(via) >= 5 {
				return fmt.Errorf("webhook: redirect chain length %d exceeded", len(via))
			}
			if err := validateWebhookURL(req.URL.String()); err != nil {
				if logger != nil {
					logger.Printf("rejected redirect to %s: %s",
						redactWebhookURL(req.URL.String()), scrubWebhookErr(err, req.URL.String()))
				}
				return fmt.Errorf("webhook redirect rejected: %w", err)
			}
			return nil
		},
	}
}

// redactWebhookURL keeps only scheme://host[:port] of a webhook URL and
// replaces any userinfo, path, query and fragment with "***". For Slack,
// Discord and webhook.site style endpoints the path is the credential, so
// gateway log lines must never carry it. Mirrors redact_webhook_url in
// cli/defenseclaw/webhooks/writer.py ("setup webhook list/show/test").
func redactWebhookURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "***"
	}
	host := u.Host
	if u.User != nil {
		host = "***@" + host
	}
	out := u.Scheme + "://" + host
	if (u.Path != "" && u.Path != "/") || u.Opaque != "" {
		out += "/***"
	}
	if u.RawQuery != "" || u.ForceQuery {
		out += "?***"
	}
	if u.Fragment != "" {
		out += "#***"
	}
	return out
}

// scrubWebhookErr renders err with every copy of the webhook URL replaced by
// its redacted form. net/http wraps transport errors in *url.Error, whose
// text repeats the full request URL (`Post "https://host/secret": ...`).
func scrubWebhookErr(err error, raw string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	var ue *url.Error
	if errors.As(err, &ue) && ue.URL != "" {
		msg = strings.ReplaceAll(msg, ue.URL, redactWebhookURL(ue.URL))
	}
	if raw != "" {
		msg = strings.ReplaceAll(msg, raw, redactWebhookURL(raw))
	}
	return msg
}

func hashWebhookTargetURL(raw string) string {
	if digest := gatewaylog.ComputePayloadHMAC(struct {
		Kind string `json:"kind"`
		URL  string `json:"url"`
	}{Kind: "webhook_endpoint", URL: raw}); digest != "" {
		return "hmac-sha256:" + digest
	}
	// Detached utilities and unit tests may construct a dispatcher before the
	// sidecar installs its device-key-derived telemetry HMAC seed. Retain a
	// non-reversible identifier for local activity records in that case, but
	// never project this weaker fallback into the canonical v8 metric field.
	sum := sha256.Sum256([]byte(raw))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Dispatch sends the event to all matching endpoints asynchronously.
// Events dispatched after Close are silently dropped.
//
// The Details field is redacted here as a last-mile belt-and-braces
// guarantee: while audit.Logger.forwardToSinks already redacts,
// several callers (proxy.sendEnforcementAlert, sidecar health alerts,
// watchdog recovery alerts) build events directly and call Dispatch
// without going through audit.Logger. Redacting at the webhook
// boundary makes the PII-safety property hold regardless of the
// caller's discipline. ForSinkReason is idempotent so the double-
// redaction case is a no-op.
func (d *WebhookDispatcher) Dispatch(event audit.Event) {
	if d == nil || d.closing() {
		return
	}
	// Honor the cloud-controlled per-inspection redaction directive
	// stamped on the event (this last-mile path runs detached from the
	// request context). nil yields SinkPolicyDefault, keeping the
	// historical idempotent ForSinkReason behavior.
	event.Details = redaction.ReasonForSink(event.Details, redaction.SinkPolicyForDirective(event.RedactionEnabled))
	if event.ID == "" {
		event.ID = observability.NewTimeOrderedID()
	}
	rank := audit.SeverityRank(event.Severity)
	action := strings.ToLower(event.Action)
	eventCategory := categorizeAction(action)

	// Per-connector routing (D5b): an event whose connector has an explicit
	// webhooks override fires only at that connector's endpoints (empty =
	// suppress); every other event inherits the global endpoints. Keys off
	// event.Connector, stamped by the proxy guardrail path / connector glue.
	endpoints := d.endpointsForConnector(event.Connector)
	// An approval request asks a person to act (an unattended run's queued
	// ask waits for them, D12): it is not a finding with a severity, so
	// min_severity does not drop it; an endpoint's events list still can
	// (GAP-0557: a HIGH endpoint never heard of a queued ask).
	// The closure of such an ask (its actor crashed, was reverted or was
	// deleted, GAP-0526) goes where the request went.
	closedAsk := eventCategory == substrateAskClosedAction
	actionItem := eventCategory == string(audit.ActionApprovalRequest) || closedAsk
	for i := range endpoints {
		ep := &endpoints[i]
		if rank < ep.minSeverity && !actionItem {
			continue
		}
		if len(ep.events) > 0 && !ep.events[eventCategory] && (!closedAsk || !ep.events[string(audit.ActionApprovalRequest)]) {
			continue
		}
		cooldownKey := event.Target + "\x00" + action
		if closedAsk {
			// Each closed ask is its own notice: two asks for one host that
			// close together (one crash, two actors, a retried record names
			// the same ask) must not share one cooldown slot (GAP-0678). The
			// details name the ask.
			cooldownKey += "\x00" + event.Details
		}
		if !ep.claimSlot(cooldownKey) {
			d.logger.Printf("suppressed duplicate %s/%s for %s (cooldown %s)",
				event.Target, action, ep.logURL, ep.cooldown)
			ctx := webhookMetricContext(event)
			tHash := hashWebhookTargetURL(ep.url)
			d.recordDeliveryV8(ctx, ep.channelType, tHash, "cooldown_suppressed", 0, 0, true)
			emitError(ctx, string(gatewaylog.SubsystemWebhook), string(gatewaylog.ErrCodeWebhookCooldown),
				"webhook delivery suppressed: duplicate target/action within cooldown window", nil)
			recordGatewayErrorV8(
				ctx, d.observabilityV8Snapshot(), string(gatewaylog.SubsystemWebhook), string(gatewaylog.ErrCodeWebhookCooldown),
			)
			continue
		}
		if !d.startDelivery() {
			return
		}
		go func(ep *webhookEndpoint, key string) {
			defer d.wg.Done()
			d.sem <- struct{}{}
			defer func() { <-d.sem }()
			if d.send(ep, event) {
				ep.confirmSent(key)
			} else {
				ep.releaseSlot(key)
			}
		}(ep, cooldownKey)
	}
}

// Close drains all in-flight sends (including retries) and then returns.
// New dispatches after Close are silently dropped.
func (d *WebhookDispatcher) Close() {
	if d == nil {
		return
	}
	d.lifecycleMu.Lock()
	if !d.closed {
		d.closed = true
		close(d.done)
	}
	d.lifecycleMu.Unlock()
	d.wg.Wait()
}

// closing returns true after Close has been called.
func (d *WebhookDispatcher) closing() bool {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	return d.closed
}

// startDelivery serializes WaitGroup.Add with Close's transition to closed.
// sync.WaitGroup does not permit an Add racing a Wait when the counter can be
// zero; the lifecycle mutex guarantees Close observes every accepted delivery
// before it begins waiting and that no later delivery can increment the group.
func (d *WebhookDispatcher) startDelivery() bool {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	if d.closed {
		return false
	}
	d.wg.Add(1)
	return true
}

// claimSlot atomically checks the cooldown and reserves the slot so
// concurrent dispatches for the same key are suppressed. Returns false
// if the key is already within its cooldown window.
func (ep *webhookEndpoint) claimSlot(key string) bool {
	if ep.cooldown <= 0 {
		return true
	}
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if last, ok := ep.lastSent[key]; ok && time.Since(last) < ep.cooldown {
		return false
	}
	ep.lastSent[key] = time.Now()
	return true
}

// confirmSent refreshes the cooldown timestamp to the actual delivery
// time and lazily prunes stale entries.
func (ep *webhookEndpoint) confirmSent(key string) {
	if ep.cooldown <= 0 {
		return
	}
	now := time.Now()
	ep.mu.Lock()
	defer ep.mu.Unlock()
	ep.lastSent[key] = now
	if len(ep.lastSent) > 64 {
		pruneThreshold := 2 * ep.cooldown
		for k, ts := range ep.lastSent {
			if now.Sub(ts) > pruneThreshold {
				delete(ep.lastSent, k)
			}
		}
	}
}

// releaseSlot removes the cooldown claim when delivery fails, allowing
// future dispatch attempts for the same key.
func (ep *webhookEndpoint) releaseSlot(key string) {
	if ep.cooldown <= 0 {
		return
	}
	ep.mu.Lock()
	defer ep.mu.Unlock()
	delete(ep.lastSent, key)
}

func (ep *webhookEndpoint) refreshCircuitAfterCooldown() {
	ep.brkMu.Lock()
	defer ep.brkMu.Unlock()
	if !ep.circuitOpenUntil.IsZero() && !time.Now().Before(ep.circuitOpenUntil) {
		ep.circuitOpenUntil = time.Time{}
	}
}

func (ep *webhookEndpoint) circuitBlocksNow() bool {
	ep.brkMu.Lock()
	defer ep.brkMu.Unlock()
	return !ep.circuitOpenUntil.IsZero() && time.Now().Before(ep.circuitOpenUntil)
}

func (ep *webhookEndpoint) noteWebhookFailure(ctx context.Context, d *WebhookDispatcher, targetHash string) {
	ep.brkMu.Lock()
	ep.consecutiveFailures++
	opened := false
	if ep.consecutiveFailures >= webhookCircuitFailureThreshold {
		ep.consecutiveFailures = 0
		ep.circuitOpenUntil = time.Now().Add(webhookCircuitOpenDuration)
		ep.breakerTripped = true
		opened = true
	}
	ep.brkMu.Unlock()
	if opened {
		d.recordCircuitTransitionV8(ctx, targetHash, "opened")
	}
}

func (ep *webhookEndpoint) noteWebhookSuccess(ctx context.Context, d *WebhookDispatcher, targetHash string) {
	ep.brkMu.Lock()
	shouldClose := ep.breakerTripped
	ep.consecutiveFailures = 0
	ep.circuitOpenUntil = time.Time{}
	ep.breakerTripped = false
	ep.brkMu.Unlock()
	if shouldClose {
		d.recordCircuitTransitionV8(ctx, targetHash, "closed")
	}
}

func (d *WebhookDispatcher) send(ep *webhookEndpoint, event audit.Event) bool {
	tctx := webhookMetricContext(event)
	targetHash := hashWebhookTargetURL(ep.url)
	record := func(status int, ms float64, outcome string) {
		d.recordDeliveryV8(tctx, ep.channelType, targetHash, outcome, status, ms, false)
	}

	ep.refreshCircuitAfterCooldown()
	if ep.circuitBlocksNow() {
		record(0, 0, "circuit_open")
		return false
	}

	var payload []byte
	var err error

	switch ep.channelType {
	case "slack":
		payload, err = formatSlackPayload(event)
	case "pagerduty":
		payload, err = formatPagerDutyPayload(event, ep.secret)
	case "webex":
		payload, err = formatWebexPayload(event, ep.roomID)
	default:
		payload, err = formatGenericPayload(event)
	}
	if err != nil {
		d.logger.Printf("format error for %s: %v", ep.logURL, err)
		record(0, 0, "failed")
		ep.noteWebhookFailure(tctx, d, targetHash)
		return false
	}

	start := time.Now()
	var lastStatus int

	for attempt := 0; attempt <= webhookMaxRetries; attempt++ {
		if attempt > 0 {
			backoff := d.retryBackoff * time.Duration(attempt)
			time.Sleep(backoff)
		}

		ctx, cancel := context.WithTimeout(context.Background(), ep.timeout)
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, ep.url, bytes.NewReader(payload))
		if reqErr != nil {
			cancel()
			d.logger.Printf("request error for %s: %s", ep.logURL, scrubWebhookErr(reqErr, ep.url))
			lastStatus = 0
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		d.setAuthHeaders(req, ep, payload)

		resp, doErr := d.client.Do(req)
		cancel()
		if doErr != nil {
			d.logger.Printf("send to %s attempt %d/%d failed: %s",
				ep.logURL, attempt+1, webhookMaxRetries+1, scrubWebhookErr(doErr, ep.url))
			lastStatus = 0
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		lastStatus = resp.StatusCode

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			ms := time.Since(start).Milliseconds()
			if d.debug {
				d.logger.Printf("sent to %s (status=%d action=%s severity=%s)",
					ep.logURL, resp.StatusCode, event.Action, event.Severity)
			}
			record(resp.StatusCode, float64(ms), "delivered")
			ep.noteWebhookSuccess(tctx, d, targetHash)
			return true
		}

		if !isRetryable(resp.StatusCode) {
			d.logger.Printf("%s returned %d (permanent failure), not retrying",
				ep.logURL, resp.StatusCode)
			ms := time.Since(start).Milliseconds()
			record(lastStatus, float64(ms), "failed")
			ep.noteWebhookFailure(tctx, d, targetHash)
			return false
		}

		if resp.StatusCode == 429 {
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				if secs, parseErr := strconv.Atoi(ra); parseErr == nil && secs > 0 && secs <= 120 {
					time.Sleep(time.Duration(secs) * time.Second)
					continue
				}
			}
		}

		d.logger.Printf("%s returned %d, attempt %d/%d",
			ep.logURL, resp.StatusCode, attempt+1, webhookMaxRetries+1)
	}
	d.logger.Printf("exhausted retries for %s", ep.logURL)
	ms := time.Since(start).Milliseconds()
	record(lastStatus, float64(ms), "failed")
	ep.noteWebhookFailure(tctx, d, targetHash)
	return false
}

// setAuthHeaders applies authentication and payload signing per channel type.
func (d *WebhookDispatcher) setAuthHeaders(req *http.Request, ep *webhookEndpoint, payload []byte) {
	if ep.secret == "" {
		return
	}
	switch ep.channelType {
	case "webex":
		req.Header.Set("Authorization", "Bearer "+ep.secret)
	case "generic":
		sig := computeHMAC(payload, ep.secret)
		req.Header.Set("X-Hub-Signature-256", "sha256="+sig)
	case "pagerduty":
		// routing_key is in the payload body, no header needed
	}
}

// computeHMAC returns the hex-encoded HMAC-SHA256 of data using the given key.
func computeHMAC(data []byte, key string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

// isRetryable returns true for status codes that may succeed on retry.
func isRetryable(status int) bool {
	return status == 429 || (status >= 500 && status < 600)
}

// ---------------------------------------------------------------------------
// URL validation (SSRF prevention)
// ---------------------------------------------------------------------------

var lookupWebhookIPs = net.LookupIP

// validateWebhookURL ensures the URL is safe for outbound webhook delivery.
// Blocks non-HTTP schemes, localhost, private/link-local IP ranges, and
// cloud metadata endpoints.
func validateWebhookURL(rawURL string) error {
	return validateWebhookURLWith(rawURL, lookupWebhookIPs)
}

// validateWebhookURLWith is validateWebhookURL with the resolver for host
// names; a nil resolver checks only what the URL itself shows (scheme, host,
// IP literals), which is what a config writer can decide without the network.
func validateWebhookURLWith(rawURL string, lookup func(string) ([]net.IP, error)) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("scheme %q not allowed (must be http or https)", scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("empty hostname")
	}
	allowLocal := envvars.Getenv("DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST") == "1"

	hostLower := strings.ToLower(host)
	if hostLower == "localhost" {
		if !allowLocal {
			return fmt.Errorf("localhost not allowed (set DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST=1 for local dev)")
		}
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		if lookup == nil {
			return nil
		}
		ips, resolveErr := lookup(host)
		if resolveErr != nil {
			return nil // allow DNS names that can't be resolved at config time
		}
		for _, resolved := range ips {
			if isPrivateIP(resolved) {
				if allowLocal && resolved.IsLoopback() {
					continue
				}
				return fmt.Errorf("hostname %q resolves to private IP %s", host, resolved)
			}
		}
		return nil
	}
	if isPrivateIP(ip) {
		if allowLocal && ip.IsLoopback() {
			return nil
		}
		if ip.IsLoopback() {
			return fmt.Errorf("IP %s is private/reserved (a loopback receiver needs DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST=1 "+
				"in the gateway's environment and in every shell that runs defenseclaw)", ip)
		}
		return fmt.Errorf("IP %s is private/reserved", ip)
	}
	return nil
}

func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	// F-1225 (parity): collapse IPv4-mapped IPv6 ("::ffff:127.0.0.1") to
	// its canonical IPv4 form so the IPv4 private-range checks below
	// catch it. Without this, an attacker can use the v6-mapped form to
	// route around the IPv4 ranges via dial syntax like
	// http://[::ffff:127.0.0.1]/.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	// Use the standard library's classification helpers first — they
	// reflect the kernel's view of "address class" and are kept current
	// with new RFCs. The explicit CIDR list below is belt-and-suspenders
	// in case future Go versions lag.
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsPrivate() {
		return true
	}
	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16", // link-local / cloud metadata
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	}
	for _, cidr := range privateRanges {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Payload formatters
// ---------------------------------------------------------------------------

func formatSlackPayload(event audit.Event) ([]byte, error) {
	color := slackColor(event.Severity)
	title := fmt.Sprintf("DefenseClaw: %s", event.Action)
	fields := []map[string]interface{}{
		{"type": "mrkdwn", "text": fmt.Sprintf("*Severity:* %s", event.Severity)},
		{"type": "mrkdwn", "text": fmt.Sprintf("*Target:* %s", event.Target)},
	}
	if event.Connector != "" {
		fields = append(fields, map[string]interface{}{
			"type": "mrkdwn", "text": fmt.Sprintf("*Connector:* %s", event.Connector),
		})
	}
	for _, field := range webhookAttributionOf(event).pairs() {
		fields = append(fields, map[string]interface{}{
			"type": "mrkdwn", "text": fmt.Sprintf("*%s:* %s", field[0], field[1]),
		})
	}
	if event.Details != "" {
		details := event.Details
		if len(details) > 500 {
			details = details[:500] + "..."
		}
		fields = append(fields, map[string]interface{}{
			"type": "mrkdwn", "text": fmt.Sprintf("*Details:* %s", details),
		})
	}

	payload := map[string]interface{}{
		"attachments": []map[string]interface{}{
			{
				"color": color,
				"blocks": []map[string]interface{}{
					{
						"type": "header",
						"text": map[string]string{"type": "plain_text", "text": title},
					},
					{
						"type":   "section",
						"fields": fields,
					},
					{
						"type": "context",
						"elements": []map[string]string{
							{"type": "mrkdwn", "text": fmt.Sprintf("_Event ID: %s | %s_", event.ID, event.Timestamp.Format(time.RFC3339))},
						},
					},
				},
			},
		},
	}
	return json.Marshal(payload)
}

func formatPagerDutyPayload(event audit.Event, routingKey string) ([]byte, error) {
	pdSeverity := "info"
	switch strings.ToUpper(event.Severity) {
	case "CRITICAL":
		pdSeverity = "critical"
	case "HIGH":
		pdSeverity = "error"
	case "MEDIUM":
		pdSeverity = "warning"
	}

	customDetails := map[string]string{
		"action":    event.Action,
		"target":    event.Target,
		"severity":  event.Severity,
		"details":   event.Details,
		"event_id":  event.ID,
		"connector": event.Connector,
	}
	for _, field := range webhookAttributionOf(event).pairs() {
		customDetails[field[0]] = field[1]
	}

	payload := map[string]interface{}{
		"routing_key":  routingKey,
		"event_action": "trigger",
		"dedup_key":    fmt.Sprintf("defenseclaw-%s-%s", event.Target, event.Action),
		"payload": map[string]interface{}{
			"summary":        fmt.Sprintf("DefenseClaw %s: %s on %s", event.Action, event.Severity, event.Target),
			"source":         "defenseclaw",
			"severity":       pdSeverity,
			"timestamp":      event.Timestamp.Format(time.RFC3339),
			"custom_details": customDetails,
		},
	}
	return json.Marshal(payload)
}

func formatWebexPayload(event audit.Event, roomID string) ([]byte, error) {
	severity := strings.ToUpper(event.Severity)
	icon := webexSeverityIcon(severity)
	markdown := fmt.Sprintf(
		"%s **DefenseClaw: %s**\n\n"+
			"- **Severity:** %s\n"+
			"- **Target:** `%s`\n"+
			"- **Actor:** %s\n",
		icon, event.Action, severity, event.Target, event.Actor,
	)
	if event.Connector != "" {
		markdown += fmt.Sprintf("- **Connector:** %s\n", event.Connector)
	}
	for _, field := range webhookAttributionOf(event).pairs() {
		markdown += fmt.Sprintf("- **%s:** %s\n", field[0], field[1])
	}
	if event.Details != "" {
		details := event.Details
		if len(details) > 500 {
			details = details[:500] + "..."
		}
		markdown += fmt.Sprintf("- **Details:** %s\n", details)
	}
	markdown += fmt.Sprintf("\n_Event ID: %s | %s_", event.ID, event.Timestamp.Format(time.RFC3339))

	payload := map[string]interface{}{
		"markdown": markdown,
	}
	if roomID != "" {
		payload["roomId"] = roomID
	}
	return json.Marshal(payload)
}

// webhookRuleKey carries the rule label of a hook block ("rule ID: Title")
// from dispatchHookBlockWebhook to the generic payload (GAP-1351).
const webhookRuleKey = "defenseclaw.webhook.rule"

// webhookAttributionKey carries a webhookAttribution in audit.Event.Structured
// from the code that knows the request to the payload formatters.
const webhookAttributionKey = "defenseclaw.webhook.attribution"

// webhookAttribution says whose agent raised an alert and where, so a
// receiver that collects alerts from many hosts can attribute them
// (GAP-0144). It holds the account, never the directory principal, which
// follows ai_discovery.include_user_principal on the telemetry path only.
type webhookAttribution struct {
	UserID          string
	UserName        string
	AgentIdentityID string
	Profile         string
	Host            string
	// Substrate names the Agent Substrate actor of the request, its
	// person and profile, as the actor's audit row does (GAP-0563): in a
	// cluster, Host is the gateway pod and says nothing about whose run it is.
	Substrate webhookSubstrateActor
}

// webhookSubstrateActor is the verified actor of a request on an Agent
// Substrate gateway. Person is the sanitized subject the audit row records.
type webhookSubstrateActor struct {
	Actor, Atespace, Person, Profile string
	Unattended                       bool
}

// webhookAttributionFor is the attribution of the request on ctx. The hook
// payload is agent-controlled, so it never names the account here.
func webhookAttributionFor(ctx context.Context) webhookAttribution {
	user := resolveHookUser(ctx, nil)
	agent, _ := agentIdentityFromContext(ctx)
	profile, _ := guardrailProfileTelemetryFor(ctx).Name.Get()
	out := webhookAttribution{UserID: user.ID, UserName: user.Name, AgentIdentityID: agent, Profile: profile}
	if actor, ok := substrateActorFrom(ctx); ok {
		reg, _ := substrateRegistrationFrom(ctx)
		out.Substrate = webhookSubstrateActor{Actor: actor.Name, Atespace: actor.Atespace,
			Person: sanitizeLLMEventUser(reg.Person.Subject), Profile: reg.Profile, Unattended: reg.Unattended}
	}
	return out
}

var webhookHostname = sync.OnceValue(func() string {
	host, _ := os.Hostname()
	return host
})

// webhookAttributionOf is the attribution of an event: what its sender
// attached plus this gateway's host name. A managed deployment keeps the
// historical payload, so it has none.
func webhookAttributionOf(event audit.Event) webhookAttribution {
	if ManagedEnterpriseActive() {
		return webhookAttribution{}
	}
	attribution, _ := event.Structured[webhookAttributionKey].(webhookAttribution)
	if attribution.Host == "" {
		attribution.Host = webhookHostname()
	}
	return attribution
}

// pairs lists the non-empty fields under their payload names.
func (a webhookAttribution) pairs() [][2]string {
	var out [][2]string
	for _, field := range [][2]string{
		{"user_id", a.UserID}, {"user_name", a.UserName}, {"agent_identity_id", a.AgentIdentityID},
		{"guardrail_profile", a.Profile}, {"host", a.Host},
		{"substrate_actor", a.Substrate.Actor}, {"substrate_atespace", a.Substrate.Atespace},
		{"substrate_person", a.Substrate.Person}, {"substrate_profile", a.Substrate.Profile},
	} {
		if field[1] != "" {
			out = append(out, field)
		}
	}
	return out
}

func formatGenericPayload(event audit.Event) ([]byte, error) {
	eventData := map[string]interface{}{
		"id":        event.ID,
		"timestamp": event.Timestamp.Format(time.RFC3339),
		"action":    event.Action,
		"target":    event.Target,
		"actor":     event.Actor,
		"details":   event.Details,
		"severity":  event.Severity,
		"run_id":    event.RunID,
		"trace_id":  event.TraceID,
	}
	// Attribute the alert to the originating connector so operators can
	// route/triage per connector in a multi-connector install. Omitted
	// when unknown to keep single-connector payloads unchanged.
	if event.Connector != "" {
		eventData["connector"] = event.Connector
	}
	attribution := webhookAttributionOf(event)
	for _, field := range attribution.pairs() {
		eventData[field[0]] = field[1]
	}
	if attribution.Substrate.Actor != "" {
		eventData["substrate_unattended"] = attribution.Substrate.Unattended
	}
	if strings.Contains(strings.ToLower(event.Action), "block") {
		eventData["defenseclaw_blocked"] = true
		eventData["defenseclaw_reason"] = event.Details
		if rule, ok := event.Structured[webhookRuleKey].(string); ok && rule != "" {
			eventData["defenseclaw_rule"] = rule
		}
	}
	payload := map[string]interface{}{
		"webhook_type":        "defenseclaw_enforcement",
		"defenseclaw_version": "1.0",
		"event":               eventData,
	}
	return json.Marshal(payload)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func slackColor(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		return "#FF0000"
	case "HIGH":
		return "#FF6600"
	case "MEDIUM":
		return "#FFCC00"
	case "LOW":
		return "#36A64F"
	default:
		return "#439FE0"
	}
}

func webexSeverityIcon(severity string) string {
	switch severity {
	case "CRITICAL":
		return "🔴"
	case "HIGH":
		return "🟠"
	case "MEDIUM":
		return "🟡"
	case "LOW":
		return "🟢"
	default:
		return "🔵"
	}
}

func categorizeAction(action string) string {
	switch {
	case strings.Contains(action, "gateway-down"),
		strings.Contains(action, "gateway-recovered"),
		strings.Contains(action, "guardrail-degraded"):
		return "health"
	case strings.Contains(action, "guardrail"),
		action == string(audit.ActionToolResultPIIAlert):
		return "guardrail"
	case strings.Contains(action, "drift"),
		strings.Contains(action, "rescan"):
		return "drift"
	case strings.Contains(action, "block"),
		strings.Contains(action, "quarantine"),
		strings.Contains(action, "disable"):
		return "block"
	case strings.Contains(action, "scan"):
		return "scan"
	default:
		return action
	}
}
