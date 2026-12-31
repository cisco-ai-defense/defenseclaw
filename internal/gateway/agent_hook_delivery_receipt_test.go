// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
	observabilityredaction "github.com/defenseclaw/defenseclaw/internal/observability/redaction"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

type managedHookAuditFixture struct {
	api     *APIServer
	server  *httptest.Server
	path    string
	store   *audit.Store
	runtime sidecarRuntimeEmitter
}

// newManagedHookAuditFixture serves the claudecode hook of a standalone
// managed gateway with its audit store and hook_decision records. wrap, when
// set, wraps the hook's response writer.
func newManagedHookAuditFixture(t *testing.T, wrap func(http.ResponseWriter) http.ResponseWriter) managedHookAuditFixture {
	return newManagedHookAuditFixtureFor(t, "claudecode", wrap)
}

func newManagedHookAuditFixtureFor(t *testing.T, connectorName string, wrap func(http.ResponseWriter) http.ResponseWriter) managedHookAuditFixture {
	t.Helper()
	return newManagedHookAuditFixtureForCollectingNo(t, connectorName, wrap)
}

// newManagedHookAuditFixtureCollectingNo is newManagedHookAuditFixture with
// log collection off for each bucket in off.
func newManagedHookAuditFixtureCollectingNo(
	t *testing.T, wrap func(http.ResponseWriter) http.ResponseWriter, off ...observability.Bucket,
) managedHookAuditFixture {
	t.Helper()
	return newManagedHookAuditFixtureForExportingTo(t, "claudecode", wrap, nil, off...)
}

// newManagedHookAuditFixtureExportingTo adds a remote destination to the
// ordinary Claude fixture.
func newManagedHookAuditFixtureExportingTo(
	t *testing.T, wrap func(http.ResponseWriter) http.ResponseWriter, remote delivery.Adapter, off ...observability.Bucket,
) managedHookAuditFixture {
	t.Helper()
	return newManagedHookAuditFixtureForExportingTo(t, "claudecode", wrap, remote, off...)
}

func newManagedHookAuditFixtureForCollectingNo(
	t *testing.T, connectorName string, wrap func(http.ResponseWriter) http.ResponseWriter, off ...observability.Bucket,
) managedHookAuditFixture {
	t.Helper()
	return newManagedHookAuditFixtureForExportingTo(t, connectorName, wrap, nil, off...)
}

func newManagedHookAuditFixtureForExportingTo(
	t *testing.T, connectorName string, wrap func(http.ResponseWriter) http.ResponseWriter,
	remote delivery.Adapter, off ...observability.Bucket,
) managedHookAuditFixture {
	t.Helper()
	return newManagedHookAuditFixtureForExportingToInDir(t, t.TempDir(), connectorName, wrap, remote, off...)
}

func newManagedHookAuditFixtureForExportingToInDir(
	t *testing.T, directory, connectorName string, wrap func(http.ResponseWriter) http.ResponseWriter,
	remote delivery.Adapter, off ...observability.Bucket,
) managedHookAuditFixture {
	t.Helper()
	installCorrelationHMACForTest(t)
	installDefaultProfileConnector(t, connectorName)
	fixture := newSidecarRuntimeFixtureExportingToInDir(t, directory, nil, remote, off...)
	fingerprints, err := observabilityredaction.NewEngine(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	logger := audit.NewLogger(fixture.store)
	logger.SetRuntimeV8Emitter(&sidecarOwnedObservabilityV8Runtime{runtime: fixture.runtime, redactionEngine: fingerprints})
	cfg := &config.Config{DeploymentMode: "managed_enterprise", Enterprise: config.EnterpriseConfig{Profile: "standalone"}}
	cfg.DataDir = filepath.Dir(fixture.path)
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = connectorName
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, fixture.store, logger, cfg)
	bindHookLifecycleV8(t, api, fixture.runtime)
	hook := api.handleUnifiedConnectorHook(connectorName)
	server := httptest.NewServer(apiBodyLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rw http.ResponseWriter = &statusWriter{ResponseWriter: w}
		if wrap != nil {
			rw = wrap(rw)
		}
		hook.ServeHTTP(rw, r)
	}), apiRequestBodyMaxBytes, otlpRequestBodyMaxBytes))
	t.Cleanup(server.Close)
	return managedHookAuditFixture{api: api, server: server, path: fixture.path, store: fixture.store, runtime: fixture.runtime}
}

// Stop the handler after it has confirmed the hook's receipt, exactly where
// an abrupt gateway exit used to lose both terminal records.
type exitAfterHookConfirmationWriter struct{ *httptest.ResponseRecorder }

func (w *exitAfterHookConfirmationWriter) EnableFullDuplex() error         { return nil }
func (w *exitAfterHookConfirmationWriter) SetReadDeadline(time.Time) error { return nil }
func (w *exitAfterHookConfirmationWriter) Flush() {
	w.ResponseRecorder.Flush()
	if strings.Contains(w.Body.String(), hookexec.HookDeliveryConfirmed) {
		runtime.Goexit()
	}
}

type recordFullDuplexStatusWriter struct {
	*httptest.ResponseRecorder
	finalStatus int
}

type pendingHookRejectBindings struct{}

func (pendingHookRejectBindings) Match(string) (sandboxauth.Binding, error) {
	return sandboxauth.Binding{}, sandboxauth.ErrUnauthenticated
}

func (w *recordFullDuplexStatusWriter) EnableFullDuplex() error         { return nil }
func (w *recordFullDuplexStatusWriter) SetReadDeadline(time.Time) error { return nil }
func (w *recordFullDuplexStatusWriter) WriteHeader(status int) {
	if status >= http.StatusOK {
		w.finalStatus = status
	}
	w.ResponseRecorder.WriteHeader(status)
}

func TestManagedHookConfirmedAnswerSurvivesGatewayExitBeforeFinalization(t *testing.T) {
	f := newManagedHookAuditFixture(t, nil)
	const session = "confirmed-before-exit"
	body := managedHookBody(session, "PreToolUse")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook",
		strings.NewReader(body+hookexec.HookDeliveryReceiptAck))
	request.Header.Set(hookexec.HookDeliveryReceiptHeader, "1")
	request.Header.Set(hookexec.HookDeliveryPayloadBytesHeader, strconv.Itoa(len(body)))
	request.Header.Set("Content-Type", "application/json")
	reply := &exitAfterHookConfirmationWriter{ResponseRecorder: httptest.NewRecorder()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.api.handleAgentHook("claudecode").ServeHTTP(reply, request)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("gateway did not confirm the receipt")
	}
	if !strings.Contains(reply.Body.String(), hookexec.HookDeliveryConfirmed) {
		t.Fatalf("gateway response = %q, want receipt confirmation", reply.Body.String())
	}
	if got := f.audited(t, session)[session]; got != "" {
		t.Fatalf("audit before recovery = %q, want no finalized row", got)
	}
	entries := journalEntries(t, f)
	if len(entries) != 1 {
		t.Fatalf("journal rows before recovery = %v, want one", entries)
	}
	// The sandbox ingress can start before the main API, and recovers too.
	restarted := f.restartedAPI(t, true)
	if err := restarted.SetSandboxIngress(SandboxIngressConfig{
		Addr: "127.0.0.1:18971", Bindings: pendingHookRejectBindings{},
	}); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- restarted.RunSandboxIngressOn(ctx, listener) }()
	deadline := time.Now().Add(10 * time.Second)
	for len(pendingEntries(t, f)) != 0 && time.Now().Before(deadline) {
		select {
		case err := <-runDone:
			t.Fatalf("restarted gateway stopped before recovery: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	<-runDone
	if got := f.audited(t, session)[session]; got != "unconfirmed/no_answer" {
		t.Fatalf("audit after recovery = %q, want unconfirmed/no_answer", got)
	}
	if got := f.decisions(t); strings.Join(got, ",") != "unconfirmed/ok" {
		t.Fatalf("hook_decision after recovery = %v, want [unconfirmed/ok]", got)
	}
	if left := pendingEntries(t, f); len(left) != 0 {
		t.Fatalf("journal rows after recovery = %v, want none", left)
	}
	// A crash after the records but before the journal row was deleted
	// must not produce a second record of this occurrence on the next
	// start of the main API.
	if err := f.store.JournalHookDelivery(t.Context(), entries[0].ID, "the restarted process", entries[0].Occurrence, pendingHookJournalLimits); err != nil {
		t.Fatal(err)
	}
	runAPIUntil(t, f.restartedAPI(t, true), func() bool { return len(pendingEntries(t, f)) == 0 })
	if got := f.decisions(t); strings.Join(got, ",") != "unconfirmed/ok" {
		t.Fatalf("hook_decision records after replay = %v, want one", got)
	}
	rows, err := f.store.ListEvents(200)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, row := range rows {
		if row.Action == string(audit.ActionConnectorHook) && row.SessionID == session {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("connector audit rows after replay = %d, want one", count)
	}
}

func TestManagedOpenCodeAuditsItsFinalLocalRefusal(t *testing.T) {
	f := newManagedHookAuditFixtureFor(t, "opencode", nil)
	for _, tc := range []struct {
		name, reason string
		payload      map[string]interface{}
	}{
		{"non_authoritative_arguments", "later plugin argument mutations", map[string]interface{}{"arguments_authoritative": false, "mcp_identity_status": "not_mcp"}},
		{"ambiguous_mcp_identity", "ambiguous MCP server identity", map[string]interface{}{"arguments_authoritative": true, "mcp_identity_status": "ambiguous"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := agentHookRequest{
				HookEventName: "tool.execute.before", SessionID: "opencode-" + tc.name,
				ToolName: "bash", ToolArgs: []byte(`{"command":"echo ok"}`), Payload: tc.payload,
			}
			resp := f.api.handleAgentHookSynthetic(t.Context(), "opencode", req, []byte(`{"tool_name":"bash","tool_input":{"command":"echo ok"}}`))
			if resp.Action != "block" || resp.RawAction != "block" || resp.Severity != "HIGH" ||
				!strings.Contains(resp.SourceReason, tc.reason) {
				t.Fatalf("final verdict = %+v, want a complete local refusal", resp)
			}
			events, err := f.store.ListEvents(100)
			if err != nil {
				t.Fatal(err)
			}
			for _, event := range events {
				if event.Action == string(audit.ActionConnectorHookSynthetic) && event.SessionID == req.SessionID {
					if !strings.Contains(event.Details, "action=block") ||
						!strings.Contains(event.Details, "raw_action=block") ||
						!strings.Contains(event.Details, "severity=HIGH") ||
						!strings.Contains(event.Details, "mode=action") ||
						!strings.Contains(event.Details, tc.reason) {
						t.Fatalf("audit row = %q, want the final refusal fields", event.Details)
					}
					return
				}
			}
			t.Fatal("local OpenCode refusal has no audit row")
		})
	}
}

// audited returns the audited action of each session's hook call.
func (f managedHookAuditFixture) audited(t *testing.T, sessions ...string) map[string]string {
	t.Helper()
	events, err := f.store.ListEvents(1000)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string)
	// A benign per-user allow keeps only its hook_decision row (#1384): on
	// a per-user fixture (no deployment mode, or per_user) a session with no
	// connector-hook row is audited by that row, receipt calls included
	// (GAP-1172). A managed call always keeps its connector-hook row.
	perUser := f.api.scannerCfg == nil || !managed.IsManagedEnterprise(f.api.scannerCfg.DeploymentMode)
	for _, event := range events {
		if !perUser || event.Action != "hook_decision" {
			continue
		}
		for _, session := range sessions {
			if event.SessionID == session {
				if action, _ := event.Structured["defenseclaw.guardrail.effective_action"].(string); action != "" {
					got[session] = action
				}
			}
		}
	}
	connectorRow := map[string]bool{}
	for _, event := range events {
		if event.Action != string(audit.ActionConnectorHook) {
			continue
		}
		if !connectorRow[event.SessionID] {
			connectorRow[event.SessionID] = true
			delete(got, event.SessionID)
		}
		for _, session := range sessions {
			if event.SessionID != session {
				continue
			}
			for _, field := range strings.Fields(event.Details) {
				if action, ok := strings.CutPrefix(field, "action="); ok {
					got[session] = action
				}
			}
			if strings.Contains(event.Details, hookexec.ManagedGatewayNoAnswerReason) {
				got[session] += "/no_answer"
			}
			if strings.Contains(event.Details, "managed hook rejected the proposed answer") {
				got[session] += "/rejected"
			}
		}
	}
	return got
}

// decisions returns the effective action and hook result of every
// hook_decision record, sorted.
func (f managedHookAuditFixture) decisions(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, row := range readClaudeCodeReplayRows(t, f.path) {
		if row.event == "hook_decision" {
			action, _ := row.body["defenseclaw.guardrail.effective_action"].(string)
			result, _ := row.body["defenseclaw.hook.result"].(string)
			out = append(out, action+"/"+result)
		}
	}
	sort.Strings(out)
	return out
}

func managedHookBody(session, event string) string {
	if event == "UserPromptSubmit" {
		return `{"hook_event_name":"UserPromptSubmit","session_id":"` + session + `","cwd":"/tmp","prompt":"list the files"}`
	}
	return `{"hook_event_name":"PreToolUse","session_id":"` + session + `","cwd":"/tmp","tool_name":"Bash","tool_use_id":"` + session + `-tool","tool_input":{"command":"echo ok"}}`
}

// offer makes a receipt-channel PreToolUse call, checks the gateway offers
// an allow, and answers it with receipt ("" lets the hook time out).
func (f managedHookAuditFixture) offer(t *testing.T, session, receipt string) {
	t.Helper()
	// The writer stays open until the answer is read, so a gateway that
	// waits for the hook's body to end never answers: this window waits for
	// a signal, it is not a speed limit, and it stretches with the host
	// (GAP-0639: 3 s ran out in a long native Windows run).
	ctx, cancel := context.WithTimeout(t.Context(), max(30*time.Second, testenv.Scale(3*time.Second, 3*testenv.HostSlowdown())))
	defer cancel()
	reader, writer := io.Pipe()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, f.server.URL+"/api/v1/claudecode/hook", reader)
	if err != nil {
		t.Fatal(err)
	}
	body := managedHookBody(session, "PreToolUse")
	request.Header.Set(hookexec.HookDeliveryReceiptHeader, "1")
	request.Header.Set(hookexec.HookDeliveryPayloadBytesHeader, strconv.Itoa(len(body)))
	request.Header.Set("Content-Type", "application/json")
	responseCh := make(chan *http.Response, 1)
	errorCh := make(chan error, 1)
	go func() {
		response, requestErr := f.server.Client().Do(request)
		if requestErr != nil {
			errorCh <- requestErr
			return
		}
		responseCh <- response
	}()
	if _, err := io.WriteString(writer, body); err != nil {
		t.Fatal(err)
	}
	var response *http.Response
	select {
	case response = <-responseCh:
	case err := <-errorCh:
		t.Fatalf("gateway did not offer the hook a decision: %v", err)
	case <-ctx.Done():
		t.Fatal("gateway waited for the hook to finish before offering its decision")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status %d", response.StatusCode)
	}
	line, err := bufio.NewReader(response.Body).ReadString('\n')
	if err != nil || !strings.Contains(line, `"action":"allow"`) {
		t.Fatalf("proposed answer %q: %v", line, err)
	}
	if receipt != "" {
		if _, err := io.WriteString(writer, receipt); err != nil {
			t.Fatal(err)
		}
	}
	_ = writer.Close()
	_, _ = io.Copy(io.Discard, response.Body)
}

// GAP-0286: a managed hook can receive a proposed allow, then give no receipt.
// Audit and hook_decision record a known block or an unconfirmed result, never
// an allow the gateway cannot prove the hook gave to the agent.
func TestManagedHookAuditWaitsForTheAnswerActuallyGiven(t *testing.T) {
	f := newManagedHookAuditFixture(t, nil)
	legacy := func(session, event string, ctx context.Context) string {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook", strings.NewReader(managedHookBody(session, event))).WithContext(ctx)
		reply := httptest.NewRecorder()
		f.api.handleAgentHook("claudecode").ServeHTTP(reply, request)
		return reply.Body.String()
	}

	f.offer(t, "timeout", "")
	f.offer(t, "delivered", hookexec.HookDeliveryReceiptAck)
	f.offer(t, "rejected", hookexec.HookDeliveryReceiptBlock)
	gone, hangUp := context.WithCancel(t.Context())
	hangUp()
	legacy("disconnected", "PreToolUse", gone)
	// An earlier hook binary still gets the evaluated answer on the wire.
	if reply := legacy("legacy-no-receipt", "PreToolUse", t.Context()); !strings.Contains(reply, `"action":"allow"`) {
		t.Fatalf("upgrade response to earlier hook = %q, want the evaluated proposal", reply)
	}
	// A prompt has no answer deadline and sends no receipt: its evaluated
	// decision is what the agent got.
	legacy("prompt", "UserPromptSubmit", t.Context())
	f.api.scannerCfg.Guardrail.HookFailMode = "open"
	f.offer(t, "open-timeout", "")

	sessions := []string{"timeout", "delivered", "rejected", "disconnected", "legacy-no-receipt", "prompt", "open-timeout"}
	want := map[string]string{
		"timeout":           "unconfirmed/no_answer",
		"delivered":         "allow",
		"rejected":          "block/rejected",
		"disconnected":      "unconfirmed/no_answer",
		"legacy-no-receipt": "unconfirmed/no_answer",
		"prompt":            "allow",
		"open-timeout":      "unconfirmed/no_answer",
	}
	got := f.audited(t, sessions...)
	for _, session := range sessions {
		if got[session] != want[session] {
			t.Errorf("audited %s = %q, want %q", session, got[session], want[session])
		}
	}
	// Every call has its hook_decision, an unconfirmed one included: the
	// hook result stays a technical ok (schema enum ok|panic).
	wantDecisions := []string{"allow/ok", "allow/ok", "block/ok", "unconfirmed/ok", "unconfirmed/ok", "unconfirmed/ok", "unconfirmed/ok"}
	if got := f.decisions(t); strings.Join(got, ",") != strings.Join(wantDecisions, ",") {
		t.Errorf("hook_decision records = %v, want %v", got, wantDecisions)
	}
	// If the call cannot be journaled, the gateway never offers the
	// evaluated allow. A managed hook resolves the 503 closed in both fail
	// modes (only a transport outage can open), so both audit a block.
	defer refuseHookDeliveryJournal(t, f)()
	for _, mode := range []string{"closed", "open"} {
		f.api.scannerCfg.Guardrail.HookFailMode = mode
		if got := f.api.scannerCfg.EffectiveHookFailModeForConnector("claudecode"); got != mode {
			t.Fatalf("effective hook fail mode = %q, want %q", got, mode)
		}
		pendingFailureSession := "pending-write-failed-" + mode
		body := managedHookBody(pendingFailureSession, "PreToolUse")
		request := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook",
			strings.NewReader(body+hookexec.HookDeliveryReceiptAck))
		request.Header.Set(hookexec.HookDeliveryReceiptHeader, "1")
		request.Header.Set(hookexec.HookDeliveryPayloadBytesHeader, strconv.Itoa(len(body)))
		request.Header.Set("Content-Type", "application/json")
		reply := &recordFullDuplexStatusWriter{ResponseRecorder: httptest.NewRecorder()}
		f.api.handleAgentHook("claudecode").ServeHTTP(reply, request)
		if reply.finalStatus != http.StatusServiceUnavailable || strings.Contains(reply.Body.String(), `"action":"allow"`) {
			t.Fatalf("%s: offered response = status %d body %q, want no answer", mode, reply.finalStatus, reply.Body.String())
		}
		if got := f.audited(t, pendingFailureSession)[pendingFailureSession]; got != "block/no_answer" {
			t.Fatalf("%s: audited outage = %q, want block/no_answer", mode, got)
		}
	}
}

// The release marker is sent before the gateway's answer. Once that answer
// has been flushed, closing the HTTP response also cancels the request
// context; that normal close does not mean the hook failed closed.
func TestManagedHookReleasedAnswerClosedAfterDeliveryIsUnconfirmed(t *testing.T) {
	f := newManagedHookAuditFixture(t, nil)
	const session = "released-answer-taken"
	body := managedHookBody(session, "PreToolUse")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook", strings.NewReader(body+hookexec.HookDeliveryReleased)).WithContext(ctx)
	request.Header.Set(hookexec.HookDeliveryReceiptHeader, "1")
	request.Header.Set(hookexec.HookDeliveryPayloadBytesHeader, strconv.Itoa(len(body)))
	request.Header.Set("Content-Type", "application/json")
	reply := &cancelOnHookAnswerFlushWriter{ResponseRecorder: httptest.NewRecorder(), cancel: cancel}
	f.api.handleAgentHook("claudecode").ServeHTTP(reply, request)
	if !strings.Contains(reply.Body.String(), `"action":"allow"`) {
		t.Fatalf("answer sent to hook = %q, want allow", reply.Body.String())
	}
	if got := f.audited(t, session)[session]; got != "unconfirmed/no_answer" {
		t.Fatalf("audited %s = %q, want unconfirmed/no_answer", session, got)
	}
	if got := f.decisions(t); strings.Join(got, ",") != "unconfirmed/ok" {
		t.Fatalf("hook_decision records = %v, want [unconfirmed/ok]", got)
	}
}

type cancelOnHookAnswerFlushWriter struct {
	*httptest.ResponseRecorder
	cancel context.CancelFunc
}

func (w *cancelOnHookAnswerFlushWriter) EnableFullDuplex() error { return nil }
func (w *cancelOnHookAnswerFlushWriter) SetReadDeadline(time.Time) error {
	return nil
}
func (w *cancelOnHookAnswerFlushWriter) Flush() {
	w.ResponseRecorder.Flush()
	w.cancel()
}

// The real managed hook and the real gateway: an answer given in time is
// confirmed and audited as given. A late answer is blocked by the hook; the
// gateway has no receipt proving whether that proposal reached the hook, so
// it records an unconfirmed result rather than the proposed allow.
func TestManagedHookAndGatewayAuditTheAnswerTheAgentGot(t *testing.T) {
	var late atomic.Bool
	var timing lateAnswerTiming
	f := newManagedHookAuditFixture(t, func(w http.ResponseWriter) http.ResponseWriter {
		return &lateAnswerWriter{ResponseWriter: w, late: &late, timing: &timing, started: time.Now()}
	})
	run := func(session string) (int, string) {
		t.Helper()
		home := t.TempDir()
		token := "authenticated-generation-token"
		var stdout, stderr bytes.Buffer
		code := hookexec.Run(t.Context(), hookexec.Options{
			Connector:                 "claudecode",
			Event:                     "PreToolUse",
			APIAddr:                   f.server.Listener.Addr().String(),
			FailMode:                  "closed",
			ManagedEnterprise:         true,
			AuthenticatedManagedToken: &token,
			Home:                      home,
			HookDir:                   filepath.Join(home, "hooks"),
			Stdin:                     strings.NewReader(managedHookBody(session, "PreToolUse")),
			Stdout:                    &stdout,
			Stderr:                    &stderr,
			HTTPClient:                &http.Client{},
			StartedAt:                 time.Now(),
		})
		return code, stdout.String() + stderr.String()
	}
	// audited waits for the session's row (a signal, not a speed limit).
	audited := func(session string) string {
		t.Helper()
		deadline := time.Now().Add(max(10*time.Second, testenv.Scale(5*time.Second, 3*testenv.HostSlowdown())))
		for {
			if got := f.audited(t, session)[session]; got != "" || time.Now().After(deadline) {
				return got
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	if code, out := run("hook-in-time"); code != 0 || strings.Contains(out, "deny") {
		t.Fatalf("answer in time: code=%d output=%q", code, out)
	}
	if got := audited("hook-in-time"); got != "allow" {
		t.Fatalf("audited hook-in-time = %q, want allow", got)
	}
	// The late hook reports its committed block on the receipt channel. That
	// channel exists only if the gateway's 103 reached the hook within its
	// capability wait (250 ms, hookexec.hookDeliveryCapabilityWait), and the
	// gateway reads the receipt within 5 s of offering the answer, which this
	// writer holds for 4 s. A starved host can miss either window; the hook
	// then takes the answer as an ordinary one and the gateway records it
	// unconfirmed, the late-hint result TestManagedHookAndGatewayAfterALateEarlyHint
	// pins (GAP-0639: red in a 913 s native Windows run, green by name). Such
	// an attempt says nothing about the receipt path, so it is repeated; an
	// attempt that kept both windows must give the block.
	const attempts = 3
	for attempt := 1; ; attempt++ {
		session := "hook-late-" + strconv.Itoa(attempt)
		late.Store(true)
		if code, out := run(session); code == 0 && !strings.Contains(out, "deny") {
			t.Fatalf("late answer was taken: code=%d output=%q", code, out)
		}
		got := audited(session)
		if got == "block/no_answer" {
			return
		}
		hint, held := time.Duration(timing.hintAfter.Load()), time.Duration(timing.answerHeld.Load())
		starved := hint >= 100*time.Millisecond || held >= 4700*time.Millisecond
		if got != "unconfirmed/no_answer" || !starved || attempt == attempts {
			t.Fatalf("audited %s = %q, want block/no_answer (attempt %d, 103 after %v, answer held %v)", session, got, attempt, hint, held)
		}
		t.Logf("attempt %d missed the receipt window on this host (103 after %v, answer held %v): %q; again", attempt, hint, held, got)
	}
}

// GAP-0672: the first benign Hermes pre_tool_call after a gateway start
// needs the same acknowledged allow as the other managed native hooks.
func TestManagedHermesFirstBenignCallAuditsAllow(t *testing.T) {
	f := newManagedHookAuditFixtureFor(t, "hermes", nil)
	home := t.TempDir()
	token := "authenticated-generation-token"
	var stdout, stderr bytes.Buffer
	const session = "hermes-first-benign"
	code := hookexec.Run(t.Context(), hookexec.Options{
		Connector: "hermes", Event: "pre_tool_call", APIAddr: f.server.Listener.Addr().String(),
		FailMode: "closed", ManagedEnterprise: true, AuthenticatedManagedToken: &token,
		Home: home, HookDir: filepath.Join(home, "hooks"),
		Stdin:  strings.NewReader(`{"hook_event_name":"pre_tool_call","session_id":"` + session + `","tool_name":"terminal","tool_input":{"command":"echo ok"}}`),
		Stdout: &stdout, Stderr: &stderr, HTTPClient: &http.Client{}, StartedAt: time.Now(),
	})
	if code != 0 || strings.Contains(stdout.String(), `"block"`) {
		t.Fatalf("Hermes benign answer code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if got := f.audited(t, session)[session]; got == "allow" {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("Hermes first benign audit = %q, want allow", got)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A 103 the gateway sends after the hook's capability wait (a slow peer
// lookup at handler start) does not turn an answer given in time into a
// block: the hook takes it, and the audit records the unconfirmed decision,
// never a block the agent did not get.
func TestManagedHookAndGatewayAfterALateEarlyHint(t *testing.T) {
	f := newManagedHookAuditFixture(t, func(w http.ResponseWriter) http.ResponseWriter {
		return &lateHintWriter{ResponseWriter: w}
	})
	home := t.TempDir()
	token := "authenticated-generation-token"
	var stdout, stderr bytes.Buffer
	code := hookexec.Run(t.Context(), hookexec.Options{
		Connector:                 "claudecode",
		Event:                     "PreToolUse",
		APIAddr:                   f.server.Listener.Addr().String(),
		FailMode:                  "closed",
		ManagedEnterprise:         true,
		AuthenticatedManagedToken: &token,
		Home:                      home,
		HookDir:                   filepath.Join(home, "hooks"),
		Stdin:                     strings.NewReader(managedHookBody("late-hint", "PreToolUse")),
		Stdout:                    &stdout,
		Stderr:                    &stderr,
		HTTPClient:                &http.Client{},
		StartedAt:                 time.Now(),
	})
	if out := stdout.String() + stderr.String(); code != 0 || strings.Contains(out, "deny") {
		t.Fatalf("answer after a late 103 was not taken: code=%d output=%q", code, out)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := f.audited(t, "late-hint")["late-hint"]
		if got == "unconfirmed/no_answer" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("audited late-hint = %q, want unconfirmed/no_answer", got)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// lateHintWriter sends 103 after the hook's capability wait.
type lateHintWriter struct{ http.ResponseWriter }

func (w *lateHintWriter) WriteHeader(code int) {
	if code == http.StatusEarlyHints {
		time.Sleep(time.Second)
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *lateHintWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// lateAnswerWriter holds the next hook answer, once late is set, until the
// hook's answer budget (3.5 s) has run out. timing, if set, records when the
// request's 103 left the handler and how long the late answer was held.
type lateAnswerWriter struct {
	http.ResponseWriter
	late    *atomic.Bool
	timing  *lateAnswerTiming
	started time.Time
}

// lateAnswerTiming holds the last request's readings, in nanoseconds.
type lateAnswerTiming struct{ hintAfter, answerHeld atomic.Int64 }

func (w *lateAnswerWriter) WriteHeader(code int) {
	if code == http.StatusEarlyHints && w.timing != nil {
		w.timing.hintAfter.Store(int64(time.Since(w.started)))
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *lateAnswerWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(`"action"`)) && w.late.CompareAndSwap(true, false) {
		held := time.Now()
		time.Sleep(4 * time.Second)
		if w.timing != nil {
			defer func() { w.timing.answerHeld.Store(int64(time.Since(held))) }()
		}
	}
	return w.ResponseWriter.Write(p)
}

func (w *lateAnswerWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *lateAnswerWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// A call that sends no receipt keeps its evaluated decision unless it is a
// native hook's tool call (an earlier hook binary) or its caller hung up.
// The managed OpenCode plugin runs the native hook; the Amp plugin and the
// Omnigent bridge never send one.
func TestUnreceiptedManagedHookDecisions(t *testing.T) {
	cfg := &config.Config{DeploymentMode: "managed_enterprise", Enterprise: config.EnterpriseConfig{Profile: "standalone"}}
	api := &APIServer{scannerCfg: cfg}
	allow := agentHookResponse{Action: "allow"}
	for _, tc := range []struct {
		connector, event string
		hungUp           bool
		want             string
	}{
		{"opencode", "tool.execute.before", false, "unconfirmed"},
		{"amp", "tool.call", false, "allow"},
		{"omnigent", "PreToolUse", false, "allow"},
		{"claudecode", "UserPromptSubmit", false, "allow"},
		{"claudecode", "Stop", true, "allow"},
		{"codex", "PreToolUse", false, "unconfirmed"},
		{"copilot", "preToolUse", false, "unconfirmed"},
		{"opencode", "tool.execute.before", true, "unconfirmed"},
		{"claudecode", "UserPromptSubmit", true, "unconfirmed"},
	} {
		if got := api.unreceiptedHookDecision(false, tc.hungUp, tc.connector, tc.event, allow).Action; got != tc.want {
			t.Errorf("%s %s (hung up %v) = %q, want %q", tc.connector, tc.event, tc.hungUp, got, tc.want)
		}
	}
	if got := api.unreceiptedHookDecision(false, false, "codex", "PreToolUse", agentHookResponse{Action: "block", Reason: "policy"}); got.Action != "block" || got.Reason != "policy" {
		t.Errorf("policy block = %+v, want it kept", got)
	}
	secureClient := &APIServer{scannerCfg: &config.Config{DeploymentMode: "managed_enterprise", Enterprise: config.EnterpriseConfig{Profile: "secure_client"}}}
	if got := secureClient.unreceiptedHookDecision(false, true, "codex", "PreToolUse", allow).Action; got != "allow" {
		t.Errorf("Secure Client = %q, want its response contract unchanged", got)
	}
}

// A missing receipt across a downgrade or gateway restart does not prove
// the older hook blocked. In observe mode the hook may have allowed an alert.
func TestManagedHangupWithoutReceiptDoesNotClaimAnEnforcedBlock(t *testing.T) {
	cfg := &config.Config{DeploymentMode: "managed_enterprise", Enterprise: config.EnterpriseConfig{Profile: "standalone"}}
	api := &APIServer{scannerCfg: cfg}
	for _, tc := range []struct {
		name string
		resp agentHookResponse
	}{
		{"legacy_downgrade", agentHookResponse{Action: "allow", RawAction: "allow", Mode: "action", Severity: "NONE"}},
		{"observe_restart", agentHookResponse{Action: "allow", RawAction: "block", Mode: "observe", Severity: "HIGH", WouldBlock: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, got := range []agentHookResponse{
				api.unreceiptedHookDecision(false, true, "claudecode", "PreToolUse", tc.resp),
				api.deliveredHookDecision("claudecode", tc.resp, ""),
			} {
				if got.Action != hookActionUnconfirmed || got.Mode != tc.resp.Mode || got.RawAction != tc.resp.RawAction {
					t.Fatalf("audit verdict = %+v, want unconfirmed with the evaluated mode and raw action", got)
				}
			}
		})
	}
}

func TestManagedHookMissingReceiptRecordsOnlyKnownEnforcement(t *testing.T) {
	cfg := &config.Config{DeploymentMode: "managed_enterprise", Enterprise: config.EnterpriseConfig{Profile: "standalone"}}
	api := &APIServer{scannerCfg: cfg}
	allow := agentHookResponse{Action: "allow"}
	block := agentHookResponse{Action: "block", Reason: "policy"}
	for _, tc := range []struct {
		name    string
		mode    string
		offered agentHookResponse
		receipt string
		want    string
	}{
		{name: "allow without receipt", offered: allow, want: "unconfirmed"},
		{name: "policy block without receipt", offered: block, want: "block"},
		{name: "open outage cannot confirm policy block", mode: "open", offered: block, want: "unconfirmed"},
		{name: "open mode without receipt", mode: "open", offered: allow, want: "unconfirmed"},
		{name: "acknowledged allow", offered: allow, receipt: hookexec.HookDeliveryReceiptAck, want: "allow"},
		{name: "hook rejected allow", offered: allow, receipt: hookexec.HookDeliveryReceiptBlock, want: "block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg.Guardrail.HookFailMode = tc.mode
			got := api.deliveredHookDecision("codex", tc.offered, tc.receipt)
			if got.Action != tc.want {
				t.Fatalf("audited action = %q, want %q", got.Action, tc.want)
			}
			if tc.want == "unconfirmed" && (got.RawAction != tc.offered.Action || got.Reason != hookexec.ManagedGatewayNoAnswerReason) {
				t.Fatalf("unconfirmed answer = %+v, want raw %s and no-answer reason", got, tc.offered.Action)
			}
			if tc.offered.Action == "block" && tc.want == "block" && got.Reason != "policy" {
				t.Fatalf("policy block reason = %q, want policy", got.Reason)
			}
		})
	}
}

func TestCodexPendingReviewReceiptKeepsAuditAndCorrelation(t *testing.T) {
	for _, toolName := range []string{"mcp__cua_repl__js", "Bash"} {
		t.Run(toolName, func(t *testing.T) {
			installDefaultProfileConnector(t, "codex")
			store, logger := testStoreAndLogger(t)
			cfg := &config.Config{}
			cfg.Guardrail.Mode = "action"
			cfg.Guardrail.Connector = "codex"
			api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, store, logger, cfg)
			useHookRuntimeForTest(t, "codex", func() agentHookResponse {
				review := true
				return agentHookResponse{Action: "alert", RawAction: "confirm", Mode: "action", Severity: "HIGH", CodexNativeReview: &review}
			})
			toolInput := `{"code":"nodeRepl.write('hold')"}`
			if toolName == "Bash" {
				toolInput = `{"command":"echo ok"}`
			}
			body := `{"hook_event_name":"PreToolUse","session_id":"review-session","turn_id":"review-turn","tool_use_id":"review-call","tool_name":` + strconv.Quote(toolName) + `,"tool_input":` + toolInput + `,"cwd":"/tmp"}`
			req := httptest.NewRequest(http.MethodPost, "/api/v1/codex/hook",
				strings.NewReader(body+hookexec.HookDeliveryReceiptReviewPending))
			setTestCodexHookBinding(req, "PreToolUse", defaultTestCodexHookContract)
			req.Header.Set(hookexec.HookDeliveryReceiptHeader, "1")
			req.Header.Set(hookexec.HookDeliveryPayloadBytesHeader, strconv.Itoa(len(body)))
			reply := &recordFullDuplexStatusWriter{ResponseRecorder: httptest.NewRecorder()}
			api.handleAgentHook("codex").ServeHTTP(reply, req)
			line, confirmation, _ := strings.Cut(reply.Body.String(), "\n")
			if reply.finalStatus != http.StatusOK || !strings.Contains(line, `"action":"alert"`) {
				t.Fatalf("wire proposal status=%d body=%q", reply.finalStatus, line)
			}
			row := soleHookDecisionForTest(t, store)
			extra, _ := row.Structured["extra"].(map[string]any)
			key := preToolDecisionKey{caller: copilotDedupeScope(t.Context()), connector: "codex", session: "review-session", toolUse: "review-call"}
			retained := api.preToolDecided(t.Context(), key)
			if toolName == "mcp__cua_repl__js" {
				action, _ := row.Structured["action"].(string)
				if confirmation != hookexec.HookDeliveryConfirmed || action != "confirm" || row.Enforced ||
					extra["codex_native_review_pending"] != "true" || !retained || hookDecisionV8Outcome(action, "ok") != observability.OutcomePartial {
					t.Fatalf("confirmation=%q audit=%+v retained=%v, want pending and correlated", confirmation, row, retained)
				}
			} else if len(confirmation) != 0 || row.Structured["action"] != hookActionUnconfirmed || row.Enforced ||
				extra["codex_native_review_pending"] != nil || retained {
				t.Fatalf("confirmation=%q audit=%+v, want unconfirmed for a different tool", confirmation, row)
			}
		})
	}
}

func TestCodexPendingReviewReceiptRejectsOtherScopes(t *testing.T) {
	req := agentHookRequest{ConnectorName: "codex", HookEventName: "PreToolUse", ToolName: "mcp__cua_repl__js",
		SessionID: "s", TurnID: "t", ToolInvocationID: "c",
		CorrelationOrigins: map[connector.CorrelationTarget]connector.CorrelationOrigin{connector.CorrelationTargetTool: connector.CorrelationOriginReported}}
	review := true
	proposal := agentHookResponse{Action: "alert", Mode: "action", CodexNativeReview: &review}
	perUser := &APIServer{scannerCfg: &config.Config{}}
	if !perUser.acceptsCodexPendingReviewReceipt(t.Context(), req, proposal) {
		t.Fatal("an exact per-user Codex review must accept the pending receipt")
	}
	if audited := perUser.deliveredHookDecision("codex", proposal, hookexec.HookDeliveryReceiptReviewPending); !audited.SuppressNotification {
		t.Fatal("a pending local review must leave notification to the review window")
	}
	managed := &APIServer{scannerCfg: &config.Config{DeploymentMode: "managed_enterprise", Enterprise: config.EnterpriseConfig{Profile: "standalone"}}}
	sandbox := sandboxauth.WithRequest(t.Context(), sandboxauth.Binding{ID: "sandbox-binding", Connector: "codex"}, nil)
	if managed.acceptsCodexPendingReviewReceipt(t.Context(), req, proposal) || perUser.acceptsCodexPendingReviewReceipt(sandbox, req, proposal) {
		t.Fatal("enterprise and sandbox hooks must not acknowledge pending local reviews")
	}
	for _, mutate := range []func(*agentHookRequest, *agentHookResponse){
		func(req *agentHookRequest, _ *agentHookResponse) { req.ConnectorName = "claudecode" },
		func(req *agentHookRequest, _ *agentHookResponse) { req.HookEventName = "PostToolUse" },
		func(req *agentHookRequest, _ *agentHookResponse) { req.ToolInvocationID = "" },
		func(_ *agentHookRequest, proposal *agentHookResponse) { proposal.Action = "block" },
		func(_ *agentHookRequest, proposal *agentHookResponse) { proposal.Mode = "observe" },
		func(_ *agentHookRequest, proposal *agentHookResponse) { proposal.CodexNativeReview = nil },
	} {
		invalidReq, invalidProposal := req, proposal
		mutate(&invalidReq, &invalidProposal)
		if perUser.acceptsCodexPendingReviewReceipt(t.Context(), invalidReq, invalidProposal) {
			t.Fatalf("accepted pending review for request=%+v proposal=%+v", invalidReq, invalidProposal)
		}
	}
}

// A managed shell hook post (GAP-2614: the Linux and macOS Antigravity bridge)
// sends no receipt because it has no answer watchdog: the agent got the
// answer the gateway sent. Its verdict keeps the evaluated decision; a caller
// that hung up first and a native hook without a receipt stay unconfirmed.
func TestUnreceiptedShellBridgeKeepsTheAnswerTheGatewaySent(t *testing.T) {
	cfg := &config.Config{DeploymentMode: "managed_enterprise", Enterprise: config.EnterpriseConfig{Profile: "standalone"}}
	cfg.Guardrail.HookFailMode = "closed"
	api := &APIServer{scannerCfg: cfg}
	allow := agentHookResponse{Action: "allow", RawAction: "allow", Mode: "observe"}
	observed := agentHookResponse{Action: "allow", RawAction: "block", Mode: "observe", WouldBlock: true, Reason: "matched: marker"}
	if got := api.unreceiptedHookDecision(true, false, "antigravity", "PreToolUse", allow); got.Action != "allow" || got.Reason == hookexec.ManagedGatewayNoAnswerReason {
		t.Errorf("shell bridge allow = %+v, want allow", got)
	}
	if got := api.unreceiptedHookDecision(true, false, "antigravity", "PreToolUse", observed); got.Action != "allow" || got.RawAction != "block" || !got.WouldBlock || got.Reason != "matched: marker" {
		t.Errorf("shell bridge observe marker = %+v, want allow raw_action=block would_block", got)
	}
	if got := api.unreceiptedHookDecision(true, false, "copilot", "preToolUse", allow); got.Action != "allow" {
		t.Errorf("copilot shell bridge allow = %+v, want allow", got)
	}
	if got := api.unreceiptedHookDecision(true, true, "antigravity", "PreToolUse", allow); got.Action != hookActionUnconfirmed {
		t.Errorf("shell bridge caller hung up = %+v, want unconfirmed", got)
	}
	if got := api.unreceiptedHookDecision(false, false, "antigravity", "PreToolUse", allow); got.Action != hookActionUnconfirmed {
		t.Errorf("native hook without a receipt = %+v, want unconfirmed", got)
	}
	if got := api.unreceiptedHookDecision(true, false, "antigravity", "PreToolUse", agentHookResponse{Action: "block", Reason: "policy"}); got.Action != "block" || got.Reason != "policy" {
		t.Errorf("shell bridge policy block = %+v, want it kept", got)
	}
}
