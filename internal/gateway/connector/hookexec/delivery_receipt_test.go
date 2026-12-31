// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The managed OpenCode plugin runs this hook, so its tool calls send the
// receipt too (GAP-0286).
func TestManagedHookAcknowledgesItsCommittedAnswerOnTheSameRequest(t *testing.T) {
	for _, connector := range []string{"claudecode", "codex", "hermes", "opencode"} {
		if !DeliveryReceiptEvent(connector, managedToolEvent(connector)) {
			t.Errorf("DeliveryReceiptEvent(%s) = false, want the receipt the hook sends", connector)
		}
		for _, busyFirst := range []bool{false, true} {
			t.Run(connector+"/busy="+strconv.FormatBool(busyFirst), func(t *testing.T) {
				received := make(chan string, 1)
				var attempts atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if busyFirst && attempts.Add(1) == 1 {
						_, _ = io.Copy(io.Discard, r.Body)
						w.Header().Set("Retry-After", "1")
						w.WriteHeader(http.StatusTooManyRequests)
						return
					}
					if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
						received <- err.Error()
						return
					}
					w.Header().Set("Connection", "close")
					w.WriteHeader(http.StatusEarlyHints)
					length, _ := strconv.Atoi(r.Header.Get(HookDeliveryPayloadBytesHeader))
					payload := make([]byte, length)
					if _, err := io.ReadFull(r.Body, payload); err != nil {
						received <- err.Error()
						return
					}
					w.Header().Set(HookDeliveryRequiredHeader, "1")
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, "{\"action\":\"allow\"}\n")
					_ = http.NewResponseController(w).Flush()
					ack := make([]byte, len(HookDeliveryReceiptAck))
					_, err := io.ReadFull(r.Body, ack)
					if err != nil {
						received <- err.Error()
						return
					}
					_, _ = io.WriteString(w, HookDeliveryConfirmed)
					_ = http.NewResponseController(w).Flush()
					received <- string(ack)
				}))
				defer server.Close()
				result, _ := runAgainstGateway(t, connector, server.Listener.Addr().String(), managedToolCall(connector))
				if blocked(result) || strings.Contains(result.stdout+result.stderr, managedGatewayNoAnswerReason) {
					t.Fatalf("managed answer code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
				}
				if got := <-received; got != HookDeliveryReceiptAck {
					t.Fatalf("delivery receipt = %q, want %q (code=%d stdout=%q stderr=%q)", got, HookDeliveryReceiptAck, result.code, result.stdout, result.stderr)
				}
			})
		}
	}
}

func TestCodexReviewAcknowledgesPendingBeforeAnyAgentAnswer(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("native review is a macOS hook")
	}
	received := make(chan string, 1)
	transport := foreignSessionRoundTrip(func(req *http.Request) (*http.Response, error) {
		trace := httptrace.ContextClientTrace(req.Context())
		if err := trace.Got1xxResponse(http.StatusEarlyHints, nil); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(req.Body, make([]byte, len(codexNativeReviewCall))); err != nil {
			return nil, err
		}
		reader, writer := io.Pipe()
		go func() {
			defer writer.Close()
			defer req.Body.Close()
			if _, err := io.WriteString(writer, `{"action":"alert","codex_native_review":true}`+"\n"); err != nil {
				return
			}
			receipt, err := io.ReadAll(req.Body)
			if err != nil {
				received <- err.Error()
				return
			}
			received <- string(receipt)
			_, _ = io.WriteString(writer, HookDeliveryConfirmed)
		}()
		header := make(http.Header)
		header.Set(HookDeliveryRequiredHeader, "1")
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: reader}, nil
	})
	gate := &codexReviewGate{}
	t.Cleanup(func() { gate.turn.close() })
	result := run(t, "codex", nil, func(opts *Options) {
		opts.HTTPClient = &http.Client{Transport: transport}
		opts.Stdin = strings.NewReader(codexNativeReviewCall)
		opts.codexReview = gate
	})
	if result.code != 0 || result.stdout != "" || !gate.pending {
		t.Fatalf("result=%+v pending=%v, want the gateway phase to hold the agent answer", result, gate.pending)
	}
	select {
	case receipt := <-received:
		if receipt != HookDeliveryReceiptReviewPending {
			t.Fatalf("receipt=%q, want %q", receipt, HookDeliveryReceiptReviewPending)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("gateway did not receive the pending review receipt")
	}
}

// The hook has received a complete gateway answer and committed an explicit
// allow to the agent. A slow return from its output writer must not let the
// answer timer cancel the HTTP request before the receipt reaches the gateway.
func TestManagedHookReceiptSurvivesAnswerDeadlineAfterAllowIsWritten(t *testing.T) {
	const budget = 1500 * time.Millisecond
	shortAnswerBudget(t, budget)
	// The answer window ends before the full process cap. The receipt may
	// finish after the answer window when the agent has accepted the verdict.
	managedAnswerDeadlineCap = 3 * time.Second
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controller := http.NewResponseController(w)
		if err := controller.EnableFullDuplex(); err != nil {
			received <- err.Error()
			return
		}
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusEarlyHints)
		length, _ := strconv.Atoi(r.Header.Get(HookDeliveryPayloadBytesHeader))
		if _, err := io.ReadFull(r.Body, make([]byte, length)); err != nil {
			received <- err.Error()
			return
		}
		w.Header().Set(HookDeliveryRequiredHeader, "1")
		_, _ = io.WriteString(w, `{"action":"allow","codex_output":{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}}`+"\n")
		if err := controller.Flush(); err != nil {
			received <- err.Error()
			return
		}
		ack := make([]byte, len(HookDeliveryReceiptAck))
		_, err := io.ReadFull(r.Body, ack)
		if err != nil {
			received <- err.Error()
			return
		}
		received <- string(ack)
		_, _ = io.WriteString(w, HookDeliveryConfirmed)
		_ = controller.Flush()
	}))
	defer server.Close()

	output := &pauseAfterExplicitAllow{wrote: make(chan struct{}), resume: make(chan struct{})}
	defer output.unblock()
	home := t.TempDir()
	token := "authenticated-generation-token"
	var stderr bytes.Buffer
	started := time.Now()
	ctx := t.Context()
	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, Options{
			Connector:                 "codex",
			Event:                     "PreToolUse",
			HookContractID:            "codex-hooks-v4",
			APIAddr:                   server.Listener.Addr().String(),
			FailMode:                  "closed",
			ManagedEnterprise:         true,
			AuthenticatedManagedToken: &token,
			Home:                      home,
			HookDir:                   filepath.Join(home, "hooks"),
			Stdin:                     strings.NewReader(`{"hook_event_name":"PreToolUse"}`),
			Stdout:                    output,
			Stderr:                    &stderr,
			HTTPClient:                &http.Client{},
			StartedAt:                 started,
		})
	}()
	select {
	case <-output.wrote:
	case <-time.After(budget):
		t.Fatal("the hook did not write the gateway's allow before its answer deadline")
	}
	time.Sleep(max(0, time.Until(started.Add(budget))+100*time.Millisecond))
	output.unblock()
	select {
	case code := <-done:
		if code != 0 || !strings.Contains(output.String(), `"permissionDecision":"allow"`) {
			t.Fatalf("agent answer code=%d stdout=%q stderr=%q, want explicit allow", code, output.String(), stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the hook did not finish its receipt")
	}
	select {
	case got := <-received:
		if got != HookDeliveryReceiptAck {
			t.Fatalf("gateway receipt = %q, want %q after the agent accepted allow", got, HookDeliveryReceiptAck)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the gateway did not receive the hook's receipt")
	}
}

type pauseAfterExplicitAllow struct {
	bytes.Buffer
	wrote  chan struct{}
	resume chan struct{}
	once   sync.Once
}

func (w *pauseAfterExplicitAllow) Write(p []byte) (int, error) {
	n, err := w.Buffer.Write(p)
	if bytes.Contains(p, []byte(`"permissionDecision":"allow"`)) {
		w.once.Do(func() { close(w.wrote) })
		<-w.resume
	}
	return n, err
}

func (w *pauseAfterExplicitAllow) unblock() {
	select {
	case <-w.resume:
	default:
		close(w.resume)
	}
}

// A gateway that receives the receipt but never finishes the HTTP response
// cannot hold the agent's hook beyond its process deadline.
func TestManagedHookReceiptWaitHasItsOwnDeadline(t *testing.T) {
	shortAnswerBudget(t, 500*time.Millisecond)
	release := make(chan struct{})
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controller := http.NewResponseController(w)
		if err := controller.EnableFullDuplex(); err != nil {
			received <- err.Error()
			return
		}
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusEarlyHints)
		length, _ := strconv.Atoi(r.Header.Get(HookDeliveryPayloadBytesHeader))
		if _, err := io.ReadFull(r.Body, make([]byte, length)); err != nil {
			received <- err.Error()
			return
		}
		w.Header().Set(HookDeliveryRequiredHeader, "1")
		_, _ = io.WriteString(w, `{"action":"allow","codex_output":{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}}`+"\n")
		if err := controller.Flush(); err != nil {
			received <- err.Error()
			return
		}
		ack := make([]byte, len(HookDeliveryReceiptAck))
		_, err := io.ReadFull(r.Body, ack)
		if err != nil {
			received <- err.Error()
			return
		}
		received <- string(ack)
		<-release
	}))
	defer server.Close()
	defer close(release)
	result, elapsed := runAgainstGateway(t, "codex", server.Listener.Addr().String(), managedCodex)
	if result.code != 0 || !strings.Contains(result.stdout, `"permissionDecision":"allow"`) {
		t.Fatalf("agent answer code=%d stdout=%q stderr=%q, want allow", result.code, result.stdout, result.stderr)
	}
	select {
	case got := <-received:
		if got != HookDeliveryReceiptAck {
			t.Fatalf("gateway receipt = %q, want %q", got, HookDeliveryReceiptAck)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("gateway did not receive the hook receipt")
	}
	if elapsed > managedAnswerDeadlineCap+250*time.Millisecond {
		t.Fatalf("hook waited %s for a missing receipt confirmation, want the %s process deadline", elapsed, managedAnswerDeadlineCap)
	}
}

func TestManagedHookProcessCapIncludesReceiptWait(t *testing.T) {
	const cap = 1500 * time.Millisecond
	shortAnswerBudget(t, cap)
	release := make(chan struct{})
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controller := http.NewResponseController(w)
		if err := controller.EnableFullDuplex(); err != nil {
			received <- err.Error()
			return
		}
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusEarlyHints)
		length, _ := strconv.Atoi(r.Header.Get(HookDeliveryPayloadBytesHeader))
		if _, err := io.ReadFull(r.Body, make([]byte, length)); err != nil {
			received <- err.Error()
			return
		}
		// The hook has already spent part of its process budget locally.
		time.Sleep(550 * time.Millisecond)
		w.Header().Set(HookDeliveryRequiredHeader, "1")
		_, _ = io.WriteString(w, `{"action":"allow","codex_output":{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}}`+"\n")
		if err := controller.Flush(); err != nil {
			received <- err.Error()
			return
		}
		ack := make([]byte, len(HookDeliveryReceiptAck))
		if _, err := io.ReadFull(r.Body, ack); err != nil {
			received <- err.Error()
			return
		}
		received <- string(ack)
		<-release
	}))
	defer server.Close()
	defer close(release)
	started := time.Now().Add(-500 * time.Millisecond)
	result, elapsed := runAgainstGateway(t, "codex", server.Listener.Addr().String(), func(opts *Options) {
		managedCodex(opts)
		opts.StartedAt = started
	})
	if result.code != 0 || !strings.Contains(result.stdout, `"permissionDecision":"allow"`) {
		t.Fatalf("agent answer code=%d stdout=%q stderr=%q, want allow", result.code, result.stdout, result.stderr)
	}
	if got := <-received; got != HookDeliveryReceiptAck {
		t.Fatalf("gateway receipt = %q, want %q", got, HookDeliveryReceiptAck)
	}
	if total := time.Since(started); total > cap+200*time.Millisecond {
		t.Fatalf("hook process took %s including receipt, want at most %s; measured call %s", total, cap+200*time.Millisecond, elapsed)
	}
}

func TestManagedHookFallsBackToAnOlderGatewayDuringUpgrade(t *testing.T) {
	bodySeen := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			bodySeen <- err.Error()
			return
		}
		bodySeen <- string(body)
		_, _ = io.WriteString(w, `{"action":"allow"}`)
	}))
	defer server.Close()
	result, _ := runAgainstGateway(t, "codex", server.Listener.Addr().String(), managedCodex)
	if result.code != 0 || strings.Contains(result.stdout+result.stderr, managedGatewayNoAnswerReason) {
		t.Fatalf("older gateway answer code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
	}
	if body := <-bodySeen; !json.Valid([]byte(body)) || strings.Contains(body, "ack") {
		t.Fatalf("older gateway received %q, want only the original hook JSON", body)
	}
}

// A gateway that advertised the receipt, then gave no answer, does not hold
// the hook past its answer budget: the request body ends with the request,
// so the transport's failed round trip does not wait for it forever.
func TestManagedHookEndsAnAdvertisedReceiptRequestAtItsDeadline(t *testing.T) {
	shortAnswerBudget(t, 300*time.Millisecond)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
			return
		}
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusEarlyHints)
		length, _ := strconv.Atoi(r.Header.Get(HookDeliveryPayloadBytesHeader))
		_, _ = io.ReadFull(r.Body, make([]byte, length))
		<-release
	}))
	defer server.Close()
	defer close(release)
	done := make(chan runResult, 1)
	go func() {
		result, _ := runAgainstGateway(t, "codex", server.Listener.Addr().String(), managedCodex)
		done <- result
	}()
	select {
	case result := <-done:
		if !blocked(result) || !strings.Contains(result.stdout+result.stderr, managedGatewayNoAnswerReason) {
			t.Fatalf("unanswered call code=%d stdout=%q stderr=%q, want the closed no-answer block", result.code, result.stdout, result.stderr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the hook waited past its answer budget for a gateway that advertised the receipt")
	}
}

func managedToolEvent(connector string) string {
	switch connector {
	case "hermes":
		return "pre_tool_call"
	case "opencode":
		return "tool.execute.before"
	default:
		return "PreToolUse"
	}
}

func managedToolCall(connector string) func(*Options) {
	return func(opts *Options) {
		managedCodex(opts)
		opts.Event = managedToolEvent(connector)
		switch connector {
		case "opencode":
			opts.Stdin = strings.NewReader(`{"hook_event_name":"tool.execute.before","tool_name":"bash","tool_input":{"command":"ls"}}`)
		case "hermes":
			opts.Stdin = strings.NewReader(`{"hook_event_name":"pre_tool_call","tool_name":"terminal","tool_input":{"command":"echo ok"}}`)
		}
	}
}

// A 103 that comes after the capability wait (a slow peer lookup, a loaded
// host, a retry just after a restart) does not block a call the gateway
// answered in time: the body ended with the released marker, which the
// gateway reads in place of a receipt, and the hook takes the answer.
func TestManagedHookTakesTheAnswerAfterALateEarlyHint(t *testing.T) {
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * hookDeliveryCapabilityWait)
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
			received <- err.Error()
			return
		}
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusEarlyHints)
		length, _ := strconv.Atoi(r.Header.Get(HookDeliveryPayloadBytesHeader))
		if _, err := io.ReadFull(r.Body, make([]byte, length)); err != nil {
			received <- err.Error()
			return
		}
		w.Header().Set(HookDeliveryRequiredHeader, "1")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{\"action\":\"allow\"}\n")
		_ = http.NewResponseController(w).Flush()
		line := make([]byte, len(HookDeliveryReleased))
		_, err := io.ReadFull(r.Body, line)
		if err != nil {
			received <- err.Error()
			return
		}
		received <- string(line)
	}))
	defer server.Close()
	result, _ := runAgainstGateway(t, "codex", server.Listener.Addr().String(), managedCodex)
	if blocked(result) {
		t.Fatalf("answer after a late 103 was blocked: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
	}
	if got := <-received; got != HookDeliveryReleased {
		t.Fatalf("gateway read %q after its answer, want the released marker", got)
	}
}

func gatewayStartingFor(t *testing.T, starting func() bool) {
	t.Helper()
	previous := hookDeliveryGatewayStarting
	hookDeliveryGatewayStarting = func(Options) func(context.Context) bool {
		return func(context.Context) bool { return starting() }
	}
	t.Cleanup(func() { hookDeliveryGatewayStarting = previous })
}

// GAP-0683: the first call after a stop starts the managed gateway by
// socket activation. The gateway advertises the receipt only once it serves,
// after the capability wait. The hook keeps its request open while the unit
// is starting, so it acknowledges the answer and the allowed call is not
// audited unconfirmed.
func TestManagedHookKeepsItsReceiptForASocketActivatedGateway(t *testing.T) {
	var serving atomic.Bool
	gatewayStartingFor(t, func() bool { return !serving.Load() })
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * hookDeliveryCapabilityWait)
		serving.Store(true)
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
			received <- err.Error()
			return
		}
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusEarlyHints)
		length, _ := strconv.Atoi(r.Header.Get(HookDeliveryPayloadBytesHeader))
		if _, err := io.ReadFull(r.Body, make([]byte, length)); err != nil {
			received <- err.Error()
			return
		}
		w.Header().Set(HookDeliveryRequiredHeader, "1")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{\"action\":\"allow\"}\n")
		_ = http.NewResponseController(w).Flush()
		line := make([]byte, len(HookDeliveryReceiptAck))
		if _, err := io.ReadFull(r.Body, line); err != nil {
			received <- err.Error()
			return
		}
		_, _ = io.WriteString(w, HookDeliveryConfirmed)
		_ = http.NewResponseController(w).Flush()
		received <- string(line)
	}))
	defer server.Close()
	result, _ := runAgainstGateway(t, "claudecode", server.Listener.Addr().String(), managedToolCall("claudecode"))
	if blocked(result) {
		t.Fatalf("socket-activated answer was blocked: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
	}
	if got := <-received; got != HookDeliveryReceiptAck {
		t.Fatalf("gateway read %q after its answer, want the receipt %q", got, HookDeliveryReceiptAck)
	}
}

// An earlier gateway that never sends a 103 (a package upgrade in flight)
// and is still starting gets the released marker once its unit runs, and the
// hook takes its ordinary answer.
func TestManagedHookReleasesAnEarlierGatewayOnceItsUnitRuns(t *testing.T) {
	startedAt := time.Now()
	gatewayStartingFor(t, func() bool { return time.Since(startedAt) < 3*hookDeliveryCapabilityWait })
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			received <- err.Error()
			return
		}
		received <- string(body[len(body)-len(HookDeliveryReleased):])
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{\"action\":\"allow\"}\n")
	}))
	defer server.Close()
	result, _ := runAgainstGateway(t, "claudecode", server.Listener.Addr().String(), managedToolCall("claudecode"))
	if blocked(result) {
		t.Fatalf("earlier gateway answer was blocked: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
	}
	if got := <-received; got != HookDeliveryReleased {
		t.Fatalf("earlier gateway read body tail %q, want the released marker", got)
	}
	if waited := time.Since(startedAt); waited < 3*hookDeliveryCapabilityWait {
		t.Fatalf("hook released after %s, before the unit ran", waited)
	}
}

func TestGatewayServiceNotServingStates(t *testing.T) {
	for state, want := range map[string]bool{"inactive": false, "deactivating": false, "activating": true, "active": false, "failed": false, "reloading": false} {
		if got := gatewayServiceNotServing(gatewayServiceState{Active: state}); got != want {
			t.Errorf("gatewayServiceNotServing(%q) = %v, want %v", state, got, want)
		}
	}
}

// RV-ha10-0683: during an rpm upgrade from 1.0.2/1.0.3 the new hook runs
// while the old gateway still serves; %posttrans then stops it. A benign
// call that old gateway accepted (it sends no 103 and reads the body to the
// end) reaches the capability wait while the unit is deactivating. The hook
// releases its body at the capability wait, so the draining handler answers
// and the call is allowed, instead of holding the body until the answer
// budget blocks it.
func TestManagedHookReleasesAnOldGatewayThatIsStoppingUnderTheCall(t *testing.T) {
	var handlerDone atomic.Bool
	// The unit drains the old process (deactivating, stop-sigterm) until its
	// handler returns; the hook classifies that state as the probe would.
	gatewayStartingFor(t, func() bool {
		state := gatewayServiceState{Active: "inactive", Sub: "dead"}
		if !handlerDone.Load() {
			state = gatewayServiceState{Active: "deactivating", Sub: "stop-sigterm"}
		}
		return gatewayServiceNotServing(state)
	})
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer handlerDone.Store(true)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			received <- err.Error()
			return
		}
		received <- string(body[len(body)-len(HookDeliveryReleased):])
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{\"action\":\"allow\"}\n")
	}))
	defer server.Close()
	result, elapsed := runAgainstGateway(t, "claudecode", server.Listener.Addr().String(), managedToolCall("claudecode"))
	if blocked(result) {
		t.Fatalf("old gateway stopping under an accepted benign call: blocked after %s: code=%d stdout=%q stderr=%q", elapsed, result.code, result.stdout, result.stderr)
	}
	if got := <-received; got != HookDeliveryReleased {
		t.Fatalf("old gateway read body tail %q, want the released marker", got)
	}
	if elapsed > 4*hookDeliveryCapabilityWait {
		t.Fatalf("hook released the old gateway after %s, want about the capability wait", elapsed)
	}
}

// RV-ha10-0683, live ha11: the old gateway that accepted the call exits
// within the capability wait (a restart: it stopped in under 200 ms) and the
// unit is starting again when the hook asks. The connection is gone, so the
// hook does not hold it for the start: the call is sent again to the gateway
// that starts, and it is allowed.
func TestManagedHookSendsAgainWhenTheGatewayThatAcceptedTheCallExitsDuringAStart(t *testing.T) {
	startedAt := time.Now()
	gatewayStartingFor(t, func() bool { return time.Since(startedAt) < 1200*time.Millisecond })
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			time.Sleep(150 * time.Millisecond)
			conn, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{\"action\":\"allow\"}\n")
	}))
	defer server.Close()
	result, elapsed := runAgainstGateway(t, "claudecode", server.Listener.Addr().String(), managedToolCall("claudecode"))
	if blocked(result) {
		t.Fatalf("call whose gateway exited during a restart was blocked after %s (requests %d): code=%d stdout=%q stderr=%q", elapsed, requests.Load(), result.code, result.stdout, result.stderr)
	}
}

// A stalled receipt write must not keep the hook alive after its receipt
// timeout. Closing the transport releases the pipe writer before taking mu.
func TestGAP0271ReceiptTimeoutUnblocksPendingWrite(t *testing.T) {
	reader, writer := io.Pipe()
	defer reader.Close()
	delivery := &hookDeliveryRequest{writer: writer}
	written := make(chan struct{})
	go func() {
		_ = delivery.acknowledge(HookDeliveryReceiptAck)
		close(written)
	}()
	for start := time.Now(); ; {
		if !delivery.mu.TryLock() {
			break
		}
		delivery.mu.Unlock()
		if time.Since(start) > time.Second {
			t.Fatal("receipt writer did not start")
		}
		time.Sleep(time.Millisecond)
	}
	closed := make(chan struct{})
	go func() { delivery.close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(200 * time.Millisecond):
		_ = reader.Close()
		t.Fatal("receipt close waited for its blocked writer")
	}
	select {
	case <-written:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("receipt writer did not stop after close")
	}
}
