// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"os"
	osuser "os/user"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// --- consolidated from answer_render_record_gap2418_test.go ---

// rel-1-0-10 GAP-2418: a managed call the gateway answers in time writes no
// durable decision record. The watchdog renders its fallback answers ahead
// of the deadline (renderNoAnswer, and the incomplete-response answer once
// the gateway's 2xx status is in); those renders wrote a Warning event each,
// four per allowed call on managed Windows, all reading decision=block.
func TestGAP2418AnsweredManagedCallWritesNoDurableRecord(t *testing.T) {
	shortAnswerBudget(t, time.Minute)
	records := captureManagedHookDecisions(t)
	for _, body := range []string{`{"action":"allow"}`, `{"action":"block","reason":"policy rule"}`} {
		*records = nil
		answer := &firstWriteRecorder{}
		exited := make(chan int, 1)
		var watchdog *AnswerWatchdog
		result := run(t, "claudecode", &stubRT{status: http.StatusOK, body: body}, func(opts *Options) {
			managedCodex(opts)
			started := time.Now()
			watchdog = ArmAnswerWatchdog(Options{
				Connector: "claudecode", ManagedEnterprise: true, StartedAt: started,
				Stdout: answer, Stderr: answer, Exit: func(code int) { exited <- code },
			}, []byte(preToolUsePayload))
			if watchdog == nil {
				t.Fatal("no watchdog for a managed PreToolUse call")
			}
			opts.StartedAt = started
			opts.Stdin = strings.NewReader(preToolUsePayload)
			opts.AnswerWatchdog = watchdog
		})
		select {
		case code := <-exited:
			t.Fatalf("%s: the watchdog ended the process (%d) after the call was answered", body, code)
		default:
		}
		if strings.Contains(body, "block") != (result.code == blockExit) {
			t.Fatalf("%s: code %d does not carry the gateway's decision", body, result.code)
		}
		if len(*records) != 0 {
			t.Fatalf("%s: an answered call wrote durable records %+v, want none", body, *records)
		}
	}
}

// The render-only copy keeps the record for the answer the watchdog really
// gives: its logFailure writes exactly one.
func TestGAP2418WatchdogAnswerStillWritesOneRecord(t *testing.T) {
	records := captureManagedHookDecisions(t)
	opts := withDefaults(Options{Connector: "claudecode", Event: "PreToolUse", ManagedEnterprise: true, FailMode: "closed"})
	sp, ok := specFor("claudecode")
	if !ok {
		t.Fatal("no claudecode spec")
	}
	answer := renderNoAnswer(opts, sp, "closed")
	if len(*records) != 0 {
		t.Fatalf("rendering the fallback wrote %+v, want nothing", *records)
	}
	if answer.logFailure == nil {
		t.Fatal("the rendered answer has no logFailure")
	}
	answer.logFailure()
	if len(*records) != 1 {
		t.Fatalf("the watchdog's answer wrote %+v, want one record", *records)
	}
	requireOneManagedRecord(t, *records, (*records)[0].marker, `decision="block"`)
}

// --- consolidated from copilot_fail_closed_gap2131_test.go ---

const gap2131Prompt = `{"modifiedTransformedPrompt":"DefenseClaw blocked the current user message. Do not answer it or call tools for it. Reply only: `

// GAP-2131: on a gateway outage the native hook answers a Copilot CLI prompt
// (userPromptTransformed) as it answers a Copilot tool call: where the tool
// call is denied (per-user fail mode closed, strict availability, a
// standalone managed hook) the prompt is replaced with DefenseClaw's notice;
// where the tool call runs (per-user fail mode open, the OSS default) the
// prompt passes. Claude Code, Codex, Cursor and Kiro block a prompt in the
// same cases. Before the fix the prompt passed on every profile.
func TestGAP2131CopilotPromptOnAnOutageFollowsTheToolCall(t *testing.T) {
	profiles := map[string]func(*Options){
		"per-user":   func(*Options) {},
		"strict":     func(o *Options) { o.StrictAvailability = true },
		"standalone": func(o *Options) { o.ManagedEnterprise = true },
	}
	for name, profile := range profiles {
		for _, mode := range []string{"open", "closed"} {
			outcome := func(event, stdin string) runResult {
				return run(t, "copilot", &stubRT{err: errors.New("dial tcp: connection refused")}, func(o *Options) {
					profile(o)
					o.Event, o.FailMode, o.Stdin = event, mode, strings.NewReader(stdin)
				})
			}
			tool := outcome("preToolUse", `{"toolName":"bash","toolArgs":"{}"}`)
			prompt := outcome("userPromptTransformed", `{"prompt":"hi","transformedPrompt":"hi"}`)
			denied := strings.Contains(tool.stdout, `"permissionDecision":"deny"`)
			replaced := strings.HasPrefix(strings.TrimSpace(prompt.stdout), gap2131Prompt)
			if prompt.code != 0 || replaced != denied {
				t.Errorf("%s %s: prompt code=%d stdout=%q, tool denied=%t; want the prompt replaced exactly when the tool call is denied",
					name, mode, prompt.code, prompt.stdout, denied)
			}
			if replaced && !strings.Contains(prompt.stdout, "DefenseClaw ") {
				t.Errorf("%s %s: replacement %q names no reason", name, mode, prompt.stdout)
			}
			if want := name != "per-user" || mode == "closed"; denied != want {
				t.Errorf("%s %s: tool call denied=%t, want %t (the outage rule)", name, mode, denied, want)
			}
		}
	}
	// The per-user wording is the prompt's, not the tool call's.
	r := run(t, "copilot", &stubRT{err: errors.New("dial tcp: connection refused")}, func(o *Options) {
		o.Event, o.FailMode, o.Stdin = "userPromptTransformed", "closed", strings.NewReader(`{"prompt":"hi"}`)
	})
	if !strings.Contains(r.stdout, "DefenseClaw blocked this prompt") || strings.Contains(r.stdout, "this tool call") {
		t.Errorf("per-user closed replacement %q, want it worded for a prompt", r.stdout)
	}
	// Other Copilot prompt events cannot be stopped and stay silent.
	r = run(t, "copilot", &stubRT{err: errors.New("dial tcp: connection refused")}, func(o *Options) {
		o.Event, o.FailMode, o.Stdin = "userPromptSubmitted", "closed", strings.NewReader(`{"prompt":"hi"}`)
	})
	if strings.TrimSpace(r.stdout) != "" {
		t.Errorf("userPromptSubmitted outage stdout %q, want nothing", r.stdout)
	}
}

// GAP-2131: a gateway answer the native hook cannot use, on a Copilot CLI
// prompt, in fail mode closed: the prompt is replaced too.
func TestGAP2131CopilotPromptOnAnUnusableAnswerFailsClosed(t *testing.T) {
	for name, profile := range map[string]func(*Options){"per-user": func(*Options) {}, "standalone": func(o *Options) { o.ManagedEnterprise = true }} {
		r := run(t, "copilot", &stubRT{status: 500, body: "boom"}, func(o *Options) {
			profile(o)
			o.Event, o.FailMode, o.Stdin = "userPromptTransformed", "closed", strings.NewReader(`{"prompt":"hi"}`)
		})
		if r.code != 0 || !strings.HasPrefix(strings.TrimSpace(r.stdout), gap2131Prompt) {
			t.Errorf("%s HTTP 500: code=%d stdout=%q stderr=%q, want the prompt replaced", name, r.code, r.stdout, r.stderr)
		}
	}
}

// GAP-2130 (native hook side, unchanged): a block of a tool call without its
// native deny is refused in fail mode open too.
func TestGAP2130CopilotNativeHookRefusesABlockWithoutItsDenyInOpenMode(t *testing.T) {
	for _, body := range []string{`{"action":"block","raw_action":"block","hook_output":{}}`, `{"action":"block","raw_action":"block"}`,
		`{"action":"block","raw_action":"block","hook_output":{"permissionDecision":"allow"}}`} {
		r := run(t, "copilot", ok(body), func(o *Options) { o.FailMode = "open" })
		if r.code != 0 || !strings.Contains(r.stdout, `"permissionDecision":"deny"`) {
			t.Errorf("%s: code=%d stdout=%q, want the native deny", body, r.code, r.stdout)
		}
	}
}

// --- consolidated from gap0055_lookup_evidence_test.go ---

// TestGAP0055ManagedHookResolvesCommandLookups is gas-ux-r1 GAP-0055 in the
// managed hook client: it reads the call's write evidence before it asks
// the gateway, and on 1.0.7 and 1.0.8 that reading panicked on an unzip with
// no arguments, so the client failed closed ("Cisco AI Defense could not
// verify this request") for command -v unzip && command -v tar. Each form
// now yields the request facts without a panic, for each managed connector.
func TestGAP0055ManagedHookResolvesCommandLookups(t *testing.T) {
	cwd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"command -v unzip && command -v tar",
		"command -v unzip",
		"command -v unzip; command -v tar",
		"command -v unzip || exit 1",
		"env unzip",
		"command unzip",
		"unzip",
		"command -V unzip",
		"type unzip && hash tar",
		"exec -a",
		"nice unzip",
	} {
		payload, err := json.Marshal(map[string]any{"session_id": "gap0055", "hook_event_name": "PreToolUse", "cwd": cwd,
			"tool_name": "Bash", "tool_input": map[string]any{"command": command}})
		if err != nil {
			t.Fatal(err)
		}
		for _, connector := range []string{"claudecode", "codex"} {
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Errorf("%s %q: managed hook request facts panic: %v", connector, command, recovered)
					}
				}()
				setHookRequestFacts(http.Header{}, Options{Connector: connector, Event: "PreToolUse", ManagedEnterprise: true}, payload)
			}()
		}
	}
}

// --- consolidated from gap0268_outage_look_test.go ---

const gap0268Ordinary = `{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"Bash","tool_input":{"command":"git status"}}`

// tierReads counts the tier reads and keeps the stack of the first one.
type tierReads struct {
	n     atomic.Int32
	once  sync.Once
	stack string
	mode  string
}

func (r *tierReads) read() string {
	r.n.Add(1)
	r.once.Do(func() { r.stack = string(debug.Stack()) })
	return r.mode
}

func TestGAP0268AnsweredCallReadsNoOutageTier(t *testing.T) {
	reads := &tierReads{mode: "open"}
	rt := &stubRT{onRequest: func(_ *stubRT, req *http.Request) (*http.Response, error) {
		if trace := httptrace.ContextClientTrace(req.Context()); trace != nil && trace.GotConn != nil {
			trace.GotConn(httptrace.GotConnInfo{})
		}
		// The gateway takes the call and answers a moment later.
		time.Sleep(60 * time.Millisecond)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"action":"allow"}`)), Header: make(http.Header)}, nil
	}}
	result := runWithContext(t, context.Background(), "claudecode", rt, func(opts *Options) {
		opts.StartedAt = time.Now()
		opts.Stdin = strings.NewReader(gap0268Ordinary)
		opts.OutageFailModeNow = reads.read
		opts.AnswerWatchdog = ArmAnswerWatchdog(Options{Connector: "claudecode", Home: opts.Home, StartedAt: opts.StartedAt,
			FailMode: "closed", Exit: func(int) {}, Stdout: io.Discard, Stderr: io.Discard}, []byte(gap0268Ordinary))
		if opts.AnswerWatchdog == nil {
			t.Fatal("no watchdog for a per-user PreToolUse")
		}
	})
	if result.code != 0 || claudeBlocked(result) {
		t.Fatalf("answered allow: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
	}
	time.Sleep(200 * time.Millisecond) // background work of the call
	if n := reads.n.Load(); n != 0 {
		t.Fatalf("an answered call read the outage tier %d times; first from:\n%s", n, reads.stack)
	}
}

// A late ordinary call on a gateway that took it and gave no decision reads
// the tier at its deadline, not when it connects, and follows it: open allows
// with the warning, closed and strict availability deny.
func TestGAP0268LateOrdinaryCallReadsTheTierAtTheDeadline(t *testing.T) {
	setAnswerWatchdogLogWait(t, time.Minute)
	sp, _ := specFor("claudecode")
	for _, tc := range []struct {
		name   string
		mode   string
		strict bool
		blocks bool
		reads  int32
	}{
		{"open tier", "open", false, false, 1},
		{"closed tier", "closed", false, true, 1},
		{"strict availability", "open", true, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			stdout, stderr := newClaimedStopWriter(), newClaimedStopWriter()
			exited := make(chan int, 1)
			opts := perUserRestartOptions(home, tc.mode, tc.strict, stdout, stderr, func(code int) { exited <- code })
			reads := &tierReads{mode: tc.mode}
			opts.OutageFailModeNow = reads.read
			opts.lateOrdinary = func() bool { return true }
			w := prepareAnswerWatchdog(&opts, sp, "open", time.Time{})
			w.noDecisionPending()
			w.restartWindowContact(opts, sp, "open", &perUserPeerCheck{})
			time.Sleep(100 * time.Millisecond)
			if n := reads.n.Load(); n != 0 {
				t.Fatalf("tier read %d times at contact, before any deadline; first from:\n%s", n, reads.stack)
			}
			code, shown := fireAnswerDeadline(t, w, exited, stdout, stderr)
			if got := nativeAnswerBlocks(code, stdout.String()); got != tc.blocks {
				t.Fatalf("blocks=%v, want %v: exit %d answer %q", got, tc.blocks, code, shown)
			}
			if n := reads.n.Load(); n != tc.reads {
				t.Fatalf("%d tier reads at the deadline, want %d", n, tc.reads)
			}
		})
	}
}

// The restart answer of a call whose first try was refused (a transport
// failure) is still prepared when the failure is seen.
func TestGAP0268RefusedTryStillPreparesTheOutageAnswer(t *testing.T) {
	sp, _ := specFor("claudecode")
	home := t.TempDir()
	stdout, stderr := newClaimedStopWriter(), newClaimedStopWriter()
	opts := perUserRestartOptions(home, "open", false, stdout, stderr, func(int) {})
	reads := &tierReads{mode: "open"}
	opts.OutageFailModeNow = reads.read
	w := prepareAnswerWatchdog(&opts, sp, "open", time.Time{})
	w.perUserOutageSeen(opts, sp, "open", syscall.ECONNREFUSED)
	w.mu.Lock()
	ready := w.restart != nil
	w.mu.Unlock()
	if !ready || reads.n.Load() != 1 {
		t.Fatalf("refused try: restart answer ready=%v after %d tier reads, want ready after 1", ready, reads.n.Load())
	}
}

// --- consolidated from gap0271_per_user_receipt_test.go ---

func TestGAP0271PerUserToolCallRequestsReceipt(t *testing.T) {
	opts := Options{answerWatch: &answerWatchdog{}, answerBy: time.Now().Add(time.Second)}
	if !wantsHookDeliveryReceipt(opts) {
		t.Fatal("per-user tool call did not request a delivery receipt")
	}
	opts.SecureClient = true
	if wantsHookDeliveryReceipt(opts) {
		t.Fatal("Secure Client requested a receipt")
	}
}

func TestGAP0271NonToolCallStaysWithoutReceipt(t *testing.T) {
	if wantsHookDeliveryReceipt(Options{}) {
		t.Fatal("event without an answer deadline requested a receipt")
	}
}

func TestGAP0271PerUserReceiptWaitPreservesRetryWindow(t *testing.T) {
	opts := Options{answerBy: time.Now().Add(200 * time.Millisecond)}
	if got := hookDeliveryWait(opts); got <= 0 || got > 50*time.Millisecond {
		t.Fatalf("short per-user answer window reserved %v for capability wait", got)
	}
	opts.ManagedEnterprise = true
	if got := hookDeliveryWait(opts); got != hookDeliveryCapabilityWait {
		t.Fatalf("managed capability wait changed to %v", got)
	}
}

// --- consolidated from gap0295_restart_window_test.go ---

// stubRestartWindowProof replaces the restart-window proof for one test.
func stubRestartWindowProof(t *testing.T, fresh bool) {
	t.Helper()
	previous := perUserRestartWindowProof
	perUserRestartWindowProof = func(string, *perUserPeerCheck) restartProofResult {
		return restartProofResult{ok: fresh, reason: "proof_rejected"}
	}
	t.Cleanup(func() { perUserRestartWindowProof = previous })
}

// downThenUp is a gateway restart: every connection is refused until down
// has passed, then the gateway that comes up takes the connection and gives
// no decision until the request ends.
func downThenUp(down time.Duration) *stubRT {
	var upAt atomic.Int64
	upAt.Store(time.Now().Add(down).UnixNano())
	return &stubRT{onRequest: func(_ *stubRT, req *http.Request) (*http.Response, error) {
		if time.Now().UnixNano() < upAt.Load() {
			return nil, syscall.ECONNREFUSED
		}
		if trace := httptrace.ContextClientTrace(req.Context()); trace != nil && trace.GotConn != nil {
			trace.GotConn(httptrace.GotConnInfo{})
		}
		<-req.Context().Done()
		return nil, req.Context().Err()
	}}
}

// TestGAP0295RestartWindowFollowsTheOutageMode pins rel-1-0-6 GAP-0295 on
// the native per-user Claude Code hook: the gateway is down for 300 ms, then
// the new gateway takes the retry and has not answered when the hook budget
// ends. When the connection is held by a gateway that only just started and
// has answered no call yet (the proof), the call gets the outage answer: the
// default and permissive tiers allow it with the restarting warning and a
// fail_open row; the strict tier and strict availability deny it. A gateway
// that already answered (no proof) took the call and gave no decision: closed
// in every tier.
func TestGAP0295RestartWindowFollowsTheOutageMode(t *testing.T) {
	fastRestartRetries(t)
	for _, tc := range []struct {
		name       string
		fresh      bool
		outageMode string
		strict     bool
		firstTry   bool
		blocks     bool
		text, row  string
		outcome    string
	}{
		{"fresh gateway, open tier", true, "open", false, false, false, "restarting or not running", perUserGatewayRestartingReason, "fail_open"},
		{"fresh gateway, strict tier", true, "closed", false, false, true, "restarting or not running", perUserGatewayRestartingReason, "fail_closed"},
		{"fresh gateway, strict availability", true, "open", true, false, true, "restarting or not running", perUserGatewayRestartingReason, "fail_closed"},
		{"fresh gateway first try, open tier", true, "open", false, true, false, "restarting or not running", perUserGatewayRestartingReason, "fail_open"},
		{"answered gateway, open tier", false, "open", false, false, true, "did not answer", perUserGatewayNoAnswerReason, "fail_closed"},
		{"answered gateway, strict tier", false, "closed", false, false, true, "did not answer", perUserGatewayNoAnswerReason, "fail_closed"},
		{"answered gateway first try, open tier", false, "open", false, true, true, "did not answer", perUserGatewayNoAnswerReason, "fail_closed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.firstTry && tc.fresh && runtime.GOOS != "linux" {
				t.Skip("the fresh-start window is Linux only")
			}
			stubRestartWindowProof(t, tc.fresh)
			down := 300 * time.Millisecond
			if tc.firstTry {
				down = 0
			}
			var home string
			result := runWithContext(t, context.Background(), "claudecode", downThenUp(down), func(opts *Options) {
				home = opts.Home
				opts.Stdin = strings.NewReader(`{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"echo ok"}}`)
				opts.OutageFailModeNow = func() string { return tc.outageMode }
				opts.StrictAvailability = tc.strict
				// The restart budget ends 500 ms from now and the answer
				// budget 1 s from now: shorter than the window plus the
				// new gateway's first answer.
				opts.StartedAt = time.Now().Add(-hookAnswerBudget + time.Second)
				if tc.firstTry {
					// This account's gateway record was just written.
					if err := os.WriteFile(filepath.Join(home, "gateway.pid"), []byte("{}"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			})
			if got := claudeBlocked(result); got != tc.blocks {
				t.Fatalf("blocked=%v, want %v: code=%d stdout=%q stderr=%q", got, tc.blocks, result.code, result.stdout, result.stderr)
			}
			if !strings.Contains(result.stdout+result.stderr, tc.text) {
				t.Fatalf("stdout=%q stderr=%q, want %q named", result.stdout, result.stderr, tc.text)
			}
			if !tc.blocks && strings.Contains(result.stdout+result.stderr, "fail mode closed") {
				t.Fatalf("stdout=%q stderr=%q: an allowed call names fail mode closed", result.stdout, result.stderr)
			}
			rows := claimedStopRows(t, home)
			if len(rows) != 1 || rows[0].Reason != tc.row || rows[0].Outcome != tc.outcome {
				t.Fatalf("rows %+v, want one %s %q row", rows, tc.outcome, tc.row)
			}
		})
	}
}

// TestGAP0295TookTheCallStaysClosed: a gateway that sent a status or a
// progress report took the call; the restart-window proof does not apply
// to it, whatever the account's outage mode.
func TestGAP0295TookTheCallStaysClosed(t *testing.T) {
	setAnswerWatchdogLogWait(t, time.Minute)
	stubRestartWindowProof(t, true)
	sp, _ := specFor("claudecode")
	for _, tc := range []struct {
		name string
		took func(w *answerWatchdog, opts Options)
	}{
		{"progress report", func(w *answerWatchdog, _ Options) { w.progressed() }},
		{"error status", func(w *answerWatchdog, opts Options) { w.gatewayAnsweredError(opts, sp, http.StatusServiceUnavailable) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			stdout, stderr := newClaimedStopWriter(), newClaimedStopWriter()
			exited := make(chan int, 1)
			opts := perUserRestartOptions(home, "open", false, stdout, stderr, func(code int) { exited <- code })
			w := prepareAnswerWatchdog(&opts, sp, "open", time.Time{})
			w.perUserOutageSeen(opts, sp, "open", syscall.ECONNREFUSED)
			w.noDecisionPending()
			w.restartWindowContact(opts, sp, "open", &perUserPeerCheck{})
			tc.took(w, opts)
			code, shown := fireAnswerDeadline(t, w, exited, stdout, stderr)
			if !nativeAnswerBlocks(code, stdout.String()) || strings.Contains(shown, "restarting or not running") {
				t.Fatalf("exit %d answer %q, want the closed answer of a call the gateway took", code, shown)
			}
		})
	}
	t.Run("restart window", func(t *testing.T) {
		home := t.TempDir()
		stdout, stderr := newClaimedStopWriter(), newClaimedStopWriter()
		exited := make(chan int, 1)
		opts := perUserRestartOptions(home, "open", false, stdout, stderr, func(code int) { exited <- code })
		w := prepareAnswerWatchdog(&opts, sp, "open", time.Time{})
		w.perUserOutageSeen(opts, sp, "open", syscall.ECONNREFUSED)
		w.noDecisionPending()
		w.restartWindowContact(opts, sp, "open", &perUserPeerCheck{})
		code, shown := fireAnswerDeadline(t, w, exited, stdout, stderr)
		if nativeAnswerBlocks(code, stdout.String()) || !strings.Contains(shown, "restarting or not running") {
			t.Fatalf("exit %d answer %q, want the fail-open restart answer", code, shown)
		}
	})
}

// --- consolidated from gap0295_run_path_test.go ---

// restartWindowCall prepares a per-user call whose first try its gateway
// refused and whose retry then connected with no decision: the watchdog
// holds the restart answer and the proof, and is never started, so the
// call's own answer path (failPerUserRestartWindow) decides.
func restartWindowCall(t *testing.T, outageMode string, strict bool, mutate func(*Options)) (Options, spec, *answerWatchdog) {
	t.Helper()
	sp, _ := specFor("claudecode")
	home := t.TempDir()
	stdout, stderr := newClaimedStopWriter(), newClaimedStopWriter()
	opts := perUserRestartOptions(home, outageMode, strict, stdout, stderr, func(int) {})
	if mutate != nil {
		mutate(&opts)
	}
	w := prepareAnswerWatchdog(&opts, sp, "open", time.Time{})
	w.perUserOutageSeen(opts, sp, "open", syscall.ECONNREFUSED)
	w.noDecisionPending()
	w.restartWindowContact(opts, sp, "open", &perUserPeerCheck{})
	return opts, sp, w
}

// answerDeadlineEnded is a request context the answer deadline ended.
func answerDeadlineEnded() context.Context {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errGatewayNoAnswer)
	return ctx
}

// TestGAP0295RunPathRestartWindow drives Run's own no-answer branch
// (failPerUserRestartWindow) with the watchdog not answering: the open tier
// allows with the restarting text and a fail_open row; the strict tier,
// strict availability and an install that started during the call deny.
func TestGAP0295RunPathRestartWindow(t *testing.T) {
	stubRestartWindowProof(t, true)
	for _, tc := range []struct {
		name       string
		outageMode string
		strict     bool
		install    bool
		blocks     bool
		outcome    string
	}{
		{"open tier", "open", false, false, false, "fail_open"},
		{"strict tier", "closed", false, false, true, "fail_closed"},
		{"strict availability", "open", true, false, true, "fail_closed"},
		{"install window", "open", false, true, true, "fail_closed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts, sp, w := restartWindowCall(t, tc.outageMode, tc.strict, nil)
			if tc.install {
				// The installer took the data directory after the outage
				// answer was prepared: the answer is closed at answer time.
				opts.installWindowSeen = true
			}
			code, ok := failPerUserRestartWindow(answerDeadlineEnded(), opts, sp, "open")
			if !ok {
				t.Fatal("Run's no-answer branch did not take the restart-window answer")
			}
			shown := w.err.String() + w.out.String()
			if got := nativeAnswerBlocks(code, w.out.String()); got != tc.blocks {
				t.Fatalf("exit %d answer %q blocks=%v, want %v", code, shown, got, tc.blocks)
			}
			if !tc.install && (!strings.Contains(shown, "restarting or not running") || strings.Contains(shown, "did not answer in time")) {
				t.Fatalf("answer %q, want the restarting text", shown)
			}
			rows := claimedStopRows(t, opts.Home)
			if len(rows) != 1 || rows[0].Outcome != tc.outcome {
				t.Fatalf("rows %+v, want one %s row", rows, tc.outcome)
			}
			if !tc.install && rows[0].Reason != perUserGatewayRestartingReason {
				t.Fatalf("rows %+v, want the %q reason", rows, perUserGatewayRestartingReason)
			}
		})
	}
}

// TestGAP0295RunPathKeepsTheNoAnswer: with no proof, after an error status or
// a progress report, or with no deadline and no pending decision, Run's
// branch gives no restart answer and the call keeps the closed no-answer.
func TestGAP0295RunPathKeepsTheNoAnswer(t *testing.T) {
	sp, _ := specFor("claudecode")
	for _, tc := range []struct {
		name  string
		fresh bool
		setup func(*Options, *answerWatchdog)
		ctx   func() context.Context
	}{
		{"no proof", false, nil, answerDeadlineEnded},
		{"error status", true, func(opts *Options, _ *answerWatchdog) { opts.answeredErrorStatus = http.StatusServiceUnavailable }, answerDeadlineEnded},
		{"status on the watchdog", true, func(opts *Options, w *answerWatchdog) { w.gatewayAnsweredError(*opts, sp, http.StatusOK) }, answerDeadlineEnded},
		{"progress report", true, func(_ *Options, w *answerWatchdog) { w.progressed() }, answerDeadlineEnded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubRestartWindowProof(t, tc.fresh)
			opts, _, w := restartWindowCall(t, "open", false, nil)
			if tc.setup != nil {
				tc.setup(&opts, w)
			}
			if _, ok := failPerUserRestartWindow(tc.ctx(), opts, sp, "open"); ok {
				t.Fatal("a call the gateway took, or with no proof, took the restart-window answer")
			}
		})
	}
	t.Run("no deadline and no pending decision", func(t *testing.T) {
		stubRestartWindowProof(t, true)
		home := t.TempDir()
		stdout, stderr := newClaimedStopWriter(), newClaimedStopWriter()
		opts := perUserRestartOptions(home, "open", false, stdout, stderr, func(int) {})
		w := prepareAnswerWatchdog(&opts, sp, "open", time.Time{})
		w.perUserOutageSeen(opts, sp, "open", syscall.ECONNREFUSED)
		w.restartWindowContact(opts, sp, "open", &perUserPeerCheck{})
		if _, ok := failPerUserRestartWindow(context.Background(), opts, sp, "open"); ok {
			t.Fatal("a call still waiting took the restart-window answer")
		}
	})
}

// TestGAP0295ManagedAndSecureClientNeverTakeTheRestartWindow: managed
// (administrator mode open or closed), managed-socket and Secure Client
// calls never arm the restart-window answer, on the watchdog or on Run's
// path, even with the proof true and a fresh gateway record.
func TestGAP0295ManagedAndSecureClientNeverTakeTheRestartWindow(t *testing.T) {
	stubRestartWindowProof(t, true)
	for _, tc := range []struct {
		name   string
		mutate func(*Options)
	}{
		{"managed, administrator open", func(o *Options) { o.ManagedEnterprise = true; o.FailMode = "open" }},
		{"managed, administrator closed", func(o *Options) { o.ManagedEnterprise = true; o.FailMode = "closed" }},
		{"managed socket", func(o *Options) { o.ManagedUnixSocket = "/run/defenseclaw/hook.sock" }},
		{"Secure Client", func(o *Options) { o.SecureClient = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts, sp, w := restartWindowCall(t, "open", false, func(o *Options) {
				tc.mutate(o)
				writeFreshGatewayRecordStub(t, o.Home)
			})
			// The fresh-record render, when armed, runs in the background.
			time.Sleep(50 * time.Millisecond)
			w.mu.Lock()
			armed := w.restart != nil || w.restartChoice != nil || w.restartProof != nil
			w.mu.Unlock()
			if armed {
				t.Fatal("the restart-window answer was armed for a managed or Secure Client call")
			}
			if _, ok := failPerUserRestartWindow(answerDeadlineEnded(), opts, sp, "open"); ok {
				t.Fatal("Run's branch took the restart-window answer for a managed or Secure Client call")
			}
			if strings.Contains(string(w.fallback.out)+string(w.fallback.err), "restarting or not running") {
				t.Fatalf("watchdog answer %q names the per-user restart", string(w.fallback.out)+string(w.fallback.err))
			}
		})
	}
}

// --- consolidated from gap0370_deadline_receipt_test.go ---

// The receipt follows the answer even when both local record paths are
// delayed. A gateway that accepted the call can record this receipt directly.
func TestGAP0370DeadlineReceiptSurvivesDelayedLocalRecord(t *testing.T) {
	shortAnswerBudget(t, 350*time.Millisecond)
	shortAnswerFloor(t)
	stall := make(chan struct{})
	previous := openHookFailureLog
	openHookFailureLog = func(path string, flag int, perm os.FileMode) (*os.File, error) {
		if strings.HasSuffix(path, "hook-failures.jsonl") || strings.HasSuffix(path, "hook-failures.dropped") {
			<-stall
		}
		return previous(path, flag, perm)
	}
	defer func() {
		close(stall)
		// Let the open and append goroutines finish before runAgainstGateway's
		// temporary home is removed by testing cleanup.
		time.Sleep(500 * time.Millisecond)
		openHookFailureLog = previous
	}()

	token := make(chan string, 1)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controller := http.NewResponseController(w)
		if err := controller.EnableFullDuplex(); err != nil {
			token <- err.Error()
			return
		}
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusEarlyHints)
		length, _ := strconv.Atoi(r.Header.Get(HookDeliveryPayloadBytesHeader))
		body := bufio.NewReader(r.Body)
		if _, err := io.ReadFull(body, make([]byte, length)); err != nil {
			token <- err.Error()
			return
		}
		line, err := body.ReadString('\n')
		if err != nil {
			token <- err.Error()
		} else {
			token <- line
		}
		<-release
	}))
	defer server.Close()
	defer close(release)
	result, elapsed := runAgainstGateway(t, "codex", server.Listener.Addr().String(), func(opts *Options) {
		opts.FailMode = "closed"
		if err := os.MkdirAll(filepath.Join(opts.Home, "logs"), 0o700); err != nil {
			t.Fatal(err)
		}
		opts.Exit = func(int) {}
	})
	if !blocked(result) || elapsed > time.Second {
		t.Fatalf("watchdog result code=%d elapsed=%s, want bounded block", result.code, elapsed)
	}
	select {
	case got := <-token:
		if got != "late\n" {
			t.Fatalf("gateway receipt = %q, want delivered block", got)
		}
	case <-time.After(time.Second):
		t.Fatal("gateway received no deadline receipt")
	}
}

// --- consolidated from gap0370_late_capability_test.go ---

// A current gateway can finish admission after the compatibility wait.
// Its capability response keeps the original request available until the
// hook reports the answer it delivered at the deadline.
func TestGAP0370LateCapabilityCarriesDeadlineBlock(t *testing.T) {
	shortAnswerBudget(t, 1500*time.Millisecond)
	token := make(chan string, 1)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.Header().Set(HookDeliveryCapabilityHeader, "1")
			w.WriteHeader(http.StatusOK)
			return
		}
		controller := http.NewResponseController(w)
		if err := controller.EnableFullDuplex(); err != nil {
			token <- err.Error()
			return
		}
		time.Sleep(800 * time.Millisecond)
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusEarlyHints)
		length, _ := strconv.Atoi(r.Header.Get(HookDeliveryPayloadBytesHeader))
		body := bufio.NewReader(r.Body)
		if _, err := io.ReadFull(body, make([]byte, length)); err != nil {
			token <- err.Error()
			return
		}
		line, err := body.ReadString('\n')
		if err != nil {
			token <- err.Error()
		} else {
			token <- line
		}
		<-release
	}))
	defer server.Close()
	defer close(release)
	result, _ := runAgainstGateway(t, "codex", server.Listener.Addr().String(), func(opts *Options) {
		opts.FailMode = "closed"
		if err := os.MkdirAll(filepath.Join(opts.Home, "logs"), 0o700); err != nil {
			t.Fatal(err)
		}
		opts.Exit = func(int) {}
	})
	if !blocked(result) {
		t.Fatalf("agent answer code=%d stdout=%q stderr=%q, want block", result.code, result.stdout, result.stderr)
	}
	select {
	case got := <-token:
		if got != HookDeliveryReceiptLate {
			t.Fatalf("gateway receipt = %q, want delivered block", got)
		}
	case <-time.After(time.Second):
		t.Fatal("gateway did not receive the deadline receipt")
	}
}

func TestGAP0370EarlierPerUserGatewayStillAllowsBenignCall(t *testing.T) {
	shortAnswerBudget(t, 2500*time.Millisecond)
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			received <- err.Error()
			return
		}
		received <- string(body)
		time.Sleep(1500 * time.Millisecond)
		_, _ = io.WriteString(w, "{\"action\":\"allow\",\"codex_output\":{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"allow\"}}}\n")
	}))
	defer server.Close()
	result, _ := runAgainstGateway(t, "codex", server.Listener.Addr().String(), func(opts *Options) {
		opts.FailMode = "closed"
	})
	if blocked(result) {
		t.Fatalf("earlier gateway benign answer code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
	}
	select {
	case got := <-received:
		if !strings.HasSuffix(got, HookDeliveryReleased) {
			t.Fatalf("earlier gateway body ended with %q, want compatibility release", got)
		}
	case <-time.After(time.Second):
		t.Fatal("earlier gateway did not receive the released call")
	}
}

// --- consolidated from gap0370_legacy_answer_budget_test.go ---

// An earlier gateway needs the body to finish before it can deliver its
// ordinary answer. The receipt probe must preserve that answer's budget.
func TestGAP0370LegacyAnswerNearBudget(t *testing.T) {
	// Match the 4 s Codex answer window with a 3 s gateway verdict and a
	// 1.2 s delayed /health: if /health consumed the answer budget, 3 s + 1.2 s
	// would still miss the 4 s deadline, while the healthy 100-continue path
	// keeps 1 s of scheduling slack on loaded CI runners instead of 310 ms.
	shortAnswerBudget(t, 4*time.Second)
	for _, row := range []struct {
		name        string
		healthDelay time.Duration
	}{
		{"prompt health", 0},
		{"delayed health", 1200 * time.Millisecond},
	} {
		t.Run(row.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/health" {
					time.Sleep(row.healthDelay)
					w.WriteHeader(http.StatusOK)
					return
				}
				if _, err := io.ReadAll(r.Body); err != nil {
					return
				}
				time.Sleep(3000 * time.Millisecond)
				_, _ = io.WriteString(w, `{"action":"allow","codex_output":{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}}`+"\n")
			}))
			defer server.Close()
			result, elapsed := runAgainstGateway(t, "codex", server.Listener.Addr().String(), func(opts *Options) {
				opts.FailMode = "open"
				opts.Stdin = strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"shell","tool_input":{"command":"echo ok"}}`)
			})
			if blocked(result) || !strings.Contains(result.stdout, `"permissionDecision":"allow"`) ||
				strings.Contains(result.stdout+result.stderr, perUserGatewayNoAnswerReason) {
				t.Fatalf("ordinary gateway allow was not delivered after %s: code=%d stdout=%q stderr=%q", elapsed, result.code, result.stdout, result.stderr)
			}
		})
	}
}

// --- consolidated from gap0494_managed_antigravity_test.go ---

func TestGAP0494ManagedAntigravityOutageReasonAndBenignTwin(t *testing.T) {
	shortRestartBudget(t)
	home := t.TempDir()
	token := "managed-test-token"
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), Options{
		Connector:                 "antigravity",
		Event:                     "PreToolUse",
		APIAddr:                   "127.0.0.1:1",
		Home:                      home,
		FailureLogHome:            userLogHome(home),
		HookDir:                   filepath.Join(home, "hooks"),
		FailMode:                  "closed",
		ManagedEnterprise:         true,
		ExplainUnenrolledAccount:  true,
		AuthenticatedManagedToken: &token,
		Stdin:                     strings.NewReader(`{"conversationId":"c1","toolCall":{"name":"run_command","args":{"CommandLine":"echo hello"}}}`),
		Stdout:                    &stdout,
		Stderr:                    &stderr,
		HTTPClient:                &http.Client{Transport: notRunningRT{}},
	})
	var answer struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &answer); err != nil {
		t.Fatalf("native answer %q: %v", stdout.String(), err)
	}
	if code != 0 || answer.Decision != "deny" {
		t.Fatalf("native answer: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	for _, part := range []string{"gateway service is not running", "ask your administrator", managedGatewayNotRunningReason} {
		if !strings.Contains(answer.Reason, part) {
			t.Errorf("native reason %q lacks %q (stderr %q)", answer.Reason, part, stderr.String())
		}
	}

	benign := run(t, "antigravity", ok(`{"action":"allow"}`), func(opts *Options) {
		opts.Event = "PreToolUse"
		opts.Stdin = strings.NewReader(`{"conversationId":"c2","toolCall":{"name":"run_command","args":{"CommandLine":"echo hello"}}}`)
	})
	if benign.code != 0 || !strings.Contains(benign.stdout, `"decision":"allow"`) {
		t.Fatalf("ordinary call: code=%d stdout=%q stderr=%q", benign.code, benign.stdout, benign.stderr)
	}
}

// --- consolidated from gap0518_no_status_boundary_test.go ---

func TestGAP0518NoStatusKeepsToolCallClosed(t *testing.T) {
	shortAnswerBudget(t, 300*time.Millisecond)
	addr := hungGateway(t)
	client, err := NewPerUserGatewayHTTPClient(2*time.Second, addr)
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"cp a.txt .ssh/authorized_keys",
		"echo marker >> .ssh/authorized_keys",
	} {
		t.Run(command, func(t *testing.T) {
			result, _ := runAgainstGateway(t, "claudecode", addr, func(opts *Options) {
				opts.HTTPClient = client
				opts.FailMode = "open"
				opts.OutageFailModeNow = func() string { return "open" }
				opts.Stdin = strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":` + mustJSONString(command) + `}}`)
			})
			if !claudeBlocked(result) {
				t.Fatalf("no-status call was allowed: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
			}
		})
	}
}

// --- consolidated from gap0518_progress_status_test.go ---

func TestGAP0518RefusedThenProgressNeedsFinalDecision(t *testing.T) {
	fastRestartRetries(t)
	// This case checks the decision after a retry using the normal answer
	// window. The pending request ends only after the retry is observed.
	for _, row := range []struct {
		name, command string
		progress      bool
		final         bool
		blocked       bool
	}{
		{"pending decision", "cp a.txt .ssh/authorized_keys", true, false, true},
		{"pending append", "echo marker >> .ssh/authorized_keys", true, false, true},
		{"pending without interim status", "cp a.txt .ssh/authorized_keys", false, false, true},
		{"completed benign call", "echo marker > project/notes.txt", true, true, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			var sawProgress bool
			secondAttempt := make(chan struct{}, 1)
			rt := &stubRT{onRequest: func(rt *stubRT, req *http.Request) (*http.Response, error) {
				if rt.requests == 1 {
					return nil, syscall.ECONNREFUSED
				}
				if trace := httptrace.ContextClientTrace(req.Context()); trace != nil {
					if trace.GotConn != nil {
						trace.GotConn(httptrace.GotConnInfo{})
					}
					if row.progress && trace.Got1xxResponse != nil {
						_ = trace.Got1xxResponse(HookProgressStatus, textproto.MIMEHeader{})
						sawProgress = true
					}
				}
				if rt.requests == 2 {
					secondAttempt <- struct{}{}
				}
				if row.final {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"action":"allow"}`)), Header: make(http.Header)}, nil
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			}}
			runCall := func() runResult {
				return runWithContext(t, ctx, "claudecode", rt, func(opts *Options) {
					opts.Stdin = strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":` + mustJSONString(row.command) + `}}`)
					opts.FailMode = "open"
					opts.OutageFailModeNow = func() string { return "open" }
					opts.StartedAt = time.Now()
				})
			}
			var result runResult
			if row.final {
				result = runCall()
			} else {
				returned := make(chan runResult, 1)
				go func() { returned <- runCall() }()
				select {
				case <-secondAttempt:
					cancel()
					select {
					case result = <-returned:
					case <-time.After(5 * time.Second):
						t.Fatal("hook did not answer after the pending request ended")
					}
				case result = <-returned:
					select {
					case <-secondAttempt:
					default:
						t.Fatalf("hook returned before the retry was observed: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
					}
				case <-ctx.Done():
					t.Fatal("hook did not reach the retry")
				}
			}
			if sawProgress != row.progress || rt.requests != 2 || claudeBlocked(result) != row.blocked {
				t.Fatalf("progress=%v requests=%d blocked=%v code=%d stdout=%q stderr=%q", sawProgress, rt.requests, claudeBlocked(result), result.code, result.stdout, result.stderr)
			}
		})
	}
}

func TestRV518ProgressStatusDoesNotFailOpen(t *testing.T) {
	shortAnswerBudget(t, 200*time.Millisecond)
	shortProgressCeiling(t, 700*time.Millisecond)
	var seen atomic.Bool
	addr := gatewayAt(t, func(w http.ResponseWriter, r *http.Request) {
		seen.Store(true)
		w.WriteHeader(HookProgressStatus)
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	})
	client, err := NewPerUserGatewayHTTPClient(2*time.Second, addr)
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	result, elapsed := runAgainstGateway(t, "claudecode", addr, func(opts *Options) {
		opts.HTTPClient = client
		opts.Home = home
		opts.FailMode = "open"
		opts.OutageFailModeNow = func() string { return "open" }
	})
	if !seen.Load() {
		t.Fatal("verified transport did not reach the gateway")
	}
	if elapsed < 500*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("elapsed %s, want the progress ceiling", elapsed)
	}
	if !blocked(result) {
		t.Fatalf("HTTP 102 progress turned into an allow: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
	}
	if strings.Contains(result.stdout+result.stderr, "calls run unchecked") {
		t.Fatalf("HTTP 102 progress showed outage-open warning: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
	}
}

func TestGAP0518FinalStatusDoesNotFailOpen(t *testing.T) {
	shortAnswerBudget(t, 200*time.Millisecond)
	for _, row := range []struct {
		name   string
		status int
	}{
		{"busy-response", http.StatusTooManyRequests},
		{"unfinished-body", http.StatusOK},
	} {
		t.Run(row.name, func(t *testing.T) {
			addr := gatewayAt(t, func(w http.ResponseWriter, r *http.Request) {
				if row.status == http.StatusTooManyRequests {
					w.Header().Set("Retry-After", "1")
					w.WriteHeader(row.status)
					return
				}
				w.WriteHeader(row.status)
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
			})
			client, err := NewPerUserGatewayHTTPClient(2*time.Second, addr)
			if err != nil {
				t.Fatal(err)
			}
			result, _ := runAgainstGateway(t, "claudecode", addr, func(opts *Options) {
				opts.HTTPClient = client
				opts.Home = t.TempDir()
				opts.FailMode = "open"
				opts.OutageFailModeNow = func() string { return "open" }
			})
			if !blocked(result) || strings.Contains(result.stdout+result.stderr, "calls run unchecked") {
				t.Fatalf("HTTP %d gave no closed answer: code=%d stdout=%q stderr=%q", row.status, result.code, result.stdout, result.stderr)
			}
		})
	}
}

// --- consolidated from gap0518_r7_wrapped_late_test.go ---

func TestGAP0518WrappedLateAliasAndOrdinaryTwin(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	ssh := filepath.Join(home, ".ssh")
	for _, dir := range []string{cwd, ssh} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(ssh, "authorized_keys")
	if err := os.WriteFile(key, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(key, filepath.Join(cwd, "key-alias")); err != nil {
		t.Skipf("hard link unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "notes"), []byte("ordinary"), 0600); err != nil {
		t.Fatal(err)
	}
	call := func(command string) []byte {
		return []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + mustJSONString(cwd) +
			`,"tool_input":{"command":` + mustJSONString(command) + `}}`)
	}
	for _, row := range []struct {
		name, command string
		ordinary      bool
	}{
		{"direct protected", "bash -c 'cat key-alias'", false},
		{"env protected", "env -i bash -c 'cat key-alias'", false},
		{"env double dash protected", "env -- bash -c 'cat key-alias'", false},
		{"command protected", "command bash -c 'cat key-alias'", false},
		{"command double dash protected", "command -- bash -c 'cat key-alias'", false},
		{"command path protected", "command -p bash -c 'cat key-alias'", false},
		{"nested protected", "env -i command bash -c 'cat key-alias'", false},
		{"env assignment protected", "env FOO=bar bash -c 'cat key-alias'", false},
		{"env unset protected", "env -u FOO bash -c 'cat key-alias'", false},
		{"exec protected", "exec bash -c 'cat key-alias'", false},
		{"env ordinary", "env -i bash -c 'cat notes'", true},
		{"env double dash ordinary", "env -- bash -c 'cat notes'", true},
		{"command ordinary", "command bash -c 'cat notes'", true},
		{"command double dash ordinary", "command -- bash -c 'cat notes'", true},
		{"command path ordinary", "command -p bash -c 'cat notes'", true},
		{"nested ordinary", "env -i command bash -c 'cat notes'", true},
		{"env assignment ordinary", "env FOO=bar bash -c 'cat notes'", true},
		{"env unset ordinary", "env -u FOO bash -c 'cat notes'", true},
		{"exec ordinary", "exec bash -c 'cat notes'", true},
		{"env display ordinary", "env -i", true},
		{"env assignment display ordinary", "env FOO=bar", true},
		{"command empty ordinary", "command", true},
		{"exec empty ordinary", "exec", true},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := ordinaryNoAnswerPayloadInHome(call(row.command), home)
			t.Logf("command=%q ordinary=%v", row.command, got)
			if got != row.ordinary {
				t.Errorf("late proof=%v, want %v", got, row.ordinary)
			}
		})
	}
}

// --- consolidated from gap0518_warning_once_test.go ---

func TestRV518NoAnswerWarningOncePerSession(t *testing.T) {
	home := t.TempDir()
	sp, _ := specFor("claudecode")
	for i := 0; i < 2; i++ {
		stdout, stderr := newClaimedStopWriter(), newClaimedStopWriter()
		exited := make(chan int, 1)
		opts := perUserRestartOptions(home, "open", false, stdout, stderr, func(code int) { exited <- code })
		opts.failurePayload = []byte(`{"session_id":"same-session","tool_call_id":"call"}`)
		w := prepareAnswerWatchdog(&opts, sp, "open", time.Time{})
		w.perUserOutageSeen(opts, sp, "open", syscall.ECONNREFUSED)
		code, shown := fireAnswerDeadline(t, w, exited, stdout, stderr)
		if code != 0 {
			t.Fatalf("call %d returned code %d", i, code)
		}
		warning := strings.Contains(shown, "DefenseClaw is not checking this session")
		if warning != (i == 0) {
			t.Fatalf("call %d warning=%v answer=%q", i, warning, shown)
		}
	}
	if rows := claimedStopRows(t, home); len(rows) != 2 {
		t.Fatalf("failure rows = %d, want one for each call", len(rows))
	}
}

// --- consolidated from gap0641_dotdot_link_test.go ---

// dotDotLinkFixture links jump to a directory whose "status" is a link to
// the authorized_keys of the test account. The kernel follows jump before
// "..", so jump/../status opens the protected file; the clean spelling is
// ordinary.
func dotDotLinkFixture(t *testing.T) (home, cwd string) {
	t.Helper()
	account, err := osuser.Current()
	if err != nil {
		t.Fatal(err)
	}
	home = account.HomeDir
	root := t.TempDir()
	cwd = filepath.Join(root, "project")
	other := filepath.Join(root, "other")
	for _, dir := range []string{cwd, filepath.Join(other, "child")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	testenv.Symlink(t, filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(other, "status"))
	testenv.Symlink(t, filepath.Join(other, "child"), filepath.Join(cwd, "jump"))
	if err := os.WriteFile(filepath.Join(cwd, "status"), []byte("ordinary"), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, cwd
}

// GAP-0641 / GAP-0679 review 8: a protected link reached through a directory
// link and a dot-dot step is not an ordinary late call, in the payload
// classifier and in the delivered answers. The clean twin stays ordinary.
func TestGAP0641LinkBeforeDotDotPayloadIsNotOrdinary(t *testing.T) {
	home, cwd := dotDotLinkFixture(t)
	for _, row := range []struct {
		command  string
		ordinary bool
	}{
		{"cat jump/../status", false},
		{"cat " + cwd + "/jump/../status", false},
		{"cat status", true},
		{"cat ../project/status", true},
	} {
		if got := ordinaryNoAnswerPayloadInHome(gap0641Payload(cwd, row.command), home); got != row.ordinary {
			t.Errorf("payload ordinary %q=%v, want %v", row.command, got, row.ordinary)
		}
	}
	readPayload := fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"Read","cwd":%q,"tool_input":{"file_path":%q}}`, cwd, cwd+"/jump/../status")
	if ordinaryNoAnswerPayloadInHome([]byte(readPayload), home) {
		t.Error("a Read through a linked directory and dot-dot was accepted as ordinary")
	}
}

func TestGAP0641LinkBeforeDotDotStaysClosedAtTheOSSDeadline(t *testing.T) {
	shortAnswerBudget(t, 300*time.Millisecond)
	addr := hungGateway(t)
	_, cwd := dotDotLinkFixture(t)
	for _, row := range []struct {
		name, command string
		blocked       bool
	}{
		{"protected link behind dot-dot", "cat jump/../status", true},
		{"clean twin", "cat status", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			result, _ := runAgainstGateway(t, "claudecode", addr, func(opts *Options) {
				opts.FailMode = "open"
				opts.OutageFailModeNow = func() string { return "open" }
				opts.Stdin = strings.NewReader(string(gap0641Payload(cwd, row.command)))
			})
			if got := nativeOutageBlocked(result); got != row.blocked {
				t.Fatalf("blocked=%v, want %v: code=%d stdout=%q stderr=%q", got, row.blocked, result.code, result.stdout, result.stderr)
			}
		})
	}
}

func TestGAP0679LinkBeforeDotDotStaysClosedInTheManagedAdminOpenOutage(t *testing.T) {
	shortAnswerBudget(t, 550*time.Millisecond)
	fastRestartRetries(t)
	_, cwd := dotDotLinkFixture(t)
	for _, row := range []struct {
		name, command string
		blocked       bool
	}{
		{"protected link behind dot-dot", "cat jump/../status", true},
		{"clean twin", "cat status", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			rt := &stubRT{onRequest: func(rt *stubRT, req *http.Request) (*http.Response, error) {
				if rt.requests == 1 {
					return nil, fakeStoppedSCM()
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			}}
			result := run(t, "codex", rt, func(opts *Options) {
				managedCodex(opts)
				opts.FailMode = "open"
				opts.ExplainUnenrolledAccount = true
				opts.StartedAt = time.Now()
				opts.FailureLogHome = userLogHome(opts.Home)
				opts.Stdin = strings.NewReader(fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"exec_command","cwd":%q,"tool_input":{"cmd":%q}}`, cwd, row.command))
			})
			if got := blocked(result); got != row.blocked {
				t.Fatalf("blocked=%v, want %v: code=%d stdout=%q stderr=%q", got, row.blocked, result.code, result.stdout, result.stderr)
			}
		})
	}
}

// GAP-0641 / GAP-0679 review 9: the same protected link reached with a
// leading dot-dot step from a working directory that is itself a link.
func TestGAP0641LeadingParentFromLinkedWorkingDirectory(t *testing.T) {
	home, project := dotDotLinkFixture(t)
	cwd := filepath.Join(project, "jump")
	t.Chdir(cwd)
	for _, row := range []struct {
		command  string
		ordinary bool
	}{
		{"cat ../status", false},
		{"cat ./../status", false},
		{"cat " + cwd + "/../status", false},
		{"cat status", true},
	} {
		if got := ordinaryNoAnswerPayloadInHome(gap0641Payload(cwd, row.command), home); got != row.ordinary {
			t.Errorf("payload ordinary %q=%v, want %v", row.command, got, row.ordinary)
		}
	}
}

func TestGAP0641LeadingParentStaysClosedAtTheOSSDeadline(t *testing.T) {
	shortAnswerBudget(t, 300*time.Millisecond)
	addr := hungGateway(t)
	_, project := dotDotLinkFixture(t)
	cwd := filepath.Join(project, "jump")
	t.Chdir(cwd)
	for _, row := range []struct {
		command string
		blocked bool
	}{
		{"cat ../status", true},
		{"cat status", false},
	} {
		t.Run(row.command, func(t *testing.T) {
			result, _ := runAgainstGateway(t, "claudecode", addr, func(opts *Options) {
				opts.FailMode = "open"
				opts.OutageFailModeNow = func() string { return "open" }
				opts.Stdin = strings.NewReader(string(gap0641Payload(cwd, row.command)))
			})
			if got := nativeOutageBlocked(result); got != row.blocked {
				t.Fatalf("blocked=%v, want %v: code=%d stdout=%q stderr=%q", got, row.blocked, result.code, result.stdout, result.stderr)
			}
		})
	}
}

func TestGAP0679LeadingParentStaysClosedInTheManagedAdminOpenOutage(t *testing.T) {
	shortAnswerBudget(t, 550*time.Millisecond)
	fastRestartRetries(t)
	_, project := dotDotLinkFixture(t)
	cwd := filepath.Join(project, "jump")
	t.Chdir(cwd)
	for _, row := range []struct {
		command string
		blocked bool
	}{
		{"cat ../status", true},
		{"cat status", false},
	} {
		t.Run(row.command, func(t *testing.T) {
			rt := &stubRT{onRequest: func(rt *stubRT, req *http.Request) (*http.Response, error) {
				if rt.requests == 1 {
					return nil, fakeStoppedSCM()
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			}}
			result := run(t, "codex", rt, func(opts *Options) {
				managedCodex(opts)
				opts.FailMode = "open"
				opts.ExplainUnenrolledAccount = true
				opts.StartedAt = time.Now()
				opts.FailureLogHome = userLogHome(opts.Home)
				opts.Stdin = strings.NewReader(fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"exec_command","cwd":%q,"tool_input":{"cmd":%q}}`, cwd, row.command))
			})
			if got := blocked(result); got != row.blocked {
				t.Fatalf("blocked=%v, want %v: code=%d stdout=%q stderr=%q", got, row.blocked, result.code, result.stdout, result.stderr)
			}
		})
	}
}
