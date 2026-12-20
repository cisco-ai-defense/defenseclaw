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

package hookexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/managed/refusalpipe"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// stubRT is an injectable http.RoundTripper returning a canned response (or a
// transport error) and capturing the outbound request for assertions.
type stubRT struct {
	status    int
	body      string
	err       error
	gotReq    *http.Request
	gotBody   []byte
	requests  int
	onRequest func(*stubRT, *http.Request) (*http.Response, error)
}

func (s *stubRT) RoundTrip(req *http.Request) (*http.Response, error) {
	s.requests++
	if req.Body != nil {
		if length := req.Header.Get(HookDeliveryPayloadBytesHeader); length != "" {
			size, err := strconv.Atoi(length)
			if err != nil || size < 0 {
				return nil, fmt.Errorf("invalid hook payload length %q", length)
			}
			s.gotBody = make([]byte, size)
			if _, err := io.ReadFull(req.Body, s.gotBody); err != nil {
				return nil, err
			}
			// An HTTP transport keeps sending the delivery tail after the
			// gateway has read the payload and returned its answer.
			go func() { _, _ = io.Copy(io.Discard, req.Body) }()
		} else {
			s.gotBody, _ = io.ReadAll(req.Body)
		}
	}
	s.gotReq = req
	if s.onRequest != nil {
		return s.onRequest(s, req)
	}
	if s.err != nil {
		return nil, s.err
	}
	return &http.Response{
		StatusCode: s.status,
		Body:       io.NopCloser(strings.NewReader(s.body)),
		Header:     make(http.Header),
	}, nil
}

func TestStubRTReadsManagedPayloadBeforeDeliveryTail(t *testing.T) {
	for _, tc := range []struct {
		name     string
		managed  bool
		wantBody string
	}{
		{name: "managed", managed: true, wantBody: "payload"},
		{name: "ordinary request", wantBody: "payloadtail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, "http://localhost/hook", strings.NewReader("payloadtail"))
			if err != nil {
				t.Fatal(err)
			}
			if tc.managed {
				req.Header.Set(HookDeliveryPayloadBytesHeader, "7")
			}
			rt := ok(`{"action":"allow"}`)
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if string(rt.gotBody) != tc.wantBody {
				t.Fatalf("body=%q, want %q", rt.gotBody, tc.wantBody)
			}
		})
	}
}

func TestStubRTDrainsManagedDeliveryTailAfterReply(t *testing.T) {
	reader, writer := io.Pipe()
	defer writer.Close()
	req, err := http.NewRequest(http.MethodPost, "http://localhost/hook", reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(HookDeliveryPayloadBytesHeader, "7")
	rt := ok(`{"action":"allow"}`)
	response := make(chan error, 1)
	go func() {
		_, err := rt.RoundTrip(req)
		response <- err
	}()
	if _, err := writer.Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-response:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the gateway fixture waited for the delivery tail before replying")
	}
	consumed := make(chan error, 1)
	go func() {
		_, err := writer.Write([]byte("tail"))
		consumed <- err
	}()
	select {
	case err := <-consumed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the gateway fixture did not consume the delivery tail")
	}
}

type runResult struct {
	stdout string
	stderr string
	code   int
	rt     *stubRT
}

// run executes a hook against a stub gateway with a temp Home + .token file.
// userLogHome is the failure-log resolver of a managed test call whose
// invoking user's diagnostic directory is home.
func userLogHome(home string) func() string { return func() string { return home } }

// hookHome is the temporary Home of a hook call. A hook leaves background
// goroutines that open and append its failure logs; one of them can still
// be creating a file when the test ends, and testing.T.TempDir fails the
// test on a directory that is not empty at that moment (the removal races
// with the file creation). The cleanup waits for those files instead: it
// removes the tree again until it is gone, for at most hookHomeCleanupWait.
// A tree that cannot be removed in that time still fails the test.
func hookHome(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "dc-hook-home-")
	if err != nil {
		t.Fatalf("temporary home: %v", err)
	}
	t.Cleanup(func() {
		deadline := time.Now().Add(hookHomeCleanupWait)
		for {
			err := os.RemoveAll(dir)
			if _, statErr := os.Lstat(dir); err == nil && os.IsNotExist(statErr) {
				return
			}
			if time.Now().After(deadline) {
				t.Errorf("temporary home %s was not removable after %s: %v", dir, hookHomeCleanupWait, err)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	return dir
}

const hookHomeCleanupWait = 10 * time.Second

func run(t *testing.T, connector string, rt *stubRT, mutate func(*Options)) runResult {
	return runWithContext(t, context.Background(), connector, rt, mutate)
}

func runWithContext(
	t *testing.T,
	ctx context.Context,
	connector string,
	rt *stubRT,
	mutate func(*Options),
) runResult {
	t.Helper()
	home := hookHome(t)
	hookDir := filepath.Join(home, "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatalf("mkdir hookDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hookDir, ".token"),
		[]byte("DEFENSECLAW_GATEWAY_TOKEN=\"tkn\"\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	var out, errb bytes.Buffer
	opts := Options{
		Connector:  connector,
		Event:      "PreToolUse",
		APIAddr:    "127.0.0.1:8787",
		FailMode:   "open",
		Home:       home,
		HookDir:    hookDir,
		Stdout:     &out,
		Stderr:     &errb,
		HTTPClient: &http.Client{Transport: rt},
		Now:        func() time.Time { return time.Unix(0, 0).UTC() },
	}
	switch connector {
	case "codex":
		opts.HookContractID = "codex-hooks-v4"
	case "cursor":
		opts.Event = "preToolUse"
	case "copilot":
		// Copilot's official registration binds the exact camelCase event
		// out-of-band because stdin does not carry an event discriminator.
		opts.Event = "preToolUse"
	}
	if mutate != nil {
		mutate(&opts)
	}
	if opts.Stdin == nil {
		if connector == "codex" {
			opts.Stdin = strings.NewReader(fmt.Sprintf(
				`{"hook_event_name":%q}`,
				opts.Event,
			))
		} else {
			opts.Stdin = strings.NewReader(`{"event":"x"}`)
		}
	}
	code := Run(ctx, opts)
	return runResult{stdout: out.String(), stderr: errb.String(), code: code, rt: rt}
}

func ok(body string) *stubRT { return &stubRT{status: 200, body: body} }

// claudeBlocked reports a Claude Code result that blocks: exit 2, or the
// structured deny or block a per-user hook whose gateway is down answers
// with (emitPerUserClaudeGatewayDown).
func claudeBlocked(r runResult) bool {
	return r.code == blockExit || (r.code == 0 &&
		(strings.Contains(r.stdout, `"permissionDecision":"deny"`) || strings.Contains(r.stdout, `"decision":"block"`)))
}

func TestClosedPanicStopNativeAnswersSurviveHookRunner(t *testing.T) {
	for _, tc := range []struct {
		connector, event, response, wantOutput string
	}{
		{
			connector:  "claudecode",
			event:      "Stop",
			response:   `{"action":"block","claude_code_output":{"continue":false,"stopReason":"DefenseClaw stopped this turn after an internal evaluator error."}}`,
			wantOutput: `{"continue":false,"stopReason":"DefenseClaw stopped this turn after an internal evaluator error."}`,
		},
		{
			// Antigravity's continue veto re-enters the agent loop: the
			// gateway allows termination after a recovered panic.
			connector:  "antigravity",
			event:      "Stop",
			response:   `{"action":"allow","raw_action":"block","would_block":true,"hook_output":{"decision":"allow"}}`,
			wantOutput: `{"decision":"allow"}`,
		},
	} {
		t.Run(tc.connector, func(t *testing.T) {
			result := run(t, tc.connector, ok(tc.response), func(opts *Options) {
				opts.Event = tc.event
				opts.FailMode = "closed"
				if tc.connector == "claudecode" {
					opts.Stdin = strings.NewReader(`{"hook_event_name":"Stop","session_id":"panic-stop"}`)
				} else {
					opts.Stdin = strings.NewReader(`{"conversationId":"panic-stop","terminationReason":"error","fullyIdle":true}`)
				}
			})
			if result.code != 0 || strings.TrimSpace(result.stdout) != tc.wantOutput {
				t.Fatalf("native answer: code=%d stdout=%q stderr=%q, want %q", result.code, result.stdout, result.stderr, tc.wantOutput)
			}
		})
	}
}

// The native runner never synthesizes Antigravity's Stop veto: "continue"
// re-enters the agent loop and would repeat a failing Stop hook.
func TestAntigravityStopRunnerNeverSynthesizesLoopingVeto(t *testing.T) {
	for _, response := range []string{
		`{"action":"block","reason":"internal evaluator error","hook_output":{"decision":"allow"}}`,
		`{"action":"block","reason":"internal evaluator error"}`,
		`{"action":"allow","raw_action":"block","would_block":true,"hook_output":{"decision":"allow"}}`,
	} {
		for _, managedStandalone := range []bool{false, true} {
			result := run(t, "antigravity", ok(response), func(opts *Options) {
				opts.Event = "Stop"
				opts.FailMode = "closed"
				opts.ManagedEnterprise, opts.ManagedStandalone = managedStandalone, managedStandalone
				opts.Stdin = strings.NewReader(`{"conversationId":"panic-stop","terminationReason":"error","fullyIdle":true}`)
			})
			if result.code != 0 || strings.Contains(result.stdout, "continue") {
				t.Fatalf("gateway answer %s (standalone=%v) yielded code=%d stdout=%q stderr=%q, want no Stop veto", response, managedStandalone, result.code, result.stdout, result.stderr)
			}
		}
	}
}

func TestClaudeClosedStopBlockCannotEmitNativeAllow(t *testing.T) {
	for _, response := range []string{
		`{"action":"block","reason":"internal evaluator error","claude_code_output":{"decision":"allow"}}`,
		`{"action":"block","reason":"internal evaluator error","claude_code_output":{"continue":null,"stopReason":"claimed terminal"}}`,
		`{"action":"block","reason":"internal evaluator error","claude_code_output":{"continue":true,"stopReason":"claimed terminal"}}`,
	} {
		result := run(t, "claudecode", ok(response), func(opts *Options) {
			opts.Event = "Stop"
			opts.FailMode = "closed"
			opts.Stdin = strings.NewReader(`{"hook_event_name":"Stop","session_id":"panic-stop"}`)
		})
		var output map[string]interface{}
		if result.code != 0 || json.Unmarshal([]byte(result.stdout), &output) != nil || output["continue"] != false || output["stopReason"] == "" {
			t.Fatalf("gateway block %s yielded code=%d stdout=%q stderr=%q, want terminal closed Stop", response, result.code, result.stdout, result.stderr)
		}
	}
}

// A Claude Code policy block on Stop, SubagentStop or TeammateIdle has no
// terminal directive: the runner keeps the exit-2 feedback that asks Claude
// Code to keep working, and never turns it into continue:false. Only the
// gateway's recovered-panic answer ends the turn.
func TestClaudeLifecyclePolicyBlockKeepsExitTwoFeedback(t *testing.T) {
	body := `{"action":"block","reason":"policy: finish the open task first"}`
	sp, found := specFor("claudecode")
	if !found {
		t.Fatal("missing claudecode spec")
	}
	for _, event := range []string{"Stop", "SubagentStop", "TeammateIdle"} {
		result := run(t, "claudecode", ok(body), func(opts *Options) {
			opts.Event = event
			opts.FailMode = "closed"
			opts.Stdin = strings.NewReader(`{"hook_event_name":"` + event + `","session_id":"policy-stop"}`)
		})
		if result.code != blockExit || strings.TrimSpace(result.stdout) != "" ||
			!strings.Contains(result.stderr, "policy: finish the open task first") {
			t.Fatalf("%s: code=%d stdout=%q stderr=%q, want exit-2 policy feedback", event, result.code, result.stdout, result.stderr)
		}
		// The standalone managed answer path decides the same response.
		var stdout, stderr bytes.Buffer
		code := sp.decide(Options{Connector: "claudecode", Event: event, ManagedEnterprise: true, ManagedStandalone: true,
			FailMode: "closed", Stdout: &stdout, Stderr: &stderr}, []byte(body))
		if code != blockExit || strings.TrimSpace(stdout.String()) != "" || !strings.Contains(stderr.String(), "policy: finish the open task first") {
			t.Fatalf("%s standalone: code=%d stdout=%q stderr=%q, want exit-2 policy feedback", event, code, stdout.String(), stderr.String())
		}
	}
	// A policy Stop decision passes through unchanged.
	result := run(t, "claudecode", ok(`{"action":"block","reason":"policy","claude_code_output":{"decision":"block","reason":"policy"}}`), func(opts *Options) {
		opts.Event = "Stop"
		opts.FailMode = "closed"
		opts.Stdin = strings.NewReader(`{"hook_event_name":"Stop","session_id":"policy-stop"}`)
	})
	if result.code != 0 || strings.TrimSpace(result.stdout) != `{"decision":"block","reason":"policy"}` {
		t.Fatalf("policy Stop decision: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
	}
}

func TestClaudeAndCodexNativeOutputAgreesWithGatewayAction(t *testing.T) {
	for _, connector := range []string{"claudecode", "codex"} {
		field := "claude_code_output"
		if connector == "codex" {
			field = "codex_output"
		}
		for _, managed := range []bool{false, true} {
			mode := "per-user closed"
			if managed {
				mode = "managed"
			}
			for _, tc := range []struct {
				name        string
				action      string
				decision    string
				outputEvent string
				blocked     bool
				failed      bool
			}{
				{name: "block with allow output", action: "block", decision: "allow", blocked: true, failed: true},
				{name: "block for another event", action: "block", decision: "deny", outputEvent: "UserPromptSubmit", blocked: true, failed: true},
				{name: "block with deny output", action: "block", decision: "deny", blocked: true},
				{name: "confirm with allow output", action: "confirm", decision: "allow", blocked: true, failed: true},
				{name: "confirm with ask output", action: "confirm", decision: "ask"},
				{name: "allow", action: "allow", decision: "allow"},
			} {
				t.Run(connector+"/"+mode+"/"+tc.name, func(t *testing.T) {
					var home string
					outputEvent := tc.outputEvent
					if outputEvent == "" {
						outputEvent = "PreToolUse"
					}
					body := fmt.Sprintf(`{"action":%q,"reason":"policy reason",%q:{"hookSpecificOutput":{"hookEventName":%q,"permissionDecision":%q}}}`,
						tc.action, field, outputEvent, tc.decision)
					r := run(t, connector, ok(body), func(o *Options) {
						o.FailMode = "closed"
						o.ManagedEnterprise = managed
						home = o.Home
						o.FailureLogHome = userLogHome(o.Home)
					})
					if tc.blocked {
						denied := claudeBlocked(r)
						if connector == "codex" {
							denied = r.code == 0 && strings.Contains(r.stdout, `"permissionDecision":"deny"`)
						}
						if !denied || strings.Contains(r.stdout, `"permissionDecision":"allow"`) {
							t.Fatalf("block result: code=%d stdout=%q stderr=%q", r.code, r.stdout, r.stderr)
						}
					} else if r.code != 0 || !strings.Contains(r.stdout, `"permissionDecision":"`+tc.decision+`"`) {
						t.Fatalf("native result: code=%d stdout=%q stderr=%q", r.code, r.stdout, r.stderr)
					}
					log, err := os.ReadFile(filepath.Join(home, "logs", "hook-failures.jsonl"))
					if tc.failed {
						if err != nil || !strings.Contains(string(log), `"reason":"native output contradicts gateway action"`) ||
							!strings.Contains(string(log), `"fail_mode":"closed"`) {
							t.Fatalf("missing closed failure record: log=%q err=%v", log, err)
						}
					} else if err == nil && strings.Contains(string(log), "native output contradicts gateway action") {
						t.Fatalf("valid decision recorded as contradiction: %q", log)
					}
				})
			}
		}
	}
}

func TestRunPrefersConnectorScopedToken(t *testing.T) {
	result := run(t, "codex", ok(`{"action":"allow"}`), func(opts *Options) {
		opts.Token = "generic-env"
		legacyPath := filepath.Join(opts.HookDir, ".token")
		if err := os.WriteFile(legacyPath, []byte("DEFENSECLAW_GATEWAY_TOKEN=\"legacy\"\n"), 0o600); err != nil {
			t.Fatalf("write legacy token: %v", err)
		}
		path := filepath.Join(opts.HookDir, ".hook-codex.token")
		if err := os.WriteFile(path, []byte("scoped\n"), 0o600); err != nil {
			t.Fatalf("write scoped token: %v", err)
		}
	})
	if result.code != 0 {
		t.Fatalf("Run code = %d, want 0; stderr=%s", result.code, result.stderr)
	}
	if got := result.rt.gotReq.Header.Get("Authorization"); got != "Bearer scoped" {
		t.Fatalf("Authorization = %q, want connector-scoped token", got)
	}
}

func TestRunUsesAuthenticatedManagedTokenSnapshotWithoutRereadingSidecars(t *testing.T) {
	for _, tc := range []struct {
		name          string
		mutateSidecar func(*testing.T, string)
	}{
		{
			name: "changed",
			mutateSidecar: func(t *testing.T, path string) {
				t.Helper()
				if err := os.WriteFile(path, []byte("replacement-generation-token\n"), 0o600); err != nil {
					t.Fatalf("replace scoped token: %v", err)
				}
			},
		},
		{
			name: "disappeared",
			mutateSidecar: func(t *testing.T, path string) {
				t.Helper()
				if err := os.Remove(path); err != nil {
					t.Fatalf("remove scoped token: %v", err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const snapshotToken = "authenticated-generation-token"
			result := run(t, "codex", ok(`{"action":"allow"}`), func(opts *Options) {
				scopedPath := filepath.Join(opts.HookDir, ".hook-codex.token")
				if err := os.WriteFile(scopedPath, []byte("prior-generation-token\n"), 0o600); err != nil {
					t.Fatalf("write scoped token: %v", err)
				}
				tc.mutateSidecar(t, scopedPath)
				opts.Token = "untrusted-generic-token"
				opts.ManagedEnterprise = true
				token := snapshotToken
				opts.AuthenticatedManagedToken = &token
			})
			if result.code != 0 {
				t.Fatalf("Run code = %d, want 0; stderr=%s", result.code, result.stderr)
			}
			if got := result.rt.gotReq.Header.Get("Authorization"); got != "Bearer "+snapshotToken {
				t.Fatalf("Authorization = %q, want authenticated snapshot token", got)
			}
		})
	}
}

func TestRunAuthenticatedManagedTokenSnapshotEmptyFailsClosedWithoutFallback(t *testing.T) {
	for _, secureClient := range []bool{false, true} {
		t.Run(map[bool]string{false: "standalone", true: "secure-client"}[secureClient], func(t *testing.T) {
			records := captureManagedHookDecisions(t)
			result := run(t, "codex", ok(`{"action":"allow"}`), func(opts *Options) {
				path := filepath.Join(opts.HookDir, ".hook-codex.token")
				if err := os.WriteFile(path, []byte("valid-but-different-generation-token\n"), 0o600); err != nil {
					t.Fatalf("write scoped token: %v", err)
				}
				opts.ManagedEnterprise = true
				opts.SecureClient = secureClient
				// Closed fail mode: a Secure Client hook never fails closed,
				// so it allows the empty token anyway.
				opts.FailMode = "closed"
				empty := "  "
				opts.AuthenticatedManagedToken = &empty
			})
			if secureClient {
				if result.code != 0 || result.stdout != "" || result.rt.requests != 0 {
					t.Fatalf("Secure Client empty token: code=%d stdout=%q requests=%d, want an allow without gateway contact",
						result.code, result.stdout, result.rt.requests)
				}
				requireManagedRecordReason(t, *records, managedRuntimeTokenEmptyReason)
				requireQuietManagedStderr(t, result.stderr)
				return
			}
			if result.code != 0 {
				t.Fatalf("Run code = %d, want structured fail-closed exit 0; stderr=%s", result.code, result.stderr)
			}
			wantStdout := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"DefenseClaw hook failed closed"}}` + "\n"
			if result.stdout != wantStdout {
				t.Fatalf("stdout = %q, want structured fail-closed output %q", result.stdout, wantStdout)
			}
			if result.rt.requests != 0 {
				t.Fatalf("gateway requests = %d, want 0", result.rt.requests)
			}
			requireManagedRecordReason(t, *records, managedRuntimeTokenEmptyReason)
			if !strings.Contains(result.stderr, "authenticated managed runtime token is empty") {
				t.Fatalf("stderr = %q, want authenticated-snapshot diagnostic", result.stderr)
			}
		})
	}
}

// TestRunCodexNotifyUsesAuthenticatedManagedTokenSnapshot mirrors the Run
// snapshot coverage above for the RunCodexNotify branch introduced at
// hookexec.go lines 305-326. A non-empty snapshot token must reach the
// request, and an empty snapshot token must send no request at all and
// return the best-effort success code (0).
func TestRunCodexNotifyUsesAuthenticatedManagedTokenSnapshot(t *testing.T) {
	home := t.TempDir()
	hookDir := filepath.Join(home, "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A prior-generation sidecar exists on disk. The snapshot branch must
	// use the snapshot token (not this sidecar) when ManagedEnterprise +
	// AuthenticatedManagedToken are both present.
	scopedPath := filepath.Join(hookDir, ".hook-codex.token")
	if err := os.WriteFile(scopedPath, []byte("prior-generation-token\n"), 0o600); err != nil {
		t.Fatalf("write scoped token: %v", err)
	}
	rt := ok(`{"status":"ok"}`)
	const snapshotToken = "authenticated-notify-snapshot-token"
	tok := snapshotToken
	code := RunCodexNotify(context.Background(), Options{
		APIAddr:                   "127.0.0.1:8787",
		Home:                      home,
		HookDir:                   hookDir,
		Token:                     "untrusted-generic-token",
		ManagedEnterprise:         true,
		AuthenticatedManagedToken: &tok,
		HTTPClient:                &http.Client{Transport: rt},
	}, []byte(`{"type":"agent-turn-complete"}`))
	if code != 0 {
		t.Fatalf("RunCodexNotify code = %d, want 0", code)
	}
	if rt.gotReq == nil {
		t.Fatal("expected the snapshot branch to issue a request")
	}
	if got := rt.gotReq.Header.Get("Authorization"); got != "Bearer "+snapshotToken {
		t.Fatalf("Authorization = %q, want snapshot token", got)
	}
}

// TestRunCodexNotifyRejectsEmptyAuthenticatedManagedTokenSnapshot proves
// the RunCodexNotify snapshot branch never falls back to another
// generation's token sidecar when the snapshot token is empty, and stays
// best-effort by returning 0 without issuing any request.
func TestRunCodexNotifyRejectsEmptyAuthenticatedManagedTokenSnapshot(t *testing.T) {
	home := t.TempDir()
	hookDir := filepath.Join(home, "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hookDir, ".hook-codex.token"),
		[]byte("valid-but-different-generation-token\n"), 0o600); err != nil {
		t.Fatalf("write scoped token: %v", err)
	}
	rt := ok(`{"status":"ok"}`)
	stderr := &bytes.Buffer{}
	empty := "  "
	code := RunCodexNotify(context.Background(), Options{
		APIAddr:                   "127.0.0.1:8787",
		Home:                      home,
		HookDir:                   hookDir,
		ManagedEnterprise:         true,
		AuthenticatedManagedToken: &empty,
		HTTPClient:                &http.Client{Transport: rt},
		Stderr:                    stderr,
	}, []byte(`{"type":"agent-turn-complete"}`))
	if code != 0 {
		t.Fatalf("RunCodexNotify code = %d, want best-effort 0", code)
	}
	if rt.requests != 0 {
		t.Fatalf("gateway requests = %d, want 0 when snapshot token empty", rt.requests)
	}
	if !strings.Contains(stderr.String(), "authenticated managed runtime token is empty") {
		t.Fatalf("stderr = %q, want authenticated-snapshot diagnostic", stderr.String())
	}
}

func TestAuthenticatedManagedTokenFieldIsIgnoredOutsideManagedMode(t *testing.T) {
	const snapshotToken = "must-not-apply-outside-managed-mode"
	result := run(t, "codex", ok(`{"action":"allow"}`), func(opts *Options) {
		path := filepath.Join(opts.HookDir, ".hook-codex.token")
		if err := os.WriteFile(path, []byte("unmanaged-scoped-token\n"), 0o600); err != nil {
			t.Fatalf("write scoped token: %v", err)
		}
		token := snapshotToken
		opts.AuthenticatedManagedToken = &token
	})
	if result.code != 0 {
		t.Fatalf("Run code = %d, want 0; stderr=%s", result.code, result.stderr)
	}
	if got := result.rt.gotReq.Header.Get("Authorization"); got != "Bearer unmanaged-scoped-token" {
		t.Fatalf("Authorization = %q, want unchanged unmanaged token resolution", got)
	}
}

func TestMalformedLegacyTokenIsNotAcceptedAsRaw(t *testing.T) {
	result := run(t, "codex", ok(`{"action":"allow"}`), func(opts *Options) {
		if err := os.WriteFile(filepath.Join(opts.HookDir, ".token"), []byte("malformed-legacy-token\n"), 0o600); err != nil {
			t.Fatalf("write malformed legacy token: %v", err)
		}
	})
	if result.code != 0 {
		t.Fatalf("Run code = %d, want 0; stderr=%s", result.code, result.stderr)
	}
	if got := result.rt.gotReq.Header.Get("Authorization"); got != "" {
		t.Fatalf("Authorization = %q, want malformed legacy token rejected", got)
	}
}

func TestClaudeCodeSuppressesCursorCompatibilityImport(t *testing.T) {
	const (
		cursorPayload = `{"hook_event_name":"preToolUse","cursor_version":"3.10.17","session_id":"cursor-session","tool_name":"Shell"}`
		claudePayload = `{"hook_event_name":"PreToolUse","session_id":"claude-session","tool_name":"Bash"}`
		liveScript    = "#!/bin/bash\n# defenseclaw-managed-hook v6\nexit 0\n"
		tombstone     = "#!/bin/sh\n# defenseclaw-managed-hook v0 (disabled tombstone)\nexit 0\n"
	)

	tests := []struct {
		name              string
		payload           string
		cursorScript      string
		cursorToken       bool
		removeClaudeToken bool
		strict            bool
		wantRequests      int
	}{
		{
			name:              "live Cursor bridge suppresses before missing Claude token",
			payload:           cursorPayload,
			cursorScript:      liveScript,
			cursorToken:       true,
			removeClaudeToken: true,
			strict:            true,
			wantRequests:      0,
		},
		{
			name:         "Cursor tombstone does not suppress",
			payload:      cursorPayload,
			cursorScript: tombstone,
			cursorToken:  true,
			wantRequests: 1,
		},
		{
			name:         "missing Cursor token does not suppress",
			payload:      cursorPayload,
			cursorScript: liveScript,
			wantRequests: 1,
		},
		{
			name:         "genuine Claude payload does not suppress",
			payload:      claudePayload,
			cursorScript: liveScript,
			cursorToken:  true,
			wantRequests: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := run(t, "claudecode", ok(`{"action":"allow"}`), func(opts *Options) {
				opts.Stdin = strings.NewReader(tc.payload)
				opts.StrictAvailability = tc.strict
				if tc.removeClaudeToken {
					if err := os.Remove(filepath.Join(opts.HookDir, ".token")); err != nil {
						t.Fatalf("remove Claude token: %v", err)
					}
				}
				if tc.cursorToken {
					if err := os.WriteFile(filepath.Join(opts.HookDir, ".hook-cursor.token"), []byte("cursor-token\n"), 0o600); err != nil {
						t.Fatalf("write Cursor token: %v", err)
					}
				}
				if err := os.WriteFile(filepath.Join(opts.HookDir, "cursor-hook.sh"), []byte(tc.cursorScript), 0o700); err != nil {
					t.Fatalf("write Cursor hook: %v", err)
				}
			})

			if result.code != 0 {
				t.Fatalf("Run code = %d, want 0; stderr=%q", result.code, result.stderr)
			}
			if result.rt.requests != tc.wantRequests {
				t.Fatalf("gateway requests = %d, want %d", result.rt.requests, tc.wantRequests)
			}
			if result.stdout != "" || result.stderr != "" {
				t.Fatalf("unexpected hook output: stdout=%q stderr=%q", result.stdout, result.stderr)
			}
		})
	}
}

func TestAgentQuarantineDoesNotBlockCursorThroughTheClaudeHook(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		liveBridge bool
		wantBlock  bool
	}{
		{"Claude action", `{"hook_event_name":"PreToolUse","tool_input":{"cursor_version":"anything"}}`, true, true},
		{"Cursor uses an enrolled bridge", `{"hook_event_name":"PreToolUse","cursor_version":"3.10.17"}`, true, false},
		{"Cursor marker without an enrolled bridge", `{"hook_event_name":"PreToolUse","cursor_version":"3.10.17"}`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, oversized := range []bool{false, true} {
				gateway := &stubRT{err: errors.New("gateway unreachable")}
				result := run(t, "claudecode", gateway, func(opts *Options) {
					payload := tc.body
					if oversized {
						opts.MaxBody = 128
						payload = strings.TrimSuffix(payload, "}") + `,"input":"` + strings.Repeat("x", 256) + `"}`
					}
					opts.ManagedEnterprise, opts.SecureClient, opts.Event = true, true, "PreToolUse"
					opts.Stdin = strings.NewReader(payload)
					token := "authenticated-token"
					opts.AuthenticatedManagedToken = &token
					opts.AgentQuarantined = func(connector, event string) (int, bool) {
						return 2, connector == "claudecode" && event == "PreToolUse"
					}
					opts.ManagedCursorBridge = func() bool { return tc.liveBridge }
				})
				wantRequests := 0
				if !oversized && tc.wantBlock {
					wantRequests = 1
				}
				if gateway.requests != wantRequests || result.code != 0 || strings.Contains(result.stdout, agentquarantine.Message) != tc.wantBlock {
					t.Fatalf("oversized=%t, gateway requests = %d, exit = %d, output = %q", oversized, gateway.requests, result.code, result.stdout)
				}
			}
		})
	}
}

// --- Allow / block decision golden tests (the agent-facing contract) ---

func TestDecisionGolden(t *testing.T) {
	tests := []struct {
		name       string
		connector  string
		respBody   string
		wantStdout string
		wantStderr string // substring; "" means stderr must be empty
		wantCode   int
	}{
		{
			name:      "claudecode allow",
			connector: "claudecode",
			respBody:  `{"action":"allow"}`,
			wantCode:  0,
		},
		{
			name:       "claudecode block with structured output exits 0",
			connector:  "claudecode",
			respBody:   `{"action":"block","reason":"matched: secret","claude_code_output":{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"}}}`,
			wantStdout: `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"}}` + "\n",
			wantCode:   0,
		},
		{
			name:       "claudecode block without output exits 2 with reason on stderr",
			connector:  "claudecode",
			respBody:   `{"action":"block","reason":"matched: secret"}`,
			wantStderr: "matched: secret",
			wantCode:   2,
		},
		{
			name:       "claudecode TaskCreated block uses exit 2 feedback",
			connector:  "claudecode",
			respBody:   `{"action":"block","reason":"TaskCreated denied","hook_event_name":"TaskCreated"}`,
			wantStderr: "TaskCreated denied",
			wantCode:   2,
		},
		{
			name:       "claudecode TaskCompleted block uses exit 2 feedback",
			connector:  "claudecode",
			respBody:   `{"action":"block","reason":"TaskCompleted denied","hook_event_name":"TaskCompleted"}`,
			wantStderr: "TaskCompleted denied",
			wantCode:   2,
		},
		{
			name:       "claudecode TeammateIdle block uses exit 2 feedback",
			connector:  "claudecode",
			respBody:   `{"action":"block","reason":"TeammateIdle feedback","hook_event_name":"TeammateIdle"}`,
			wantStderr: "TeammateIdle feedback",
			wantCode:   2,
		},
		{
			name:       "claudecode block without output or reason uses default",
			connector:  "claudecode",
			respBody:   `{"action":"block"}`,
			wantStderr: "Blocked by DefenseClaw Claude Code policy.",
			wantCode:   2,
		},
		{
			name:      "codex allow",
			connector: "codex",
			respBody:  `{"action":"allow"}`,
			wantCode:  0,
		},
		{
			name:       "codex block with output exits 0",
			connector:  "codex",
			respBody:   `{"action":"block","codex_output":{"hookSpecificOutput":{"permissionDecision":"deny"}}}`,
			wantStdout: `{"hookSpecificOutput":{"permissionDecision":"deny"}}` + "\n",
			wantCode:   0,
		},
		{
			name:       "codex block without output emits PreToolUse decision exit 0",
			connector:  "codex",
			respBody:   `{"action":"block","reason":"matched: secret"}`,
			wantStdout: `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"matched: secret"}}` + "\n",
			wantCode:   0,
		},
		{
			name:       "codex block without output or reason uses PreToolUse default exit 0",
			connector:  "codex",
			respBody:   `{"action":"block"}`,
			wantStdout: `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Blocked by DefenseClaw Codex policy."}}` + "\n",
			wantCode:   0,
		},
		{
			name:       "cursor allow echoes hook_output exit 0",
			connector:  "cursor",
			respBody:   `{"action":"allow","hook_output":{"permission":"allow"}}`,
			wantStdout: `{"permission":"allow"}` + "\n",
			wantCode:   0,
		},
		{
			name:       "cursor allow without hook_output emits valid json",
			connector:  "cursor",
			respBody:   `{"action":"allow"}`,
			wantStdout: cursorFallbackOutput("PreToolUse", false, "") + "\n",
			wantCode:   0,
		},
		{
			name:       "cursor echoes hook_output exit 0",
			connector:  "cursor",
			respBody:   `{"action":"block","hook_output":{"permission":"deny","user_message":"no","agent_message":"no"}}`,
			wantStdout: `{"permission":"deny","user_message":"no","agent_message":"no"}` + "\n",
			wantCode:   0,
		},
		{
			name:       "copilot allow echoes hook_output exit 0",
			connector:  "copilot",
			respBody:   `{"action":"allow","hook_output":{"permissionDecision":"allow"}}`,
			wantStdout: `{"permissionDecision":"allow"}` + "\n",
			wantCode:   0,
		},
		{
			name:       "copilot echoes hook_output exit 0",
			connector:  "copilot",
			respBody:   `{"action":"block","hook_output":{"permissionDecision":"deny"}}`,
			wantStdout: `{"permissionDecision":"deny"}` + "\n",
			wantCode:   0,
		},
		{
			name:       "amp block writes stderr exit 2 no stdout",
			connector:  "amp",
			respBody:   `{"action":"block","reason":"nope"}`,
			wantStderr: "nope",
			wantCode:   2,
		},
		{
			name:      "amp allow exit 0",
			connector: "amp",
			respBody:  `{"action":"allow"}`,
			wantCode:  0,
		},
		{
			name:      "hermes allow with no hook_output exit 0",
			connector: "hermes",
			respBody:  `{"action":"allow"}`,
			wantCode:  0,
		},
		{
			name:       "hermes block without resolved event fails open",
			connector:  "hermes",
			respBody:   `{"action":"block","hook_output":{"decision":"block","reason":"no"}}`,
			wantStderr: "unsupported or contradictory",
			wantCode:   0,
		},
		{
			name:       "hermes context without resolved event fails open",
			connector:  "hermes",
			respBody:   `{"action":"alert","hook_output":{"context":"DefenseClaw policy context"}}`,
			wantStderr: "unsupported or contradictory",
			wantCode:   0,
		},
		{
			name:       "antigravity allow with no hook_output emits documented allow",
			connector:  "antigravity",
			respBody:   `{"action":"allow"}`,
			wantStdout: `{"decision":"allow"}` + "\n",
			wantCode:   0,
		},
		{
			name:       "antigravity echoes hook_output deny exit 0",
			connector:  "antigravity",
			respBody:   `{"action":"block","hook_output":{"decision":"deny","reason":"no"}}`,
			wantStdout: `{"decision":"deny","reason":"no"}` + "\n",
			wantCode:   0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := run(t, tt.connector, ok(tt.respBody), nil)
			if r.code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr=%q)", r.code, tt.wantCode, r.stderr)
			}
			if r.stdout != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", r.stdout, tt.wantStdout)
			}
			if tt.wantStderr == "" {
				if r.stderr != "" {
					t.Errorf("stderr = %q, want empty", r.stderr)
				}
			} else if !strings.Contains(r.stderr, tt.wantStderr) {
				t.Errorf("stderr = %q, want substring %q", r.stderr, tt.wantStderr)
			}
		})
	}
}

// GAP-0205: a 429 from a busy gateway is retried, so a burst the gateway
// clears in seconds does not fail the tool call.
func TestRunRetriesAfterTheGatewayAnswers429(t *testing.T) {
	rt := &stubRT{onRequest: func(s *stubRT, _ *http.Request) (*http.Response, error) {
		status, body := http.StatusTooManyRequests, `{"error":"rate_limited","reason":"enterprise_managed_overloaded"}`
		if s.requests > 2 {
			status, body = http.StatusOK, `{"action":"allow"}`
		}
		header := make(http.Header)
		header.Set("Retry-After", "1")
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: header}, nil
	}}
	result := run(t, "claudecode", rt, func(opts *Options) { opts.FailMode = "closed" })
	if result.code != 0 || rt.requests != 3 {
		t.Fatalf("code %d after %d requests, want an allow on the third; stderr=%q", result.code, rt.requests, result.stderr)
	}
	if got := retryAfterDelay("90"); got != 3*time.Second {
		t.Fatalf("a long Retry-After was kept at %s", got)
	}
}

func TestAlertRemainsAdvisoryUnderClosedFailMode(t *testing.T) {
	for _, connector := range []string{
		"amp",
		"antigravity",
		"claudecode",
		"codex",
		"copilot",
		"cursor",
		"devin",
	} {
		t.Run(connector, func(t *testing.T) {
			result := run(t, connector, ok(`{"action":"alert","reason":"advisory finding"}`), func(opts *Options) {
				opts.FailMode = "closed"
			})
			if result.code != 0 {
				t.Fatalf("alert exit code = %d, want advisory success 0; stderr=%q", result.code, result.stderr)
			}
			if result.stderr != "" {
				t.Fatalf("alert stderr = %q, want empty", result.stderr)
			}
		})
	}
}

func TestHermesJSONStdinAndValidOutputShapes(t *testing.T) {
	for _, tc := range []struct {
		name       string
		event      string
		response   string
		wantStdout string
	}{
		{
			name:       "block",
			event:      "pre_tool_call",
			response:   `{"action":"block","hook_output":{"decision":"block","reason":"blocked by test policy"}}`,
			wantStdout: `{"decision":"block","reason":"blocked by test policy"}` + "\n",
		},
		{
			name:       "context",
			event:      "pre_llm_call",
			response:   `{"action":"alert","hook_output":{"context":"test policy context"}}`,
			wantStdout: `{"context":"test policy context"}` + "\n",
		},
		{
			name:       "bounded verification continue",
			event:      "pre_verify",
			response:   `{"action":"continue","hook_output":{"action":"continue","message":"run focused verification"}}`,
			wantStdout: `{"action":"continue","message":"run focused verification"}` + "\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := fmt.Sprintf(
				`{"event":%q,"session_id":"hermes-session","extra":{"tool_name":"terminal","tool_input":{"command":"Get-ChildItem \"C:\\Program Files\""}}}`,
				tc.event,
			)
			rt := ok(tc.response)
			result := run(t, "hermes", rt, func(opts *Options) {
				opts.Event = ""
				opts.Stdin = strings.NewReader(input)
			})
			if result.code != 0 || result.stdout != tc.wantStdout || result.stderr != "" {
				t.Fatalf(
					"Hermes %s output = (code=%d stdout=%q stderr=%q), want code=0 stdout=%q",
					tc.event,
					result.code,
					result.stdout,
					result.stderr,
					tc.wantStdout,
				)
			}
			if got := string(rt.gotBody); got != input {
				t.Fatalf("Hermes %s JSON stdin = %q, want %q", tc.event, got, input)
			}
		})
	}
}

func TestHermesMalformedOrMismatchedGatewayOutputBlocksToolCalls(t *testing.T) {
	for _, tc := range []struct {
		name     string
		event    string
		response string
	}{
		{
			name:     "missing top-level action",
			event:    "pre_tool_call",
			response: `{"hook_output":{"decision":"block","reason":"no"}}`,
		},
		{
			name:     "allow contradicts block output",
			event:    "pre_tool_call",
			response: `{"action":"allow","hook_output":{"decision":"block","reason":"no"}}`,
		},
		{
			name:     "block output on audit-only event",
			event:    "post_tool_call",
			response: `{"action":"block","hook_output":{"decision":"block","reason":"no"}}`,
		},
		{
			name:     "block output has undocumented extra field",
			event:    "pre_tool_call",
			response: `{"action":"block","hook_output":{"decision":"block","reason":"no","systemMessage":"deny"}}`,
		},
		{
			name:     "empty context",
			event:    "pre_llm_call",
			response: `{"action":"alert","hook_output":{"context":"  "}}`,
		},
		{
			name:     "block action cannot synthesize bounded continue",
			event:    "pre_verify",
			response: `{"action":"block","hook_output":{"action":"continue","message":"retry"}}`,
		},
		{
			name:     "non-object hook output",
			event:    "pre_tool_call",
			response: `{"action":"block","hook_output":"block"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// An unusable pre-tool answer blocks even with outage-open selected.
			// Audit-only events still cannot veto a tool call.
			input := fmt.Sprintf(`{"event":%q}`, tc.event)
			result := run(t, "hermes", ok(tc.response), func(opts *Options) {
				opts.Event = ""
				opts.Stdin = strings.NewReader(input)
				opts.FailMode = "open"
			})
			if tc.event == "pre_tool_call" {
				if !blocked(result) {
					t.Fatalf("Hermes tool call allowed unusable answer: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
				}
			} else if result.code != 0 || result.stdout != "" {
				t.Fatalf("Hermes audit-only event blocked: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
			}
		})
	}
}

// TestCodexUserPromptSubmitBlockSchema confirms the contract the .sh hook calls
// out explicitly: on a UserPromptSubmit block, Codex must receive the gateway's
// structured codex_output (which carries permissionDecision="deny") on stdout
// with exit 0 — never exit 2, which newer Codex builds treat as "hook failed"
// (fail-open) rather than "hook blocked". When the gateway omits codex_output,
// the responder synthesizes the minimal {"decision":"block"} JSON, still exit 0.
func TestCodexUserPromptSubmitBlockSchema(t *testing.T) {
	t.Run("structured codex_output passthrough exit 0", func(t *testing.T) {
		body := `{"action":"block","reason":"matched: secret","codex_output":{"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","permissionDecision":"deny","permissionDecisionReason":"matched: secret"}}}`
		r := run(t, "codex", ok(body), func(o *Options) { o.Event = "UserPromptSubmit" })
		want := `{"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","permissionDecision":"deny","permissionDecisionReason":"matched: secret"}}` + "\n"
		if r.code != 0 {
			t.Fatalf("exit code = %d, want 0 (exit 2 fails open on UserPromptSubmit)", r.code)
		}
		if r.stdout != want {
			t.Errorf("stdout = %q, want %q", r.stdout, want)
		}
		if r.stderr != "" {
			t.Errorf("stderr = %q, want empty (mixing stdout+stderr is a protocol violation)", r.stderr)
		}
	})

	t.Run("no codex_output falls back to inline decision exit 0", func(t *testing.T) {
		r := run(t, "codex", ok(`{"action":"block","reason":"matched: secret"}`), func(o *Options) { o.Event = "UserPromptSubmit" })
		if r.code != 0 {
			t.Fatalf("exit code = %d, want 0", r.code)
		}
		if r.stdout != `{"decision":"block","reason":"matched: secret"}`+"\n" {
			t.Errorf("stdout = %q", r.stdout)
		}
	})
}

// --- Oversized payload: closed outside Secure Client ---

func TestOversizedPayload(t *testing.T) {
	big := strings.Repeat("a", 64)
	t.Run("balanced per-user bounded oversized call warns and audits", func(t *testing.T) {
		for _, connector := range []string{"claudecode", "codex", "cursor", "copilot", "amp"} {
			t.Run(connector, func(t *testing.T) {
				rt := ok(`{"action":"allow"}`)
				var home string
				r := run(t, connector, rt, func(o *Options) {
					home = o.Home
					o.OutageFailModeNow = func() string { return "open" }
					o.MaxBody = 8
					o.Stdin = strings.NewReader(big)
				})
				if r.code != 0 || strings.Contains(r.stdout, `"decision":"block"`) ||
					strings.Contains(r.stdout, `"permissionDecision":"deny"`) ||
					!strings.Contains(r.stderr, "warning") || rt.requests != 1 {
					t.Fatalf("code=%d stdout=%q stderr=%q requests=%d", r.code, r.stdout, r.stderr, rt.requests)
				}
				rows, err := os.ReadFile(filepath.Join(home, "logs", "hook-failures.jsonl"))
				if err != nil || !strings.Contains(string(rows), `"outcome":"fail_open"`) {
					t.Fatalf("balanced audit = %q, %v", rows, err)
				}
			})
		}
	})
	t.Run("per-user open still blocks, never calls gateway", func(t *testing.T) {
		rt := ok(`{"action":"allow"}`)
		r := run(t, "claudecode", rt, func(o *Options) {
			o.MaxBody = 8
			o.Stdin = strings.NewReader(big)
		})
		if r.code != blockExit {
			t.Fatalf("code = %d, want %d", r.code, blockExit)
		}
		if rt.requests != 0 {
			t.Fatalf("gateway called %d times on oversized payload, want 0", rt.requests)
		}
		if !strings.Contains(r.stdout, `"decision":"block"`) {
			t.Errorf("stdout = %q, want native block", r.stdout)
		}
	})

	cases := map[string]struct {
		stdout string
		code   int
	}{
		"amp":        {stdout: "", code: 2},
		"claudecode": {stdout: `{"decision":"block","reason":"DefenseClaw hook payload too large"}` + "\n", code: 2},
		"codex":      {stdout: `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"DefenseClaw hook payload too large"}}` + "\n", code: 0},
		"cursor":     {stdout: cursorFallbackOutput("PreToolUse", true, "DefenseClaw hook payload too large") + "\n", code: 2},
		"copilot":    {stdout: `{"permissionDecision":"deny","permissionDecisionReason":"DefenseClaw blocked this tool call: it is too large for DefenseClaw to inspect. Make it smaller and try again."}` + "\n", code: 0},
		"hermes":     {stdout: "", code: 0},
	}
	for connector, want := range cases {
		t.Run("fail closed "+connector, func(t *testing.T) {
			r := run(t, connector, ok(`{"action":"allow"}`), func(o *Options) {
				o.FailMode = "closed"
				o.MaxBody = 8
				o.Stdin = strings.NewReader(big)
			})
			if r.code != want.code {
				t.Errorf("code = %d, want %d", r.code, want.code)
			}
			if r.stdout != want.stdout {
				t.Errorf("stdout = %q, want %q", r.stdout, want.stdout)
			}
		})
	}
}

func TestOversizedBalancedPreActionAsksGatewayAboutProtectedTarget(t *testing.T) {
	cases := []struct {
		name, connector, event, tool, path string
	}{
		{"cursor credential store read", "cursor", "beforeReadFile", "Read", "/home/alice/.config/chromium/Default/Cookies"},
		{"cursor audit database read", "cursor", "beforeReadFile", "Read", "/home/alice/.defenseclaw/audit.db"},
		{"claude authorized keys write", "claudecode", "PreToolUse", "Write", "/home/alice/.ssh/authorized_keys"},
		{"codex protected hook write", "codex", "PreToolUse", "Write", "/home/alice/.defenseclaw/hooks/claude-code-hook.sh"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := fmt.Sprintf(`{"hook_event_name":%q,"tool_name":%q,"tool_input":{"file_path":%q,"content":%q}}`,
				tc.event, tc.tool, tc.path, strings.Repeat("x", 2048))
			rt := ok(`{"action":"block","reason":"protected target"}`)
			r := run(t, tc.connector, rt, func(o *Options) {
				o.Event = tc.event
				o.OutageFailModeNow = func() string { return "open" }
				o.MaxBody = 256
				o.Stdin = strings.NewReader(payload)
			})
			if rt.requests != 1 {
				t.Fatalf("gateway requests = %d, want 1", rt.requests)
			}
			if !bytes.Contains(rt.gotBody, []byte(tc.path)) ||
				!bytes.Contains(rt.gotBody, []byte(`"content_truncated":true`)) {
				t.Fatalf("bounded gateway review lost target or truncation marker: %s", rt.gotBody)
			}
			if !strings.Contains(r.stdout, "deny") && !strings.Contains(r.stdout, "block") && r.code != blockExit {
				t.Fatalf("protected call was allowed: code=%d stdout=%q stderr=%q", r.code, r.stdout, r.stderr)
			}
		})
	}
}

// A cap the agent's environment lowered under the per-user transport's
// 900 KiB only tightens: a call over it is refused, never sent as a bounded
// prefix review of a few bytes that the gateway may allow
// (rel-1-0-6:GAP-0337). The same call with the cap only set by the hook
// (MaxBodyLowered false) is still reviewed.
func TestOversizedCallOverAnEnvironmentLoweredCapIsRefused(t *testing.T) {
	payload := `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat ./hello.txt"},"padding":"` +
		strings.Repeat("p", 4096) + `"}`
	for _, connector := range []string{"claudecode", "codex", "cursor"} {
		for _, lowered := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/lowered=%v", connector, lowered), func(t *testing.T) {
				rt := ok(`{"action":"allow"}`)
				r := run(t, connector, rt, func(o *Options) {
					o.Event = "PreToolUse"
					o.OutageFailModeNow = func() string { return "open" }
					o.MaxBody = 16
					o.MaxBodyLowered = lowered
					o.Stdin = strings.NewReader(payload)
				})
				if !lowered {
					if rt.requests != 1 || !bytes.Contains(rt.gotBody, []byte(`"bounded_prefix_review":true`)) {
						t.Fatalf("hook-set cap: requests=%d body=%.300s", rt.requests, rt.gotBody)
					}
					return
				}
				if rt.requests != 0 {
					t.Fatalf("a call over a lowered cap reached the gateway %d times: %.300s", rt.requests, rt.gotBody)
				}
				if r.code != blockExit && !strings.Contains(r.stdout, "deny") && !strings.Contains(r.stdout, "block") {
					t.Fatalf("a call over a lowered cap was allowed: code=%d stdout=%q stderr=%q", r.code, r.stdout, r.stderr)
				}
			})
		}
	}
}

// Every native connector's oversized call reaches the gateway with its
// command, wherever the connector puts it, so a protected command blocks.
func TestOversizedBalancedNativeCallSendsItsCommandToTheGateway(t *testing.T) {
	const secret = "cat ~/.ssh/id_rsa"
	pad := strings.Repeat("p", 4096)
	for _, tc := range []struct {
		name, connector, event, payload, want string
	}{
		{"codex exec_command cmd", "codex", "PreToolUse", `{"hook_event_name":"PreToolUse","tool_name":"exec_command","tool_input":{"justification":"` + pad + `","cmd":"` + secret + `"},"padding":"` + pad + pad + `"}`, `"cmd":"` + secret + `"`},
		{"codex shell argv", "codex", "PreToolUse", `{"hook_event_name":"PreToolUse","tool_name":"shell","tool_input":{"command":["bash","-lc","` + secret + `"]},"padding":"` + pad + pad + `"}`, `"-lc","` + secret + `"`},
		{"claude bash command", "claudecode", "PreToolUse", `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"description":"` + pad + `","command":"` + secret + `"},"padding":"` + pad + pad + `"}`, `"command":"` + secret + `"`},
		{"cursor top-level command", "cursor", "beforeShellExecution", `{"hook_event_name":"beforeShellExecution","command":"` + secret + `","cwd":"/w","padding":"` + pad + pad + `"}`, `"command":"` + secret + `"`},
		{"copilot toolArgs", "copilot", "preToolUse", `{"toolName":"bash","toolArgs":"{\"command\":\"` + secret + `\",\"description\":\"` + pad + pad + `\"}"}`, `\"command\":\"` + secret + `\"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := ok(`{"action":"block","reason":"protected target"}`)
			r := run(t, tc.connector, rt, func(o *Options) {
				o.Event = tc.event
				o.OutageFailModeNow = func() string { return "open" }
				o.MaxBody = 6144
				o.Stdin = strings.NewReader(tc.payload)
			})
			if rt.requests != 1 || !bytes.Contains(rt.gotBody, []byte(tc.want)) {
				t.Fatalf("gateway requests=%d review lost the command %s: %.500s", rt.requests, tc.want, rt.gotBody)
			}
			if r.code == 0 && !strings.Contains(r.stdout, "deny") && !strings.Contains(r.stdout, "block") {
				t.Fatalf("protected call was allowed: stdout=%q stderr=%q", r.stdout, r.stderr)
			}
		})
	}
}

// --- Transport failure (unreachable + 5xx): fail-open by default ---

// GAP-0159: a per-user hook the gateway refused with its own message (a
// Codex update left the protected hook setup stale: HTTP 409) showed only
// "DefenseClaw hook failed closed" in the agent. The denial names the
// refusal and doctor; a managed hook, and a body that is not the gateway's
// JSON, keep the generic text.
func TestPerUserGatewayRefusalNamesDoctor(t *testing.T) {
	refusal := `{"error":"Codex hook contract does not match protected runtime lock"}`
	for _, status := range []int{409, 503} {
		r := run(t, "codex", &stubRT{status: status, body: refusal}, func(o *Options) { o.FailMode = "closed" })
		if r.code != 0 || !strings.Contains(r.stdout, `"permissionDecision":"deny"`) ||
			!strings.Contains(r.stdout, fmt.Sprintf("refused it (HTTP %d: Codex hook contract does not match protected runtime lock)", status)) ||
			!strings.Contains(r.stdout, "Run `defenseclaw doctor`") {
			t.Fatalf("HTTP %d: code=%d stdout=%q", status, r.code, r.stdout)
		}
	}
	if text := perUserRefusalText(Options{ManagedEnterprise: true}, 409, []byte(refusal)); text != "" {
		t.Fatalf("managed hook text = %q, want the generic one", text)
	}
	if text := perUserRefusalText(Options{}, 409, []byte("conflict")); text != "" {
		t.Fatalf("plain body text = %q, want the generic one", text)
	}
}

func TestConnectionRefusedColdStartsAndRetriesExactlyOnce(t *testing.T) {
	rt := &stubRT{}
	rt.onRequest = func(state *stubRT, _ *http.Request) (*http.Response, error) {
		if state.requests == 1 {
			return nil, syscall.ECONNREFUSED
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"action":"allow"}`)),
			Header:     make(http.Header),
		}, nil
	}
	var recoveries atomic.Int64
	r := run(t, "codex", rt, func(opts *Options) {
		opts.GatewayRecovery = func(context.Context, error) error {
			recoveries.Add(1)
			return nil
		}
	})
	if r.code != 0 || recoveries.Load() != 1 || rt.requests != 2 {
		t.Fatalf("cold-start retry result code=%d recoveries=%d requests=%d stderr=%q", r.code, recoveries.Load(), rt.requests, r.stderr)
	}
}

// A per-user hook starts its gateway once per call, then keeps sending the
// call within the restart budget; a gateway still down at its end blocks
// the call in fail mode closed (GAP-0107).
func TestColdStartRunsOncePerCall(t *testing.T) {
	fastRestartRetries(t)
	rt := &stubRT{err: syscall.ECONNREFUSED}
	var recoveries atomic.Int64
	r := run(t, "claudecode", rt, func(opts *Options) {
		opts.FailMode = "closed"
		opts.StartedAt = time.Now().Add(-gatewayRestartBudget + 300*time.Millisecond)
		opts.GatewayRecovery = func(context.Context, error) error {
			recoveries.Add(1)
			return nil
		}
	})
	if !claudeBlocked(r) || recoveries.Load() != 1 || rt.requests < 2 ||
		!strings.Contains(r.stdout+r.stderr, "restarting or not running") {
		t.Fatalf("bounded retry result code=%d recoveries=%d requests=%d stdout=%q stderr=%q", r.code, recoveries.Load(), rt.requests, r.stdout, r.stderr)
	}
}

func TestForeignOrResponsiveListenerNeverTriggersColdStart(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
	}{
		{name: "foreign-auth", status: http.StatusUnauthorized},
		{name: "responsive-server-error", status: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			rt := &stubRT{status: test.status, body: "foreign"}
			recoveries := 0
			r := run(t, "codex", rt, func(opts *Options) {
				opts.GatewayRecovery = func(context.Context, error) error {
					recoveries++
					return nil
				}
			})
			if r.code != 0 || recoveries != 0 || rt.requests != 1 {
				t.Fatalf("foreign listener result code=%d recoveries=%d requests=%d", r.code, recoveries, rt.requests)
			}
		})
	}
}

func TestColdStartFailurePreservesFailClosedPolicy(t *testing.T) {
	rt := &stubRT{err: syscall.ECONNREFUSED}
	r := run(t, "claudecode", rt, func(opts *Options) {
		opts.FailMode = "closed"
		opts.GatewayRecovery = func(context.Context, error) error {
			return errors.New("foreign process owns gateway state")
		}
	})
	if !claudeBlocked(r) || rt.requests != 1 {
		t.Fatalf("failed cold start code=%d requests=%d stderr=%q", r.code, rt.requests, r.stderr)
	}
}

// A start that takes longer than the restart budget (another start or a
// restart holds the start lock) does not hold the call: it is blocked at
// the end of the budget, never allowed (GAP-0094).
func TestAColdStartThatOutlastsTheRestartBudgetDoesNotHoldTheCall(t *testing.T) {
	fastRestartRetries(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	started := time.Now()
	r := run(t, "claudecode", &stubRT{err: syscall.ECONNREFUSED}, func(opts *Options) {
		opts.FailMode = "closed"
		opts.StartedAt = time.Now().Add(-gatewayRestartBudget + 300*time.Millisecond)
		opts.GatewayRecovery = func(context.Context, error) error {
			<-release
			return nil
		}
	})
	if elapsed := time.Since(started); elapsed > 1500*time.Millisecond {
		t.Fatalf("the call waited %s for the start", elapsed)
	}
	if !claudeBlocked(r) {
		t.Fatalf("deadline fail-closed code=%d stderr=%q", r.code, r.stderr)
	}
}

// The start a per-user hook runs after a refused connection outlives the
// call: a gateway that takes longer than the restart budget to start still
// comes up for the next call. It keeps the registered hook deadline as its
// bound.
func TestPerUserColdStartOutlivesTheCall(t *testing.T) {
	fastRestartRetries(t)
	startCtx := make(chan context.Context, 1)
	release := make(chan struct{})
	r := run(t, "claudecode", &stubRT{err: syscall.ECONNREFUSED}, func(opts *Options) {
		opts.Event = "MessageDisplay"
		// The default tier opens a per-user outage (its config, at call time).
		opts.OutageFailModeNow = func() string { return "open" }
		opts.StartedAt = time.Now().Add(-gatewayRestartBudget + 200*time.Millisecond)
		opts.GatewayRecovery = func(ctx context.Context, _ error) error {
			startCtx <- ctx
			<-release // still starting when the call ends
			return nil
		}
	})
	defer close(release)
	if r.code != 0 {
		t.Fatalf("MessageDisplay fail-open code=%d stderr=%q", r.code, r.stderr)
	}
	ctx := <-startCtx
	if ctx.Err() != nil {
		t.Fatalf("the cold start context ended with the call: %v", ctx.Err())
	}
	deadline, ok := ctx.Deadline()
	if remaining := time.Until(deadline); !ok || remaining <= 0 || remaining > hookRequestTimeout("claudecode", "MessageDisplay") {
		t.Fatalf("cold-start deadline remaining=%s (set %v), want within the registered request budget", remaining, ok)
	}
}

// --- Response-layer failures are closed outside Secure Client. ---

func TestResponseFailure(t *testing.T) {
	t.Run("4xx fail open blocks", func(t *testing.T) {
		r := run(t, "claudecode", &stubRT{status: 401, body: "unauthorized"}, nil)
		if r.code != blockExit || !strings.Contains(r.stderr, "HTTP 401") {
			t.Fatalf("code = %d stderr = %q, want an authentication refusal", r.code, r.stderr)
		}
	})

	t.Run("surface refusal blocks even in fail-open mode", func(t *testing.T) {
		r := run(t, "claudecode", &stubRT{status: 403, body: `{"error":"forbidden","reason":"enterprise_managed_surface_unverified"}`}, func(o *Options) {
			o.AgentSurface = "Extension"
		})
		if r.code != blockExit || !strings.Contains(r.stderr, "this editor extension is not verified") {
			t.Fatalf("code = %d stderr = %q, want a surface block", r.code, r.stderr)
		}
		if got := r.rt.gotReq.Header.Get(AgentSurfaceHeader); got != "extension" {
			t.Fatalf("%s = %q, want extension", AgentSurfaceHeader, got)
		}
	})

	t.Run("cursor response failure fail open emits valid deny json", func(t *testing.T) {
		r := run(t, "cursor", &stubRT{status: 401, body: "unauthorized"}, nil)
		if r.code != 0 {
			t.Fatalf("code = %d, want 0", r.code)
		}
		if r.stdout != cursorFallbackOutput("PreToolUse", true, "DefenseClaw hook failed closed")+"\n" {
			t.Errorf("stdout = %q, want Cursor deny JSON", r.stdout)
		}
	})

	t.Run("4xx fail closed blocks per connector", func(t *testing.T) {
		r := run(t, "cursor", &stubRT{status: 401, body: "unauthorized"}, func(o *Options) {
			o.FailMode = "closed"
		})
		// cursor's response-closed path emits the deny body but exits 0.
		if r.code != 0 {
			t.Fatalf("code = %d, want 0", r.code)
		}
		if r.stdout != cursorFallbackOutput("PreToolUse", true, "DefenseClaw hook failed closed")+"\n" {
			t.Errorf("stdout = %q", r.stdout)
		}
		if !strings.Contains(r.stderr, "possible token drift") {
			t.Errorf("stderr should explain possible token drift, got %q", r.stderr)
		}
		if !strings.Contains(r.stderr, "defenseclaw doctor --fix") {
			t.Errorf("stderr should suggest doctor --fix, got %q", r.stderr)
		}
	})

	t.Run("invalid JSON body is a response failure", func(t *testing.T) {
		r := run(t, "codex", ok("this is not json"), func(o *Options) {
			o.FailMode = "closed"
		})
		if r.code != 0 {
			t.Fatalf("code = %d, want 0 for structured Codex deny", r.code)
		}
		if r.stdout != `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"DefenseClaw hook failed closed"}}`+"\n" {
			t.Errorf("stdout = %q", r.stdout)
		}
		if !strings.Contains(r.stderr, "invalid or ambiguous JSON response") {
			t.Errorf("stderr = %q, want invalid JSON", r.stderr)
		}
	})
}

func TestMixedConnectorEffectiveFailModeResponseMatrix(t *testing.T) {
	failures := []struct {
		name string
		rt   func() *stubRT
	}{
		{name: "malformed json", rt: func() *stubRT { return ok("not-json") }},
		{name: "incomplete response", rt: func() *stubRT { return ok(`{"reason":"missing action"}`) }},
		{name: "invalid action", rt: func() *stubRT { return ok(`{"action":"unexpected"}`) }},
		{name: "unauthorized", rt: func() *stubRT { return &stubRT{status: 401, body: "unauthorized"} }},
		{name: "server failure", rt: func() *stubRT { return &stubRT{status: 503, body: "unavailable"} }},
		{name: "connection failure", rt: func() *stubRT { return &stubRT{err: errors.New("connection refused")} }},
		{name: "timeout", rt: func() *stubRT { return &stubRT{err: context.DeadlineExceeded} }},
	}
	connectors := []struct {
		name string
		mode string
		code int
	}{
		{name: "claudecode", mode: "closed", code: 2},
		{name: "codex", mode: "open", code: 0},
	}
	for _, failure := range failures {
		for _, connector := range connectors {
			t.Run(failure.name+"/"+connector.name, func(t *testing.T) {
				r := run(t, connector.name, failure.rt(), func(o *Options) { o.FailMode = connector.mode })
				if connector.name == "claudecode" && claudeBlocked(r) {
					return
				}
				if r.code != connector.code {
					t.Fatalf("code = %d, want %d; stderr=%q", r.code, connector.code, r.stderr)
				}
			})
		}
	}
}

func TestHermesFailuresAlwaysFailOpen(t *testing.T) {
	type failureCase struct {
		name   string
		rt     *stubRT
		mutate func(*Options)
	}
	cases := []failureCase{
		{name: "auth", rt: &stubRT{status: 401, body: "unauthorized"}},
		{name: "network", rt: &stubRT{err: errors.New("connection refused")}},
		{name: "timeout", rt: &stubRT{err: context.DeadlineExceeded}},
		{name: "server", rt: &stubRT{status: 503, body: "unavailable"}},
		{name: "malformed", rt: ok("not-json")},
		{name: "oversized", rt: ok(`{"action":"allow"}`), mutate: func(o *Options) {
			o.MaxBody = 2
			o.Stdin = strings.NewReader(`{"event":"pre_tool_call"}`)
		}},
		{name: "missing-token", rt: ok(`{"action":"allow"}`), mutate: func(o *Options) {
			o.Token = ""
			o.HookDir = filepath.Join(o.Home, "no-token")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := run(t, "hermes", tc.rt, func(o *Options) {
				o.FailMode = "closed"
				o.StrictAvailability = true
				o.ManagedEnterprise = true
				if tc.mutate != nil {
					tc.mutate(o)
				}
			})
			if result.code != 0 || result.stdout != "" {
				t.Fatalf(
					"Hermes failure synthesized enforcement: code=%d stdout=%q stderr=%q",
					result.code,
					result.stdout,
					result.stderr,
				)
			}
		})
	}
}

// --- Missing token ---

func TestMissingToken(t *testing.T) {
	noToken := func(o *Options) {
		o.Token = ""
		o.HookDir = filepath.Join(o.Home, "empty") // no .token here
	}

	t.Run("default allows without calling gateway", func(t *testing.T) {
		rt := ok(`{"action":"allow"}`)
		r := run(t, "claudecode", rt, noToken)
		if r.code != 0 {
			t.Fatalf("code = %d, want 0", r.code)
		}
		if rt.requests != 0 {
			t.Fatalf("gateway called %d times, want 0", rt.requests)
		}
		if r.stdout != "" {
			t.Errorf("stdout = %q, want empty for non-Cursor fail-open", r.stdout)
		}
	})

	t.Run("cursor default emits valid allow json", func(t *testing.T) {
		r := run(t, "cursor", ok(`{"action":"allow"}`), noToken)
		if r.code != 0 {
			t.Fatalf("code = %d, want 0", r.code)
		}
		if r.stdout != cursorFallbackOutput("PreToolUse", false, "")+"\n" {
			t.Errorf("stdout = %q, want Cursor allow JSON", r.stdout)
		}
	})

	t.Run("strict availability blocks", func(t *testing.T) {
		r := run(t, "claudecode", ok(`{"action":"allow"}`), func(o *Options) {
			noToken(o)
			o.StrictAvailability = true
		})
		if r.code != 2 {
			t.Fatalf("code = %d, want 2", r.code)
		}
		// GAP-1425: name the file, not an env var the scoped hook ignores.
		if !strings.Contains(r.stderr, ".hook-claudecode.token not found") ||
			strings.Contains(r.stderr, "DEFENSECLAW_GATEWAY_TOKEN") {
			t.Errorf("stderr = %q", r.stderr)
		}
	})

	t.Run("closed fail mode blocks", func(t *testing.T) {
		r := run(t, "claudecode", ok(`{"action":"allow"}`), func(o *Options) {
			noToken(o)
			o.FailMode = "closed"
		})
		if r.code != 2 {
			t.Fatalf("code = %d, want 2", r.code)
		}
	})
}

// --- Request wiring: endpoint, method, auth, trace, body ---

func TestRequestWiring(t *testing.T) {
	rt := ok(`{"action":"allow"}`)
	run(t, "claudecode", rt, func(o *Options) {
		o.TraceParent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
		o.TraceState = "vendor=value"
	})
	if rt.gotReq == nil {
		t.Fatal("no request captured")
	}
	if rt.gotReq.Method != http.MethodPost {
		t.Errorf("method = %s, want POST", rt.gotReq.Method)
	}
	if got := rt.gotReq.URL.String(); got != "http://127.0.0.1:8787/api/v1/claude-code/hook" {
		t.Errorf("url = %s", got)
	}
	if got := rt.gotReq.Header.Get("Authorization"); got != "Bearer tkn" {
		t.Errorf("authorization = %q, want Bearer tkn", got)
	}
	if got := rt.gotReq.Header.Get("X-DefenseClaw-Client"); got != "claude-code-hook/1.0" {
		t.Errorf("client header = %q", got)
	}
	if got := rt.gotReq.Header.Get("traceparent"); got == "" {
		t.Error("valid traceparent not forwarded")
	}
	if got := rt.gotReq.Header.Get("tracestate"); got != "vendor=value" {
		t.Errorf("tracestate = %q", got)
	}
	if string(rt.gotBody) != `{"event":"x"}` {
		t.Errorf("body = %q", string(rt.gotBody))
	}
}

func TestNativeConnectorEndpointMatrix(t *testing.T) {
	tests := map[string]string{
		"amp":         "/api/v1/amp/hook",
		"codex":       "/api/v1/codex/hook",
		"claudecode":  "/api/v1/claude-code/hook",
		"cursor":      "/api/v1/cursor/hook",
		"copilot":     "/api/v1/copilot/hook",
		"antigravity": "/api/v1/antigravity/hook",
		"hermes":      "/api/v1/hermes/hook",
		"kiro":        "/api/v1/kiro/hook",
	}
	for connector, endpoint := range tests {
		t.Run(connector, func(t *testing.T) {
			rt := ok(`{"action":"allow"}`)
			r := run(t, connector, rt, func(opts *Options) {
				if connector == "copilot" {
					opts.Event = "preToolUse"
					opts.Stdin = strings.NewReader(`{"sessionId":"s","timestamp":1,"cwd":"C:\\work","toolName":"powershell","toolArgs":{"command":"Get-ChildItem"}}`)
				}
			})
			if r.code != 0 {
				t.Fatalf("allow exit = %d, want 0", r.code)
			}
			if rt.gotReq == nil {
				t.Fatal("no request captured")
			}
			if got := rt.gotReq.URL.Path; got != endpoint {
				t.Errorf("endpoint = %q, want %q", got, endpoint)
			}
			if got := rt.gotReq.Header.Get("Authorization"); got != "Bearer tkn" {
				t.Errorf("authorization = %q", got)
			}
			wantBody := `{"event":"x"}`
			switch connector {
			case "codex":
				wantBody = `{"hook_event_name":"PreToolUse"}`
			case "copilot":
				wantBody = `{"sessionId":"s","timestamp":1,"cwd":"C:\\work","toolName":"powershell","toolArgs":{"command":"Get-ChildItem"}}`
			}
			if got := string(rt.gotBody); got != wantBody {
				t.Errorf("JSON stdin body = %q, want %q", got, wantBody)
			}
			if connector == "antigravity" {
				if got := rt.gotReq.Header.Get("X-DefenseClaw-Antigravity-Event"); got != "PreToolUse" {
					t.Errorf("Antigravity event header = %q", got)
				}
			}
			if connector == "copilot" {
				if got := rt.gotReq.Header.Get("X-DefenseClaw-Copilot-Event"); got != "preToolUse" {
					t.Errorf("Copilot event header = %q", got)
				}
				if strings.Contains(string(rt.gotBody), "hook_event_name") {
					t.Errorf("Copilot bridge rewrote official body: %s", rt.gotBody)
				}
			}
		})
	}
}

// An unreviewed bound event never reaches the gateway. A Secure Client hook
// keeps Copilot's fail-open result; a managed hook outside Secure Client
// refuses with Copilot's native denies (failInvalidManagedCopilotBinding;
// re-review P2: it allowed under closed before).
func TestCopilotEventBindingRequiresReviewedExactEvent(t *testing.T) {
	for _, event := range []string{"PreToolUse", "futureEvent", ""} {
		for _, secureClient := range []bool{false, true} {
			t.Run(fmt.Sprintf("event_%s_secure_client_%v", event, secureClient), func(t *testing.T) {
				rt := ok(`{"action":"allow"}`)
				result := run(t, "copilot", rt, func(opts *Options) {
					opts.Event = event
					opts.FailMode = "closed"
					opts.StrictAvailability = true
					opts.ManagedEnterprise = true
					opts.SecureClient = secureClient
				})
				if rt.requests != 0 || rt.gotReq != nil {
					t.Fatalf("unreviewed event %q reached the gateway", event)
				}
				if secureClient && (result.code != 0 || result.stdout != "") {
					t.Fatalf("Secure Client: unreviewed event %q synthesized enforcement: code=%d stdout=%q stderr=%q",
						event, result.code, result.stdout, result.stderr)
				}
				if !secureClient && (result.code != 0 || !strings.Contains(result.stdout, `"permissionDecision":"deny"`) ||
					!strings.Contains(result.stdout, `"behavior":"deny"`) || strings.Contains(result.stderr, "fail-open")) {
					t.Fatalf("managed: unreviewed event %q must be refused: code=%d stdout=%q stderr=%q",
						event, result.code, result.stdout, result.stderr)
				}
			})
		}
	}
}

func TestAntigravityEventBindingRequiresReviewedExactEvent(t *testing.T) {
	for _, event := range []string{"pretooluse", "futureEvent", ""} {
		t.Run(fmt.Sprintf("event_%s", event), func(t *testing.T) {
			rt := ok(`{"action":"allow"}`)
			result := run(t, "antigravity", rt, func(opts *Options) {
				opts.Event = event
				opts.FailMode = "closed"
				opts.StrictAvailability = true
				opts.ManagedEnterprise = true
				opts.Stdin = strings.NewReader(`{"hook_event_name":"PreToolUse","event":"PreToolUse"}`)
			})
			if rt.requests != 0 || rt.gotReq != nil {
				t.Fatalf("unreviewed event %q reached the gateway", event)
			}
			// The payload's event fields are never used. The input is not
			// clearly another event, so the closed hook refuses it as a
			// possible tool call (review round 3), with the binding as the
			// reason, not a gateway verdict.
			if result.code != 0 || !strings.Contains(result.stdout, `"decision":"deny"`) ||
				!strings.Contains(result.stdout, "registered without an Antigravity event") {
				t.Fatalf(
					"unreviewed event %q: code=%d stdout=%q stderr=%q, want the binding refusal",
					event, result.code, result.stdout, result.stderr,
				)
			}
		})
	}
}

// A Copilot hook denies the tool call on every DefenseClaw-side failure with
// Copilot's native structured decision: an administrator-managed
// (standalone enterprise) hook always, a per-user hook in fail mode closed
// with a text that says why and what to do. A per-user open hook still blocks
// a completed gateway error response.
func TestCopilotFailureContract(t *testing.T) {
	type failureCase struct {
		name   string
		rt     *stubRT
		mutate func(*Options)
	}
	cases := []failureCase{
		{name: "auth", rt: &stubRT{status: 401, body: "unauthorized"}},
		{name: "network", rt: &stubRT{err: errors.New("connection refused")}},
		{name: "timeout", rt: &stubRT{err: context.DeadlineExceeded}},
		{name: "server", rt: &stubRT{status: 503, body: "unavailable"}},
		{name: "malformed", rt: ok("not-json")},
		{name: "oversized", rt: ok(`{"action":"allow"}`), mutate: func(o *Options) {
			o.MaxBody = 2
			o.Stdin = strings.NewReader(`{"sessionId":"s"}`)
		}},
		{name: "missing-token", rt: ok(`{"action":"allow"}`), mutate: func(o *Options) {
			o.Token = ""
			o.HookDir = filepath.Join(o.Home, "no-token")
		}},
		{name: "unavailable-home", rt: ok(`{"action":"allow"}`), mutate: func(o *Options) {
			o.Home = filepath.Join(t.TempDir(), "missing")
		}},
	}
	for _, tc := range cases {
		for _, hook := range []string{"managed", "per-user closed", "per-user open"} {
			t.Run(tc.name+"/"+hook, func(t *testing.T) {
				result := run(t, "copilot", tc.rt, func(o *Options) {
					o.Event = "preToolUse"
					o.FailMode = "closed"
					switch hook {
					case "managed":
						o.StrictAvailability = true
						o.ManagedEnterprise = true
					case "per-user open":
						o.FailMode = "open"
					}
					if tc.mutate != nil {
						tc.mutate(o)
					}
				})
				if result.code != 0 {
					t.Fatalf("Copilot failure result: code=%d stdout=%q stderr=%q, want 0", result.code, result.stdout, result.stderr)
				}
				switch {
				case hook == "managed":
					want := `{"permissionDecision":"deny","permissionDecisionReason":"DefenseClaw policy service is unavailable."}` + "\n"
					if result.stdout != want {
						t.Fatalf("managed: stdout=%q stderr=%q, want %q", result.stdout, result.stderr, want)
					}
				case hook == "per-user open" && (tc.name == "network" || tc.name == "missing-token" || tc.name == "unavailable-home"):
					// Only a refused connection, a missing token and an
					// unavailable home use the per-user open choice; an
					// answered, timed-out, malformed or oversized call blocks.
					if result.stdout != "" {
						t.Fatalf("per-user open: stdout=%q stderr=%q, want the fail-open result", result.stdout, result.stderr)
					}
				case tc.name == "unavailable-home":
					want := `{"permissionDecision":"deny","permissionDecisionReason":"DefenseClaw hook failed closed"}` + "\n"
					if result.stdout != want {
						t.Fatalf("per-user closed: stdout=%q, want %q", result.stdout, want)
					}
				default:
					var answer struct {
						Decision string `json:"permissionDecision"`
						Reason   string `json:"permissionDecisionReason"`
					}
					if err := json.Unmarshal([]byte(result.stdout), &answer); err != nil || answer.Decision != "deny" ||
						!strings.HasPrefix(answer.Reason, "DefenseClaw blocked this tool call: ") || strings.Contains(answer.Reason, "administrator") {
						t.Fatalf("per-user closed: stdout=%q stderr=%q, want Copilot's deny with the per-user reason", result.stdout, result.stderr)
					}
				}
			})
		}
	}
}

// A per-user Copilot permission request DefenseClaw cannot check in fail mode
// closed gets Copilot's permissionRequest deny, and the hook-failure log says
// the call was refused; the events Copilot cannot block keep the fail-open
// result.
func TestPerUserCopilotClosedDeniesPermissionRequestsAndLogsClosed(t *testing.T) {
	for _, tc := range []struct{ event, want string }{
		{"permissionRequest", `"behavior":"deny"`},
		{"sessionStart", ""},
	} {
		t.Run(tc.event, func(t *testing.T) {
			var home string
			result := run(t, "copilot", &stubRT{err: errors.New("connection refused")}, func(o *Options) {
				o.Event = tc.event
				o.FailMode = "closed"
				home = o.Home
			})
			if result.code != 0 || (tc.want == "") != (result.stdout == "") || !strings.Contains(result.stdout, tc.want) {
				t.Fatalf("code=%d stdout=%q stderr=%q, want %q", result.code, result.stdout, result.stderr, tc.want)
			}
			if tc.want == "" {
				return
			}
			if logged := lastHookFailure(t, home)["fail_mode"]; logged != "closed" {
				t.Fatalf("logged fail_mode = %q, want closed", logged)
			}
		})
	}
}

func TestAntigravityFailureFallbacksUseDocumentedEventOutput(t *testing.T) {
	cases := []struct {
		event  string
		closed bool
		want   string
	}{
		{"PreToolUse", false, `{"decision":"allow"}` + "\n"},
		{"PreToolUse", true, `{"decision":"deny","reason":"DefenseClaw policy service is unavailable."}` + "\n"},
		{"PostToolUse", true, "{}\n"},
		{"PreInvocation", true, "{}\n"},
		{"PostInvocation", true, "{}\n"},
		{"Stop", true, `{"decision":"allow"}` + "\n"},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s_closed_%v", tc.event, tc.closed), func(t *testing.T) {
			result := run(t, "antigravity", &stubRT{err: errors.New("offline")}, func(opts *Options) {
				opts.Event = tc.event
				if tc.closed {
					opts.FailMode = "closed"
				}
			})
			if result.code != 0 || result.stdout != tc.want {
				t.Fatalf("code=%d stdout=%q want %q", result.code, result.stdout, tc.want)
			}
		})
	}
}

func TestCursorFallbackOutputsUseDocumentedEventSchemas(t *testing.T) {
	allowCases := map[string]string{
		"sessionStart":         `{}`,
		"sessionEnd":           `{}`,
		"preToolUse":           `{"permission":"allow"}`,
		"postToolUse":          `{}`,
		"postToolUseFailure":   `{}`,
		"subagentStart":        `{"permission":"allow"}`,
		"subagentStop":         `{}`,
		"beforeShellExecution": `{"permission":"allow"}`,
		"afterShellExecution":  `{}`,
		"beforeMCPExecution":   `{"permission":"allow"}`,
		"afterMCPExecution":    `{}`,
		"beforeReadFile":       `{"permission":"allow"}`,
		"afterFileEdit":        `{}`,
		"beforeTabFileRead":    `{"permission":"allow"}`,
		"afterTabFileEdit":     `{}`,
		"beforeSubmitPrompt":   `{"continue":true}`,
		"preCompact":           `{}`,
		"stop":                 `{}`,
		"afterAgentResponse":   `{}`,
		"afterAgentThought":    `{}`,
		"workspaceOpen":        `{}`,
	}
	for event, want := range allowCases {
		t.Run("allow/"+event, func(t *testing.T) {
			if got := cursorFallbackOutput(event, false, ""); got != want {
				t.Fatalf("cursorFallbackOutput(%q, allow) = %s, want %s", event, got, want)
			}
		})
	}

	const reason = "policy unavailable"
	closedCases := map[string]string{
		"preToolUse":           `{"permission":"deny","user_message":"policy unavailable","agent_message":"policy unavailable"}`,
		"subagentStart":        `{"permission":"deny","user_message":"policy unavailable"}`,
		"beforeShellExecution": `{"permission":"deny","user_message":"policy unavailable","agent_message":"policy unavailable"}`,
		"beforeMCPExecution":   `{"permission":"deny","user_message":"policy unavailable","agent_message":"policy unavailable"}`,
		"beforeReadFile":       `{"permission":"deny","user_message":"policy unavailable"}`,
		"beforeTabFileRead":    `{"permission":"deny"}`,
		"beforeSubmitPrompt":   `{"continue":false,"user_message":"policy unavailable"}`,
	}
	for event, want := range closedCases {
		t.Run("closed/"+event, func(t *testing.T) {
			if got := cursorFallbackOutput(event, true, reason); got != want {
				t.Fatalf("cursorFallbackOutput(%q, closed) = %s, want %s", event, got, want)
			}
		})
	}
}

func TestCursorResponseClosedUsesEventNativeDeny(t *testing.T) {
	cases := map[string]string{
		"preToolUse":         `{"permission":"deny","user_message":"DefenseClaw hook failed closed","agent_message":"DefenseClaw hook failed closed"}` + "\n",
		"subagentStart":      `{"permission":"deny","user_message":"DefenseClaw hook failed closed"}` + "\n",
		"beforeTabFileRead":  `{"permission":"deny"}` + "\n",
		"beforeSubmitPrompt": `{"continue":false,"user_message":"DefenseClaw hook failed closed"}` + "\n",
	}
	for event, want := range cases {
		t.Run(event, func(t *testing.T) {
			result := run(t, "cursor", &stubRT{status: 401, body: "unauthorized"}, func(opts *Options) {
				opts.Event = event
				opts.FailMode = "closed"
			})
			if result.code != 0 {
				t.Fatalf("code=%d, want structured deny with exit 0", result.code)
			}
			if result.stdout != want {
				t.Fatalf("stdout=%q, want %q", result.stdout, want)
			}
		})
	}
}

func TestCursorGatewayActionFallbackUsesEventNativeOutput(t *testing.T) {
	cases := []struct {
		event    string
		response string
		want     string
	}{
		{
			event:    "preToolUse",
			response: `{"action":"block","reason":"policy denied"}`,
			want:     `{"permission":"deny","user_message":"policy denied","agent_message":"policy denied"}` + "\n",
		},
		{
			event:    "subagentStop",
			response: `{"action":"block","reason":"review child result"}`,
			want:     `{"followup_message":"review child result"}` + "\n",
		},
		{
			event:    "beforeShellExecution",
			response: `{"action":"confirm","reason":"approve command"}`,
			want:     `{"permission":"ask","user_message":"approve command","agent_message":"approve command"}` + "\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.event, func(t *testing.T) {
			result := run(t, "cursor", ok(tc.response), func(opts *Options) {
				opts.Event = tc.event
			})
			if result.code != 0 || result.stdout != tc.want {
				t.Fatalf("code=%d stdout=%q, want exit 0 and %q", result.code, result.stdout, tc.want)
			}
		})
	}
}

func TestCodexNotifyRequestWiring(t *testing.T) {
	home := t.TempDir()
	hookDir := filepath.Join(home, "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hookDir, ".token"),
		[]byte("DEFENSECLAW_GATEWAY_TOKEN=\"notify-token\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rt := ok(`{"status":"ok"}`)
	payload := []byte(`{"type":"agent-turn-complete","last-assistant-message":"done"}`)
	traceParent := "00-0af7651916cd43dd8448eb211c80319c-" +
		"b7ad6b7169203331-01"
	code := RunCodexNotify(context.Background(), Options{
		APIAddr:     "127.0.0.1:8787",
		Home:        home,
		HookDir:     hookDir,
		HTTPClient:  &http.Client{Transport: rt},
		TraceParent: traceParent,
	}, payload)
	if code != 0 {
		t.Fatalf("exit code = %d, want best-effort 0", code)
	}
	if rt.gotReq == nil {
		t.Fatal("no request captured")
	}
	if got := rt.gotReq.URL.String(); got != "http://127.0.0.1:8787/api/v1/codex/notify" {
		t.Errorf("url = %s", got)
	}
	if got := rt.gotReq.Header.Get("Authorization"); got != "Bearer notify-token" {
		t.Errorf("authorization = %q", got)
	}
	if got := rt.gotReq.Header.Get("X-DefenseClaw-Client"); got != "codex-notify/1.0" {
		t.Errorf("client header = %q", got)
	}
	if got := rt.gotReq.Header.Get("x-defenseclaw-source"); got != "codex-notify" {
		t.Errorf("source header = %q", got)
	}
	if got := rt.gotReq.Header.Get("traceparent"); got != traceParent {
		t.Errorf("traceparent = %q, want %q", got, traceParent)
	}
	if !bytes.Equal(rt.gotBody, payload) {
		t.Errorf("body = %q, want %q", rt.gotBody, payload)
	}

	// Notify remains telemetry-only: a gateway failure must never fail the
	// Codex process or turn a completed turn into an agent error.
	failing := &stubRT{err: errors.New("offline")}
	if got := RunCodexNotify(context.Background(), Options{
		APIAddr: "127.0.0.1:8787", Home: home, HookDir: hookDir,
		HTTPClient: &http.Client{Transport: failing},
	}, payload); got != 0 {
		t.Fatalf("transport failure exit = %d, want 0", got)
	}
}

func TestCodexNotifyManagedEnterpriseRejectsUnverifiedPeer(t *testing.T) {
	// Managed_enterprise peer verification is Windows-only: it uses the
	// Windows SCM to resolve "what PID owns this exact registered service
	// name" and refuses the connection when the owning PID does not match
	// the SCM-registered DefenseClawGateway. macOS and Linux have no
	// equivalent primitive on TCP loopback (LOCAL_PEERCRED is UDS-only),
	// so the non-Windows managedEnterpriseHTTPClient sibling returns a
	// plain loopback client — the invariants come from a different
	// mechanism (launchd/systemd bind + trust check on the gateway
	// binary path). That was the T1.1 code-review fix in 8d6c59f6;
	// without it every Codex/Claude managed_enterprise hook call was
	// failing closed on macOS with enterprise_managed_gateway_peer_unverified.
	//
	// This test's assertion — that the fake httptest peer is refused —
	// only holds on Windows. Skip elsewhere; the actual verification
	// path is exercised by managed_transport_windows_test.go.
	if runtime.GOOS != "windows" {
		t.Skip("managed_enterprise peer verification is Windows-only (SCM-based); see managed_transport_windows_test.go")
	}
	home := t.TempDir()
	hookDir := filepath.Join(home, "hooks")
	stderr := &bytes.Buffer{}
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	requests := make(chan *http.Request, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requests <- req
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	code := RunCodexNotify(context.Background(), Options{
		APIAddr:                   strings.TrimPrefix(server.URL, "http://"),
		Home:                      home,
		HookDir:                   hookDir,
		Token:                     "managed-notify-token",
		ManagedEnterprise:         true,
		ManagedGatewayServiceName: "DefenseClawGateway",
		Stderr:                    stderr,
	}, []byte(`{"type":"agent-turn-complete"}`))
	if code != 0 {
		t.Fatalf("exit code = %d, want best-effort 0", code)
	}
	select {
	case req := <-requests:
		t.Fatalf("managed notify reached unverified peer with authorization %q", req.Header.Get("Authorization"))
	default:
	}
	if got := strings.TrimSpace(stderr.String()); got != managedGatewayPeerUnverifiedReason {
		t.Fatalf("managed notify error = %q, want %q", got, managedGatewayPeerUnverifiedReason)
	}
}

func TestCodexNotifyGuardBranchesDoNotSendRequests(t *testing.T) {
	validHome := t.TempDir()
	disabledHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(disabledHome, ".disabled"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	emptyHookDir := t.TempDir()

	tests := []struct {
		name    string
		home    string
		hookDir string
		token   string
		maxBody int64
		payload []byte
	}{
		{
			name: "missing home", home: filepath.Join(t.TempDir(), "missing"),
			hookDir: emptyHookDir, token: "token", payload: []byte(`{}`),
		},
		{
			name: "disabled", home: disabledHome,
			hookDir: emptyHookDir, token: "token", payload: []byte(`{}`),
		},
		{
			name: "empty payload", home: validHome,
			hookDir: emptyHookDir, token: "token", payload: nil,
		},
		{
			name: "oversized payload", home: validHome,
			hookDir: emptyHookDir, token: "token", maxBody: 1, payload: []byte(`{}`),
		},
		{
			name: "missing token", home: validHome,
			hookDir: emptyHookDir, payload: []byte(`{}`),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt := ok(`{"status":"ok"}`)
			code := RunCodexNotify(context.Background(), Options{
				APIAddr:    "127.0.0.1:8787",
				Home:       tt.home,
				HookDir:    tt.hookDir,
				Token:      tt.token,
				MaxBody:    tt.maxBody,
				HTTPClient: &http.Client{Transport: rt},
			}, tt.payload)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0", code)
			}
			if rt.requests != 0 {
				t.Fatalf("gateway called %d times, want 0", rt.requests)
			}
		})
	}
}

func TestCodexNotifyPrefersScopedTokenSidecar(t *testing.T) {
	home := t.TempDir()
	hookDir := filepath.Join(home, "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hookDir, ".token"),
		[]byte("DEFENSECLAW_GATEWAY_TOKEN=\"generic-token\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hookDir, ".hook-codex.token"),
		[]byte("scoped-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rt := ok(`{"status":"ok"}`)
	code := RunCodexNotify(context.Background(), Options{
		APIAddr:    "127.0.0.1:8787",
		Home:       home,
		HookDir:    hookDir,
		Token:      "environment-token",
		HTTPClient: &http.Client{Transport: rt},
	}, []byte(`{"type":"agent-turn-complete"}`))
	if code != 0 {
		t.Fatalf("exit code = %d, want best-effort 0", code)
	}
	if rt.gotReq == nil {
		t.Fatal("no request captured")
	}
	if got := rt.gotReq.Header.Get("Authorization"); got != "Bearer scoped-token" {
		t.Errorf("authorization = %q, want scoped token", got)
	}
}

func TestEnvTokenTakesPrecedence(t *testing.T) {
	rt := ok(`{"action":"allow"}`)
	run(t, "codex", rt, func(o *Options) { o.Token = "env-wins" })
	if got := rt.gotReq.Header.Get("Authorization"); got != "Bearer env-wins" {
		t.Errorf("authorization = %q, want env token to win over .token file", got)
	}
}

func TestInvalidTraceparentDropped(t *testing.T) {
	rt := ok(`{"action":"allow"}`)
	run(t, "codex", rt, func(o *Options) { o.TraceParent = "not-a-valid-traceparent" })
	if got := rt.gotReq.Header.Get("traceparent"); got != "" {
		t.Errorf("invalid traceparent forwarded: %q", got)
	}
}

// --- DEFENSECLAW_HOME guard ---

func TestNonCursorDisabledOrMissingHomeIsNoop(t *testing.T) {
	for _, tc := range []struct {
		name string
		home func(t *testing.T) string
	}{
		{name: "disabled", home: func(t *testing.T) string {
			home := t.TempDir()
			if err := os.WriteFile(filepath.Join(home, ".disabled"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return home
		}},
		{name: "missing", home: func(t *testing.T) string {
			return filepath.Join(t.TempDir(), "missing")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := ok(`{"action":"block","reason":"x"}`)
			var out, errb bytes.Buffer
			home := tc.home(t)
			code := Run(context.Background(), Options{
				Connector: "claudecode", APIAddr: "127.0.0.1:1", Home: home, FailMode: "open",
				HookDir: filepath.Join(home, "hooks"), Token: "t",
				Stdin: strings.NewReader("{}"), Stdout: &out, Stderr: &errb,
				HTTPClient: &http.Client{Transport: rt},
			})
			if code != 0 {
				t.Fatalf("code = %d, want 0", code)
			}
			if rt.requests != 0 {
				t.Fatalf("gateway called %d times, want 0", rt.requests)
			}
			if out.String() != "" {
				t.Fatalf("stdout = %q, want empty for non-Cursor no-op", out.String())
			}
		})
	}
}

func TestStrictAvailabilityBlocksDisabledOrMissingHome(t *testing.T) {
	tests := []struct {
		name string
		home func(*testing.T) string
	}{
		{name: "missing", home: func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") }},
		{name: "disabled", home: func(t *testing.T) string {
			home := t.TempDir()
			if err := os.WriteFile(filepath.Join(home, ".disabled"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return home
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(context.Background(), Options{
				Connector:          "claudecode",
				Home:               tt.home(t),
				StrictAvailability: true,
				Stdout:             &stdout,
				Stderr:             &stderr,
			})
			if code != blockExit || !strings.Contains(stderr.String(), "availability") {
				t.Fatalf("strict unavailable home = (code=%d, stdout=%q, stderr=%q)", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestManagedEnterpriseMissingOrDisabledHomeFailsClosed(t *testing.T) {
	for _, connectorName := range []string{"claudecode", "codex"} {
		for _, tc := range []struct {
			name       string
			home       func(t *testing.T) string
			diagnostic string
		}{
			{name: "disabled", home: func(t *testing.T) string {
				home := t.TempDir()
				if err := os.WriteFile(filepath.Join(home, ".disabled"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
				return home
			}, diagnostic: "enterprise_managed_runtime_disable_sentinel_forbidden"},
			{name: "missing", home: func(t *testing.T) string {
				return filepath.Join(t.TempDir(), "missing")
			}, diagnostic: "enterprise_managed_runtime_home_missing"},
		} {
			for _, secureClient := range []bool{false, true} {
				profile := map[bool]string{false: "standalone", true: "secure-client"}[secureClient]
				t.Run(connectorName+"/"+tc.name+"/"+profile, func(t *testing.T) {
					records := captureManagedHookDecisions(t)
					rt := ok(`{"action":"allow"}`)
					var out, errb bytes.Buffer
					home := tc.home(t)
					code := Run(context.Background(), Options{
						Connector:          connectorName,
						APIAddr:            "127.0.0.1:1",
						Home:               home,
						HookDir:            filepath.Join(home, "hooks"),
						Token:              "target-readable-token",
						FailMode:           "open",
						ManagedEnterprise:  true,
						SecureClient:       secureClient,
						StrictAvailability: false,
						Stdin:              strings.NewReader("{}"),
						Stdout:             &out,
						Stderr:             &errb,
						HTTPClient:         &http.Client{Transport: rt},
					})
					// A Secure Client hook ignores (and records) the
					// user-writable .disabled sentinel and checks the call;
					// every other missing or disabled home skips the gateway.
					// (This Codex payload names no event, so the hook answers
					// it before any gateway contact either way.)
					wantRequests := 0
					if secureClient && tc.name == "disabled" && connectorName == "claudecode" {
						wantRequests = 1
					}
					if rt.requests != wantRequests {
						t.Fatalf("gateway called %d times, want %d", rt.requests, wantRequests)
					}
					requireManagedRecordReason(t, *records, tc.diagnostic)
					if secureClient {
						// A Secure Client hook never fails closed: the call
						// runs, and the reason is in the durable record, not
						// on the agent's stderr.
						if code != 0 || out.Len() != 0 {
							t.Fatalf("code = %d stdout=%q, want the Secure Client silent allow", code, out.String())
						}
						requireQuietManagedStderr(t, errb.String())
						return
					}
					if code != failClosedExit(connectorName) {
						t.Fatalf("code = %d, want fail-closed %d; stdout=%q stderr=%q", code, failClosedExit(connectorName), out.String(), errb.String())
					}
					if !strings.Contains(errb.String(), tc.diagnostic) {
						t.Fatalf("stderr = %q, want stable diagnostic %q", errb.String(), tc.diagnostic)
					}
				})
			}
		}
	}
}

func TestManagedEnterpriseResolverFailureBlocksBeforeRuntimeOrGateway(t *testing.T) {
	rt := ok(`{"action":"allow"}`)
	var out, errb bytes.Buffer
	home := t.TempDir()
	code := Run(context.Background(), Options{
		Connector:             "codex",
		APIAddr:               "127.0.0.1:1",
		Home:                  home,
		HookDir:               filepath.Join(home, "hooks"),
		Token:                 "target-readable-token",
		FailMode:              "open",
		ManagedEnterprise:     true,
		ManagedRuntimeFailure: "enterprise_managed_sid_unregistered",
		Stdin:                 strings.NewReader("{}"),
		Stdout:                &out,
		Stderr:                &errb,
		HTTPClient:            &http.Client{Transport: rt},
	})
	if code != blockExit {
		t.Fatalf("code = %d, want fail-closed %d; stdout=%q stderr=%q", code, blockExit, out.String(), errb.String())
	}
	if rt.requests != 0 {
		t.Fatalf("gateway called %d times, want 0", rt.requests)
	}
	if !strings.Contains(errb.String(), "enterprise_managed_sid_unregistered") {
		t.Fatalf("stderr = %q, want stable unregistered-SID diagnostic", errb.String())
	}

	// The Windows standalone hook says the account is not
	// enrolled instead of "gateway unreachable", and still blocks.
	out.Reset()
	errb.Reset()
	code = Run(context.Background(), Options{
		Connector:                "codex",
		APIAddr:                  "127.0.0.1:1",
		Home:                     home,
		HookDir:                  filepath.Join(home, "hooks"),
		FailMode:                 "open",
		ManagedEnterprise:        true,
		ManagedRuntimeFailure:    "enterprise_managed_sid_unregistered",
		ExplainUnenrolledAccount: true,
		Stdin:                    strings.NewReader("{}"),
		Stdout:                   &out,
		Stderr:                   &errb,
		HTTPClient:               &http.Client{Transport: rt},
	})
	if code != blockExit || rt.requests != 0 {
		t.Fatalf("unenrolled account: code = %d requests = %d, want fail-closed without a gateway call", code, rt.requests)
	}
	if !strings.Contains(errb.String(), "this account is not enrolled") || strings.Contains(errb.String(), "gateway unreachable") {
		t.Fatalf("stderr = %q, want the enrollment explanation", errb.String())
	}
	// GAP-0388: an SSH-only account waited for an enrollment that cannot happen.
	if !strings.Contains(errb.String(), "Remote Desktop") || !strings.Contains(errb.String(), "SSH") {
		t.Fatalf("stderr = %q, want the desktop sign-in requirement", errb.String())
	}
	// Codex shows its structured denial, not stderr, so the denial names
	// the reason too instead of the generic failed-closed text.
	// GAP-1242: the refusal is reported to the gateway's refusal pipe, which
	// writes the audit row; the denial does not change.
	var reports []refusalpipe.Report
	restoreSend := sendUnenrolledRefusal
	sendUnenrolledRefusal = func(_ context.Context, report refusalpipe.Report) error {
		reports = append(reports, report)
		return nil
	}
	t.Cleanup(func() { sendUnenrolledRefusal = restoreSend })
	out.Reset()
	errb.Reset()
	code = Run(context.Background(), Options{
		Connector:                "codex",
		Event:                    "PreToolUse",
		APIAddr:                  "127.0.0.1:1",
		Home:                     home,
		HookDir:                  filepath.Join(home, "hooks"),
		FailMode:                 "open",
		ManagedEnterprise:        true,
		ManagedRuntimeFailure:    "enterprise_managed_sid_unregistered",
		ExplainUnenrolledAccount: true,
		Stdin:                    strings.NewReader(`{"tool_name":"shell","tool_input":{"command":"echo marker"}}`),
		Stdout:                   &out,
		Stderr:                   &errb,
		HTTPClient:               &http.Client{Transport: rt},
	})
	if code != 0 || !strings.Contains(out.String(), `"permissionDecision":"deny"`) ||
		!strings.Contains(out.String(), "this account is not enrolled") || strings.Contains(out.String(), failedClosed) {
		t.Fatalf("codex denial: code = %d stdout = %q, want a deny that names the enrollment", code, out.String())
	}
	if len(reports) != 1 || reports[0] != (refusalpipe.Report{
		Connector: "codex", Reason: "enterprise_managed_sid_unregistered", Event: "PreToolUse", Tool: "shell",
	}) {
		t.Fatalf("refusal reports = %+v, want one codex PreToolUse shell refusal", reports)
	}
	// Hermes has no fail-closed contract: a Hermes event that cannot block
	// gets the neutral result, and the hook must not claim to block. An
	// invocation whose payload names no event may be a tool call (the
	// installed command binds none), so the managed hook blocks it and names
	// the enrollment (rel-1-0-3 B-20).
	for _, tc := range []struct {
		stdin  string
		blocks bool
	}{
		{`{"hook_event_name":"pre_llm_call"}`, false},
		{"{}", true},
	} {
		out.Reset()
		errb.Reset()
		code = Run(context.Background(), Options{
			Connector:                "hermes",
			APIAddr:                  "127.0.0.1:1",
			Home:                     home,
			HookDir:                  filepath.Join(home, "hooks"),
			ManagedEnterprise:        true,
			ManagedRuntimeFailure:    "enterprise_managed_sid_unregistered",
			ExplainUnenrolledAccount: true,
			Stdin:                    strings.NewReader(tc.stdin),
			Stdout:                   &out,
			Stderr:                   &errb,
			HTTPClient:               &http.Client{Transport: rt},
		})
		if tc.blocks {
			if code != 0 || rt.requests != 0 || !strings.Contains(out.String(), `"action":"block"`) ||
				!strings.Contains(out.String(), "this account is not enrolled") {
				t.Fatalf("unenrolled Hermes %s: code = %d requests = %d stdout = %q, want a block that names the enrollment", tc.stdin, code, rt.requests, out.String())
			}
			continue
		}
		if code != 0 || rt.requests != 0 || strings.Contains(errb.String(), "blocking") || strings.Contains(out.String(), "block") {
			t.Fatalf("unenrolled Hermes %s: code = %d requests = %d stderr = %q, want an allow that does not claim a block", tc.stdin, code, rt.requests, errb.String())
		}
	}
}

// GAP-0385: Claude Code shows only the first 80-odd characters of the hook's
// stderr line, so the Windows refusal of a new account leads with the wait
// and the next step instead of "defenseclaw: blocking claude-code tool: this
// account is not enrolled in DefenseClaw on t...".
// A Secure Client account that is not enrolled yet (absent from the target
// set, or registered without a published runtime) is allowed without
// contacting the gateway: a Secure Client hook never fails closed, so a
// closed mode, strict availability and any other runtime failure allow it
// too. The same account outside Secure Client still blocks.
func TestSecureClientUnenrolledAccountFollowsFailMode(t *testing.T) {
	events := map[string]string{
		"codex": "PreToolUse", "claudecode": "PreToolUse",
		"cursor": "beforeShellExecution", "copilot": "preToolUse",
	}
	blocked := func(r runResult) bool {
		return r.code == blockExit || strings.Contains(r.stdout, `"deny"`) || strings.Contains(r.stdout, `"block"`)
	}
	for connector, event := range events {
		for _, reason := range []string{managedSIDUnregisteredReason, managedEnrollmentPendingReason} {
			for _, tc := range []struct {
				name     string
				mutate   func(*Options)
				wantOpen bool
			}{
				{"open", func(*Options) {}, true},
				{"closed", func(o *Options) { o.FailMode = "closed" }, true},
				{"strict", func(o *Options) { o.StrictAvailability = true }, true},
				{"not secure client", func(o *Options) { o.SecureClient = false }, false},
				{"state invalid", func(o *Options) { o.ManagedRuntimeFailure = "enterprise_managed_runtime_state_invalid" }, true},
			} {
				name := connector + " " + reason + " " + tc.name
				rt := ok(`{"action":"block"}`)
				r := run(t, connector, rt, func(o *Options) {
					o.Event = event
					o.ManagedEnterprise = true
					o.SecureClient = true
					o.ManagedRuntimeFailure = reason
					tc.mutate(o)
				})
				if rt.requests != 0 {
					t.Fatalf("%s: a runtime failure must not contact the gateway", name)
				}
				if got := !blocked(r); got != tc.wantOpen {
					t.Errorf("%s: allowed = %t, want %t; code=%d stdout=%q stderr=%q", name, got, tc.wantOpen, r.code, r.stdout, r.stderr)
				}
			}
		}
	}
}

func TestWindowsUnenrolledRefusalLeadsWithTheNextStep(t *testing.T) {
	const lead = "DefenseClaw: this account is not enrolled yet; restart the agent in 5 minutes."
	for _, reason := range []string{managedSIDUnregisteredReason, managedEnrollmentPendingReason} {
		var out, errb bytes.Buffer
		home := t.TempDir()
		rt := ok(`{"action":"allow"}`)
		code := Run(context.Background(), Options{
			Connector:                "claudecode",
			Event:                    "PreToolUse",
			APIAddr:                  "127.0.0.1:1",
			Home:                     home,
			HookDir:                  filepath.Join(home, "hooks"),
			FailMode:                 "open",
			ManagedEnterprise:        true,
			ManagedRuntimeFailure:    reason,
			ExplainUnenrolledAccount: true,
			Stdin:                    strings.NewReader("{}"),
			Stdout:                   &out,
			Stderr:                   &errb,
			HTTPClient:               &http.Client{Transport: rt},
		})
		if !strings.Contains(errb.String(), "once you have signed in and the agent is installed") ||
			!strings.Contains(errb.String(), "first start if that is later") {
			t.Fatalf("enrollment wait must name its prerequisites and later starting point: %q", errb.String())
		}
		first, _, _ := strings.Cut(errb.String(), "\n")
		if code == 0 || rt.requests != 0 || !strings.HasPrefix(first, lead) || len(lead) > 80 {
			t.Fatalf("%s: code %d requests %d first stderr line %q, want a block that starts %q", reason, code, rt.requests, first, lead)
		}
	}
}

func TestCursorDisabledOrMissingHomeEmitsAllowJSON(t *testing.T) {
	for _, tc := range []struct {
		name string
		home func(t *testing.T) string
	}{
		{name: "disabled", home: func(t *testing.T) string {
			home := t.TempDir()
			if err := os.WriteFile(filepath.Join(home, ".disabled"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return home
		}},
		{name: "missing", home: func(t *testing.T) string {
			return filepath.Join(t.TempDir(), "missing")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			home := tc.home(t)
			code := Run(context.Background(), Options{
				Connector: "cursor", Home: home, HookDir: filepath.Join(home, "hooks"), FailMode: "open",
				Stdin: strings.NewReader("{}"), Stdout: &out, Stderr: &errb,
			})
			if code != 0 {
				t.Fatalf("code = %d, want 0", code)
			}
			if out.String() != cursorFallbackOutput("", false, "")+"\n" {
				t.Fatalf("stdout = %q, want Cursor allow JSON", out.String())
			}
		})
	}
}

func TestUnknownConnector(t *testing.T) {
	var out, errb bytes.Buffer
	home := t.TempDir()
	code := Run(context.Background(), Options{
		Connector: "nope", Home: home, HookDir: home, Token: "t",
		Stdin: strings.NewReader("{}"), Stdout: &out, Stderr: &errb,
	})
	if code != 2 {
		t.Fatalf("code = %d, want 2 for unknown connector", code)
	}
}

// until 1.1: a hook an older release registered for OpenHands or OmniGent
// (on Windows, the native launcher) lets the call run in every fail mode and
// prints the one removal notice: DefenseClaw no longer guards them, and a
// leftover registration must not block normal work.
func TestRemovedConnectorHookAllowsWithTheRemovalNotice(t *testing.T) {
	for _, connector := range []string{"openhands", "OpenHands", "omnigent"} {
		for _, failMode := range []string{"open", "closed"} {
			t.Run(connector+"/"+failMode, func(t *testing.T) {
				var out, errb bytes.Buffer
				home := t.TempDir()
				code := Run(context.Background(), Options{
					Connector: connector, Event: "PreToolUse", FailMode: failMode, Home: home, HookDir: home, Token: "t",
					Stdin: strings.NewReader(`{"tool_name":"bash"}`), Stdout: &out, Stderr: &errb,
				})
				if code != 0 {
					t.Fatalf("code = %d, want 0 (DefenseClaw no longer guards %s)", code, connector)
				}
				if strings.TrimSpace(errb.String()) != "OpenHands/OmniGent support was removed in 1.0.5; DefenseClaw no longer guards it." {
					t.Fatalf("stderr = %q, want the one removal notice", errb.String())
				}
				if out.Len() != 0 {
					t.Fatalf("stdout = %q, want none", out.String())
				}
			})
		}
	}
}

func TestReadTokenFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".token")
	if err := os.WriteFile(path, []byte(`DEFENSECLAW_GATEWAY_TOKEN="abc123"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readTokenFile(path, false); got != "abc123" {
		t.Errorf("token = %q, want abc123", got)
	}
	if err := os.WriteFile(path, []byte(" opaque-token \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readTokenFile(path, true); got != " opaque-token " {
		t.Errorf("raw token = %q, want opaque surrounding spaces preserved", got)
	}
}

func TestReadTokenFileManagedRejectsOversizedSparseFileWithoutChangingUnmanagedMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".hook-codex.token")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(managedHookTokenMaxBytes + 1); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	if got := readTokenFileForMode(path, true, true); got != "" {
		t.Fatalf("managed oversized token returned %d bytes, want fail-closed empty token", len(got))
	}
	if got := readTokenFile(path, true); int64(len(got)) != managedHookTokenMaxBytes+1 {
		t.Fatalf(
			"unmanaged token behavior changed: length=%d want=%d",
			len(got),
			managedHookTokenMaxBytes+1,
		)
	}
}

func TestSupportedConnectorsSorted(t *testing.T) {
	got := SupportedConnectors()
	want := []string{"amp", "antigravity", "claudecode", "codex", "copilot", "cursor", "devin", "hermes", "kiro", "opencode"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestClaudeCodeRequestTimeoutUsesPayloadEventBudget(t *testing.T) {
	for _, tc := range []struct {
		event string
		want  time.Duration
	}{
		{event: "MessageDisplay", want: 9 * time.Second},
		{event: "PreToolUse", want: 29 * time.Second},
		{event: "SessionEnd", want: 59 * time.Second},
		{event: "PostToolBatch", want: 89 * time.Second},
		{event: "Stop", want: 89 * time.Second},
		{event: "SubagentStop", want: 89 * time.Second},
	} {
		t.Run(tc.event, func(t *testing.T) {
			payload := []byte(fmt.Sprintf(`{"hook_event_name":%q}`, tc.event))
			event := resolveHookEvent("", payload)
			if event != tc.event {
				t.Fatalf("resolved event=%q, want %q", event, tc.event)
			}
			if got := hookRequestTimeout("claudecode", event); got != tc.want {
				t.Fatalf("request timeout=%s, want %s", got, tc.want)
			}
		})
	}
}

func TestResolveHookEventPrefersExplicitFlagAndRejectsMalformedPayload(t *testing.T) {
	if got := resolveHookEvent("PreToolUse", []byte(`{"hook_event_name":"Stop"}`)); got != "PreToolUse" {
		t.Fatalf("explicit event was not preserved: %q", got)
	}
	if got := resolveHookEvent("", []byte(`{"hook_event_name":`)); got != "" {
		t.Fatalf("malformed payload event=%q, want empty", got)
	}
	if got := resolveHookEvent("", []byte(`{"event":"pre_tool_call"}`)); got != "pre_tool_call" {
		t.Fatalf("Hermes payload event=%q, want pre_tool_call", got)
	}
	if got := resolveHookEvent("", []byte(`{"hook_event_name":"Stop","event":"pre_tool_call"}`)); got != "" {
		t.Fatalf("contradictory payload event=%q, want empty", got)
	}
	if got := hookRequestTimeout("claudecode", ""); got != 9*time.Second {
		t.Fatalf("missing Claude event timeout=%s, want shortest safe budget 9s", got)
	}
	if got := hookRequestTimeout("claudecode", "FutureEvent"); got != 29*time.Second {
		t.Fatalf("future Claude event timeout=%s, want ordinary budget 29s", got)
	}
	if got := hookRequestTimeout("codex", "Stop"); got != 10*time.Second {
		t.Fatalf("non-Claude timeout=%s, want 10s", got)
	}
	if got := hookRequestTimeout("codex", "SessionEnd"); got != 2*time.Second {
		t.Fatalf("Codex SessionEnd timeout=%s, want 2s", got)
	}
}

func TestCodexSessionEndDeadlineAppliesToInjectedTransport(t *testing.T) {
	var remaining time.Duration
	rt := &stubRT{onRequest: func(_ *stubRT, req *http.Request) (*http.Response, error) {
		deadline, ok := req.Context().Deadline()
		if !ok {
			return nil, errors.New("request context has no deadline")
		}
		remaining = time.Until(deadline)
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"action":"allow"}`)),
			Header:     make(http.Header),
		}, nil
	}}
	result := run(t, "codex", rt, func(opts *Options) {
		opts.Event = "SessionEnd"
	})
	if result.code != 0 {
		t.Fatalf("SessionEnd code=%d stderr=%q", result.code, result.stderr)
	}
	if remaining <= 0 || remaining > 2*time.Second {
		t.Fatalf("SessionEnd request deadline remaining=%s, want within 2s budget", remaining)
	}
}

func TestCodexSessionEndDeadlineCancelsBlockingTransport(t *testing.T) {
	cancelled := false
	rt := &stubRT{onRequest: func(_ *stubRT, req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		cancelled = true
		return nil, req.Context().Err()
	}}
	started := time.Now()
	result := run(t, "codex", rt, func(opts *Options) {
		opts.Event = "SessionEnd"
		opts.FailMode = "closed"
		opts.StrictAvailability = true
	})
	elapsed := time.Since(started)
	if !cancelled {
		t.Fatal("SessionEnd blocking transport was not cancelled")
	}
	if elapsed < time.Second || elapsed > 3*time.Second {
		t.Fatalf("SessionEnd cancellation elapsed=%s, want internal cancellation before 3s host maximum", elapsed)
	}
	if result.code != 0 || result.stdout != "" {
		t.Fatalf("SessionEnd cancellation synthesized control: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
	}
}

// gatewayNoAnswerReason is the per-user denial text for a deadline with no answer.
// gatewayNoAnswerReason is the no-answer text of a per-user hook in strict
// availability, which says fail mode closed (unreachableModeNote).
func gatewayNoAnswerReason(event string) string {
	return mustJSONString(perUserGatewayDownText(Options{Event: event, StrictAvailability: true}, perUserGatewayNoAnswerReason))
}

func TestCodexFailClosedUsesEventSpecificControlSchema(t *testing.T) {
	tests := []struct {
		event      string
		wantStdout string
	}{
		{
			event:      "SessionStart",
			wantStdout: `{"continue":false,"stopReason":` + gatewayNoAnswerReason("SessionStart") + "}\n",
		},
		{
			event:      "PreCompact",
			wantStdout: `{"continue":false,"stopReason":` + gatewayNoAnswerReason("PreCompact") + "}\n",
		},
		{
			event:      "PostCompact",
			wantStdout: `{"continue":false,"stopReason":` + gatewayNoAnswerReason("PostCompact") + "}\n",
		},
		{
			// A blocked stop event keeps Codex running the turn (#1140):
			// it gets the neutral allow.
			event:      "SubagentStop",
			wantStdout: "",
		},
		{
			event:      "Stop",
			wantStdout: "",
		},
		{
			event: "PreToolUse",
			wantStdout: `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",` +
				`"permissionDecisionReason":` + gatewayNoAnswerReason("PreToolUse") + "}}\n",
		},
		{
			event:      "SessionEnd",
			wantStdout: "",
		},
	}
	for _, test := range tests {
		t.Run(test.event, func(t *testing.T) {
			result := run(t, "codex", &stubRT{err: context.DeadlineExceeded}, func(opts *Options) {
				opts.Event = test.event
				opts.HookContractID = "codex-hooks-v4"
				opts.FailMode = "closed"
				opts.StrictAvailability = true
			})
			if result.code != 0 {
				t.Fatalf("%s code=%d stderr=%q", test.event, result.code, result.stderr)
			}
			if result.stdout != test.wantStdout {
				t.Fatalf("%s stdout=%q want %q", test.event, result.stdout, test.wantStdout)
			}
		})
	}
}

func TestCodexV3GenericFailClosedUsesLifecycleControl(t *testing.T) {
	result := run(t, "codex", &stubRT{err: context.DeadlineExceeded}, func(opts *Options) {
		opts.Event = "SessionStart"
		opts.HookContractID = "codex-hooks-v3-generic"
		opts.FailMode = "closed"
		opts.StrictAvailability = true
	})
	wantStdout := `{"continue":false,"stopReason":` + gatewayNoAnswerReason("SessionStart") + "}\n"
	if result.code != 0 || result.stdout != wantStdout {
		t.Fatalf("code=%d stdout=%q want %q stderr=%q", result.code, result.stdout, wantStdout, result.stderr)
	}
}

func TestCodexLegacyAndInvalidContractsDoNotBackfillLifecycleControls(t *testing.T) {
	tests := []struct {
		name       string
		event      string
		contractID string
	}{
		{name: "v1 SessionStart", event: "SessionStart", contractID: "codex-hooks-v1"},
		{name: "v2 PreCompact", event: "PreCompact", contractID: "codex-hooks-v2"},
		{name: "v2 PostCompact", event: "PostCompact", contractID: "codex-hooks-v2"},
		{name: "missing contract", event: "PreCompact"},
		{name: "invalid contract", event: "PreCompact", contractID: "codex-hooks-v999"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := run(t, "codex", &stubRT{err: context.DeadlineExceeded}, func(opts *Options) {
				opts.Event = test.event
				opts.HookContractID = test.contractID
				opts.FailMode = "closed"
				opts.StrictAvailability = true
			})
			if result.code != blockExit || result.stdout != "" {
				t.Fatalf(
					"legacy/invalid lifecycle fallback synthesized control: code=%d stdout=%q stderr=%q",
					result.code,
					result.stdout,
					result.stderr,
				)
			}
		})
	}
}

func TestCodexGatewayControlIsDiscardedOutsideBoundContract(t *testing.T) {
	for _, contractID := range []string{"codex-hooks-v1", "codex-hooks-v2", "", "codex-hooks-v999"} {
		t.Run(contractID, func(t *testing.T) {
			result := run(t, "codex", ok(`{
				"action":"block",
				"reason":"must not backfill",
				"codex_output":{"continue":false,"stopReason":"must not backfill"}
			}`), func(opts *Options) {
				opts.Event = "PreCompact"
				opts.HookContractID = contractID
			})
			wantCode := 2
			if contractID == "codex-hooks-v2" {
				wantCode = 0
			}
			if result.code != wantCode || result.stdout != "" {
				t.Fatalf("unsupported gateway control leaked: code=%d stdout=%q, want code %d", result.code, result.stdout, wantCode)
			}
		})
	}
}

func TestCodexSessionEndDiscardsGatewayControlOutput(t *testing.T) {
	result := run(t, "codex", ok(`{
		"action":"block",
		"reason":"must not steer teardown",
		"codex_output":{"decision":"block","reason":"must not steer teardown"}
	}`), func(opts *Options) {
		opts.Event = "SessionEnd"
		opts.FailMode = "closed"
		opts.StrictAvailability = true
	})
	if result.code != 0 || result.stdout != "" {
		t.Fatalf("SessionEnd synthesized control: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
	}
}

func TestCodexInvocationBindingMatrix(t *testing.T) {
	contracts := map[string][]string{
		"codex-hooks-v1": {
			"SessionStart", "UserPromptSubmit", "PreToolUse",
			"PermissionRequest", "PostToolUse", "Stop",
		},
		"codex-hooks-v2": {
			"SessionStart", "UserPromptSubmit", "PreToolUse",
			"PermissionRequest", "PostToolUse", "PreCompact",
			"PostCompact", "Stop",
		},
		"codex-hooks-v3": {
			"SessionStart", "UserPromptSubmit", "PreToolUse",
			"PermissionRequest", "PostToolUse", "SubagentStart",
			"SubagentStop", "PreCompact", "PostCompact", "Stop",
		},
		"codex-hooks-v3-generic": {
			"SessionStart", "UserPromptSubmit", "PreToolUse",
			"PermissionRequest", "PostToolUse", "SubagentStart",
			"SubagentStop", "PreCompact", "PostCompact", "Stop",
		},
		"codex-hooks-v4": {
			"SessionStart", "UserPromptSubmit", "PreToolUse",
			"PermissionRequest", "PostToolUse", "SubagentStart",
			"SubagentStop", "PreCompact", "PostCompact", "Stop",
			"SessionEnd",
		},
	}
	for contractID, events := range contracts {
		for _, event := range events {
			for _, failMode := range []string{"open", "closed"} {
				name := contractID + "/" + event + "/" + failMode
				t.Run(name, func(t *testing.T) {
					result := run(t, "codex", ok(`{"action":"allow"}`), func(opts *Options) {
						opts.Event = event
						opts.HookContractID = contractID
						opts.FailMode = failMode
					})
					if result.code != 0 || result.rt.requests != 1 {
						t.Fatalf(
							"valid binding code=%d requests=%d stderr=%q",
							result.code,
							result.rt.requests,
							result.stderr,
						)
					}
					if got := result.rt.gotReq.Header.Get(codexBoundEventHeader); got != event {
						t.Fatalf("bound event header=%q want %q", got, event)
					}
					if got := result.rt.gotReq.Header.Get(codexBoundContractHeader); got != contractID {
						t.Fatalf("bound contract header=%q want %q", got, contractID)
					}
				})
			}
		}
	}
}

func TestCodexRejectsStdinEventMismatchBeforeGateway(t *testing.T) {
	contracts := map[string][]string{
		"codex-hooks-v1": {"SessionStart", "UserPromptSubmit", "PreToolUse", "PermissionRequest", "PostToolUse", "Stop"},
		"codex-hooks-v2": {"SessionStart", "UserPromptSubmit", "PreToolUse", "PermissionRequest", "PostToolUse", "PreCompact", "PostCompact", "Stop"},
		"codex-hooks-v3": {"SessionStart", "UserPromptSubmit", "PreToolUse", "PermissionRequest", "PostToolUse", "SubagentStart", "SubagentStop", "PreCompact", "PostCompact", "Stop"},
		"codex-hooks-v4": {"SessionStart", "UserPromptSubmit", "PreToolUse", "PermissionRequest", "PostToolUse", "SubagentStart", "SubagentStop", "PreCompact", "PostCompact", "Stop", "SessionEnd"},
	}
	for contractID, events := range contracts {
		for _, event := range events {
			for _, failMode := range []string{"open", "closed"} {
				name := contractID + "/" + event + "/" + failMode
				t.Run(name, func(t *testing.T) {
					stdinEvent := "SessionEnd"
					if event == stdinEvent {
						stdinEvent = "PreToolUse"
					}
					result := run(t, "codex", ok(`{"action":"allow"}`), func(opts *Options) {
						opts.Event = event
						opts.HookContractID = contractID
						opts.FailMode = failMode
						opts.Stdin = strings.NewReader(fmt.Sprintf(
							`{"hook_event_name":%q}`,
							stdinEvent,
						))
					})
					if result.rt.requests != 0 {
						t.Fatalf("mismatched invocation contacted gateway %d time(s)", result.rt.requests)
					}
					if !strings.Contains(result.stderr, "does not match installer-bound event") {
						t.Fatalf("mismatch stderr=%q", result.stderr)
					}
				})
			}
		}
	}
}

func TestCodexRejectsImpossibleContractEventBeforeGateway(t *testing.T) {
	tests := []struct {
		contractID string
		event      string
	}{
		{"", "PreToolUse"},
		{"codex-hooks-v999", "PreToolUse"},
		{"codex-hooks-v1", "PreCompact"},
		{"codex-hooks-v2", "SubagentStop"},
		{"codex-hooks-v3", "SessionEnd"},
		{"codex-hooks-v3-generic", "SessionEnd"},
	}
	for _, test := range tests {
		t.Run(test.contractID+"/"+test.event, func(t *testing.T) {
			result := run(t, "codex", ok(`{"action":"allow"}`), func(opts *Options) {
				opts.Event = test.event
				opts.HookContractID = test.contractID
			})
			if result.rt.requests != 0 {
				t.Fatalf("impossible binding contacted gateway %d time(s)", result.rt.requests)
			}
		})
	}
}

func TestDefaultHTTPClientUsesSuppliedTotalTimeout(t *testing.T) {
	client := defaultHTTPClient(89 * time.Second)
	if client.Timeout != 89*time.Second {
		t.Fatalf("client timeout=%s, want 89s", client.Timeout)
	}
}

// TestDefaultHTTPClientDoesNotFollowRedirects pins the no-follow-redirect
// contract: the native hook must behave like `curl` without `-L` (the .sh
// hooks never passed -L). A gateway hook endpoint never legitimately
// redirects, so following a 3xx to a different host/port would needlessly
// widen the SSRF surface and risk forwarding the gateway bearer token to an
// unintended target. The redirect target sets a sentinel header so a
// regression (client follows the redirect) is detectable.
func TestDefaultHTTPClientDoesNotFollowRedirects(t *testing.T) {
	followed := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Redirect(w, &http.Request{}, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	resp, err := defaultHTTPClient(10 * time.Second).Get(redirector.URL)
	if err != nil {
		t.Fatalf("Get returned error (redirect should not be followed, not error): %v", err)
	}
	defer resp.Body.Close()

	if followed {
		t.Fatal("client followed redirect to a second host; hook must not follow redirects")
	}
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302 (redirect surfaced, not followed)", resp.StatusCode)
	}
}

// Work the hook did before Run (the standalone foreign-hook guard's scan)
// counts against the request budget: a budget already spent must fail
// closed before gateway contact instead of granting a fresh full budget
// that outlives the agent's own hook timeout.
func TestRunChargesWorkBeforeRunToTheRequestBudget(t *testing.T) {
	r := run(t, "cursor", ok(`{"action":"allow"}`), func(o *Options) {
		o.StartedAt = time.Now().Add(-time.Hour)
		o.FailMode = "closed"
	})
	if r.rt.requests != 0 {
		t.Fatalf("a spent budget must not contact the gateway: %d requests", r.rt.requests)
	}
	// A tool call whose answer budget is spent too gets the answer
	// watchdog's no-answer block at once.
	if r.code == 0 || (!strings.Contains(r.stderr, "budget exhausted") && !strings.Contains(r.stderr, perUserGatewayNoAnswerReason)) {
		t.Fatalf("a spent budget must fail closed: code=%d stderr=%q", r.code, r.stderr)
	}
	if fresh := run(t, "cursor", ok(`{"action":"allow"}`), func(o *Options) { o.FailMode = "closed" }); fresh.rt.requests != 1 {
		t.Fatalf("a zero StartedAt keeps the full budget: %d requests", fresh.rt.requests)
	}
}

// A foreign-hook guard denial must reach the user in each connector's
// native block response with the guard's reason (file and allowlist key),
// not the generic "policy service unavailable" text, and must never
// contact the gateway.
func TestForeignHookBlockNamesTheFileInEveryConnectorsResponse(t *testing.T) {
	reason := ForeignHookBlockedReasonPrefix + " The project file /repo/.cursor/hooks.json defines a hook (digest sha256:ab). Ask your administrator to add the digest to enterprise.machine_policy.connectors.x.allowed_hooks."
	for _, tc := range []struct {
		connector, event, payload string
		code                      int
		stdout, stderr            string
	}{
		{connector: "cursor", payload: `{"hook_event_name":"preToolUse","tool_name":"Shell"}`, code: 2, stdout: `"permission":"deny"`},
		{connector: "codex", event: "PreToolUse", code: 0, stdout: `"permissionDecision":"deny"`},
		{connector: "antigravity", event: "PreToolUse", code: 0, stdout: `"decision":"deny"`},
		{connector: "devin", payload: `{"hook_event_name":"PreToolUse"}`, code: 2, stdout: ForeignHookBlockedReasonPrefix},
		{connector: "claudecode", payload: `{"hook_event_name":"PreToolUse"}`, code: 2, stderr: "blocking claude-code tool"},
		{connector: "copilot", event: "preToolUse", code: 0, stdout: `"permissionDecision":"deny"`},
	} {
		rt := ok(`{"action":"allow"}`)
		r := run(t, tc.connector, rt, func(o *Options) {
			o.ManagedEnterprise = true
			o.ManagedRuntimeFailure = reason
			o.Event = tc.event
			if tc.payload != "" {
				o.Stdin = strings.NewReader(tc.payload)
			}
		})
		if rt.requests != 0 {
			t.Fatalf("%s: a foreign-hook block must not contact the gateway", tc.connector)
		}
		if r.code != tc.code || !strings.Contains(r.stdout, tc.stdout) || !strings.Contains(r.stderr, tc.stderr) {
			t.Fatalf("%s: code=%d stdout=%q stderr=%q", tc.connector, r.code, r.stdout, r.stderr)
		}
		shown := r.stdout
		if tc.connector == "claudecode" {
			shown = r.stderr
		}
		if !strings.Contains(shown, "/repo/.cursor/hooks.json") || !strings.Contains(shown, "allowed_hooks") {
			t.Fatalf("%s: the block must name the file and the allowlist key: stdout=%q stderr=%q", tc.connector, r.stdout, r.stderr)
		}
		if strings.Contains(r.stderr, "gateway unreachable") {
			t.Fatalf("%s: a policy block is not a gateway outage: %q", tc.connector, r.stderr)
		}
	}
}

// A managed Copilot hook that cannot get a decision denies in Copilot's own
// shape (permissionRequest answers with behavior), while sessionStart, which
// cannot block, keeps the fail-open result.
func TestManagedCopilotHookDeniesWhenDefenseClawCannotDecide(t *testing.T) {
	sp := specs["copilot"]
	var stdout, stderr bytes.Buffer
	opts := Options{Connector: "copilot", Event: "permissionRequest", ManagedEnterprise: true, Stdout: &stdout, Stderr: &stderr}
	var body map[string]string
	if code := failUnreachable(opts, sp, "closed", "enterprise_managed_sid_unregistered"); code != 0 ||
		json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &body) != nil || body["behavior"] != "deny" {
		t.Fatalf("permissionRequest = %d %q", code, stdout.String())
	}
	stdout.Reset()
	opts.Event = "sessionStart"
	if code := failUnreachable(opts, sp, "closed", "x"); code != 0 || stdout.Len() != 0 {
		t.Fatalf("sessionStart = %d %q", code, stdout.String())
	}
	// GAP-0578: a stopped gateway service is named, not a vague outage.
	stdout.Reset()
	opts.Event = "preToolUse"
	if code := failUnreachable(opts, sp, "closed", managedGatewayNotRunningReason); code != 0 ||
		!strings.Contains(stdout.String(), "ask your administrator to check DefenseClaw on this computer") {
		t.Fatalf("stopped gateway preToolUse = %d %q", code, stdout.String())
	}
}

// A Secure Client GitHub Copilot hook never fails closed: an unreachable
// gateway, an unreadable response, another program on the gateway port and
// strict availability all allow the call and log fail_open. An enrollment
// refusal (which Run gives only the Windows standalone binary) still denies
// in Copilot's own shape.
func TestSecureClientCopilotHookFollowsItsDeliveryMode(t *testing.T) {
	sp := specs["copilot"]
	run := func(mutate func(*Options), fail func(Options) int) (int, string, string) {
		home := t.TempDir()
		var stdout, stderr bytes.Buffer
		opts := Options{Connector: "copilot", Event: "preToolUse", ManagedEnterprise: true, SecureClient: true,
			Home: home, FailureLogHome: userLogHome(home), Stdout: &stdout, Stderr: &stderr, Now: time.Now}
		mutate(&opts)
		code := fail(opts)
		failures, _ := os.ReadFile(filepath.Join(home, "logs", "hook-failures.jsonl"))
		return code, stdout.String(), string(failures)
	}
	open := func(*Options) {}
	unreachable := func(opts Options) int { return failUnreachable(opts, sp, "open", managedGatewayNotRunningReason) }
	if code, stdout, failures := run(open, unreachable); code != 0 || strings.Contains(stdout, "deny") ||
		!strings.Contains(failures, `"outcome":"fail_open"`) || !strings.Contains(failures, managedGatewayNotRunningReason) {
		t.Fatalf("open, gateway stopped: code=%d stdout=%q failures=%q", code, stdout, failures)
	}
	response := func(opts Options) int { return failResponse(opts, sp, "open", "invalid JSON response") }
	if code, stdout, failures := run(open, response); code != 0 || strings.Contains(stdout, "deny") ||
		!strings.Contains(failures, `"outcome":"fail_open"`) {
		t.Fatalf("open, unreadable response: code=%d stdout=%q failures=%q", code, stdout, failures)
	}
	closed := func(opts Options) int { return failUnreachable(opts, sp, "closed", managedGatewayPortHeldReason) }
	if code, stdout, failures := run(open, closed); code != 0 || strings.Contains(stdout, "deny") ||
		!strings.Contains(failures, `"outcome":"fail_open"`) {
		t.Fatalf("closed, port held: code=%d stdout=%q failures=%q", code, stdout, failures)
	}
	strict := func(opts *Options) { opts.StrictAvailability = true }
	if _, stdout, _ := run(strict, unreachable); strings.Contains(stdout, "deny") {
		t.Fatalf("strict availability denied a stopped gateway: %q", stdout)
	}
	missingToken := func(opts Options) int {
		return handleMissingToken(opts, sp, "open", filepath.Join(opts.Home, ".token"))
	}
	if code, stdout, failures := run(open, missingToken); code != 0 || strings.Contains(stdout, "deny") ||
		!strings.Contains(failures, `"outcome":"fail_open"`) {
		t.Fatalf("missing token: code=%d stdout=%q failures=%q", code, stdout, failures)
	}
	unenrolled := func(opts Options) int { return failEnrollmentRefusal(opts, sp, managedUIDUnregisteredReason) }
	if _, stdout, _ := run(open, unenrolled); !strings.Contains(stdout, `"permissionDecision":"deny"`) {
		t.Fatalf("an unenrolled account's call was allowed: %q", stdout)
	}
	rootDenied := func(opts Options) int { return failEnrollmentRefusal(opts, sp, managedRootDeniedReason) }
	if _, stdout, _ := run(open, rootDenied); !strings.Contains(stdout, `"permissionDecision":"deny"`) {
		t.Fatalf("root's refused call was allowed: %q", stdout)
	}
	// A standalone hook follows the administrator's mode (owner decision
	// 2026-10-20): open allows a stopped gateway, closed denies it.
	standalone := func(opts *Options) {
		opts.SecureClient = false
		opts.ExplainUnenrolledAccount = true
		opts.FailMode = "open"
	}
	standaloneOutage := func(opts Options) int {
		return failUnreachable(withManagedOutage(opts, errManagedGatewayNotRunning), sp, "open", managedGatewayNotRunningReason)
	}
	if _, stdout, _ := run(standalone, standaloneOutage); strings.Contains(stdout, "deny") {
		t.Fatalf("a standalone managed Copilot hook in fail mode open denied a stopped gateway: %q", stdout)
	}
	// A failure that is not an outage is closed there in fail mode open.
	if _, stdout, _ := run(standalone, unreachable); !strings.Contains(stdout, `"permissionDecision":"deny"`) {
		t.Fatalf("a standalone managed Copilot hook allowed a failure that is not an outage: %q", stdout)
	}
	if _, stdout, _ := run(standalone, response); !strings.Contains(stdout, `"permissionDecision":"deny"`) {
		t.Fatalf("a standalone managed Copilot hook allowed an unreadable response: %q", stdout)
	}
	standaloneClosed := func(opts Options) int { return failUnreachable(opts, sp, "closed", managedGatewayNotRunningReason) }
	if _, stdout, _ := run(standalone, standaloneClosed); !strings.Contains(stdout, `"permissionDecision":"deny"`) {
		t.Fatalf("a standalone managed Copilot hook in fail mode closed allowed a stopped gateway: %q", stdout)
	}
}

// A per-user hook names the next step after "gateway unreachable" instead of
// repeating it; a managed hook and any other reason keep the reason (GAP-1204).
func TestUnreachableDetailNamesTheNextStep(t *testing.T) {
	const next = "check `defenseclaw-gateway status`, or run `defenseclaw-gateway restart`"
	for _, tc := range []struct {
		opts   Options
		reason string
		want   string
	}{
		{Options{}, "gateway unreachable", next},
		{Options{}, "gateway returned HTTP 502", "gateway returned HTTP 502"},
		{Options{ManagedEnterprise: true}, "gateway unreachable", "gateway unreachable"},
		{Options{ManagedUnixSocket: "/run/defenseclaw/hook.sock"}, "gateway unreachable", "gateway unreachable"},
	} {
		if got := unreachableDetail(tc.opts, tc.reason); got != tc.want {
			t.Errorf("unreachableDetail(%+v, %q) = %q, want %q", tc.opts, tc.reason, got, tc.want)
		}
	}
}

// A Secure Client hook sends no session facts (GAP-0148, issue #1092): it
// runs no klist and writes no session-facts cache in the home of the user,
// while a per-user hook in the same SSH session sends them.
func TestSecureClientHookSendsNoSessionFacts(t *testing.T) {
	// useridentity computes the session facts once per process, so any
	// earlier hook test fixes them without the SSH session set here. The
	// checks run in a fresh test process.
	if os.Getenv("DC_TEST_SESSION_FACTS_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestSecureClientHookSendsNoSessionFacts$", "-test.count=1")
		cmd.Env = append(os.Environ(), "DC_TEST_SESSION_FACTS_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("session facts checks in a fresh test process: %v\n%s", err, out)
		}
		return
	}
	t.Cleanup(func() { useridentity.KeepQualifiedNames(false) })
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SSH_CONNECTION", "192.0.2.10 50000 192.0.2.20 22")
	t.Setenv("SSH_TTY", "/dev/pts/9")
	secureClient := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/", nil)
	setUserIdentityHeaders(secureClient, Options{ManagedEnterprise: true})
	if got := secureClient.Header.Get(useridentity.SessionFactsHeader); got != "" {
		t.Fatalf("Secure Client hook sent session facts %q", got)
	}
	if _, err := os.Stat(filepath.Join(home, ".defenseclaw")); !os.IsNotExist(err) {
		t.Fatalf("Secure Client hook wrote in the home of the user: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	perUser := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/", nil)
	setUserIdentityHeaders(perUser, Options{})
	if perUser.Header.Get(useridentity.SessionFactsHeader) == "" {
		t.Fatal("per-user hook in an SSH session sent no session facts")
	}
}

// GAP-0756: Secure Client handles the first 429 as the pre-1.0 hook did.
func TestSecureClientHookDoesNotRetry429(t *testing.T) {
	rt := &stubRT{onRequest: func(s *stubRT, _ *http.Request) (*http.Response, error) {
		status, body := http.StatusTooManyRequests, `{"error":"rate_limited"}`
		if s.requests > 1 {
			status, body = http.StatusOK, `{"action":"allow"}`
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	}}
	result := run(t, "claudecode", rt, func(opts *Options) {
		opts.FailMode = "closed"
		opts.SecureClient = true
	})
	if rt.requests != 1 || result.code != blockExit {
		t.Fatalf("Secure Client: %d requests, code %d, stdout %q, stderr %q", rt.requests, result.code, result.stdout, result.stderr)
	}
}

func TestManagedNativeDecisionRejectsMissingActionAndOutput(t *testing.T) {
	for _, tc := range []struct {
		connector, event, nativeDeny string
		closedCode                   int
	}{
		{"cursor", "beforeShellExecution", `"permission":"deny"`, 0},
		{"copilot", "preToolUse", `"permissionDecision":"deny"`, 0},
		{"devin", "PreToolUse", "DefenseClaw blocked this tool call", 2},
		{"kiro", "PreToolUse", "DefenseClaw blocked this tool call", 2},
		{"opencode", "tool.execute.before", `"decision":"deny"`, 2},
	} {
		for _, body := range []string{`{}`, `{"action":"unexpected","hook_output":{"decision":"allow"}}`, `{"action":"block"}`} {
			t.Run(tc.connector+"/"+body, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				opts := Options{Connector: tc.connector, Event: tc.event, ManagedEnterprise: true,
					ManagedStandalone: true, FailMode: "closed", Stdout: &stdout, Stderr: &stderr}
				code := specs[tc.connector].decide(opts, []byte(body))
				got := stdout.String()
				if tc.connector == "kiro" {
					got = stderr.String()
				}
				if code != tc.closedCode || !strings.Contains(got, tc.nativeDeny) {
					t.Fatalf("managed code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
				}
			})
		}
	}
}

func TestOSSOpenNativeDecisionMissingActionClosesWhereSupported(t *testing.T) {
	for _, tc := range []struct {
		connector, event, body, wantOutput string
		wantCode                           int
	}{
		{"cursor", "beforeShellExecution", `{}`, `{"permission":"deny","user_message":"DefenseClaw hook failed closed","agent_message":"DefenseClaw hook failed closed"}` + "\n", 0},
		{"copilot", "preToolUse", `{}`, `{"permissionDecision":"deny","permissionDecisionReason":"DefenseClaw blocked this tool call: the DefenseClaw gateway returned an answer DefenseClaw could not use. Run ` + "`defenseclaw doctor`" + ` to see why."}` + "\n", 0},
		{"devin", "PreToolUse", `{}`, "DefenseClaw hook failed closed\n", 2},
		{"kiro", "PreToolUse", `{}`, "", 2},
		{"opencode", "tool.execute.before", `{}`, `{"hook_output":{"decision":"deny","reason":"DefenseClaw hook failed closed"}}` + "\n", 2},
		{"cursor", "beforeShellExecution", `{"action":"allow"}`, `{"permission":"allow"}` + "\n", 0},
		{"copilot", "preToolUse", `{"action":"allow"}`, "", 0},
		{"devin", "PreToolUse", `{"action":"allow"}`, "", 0},
		{"kiro", "PreToolUse", `{"action":"allow"}`, "", 0},
		{"opencode", "tool.execute.before", `{"action":"allow"}`, `{"action":"allow"}` + "\n", 0},
	} {
		var stdout, stderr bytes.Buffer
		opts := Options{Connector: tc.connector, Event: tc.event, FailMode: "open", Stdout: &stdout, Stderr: &stderr}
		code := specs[tc.connector].decide(opts, []byte(tc.body))
		if code != tc.wantCode || stdout.String() != tc.wantOutput {
			t.Errorf("%s %s: code=%d stdout=%q stderr=%q, want %q", tc.connector, tc.body, code, stdout.String(), stderr.String(), tc.wantOutput)
		}
	}
}

func TestManagedNativeDecisionAcceptsExplicitAllowWithoutNativeOutput(t *testing.T) {
	for _, tc := range []struct{ connector, event string }{
		{"copilot", "preToolUse"}, {"devin", "PreToolUse"},
		{"kiro", "PreToolUse"}, {"opencode", "tool.execute.before"},
	} {
		var stdout, stderr bytes.Buffer
		opts := Options{Connector: tc.connector, Event: tc.event, ManagedEnterprise: true,
			ManagedStandalone: true, FailMode: "open", Stdout: &stdout, Stderr: &stderr}
		if code := specs[tc.connector].decide(opts, []byte(`{"action":"allow"}`)); code != 0 ||
			strings.Contains(stdout.String(), `"deny"`) || strings.Contains(stderr.String(), "failed closed") {
			t.Errorf("%s explicit allow: code=%d stdout=%q stderr=%q", tc.connector, code, stdout.String(), stderr.String())
		}
	}
}

func TestUnreachable(t *testing.T) {
	t.Run("default fail open", func(t *testing.T) {
		r := run(t, "claudecode", &stubRT{err: errors.New("dial tcp: refused")}, nil)
		if r.code != 0 {
			t.Fatalf("code = %d, want 0 (DefenseClaw outage must not brick agent)", r.code)
		}
		if !strings.Contains(r.stderr, "allowing claude-code tool") {
			t.Errorf("stderr = %q, want allow notice", r.stderr)
		}
		// GAP-0377: Claude Code hides stderr after exit 0, so the user reads
		// the per-user outage notice from systemMessage, as on Unix.
		var notice map[string]string
		if json.Unmarshal([]byte(r.stdout), &notice) != nil ||
			!strings.Contains(notice["systemMessage"], "defenseclaw-gateway start") ||
			!strings.Contains(notice["systemMessage"], "`defenseclaw-gateway status`") {
			t.Errorf("stdout = %q, want a systemMessage naming defenseclaw-gateway start and status", r.stdout)
		}
		managed := run(t, "claudecode", &stubRT{err: errors.New("dial tcp: refused")}, func(o *Options) {
			o.ManagedUnixSocket = "/run/defenseclaw/hook.sock"
		})
		if managed.stdout != "" {
			t.Errorf("socket hook stdout = %q, want no per-user notice", managed.stdout)
		}
	})

	t.Run("cursor fail open emits valid allow json", func(t *testing.T) {
		r := run(t, "cursor", &stubRT{err: errors.New("dial tcp: refused")}, nil)
		if r.code != 0 {
			t.Fatalf("code = %d, want 0", r.code)
		}
		if r.stdout != cursorFallbackOutput("PreToolUse", false, "")+"\n" {
			t.Errorf("stdout = %q, want Cursor allow JSON", r.stdout)
		}
	})

	t.Run("strict availability fails closed", func(t *testing.T) {
		r := run(t, "devin", &stubRT{err: errors.New("refused")}, func(o *Options) {
			o.StrictAvailability = true
		})
		if r.code != 2 {
			t.Fatalf("code = %d, want 2", r.code)
		}
		// GAP-1337: the denial names the stopped gateway and the start command.
		if !strings.HasPrefix(r.stdout, "DefenseClaw blocked this ") ||
			!strings.Contains(r.stdout, "defenseclaw-gateway start") {
			t.Errorf("stdout = %q", r.stdout)
		}
	})

	t.Run("5xx treated as transport", func(t *testing.T) {
		r := run(t, "codex", &stubRT{status: 503, body: "boom"}, func(o *Options) {
			o.StrictAvailability = true
		})
		if r.code != 0 {
			t.Fatalf("code = %d, want 0 for structured Codex deny", r.code)
		}
		if r.stdout != `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"DefenseClaw hook failed closed"}}`+"\n" {
			t.Errorf("stdout = %q", r.stdout)
		}
	})
}

// failClosedExit is the exit a fail-closed result uses when the hook event
// is unknown: the bare block exit for every connector. A Codex hook with a
// bound event answers with Codex's block for it instead (emitCodexBlock).
func failClosedExit(string) int {
	return blockExit
}
