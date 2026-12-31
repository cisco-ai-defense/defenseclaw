// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
)

const codexNativeReviewCall = `{"hook_event_name":"PreToolUse","tool_name":"mcp__cua_repl__js","session_id":"s","turn_id":"t","tool_use_id":"c"}`

func TestCodexNativeReviewGatewayOutage(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("native review is a macOS hook")
	}
	shortRestartBudget(t)
	fastRestartRetries(t)
	for _, tc := range []struct {
		name, team, input string
		transport         *stubRT
		wantBlocked       bool
	}{
		{"review hook refuses outage", "ABCDEFGHIJ", codexNativeReviewCall, &stubRT{err: syscall.ECONNREFUSED}, true},
		{"review hook honors gateway allow", "ABCDEFGHIJ", codexNativeReviewCall, ok(`{"action":"allow","codex_native_review":false}`), false},
		{"ordinary hook honors outage policy", "", `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}`, &stubRT{err: syscall.ECONNREFUSED}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := run(t, "codex", tc.transport, func(opts *Options) {
				opts.Stdin = strings.NewReader(tc.input)
				opts.FailMode = "closed"
				opts.OutageFailModeNow = func() string { return "open" }
				opts.CodexNativeReviewTeamID = tc.team
			})
			if nativeOutageBlocked(result) != tc.wantBlocked {
				t.Fatalf("want blocked=%v: code=%d stdout=%q stderr=%q", tc.wantBlocked, result.code, result.stdout, result.stderr)
			}
		})
	}
}

func TestCodexNativeReviewBoundRegistration(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("native review is a macOS hook")
	}
	for _, tc := range []struct {
		name, input                string
		scoped, revoked, contacted bool
	}{
		{"unrelated tool", `{"hook_event_name":"PreToolUse","tool_name":"Bash"}`, true, false, false},
		{"legacy token", codexNativeReviewCall, false, false, false},
		{"revoked before review", codexNativeReviewCall, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := ok(`{"action":"alert","codex_native_review":true}`)
			result := run(t, "codex", rt, func(opts *Options) {
				opts.Stdin = strings.NewReader(tc.input)
				opts.CodexNativeReviewTeamID = "ABCDEFGHIJ"
				opts.CodexNativeReviewBound = true
				opts.CodexNativeReviewStillEnabled = func() bool { return !tc.revoked }
				if tc.scoped {
					if err := os.WriteFile(filepath.Join(opts.HookDir, ".hook-codex.token"), []byte("scoped-token\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			})
			if !nativeOutageBlocked(result) || (rt.gotReq != nil) != tc.contacted {
				t.Fatalf("expected a denial and gateway contact=%t: code=%d stdout=%q stderr=%q", tc.contacted, result.code, result.stdout, result.stderr)
			}
			if tc.contacted && rt.gotReq.Header.Get("Authorization") != "Bearer scoped-token" {
				t.Fatal("review used the wrong gateway token")
			}
			if tc.contacted && rt.gotReq.Header.Get(CodexNativeReviewHeader) != "1" {
				t.Fatal("the bound hook did not advertise native review support")
			}
		})
	}
}

func TestCodexNativeReviewHonorsEmergencyStop(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("native review is a macOS hook")
	}
	for _, tc := range []struct {
		name            string
		before, pending bool
	}{
		{name: "active before review", before: true},
		{name: "engaged while review is pending", pending: true},
		{name: "approval without a stop"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			engageStop := func() {
				t.Helper()
				raw, err := latch.Render(1, []latch.Entry{{ScopeKind: latch.ScopeConnectors, Connectors: []string{"codex"}}})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(home, latch.OSSFileName), raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var out bytes.Buffer
			rt := ok(`{"action":"alert","codex_native_review":true}`)
			opts := Options{
				Connector: "codex", Event: "PreToolUse", HookContractID: "codex-hooks-v4",
				APIAddr: "127.0.0.1:8787", Home: home, Token: "test-token",
				CodexNativeReviewTeamID: "ABCDEFGHIJ", Stdout: &out, Stderr: io.Discard,
				Stdin: strings.NewReader(codexNativeReviewCall), HTTPClient: &http.Client{Transport: rt},
				CodexNativeReviewStillEnabled: func() bool {
					if tc.before {
						engageStop()
					}
					return true
				},
			}
			reviewed := false
			code := runCodexReviewGate(t.Context(), opts, func(context.Context, CodexNativeReviewOptions, CodexNativeReviewRequest) (bool, error) {
				reviewed = true
				if tc.pending {
					engageStop()
				}
				return true, nil
			})
			if rt.gotReq == nil || reviewed == tc.before || code != 0 {
				t.Fatalf("gateway contacted=%t reviewed=%t code=%d stdout=%q", rt.gotReq != nil, reviewed, code, out.String())
			}
			const stopAnswer = `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"EMERGENCY_STOP"}}` + "\n"
			want := ""
			if tc.before || tc.pending {
				want = stopAnswer
			}
			if out.String() != want {
				t.Fatalf("got %q, want %q", out.String(), want)
			}
		})
	}
}

func TestDeferCodexNativeReviewRequiresScopedPolicy(t *testing.T) {
	const validCall = codexNativeReviewCall
	sp, _ := specFor("codex")
	for _, tt := range []struct {
		name, call, answer       string
		handled, pending, denied bool
	}{
		{"review", validCall, `{"action":"alert","codex_native_review":true}`, true, true, false},
		{"allow", validCall, `{"action":"allow","codex_native_review":false}`, false, false, false},
		{"hard block", validCall, `{"action":"block","codex_native_review":true}`, false, false, false},
		{"old gateway", validCall, `{"action":"alert","raw_action":"confirm"}`, true, false, true},
		{"wrong action", validCall, `{"action":"allow","codex_native_review":true}`, true, false, true},
		{"different spelling", validCall, `{"action":"alert","Codex_Native_Review":true}`, true, false, true},
		{"no call id", `{"tool_name":"mcp__cua_repl__js","hook_event_name":"PreToolUse"}`, `{"action":"alert","codex_native_review":true}`, true, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout bytes.Buffer
			gate := &codexReviewGate{request: codexReviewInvocation([]byte(tt.call))}
			opts := withDefaults(Options{Connector: "codex", Event: "PreToolUse", Stdout: &stdout, Stderr: io.Discard, Home: t.TempDir(), codexReview: gate})
			_, handled := deferCodexNativeReview(opts, sp, []byte(tt.answer))
			denied := strings.Contains(stdout.String(), `"permissionDecision":"deny"`)
			if handled != tt.handled || gate.pending != tt.pending || denied != tt.denied {
				t.Fatalf("handled=%v pending=%v stdout=%s", handled, gate.pending, stdout.String())
			}
			if gate.pending && (gate.request.SessionID != "s" || gate.request.TurnID != "t" || gate.request.ToolUseID != "c") {
				t.Fatal("review was not bound to the exact invocation")
			}
		})
	}
}

func TestCodexNativeReviewStopScopesRetryToTurn(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("native review is a macOS hook")
	}
	for _, decision := range []string{"cancel", "cancel_control"} {
		t.Run(decision, func(t *testing.T) {
			home := t.TempDir()
			hookDir := filepath.Join(home, "hooks")
			if err := os.Mkdir(hookDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(hookDir, ".hook-codex.token"), []byte("scoped-token\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var review func(context.Context, CodexNativeReviewOptions, CodexNativeReviewRequest) (bool, error)
			runCall := func(payload string, rt *stubRT) runResult {
				var out bytes.Buffer
				options := Options{
					Connector: "codex", Event: "PreToolUse", HookContractID: "codex-hooks-v4",
					APIAddr: "127.0.0.1:8787", Home: home, HookDir: hookDir, CodexNativeReviewBound: true,
					CodexNativeReviewTeamID: "ABCDEFGHIJ", Stdout: &out, Stderr: io.Discard,
					Stdin: strings.NewReader(payload), HTTPClient: &http.Client{Transport: rt},
				}
				code := runCodexReviewGate(t.Context(), options, review)
				return runResult{stdout: out.String(), code: code, rt: rt}
			}
			retry := strings.Replace(codexNativeReviewCall, `"tool_use_id":"c"`, `"tool_use_id":"second"`, 1)
			review = func(ctx context.Context, opts CodexNativeReviewOptions, request CodexNativeReviewRequest) (bool, error) {
				rt := ok(`{"action":"allow","codex_native_review":false}`)
				concurrent := runCall(retry, rt)
				if !nativeOutageBlocked(concurrent) || rt.gotReq != nil {
					t.Fatal("the concurrent call passed or reached policy while the turn review was held")
				}
				return reviewCodexNativeAction(ctx, opts, request, codexReviewTestCommand(t, decision))
			}
			first := runCall(codexNativeReviewCall, ok(`{"action":"alert","codex_native_review":true}`))
			if !nativeOutageBlocked(first) || strings.Contains(first.stdout, "stopped Computer Use for this turn") != (decision == "cancel_control") {
				t.Fatalf("unexpected first denial: %s", first.stdout)
			}
			for _, next := range []struct {
				payload string
				blocked bool
			}{
				{retry, decision == "cancel_control"},
				{strings.Replace(retry, `"turn_id":"t"`, `"turn_id":"new-turn"`, 1), false},
				{strings.Replace(retry, `"session_id":"s"`, `"session_id":"new-session"`, 1), false},
			} {
				rt := ok(`{"action":"allow","codex_native_review":false}`)
				result := runCall(next.payload, rt)
				if nativeOutageBlocked(result) != next.blocked || (rt.gotReq == nil) != next.blocked {
					t.Fatalf("retry blocked=%t request=%v, want blocked=%t: %s", nativeOutageBlocked(result), rt.gotReq != nil, next.blocked, result.stdout)
				}
			}
		})
	}
}
