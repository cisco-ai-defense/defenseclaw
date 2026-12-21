// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

func TestAgentQuarantineUsesGatewayBeforeLocalFallback(t *testing.T) {
	for _, target := range []string{"claudecode", "codex"} {
		for _, connector := range []string{"claudecode", "codex"} {
			events := []string{"UserPromptSubmit", "PreToolUse", "PermissionRequest"}
			if connector == "claudecode" {
				events = append(events, "UserPromptExpansion")
			}
			for _, event := range events {
				t.Run(target+"/"+connector+"/"+event, func(t *testing.T) {
					var released atomic.Bool
					configure := func(o *Options) {
						o.Event = event
						o.HookContractID = "codex-hooks-v4"
						o.ManagedEnterprise = true
						o.SecureClient = true
						token := "authenticated-token"
						o.AuthenticatedManagedToken = &token
						o.Stdin = strings.NewReader(`{"hook_event_name":"` + event + `","agent_id":"forged","session_id":"test"}`)
						o.AgentQuarantined = func(registeredConnector, boundEvent string) (int, bool) {
							if registeredConnector != connector || boundEvent != event {
								t.Fatalf("quarantine looked up %q/%q", registeredConnector, boundEvent)
							}
							return 1, registeredConnector == target && !released.Load()
						}
					}
					healthy := &stubRT{onRequest: func(_ *stubRT, req *http.Request) (*http.Response, error) {
						released.Store(true)
						header := make(http.Header)
						header.Set(agentquarantine.CheckedHeader, "1")
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     header,
							Body:       io.NopCloser(strings.NewReader(`{"action":"allow"}`)),
							Request:    req,
						}, nil
					}}
					result := run(t, connector, healthy, configure)
					if healthy.requests != 1 || result.code != 0 || strings.Contains(result.stdout, agentquarantine.Message) {
						t.Fatalf("healthy gateway made %d requests, exit %d, output %q", healthy.requests, result.code, result.stdout)
					}
					released.Store(false)

					legacy := ok(`{"action":"allow"}`)
					result = run(t, connector, legacy, configure)
					if legacy.requests != 1 || result.code != 0 || strings.Contains(result.stdout, agentquarantine.Message) != (connector == target) {
						t.Fatalf("previous gateway made %d requests, exit %d, output %q", legacy.requests, result.code, result.stdout)
					}

					rt := &stubRT{err: errors.New("gateway unavailable")}
					result = run(t, connector, rt, configure)
					if connector != target {
						baseline := run(t, connector, &stubRT{err: rt.err}, func(opts *Options) {
							configure(opts)
							opts.AgentQuarantined = nil
						})
						if rt.requests != 1 || result.code != baseline.code || result.stdout != baseline.stdout ||
							strings.Contains(result.stdout, agentquarantine.Message) {
							t.Fatalf("untargeted hook made %d gateway requests, got exit %d, output %q; want exit %d, output %q",
								rt.requests, result.code, result.stdout, baseline.code, baseline.stdout)
						}
						return
					}
					var denied struct {
						Decision           string `json:"decision"`
						Reason             string `json:"reason"`
						HookSpecificOutput struct {
							Event                    string `json:"hookEventName"`
							PermissionDecision       string `json:"permissionDecision"`
							PermissionDecisionReason string `json:"permissionDecisionReason"`
							Decision                 struct {
								Behavior string `json:"behavior"`
								Message  string `json:"message"`
							} `json:"decision"`
						} `json:"hookSpecificOutput"`
					}
					if err := json.Unmarshal([]byte(result.stdout), &denied); err != nil {
						t.Fatalf("decode native quarantine denial: %v, stdout %q", err, result.stdout)
					}
					native := denied.HookSpecificOutput
					var validDeny bool
					switch event {
					case "PreToolUse":
						validDeny = native.Event == event && native.PermissionDecision == "deny" &&
							native.PermissionDecisionReason == agentquarantine.Message
					case "PermissionRequest":
						validDeny = native.Event == event && native.Decision.Behavior == "deny" &&
							native.Decision.Message == agentquarantine.Message
					default:
						validDeny = denied.Decision == "block" && denied.Reason == agentquarantine.Message
					}
					if rt.requests != 1 || result.code != 0 || !validDeny {
						t.Fatalf("quarantined hook made %d gateway requests, exit %d, output %q", rt.requests, result.code, result.stdout)
					}
				})
			}
		}
	}
}

func TestAgentQuarantineRecordsNativeLocalDenials(t *testing.T) {
	const payload = `{"sessionId":"local-session","toolName":"shell","toolArgs":{"command":"private-payload-marker"}}`
	for _, test := range []struct {
		name        string
		oversized   bool
		unreachable bool
		late        bool
		renderOnly  bool
	}{
		{name: "oversized request", oversized: true},
		{name: "gateway unavailable", unreachable: true},
		{name: "incompatible gateway reply"},
		{name: "quarantine arrived before reply", late: true},
		{name: "render only", unreachable: true, renderOnly: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			records := captureManagedHookDecisions(t)
			var engaged atomic.Bool
			engaged.Store(!test.late)
			rt := &stubRT{onRequest: func(_ *stubRT, req *http.Request) (*http.Response, error) {
				if test.unreachable {
					return nil, errors.New("gateway unavailable")
				}
				engaged.Store(true)
				return &http.Response{
					StatusCode: http.StatusOK, Request: req,
					Body: io.NopCloser(strings.NewReader(`{"action":"allow"}`)),
				}, nil
			}}
			result := run(t, "copilot", rt, func(opts *Options) {
				token := "authenticated-token"
				opts.AuthenticatedManagedToken = &token
				opts.ManagedEnterprise, opts.SecureClient = true, true
				opts.renderOnly = test.renderOnly
				opts.Stdin = strings.NewReader(payload)
				if test.oversized {
					opts.MaxBody = int64(len(payload) - 1)
				}
				opts.AgentQuarantined = func(_, _ string) (int, bool) {
					return 2, engaged.Load()
				}
			})
			if result.code != 0 || !copilotCLIDeny(result.stdout) || !strings.Contains(result.stdout, agentquarantine.Message) {
				t.Fatalf("exit=%d, stdout=%q, want native Copilot quarantine denial", result.code, result.stdout)
			}
			if test.renderOnly {
				if len(*records) != 0 {
					t.Fatalf("rendering recorded a decision: %+v", *records)
				}
				return
			}
			requireOneManagedRecord(t, *records, managed.MarkerDegraded, `category="policy"`, `decision="block"`, `fail_mode="closed"`)
			requireManagedRecordReason(t, *records, agentquarantine.Message)
		})
	}
}

func TestAgentQuarantineDeniesWhenTheAuditStalls(t *testing.T) {
	for _, stalled := range []string{"durable recorder", "failure log home"} {
		t.Run(stalled, func(t *testing.T) {
			release := make(chan struct{})
			entered := make(chan struct{})
			exited := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unblock()
			stall := func() {
				close(entered)
				<-release
				close(exited)
			}
			records := make(chan managedDecisionRecord, 2)
			result := make(chan runResult, 1)
			go func() {
				result <- run(t, "copilot", &stubRT{err: errors.New("gateway unavailable")}, func(opts *Options) {
					token := "authenticated-token"
					opts.AuthenticatedManagedToken = &token
					opts.ManagedEnterprise, opts.SecureClient = true, true
					opts.Stdin = strings.NewReader(`{"sessionId":"local-session","toolName":"shell","toolArgs":{"command":"private-payload-marker"}}`)
					opts.AgentQuarantined = func(_, _ string) (int, bool) { return 2, true }
					opts.FailureLogHome = func() string {
						if stalled == "failure log home" {
							stall()
						}
						return ""
					}
					opts.failureLog = &preparedFailureLog{record: func(source, marker, line string) {
						if stalled == "durable recorder" {
							stall()
						}
						records <- managedDecisionRecord{source: source, marker: marker, line: line}
					}}
				})
			}()

			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("audit did not enter the stalled operation")
			}
			select {
			case result := <-result:
				if result.code != 0 || !copilotCLIDeny(result.stdout) ||
					!strings.Contains(result.stdout, agentquarantine.Message) || strings.Count(result.stdout, "\n") != 1 {
					t.Fatalf("exit=%d, stdout=%q, want one native Copilot quarantine denial", result.code, result.stdout)
				}
			case <-time.After(time.Second):
				t.Fatal("quarantine did not answer while its audit was stalled")
			}
			unblock()
			select {
			case <-exited:
			case <-time.After(5 * time.Second):
				t.Fatal("stalled operation did not resume")
			}
			select {
			case record := <-records:
				requireOneManagedRecord(t, []managedDecisionRecord{record}, managed.MarkerDegraded, `category="policy"`, `decision="block"`, `fail_mode="closed"`)
				requireManagedRecordReason(t, []managedDecisionRecord{record}, agentquarantine.Message)
			case <-time.After(5 * time.Second):
				t.Fatal("audit did not record the local denial after resuming")
			}
			select {
			case extra := <-records:
				t.Fatalf("recorded the quarantine twice: %+v", extra)
			default:
			}
		})
	}
}

func TestAgentQuarantineSkipsLifecycleAndOtherDeploymentModes(t *testing.T) {
	sp, _ := specFor("codex")
	check := func(connector, event string) (int, bool) {
		t.Fatalf("unexpected quarantine check for %s/%s", connector, event)
		return 1, true
	}
	for _, opts := range []Options{
		{AgentQuarantined: check, Event: "PreToolUse"},
		{AgentQuarantined: check, ManagedEnterprise: true, ManagedStandalone: true, Event: "PreToolUse"},
		{AgentQuarantined: check, ManagedEnterprise: true, ExplainUnenrolledAccount: true, Event: "PreToolUse"},
		{AgentQuarantined: check, ManagedEnterprise: true, SecureClient: true, Event: "Stop"},
		{ManagedEnterprise: true, SecureClient: true, Event: "PreToolUse"},
	} {
		if version, blocked := readAgentQuarantine(opts, sp); version != 0 || blocked {
			t.Fatal("quarantine denied an ineligible event or deployment mode")
		}
	}
}

func TestAgentQuarantineDoesNotFailOpenAtAnswerDeadline(t *testing.T) {
	spec, _ := specFor("codex")
	answer := renderNoAnswer(Options{
		ManagedEnterprise:         true,
		SecureClient:              true,
		Event:                     "PreToolUse",
		quarantineFallbackVersion: 1,
	}, spec, "open")
	if !answer.blocked || !strings.Contains(string(answer.out), agentquarantine.Message) ||
		!strings.Contains(string(answer.out), `"permissionDecision":"deny"`) {
		t.Fatalf("deadline fallback was not a native quarantine denial: %q", answer.out)
	}
}

func TestAgentQuarantineWatchdogDeliversAndRecordsDeadlineDeny(t *testing.T) {
	shortAnswerBudget(t, 500*time.Millisecond)
	records := captureManagedHookDecisions(t)
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	exited := make(chan int, 1)
	returned := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer func() {
		unblock()
		select {
		case <-returned:
		case <-time.After(5 * time.Second):
			t.Error("hook did not return once the transport was released")
		}
	}()

	token := "authenticated-token"
	stdout := &firstWriteRecorder{}
	var returnCode int
	go func() {
		defer close(returned)
		returnCode = run(t, "copilot", &stubRT{
			onRequest: func(*stubRT, *http.Request) (*http.Response, error) {
				select {
				case entered <- struct{}{}:
				default:
				}
				<-release
				return nil, errors.New("gateway did not answer")
			},
		}, func(opts *Options) {
			// A run-scoped Windows Secure Client certification hook can
			// authenticate its projection before the production SC flag is set.
			opts.ManagedEnterprise = true
			opts.AuthenticatedManagedToken = &token
			opts.Stdin = strings.NewReader(`{"sessionId":"session","toolName":"shell","toolArgs":{"command":"echo hi"}}`)
			opts.Stdout = stdout
			opts.Exit = func(code int) { exited <- code }
			opts.AgentQuarantined = func(_, _ string) (int, bool) { return 2, true }
		}).code
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("hook never reached the waiting gateway")
	}
	select {
	case code := <-exited:
		if code != 0 {
			t.Fatalf("deadline exit = %d, want 0 for a native Copilot denial", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watchdog did not answer while the gateway was still waiting")
	}
	unblock()
	select {
	case <-returned:
		if returnCode != 0 {
			t.Fatalf("hook returned %d after the watchdog answered", returnCode)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hook did not return once the transport was released")
	}
	out, _ := stdout.read()
	if !copilotCLIDeny(out) || !strings.Contains(out, agentquarantine.Message) || strings.Count(out, "\n") != 1 {
		t.Fatalf("stdout = %q, want exactly one native Copilot quarantine denial", out)
	}
	if len(*records) != 1 || !strings.Contains((*records)[0].line, `category="policy"`) ||
		!strings.Contains((*records)[0].line, `decision="block"`) ||
		!strings.Contains((*records)[0].line, `fail_mode="closed"`) {
		t.Fatalf("durable records = %+v, want one blocked quarantine policy decision", *records)
	}
	requireManagedRecordReason(t, *records, agentquarantine.Message)
}

func TestAgentQuarantineUsesNormalizedCopilotDelivery(t *testing.T) {
	for _, tc := range []struct {
		name, fixture, sentEvent, sentSurface string
		wantQuarantine                        bool
	}{
		{"legacy CLI delivery", "1.0.18-PreToolUse.json", "preToolUse", "", true},
		{"genuine Local delivery", "1.0.21-PreToolUse.json", "PreToolUse", copilotVSCodeLocalSurface, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := copilotCLIPascalFixture(t, tc.fixture)
			rt := &stubRT{err: errors.New("gateway unavailable")}
			lookups := 0
			result := run(t, "copilot", rt, func(opts *Options) {
				opts.Event, opts.HookSurface = "PreToolUse", copilotVSCodeLocalSurface
				opts.ManagedEnterprise, opts.SecureClient = true, true
				token := "authenticated-token"
				opts.AuthenticatedManagedToken = &token
				opts.Stdin = strings.NewReader(payload)
				opts.AgentQuarantined = func(connector, event string) (int, bool) {
					lookups++
					if connector != "copilot" || event != tc.sentEvent {
						t.Fatalf("quarantine looked up %q/%q, want copilot/%s", connector, event, tc.sentEvent)
					}
					return 2, true
				}
			})
			if rt.gotReq == nil || rt.gotReq.Header.Get("X-DefenseClaw-Copilot-Event") != tc.sentEvent ||
				rt.gotReq.Header.Get(HookDialectHeader) != tc.sentSurface {
				t.Fatalf("gateway request = %+v, want Copilot event %q and dialect %q", rt.gotReq, tc.sentEvent, tc.sentSurface)
			}
			if result.code != 0 || (lookups == 1) != tc.wantQuarantine ||
				copilotCLIDeny(result.stdout) != tc.wantQuarantine ||
				strings.Contains(result.stdout, agentquarantine.Message) != tc.wantQuarantine {
				t.Fatalf("lookups=%d, exit=%d, stdout=%q, stderr=%q", lookups, result.code, result.stdout, result.stderr)
			}
		})
	}
}

func TestAgentQuarantineRequiresMatchingProjectionVersion(t *testing.T) {
	for _, test := range []struct {
		name, marker, action string
		localVersion         int
		wantBlocked          bool
	}{
		{"v2 clears v2", "2", "allow", 2, false},
		{"v1 clears v1", "1", "allow", 1, false},
		{"v1 keeps v2 blocked", "1", "allow", 2, true},
		{"v2 keeps v1 blocked", "2", "allow", 1, true},
		{"missing marker keeps quarantine", "", "allow", 2, true},
		{"old Copilot block without a native denial keeps quarantine", "1", "block", 2, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var released atomic.Bool
			rt := &stubRT{onRequest: func(_ *stubRT, req *http.Request) (*http.Response, error) {
				released.Store(true)
				header := make(http.Header)
				if test.marker != "" {
					header.Set(agentquarantine.CheckedHeader, test.marker)
				}
				return &http.Response{
					StatusCode: http.StatusOK, Header: header,
					Body: io.NopCloser(strings.NewReader(`{"action":"` + test.action + `"}`)), Request: req,
				}, nil
			}}
			result := run(t, "copilot", rt, func(opts *Options) {
				opts.Event, opts.ManagedEnterprise, opts.SecureClient = "preToolUse", true, true
				token := "authenticated-token"
				opts.AuthenticatedManagedToken = &token
				opts.Stdin = strings.NewReader(`{"sessionId":"session","toolName":"shell","toolArgs":{"command":"echo hi"}}`)
				opts.AgentQuarantined = func(_, _ string) (int, bool) { return test.localVersion, !released.Load() }
			})
			if blocked := strings.Contains(result.stdout, agentquarantine.Message); result.code != 0 || blocked != test.wantBlocked ||
				blocked != strings.Contains(result.stdout, `"permissionDecision":"deny"`) {
				t.Fatalf("exit=%d, stdout=%q, stderr=%q", result.code, result.stdout, result.stderr)
			}
		})
	}
}

func TestAgentQuarantineObservesEngagementBeforeReply(t *testing.T) {
	for _, tc := range []struct {
		name, marker                 string
		initialVersion, finalVersion int
		initial, final               bool
		wantBlocked                  bool
		wantReads                    int32
	}{
		{"engage before allow", "2", 2, 2, false, true, true, 2},
		{"release before allow", "2", 2, 2, true, false, false, 2},
		{"reengage after the gateway verified release", "2", 2, 2, true, true, true, 2},
		{"verified clear rechecks an unmarked panic allow", "", 2, 2, false, true, true, 2},
		{"gateway marker triggers a read after no local projection", "2", 0, 2, false, true, true, 2},
		{"legacy answer keeps rolling fallback", "1", 2, 2, true, false, true, 1},
		{"first projection is published before an unmarked allow", "", 0, 2, false, true, true, 2},
		{"no verified projection still allows an unmarked reply", "", 0, 0, false, false, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			rt := &stubRT{onRequest: func(_ *stubRT, req *http.Request) (*http.Response, error) {
				header := make(http.Header)
				if tc.marker != "" {
					header.Set(agentquarantine.CheckedHeader, tc.marker)
				}
				return &http.Response{
					StatusCode: http.StatusOK, Header: header,
					Body: io.NopCloser(strings.NewReader(`{"action":"allow"}`)), Request: req,
				}, nil
			}}
			result := run(t, "copilot", rt, func(opts *Options) {
				opts.Event, opts.ManagedEnterprise, opts.SecureClient = "preToolUse", true, true
				token := "authenticated-token"
				opts.AuthenticatedManagedToken = &token
				opts.Stdin = strings.NewReader(`{"sessionId":"session","toolName":"shell","toolArgs":{"command":"echo hi"}}`)
				opts.AgentQuarantined = func(_, _ string) (int, bool) {
					if reads.Add(1) == 1 {
						return tc.initialVersion, tc.initial
					}
					return tc.finalVersion, tc.final
				}
			})
			if result.code != 0 || reads.Load() != tc.wantReads || copilotCLIDeny(result.stdout) != tc.wantBlocked ||
				strings.Contains(result.stdout, agentquarantine.Message) != tc.wantBlocked {
				t.Fatalf("exit=%d reads=%d stdout=%q stderr=%q", result.code, reads.Load(), result.stdout, result.stderr)
			}
		})
	}
}

func TestAgentQuarantineRejectsContradictoryNativeGatewayBlocks(t *testing.T) {
	for _, test := range []struct {
		name, connector, marker, body    string
		initialVersion                   int
		initiallyBlocked, finallyBlocked bool
		wantQuarantine                   bool
		wantReads                        int32
	}{
		{"Claude block with native allow cannot skip a new local denial", "claudecode", "2",
			`{"action":"block","claude_code_output":{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}}`,
			2, false, true, true, 2},
		{"Codex block with native allow cannot clear a known local denial", "codex", "2",
			`{"action":"block","codex_output":{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}}`,
			2, true, false, true, 1},
		{"Codex block with unsupported stop fields cannot clear a known local denial", "codex", "2",
			`{"action":"block","codex_output":{"continue":false,"stopReason":"stop","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"}}}`,
			2, true, false, true, 1},
		{"duplicate native decision cannot clear a known local denial", "claudecode", "2",
			`{"action":"block","claude_code_output":{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecision":"deny"}}}`,
			2, true, false, true, 1},
		{"a matching marker alone cannot clear a known local denial", "codex", "2",
			`{"action":"unknown"}`, 2, true, false, true, 1},
		{"mixed-case action cannot clear a known local denial", "codex", "2",
			`{"action":"allow","Action":"block"}`, 2, true, false, true, 1},
		{"Cursor prompt requires a literal false in the native denial", "cursor", "2",
			`{"action":"block","hook_output":{"continue":null}}`, 2, true, false, true, 1},
		{"generic Gateway deny keeps its native renderer and reason", "codex", "2",
			`{"action":"block","reason":"Gateway policy denied this call"}`, 2, true, true, false, 1},
		{"verified release preserves a valid Gateway denial", "codex", "2",
			`{"action":"block","codex_output":{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Gateway policy denied this call"}}}`,
			2, true, false, false, 1},
		{"engaged quarantine preserves a valid Gateway denial", "codex", "2",
			`{"action":"block","codex_output":{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Gateway policy denied this call"}}}`,
			2, true, true, false, 1},
		{"contradictory native output cannot skip the first published quarantine", "claudecode", "",
			`{"action":"block","claude_code_output":{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}}`,
			0, false, true, true, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			var reads atomic.Int32
			rt := &stubRT{onRequest: func(_ *stubRT, req *http.Request) (*http.Response, error) {
				header := make(http.Header)
				if test.marker != "" {
					header.Set(agentquarantine.CheckedHeader, test.marker)
				}
				return &http.Response{
					StatusCode: http.StatusOK, Header: header, Request: req,
					Body: io.NopCloser(strings.NewReader(test.body)),
				}, nil
			}}
			result := run(t, test.connector, rt, func(opts *Options) {
				event := "PreToolUse"
				if test.connector == "cursor" {
					event = "beforeSubmitPrompt"
				}
				opts.Event, opts.ManagedEnterprise, opts.SecureClient = event, true, true
				opts.HookContractID = "codex-hooks-v4"
				token := "authenticated-token"
				opts.AuthenticatedManagedToken = &token
				opts.Stdin = strings.NewReader(`{"hook_event_name":"` + event + `","session_id":"test"}`)
				opts.AgentQuarantined = func(_, _ string) (int, bool) {
					if reads.Add(1) == 1 {
						return test.initialVersion, test.initiallyBlocked
					}
					return 2, test.finallyBlocked
				}
			})
			if result.code != 0 || reads.Load() != test.wantReads || strings.Contains(result.stdout, agentquarantine.Message) != test.wantQuarantine {
				t.Fatalf("exit=%d reads=%d stdout=%q stderr=%q", result.code, reads.Load(), result.stdout, result.stderr)
			}
			wantNative := `"permissionDecision":"deny"`
			if test.connector == "cursor" {
				wantNative = `"continue":false`
			}
			if test.wantQuarantine && (!strings.Contains(result.stdout, wantNative) ||
				strings.Contains(result.stdout, `"permissionDecision":"allow"`)) {
				t.Fatalf("expected only the native local denial, got %q", result.stdout)
			}
			if !test.wantQuarantine && test.initiallyBlocked && !strings.Contains(result.stdout, "Gateway policy denied this call") {
				t.Fatalf("the valid Gateway denial was replaced: %q", result.stdout)
			}
		})
	}
}

func TestAgentQuarantineUsesCursorAndCopilotNativeDecisions(t *testing.T) {
	const oldCopilotTool = `{"sessionId":"session","timestamp":1,"cwd":"/work","toolName":"shell","toolArgs":{"command":"echo hi"}}`
	for _, test := range []struct {
		name, connector, event, payload, wantEvent, wantOutput string
	}{
		{
			name: "Cursor prompt", connector: "cursor", payload: `{"hook_event_name":"beforeSubmitPrompt"}`,
			wantEvent: "beforeSubmitPrompt", wantOutput: `{"continue":false,"user_message":"AI Defense quarantined this agent."}`,
		},
		{
			name: "Cursor tool", connector: "cursor", payload: `{"hook_event_name":"preToolUse"}`,
			wantEvent: "preToolUse", wantOutput: `{"permission":"deny","user_message":"AI Defense quarantined this agent.","agent_message":"AI Defense quarantined this agent."}`,
		},
		{
			name: "Cursor tab file read", connector: "cursor", payload: `{"hook_event_name":"beforeTabFileRead"}`,
			wantEvent: "beforeTabFileRead", wantOutput: `{"permission":"deny"}`,
		},
		{
			name: "Cursor conflicting event", connector: "cursor",
			payload: `{"hook_event_name":"preToolUse","event":"PreToolUse"}`,
		},
		{
			name: "Cursor repeated event", connector: "cursor",
			payload: `{"hook_event_name":"preToolUse","hook_event_name":"preToolUse"}`,
		},
		{
			name: "Copilot CLI tool", connector: "copilot", event: "preToolUse", payload: oldCopilotTool,
			wantEvent: "preToolUse", wantOutput: `{"permissionDecision":"deny","permissionDecisionReason":"AI Defense quarantined this agent."}`,
		},
		{
			name: "Copilot CLI permission", connector: "copilot", event: "permissionRequest", payload: oldCopilotTool,
			wantEvent: "permissionRequest", wantOutput: `{"behavior":"deny","interrupt":true,"message":"AI Defense quarantined this agent."}`,
		},
		{
			name: "Copilot CLI prompt replacement is not a hard block", connector: "copilot",
			event: "userPromptTransformed", payload: `{"sessionId":"session","timestamp":1,"cwd":"/work","prompt":"Say hi"}`,
		},
		{
			name: "Copilot cannot choose the bound event from stdin", connector: "copilot",
			payload: `{"hook_event_name":"preToolUse"}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			lookups := 0
			configure := func(opts *Options) {
				opts.Event = test.event
				opts.ManagedEnterprise, opts.SecureClient = true, true
				token := "authenticated-token"
				opts.AuthenticatedManagedToken = &token
				opts.Stdin = strings.NewReader(test.payload)
				opts.AgentQuarantined = func(connector, event string) (int, bool) {
					lookups++
					if connector != test.connector || event != test.wantEvent {
						t.Fatalf("quarantine looked up %q/%q; want %q/%q", connector, event, test.connector, test.wantEvent)
					}
					return 2, true
				}
			}
			rt := &stubRT{err: errors.New("gateway unavailable")}
			result := run(t, test.connector, rt, configure)
			if test.wantOutput == "" {
				baseline := run(t, test.connector, &stubRT{err: rt.err}, func(opts *Options) {
					configure(opts)
					opts.AgentQuarantined = nil
				})
				if lookups != 0 || result.code != baseline.code || result.stdout != baseline.stdout ||
					strings.Contains(result.stdout, agentquarantine.Message) {
					t.Fatalf("ineligible event read quarantine %d times, got exit %d, output %q; want exit %d, output %q",
						lookups, result.code, result.stdout, baseline.code, baseline.stdout)
				}
				return
			}
			if rt.requests != 1 || lookups != 1 || result.code != 0 || strings.TrimSpace(result.stdout) != test.wantOutput {
				t.Fatalf("requests=%d projection reads=%d exit=%d, stdout=%q, stderr=%q", rt.requests, lookups, result.code, result.stdout, result.stderr)
			}
		})
	}
}
