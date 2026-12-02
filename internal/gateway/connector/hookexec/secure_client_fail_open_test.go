// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSecureClientHookNeverFailsClosed: every fail-mode decision of a Secure
// Client hook is open, with or without strict availability and whatever mode
// it was given; a standalone managed hook keeps every one of them closed.
func TestSecureClientHookNeverFailsClosed(t *testing.T) {
	secureClient := Options{ManagedEnterprise: true, SecureClient: true, FailMode: "closed", StrictAvailability: true}
	standalone := Options{ManagedEnterprise: true, FailMode: "open"}
	decisions := map[string]func(Options) string{
		"non-outage answer": func(o Options) string { return nonOutageFailMode(o, "closed") },
		"availability gap":  func(o Options) string { return secureClientAvailabilityMode(o, "closed") },
		"invalid runtime": func(o Options) string {
			return managedRuntimeFailureMode(o, "enterprise_managed_runtime_state_invalid")
		},
		"gateway port held":     func(o Options) string { return managedPeerFailMode(o, "closed", errManagedGatewayPortHeld) },
		"no answer in time":     func(o Options) string { return noAnswerFailMode(o, "closed") },
		"no answer after error": func(o Options) string { o.answeredErrorStatus = 500; return noAnswerFailMode(o, "closed") },
	}
	for name, decide := range decisions {
		if got := decide(secureClient); got != "open" {
			t.Errorf("Secure Client %s = %q, want open", name, got)
		}
		if got := decide(standalone); got != "closed" {
			t.Errorf("standalone %s = %q, want closed", name, got)
		}
	}

	opts := secureClient
	if got := closeDuringInstall(&opts, "closed"); got != "open" || opts.FailMode != "open" || opts.StrictAvailability {
		t.Fatalf("Secure Client closeDuringInstall = %q (FailMode %q, strict %v), want open and not strict",
			got, opts.FailMode, opts.StrictAvailability)
	}
}

// TestSecureClientFailOpenExcludesStandaloneHooks: the Windows standalone
// binary and the Unix standalone hook are not Secure Client hooks, even on a
// host whose options say Secure Client.
func TestSecureClientFailOpenExcludesStandaloneHooks(t *testing.T) {
	if !secureClientFailsOpen(Options{ManagedEnterprise: true, SecureClient: true}) {
		t.Fatal("a Secure Client hook does not fail open")
	}
	if secureClientFailsOpen(Options{ManagedEnterprise: true, SecureClient: true, ExplainUnenrolledAccount: true}) {
		t.Fatal("the Windows standalone binary fails open")
	}
	if secureClientFailsOpen(Options{ManagedEnterprise: true}) {
		t.Fatal("a standalone managed hook fails open")
	}
	if secureClientFailsOpen(Options{}) {
		t.Fatal("a per-user hook fails open")
	}
}

// TestSecureClientDisabledSentinelIsIgnoredAndRecorded: a user-writable
// .disabled file cannot switch a Secure Client hook off. The hook records it
// and checks the call with the gateway as usual, so a policy block still
// blocks; a standalone managed hook keeps refusing without a gateway call.
func TestSecureClientDisabledSentinelIsIgnoredAndRecorded(t *testing.T) {
	for _, secureClient := range []bool{true, false} {
		t.Run(map[bool]string{true: "secure-client", false: "standalone"}[secureClient], func(t *testing.T) {
			records := captureManagedHookDecisions(t)
			rt := ok(`{"action":"block","reason":"matched: secret"}`)
			r := run(t, "codex", rt, func(o *Options) {
				o.Event = "UserPromptSubmit"
				o.ManagedEnterprise = true
				o.SecureClient = secureClient
				token := "authenticated-token"
				o.AuthenticatedManagedToken = &token
				o.Stdin = strings.NewReader(`{"hook_event_name":"UserPromptSubmit","session_id":"s","prompt":"x"}`)
				if err := os.WriteFile(filepath.Join(o.Home, ".disabled"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			})
			sentinelRecorded := false
			for _, rec := range *records {
				if strings.Contains(rec.line, managedRuntimeDisableSentinelReason) {
					sentinelRecorded = true
				}
			}
			if !sentinelRecorded {
				t.Fatalf("secure client %v: no durable record of the sentinel: %+v", secureClient, *records)
			}
			if secureClient {
				if rt.requests != 1 {
					t.Fatalf("Secure Client hook with the sentinel made %d gateway requests, want the call checked", rt.requests)
				}
				if !strings.Contains(r.stdout, `"decision":"block"`) {
					t.Fatalf("Secure Client policy block with the sentinel: code=%d stdout=%q, want the gateway's block", r.code, r.stdout)
				}
				return
			}
			if rt.requests != 0 {
				t.Fatalf("standalone hook with the sentinel made %d gateway requests, want none", rt.requests)
			}
		})
	}
}
