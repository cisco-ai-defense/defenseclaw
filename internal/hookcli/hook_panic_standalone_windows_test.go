// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookcli

import "testing"

// The Windows standalone binary on a Secure Client host is no Secure Client
// hook, so its panic keeps the standalone closed answer; the Secure Client
// hook still fails open. A standalone check that panics counts as no
// standalone hook.
func TestHookPanicOptionsKeepTheWindowsStandaloneHookClosed(t *testing.T) {
	savedHost, savedStandalone := SecureClientHost, standaloneEnterpriseHookCheck
	t.Cleanup(func() { SecureClientHost, standaloneEnterpriseHookCheck = savedHost, savedStandalone })
	SecureClientHost = func() bool { return true }
	args := []string{"hook", "--connector", "codex", "--event", "PreToolUse", "--enterprise-managed"}
	for _, standalone := range []bool{true, false} {
		standaloneEnterpriseHookCheck = func(string) bool { return standalone }
		opts := hookPanicOptions(args)
		if !opts.ManagedEnterprise || !opts.SecureClient || opts.ExplainUnenrolledAccount != standalone {
			t.Fatalf("standalone=%t: options %+v, want ExplainUnenrolledAccount=%t on a Secure Client host", standalone, opts, standalone)
		}
	}
	standaloneEnterpriseHookCheck = func(string) bool { panic("standalone check") }
	if opts := hookPanicOptions(args); opts.ExplainUnenrolledAccount {
		t.Fatal("a panicking standalone check must keep the Secure Client hook")
	}
	if opts := hookPanicOptions([]string{"hook", "--connector", "codex"}); opts.ExplainUnenrolledAccount {
		t.Fatal("an unmanaged hook is never the standalone managed hook")
	}
}
