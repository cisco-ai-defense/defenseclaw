// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
)

// Only a Secure Client hook with a resolved managed runtime walks the
// process table for the agent's executable; OSS and standalone hooks keep
// the options they had.
func TestSecureClientHookNamesTheAgentExecutable(t *testing.T) {
	saved := hookAgentExecutable
	t.Cleanup(func() { hookAgentExecutable = saved })
	walks := 0
	hookAgentExecutable = func() string { walks++; return "/opt/homebrew/bin/claude" }
	for _, tc := range []struct {
		name string
		opts hookexec.Options
		want string
	}{
		{"secure client", hookexec.Options{ManagedEnterprise: true, SecureClient: true}, "/opt/homebrew/bin/claude"},
		{"secure client runtime failure", hookexec.Options{ManagedEnterprise: true, SecureClient: true, ManagedRuntimeFailure: "x"}, ""},
		{"standalone", hookexec.Options{ManagedEnterprise: true}, ""},
		{"per user", hookexec.Options{}, ""},
	} {
		walks = 0
		opts := tc.opts
		applySecureClientAgentExecutable(&opts)
		if opts.AgentExecutable != tc.want || (tc.want == "") != (walks == 0) {
			t.Errorf("%s: AgentExecutable = %q after %d walks, want %q", tc.name, opts.AgentExecutable, walks, tc.want)
		}
	}
}
