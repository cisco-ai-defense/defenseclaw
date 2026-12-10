// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"strings"
	"testing"
)

// The agent's executable path is sent by Secure Client hooks only: OSS and
// standalone hooks send the headers they did before.
func TestAgentExecutableHeaderIsSentOnlyBySecureClientHooks(t *testing.T) {
	const exe = "/opt/homebrew/bin/claude"
	for _, tc := range []struct {
		name                  string
		managed, secureClient bool
		executable            string
		want                  string
	}{
		{name: "secure client", managed: true, secureClient: true, executable: exe, want: exe},
		{name: "standalone", managed: true, executable: exe},
		{name: "per user", executable: exe},
		{name: "oversized", managed: true, secureClient: true, executable: "/" + strings.Repeat("a", maxAgentExecutableLength)},
		{name: "control character", managed: true, secureClient: true, executable: "/bin/a\nb"},
		{name: "empty", managed: true, secureClient: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := ok(`{"action":"allow"}`)
			run(t, "claudecode", rt, func(o *Options) {
				o.ManagedEnterprise = tc.managed
				o.SecureClient = tc.secureClient
				o.AgentExecutable = tc.executable
				o.Stdin = strings.NewReader(`{"hook_event_name":"PreToolUse"}`)
			})
			if rt.gotReq == nil {
				t.Fatal("no request captured")
			}
			if got := rt.gotReq.Header.Get(AgentExecutableHeader); got != tc.want {
				t.Fatalf("%s = %q, want %q", AgentExecutableHeader, got, tc.want)
			}
		})
	}
}
