// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
)

func TestAgentQuarantineRechecksBeforeGatewayFailure(t *testing.T) {
	const payload = `{"hook_event_name":"PreToolUse","session_id":"test"}`
	for _, test := range []struct {
		name, target, connector string
		status, initialVersion  int
		initiallyBlocked        bool
		renderOnly              bool
		wantBlocked             bool
		wantReads               int32
	}{
		{
			name: "engaged during a transport failure", target: "codex", connector: "codex",
			initialVersion: 2, wantBlocked: true, wantReads: 2,
		},
		{
			name: "first projection arrives before an HTTP error", target: "codex", connector: "codex",
			status: http.StatusTooManyRequests, wantBlocked: true, wantReads: 2,
		},
		{
			name: "sibling stays available", target: "codex", connector: "claudecode",
			initialVersion: 2, wantReads: 2,
		},
		{
			name: "known quarantine stays pinned without a gateway release", target: "claudecode", connector: "codex",
			initialVersion: 2, initiallyBlocked: true, wantBlocked: true, wantReads: 1,
		},
		{
			name: "render only does not recheck", target: "codex", connector: "codex",
			initialVersion: 2, renderOnly: true, wantReads: 1,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requestStarted atomic.Bool
			var reads atomic.Int32
			rt := &stubRT{onRequest: func(_ *stubRT, req *http.Request) (*http.Response, error) {
				requestStarted.Store(true)
				if test.status == 0 {
					return nil, io.ErrUnexpectedEOF
				}
				return &http.Response{
					StatusCode: test.status,
					Body:       io.NopCloser(strings.NewReader(`{"error":"gateway unavailable"}`)),
					Request:    req,
				}, nil
			}}
			result := run(t, test.connector, rt, func(opts *Options) {
				token := "authenticated-token"
				opts.AuthenticatedManagedToken = &token
				opts.ManagedEnterprise, opts.SecureClient = true, true
				opts.Event, opts.HookContractID = "PreToolUse", "codex-hooks-v4"
				opts.Stdin = strings.NewReader(payload)
				opts.renderOnly = test.renderOnly
				opts.AgentQuarantined = func(connector, _ string) (int, bool) {
					reads.Add(1)
					if !requestStarted.Load() {
						return test.initialVersion, test.initiallyBlocked
					}
					return 2, connector == test.target
				}
			})
			if !requestStarted.Load() || result.code != 0 || reads.Load() != test.wantReads ||
				strings.Contains(result.stdout, agentquarantine.Message) != test.wantBlocked ||
				strings.Contains(result.stdout, `"permissionDecision":"deny"`) != test.wantBlocked {
				t.Fatalf("request started=%t exit=%d reads=%d stdout=%q stderr=%q",
					requestStarted.Load(), result.code, reads.Load(), result.stdout, result.stderr)
			}
		})
	}
}
