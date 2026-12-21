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

func TestCursorQuarantineRequiresNativeToolDenial(t *testing.T) {
	const stop = `{"action":"block","hook_output":{"continue":false,"stopReason":"Gateway stop"}}`
	const deny = `{"action":"block","hook_output":{"permission":"deny","user_message":"Gateway denied"}}`
	for _, test := range []struct {
		name, reply                  string
		initiallyBlocked, nowBlocked bool
		want                         string
	}{
		{"turn stop without tool denial", stop, true, true, agentquarantine.Message},
		{"engage before turn stop reaches the hook", stop, false, true, agentquarantine.Message},
		{"ordinary turn stop without quarantine", stop, false, false, "Gateway stop"},
		{"native denial retains reason", deny, true, true, "Gateway denied"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var replyStarted atomic.Bool
			rt := &stubRT{onRequest: func(_ *stubRT, req *http.Request) (*http.Response, error) {
				replyStarted.Store(true)
				header := make(http.Header)
				header.Set(agentquarantine.CheckedHeader, "2")
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     header,
					Body:       io.NopCloser(strings.NewReader(test.reply)),
					Request:    req,
				}, nil
			}}
			result := run(t, "cursor", rt, func(opts *Options) {
				opts.Event, opts.ManagedEnterprise, opts.SecureClient = "preToolUse", true, true
				token := "authenticated-token"
				opts.AuthenticatedManagedToken = &token
				opts.Stdin = strings.NewReader(`{"hook_event_name":"preToolUse","session_id":"test"}`)
				opts.AgentQuarantined = func(_, _ string) (int, bool) {
					if replyStarted.Load() {
						return 2, test.nowBlocked
					}
					return 2, test.initiallyBlocked
				}
			})
			if result.code != 0 || !strings.Contains(result.stdout, test.want) {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want %q", result.code, result.stdout, result.stderr, test.want)
			}
			if test.want == agentquarantine.Message && !strings.Contains(result.stdout, `"permission":"deny"`) {
				t.Fatalf("expected a native tool denial, got %q", result.stdout)
			}
		})
	}
}
