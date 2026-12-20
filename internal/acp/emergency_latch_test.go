// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package acp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
)

// withOSSEmergencyLatch points the per-user latch at path for one test.
func withOSSEmergencyLatch(t *testing.T, path string) {
	t.Helper()
	previous := acpOSSEmergencyLatchPath
	acpOSSEmergencyLatchPath = func() string { return path }
	t.Cleanup(func() { acpOSSEmergencyLatchPath = previous })
}

// A per-user observe guard reads its own install's outage latch: an
// engaged Emergency Stop keeps a frame it could not evaluate from being
// delivered, as the managed guard's latch does; absent or for another
// connector, the frame goes through; a corrupt latch fails closed.
func TestPerUserObserveGuardHonorsOSSEmergencyLatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, latch.OSSFileName)
	withOSSEmergencyLatch(t, path)

	all, err := latch.Render(3, []latch.Entry{{ScopeKind: latch.ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	other, err := latch.Render(4, []latch.Entry{{ScopeKind: latch.ScopeConnectors, Connectors: []string{"zzz-other"}}})
	if err != nil {
		t.Fatal(err)
	}
	prompt := `{"jsonrpc":"2.0","id":7,"method":"session/prompt","params":{"sessionId":"s","prompt":[]}}` + "\n"
	for _, tc := range []struct {
		name      string
		latch     []byte
		held      bool
		delivered bool
	}{
		{name: "no latch", latch: nil, held: false, delivered: true},
		{name: "engaged for every connector", latch: all, held: true, delivered: false},
		{name: "engaged for another connector", latch: other, held: false, delivered: true},
		{name: "corrupt latch", latch: []byte("not a latch\n"), held: true, delivered: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(path)
			if tc.latch != nil {
				if err := os.WriteFile(path, tc.latch, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			opts := ProxyOptions{AgentID: "kiro", Mode: ModeObserve, Evaluator: &recordingEvaluator{err: errors.New("offline")}, Stderr: io.Discard}
			if got := acpEmergencyLatchHeld(opts); got != tc.held {
				t.Fatalf("acpEmergencyLatchHeld = %v, want %v", got, tc.held)
			}
			var forwarded, client bytes.Buffer
			state := &proxyState{pendingClient: map[string]string{}, pendingAgent: map[string]string{}, peerProtocolFixes: true}
			if err := copyFrames(context.Background(), opts, state, ClientToAgent, strings.NewReader(prompt), &forwarded, &client); err != nil {
				t.Fatal(err)
			}
			if delivered := strings.Contains(forwarded.String(), `"id":7`); delivered != tc.delivered {
				t.Fatalf("delivered = %v, want %v: agent=%q client=%q", delivered, tc.delivered, forwarded.String(), client.String())
			}
		})
	}
}

// The per-user latch path is the data directory's .emergency-stop, the
// file emergencystop.OSSLayout writes.
func TestOSSEmergencyLatchPathFollowsDefenseClawHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("DEFENSECLAW_HOME", home)
	if got, want := acpOSSEmergencyLatchPath(), filepath.Join(home, ".emergency-stop"); got != want {
		t.Fatalf("OSS latch path = %q, want %q", got, want)
	}
}
