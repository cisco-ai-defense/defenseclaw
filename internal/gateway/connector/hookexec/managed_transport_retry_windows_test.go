// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hookexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/managed"
)

func fastManagedPeerRetries(t *testing.T) {
	t.Helper()
	old := managedEnterprisePeerRetryDelay
	managedEnterprisePeerRetryDelay = func(int) time.Duration { return time.Millisecond }
	t.Cleanup(func() {
		managedTransportTestMu.Lock()
		defer managedTransportTestMu.Unlock()
		managedEnterprisePeerRetryDelay = old
	})
}

// A connection whose row has not reached the owner-PID table yet is retried
// within the hook's deadline and then verified.
func TestManagedEnterpriseTransportRetriesUnconfirmedOwnerThenConnects(t *testing.T) {
	managedTransportTestMu.Lock()
	defer managedTransportTestMu.Unlock()
	fastManagedPeerRetries(t)

	listener := listenManagedTransportTest(t)
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				buffer := make([]byte, 4096)
				if n, _ := conn.Read(buffer); n == 0 {
					return
				}
				_, _ = io.WriteString(conn,
					"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 18\r\nConnection: close\r\n\r\n{\"action\":\"allow\"}")
			}(conn)
		}
	}()
	lookups := 0
	restoreManagedTransportSeams(t,
		func(string) (uint32, error) { return 505, nil },
		func(net.Conn) (uint32, error) {
			lookups++
			if lookups < 3 {
				return 0, errors.New("no ESTABLISHED reverse tuple")
			}
			return 505, nil
		},
	)
	client, err := managedEnterpriseHTTPClient(2*time.Second, listener.Addr().String(), "DefenseClawGateway")
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Post("http://"+listener.Addr().String()+"/api/v1/hook", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("retried verification failed: %v", err)
	}
	_ = response.Body.Close()
	if lookups != 3 {
		t.Fatalf("owner lookups = %d, want 3", lookups)
	}
}

// An owner that stays unconfirmed (an unreadable table, a zero owner, a
// service PID that keeps moving) follows a Secure Client hook's fail mode
// after the retries, and nothing is written to the port. The standalone
// profile keeps it closed.
func TestManagedEnterpriseTransportUnconfirmedOwnerFollowsFailMode(t *testing.T) {
	for _, tc := range []struct {
		name      string
		connected func(lastQueried uint32) (uint32, error)
		moving    bool
	}{
		{
			name: "owner table unreadable",
			connected: func(uint32) (uint32, error) {
				return 0, errors.New("read IPv4 owner-PID table: busy")
			},
		},
		{
			name:      "owner PID zero",
			connected: func(uint32) (uint32, error) { return 0, nil },
		},
		{
			// The connection belongs to the PID the first query of each
			// attempt returned; the re-query already sees the next one.
			name:      "service PID keeps moving",
			connected: func(lastQueried uint32) (uint32, error) { return lastQueried, nil },
			moving:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			managedTransportTestMu.Lock()
			defer managedTransportTestMu.Unlock()
			fastManagedPeerRetries(t)
			listener := listenManagedTransportTest(t)
			defer listener.Close()
			bytesRead := acceptManagedTransportBytes(t, listener)
			lastQueried := uint32(700)
			restoreManagedTransportSeams(t,
				func(string) (uint32, error) {
					if tc.moving {
						lastQueried++
					}
					return lastQueried, nil
				},
				func(net.Conn) (uint32, error) { return tc.connected(lastQueried) },
			)

			client, err := managedEnterpriseHTTPClient(time.Second, listener.Addr().String(), "DefenseClawGateway")
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Post("http://"+listener.Addr().String()+"/api/v1/hook", "application/json",
				strings.NewReader(`{"secret":"must-not-leak"}`))
			if !errors.Is(err, errManagedGatewayPeerUnverified) || !errors.Is(err, errManagedGatewayPeerUnconfirmed) {
				t.Fatalf("unconfirmed owner error = %v", err)
			}
			secureClient := Options{ManagedEnterprise: true, SecureClient: true}
			if got := managedPeerFailureReason(secureClient, err); got != managedGatewayPeerUnconfirmedReason {
				t.Fatalf("reason = %q", got)
			}
			// Secure Client hooks never fail closed.
			for _, failMode := range []string{"open", "closed"} {
				if got := managedPeerFailMode(secureClient, failMode, err); got != "open" {
					t.Fatalf("fail mode %q became %q, want open", failMode, got)
				}
			}
			standalone := Options{ManagedEnterprise: true, ExplainUnenrolledAccount: true}
			if got := managedPeerFailMode(standalone, "open", err); got != "closed" {
				t.Fatalf("standalone unconfirmed owner fail mode = %q, want closed", got)
			}
			if got := managedPeerFailureReason(standalone, err); got != managedGatewayPeerUnverifiedReason {
				t.Fatalf("standalone reason = %q", got)
			}
			if ManagedOutageFailsOpen(Options{ManagedEnterprise: true, ExplainUnenrolledAccount: true, FailMode: "open"}, err) {
				t.Fatal("standalone unconfirmed owner counted as an outage")
			}
			if got := <-bytesRead; len(got) != 0 {
				t.Fatalf("unconfirmed listener received %d request bytes: %q", len(got), got)
			}
		})
	}
}

// A positively identified foreign owner is not retried away. The call is never
// sent to it: a standalone hook stays closed, and a Secure Client hook, which
// never fails closed, lets the call run.
func TestManagedEnterpriseTransportForeignOwnerIsNotRetried(t *testing.T) {
	managedTransportTestMu.Lock()
	defer managedTransportTestMu.Unlock()
	fastManagedPeerRetries(t)
	listener := listenManagedTransportTest(t)
	defer listener.Close()
	lookups := 0
	restoreManagedTransportSeams(t,
		func(string) (uint32, error) { return 101, nil },
		func(net.Conn) (uint32, error) {
			lookups++
			return 202, nil
		},
	)
	client, err := managedEnterpriseHTTPClient(time.Second, listener.Addr().String(), "DefenseClawGateway")
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Post("http://"+listener.Addr().String()+"/api/v1/hook", "application/json", strings.NewReader(`{}`))
	secureClient := Options{ManagedEnterprise: true, SecureClient: true}
	standalone := Options{ManagedEnterprise: true, ManagedStandalone: true}
	if !errors.Is(err, errManagedGatewayPortHeld) || managedPeerFailMode(secureClient, "closed", err) != "open" ||
		managedPeerFailMode(standalone, "open", err) != "closed" {
		t.Fatalf("foreign owner error = %v", err)
	}
	if lookups != 1 {
		t.Fatalf("foreign owner looked up %d times, want 1", lookups)
	}
}

// A transport the authenticated runtime's endpoint cannot build sends nothing
// and lets a Secure Client hook's call run in every fail mode, with a durable
// record. The standalone profile keeps its closed peer refusal.
func TestManagedEnterpriseRunEndpointBuildFailureFollowsFailMode(t *testing.T) {
	for _, tc := range []struct {
		failMode     string
		secureClient bool
		wantBlock    bool
		wantReason   string
	}{
		{failMode: "open", secureClient: true, wantReason: managedGatewayEndpointInvalidReason},
		{failMode: "closed", secureClient: true, wantReason: managedGatewayEndpointInvalidReason},
		{failMode: "open", wantBlock: true, wantReason: managedGatewayPeerUnverifiedReason},
	} {
		t.Run(fmt.Sprintf("%s/secure_client=%t", tc.failMode, tc.secureClient), func(t *testing.T) {
			records := captureManagedHookDecisions(t)
			home := t.TempDir()
			token := "authenticated-token"
			var out, errb bytes.Buffer
			code := Run(context.Background(), Options{
				Connector:                 "codex",
				Event:                     "PreToolUse",
				HookContractID:            "codex-hooks-v4",
				APIAddr:                   "127.0.0.1:18970",
				Home:                      home,
				HookDir:                   filepath.Join(home, "hooks"),
				FailMode:                  tc.failMode,
				ManagedEnterprise:         true,
				SecureClient:              tc.secureClient,
				ManagedGatewayServiceName: `bad\name`,
				AuthenticatedManagedToken: &token,
				Stdin:                     strings.NewReader(`{"hook_event_name":"PreToolUse"}`),
				Stdout:                    &out,
				Stderr:                    &errb,
			})
			// A Codex block is Codex's own PreToolUse deny on stdout with
			// exit 0 (emitCodexBlock); an allow writes no deny.
			denied := strings.Contains(out.String(), `"permissionDecision":"deny"`)
			if code != 0 || denied != tc.wantBlock {
				t.Fatalf("code = %d denied = %t, want 0 and %t; stdout=%q stderr=%q", code, denied, tc.wantBlock, out.String(), errb.String())
			}
			if !tc.secureClient {
				// The standalone profile keeps main's peer refusal, which also
				// records its outage probes; only the boundary refusal is
				// pinned here.
				found := false
				for _, record := range *records {
					if record.marker == managed.MarkerBoundary && strings.Contains(record.line, `reason="`+tc.wantReason+`"`) {
						found = true
					}
				}
				if !found {
					t.Fatalf("durable records = %+v, want a boundary record with reason %s", *records, tc.wantReason)
				}
				return
			}
			requireOneManagedRecord(t, *records, managed.MarkerDegraded, `reason="`+tc.wantReason+`"`)
			if (*records)[0].source != managedHookDecisionRecordDefaultSource {
				t.Fatalf("invalid service name selected event source %q", (*records)[0].source)
			}
		})
	}
}

func TestManagedHookDecisionRecordSourceUsesProtectedServiceName(t *testing.T) {
	if got := ManagedHookDecisionRecordSource("DefenseClawGatewayCert"); got != "DefenseClawGatewayCert" {
		t.Fatalf("source = %q", got)
	}
	for _, invalid := range []string{"", " padded", `a\b`, "a/b"} {
		if got := ManagedHookDecisionRecordSource(invalid); got != managedHookDecisionRecordDefaultSource {
			t.Fatalf("source(%q) = %q", invalid, got)
		}
	}
}
