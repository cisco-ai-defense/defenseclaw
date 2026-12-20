// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
)

// saveEmergencyStopSeams restores every CLI seam the tests below replace.
func saveEmergencyStopSeams(t *testing.T) {
	t.Helper()
	sc, mh, pr, now, oss, get, poke, latchFn := emergencyStopSecureClientFn, emergencyStopManagedHostFn, emergencyStopPrivilegedFn,
		emergencyStopNowFn, emergencyStopOSSDataDirFn, emergencyStopGatewayGetFn, emergencyStopGatewayPokeFn, emergencyStopManagedLatchFn
	t.Cleanup(func() {
		emergencyStopSecureClientFn, emergencyStopManagedHostFn, emergencyStopPrivilegedFn = sc, mh, pr
		emergencyStopNowFn, emergencyStopOSSDataDirFn, emergencyStopGatewayGetFn = now, oss, get
		emergencyStopGatewayPokeFn, emergencyStopManagedLatchFn = poke, latchFn
	})
}

// A standard user on a managed host cannot read the root-only store; while
// the gateway is down, status reads the public outage latch so an active
// stop never shows as DISENGAGED.
func TestEmergencyStopStatusStandardUserReadsManagedLatchWhenGatewayDown(t *testing.T) {
	saveEmergencyStopSeams(t)
	now := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "emergency-stop-latch")
	emergencyStopSecureClientFn = func() bool { return false }
	emergencyStopManagedHostFn = func() bool { return true }
	emergencyStopPrivilegedFn = func() bool { return false }
	emergencyStopNowFn = func() time.Time { return now }
	emergencyStopGatewayGetFn = func(context.Context, bool, *config.Config, any) error {
		return errors.New("connection refused")
	}
	emergencyStopManagedLatchFn = func() (string, latch.Options) { return path, latch.Options{} }

	status := func() (emergencyStopStatusOutput, string) {
		t.Helper()
		out, err := runEmergencyStopCLI(t, false, "status", "--json")
		if err != nil {
			t.Fatalf("status: %v\n%s", err, out)
		}
		var res emergencyStopStatusOutput
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("decode status: %v\n%s", err, out)
		}
		text, err := runEmergencyStopCLI(t, false, "status")
		if err != nil {
			t.Fatalf("status text: %v\n%s", err, text)
		}
		return res, text
	}

	// No latch: disengaged.
	if res, text := status(); res.Engaged || res.Invalid || res.LatchExisted || !strings.Contains(text, "DISENGAGED") {
		t.Fatalf("no latch: %+v %q", res, text)
	}

	// Engaged: one persistent connector line and one expired line.
	raw, err := latch.Render(9, []latch.Entry{
		{ScopeKind: latch.ScopeConnectors, Connectors: []string{"claudecode"}},
		{ScopeKind: latch.ScopeAll, ExpiresAtUnix: now.Add(-time.Minute).Unix()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	res, text := status()
	if !res.Engaged || res.Invalid || !res.Degraded || res.GatewayReachable || res.Epoch != 9 || res.LatchEpoch != 9 ||
		!res.LatchExisted || res.ActiveCount != 1 || len(res.LatchEntries) != 2 {
		t.Fatalf("engaged latch: %+v", res)
	}
	if !strings.Contains(text, "ENGAGED") || strings.Contains(text, "DISENGAGED") {
		t.Fatalf("engaged latch text: %q", text)
	}

	// Only expired lines: disengaged.
	raw, err = latch.Render(10, []latch.Entry{{ScopeKind: latch.ScopeAll, ExpiresAtUnix: now.Add(-time.Minute).Unix()}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if res, _ := status(); res.Engaged || res.Invalid || res.LatchEpoch != 10 {
		t.Fatalf("expired latch: %+v", res)
	}

	// Corrupt: fail-closed INVALID, as the hooks treat it.
	if err := os.WriteFile(path, []byte("garbage\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res, text := status(); !res.Invalid || !res.Engaged || !strings.Contains(text, "INVALID") {
		t.Fatalf("corrupt latch: %+v %q", res, text)
	}
}

// A positive --ttl under one second would truncate to 0, a stop that never
// expires: engage refuses it and writes nothing.
func TestEmergencyStopEngageRejectsSubSecondTTL(t *testing.T) {
	saveEmergencyStopSeams(t)
	tmp := t.TempDir()
	emergencyStopSecureClientFn = func() bool { return false }
	emergencyStopManagedHostFn = func() bool { return false }
	emergencyStopPrivilegedFn = func() bool { return false }
	emergencyStopOSSDataDirFn = func() (string, *config.Config, error) {
		return tmp, &config.Config{DataDir: tmp}, nil
	}
	emergencyStopGatewayPokeFn = func(context.Context, bool, *config.Config) error { return nil }
	emergencyStopGatewayGetFn = func(context.Context, bool, *config.Config, any) error {
		return errors.New("connection refused")
	}
	for _, ttl := range []string{"500ms", "999ms", "1ns"} {
		out, err := runEmergencyStopCLI(t, false, "engage", "--mode", "deny", "--ttl", ttl, "--json")
		if err == nil {
			t.Fatalf("--ttl %s was accepted:\n%s", ttl, out)
		}
		if !strings.Contains(out+err.Error(), "shortest TTL is 1s") {
			t.Fatalf("--ttl %s error does not explain the limit: %v\n%s", ttl, err, out)
		}
	}
	if _, err := os.Stat(emergencystop.OSSLayout(tmp).StatePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused --ttl wrote state.json: %v", err)
	}
	out, err := runEmergencyStopCLI(t, false, "engage", "--mode", "deny", "--ttl", "1s", "--json")
	if err != nil {
		t.Fatalf("--ttl 1s: %v\n%s", err, out)
	}
}
