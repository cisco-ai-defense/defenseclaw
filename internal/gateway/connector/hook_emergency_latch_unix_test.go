// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package connector

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
)

// latchShellProbe sources _hardening.sh in the system bash, points the
// managed latch at TEST_LATCH and trusts TEST_UID as its owner (an
// unprivileged test cannot write a root-owned file), keeps the lifecycle
// marker out of the answer, and prints what a managed hook with
// hook_fail_mode open decides: HELD (install in progress, so it fails
// closed) or FREE, then the delivery outcome of a transport failure.
const latchShellProbe = `source "$1"
defenseclaw_managed_emergency_latch_path() { _DC_EMERGENCY_LATCH_PATH="$TEST_LATCH"; }
if [ "${TEST_REAL_OWNER:-0}" != 1 ]; then
  defenseclaw_emergency_latch_owner_trusted() { [ "${1:-}" = "$TEST_UID" ]; }
fi
defenseclaw_managed_lifecycle_held() { return 1; }
defenseclaw_per_user_outage_open() { return 1; }
defenseclaw_should_fail_closed_on_unreachable() { return 1; }
if defenseclaw_install_in_progress; then echo HELD; else echo FREE; fi
defenseclaw_resolve_hook_delivery_outcome response open
echo "$_DC_HOOK_DELIVERY_OUTCOME"
`

func runLatchShellProbe(t *testing.T, helper, latchPath, connector string, env ...string) (string, string) {
	t.Helper()
	cmd := exec.Command(systemBashForTest(t), "-c", latchShellProbe, "bash", helper)
	cmd.Env = append(os.Environ(),
		"DEFENSECLAW_MANAGED_HOOK=1",
		"_DC_SECURE_CLIENT_HOOK=0",
		"DEFENSECLAW_HOOK_CONNECTOR="+connector,
		"TEST_LATCH="+latchPath,
		fmt.Sprintf("TEST_UID=%d", os.Getuid()),
	)
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("latch probe: %v: %s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		t.Fatalf("latch probe output %q", out)
	}
	return lines[len(lines)-2], lines[len(lines)-1]
}

// A managed shell hook whose administrator chose hook_fail_mode open fails
// closed in a gateway outage while the managed Emergency Stop latch holds
// its connector, the way the native hook and the managed plugins do. A
// latch that is absent, expired or for another connector leaves the open
// mode alone; a corrupt, symlinked, group-writable or non-root latch fails
// closed. A Secure Client hook never reads it.
func TestManagedShellHookFailsClosedWhileEmergencyLatchHeld(t *testing.T) {
	helper := materializeHookAssetForTest(t, "hooks/_hardening.sh")
	dir := t.TempDir()
	path := filepath.Join(dir, "emergency-stop-latch")
	render := func(entries ...latch.Entry) []byte {
		raw, err := latch.Render(7, entries)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	write := func(raw []byte, mode os.FileMode) {
		t.Helper()
		_ = os.Remove(path)
		if raw == nil {
			return
		}
		if err := os.WriteFile(path, raw, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-time.Hour).Unix()
	future := time.Now().Add(time.Hour).Unix()
	for _, tc := range []struct {
		name      string
		raw       []byte
		mode      os.FileMode
		connector string
		want      string
	}{
		{"no latch", nil, 0o644, "claudecode", "FREE"},
		{"every connector", render(latch.Entry{ScopeKind: latch.ScopeAll}), 0o644, "claudecode", "HELD"},
		{"scoped", render(latch.Entry{ScopeKind: latch.ScopeScoped, ExpiresAtUnix: future}), 0o644, "codex", "HELD"},
		{"this connector", render(latch.Entry{ScopeKind: latch.ScopeConnectors, Connectors: []string{"codex", "claudecode"}}), 0o644, "claudecode", "HELD"},
		{"another connector", render(latch.Entry{ScopeKind: latch.ScopeConnectors, Connectors: []string{"codex"}}), 0o644, "claudecode", "FREE"},
		{"inspect hook, any connector line", render(latch.Entry{ScopeKind: latch.ScopeConnectors, Connectors: []string{"codex"}}), 0o644, "inspect", "HELD"},
		{"expired", render(latch.Entry{ScopeKind: latch.ScopeAll, ExpiresAtUnix: past}), 0o644, "claudecode", "FREE"},
		{"corrupt header", []byte("emergency-stop-latch-v2 7\n0 all\n"), 0o644, "claudecode", "HELD"},
		{"header only", []byte("emergency-stop-latch-v1 7\n"), 0o644, "claudecode", "HELD"},
		{"unknown scope", []byte("emergency-stop-latch-v1 7\n0 users:alice\n"), 0o644, "claudecode", "HELD"},
		{"bad connector token", []byte("emergency-stop-latch-v1 7\n0 connectors:Claude Code\n"), 0o644, "claudecode", "HELD"},
		{"carriage return", []byte("emergency-stop-latch-v1 7\r\n0 connectors:codex\r\n"), 0o644, "claudecode", "HELD"},
		{"group writable", render(latch.Entry{ScopeKind: latch.ScopeConnectors, Connectors: []string{"codex"}}), 0o664, "claudecode", "HELD"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(tc.raw, tc.mode)
			held, outcome := runLatchShellProbe(t, helper, path, tc.connector)
			if held != tc.want {
				t.Fatalf("install_in_progress = %s, want %s", held, tc.want)
			}
			wantOutcome := "fail_open"
			if tc.want == "HELD" {
				wantOutcome = "fail_closed"
			}
			if outcome != wantOutcome {
				t.Fatalf("delivery outcome with hook_fail_mode open = %s, want %s", outcome, wantOutcome)
			}
		})
	}

	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(dir, "target")
		if err := os.WriteFile(target, render(latch.Entry{ScopeKind: latch.ScopeConnectors, Connectors: []string{"codex"}}), 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(path)
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if held, _ := runLatchShellProbe(t, helper, path, "claudecode"); held != "HELD" {
			t.Fatalf("a symlinked latch = %s, want HELD", held)
		}
	})

	t.Run("not owned by root", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("the test writes the latch as its own account")
		}
		write(render(latch.Entry{ScopeKind: latch.ScopeConnectors, Connectors: []string{"codex"}}), 0o644)
		if held, _ := runLatchShellProbe(t, helper, path, "claudecode", "TEST_REAL_OWNER=1"); held != "HELD" {
			t.Fatalf("a latch not owned by root = %s, want HELD", held)
		}
	})

	t.Run("secure client keeps its policy", func(t *testing.T) {
		write(render(latch.Entry{ScopeKind: latch.ScopeAll}), 0o644)
		if held, outcome := runLatchShellProbe(t, helper, path, "claudecode", "_DC_SECURE_CLIENT_HOOK=1"); held != "FREE" || outcome != "fail_open" {
			t.Fatalf("Secure Client hook = %s/%s, want FREE/fail_open (it never reads the latch)", held, outcome)
		}
	})

	t.Run("per-user hook never reads the managed latch", func(t *testing.T) {
		write(render(latch.Entry{ScopeKind: latch.ScopeAll}), 0o644)
		if held, _ := runLatchShellProbe(t, helper, path, "claudecode", "DEFENSECLAW_MANAGED_HOOK=0", "DEFENSECLAW_HOME="+t.TempDir(), "HOME="+t.TempDir()); held != "FREE" {
			t.Fatalf("per-user hook = %s, want FREE", held)
		}
	})
}
