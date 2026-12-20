// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package connector

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"testing"
)

const secureClientShellRendersGoldenPath = "testdata/secure_client_shell_renders.golden.json"

// TestSecureClientShellRendersKeepPrePerfBytes pins every Secure Client shell
// render (8 connectors, each with its inspect scripts, fail mode open and
// closed, delivery on and off, scoped and legacy token: 320 files) to the
// bytes the hooks had before the 1.0.7 perf rewrite (f869816d41). Secure
// Client behaviour does not change in 1.0.7 (owner rule; review of
// 0f2e3b002c): its renders keep the pre-perf statements, and the helper takes
// its pre-perf path for them. The golden holds one sha256 per file; it is not
// regenerated from this tree. The one Secure Client change since then is the
// macOS managed shell guard (#1407), which has its own tests
// (managed_hook_failmode_unix_test.go); the pin covers every other byte, so it
// renders with the guard off on every host. The local quarantine probe is
// included only with that macOS guard and verified Secure Client delivery.
func TestSecureClientShellRendersKeepPrePerfBytes(t *testing.T) {
	previousGuardGOOS := managedShellGuardGOOS
	managedShellGuardGOOS = "linux"
	t.Cleanup(func() { managedShellGuardGOOS = previousGuardGOOS })
	raw, err := os.ReadFile(secureClientShellRendersGoldenPath)
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Renders map[string]string `json:"renders"`
	}
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	names := make([]string, 0, len(connectorHookScripts))
	for name := range connectorHookScripts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, conn := range names {
		for _, fm := range []string{"open", "closed"} {
			for _, scoped := range []bool{true, false} {
				token, kind := ".token", "legacy"
				if scoped {
					token, kind = ".token-"+conn, "scoped"
				}
				for _, delivery := range []bool{true, false} {
					scripts, err := renderHookScripts("127.0.0.1:18970", fm, token, connectorHookScripts[conn], true, conn, scoped, "", "", true, delivery, "")
					if err != nil {
						t.Fatal(err)
					}
					for _, s := range scripts {
						sum := sha256.Sum256(s.body)
						got[fmt.Sprintf("%s_%s_del%v/%s/%s", fm, kind, delivery, conn, s.name)] = hex.EncodeToString(sum[:])
					}
				}
			}
		}
	}
	if len(golden.Renders) != 320 {
		t.Fatalf("golden holds %d renders, want 320", len(golden.Renders))
	}
	var bad []string
	for key, want := range golden.Renders {
		if got[key] != want {
			bad = append(bad, key)
		}
	}
	for key := range got {
		if _, ok := golden.Renders[key]; !ok {
			bad = append(bad, key+" (not in the golden)")
		}
	}
	sort.Strings(bad)
	for i, key := range bad {
		if i == 20 {
			t.Errorf("... and %d more", len(bad)-20)
			break
		}
		t.Errorf("Secure Client render %s is not the pre-1.0.7 byte-for-byte render", key)
	}
}

func TestSecureClientQuarantineProbeUsesTheMacManagedRender(t *testing.T) {
	for _, name := range []string{"claude-code-hook.sh", "codex-hook.sh", "cursor-hook.sh", "copilot-hook.sh"} {
		t.Run(name, func(t *testing.T) {
			for _, tt := range []struct {
				name                     string
				guard, delivery, sandbox bool
				wantProbe                bool
			}{
				{"verified macOS delivery", true, true, false, true},
				{"pinned legacy render", false, true, false, false},
				{"unverified delivery", true, false, false, false},
				{"sandbox", true, true, true, false},
			} {
				t.Run(tt.name, func(t *testing.T) {
					script, err := renderHookTemplate(name, templateData{
						Managed: true, SecureClient: true, ManagedShellGuard: tt.guard,
						SecureClientDelivery: tt.delivery, Sandbox: tt.sandbox,
					})
					if err != nil {
						t.Fatal(err)
					}
					if hasProbe := bytes.Contains(script, []byte("defenseclaw_secure_client_quarantine()")); hasProbe != tt.wantProbe {
						t.Fatalf("quarantine probe rendered = %t, want %t", hasProbe, tt.wantProbe)
					}
				})
			}
		})
	}
}
