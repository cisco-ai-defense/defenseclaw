// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package connector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"testing"
)

const secureClientShellRendersGoldenPath = "testdata/secure_client_shell_renders.golden.json"

// Cowork context is an intentional change to the Secure Client Claude Code
// hook. Pin each affected render here and keep the historical fixture intact.
var secureClientCoworkShellPins = map[string]string{
	"closed_legacy_delfalse/claudecode/claude-code-hook.sh": "535ed3c7f34ec76ba1ee6380f9ccc05a969a4a44954f802ab0ff4a359a3ed738",
	"closed_legacy_deltrue/claudecode/claude-code-hook.sh":  "cc9dfdab9583c1b35476770c7986eddd2cb0754891c0b7052849ab0a6aaabdcd",
	"closed_scoped_delfalse/claudecode/claude-code-hook.sh": "bdf8d14796cebcac46624e585adee1cc3356fabfa52d85ae2fe7b8d9aa685e25",
	"closed_scoped_deltrue/claudecode/claude-code-hook.sh":  "26a5b4b8ef27dc3ee87899846e0c5613cf52e1748096c5597d126e65a0b9c85e",
	"open_legacy_delfalse/claudecode/claude-code-hook.sh":   "c709f0d458af991595432bf962781aa66fdd052dd1b4f2e630e7b9c1524b6a58",
	"open_legacy_deltrue/claudecode/claude-code-hook.sh":    "dbd4e57280c82293f3bf71ab75a9b6b241f94c679f87c42628b285cd5397e08d",
	"open_scoped_delfalse/claudecode/claude-code-hook.sh":   "9e035ef8a2994b33b30d4cede265b6b85299b7577f772c3a0d1c38fa8abde687",
	"open_scoped_deltrue/claudecode/claude-code-hook.sh":    "8d4c41e4f02e16a9125e5b21f33abb048dcdffad8fc3878a84dc3e87ed1d7930",
}

// TestSecureClientShellRendersKeepPrePerfBytes pins every Secure Client shell
// render (8 connectors, each with its inspect scripts, fail mode open and
// closed, delivery on and off, scoped and legacy token: 320 files) to the
// bytes the hooks had before the 1.0.7 perf rewrite (f869816d41). Secure
// Client behaviour does not change in 1.0.7 (owner rule; review of
// 0f2e3b002c): its renders keep the pre-perf statements, and the helper takes
// its pre-perf path for them. Each render is pinned to the historical golden
// or an explicit approved fingerprint. The macOS managed shell guard (#1407)
// has its own tests (managed_hook_failmode_unix_test.go), so this matrix
// renders with that guard off on every host.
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
	for key, want := range secureClientCoworkShellPins {
		if _, ok := golden.Renders[key]; !ok {
			t.Fatalf("Cowork fingerprint %s is missing from the historical matrix", key)
		}
		golden.Renders[key] = want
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
		t.Errorf("Secure Client render %s differs from its pinned bytes", key)
	}
}
