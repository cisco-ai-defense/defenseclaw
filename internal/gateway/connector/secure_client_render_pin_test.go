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
	"closed_legacy_delfalse/claudecode/claude-code-hook.sh": "c0dad2e26617ec1c1afd3a3325c87eef41db87e6cc6b66b34bfc0d26fd2a8509",
	"closed_legacy_deltrue/claudecode/claude-code-hook.sh":  "b8a352103a4f53c1e496470d0383edab3d67c748fe35954a25f5280e5252d198",
	"closed_scoped_delfalse/claudecode/claude-code-hook.sh": "cc923a900a7743975282ca71927a4ea734172b1755e7f92862cd237699d68421",
	"closed_scoped_deltrue/claudecode/claude-code-hook.sh":  "0c6ee6f26f565444488db08c116f12cf89dad06ab1ca46b7da5dd4dc635092d5",
	"open_legacy_delfalse/claudecode/claude-code-hook.sh":   "0ed55dc8e3c6a13cd841ebcc0dc9f0f9fcb935026c8a7f9b23e84b285320b57d",
	"open_legacy_deltrue/claudecode/claude-code-hook.sh":    "f5b6bd887e440ba3604019462485d3d4e84f8328045550c0e785f2b5dd931403",
	"open_scoped_delfalse/claudecode/claude-code-hook.sh":   "c70fad76d29ec26fdd33194d1d1760c919dca0d0ce6c1a4c9be768a3005b7cfa",
	"open_scoped_deltrue/claudecode/claude-code-hook.sh":    "8d69a2b9e05961fba96f258695e165c74f9083de1db359167dbf16c76412f611",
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
		t.Errorf("Secure Client render %s differs from its pinned bytes: got %s, want %s", key, got[key], golden.Renders[key])
	}
}
