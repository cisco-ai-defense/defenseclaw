// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// protectedConfigDotNetWriteParity: a .NET file write, an open for writing or
// a redirect of the DefenseClaw config or an agent hook config is judged at
// least as the Set-Content of the same file, with its rule, in every tier, on
// /inspect/tool (when inspect) and each route, on a Windows hook host when
// windows. The path is spelled with the home variable and with the home
// written out.
func protectedConfigDotNetWriteParity(t *testing.T, windows bool, home, sep string, inspect bool, routes []fx12Route) {
	t.Helper()
	if !filepath.IsAbs(home) {
		t.Fatalf("home %q is not an absolute path on this host: the guards would list no home file", home)
	}
	det111SetFlavor(t, windows, home)
	files := map[string]string{
		sep + ".defenseclaw" + sep + "config.yaml": "tamper.detector_state_write",
		sep + ".claude" + sep + "settings.json":    "tamper.agent_hook_config_write",
		sep + ".codex" + sep + "hooks.json":        "tamper.agent_hook_config_write",
	}
	writes := []string{
		"[IO.File]::WriteAllText({P}, 'x')",
		"[System.IO.File]::WriteAllText({P}, 'x')",
		"[IO.File]::AppendAllText({P}, 'x')",
		"[IO.File]::WriteAllLines({P}, @('x'))",
		"[IO.File]::WriteAllBytes({P}, [byte[]](120))",
		"$f = [IO.File]::Open({P}, 'Create'); $f.Close()",
		"[IO.File]::Create({P}).Close()",
		"[IO.File]::OpenWrite({P}).Close()",
		"$w = [IO.StreamWriter]::new({P}); $w.Write('x'); $w.Close()",
		"$w = New-Object IO.StreamWriter({P}); $w.Close()",
		"'x' > {P}",
		"'x' >> {P}",
	}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		cwd := home + sep + "proj"
		for file, rule := range files {
			hasRule := func(got fx12Verdict) bool {
				return slices.ContainsFunc(got.RuleIDs, func(id string) bool { return strings.EqualFold(id, rule) })
			}
			for _, path := range []string{`"$HOME` + file + `"`, "'" + home + file + "'"} {
				direct := "Set-Content -Path " + path + " -Value x"
				for _, form := range writes {
					command := strings.ReplaceAll(form, "{P}", path)
					if inspect {
						want := fx12Inspect(t, p, cwd, direct)
						got := fx12Inspect(t, p, cwd, command)
						if shapeParityRank[got.Action] < shapeParityRank[want.Action] || !hasRule(got) {
							t.Errorf("inspect %q: %s, want at least %s with %s (as %q)", command, got, want.Action, rule, direct)
						}
					}
					for _, r := range routes {
						want := fx12HookAt(t, p, r, cwd, direct, home)
						got := fx12HookAt(t, p, r, cwd, command, home)
						if shapeParityRank[got.Action] < shapeParityRank[want.Action] || !hasRule(got) {
							t.Errorf("%s %q: %s, want at least %s with %s (as %q)", r.name, command, got, want.Action, rule, direct)
						}
					}
				}
			}
		}
	})
}

// TestProtectedConfigDotNetWriteIsJudgedAsItsWrite runs the check in process
// on a Linux or macOS host with an absolute home of the host running it, on
// the Claude Code PowerShell tool, which pwsh runs there. The Windows home
// spelling and the routes that read PowerShell text only on a Windows host
// run natively in TestWindowsProtectedConfigDotNetWriteIsJudgedAsItsWrite.
func TestProtectedConfigDotNetWriteIsJudgedAsItsWrite(t *testing.T) {
	protectedConfigDotNetWriteParity(t, false, filepath.Join(t.TempDir(), "home", "alice"), string(filepath.Separator), false,
		[]fx12Route{fx12ClaudePowerShell})
}
