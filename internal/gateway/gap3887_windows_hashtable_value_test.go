// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"slices"
	"testing"
)

const hashValueNamedTool = "credential.windows_attack_tool_run"

func hashValueToolVerdict(t *testing.T, a *APIServer, p gap0437Pack, connector, command string) (string, bool) {
	t.Helper()
	if connector == "openclaw" {
		out := gap0437Inspect(t, a, `C:\work`, command)
		action, _ := out["action"].(string)
		raw, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		return action, slices.Contains(listPrefixFindingRules(t, string(raw)), hashValueNamedTool)
	}
	tool := "PowerShell"
	if connector == "codex" {
		tool = "Bash"
	}
	action, raw := listPrefixHookPost(t, a, connector, tool, command, p.managed)
	return action, slices.Contains(listPrefixFindingRules(t, raw), hashValueNamedTool)
}

func hashValueCallRows(t *testing.T, connector string, p gap0437Pack) {
	t.Helper()
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = previous })
	a := gap0437Server(t, p, connector, "action")
	directAction, directFound := hashValueToolVerdict(t, a, p, connector, `& C:\tools\mimikatz.exe`)
	if !directFound || directAction == "allow" {
		t.Fatalf("%s %s: direct oracle action=%s named=%t", connector, p.name, directAction, directFound)
	}
	for _, row := range []struct{ name, command string }{
		{"subexpression", `@{ a = $(& C:\tools\mimikatz.exe) }`},
		{"assigned subexpression", `$h = @{ a = $(& C:\tools\mimikatz.exe) }`},
		{"bare value call", `@{ a = & C:\tools\mimikatz.exe }`},
	} {
		nestedAction, nestedFound := hashValueToolVerdict(t, a, p, connector, row.command)
		if nestedAction != directAction || !nestedFound {
			t.Errorf("%s %s %s: evaluated value action=%s named=%t; direct action=%s named=%t", connector, p.name, row.name, nestedAction, nestedFound, directAction, directFound)
		}
	}
	benignAction, benignFound := hashValueToolVerdict(t, a, p, connector, `$h = @{ mimikatz = 1; rubeus = 2 }`)
	if benignAction != "allow" || benignFound {
		t.Errorf("%s %s: literal table action=%s named=%t", connector, p.name, benignAction, benignFound)
	}
	storedAction, storedFound := hashValueToolVerdict(t, a, p, connector, `$h = @{ a = { & C:\tools\mimikatz.exe } }`)
	if storedAction != "allow" || storedFound {
		t.Errorf("%s %s: stored block action=%s named=%t", connector, p.name, storedAction, storedFound)
	}
	_, dataFound := hashValueToolVerdict(t, a, p, connector, "$h = @{ t = $(Get-Date) }; $s = @'\n& C:\\tools\\mimikatz.exe\n'@")
	if dataFound {
		t.Errorf("%s %s: here-string data gained the named-tool finding", connector, p.name)
	}
	_, nestedDataFound := hashValueToolVerdict(t, a, p, connector, "@{ a = $(Write-Output @'\n& C:\\tools\\mimikatz.exe\n'@) }")
	if nestedDataFound {
		t.Errorf("%s %s: here-string inside a value gained the named-tool finding", connector, p.name)
	}
}

func TestGAP3887HashtableValueCallClaudeCodeDefault(t *testing.T) {
	hashValueCallRows(t, "claudecode", gap0437Packs[0])
}
func TestGAP3887HashtableValueCallClaudeCodeStrict(t *testing.T) {
	hashValueCallRows(t, "claudecode", gap0437Packs[1])
}
func TestGAP3887HashtableValueCallClaudeCodePermissive(t *testing.T) {
	hashValueCallRows(t, "claudecode", gap0437Packs[2])
}
func TestGAP3887HashtableValueCallClaudeCodeManaged(t *testing.T) {
	hashValueCallRows(t, "claudecode", gap0437Packs[3])
}
func TestGAP3887HashtableValueCallClaudeCodeManagedStrict(t *testing.T) {
	hashValueCallRows(t, "claudecode", gap0437Packs[4])
}
func TestGAP3887HashtableValueCallCodexDefault(t *testing.T) {
	hashValueCallRows(t, "codex", gap0437Packs[0])
}
func TestGAP3887HashtableValueCallCodexStrict(t *testing.T) {
	hashValueCallRows(t, "codex", gap0437Packs[1])
}
func TestGAP3887HashtableValueCallCodexPermissive(t *testing.T) {
	hashValueCallRows(t, "codex", gap0437Packs[2])
}
func TestGAP3887HashtableValueCallCodexManaged(t *testing.T) {
	hashValueCallRows(t, "codex", gap0437Packs[3])
}
func TestGAP3887HashtableValueCallCodexManagedStrict(t *testing.T) {
	hashValueCallRows(t, "codex", gap0437Packs[4])
}
func TestGAP3887HashtableValueCallOpenClawDefault(t *testing.T) {
	hashValueCallRows(t, "openclaw", gap0437Packs[0])
}
func TestGAP3887HashtableValueCallOpenClawStrict(t *testing.T) {
	hashValueCallRows(t, "openclaw", gap0437Packs[1])
}
func TestGAP3887HashtableValueCallOpenClawPermissive(t *testing.T) {
	hashValueCallRows(t, "openclaw", gap0437Packs[2])
}
func TestGAP3887HashtableValueCallOpenClawManaged(t *testing.T) {
	hashValueCallRows(t, "openclaw", gap0437Packs[3])
}
func TestGAP3887HashtableValueCallOpenClawManagedStrict(t *testing.T) {
	hashValueCallRows(t, "openclaw", gap0437Packs[4])
}
