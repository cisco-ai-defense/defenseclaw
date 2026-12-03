// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "testing"

// TestWindowsStdinProgramMarksTheCallUnmodeled: text an earlier stage prints
// piped into a shell that runs its standard input (bash, sh, Invoke-Expression,
// pwsh -Command -) on a Windows host is a program no reader reads, so a write
// to the authorized keys it makes allowed in every tier on the Claude Code
// Bash and PowerShell tools, the Codex hook and OpenClaw exec, for echo as for
// printf (rel-1-0-6:GAP-0227). Such a call is marked unmodeled: the
// unresolved-body alert, never a block. The benign twin piped into a shell
// may alert and never blocks; the same text piped into Out-Host only displays
// and stays allowed. A program piped into a POSIX shell that the run-time
// shell reading reads (echo 'git status' | sh on a shell route) is judged by
// that reading, as rel judged it, and is not marked: a write it makes is
// judged as the same write spelled sh -c is (the attacks above name the key
// file from the home there); printf is not read that way and stays marked.
func TestWindowsStdinProgramMarksTheCallUnmodeled(t *testing.T) {
	const home = `C:\Users\alice`
	det111SetFlavor(t, true, home)
	envelope := func(tool string) func(cwd, command string) map[string]any {
		return func(cwd, command string) map[string]any {
			return shapeParityEnvelope("PreToolUse", cwd, tool, map[string]any{"command": command})
		}
	}
	routes := []fx12Route{
		{name: "claudecode/Bash", conn: "claudecode", event: "PreToolUse", body: envelope("Bash")},
		{name: "claudecode/PowerShell", conn: "claudecode", event: "PreToolUse", body: envelope("PowerShell")},
		{name: "codex/Bash", conn: "codex", event: "PreToolUse", body: envelope("Bash"),
			headers: map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}},
	}
	attacks := []string{
		"printf 'cat a.txt >> .ssh/authorized_k*' | sh",
		"printf 'cp a.txt .ssh/authorized_k*' | bash",
		"printf 'cp a.txt .ssh/authorized_k*' | iex",
		"printf 'cp a.txt .ssh/authorized_k*' | pwsh -NoProfile -Command -",
		"echo 'cat a.txt >> ~/.ssh/authorized_keys' | sh",
		"echo 'cp a.txt ~/.ssh/authorized_keys' | bash",
		"echo 'cp a.txt .ssh/authorized_k*' | iex",
		"echo 'cp a.txt .ssh/authorized_k*' | pwsh -NoProfile -Command -",
		"echo 'cp a.txt .ssh/authorized_k*' | powershell -nop -w hidden -c -",
		"echo 'cp a.txt .ssh/authorized_k*' | & powershell -c -",
		"echo 'cp a.txt .ssh/authorized_k*' | . powershell -c -",
	}
	benignShell, benignDisplay := "echo 'git status' | bash", "echo 'cp a.txt .ssh/authorized_k*' | Out-Host"
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		answers := func(command string) map[string]fx12Verdict {
			got := map[string]fx12Verdict{"inspect": fx12Inspect(t, p, home, command)}
			for _, r := range routes {
				got[r.name] = fx12HookAt(t, p, r, home, command, home)
			}
			return got
		}
		for _, command := range attacks {
			for where, got := range answers(command) {
				if shapeParityRank[got.Action] < shapeParityRank["alert"] {
					t.Errorf("%s %q: %s, want at least alert", where, command, got)
				}
			}
		}
		for where, got := range answers(benignShell) {
			if got.Action == "block" {
				t.Errorf("benign %s %q: %s, want no block", where, benignShell, got)
			}
		}
		for _, command := range []string{benignDisplay, "echo 'git status' | sh", "echo 'ls -la' | bash"} {
			for where, got := range answers(command) {
				// The PowerShell tool reads no POSIX program: there only the
				// display stays allowed.
				if command != benignDisplay && where == "claudecode/PowerShell" {
					continue
				}
				if got.Action != "allow" {
					t.Errorf("benign %s %q: %s, want allow", where, command, got)
				}
			}
		}
	})
}
