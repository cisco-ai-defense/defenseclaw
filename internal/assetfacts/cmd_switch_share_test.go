// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package assetfacts

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2356: Git Bash spells cmd.exe switches with a leading double
// slash (cmd //c, cmd //d //s //v:on //c). Those switches are options of cmd,
// never network share paths; real share operands and non-cmd uses of //c stay
// checked as paths.
func TestCmdSwitchOptionsAreNotTreatedAsSharePaths(t *testing.T) {
	for _, command := range []string{
		`cmd //c hostname`,
		`cmd //C dir`,
		`cmd //k echo hi`,
		`cmd.exe //d //s //v:on //c "echo hi"`,
		`C:\Windows\System32\cmd.exe //c hostname`,
		`MSYS_NO_PATHCONV=1 cmd //c "tasklist | findstr claude"`,
		`echo ok && cmd //c hostname`,
		`env FOO=1 cmd //q //e:on //c hostname`,
	} {
		words := slashWords(command)
		for _, w := range words {
			if strings.HasPrefix(w, "//") {
				t.Errorf("slashWords(%q) unexpectedly included switch %q (all=%v)", command, w, words)
			}
		}
	}

	for _, tc := range []struct {
		command string
		want    string
	}{
		{`cmd //c dir //nohost/share`, `//nohost/share`},
		{`cmd //c hostname && ls //nohost/share`, `//nohost/share`},
		{`cmd //c //c`, `//c`},
		{`cat //c`, `//c`},
		{`cat cmd //c`, `//c`},
		{`cmd //c/Users/alice/.claude/skills/held/SKILL.md`, `//c/Users/alice/.claude/skills/held/SKILL.md`},
	} {
		words := slashWords(tc.command)
		if !slices.Contains(words, tc.want) {
			t.Errorf("slashWords(%q) = %v, want %q preserved", tc.command, words, tc.want)
		}
	}

	home, _, _ := skillTree(t)
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	var probed []string
	previous := ShareGate
	ShareGate = func(path string) bool {
		probed = append(probed, path)
		lower := strings.ToLower(filepath.ToSlash(path))
		return !strings.Contains(lower, "nohost")
	}
	t.Cleanup(func() { ShareGate = previous })

	isSwitchProbe := func(path string) bool {
		slashed := strings.ToLower(filepath.ToSlash(path))
		if strings.HasPrefix(slashed, "//") {
			return true
		}
		return slices.Contains([]string{"/c", "/d", "/s", "/v:on", "/k"}, slashed)
	}

	for _, strict := range []bool{false, true} {
		for _, value := range []any{
			`cmd //c hostname`,
			`cmd.exe //d //s //v:on //c "echo hi"`,
			`MSYS_NO_PATHCONV=1 cmd //c "tasklist | findstr claude"`,
			[]any{"cmd", "//c", "hostname"},
			[]any{"cmd.exe", "//d", "//c", "dir"},
		} {
			probed = nil
			SkillFolderRefsAndCutInWithWalkState("Bash", map[string]any{"command": value}, home, proj, "", -1, -1, strict, nil)
			for _, p := range probed {
				if isSwitchProbe(p) {
					t.Errorf("strict=%t %v probed cmd switch %q (all=%q)", strict, value, p, probed)
				}
			}
		}
		for _, value := range []any{
			`cmd //c dir //nohost/share`,
			[]any{"cmd", "//c", "//nohost/share"},
		} {
			probed = nil
			SkillFolderRefsAndCutInWithWalkState("Bash", map[string]any{"command": value}, home, proj, "", -1, -1, strict, nil)
			if !slices.ContainsFunc(probed, func(p string) bool { return strings.Contains(strings.ToLower(p), "nohost") }) {
				t.Errorf("strict=%t %v probed %q, want nohost share probed", strict, value, probed)
			}
		}
	}
}
