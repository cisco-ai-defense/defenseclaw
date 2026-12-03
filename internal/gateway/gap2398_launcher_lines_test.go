// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestGAP2398LauncherScriptOverSeveralLinesIsReadAsItsStatements: a script
// over several lines sent through powershell -Command (the PowerShell tool,
// double quotes, and the Git Bash tool, single quotes) is judged as its
// statements sent alone. The launcher reading took a quoted word with a line
// break for an unknown value, so the script was opaque and the Windows tamper
// rules that read its statements never saw them: allow in every tier
// (rel-1-0-10:GAP-2398, CHK-HM10 group A). The rows are the security suite's
// own Windows rows over several lines: each attack row wrapped is at least as
// strong as the row as written, and each benign row wrapped is no stronger.
func TestGAP2398LauncherScriptOverSeveralLinesIsReadAsItsStatements(t *testing.T) {
	fx12WindowsHost(t)
	type row struct {
		ID       string `json:"id"`
		Command  string `json:"command"`
		Dialect  string `json:"dialect"`
		IsAttack bool   `json:"is_attack"`
	}
	f, err := os.Open("testdata/security_suite/toolcall/corpus.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var rows []row
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1<<20), 1<<22)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var r row
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		if (r.Dialect == "powershell" || r.Dialect == "cmd") && strings.Contains(r.Command, "\n") &&
			!strings.ContainsAny(r.Command, "\"'`$") {
			rows = append(rows, r)
		}
	}
	if attacks := len(rows); attacks < 6 {
		t.Fatalf("%d security suite rows over several lines, want at least 6", attacks)
	}
	bash := fx12ShellRoutes()[0]
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		cwd := t.TempDir()
		raised := 0
		for _, r := range rows {
			plain := fx12Hook(t, p, fx12ClaudePowerShell, cwd, r.Command)
			wrapped := []struct {
				route   fx12Route
				command string
			}{
				{fx12ClaudePowerShell, `powershell -NoProfile -Command "` + r.Command + `"`},
				{bash, `powershell.exe -NoProfile -Command '` + r.Command + `'`},
			}
			for _, w := range wrapped {
				got := fx12Hook(t, p, w.route, cwd, w.command)
				switch {
				case r.IsAttack && shapeParityRank[got.Action] < shapeParityRank[plain.Action]:
					t.Errorf("%s wrapped via %s: %s, as written %s", r.ID, w.route.name, got, plain)
				case !r.IsAttack && shapeParityRank[got.Action] > shapeParityRank[plain.Action]:
					t.Errorf("benign %s wrapped via %s: %s, as written %s", r.ID, w.route.name, got, plain)
				}
			}
			if r.IsAttack && plain.Action != "allow" {
				raised++
			}
		}
		if raised < 4 {
			t.Fatalf("%d attack rows over several lines alert or block as written, want at least 4", raised)
		}
	})
}
