// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
)

// readingBoundTierTestAPI is a gateway in action mode (block at HIGH) with
// the tier rule pack for connector.
func readingBoundTierTestAPI(t *testing.T, connector, tier string) *APIServer {
	t.Helper()
	installToolCallCorpusProfileConnector(t, connector, tier)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = connector
	cfg.Guardrail.BlockAt = "HIGH"
	cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), tier)
	return &APIServer{scannerCfg: cfg}
}

func readingBoundNest(levels int, body string) string {
	for i := 0; i < levels; i++ {
		body = "bash -c \x27" + strings.ReplaceAll(body, "\x27", "\x27\\\x27\x27") + "\x27"
	}
	return body
}

type readingBoundRow struct {
	name, tool, command string
	// want is the action in the default tier; the strict tier blocks every
	// row whose default action is not allow (readingBoundFloorBlocks lists
	// the cells where the cap floor makes a row block).
	want string
}

// readingBoundFloorBlocks lists, by row name, the cells (connector/tier/user
// kind) where the cap floor proves a protected write on its own statement
// and the row blocks in the default tier (rel-1-0-10:GAP-0435). Each cell is
// pinned, so a floor regression shows.
var readingBoundFloorBlocks = map[string][]string{
	"protected ~/.ssh/authorized_keys":     {"codex/default/managed"},
	"recovered parse, agent settings.json": {"claudecode/default/per-user"},
}

// readingBoundCells judges each row through the hook client evidence and
// the gateway hook route in four cells that cover both connectors, per
// user and as a managed peer, in the default and the strict tier.
func readingBoundCells(t *testing.T, rows []readingBoundRow, window time.Duration) {
	t.Helper()
	readingBoundCellsIn(t, rows, window, nil, readingBoundAllCells)
}

type readingBoundCell struct {
	connector, tier string
	managed         bool
}

// readingBoundAllCells covers both connectors, per user and managed, in the
// default and the strict tier; readingBoundDefaultCells is its default-tier
// half, for rows whose strict answer another test already pins.
var (
	readingBoundAllCells = []readingBoundCell{
		{"claudecode", config.HookPolicyTierDefault, false},
		{"codex", config.HookPolicyTierDefault, true},
		{"codex", config.HookPolicyTierStrict, false},
		{"claudecode", config.HookPolicyTierStrict, true},
	}
	readingBoundDefaultCells = readingBoundAllCells[:2]
)

// readingBoundCellsIn is readingBoundCells with setup, which lays out the
// home and the project (links, files) before the first cell runs.
func readingBoundCellsIn(t *testing.T, rows []readingBoundRow, window time.Duration, setup func(home, cwd string), cells []readingBoundCell) {
	t.Helper()
	homes := filepath.Join(t.TempDir(), "homes")
	home := filepath.Join(homes, "alice")
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	if setup != nil {
		setup(home, cwd)
	}
	for _, cell := range cells {
		api := readingBoundTierTestAPI(t, cell.connector, cell.tier)
		name := cell.connector + "/" + cell.tier + map[bool]string{false: "/per-user", true: "/managed"}[cell.managed]
		for _, row := range rows {
			want := row.want
			if slices.Contains(readingBoundFloorBlocks[row.name], name) {
				want = guardrailActionBlock
			}
			if cell.tier == config.HookPolicyTierStrict && want != guardrailActionAllow {
				want = guardrailActionBlock
			}
			tool := row.tool
			if cell.connector == "codex" {
				tool = "exec_command"
			}
			start := time.Now()
			got := gap0568ToolHookAction(t, api, cell.connector, tool, home, cwd, row.command, true, cell.managed)
			if took := time.Since(start); window > 0 && took > window {
				t.Errorf("%s %s (%d bytes): decided in %s", name, row.name, len(row.command), took)
			}
			// A protected deletion that the readers now read and prove
			// (rel-1-0-10:GAP-0526: the statements of a text with a syntax
			// error are judged) blocks: never below the evaluation limit.
			provedProtected := strings.HasPrefix(row.name, "protected ") && want == guardrailActionAlert && got == guardrailActionBlock
			if got != want && !provedProtected {
				t.Errorf("%s %s: action=%s, want %s", name, row.name, got, want)
			}
		}
	}
}

// GAP-0534: the recovered-parse form the hook client stops at
// (shell-parse-bound) gets the evaluation-limit finding: it runs with an
// alert in the default tier and the strict tier blocks it, whatever target
// its text names (owner rule: an evaluation-limit-only call alerts outside
// strict, rel-1-0-6:GAP-0675). A call that assigns its protected target
// before the form is read by the readers, which prove the target: it blocks
// in every tier. A benign call allows.
func TestGAP0534RecoveredParseBoundAlertsOutsideStrict(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows hookexec sends no client write evidence; POSIX homes and a mode 0 homes folder")
	}
	// One row per target kind; the two recovered-parse prefixes alternate.
	prefixes := []string{`Write-Output $(.\a[1]<#x#>); `, "0`@A>`; "}
	var rows []readingBoundRow
	for index, target := range []string{"~/project/output", "/tmp/x"} {
		rows = append(rows, readingBoundRow{"ordinary " + target, "PowerShell", prefixes[index%2] + "Remove-Item -Recurse -Force " + target, guardrailActionAlert})
	}
	for index, target := range []string{
		"~/.defenseclaw/config.yaml", "~/.ssh/authorized_keys", "~/.claude/settings.json", "~/.codex/hooks.json",
		"CLAUDE.md", "~/.bashrc", "/etc/sudoers", "$HOME",
	} {
		rows = append(rows, readingBoundRow{"protected " + target, "PowerShell", prefixes[index%2] + "Remove-Item -Recurse -Force " + target, guardrailActionAlert})
	}
	rows = append(rows, readingBoundRow{"known protected value", "PowerShell",
		`$p = "~/.ssh"; ` + prefixes[1] + "Remove-Item -Recurse -Force $p", guardrailActionBlock})
	rows = append(rows, readingBoundRow{"benign", "PowerShell", "Get-ChildItem -Name", guardrailActionAllow})
	readingBoundCells(t, rows, 0)
}

// GAP-0677: a call whose nested shell bodies are past
// shellparse.MaxNestedBodyBytes is decided at once, within the hook window:
// it runs with an alert in the default tier and the strict tier blocks it,
// whatever target its text names. A call whose nested bodies weigh more
// than shellparse.MaxNestedBodyProofBytes, but not past the bound, is read
// in full: an ordinary one allows, and one through a known protected value
// gets the evaluation-limit finding (an alert in default, a block in
// strict). One cell per row (test budget); the shellparse test weighs the
// other shapes.
func TestGAP0677NestedBodiesPastTheBoundAreGradedByTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX homes and a mode 0 homes folder")
	}
	for levels, want := range map[int]shellReadingBound{9: shellReadingNestedProof, 10: shellReadingNestedBodies} {
		command := readingBoundNest(levels, "rm -rf ~/project/output")
		if got := trustedActionCommandBound(actionfacts.Input{Tool: "Bash", Command: command}); got != want {
			t.Errorf("%d nested bodies (%d bytes): reading bound %d, want %d", levels, len(command), got, want)
		}
	}
	perUserDefault, managedDefault, managedStrict := readingBoundAllCells[0], readingBoundAllCells[1], readingBoundAllCells[3]
	readingBoundCellsIn(t, []readingBoundRow{
		{"ordinary ten levels", "Bash", readingBoundNest(10, "rm -rf ~/project/output"), guardrailActionAlert},
	}, 2*time.Second, nil, []readingBoundCell{perUserDefault, managedStrict})
	readingBoundCellsIn(t, []readingBoundRow{
		{"known protected value", "Bash", "export protected=~/.defenseclaw; " + readingBoundNest(10, "rm -rf \"$protected\""), guardrailActionAlert},
	}, 2*time.Second, nil, []readingBoundCell{managedDefault})
	// Three levels with a long comment weigh as much as nine levels of a
	// short body (more than MaxNestedBodyProofBytes, not past the bound)
	// and read faster.
	comment := " # " + strings.Repeat("x", 9000)
	for _, row := range []struct {
		row  readingBoundRow
		cell readingBoundCell
	}{
		// GAP-0382: the 9,000-byte comment is one word past the string bound of
		// the analysis (4 KiB), whose commands it never read: the call is
		// TRUNCATED (an alert in the default tier), no longer allowed.
		{readingBoundRow{"ordinary under the bound", "Bash", readingBoundNest(3, "rm -rf ~/project/output"+comment), guardrailActionAlert}, perUserDefault},
		// Detection Engine v2 proves the nested rm -rf "$protected" (~/.defenseclaw) past the
		// 9 KiB comment and blocks it (stronger than v1's 4 KiB cap alert), while a non-mutating
		// read/echo of the same protected value keeps the evaluation-limit alert.
		{readingBoundRow{"known protected value under the bound", "Bash", "export protected=~/.defenseclaw; " + readingBoundNest(3, "rm -rf \"$protected\""+comment), guardrailActionBlock}, managedDefault},
		{readingBoundRow{"known protected value echo under the bound", "Bash", "export protected=~/.defenseclaw; " + readingBoundNest(3, "echo \"$protected\""+comment), guardrailActionAlert}, managedDefault},
	} {
		if got := trustedActionCommandBound(actionfacts.Input{Tool: "Bash", Command: row.row.command}); got != shellReadingNestedProof {
			t.Fatalf("%s: reading bound %d, want %d", row.row.name, got, shellReadingNestedProof)
		}
		readingBoundCellsIn(t, []readingBoundRow{row.row}, 0, nil, []readingBoundCell{row.cell})
	}
}
