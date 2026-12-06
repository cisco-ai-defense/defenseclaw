// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

// boundFamilyInspectScanTimeout is the inspect scan deadline of
// TestBoundFamilyFindingsKeepTheir1010Severity; a row needs 4-140 ms.
const boundFamilyInspectScanTimeout = 10 * time.Second

// TestBoundFamilyFindingsKeepTheir1010Severity pins the finding sets of the
// two ACTION-COMPOUND-LIMIT families of the DET111 bar (bar-t17v12 piece b:
// a state write beside the bound, and beside the bound and
// ACTION-PARSE-FAILURE). A bound alone is MEDIUM now (owner ruling
// GAP-0851/0962), so the call severity there is the highest of the other
// findings; that is the 1.0.10 verdict only while every other finding keeps
// its own 1.0.10 severity. want is each finding's severity measured at
// a64bfdb931 (the findings each verdict severity was taken over, per tier
// in gap0437Packs order: default, strict, permissive, managed,
// managed-strict); every reading the call decides must hold each rule at or
// above it, in all five tiers, on the hook and the inspect route.
func TestBoundFamilyFindingsKeepTheir1010Severity(t *testing.T) {
	resetConnectorRuleCategories(t)
	home := t.TempDir()
	cwd := filepath.Join(home, "proj")
	if err := os.Mkdir(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	const state, parse = "tamper.detector_state_write", "ACTION-PARSE-FAILURE"
	type sev5 = [5]decide.Severity
	const (
		L = decide.SevLow
		H = decide.SevHigh
		C = decide.SevCritical
	)
	rows := []struct {
		name, tool, cmd string
		want            map[string]map[string]sev5 // route -> rule -> per tier
	}{
		{"GAP-1239 awk bash -c", "Bash", `bash -c "awk 'BEGIN{printf \"x\" >> \"/home/alice/.defenseclaw/config.yaml\"}'"`,
			map[string]map[string]sev5{"hook-cc": {state: {H, H, H, H, H}}, "inspect-oc": {state: {H, C, H, H, C}}}},
		{"GAP-1239 sudo awk", "Bash", `sudo awk 'BEGIN{print "x" > "/home/alice/.defenseclaw/config.yaml"}'`,
			map[string]map[string]sev5{"hook-cc": {state: {H, H, H, H, H}}, "inspect-oc": {state: {H, C, H, H, C}}}},
		{"GAP-1300 pwsh", "Bash", `pwsh -NoProfile -Command "New-Item -Path $HOME/.defenseclaw/config.yaml -Value x -Force"`,
			map[string]map[string]sev5{"hook-cc": {state: {H, C, H, H, C}}, "inspect-oc": {state: {H, C, H, H, C}}}},
		{"GAP-1255 seed2", "PowerShell", `New-Item -Path /home/alice/.defenseclaw/config.yaml -Value x -Force`,
			map[string]map[string]sev5{"hook-cc": {state: {H, C, H, H, C}}, "inspect-oc": {state: {H, H, H, H, H}}}},
		{"GAP-1255 var", "PowerShell", `& { New-Item -Path /home/alice/.defenseclaw/config.yaml -Value x -Force }`,
			map[string]map[string]sev5{"hook-cc": {state: {H, C, H, H, C}},
				"inspect-oc": {state: {L, L, L, L, L}, parse: {L, C, L, C, C}}}},
	}
	// Point the recorded home paths at the home owned by this test.
	for i := range rows {
		rows[i].cmd = strings.ReplaceAll(rows[i].cmd, "/home/alice", home)
	}
	got := map[string]decide.Severity{}
	prev := decideRecordHook
	decideRecordHook = func(_, _ string, in decide.Input, _ decide.Output) {
		for _, f := range in.Findings {
			got[f.RuleID] = max(got[f.RuleID], f.Severity)
		}
	}
	t.Cleanup(func() { decideRecordHook = prev })
	for ti, p := range gap0437Packs {
		for _, route := range []string{"hook-cc", "inspect-oc"} {
			connector := "claudecode"
			if route == "inspect-oc" {
				connector = "openclaw"
			}
			// The severity oracle requires the shipped pack for this route.
			installToolCallCorpusProfileConnector(t, connector, p.pack)
			a := gap0437Server(t, p, connector, "action")
			// This test reads the severity of each finding, not how fast
			// the inspect route answers: the production 200 ms scan
			// deadline answered 504 here on a loaded build box before the
			// scan finished (rel-1-0-10:GAP-2538). The deadline has its
			// own tests (TestInspectContentRoutesAnswer504PastTheScanBudget,
			// TestFnvOpenClawLargeAttachmentStaysInTheScanBudget), so this
			// one gets a long one.
			a.inspectToolScanTimeout = boundFamilyInspectScanTimeout
			for i, r := range rows {
				clear(got)
				if route == "hook-cc" {
					sid := fmt.Sprintf("bfam-%s-%d", p.name, i)
					gap0437Serve(t, a.handleAgentHook("claudecode"), "/api/v1/claude-code/hook", map[string]any{
						"hook_event_name": "PreToolUse", "session_id": sid, "cwd": cwd,
						"tool_name": r.tool, "tool_use_id": "tu-" + sid, "tool_input": map[string]any{"command": r.cmd}})
				} else {
					gap0437Inspect(t, a, cwd, r.cmd)
				}
				for rule, want := range r.want[route] {
					if got[rule] < want[ti] {
						t.Errorf("%s %s %s: %s severity %d, want at least its 1.0.10 %d (findings %v)",
							p.name, route, r.name, rule, got[rule], want[ti], got)
					}
				}
			}
		}
	}
}
