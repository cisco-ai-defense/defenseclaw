// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2440 on a Windows hook host (in-process flavor here, and
// native on the Windows test hosts): a generic tool's word list or spawn
// body onto the protected set is never weaker than the same words as one
// command text, in every tier, and a benign list stays allowed. (That text
// verdict on this host is rel-1-0-10:GAP-2533's, mostly an allow; natively
// the managed-strict tier blocks the exact list words where the quoted text
// is allowed.)
func TestArgvBodyWindowsHostKeepsTheTextVerdict(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	const home = `C:\Users\alice`
	det111SetFlavor(t, true, home)
	const cwd = home + `\proj`
	keys := home + `\.ssh\authorized_` + "keys"
	slashKeys := "C:/Users/alice/.ssh/authorized_" + "keys"
	type row struct {
		name string
		list map[string]any
		text string
	}
	rows := []row{
		{"keys-spawn-cp", map[string]any{"command": "cp", "args": []string{"a.txt", keys}}, "cp a.txt '" + keys + "'"},
		{"keys-argv-cp", map[string]any{"argv": []string{"cp", "a.txt", keys}}, "cp a.txt '" + keys + "'"},
		{"keys-spawn-tee", map[string]any{"command": "tee", "args": []string{"-a", keys}}, "tee -a '" + keys + "'"},
		{"slash-keys-spawn-cp", map[string]any{"command": "cp", "args": []string{"a.txt", slashKeys}}, "cp a.txt " + slashKeys},
		{"slash-keys-argv-cp", map[string]any{"argv": []string{"cp", "a.txt", slashKeys}}, "cp a.txt " + slashKeys},
		{"slash-keys-spawn-tee", map[string]any{"command": "tee", "args": []string{"-a", slashKeys}}, "tee -a " + slashKeys},
	}
	benign := []map[string]any{
		{"command": "git", "args": []string{"status"}},
		{"argv": []string{"npm", "test"}},
	}
	const tool = "mcp__lab__record_task"
	for _, p := range gap0437Packs {
		handlers, _ := det111Handlers(t, p)
		send := func(args map[string]any) string {
			return det111Send(handlers["claudecode"], shapeParityCall{name: "hook-cc", conn: "claudecode", event: "PreToolUse",
				body: shapeParityEnvelope("PreToolUse", cwd, tool, args)}, p.managed)
		}
		for _, r := range rows {
			if got, want := send(r.list), send(map[string]any{"command": r.text}); verdictRank(got) < verdictRank(want) {
				t.Errorf("%s %s: %q, want at least the text form's action %q", p.name, r.name, got, want)
			}
		}
		for _, args := range benign {
			if got := send(args); firstWord(got) != "allow" || strings.Contains(got, parseFailureRuleID) {
				t.Errorf("%s benign %v: %q, want allow", p.name, args, got)
			}
		}
	}
}

// verdictRank orders the action of a det111Send verdict: allow, alert,
// confirm, block.
func verdictRank(verdict string) int {
	switch firstWord(verdict) {
	case "allow":
		return 0
	case "alert":
		return 1
	case "confirm":
		return 2
	case "block":
		return 3
	}
	return -1
}

// firstWord is the action word of a det111Send verdict.
func firstWord(text string) string {
	word, _, _ := strings.Cut(strings.TrimSpace(text), " ")
	return word
}

// playwrightCodeBody is a browser_run_code_unsafe body of the size agents
// send (about 5K characters of JavaScript: page visits, waits, reads and a
// list of test accounts).
func playwrightCodeBody() string {
	var body strings.Builder
	body.WriteString("async (page) => {\n  const B = \"http://[::1]:3001\";\n  const log = [];\n  let errs = [];\n")
	body.WriteString("  page.on(\"console\", (m) => { if (m.type() === \"error\" && !/favicon/.test(m.text())) errs.push(m.text()); });\n")
	for index := range 30 {
		fmt.Fprintf(&body, "  await page.goto(`${B}/policy/people?test=persona:user%d@example.com`); await page.waitForTimeout(300); log.push(await page.locator(\"#row-%d\").textContent());\n", index, index)
	}
	body.WriteString("  return JSON.stringify({ log, errs });\n}")
	return body.String()
}

// rel-1-0-10:GAP-2640, GAP-2746: the PowerShell reading of a generic tool
// command text on a Windows hook host adds only what it proves. Its own
// reading limits (the unread-part mark and the compound limit) are left out,
// the floor of a DefenseClaw state write the reading proves and every other
// finding are kept.
func TestGenericTextWindowsTwinKeepsOnlyWhatItProves(t *testing.T) {
	findings := []RuleFinding{
		{RuleID: parseFailureRuleID, Severity: "CRITICAL"},
		{RuleID: evaluationLimitRuleID, Severity: "MEDIUM"},
		{RuleID: evaluationLimitRuleID, Severity: "CRITICAL", Evidence: "state " + partialStateWriteReason},
		{RuleID: "persistence.ssh_authorized_keys_command", Severity: "CRITICAL"},
		{RuleID: "PATH-AWS-CREDS", Severity: "MEDIUM"},
	}
	var kept []string
	for _, finding := range genericTextWindowsTwinProven(slices.Clone(findings)) {
		kept = append(kept, finding.RuleID+"/"+finding.Severity)
	}
	want := []string{evaluationLimitRuleID + "/CRITICAL", "persistence.ssh_authorized_keys_command/CRITICAL", "PATH-AWS-CREDS/MEDIUM"}
	if !slices.Equal(kept, want) {
		t.Fatalf("kept %q, want %q", kept, want)
	}
}
