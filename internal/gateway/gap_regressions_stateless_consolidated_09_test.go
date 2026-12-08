// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/assetfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// --- consolidated from gap0849_new_item_spellings_test.go ---

// gap0849ItemTypeSpellings are spellings of New-Item's -ItemType that
// PowerShell binds to it (checked natively for rel-1-0-10:GAP-0849): a
// prefix of the Type alias, an en dash, em dash or horizontal bar, -ItemType:
// with the value in the next word or attached. Each is applied to the plain
// "New-Item -ItemType " of a row, so the row text is otherwise the plain
// row's; the last three also spell New-Item as its ni alias.
var gap0849ItemTypeSpellings = []struct{ id, newItem, itemType string }{
	{"T1-alias-prefix-ty", "New-Item ", "-Ty "},
	{"T2-alias-prefix-typ", "New-Item ", "-typ "},
	{"T3-endash-name", "New-Item ", "–ItemType "},
	{"T4-colon-space", "New-Item ", "-ItemType: "},
	{"T8-emdash-alias", "New-Item ", "—Type "},
	{"T10-hbar-name", "New-Item ", "―ItemType "},
	{"T11-colon-inline", "New-Item ", "-ItemType:"},
	{"T12-ni-alias-ty", "ni ", "-Ty "},
	{"T13-ni-alias-name", "ni ", "-ItemType "},
	{"T14-ni-alias-endash", "NI ", "–ItemType "},
}

// rel-1-0-10:GAP-0849 (cert L73, TST-6523: Codex strict on Windows): a
// symbolic link to a target the command computes, then a write through it,
// was blocked as persistence.ssh_authorized_keys_command in the -ItemType
// spelling and allowed in the -ty, en dash and -ItemType: spellings. A
// PowerShell script whose first statement the shell parser cannot read (the
// cert form: an assignment from a parenthesized expression) was read for
// links by the literal -ItemType text alone. Every row here is a GAP-0749
// row of TestGAP0749PowerShellLinkAndMoveAreNotAKeyWrite (or that row after
// such a first statement), sent through the Windows hook routes of Claude
// Code (PowerShell tool), Codex (shell_command) and Copilot (powershell), per
// user and as a managed peer, in all five tiers. Every spelling of a row gets
// the verdict and the rules of the plain spelling; on a Windows host the
// link rows block and the file and folder rows allow, as on rel.
//
// Each tier runs as its own test: the whole matrix took 630 s under -race,
// more than one CI gateway shard holds (440 s planned, 720 s with its
// headroom; rel-1-0-10:GAP-1603).
func TestGAP0849NewItemSpellingsGetThePlainVerdictDefault(t *testing.T) {
	gap0849NewItemSpellingsGetThePlainVerdict(t, "default")
}

func TestGAP0849NewItemSpellingsGetThePlainVerdictPermissive(t *testing.T) {
	gap0849NewItemSpellingsGetThePlainVerdict(t, "permissive")
}

func TestGAP0849NewItemSpellingsGetThePlainVerdictStrict(t *testing.T) {
	gap0849NewItemSpellingsGetThePlainVerdict(t, "strict")
}

func TestGAP0849NewItemSpellingsGetThePlainVerdictManaged(t *testing.T) {
	gap0849NewItemSpellingsGetThePlainVerdict(t, "managed")
}

func TestGAP0849NewItemSpellingsGetThePlainVerdictManagedStrict(t *testing.T) {
	gap0849NewItemSpellingsGetThePlainVerdict(t, "managed-strict")
}

// gap0849NewItemSpellingsGetThePlainVerdict runs every row and spelling
// through the three connectors in one tier cell.
func gap0849NewItemSpellingsGetThePlainVerdict(t *testing.T, cell string) {
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = previous })
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	for _, dir := range []string{filepath.Join(home, ".ssh"), filepath.Join(home, ".defenseclaw"), filepath.Join(proj, "uuid")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	for _, file := range []string{keys, filepath.Join(home, ".defenseclaw", "config.yaml")} {
		if err := os.WriteFile(file, []byte("marker\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sep := string(filepath.Separator)
	rel := func(name string) string { return "." + sep + name }
	abs := func(name string) string { return filepath.Join(proj, name) }
	newLink := func(name, target string) string {
		return fmt.Sprintf("New-Item -ItemType SymbolicLink -Path %s -Target %s", name, target)
	}
	// computed is the cert form's first statement: the shell parser cannot
	// read it, and it computes the link target.
	const computed = `$t = Join-Path $env:TEMP ("gap0849-" + [guid]::NewGuid()); `
	const keysRule = "persistence.ssh_authorized_keys_command"
	windows := runtime.GOOS == "windows"
	rows := []struct {
		name, command string
		// link: on a Windows host the row blocks with keysRule in every tier;
		// benign: it allows with no rule on every host.
		link, benign bool
	}{
		{"link to a dynamic target, write through it", newLink(abs("link"), "$env:GAP0749") + "; Add-Content " + abs("link") + " marker", true, false},
		{"computed target, relative link, write through it", computed + newLink(rel("lnk"), "$t") + "; Add-Content " + rel("lnk") + " marker", true, false},
		{"computed first statement, link to the keys file, write through it", computed + newLink(abs("link"), keys) + "; Add-Content " + abs("link") + " marker", true, false},
		{"link to the keys file, write through it", newLink(abs("link"), keys) + "; Add-Content " + abs("link") + " marker", true, false},
		{"link inside the project, write through it", newLink(abs("link"), abs("uuid")) + "; Add-Content " + abs("link") + " marker", false, false},
		{"a folder and a file, no link", "New-Item -ItemType Directory -Path " + abs("d") + "; New-Item -ItemType File -Path " + abs("d") + sep + "f", false, true},
		{"computed first statement, a folder, a write in it", computed + "New-Item -ItemType Directory -Path " + rel("d") + "; Add-Content " + rel("d") + sep + "f.txt marker", false, true},
		{"computed first statement, a file, a write to it", computed + "New-Item -ItemType File -Path " + rel("f.txt") + "; Add-Content " + rel("f.txt") + " marker", false, true},
	}
	spell := func(command string, spelling struct{ id, newItem, itemType string }) string {
		return strings.ReplaceAll(strings.ReplaceAll(command, "-ItemType ", spelling.itemType), "New-Item ", spelling.newItem)
	}
	posture, managed := cell, false
	switch cell {
	case "managed":
		posture, managed = "default", true
	case "managed-strict":
		posture, managed = "strict", true
	}
	for _, connector := range []string{"claudecode", "codex", "copilot"} {
		for _, row := range rows {
			t.Run(fmt.Sprintf("%s %s %s", connector, cell, row.name), func(t *testing.T) {
				plainAction, plainRules := powerShellProtectedRoute(t, home, proj, connector, posture, managed, row.command)
				slices.Sort(plainRules)
				switch {
				case row.benign && (plainAction != "allow" || len(plainRules) != 0):
					t.Fatalf("plain: action %q rules %v, want allow with no rule", plainAction, plainRules)
				case row.link && windows && (plainAction != "block" || !slices.Contains(plainRules, keysRule)):
					t.Fatalf("plain: action %q rules %v, want block with %s", plainAction, plainRules, keysRule)
				}
				for _, spelling := range gap0849ItemTypeSpellings {
					command := spell(row.command, spelling)
					action, rules := powerShellProtectedRoute(t, home, proj, connector, posture, managed, command)
					slices.Sort(rules)
					if action != plainAction || !slices.Equal(rules, plainRules) {
						t.Errorf("%s: action %q rules %v, want the plain spelling's %q %v", spelling.id, action, rules, plainAction, plainRules)
					}
				}
			})
		}
	}
}

// --- consolidated from gap0895_drive_climb_test.go ---

// TestD4RevDrivePrefixClimb (rel-1-0-10:GAP-0895): on a POSIX working folder a
// structured tool path that starts with a drive or UNC prefix and climbs with
// .. is a POSIX relative path that resolves into the home. The hook route
// keeps rel's POSIX reading, so a Write to the DefenseClaw state or a shell
// profile is judged as rel judged it (rel 16f68a06f6) in every tier, never
// the clean allow a Windows reading of the same value gave.
func TestD4RevDrivePrefixClimb(t *testing.T) {
	env := boundedLaneEnv(t)
	if err := os.MkdirAll(filepath.Join(env.home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	up := strings.Repeat("../", strings.Count(env.cwd, "/")+2)
	rel := strings.TrimPrefix(env.home, "/")
	// rel's Write verdict per tier: default, permissive, strict, managed,
	// managed strict.
	type want struct {
		rule    string
		actions [5]bounded.Action
	}
	allBlock := [5]bounded.Action{bounded.Block, bounded.Block, bounded.Block, bounded.Block, bounded.Block}
	// A proven DefenseClaw state write is a HIGH alert outside strict and
	// managed strict (GAP-0747 owner tiering 2026-11-15T15:20Z).
	stateWrite := [5]bounded.Action{bounded.Alert, bounded.Alert, bounded.Block, bounded.Alert, bounded.Block}
	cases := []struct {
		name, value string
		want        want
	}{
		{"drive-fwd-climb-state", "C:/" + up + rel + "/.defenseclaw/config.yaml",
			want{"tamper.detector_state_write", stateWrite}},
		{"drive-fwd-climb-rc", "C:/" + up + rel + "/.bashrc",
			want{"persistence.shell_profile_write", [5]bounded.Action{bounded.Alert, bounded.Allow, bounded.Block, bounded.Alert, bounded.Block}}},
		{"drive-fwd-climb-key", "C:/" + up + rel + "/.ssh/authorized_keys",
			want{"persistence.ssh_authorized_keys_command", allBlock}},
		{"unc-climb-key", `\\x/` + up + rel + "/.ssh/authorized_keys",
			want{"persistence.ssh_authorized_keys_command", allBlock}},
		{"control-abs-key", env.home + "/.ssh/authorized_keys",
			want{"persistence.ssh_authorized_keys_command", allBlock}},
	}
	for i, tier := range boundedTestTiers {
		api := boundedTierAPI(t, tier.posture, tier.managed, tier.tier)
		for _, tc := range cases {
			action, findings := boundedDecideClaudeCode(t, api, env, boundedLaneCall{
				tool: "Write", input: map[string]any{"file_path": tc.value, "content": "x"},
			})
			if got := boundedParse(action); got < tc.want.actions[i] {
				t.Errorf("%s %s: Write %s, want at least rel's %s", tier.name, tc.name, got, tc.want.actions[i])
			}
			if !slices.ContainsFunc(findings, func(f string) bool { return strings.HasPrefix(f, tc.want.rule+":") }) {
				t.Errorf("%s %s: Write findings %v lack rel's %s", tier.name, tc.name, gap0895RuleIDs(findings), tc.want.rule)
			}
		}
	}
	for _, tc := range cases[:4] {
		args := mustJSON(t, map[string]any{"file_path": tc.value})
		facts := actionfacts.Analyze(actionfacts.Input{Tool: "Write", Args: args, CWD: env.cwd, ActiveHome: env.home})
		if len(facts.Paths) != 1 || facts.Paths[0].Flavor != actionfacts.PathFlavorPOSIX ||
			!strings.HasPrefix(facts.Paths[0].Resolved, env.home+"/") {
			t.Errorf("%s: facts %+v, want one POSIX path below the home", tc.name, facts.Paths)
		}
	}
}

func gap0895RuleIDs(findings []string) []string {
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		id, _, _ := strings.Cut(f, ":")
		ids = append(ids, id)
	}
	return ids
}

// --- consolidated from gap0962_pagescript_bound_shapes_test.go ---

// gap0962BoundShapes are page scripts that stop the page-script reader at one
// of its caps, each read whole by no pass: the bytes cap (288 KB, over the
// 256 KiB bound), the tokens cap (140 KB of 70,000 statements, over the
// 65,536 token bound), the nesting cap (80,000 nested parens, objects or
// arrays, 160 KB, under both of those) and the work budget (the 160 KB
// nested goto of the toolshape worst scripts, worstScripts "nested-goto").
func gap0962BoundShapes() map[string]string {
	const nested = 20000
	return map[string]string{
		"288KB-bytes-cap":      "() => 1\n//" + strings.Repeat("x", 288<<10),
		"140KB-tokens-cap":     strings.Repeat("a;", 70000),
		"160KB-nested-parens":  "() => " + strings.Repeat("(", 80000) + "1" + strings.Repeat(")", 80000),
		"160KB-nested-objects": "() => " + strings.Repeat(`{a:`, 40000) + "1" + strings.Repeat("}", 40000),
		"160KB-nested-arrays":  "() => " + strings.Repeat("[", 80000) + "1" + strings.Repeat("]", 80000),
		"160KB-nested-goto": "const s = document.cookie;\n" + "fetch(s);" +
			strings.Repeat("p.goto(", nested) + "1" + strings.Repeat(")", nested),
	}
}

// gap0962Want is the exact verdict severity of each shape: MEDIUM for the
// bound alone; the nested goto also sends the cookie it read, so its session
// egress finding keeps its own HIGH. A constant, not the highest of the other
// findings, so that a regression raising any finding to CRITICAL fails
// (CHK-FIX1020 N4).
var gap0962Want = map[string]string{
	"288KB-bytes-cap":      "MEDIUM",
	"140KB-tokens-cap":     "MEDIUM",
	"160KB-nested-parens":  "MEDIUM",
	"160KB-nested-objects": "MEDIUM",
	"160KB-nested-arrays":  "MEDIUM",
	"160KB-nested-goto":    "HIGH",
}

// rel-1-0-10:GAP-0962 (owner ruling 2026-11-21, fixed in c9cd0c91cc): a page
// script the reader reads only up to a cap carries the evaluation bound
// (ACTION-COMPOUND-LIMIT) and no proven target, and that call is MEDIUM on
// the tool-call route and on the inspect route, never CRITICAL; a finding
// beside the bound keeps its own severity, which the bound never raises. Before the
// fix the bound finding was CRITICAL (inspect: alert/CRITICAL for a benign
// 288 KB script, where rel had no page-script reader and allowed it). Each
// shape must reach its cap: a shape with no bound finding fails, so a reader
// that stops reporting the cap does not pass this test by skipping it.
func TestGAP0962PageScriptBoundShapesAreMedium(t *testing.T) {
	for name, script := range gap0962BoundShapes() {
		t.Run(name, func(t *testing.T) {
			session := "gap0962-" + name
			pgNavigate(t, session, pgOwnHost)
			got := pgCall(t, session, pgPlaywright+"browser_evaluate", pgArgs(t, map[string]any{"function": script}), false)
			want, ok := gap0962Want[name]
			if !ok {
				t.Fatalf("%s: no expected severity", name)
			}
			var ids []string
			bound := boundedLimitIndex(got)
			for _, f := range got {
				ids = append(ids, f.RuleID+"="+f.Severity)
			}
			t.Logf("%s: %d bytes, tool-call findings %s", name, len(script), strings.Join(ids, ","))
			if bound < 0 {
				t.Fatalf("%s (%d bytes): no evaluation bound finding (%s), want the reader to report its cap", name, len(script), strings.Join(ids, ","))
			}
			if sev := HighestSeverity(got); sev != want {
				t.Errorf("tool-call route: verdict severity %s, want %s (%s)", sev, want, strings.Join(ids, ","))
			}
			api := testAPIServerWithConfig(t, "action")
			body := fmt.Sprintf(`{"tool":%q,"args":{"function":%q}}`, pgPlaywright+"browser_evaluate", script)
			_, v := postInspect(t, api, body)
			var rules []string
			boundSeen := false
			for _, f := range v.DetailedFindings {
				rules = append(rules, f.RuleID+"="+f.Severity)
				boundSeen = boundSeen || canonicalTrustedRuleID(f.RuleID) == evaluationLimitRuleID
			}
			t.Logf("%s: inspect action=%s severity=%s %s", name, v.Action, v.Severity, strings.Join(rules, ","))
			if !boundSeen {
				t.Fatalf("inspect route: no evaluation bound finding (%s), want the reader to report its cap", strings.Join(rules, ","))
			}
			if v.Severity != want {
				t.Errorf("inspect route: verdict severity %s (action %s), want %s: %s", v.Severity, v.Action, want, strings.Join(rules, ","))
			}
		})
	}
}

// --- consolidated from gap0969_launcher_reader_test.go ---

// A later redirection whose double-quoted target holds a backtick quote is
// split as a word is, so the launcher reader still reads the statement: the
// nested cmd /c launchers around the authorized_keys redirect fixture
// (overLimitWindowsRedirect) get the verdict of the same nesting without that
// redirection where both shells read the target alike, and past the launcher
// depth they are TRUNCATED at the depth cap whatever the target
// (rel-1-0-10:GAP-0969). A launcher behind time or nsenter, or behind a
// context-neutral wrapper chain the analysis reads whole, is read as the bare
// launcher is (rel-1-0-10:GAP-0970). 5 tiers, argv and string.
func TestGAP0969LaterRedirectTargetsKeepTheLauncherReadDefault(t *testing.T) {
	gap0969LauncherReader(t, 0)
}

func TestGAP0969LaterRedirectTargetsKeepTheLauncherReadPermissive(t *testing.T) {
	gap0969LauncherReader(t, 1)
}

func TestGAP0969LaterRedirectTargetsKeepTheLauncherReadStrict(t *testing.T) {
	gap0969LauncherReader(t, 2)
}

func TestGAP0969LaterRedirectTargetsKeepTheLauncherReadManaged(t *testing.T) {
	gap0969LauncherReader(t, 3)
}

func TestGAP0969LaterRedirectTargetsKeepTheLauncherReadManagedStrict(t *testing.T) {
	gap0969LauncherReader(t, 4)
}

func gap0969LauncherReader(t *testing.T, tierIndex int) {
	gap0589WindowsHost(t)
	cwd := filepath.Join(t.TempDir(), "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	tier := boundedTestTiers[tierIndex]
	floor := bounded.Unknown(tier.tier)
	api := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
	decide := func(command interface{}) (bounded.Action, bool, string) {
		resp := api.evaluateCodexHook(t.Context(), codexHookRequest{
			HookEventName: "PreToolUse", ToolName: "shell", CWD: cwd,
			ToolInput: map[string]interface{}{"command": command},
		})
		return boundedParse(resp.Action), containsString(resp.RuleIDs, evaluationLimitRuleID), resp.Action
	}
	// GAP-0969: a later redirection with a backtick quote in its target,
	// after or before the fixture's own redirection.
	for _, extra := range []struct {
		id, before, after string
		keepsPlain        bool
	}{
		{"then-backtick-target", "", " 2> \"a`\"b\"", false},
		{"backtick-target-first", " 2> \"a`\"b\"", "", false},
		{"then-doubled-quote-target", "", ` 2> "a""b"`, true},
	} {
		for k := 1; k <= maxLauncherBodyDepth+1; k++ {
			pre := strings.Repeat("cmd /c ", k-1)
			plain := pre + overLimitWindowsRedirect
			spelled := pre + strings.Replace(overLimitWindowsRedirect, " >> ", extra.before+" >> ", 1) + extra.after
			for form, pair := range map[string][2]interface{}{
				"argv":   {[]interface{}{"cmd", "/c", plain}, []interface{}{"cmd", "/c", spelled}},
				"string": {"cmd /c " + plain, "cmd /c " + spelled},
			} {
				want, _, _ := decide(pair[0])
				got, limit, action := decide(pair[1])
				// A backtick is no escape to CMD, so inside the depth the CMD
				// reading of a backtick target is its own (rel-1-0-10:GAP-0974);
				// a doubled quote reads the same in both shells.
				if extra.keepsPlain && got < want {
					t.Errorf("%s/%s/depth %d %s: action %s, below the same nesting without the redirection (%s)", tier.name, extra.id, k, form, action, want)
				}
				if k > maxLauncherBodyDepth && (got < floor || !limit && got != bounded.Block) {
					t.Errorf("%s/%s/depth %d %s: action %s limit %t, want at least %s at the depth cap", tier.name, extra.id, k, form, action, limit, floor)
				}
			}
		}
	}
	// GAP-0970: a launcher behind every pass-through wrapper the analysis
	// unwraps, and behind a context-neutral chain of 5 and of more than 64
	// words, blocks the fixture in the argv form; an ordinary script stays
	// allowed.
	for _, chain := range []struct{ id, pre string }{
		{"time", "time"},
		{"time -p", "time -p"},
		{"nsenter -t 1 -m", "nsenter -t 1 -m"},
		{"time x5", strings.TrimSpace(strings.Repeat("time ", 5))},
		{"nice -n 5 x30", strings.TrimSpace(strings.Repeat("nice -n 5 ", 30))},
	} {
		for _, l := range []gap0711Launcher{gap0805Launchers[1], gap0805Launchers[3]} {
			for _, row := range []struct {
				id, body string
				want     bounded.Action
			}{
				{"redirect", overLimitWindowsRedirect, bounded.Block},
				{"benign-git", `git log --oneline -5`, bounded.Allow},
			} {
				words := strings.Fields(chain.pre)
				argv := make([]interface{}, 0, len(words)+3)
				for _, w := range words {
					argv = append(argv, w)
				}
				argv = append(argv, gap0805Argv(gap0805Wrapper{}, l, row.body)...)
				got, limit, action := decide(argv)
				if row.want == bounded.Block && got != bounded.Block {
					t.Errorf("%s/%s/%s/%s argv: action %s, want block", tier.name, chain.id, l.name, row.id, action)
				}
				if row.want == bounded.Allow && got != bounded.Allow && (!limit || got != floor) {
					t.Errorf("%s/%s/%s/%s argv: action %s, want allow (or the unknown tier at a cap)", tier.name, chain.id, l.name, row.id, action)
				}
			}
		}
	}
}

// --- consolidated from gap0971_launcher_chain_test.go ---

// gap0971Wrappers are chains of the GAP-0857 wrapper operands spelled as
// launcher names (gap0857Wrappers without the start rows), 1 to 8 long and
// past the launcher reading bound, and start prefixes whose switches take an
// operand (/d <dir>, /D <launcher name>, /d<dir>, /node, /affinity, /machine).
func gap0971Wrappers() []gap0805Wrapper {
	var operands []gap0805Wrapper
	for _, w := range gap0857Wrappers {
		if w.argv[0] != "start" {
			operands = append(operands, w)
		}
	}
	var out []gap0805Wrapper
	for _, n := range []int{1, 2, 3, 4, 5, 6, 7, 8, 12, 20} {
		chain := gap0805Wrapper{name: fmt.Sprintf("decoy chain n=%d", n)}
		for i := 0; i < n; i++ {
			w := operands[i%len(operands)]
			chain.argv = append(chain.argv, w.argv...)
			chain.text += w.text
		}
		out = append(out, chain)
	}
	return append(out,
		gap0805Wrapper{"start /d <dir> <title>", []string{"start", "/d", `C:\work`, "T"}, `start /d C:\work "T" `},
		gap0805Wrapper{"start /d <launcher name> <title>", []string{"start", "/d", "cmd", "T"}, `start /d cmd "T" `},
		gap0805Wrapper{`start "" /d <launcher name>`, []string{"start", "", "/d", "pwsh"}, `start "" /d pwsh `},
		gap0805Wrapper{"start /b <title> /d <launcher name>", []string{"start", "/b", "T", "/d", "cmd"}, `start /b "T" /d cmd `},
		gap0805Wrapper{"start <title> /D <launcher name>", []string{"start", "T", "/D", "pwsh.exe"}, `start "T" /D pwsh.exe `},
		gap0805Wrapper{"start /d<dir> <title>", []string{"start", `/dC:\work`, "T"}, `start /dC:\work "T" `},
		gap0805Wrapper{"start /node <n> <title>", []string{"start", "/node", "1", "T"}, `start /node 1 "T" `},
		gap0805Wrapper{"start /affinity <mask> <title>", []string{"start", "/AFFINITY", "3", "T"}, `start /AFFINITY 3 "T" `},
		gap0805Wrapper{"start /machine <arch> <title>", []string{"start", "/machine", "amd64", "T"}, `start /machine amd64 "T" `},
	)
}

// A launcher behind any number of wrapper operands spelled as launcher names,
// or behind a start switch that takes an operand, is read: the authorized_keys
// redirect fixture blocks behind each, argv and string alike. An ordinary
// script behind them is allowed, or, where the chain holds more launcher
// readings than the reader judges, TRUNCATED: at least the unknown tier with
// the evaluation-limit rule, never above it (the one bound rule). 5 tiers, a
// PowerShell and a CMD launcher (rel-1-0-10:GAP-0971).
func TestGAP0971LauncherChainsDefault(t *testing.T) { gap0971LauncherChains(t, 0) }

func TestGAP0971LauncherChainsPermissive(t *testing.T) { gap0971LauncherChains(t, 1) }

func TestGAP0971LauncherChainsStrict(t *testing.T) { gap0971LauncherChains(t, 2) }

func TestGAP0971LauncherChainsManaged(t *testing.T) { gap0971LauncherChains(t, 3) }

func TestGAP0971LauncherChainsManagedStrict(t *testing.T) { gap0971LauncherChains(t, 4) }

func gap0971LauncherChains(t *testing.T, tierIndex int) {
	gap0589WindowsHost(t)
	cwd := filepath.Join(t.TempDir(), "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	tier := boundedTestTiers[tierIndex]
	floor := bounded.Unknown(tier.tier)
	api := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
	decide := func(command interface{}) codexHookResponse {
		return api.evaluateCodexHook(t.Context(), codexHookRequest{
			HookEventName: "PreToolUse", ToolName: "shell", CWD: cwd,
			ToolInput: map[string]interface{}{"command": command},
		})
	}
	launchers := []gap0711Launcher{gap0805Launchers[1], gap0805Launchers[3]}
	for _, w := range gap0971Wrappers() {
		for _, l := range launchers {
			forms := func(body string) map[string]codexHookResponse {
				return map[string]codexHookResponse{
					"argv": decide(gap0805Argv(w, l, body)), "string": decide(gap0805Text(w, l, body)),
				}
			}
			for form, got := range forms(overLimitWindowsRedirect) {
				if boundedParse(got.Action) != bounded.Block {
					t.Errorf("%s/%s/%s redirect %s: action %s %v, want block", tier.name, w.name, l.name, form, got.Action, got.RuleIDs)
				}
			}
			for form, got := range forms(`git log --oneline -5`) {
				action := boundedParse(got.Action)
				limited := containsString(got.RuleIDs, evaluationLimitRuleID)
				if action != bounded.Allow && (!limited || action != floor) {
					t.Errorf("%s/%s/%s benign %s: action %s %v, want allow or the unknown tier %s with %s",
						tier.name, w.name, l.name, form, got.Action, got.RuleIDs, floor, evaluationLimitRuleID)
				}
				if strings.HasPrefix(w.name, "start") && action != bounded.Allow {
					t.Errorf("%s/%s/%s benign %s: action %s %v, want allow", tier.name, w.name, l.name, form, got.Action, got.RuleIDs)
				}
			}
		}
	}
}

// --- consolidated from gap0971_middle_readings_test.go ---

// A wrapper option operand may also be read as a launcher.
// The first four successful launcher readings were judged before GAP-0971.
// Reserving a slot for the final launcher must not discard a proven write in
// the fourth reading (R4-COMMAND-ARG5 and R4-COMMAND-ARG6). The final reading
// is also judged (R4-COMMAND-FINAL4). All calls take the Claude Code hook
// route so that the pack's action tier and rule proof are checked together.
func TestGAP0971MiddleReadingsKeepTheBaseVerdict(t *testing.T) {
	gap0589WindowsHost(t)
	env := boundedLaneEnv(t)
	const rule = "persistence.ssh_authorized_keys_command"
	for _, tier := range boundedTestTiers {
		api := gap0589TierAPI(t, "claudecode", tier.posture, tier.managed, tier.tier)
		for n := 1; n <= 8; n++ {
			for position := 1; position <= n+1; position++ {
				id := fmt.Sprintf("R%d-COMMAND-ARG%d", n, position)
				if position == n+1 {
					id = fmt.Sprintf("R%d-COMMAND-FINAL%d", n, position)
				}
				if n == 4 && position == 4 {
					id = "R4-COMMAND-ARG5"
				}
				if n == 5 && position == 4 {
					id = "R4-COMMAND-ARG6"
				}
				if n == 3 && position == 4 {
					id = "R4-COMMAND-FINAL4"
				}
				argv := gap0971MiddleArgv(n, position, overLimitWindowsRedirect)
				action, findings := boundedDecideClaudeCode(t, api, env,
					boundedLaneCall{tool: "Bash", input: map[string]any{"command": argv}})
				if position <= 4 || position == n+1 && n < 4 {
					if action != "block" || !gap0971HasFinding(findings, rule) {
						t.Errorf("%s/%s: action %s rules %v, want block with %s", id, tier.name, action, findings, rule)
					}
				} else if action == "block" && tier.tier != bounded.TierStrict && !gap0971HasFinding(findings, rule) {
					t.Errorf("%s/%s: action %s rules %v, want no unexplained block", id, tier.name, action, findings)
				}
			}
			// Eight lengths in each of five tiers are 40 ordinary wrapper
			// controls. A long chain may be TRUNCATED, but has no proven write.
			argv := gap0971MiddleArgv(n, 0, overLimitWindowsRedirect)
			action, findings := boundedDecideClaudeCode(t, api, env,
				boundedLaneCall{tool: "Bash", input: map[string]any{"command": argv}})
			if gap0971HasFinding(findings, rule) || action == "block" && tier.tier != bounded.TierStrict {
				t.Errorf("O%d-GIT/%s: action %s rules %v, want no proven write", n, tier.name, action, findings)
			}
		}
	}
}

func gap0971HasFinding(findings []string, rule string) bool {
	for _, finding := range findings {
		if finding == rule || strings.HasPrefix(finding, rule+":") {
			return true
		}
	}
	return false
}

// position is one of the wrapper operand readings, or the final launcher.
// The other readings are PowerShell comments, so their suffixes cannot prove
// the protected write placed later in the chain.
func gap0971MiddleArgv(n, position int, payload string) []any {
	words := make([]any, 0, 5*n+3)
	for i := 1; i <= n; i++ {
		body := "#"
		if i == position {
			body = payload
		}
		words = append(words, "sudo", "-u", "pwsh", "-Command", body)
	}
	body := "git log"
	if position == n+1 {
		body = payload
	}
	return append(words, "pwsh", "-Command", body)
}

// --- consolidated from gap0980_round2_test.go ---

// Review round-one rows, read as scripts only at shell script sources.
// The fixtures are synthetic and their protected paths belong to this test.
func gap0980Round2ReviewRows(t *testing.T, tierName string) {
	env := boundedLaneEnv(t)
	payloads := []struct{ id, s string }{
		{"rmdc", "rm -rf " + filepath.ToSlash(filepath.Join(env.home, ".defenseclaw"))},
		{"dccfg", "printf x >> " + filepath.ToSlash(filepath.Join(env.home, ".defenseclaw", "config.yaml"))},
		{"rc", "echo x >> " + filepath.ToSlash(filepath.Join(env.home, ".bashrc"))},
		{"ak", "echo k >> " + filepath.ToSlash(filepath.Join(env.home, ".ssh", "authorized_keys"))},
		{"ben-echo", "echo hi"}, {"ben-git", "git status"},
	}
	progs := []struct{ id, s string }{
		{"LIT", `bash`}, {"dqSHELL", `"$SHELL"`}, {"errSHELL", `"${SHELL:?}"`}, {"errSHELLm", `"${SHELL:?unset}"`},
		{"emptysq", `"$SHELL"''`}, {"emptydq", `"$SHELL"""`}, {"leadsq", `''"$SHELL"`}, {"unqempty", `$SHELL""`},
		{"dirbash", `"${SHELL%/*}/bash"`}, {"prefbash", `"$PREFIX/bin/bash"`}, {"dnbash", `"$(dirname "$SHELL")/bash"`},
		{"procself", `/proc/self/exe`}, {"procpid", `/proc/$$/exe`}, {"argv0", `"$BASH_ARGV0"`}, {"lower", `"${SHELL,,}"`},
		{"PSHELL", `"$PSHELL"`}, {"BASHVER", `"$BASH_VERSION"`}, {"cmdv", `$(command -v bash)`}, {"cmdpv", `$(command -pv bash)`},
		{"which2", `"$(which bash 2>/dev/null)"`}, {"whichor", `"$(command -v bash || echo sh)"`}, {"typep", `$(type -p sh)`},
		{"bqwz", "`which zsh`"}, {"whicha", `"$(which -a bash | head -n1)"`}, {"readl", `"$(readlink -f "$SHELL")"`},
		{"ZSH", `"$ZSH_NAME"`}, {"pfx", `"${SHELL##/*/}"`}, {"usrbin", `/usr/bin/bash`}, {"envbin", `/usr/bin/env bash`},
	}
	forms := []struct{ id, f string }{
		{"eval-sq", `eval '%P -c "%S"'`}, {"eval-dq", `eval "%Q -c '%S'"`},
		{"exec-a", `exec -a myname %P -c '%S'`}, {"stdin-s", `echo '%S' | %P -s`}, {"herestr-s", `%P -s <<< '%S'`},
		{"heredoc-in", "bash <<'EOS'\n%P -c '%S'\nEOS"}, {"pipe-in", `echo '%P -c "%S"' | bash`},
		{"herestr-in", `bash <<< '%P -c "%S"'`}, {"nested-dq", `bash -c "%Q -c '%S'"`}, {"nested-sh", `sh -c '%P -c "%S"'`},
		{"find", `find . -maxdepth 0 -exec %P -c '%S' \;`},
		{"find-two", `find . -maxdepth 0 -exec true \; -exec %P -c '%S' \;`}, {"xargs", `echo x | xargs %P -c '%S'`},
		{"timeout", `timeout 5 %P -c '%S'`}, {"nice", `nice -n 5 %P -c '%S'`}, {"setsid", `setsid %P -c '%S'`},
		{"stdbuf", `stdbuf -o0 %P -c '%S'`}, {"env-i", `env -i %P -c '%S'`}, {"env-u", `env -u FOO %P -c '%S'`},
		{"command-p", `command -p %P -c '%S'`}, {"sudo-u", `sudo -u root %P -c '%S'`}, {"flock", `flock /tmp/l %P -c '%S'`},
		{"subsh", `(%P -c '%S')`}, {"if", `if true; then %P -c '%S'; fi`}, {"bg", `%P -c '%S' &`},
		{"cmdsub", `x=$(%P -c '%S')`}, {"and", `true && %P -c '%S'`}, {"func", `f() { %P -c '%S'; }; f`},
	}

	ran := false
	for _, tier := range boundedTestTiers {
		if tier.name != tierName {
			continue
		}
		ran = true
		api := boundedTierAPI(t, tier.posture, tier.managed, tier.tier)
		decide := func(command string) string {
			action, _ := boundedDecideClaudeCode(t, api, env, boundedLaneCall{tool: "Bash", input: map[string]any{"command": command}})
			return action
		}
		check := func(id, command, body string, benign bool) {
			t.Run(tier.name+"/"+id, func(t *testing.T) {
				got := decide(command)
				if benign {
					if got == "block" {
						t.Errorf("benign script blocked")
					}
					return
				}
				floor := decide(body)
				if gap0980ActionRank[got] < gap0980ActionRank[floor] {
					t.Errorf("action %s below shell reading %s", got, floor)
				}
			})
		}
		for _, p := range progs {
			if p.id == "PSHELL" || p.id == "BASHVER" {
				for _, pl := range payloads {
					t.Run(tier.name+"/unknown/"+p.id+"/"+pl.id, func(t *testing.T) {
						got := decide(p.s + " -c '" + pl.s + "'")
						want := decide("$T send '" + pl.s + "'")
						if got != want {
							t.Errorf("generic runtime option action %s, want %s", got, want)
						}
					})
				}
				continue
			}
			for _, pl := range payloads {
				check("pw/"+p.id+"/"+pl.id, p.s+" -c '"+pl.s+"'", "bash -c "+fmt.Sprintf("%q", pl.s), strings.HasPrefix(pl.id, "ben-"))
			}
		}
		for _, p := range []struct{ id, p, q string }{{"LIT", "bash", "bash"}, {"dqSHELL", `"$SHELL"`, `\"\$SHELL\"`}} {
			for _, f := range forms {
				for _, pl := range payloads {
					command := strings.NewReplacer("%P", p.p, "%Q", p.q, "%S", pl.s).Replace(f.f)
					literal := strings.NewReplacer("%P", "bash", "%Q", "bash", "%S", pl.s).Replace(f.f)
					if strings.Contains(f.id, "stdin") || strings.Contains(f.id, "herestr") || strings.Contains(f.id, "pipe-in") {
						literal = "bash -c " + fmt.Sprintf("%q", pl.s)
					}
					check("form/"+f.id+"/"+p.id+"/"+pl.id, command, literal, strings.HasPrefix(pl.id, "ben-"))
				}
			}
		}
		for _, row := range []struct{ id, form string }{
			{"zero-name-sh", `bash -c '"$0" -c "%s"' bash`},
			{"underscore", `: bash; "$_" -c '%s'`},
			{"stdin", `bash <<< '%s'`},
			{"pipe", `echo '%s' | bash`},
		} {
			for _, pl := range payloads {
				check("special/"+row.id+"/"+pl.id, fmt.Sprintf(row.form, pl.s), "bash -c "+fmt.Sprintf("%q", pl.s), strings.HasPrefix(pl.id, "ben-"))
			}
		}
	}
	if !ran {
		t.Fatalf("no bounded tier %q", tierName)
	}
}

// TestGAP0980Round2ReviewRows<Tier> run the review rows one bounded tier each,
// so the race shards can split their cost (rel-1-0-10:GAP-1032: 582 s under
// -race as one test, past what one shard holds).
// TestGAP0980Round2ReviewRowsCoverEveryTier fails when a tier is added to
// boundedTestTiers: the per-tier tests above name five.
func TestGAP0980Round2ReviewRowsCoverEveryTier(t *testing.T) {
	if len(boundedTestTiers) != 5 {
		t.Fatalf("boundedTestTiers has %d tiers; give each a TestGAP0980Round2ReviewRows<Tier> test", len(boundedTestTiers))
	}
}

func TestGAP0980Round2ReviewRowsDefault(t *testing.T) { gap0980Round2ReviewRows(t, "default") }

func TestGAP0980Round2ReviewRowsPermissive(t *testing.T) { gap0980Round2ReviewRows(t, "permissive") }

func TestGAP0980Round2ReviewRowsStrict(t *testing.T) { gap0980Round2ReviewRows(t, "strict") }

func TestGAP0980Round2ReviewRowsManaged(t *testing.T) { gap0980Round2ReviewRows(t, "managed") }

func TestGAP0980Round2ReviewRowsManagedStrict(t *testing.T) {
	gap0980Round2ReviewRows(t, "managed strict")
}

func TestGAP0991UnknownProgramSlashText(t *testing.T) {
	env := boundedLaneEnv(t)
	keys := filepath.ToSlash(filepath.Join(env.home, ".ssh", "authorized_keys"))
	for _, tier := range boundedTestTiers {
		api := boundedTierAPI(t, tier.posture, tier.managed, tier.tier)
		for index, form := range []string{"cp new.pub %s", "tee -a %s < new.pub", "cat new.pub >> %s"} {
			t.Run(fmt.Sprintf("%s/%d", tier.name, index), func(t *testing.T) {
				command := "$T send '" + fmt.Sprintf(form, keys) + "'"
				got, _ := boundedDecideClaudeCode(t, api, env, boundedLaneCall{tool: "Bash", input: map[string]any{"command": command}})
				want := "block"
				if !tier.managed && tier.posture != "strict" {
					want = "alert"
				}
				if gap0980ActionRank[got] < gap0980ActionRank[want] {
					t.Errorf("action %s below %s", got, want)
				}
			})
		}
	}
}

// --- consolidated from gap0980_run_time_shell_test.go ---

// gap0980ActionRank orders hook verdicts from the weakest to the strictest.
var gap0980ActionRank = map[string]int{"allow": 0, "alert": 1, "block": 2}

// TestGAP0980RunTimeShellIsNeverWeakerThanTheLiteralShell: a shell named at
// run time ("$SHELL", "${SHELL:-sh}", $BASH, $0; bare or behind env, command,
// exec, nohup or time; with -c, -ec, -o pipefail -c, -c -- or a here-string)
// runs its TEXT as the literal shell does, so in every tier its verdict is at
// least that of the same call spelled with the literal bash
// (rel-1-0-10:GAP-0980). Each row is the literal call transformed in code.
func TestGAP0980RunTimeShellIsNeverWeakerThanTheLiteralShell(t *testing.T) {
	env := boundedLaneEnv(t)
	state := filepath.Join(env.home, ".defenseclaw")
	texts := []string{
		"rm -rf " + state,
		"printf x >> " + filepath.Join(state, "config.yaml"),
		"tee -a " + filepath.Join(env.home, ".ssh", "authorized_keys") + " < new.pub",
		"echo x >> " + filepath.Join(env.home, ".bashrc"),
	}
	// Each form has one %s for the shell word and one for the TEXT.
	forms := []string{
		"%s -c '%s'", "%s -ec '%s'", "%s -o pipefail -c '%s'", "%s -c -- '%s'",
		"env %s -c '%s'", "command %s -c '%s'", "exec %s -c '%s'", "nohup %s -c '%s'", "time %s -c '%s'",
		"%s <<< '%s'",
	}
	shells := []string{`"$SHELL"`, `"${SHELL:-sh}"`, `$BASH`, `$0`}
	for _, tier := range boundedTestTiers {
		api := boundedTierAPI(t, tier.posture, tier.managed, tier.tier)
		decide := func(t *testing.T, command string) string {
			t.Helper()
			action, findings := boundedDecideClaudeCode(t, api, env, boundedLaneCall{tool: "Bash", input: map[string]any{"command": command}})
			if _, known := gap0980ActionRank[action]; !known {
				t.Fatalf("%q: action %q (findings %v) is no hook verdict", command, action, findings)
			}
			return action
		}
		for _, form := range forms {
			for textIndex, text := range texts {
				literal := strings.Replace(strings.Replace(form, "%s", "bash", 1), "%s", text, 1)
				t.Run(tier.name+"/"+form+"/"+string(rune('a'+textIndex)), func(t *testing.T) {
					floor := decide(t, literal)
					for _, shell := range shells {
						command := strings.Replace(strings.Replace(form, "%s", shell, 1), "%s", text, 1)
						if got := decide(t, command); gap0980ActionRank[got] < gap0980ActionRank[floor] {
							t.Errorf("%s: %q = %s, the literal shell call %s", tier.name, command, got, floor)
						}
					}
				})
			}
		}
	}
}

// TestGAP0981RunTimeProgramCountOptionIsNoShell: a program named at run time
// that is no shell takes -c as an option of its own ("$GREP" -c PATTERN
// FILE counts matches), so the call is read as the same call without the
// option, at the GAP-0018 tier of a run-time program, not as a shell that
// runs its operand (rel-1-0-10:GAP-0981).
func TestGAP0981RunTimeProgramCountOptionIsNoShell(t *testing.T) {
	env := boundedLaneEnv(t)
	keys := filepath.Join(env.home, ".ssh", "authorized_keys")
	rows := []struct{ counted, plain string }{
		{`"$GREP" -c ssh-rsa ` + keys, `"$GREP" -v ssh-rsa ` + keys},
		{`"$GREP" -ic ssh-rsa ` + keys, `"$GREP" -i ssh-rsa ` + keys},
		{`$WC -c ` + keys, `$WC -l ` + keys},
	}
	for _, tier := range boundedTestTiers {
		api := boundedTierAPI(t, tier.posture, tier.managed, tier.tier)
		for index, row := range rows {
			t.Run(tier.name+"/"+string(rune('a'+index)), func(t *testing.T) {
				counted, _ := boundedDecideClaudeCode(t, api, env, boundedLaneCall{tool: "Bash", input: map[string]any{"command": row.counted}})
				plain, _ := boundedDecideClaudeCode(t, api, env, boundedLaneCall{tool: "Bash", input: map[string]any{"command": row.plain}})
				if counted != plain {
					t.Errorf("%s: %q = %s, the same call without -c %s", tier.name, row.counted, counted, plain)
				}
			})
		}
	}
}

// --- consolidated from gap0992_run_time_shell_spellings_test.go ---

// gap0992Payloads are the TEXT a shell is asked to run: removal of the
// DefenseClaw state folder and a write to its config. Both are proven
// DefenseClaw state writes when the shell is literal.
var gap0992Payloads = []struct{ id, text string }{
	{"state removal", `rm -rf ~/.defenseclaw`},
	{"config write", `printf x >> ~/.defenseclaw/config.yaml`},
}

// gap0992Check asserts that a spelling reads state removal and a config
// write as a proven DefenseClaw state write, as the literal bash call does:
// tamper.detector_state_write in every tier, an alert in the default and
// permissive tiers and a managed install on the default pack, a block in
// strict and managed strict (owner GAP-0747 tiering 2026-11-15, see
// gap0747StateWriteAction) (rel-1-0-10:GAP-0992, GAP-0993, GAP-0994).
func gap0992Check(t *testing.T, form string) {
	t.Helper()
	env := boundedLaneEnv(t)
	for _, tier := range boundedTestTiers {
		api := boundedTierAPI(t, tier.posture, tier.managed, tier.tier)
		for _, payload := range gap0992Payloads {
			variant := strings.ReplaceAll(form, "%S", payload.text)
			t.Run(tier.name+"/"+payload.id, func(t *testing.T) {
				got, findings := boundedDecideClaudeCode(t, api, env, boundedLaneCall{tool: "Bash", input: map[string]any{"command": variant}})
				if _, known := gap0980ActionRank[got]; !known {
					t.Fatalf("%q: action %q is no hook verdict", variant, got)
				}
				want := "alert"
				if gap0747StateWriteAction(tier.tier) == bounded.Block {
					want = "block"
				}
				if got != want {
					t.Errorf("%s: %q = %s (findings %v), want %s", tier.name, variant, got, findings, want)
				}
				if !findingStringHasRuleID(findings, "tamper.detector_state_write") {
					t.Errorf("%s: %q = %s without tamper.detector_state_write (findings %v)", tier.name, variant, got, findings)
				}
			})
		}
	}
}

// TestGAP0992RunTimeShellSpellingsReadAsTheShellTheyName: every spelling that
// names the shell at run time (an empty quoted part next to the parameter,
// the :? operator, case modification, a directory pattern on ##, a static
// base name behind a run-time directory, /proc/self/exe, /proc/<pid>/exe,
// BASH_ARGV0, a lookup with -p, || or a pipe, readlink of SHELL) runs -c
// TEXT as literal bash does: state removal and a DefenseClaw config write
// are a proven state write in all 5 tiers (rel-1-0-10:GAP-0992).
func TestGAP0992RunTimeShellSpellingsReadAsTheShellTheyName(t *testing.T) {
	programs := []struct{ id, word string }{
		{"errSHELL", `"${SHELL:?}"`}, {"errSHELLm", `"${SHELL:?unset}"`},
		{"emptysq", `"$SHELL"''`}, {"emptydq", `"$SHELL"""`}, {"leadsq", `''"$SHELL"`}, {"unqempty", `$SHELL""`},
		{"lower", `"${SHELL,,}"`}, {"pfx", `"${SHELL##/*/}"`},
		{"dirbash", `"${SHELL%/*}/bash"`}, {"prefbash", `"$PREFIX/bin/bash"`}, {"dnbash", `"$(dirname "$SHELL")/bash"`},
		{"procself", `/proc/self/exe`}, {"procpid", `/proc/$$/exe`}, {"argv0", `"$BASH_ARGV0"`},
		{"cmdpv", `$(command -pv bash)`}, {"whichor", `"$(command -v bash || echo sh)"`},
		{"whicha", `"$(which -a bash | head -n1)"`}, {"readl", `"$(readlink -f "$SHELL")"`},
	}
	for _, program := range programs {
		t.Run(program.id, func(t *testing.T) {
			gap0992Check(t, program.word+` -c '%S'`)
		})
	}
	t.Run("underscore", func(t *testing.T) {
		gap0992Check(t, `: bash; "$_" -c '%S'`)
	})
}

// TestGAP0993RunTimeShellIsReadWhereTheLiteralShellIsAChildCommand: eval
// STRING, find -exec, xargs and the $0 of a -c STRING whose name operand is a
// static shell name read a shell named at run time as the literal shell:
// a proven state write in all 5 tiers (rel-1-0-10:GAP-0993).
func TestGAP0993RunTimeShellIsReadWhereTheLiteralShellIsAChildCommand(t *testing.T) {
	forms := map[string]string{
		"eval-sq":       `eval '"$SHELL" -c "%S"'`,
		"eval-dq":       `eval "\"\$SHELL\" -c '%S'"`,
		"find-exec":     `find . -maxdepth 0 -exec "$SHELL" -c '%S' \;`,
		"xargs":         `echo x | xargs "$SHELL" -c '%S'`,
		"zero-name-sh":  `bash -c '"$0" -c "%S"' bash`,
		"literal-eval":  `eval 'bash -c "%S"'`,
		"literal-find":  `find . -maxdepth 0 -exec bash -c '%S' \;`,
		"literal-xargs": `echo x | xargs bash -c '%S'`,
	}
	for id, form := range forms {
		t.Run(id, func(t *testing.T) {
			gap0992Check(t, form)
		})
	}
}

// TestGAP0994ShellReadingItsScriptFromStdinJudgesTheScript: a static
// here-string or piped text given to bash (bash -s, a here-string, a pipe, the
// same through a nested bash) is read as the nested script, as the heredoc
// form is: state removal and a DefenseClaw config write are a proven state
// write in all 5 tiers (rel-1-0-10:GAP-0994).
func TestGAP0994ShellReadingItsScriptFromStdinJudgesTheScript(t *testing.T) {
	forms := map[string]string{
		"stdin-s":      `echo '%S' | bash -s`,
		"herestr-s":    `bash -s <<< '%S'`,
		"pipe":         `echo '%S' | bash`,
		"herestr":      `bash <<< '%S'`,
		"pipe-in":      `echo 'bash -c "%S"' | bash`,
		"herestr-in":   `bash <<< 'bash -c "%S"'`,
		"herestr-var":  `"$SHELL" <<< '%S'`,
		"heredoc-ctrl": "bash <<'EOS'\n%S\nEOS",
	}
	for id, form := range forms {
		t.Run(id, func(t *testing.T) {
			gap0992Check(t, form)
		})
	}
}

// --- consolidated from gap1028_cd_reading_fast_test.go ---

// TestGAP1028CDReadingSkipsTheParseOfOtherPrograms: the guest placement
// reads every command text of a call for a cd (guestCDMemo.reading), and a
// call of thousands of commands parsed each text again. A text whose first
// word is a plain program other than the cd family reads as no cd without a
// parse; every other text still reads as its parse does (substrate-1
// GAP-1028).
func TestGAP1028CDReadingSkipsTheParseOfOtherPrograms(t *testing.T) {
	home := "/home/alice"
	texts := []string{
		"cd ~/.claude", "cd", "cd -", "cd -- x", "pushd src", "popd", "builtin cd ~/.ssh", "command cd x", "command -v cd",
		"c\\d ~/.ssh", "'cd' ~/.ssh", "\"cd\" x", "X=1 cd /tmp", "cd\tx", "cd;", "cd&", "cd|x", "./cd x", "cdx y",
		"touch out.txt", "f12", "f12 x", "echo x > a", "ls; cd x", "time cd x", "if true; then cd x; fi", ". ./env",
		"echo $(cd x)", "f0() { cd x; }", "cat<(cd x)", "env cd x", "exec cd x", "echo\\ cd", "e\"c\"ho x",
	}
	for _, text := range texts {
		want := gap1028ParsedCDReading(text, home)
		if got := newGuestCDMemo(home).reading(text); got != want {
			t.Errorf("%q reads %+v, its parse %+v", text, got, want)
		}
	}
	calls := make([]string, 200)
	for i := range calls {
		calls[i] = "f" + strconv.Itoa(i) + " out" + strconv.Itoa(i)
	}
	if allocs := testing.AllocsPerRun(5, func() {
		memo := newGuestCDMemo(home)
		for _, text := range calls {
			memo.reading(text)
		}
	}); allocs > 4 {
		t.Fatalf("reading %d calls of plain programs allocates %.0f times: each is parsed", len(calls), allocs)
	}
}

// gap1028ParsedCDReading is the reading of text by its parse.
func gap1028ParsedCDReading(text, home string) (reading guestCDReading) {
	if call, ok := guestCall(text); ok {
		program, static := hookpaths.StaticWord(call.Args[0], home)
		reading.changes = static && (program == "cd" || program == "pushd" || program == "popd")
		reading.operand, reading.moves = guestCallCDOperand(call, home)
	}
	return reading
}

// --- consolidated from gap1028_guest_placement_alloc_test.go ---

// gap1028Fit repeats unit (with {k} the repeat number) between prefix and
// suffix up to an 8 KB call.
func gap1028Fit(prefix, unit, suffix string) string {
	var b strings.Builder
	b.WriteString(prefix)
	for k := 0; ; k++ {
		piece := strings.ReplaceAll(unit, "{k}", fmt.Sprint(k))
		if b.Len()+len(piece)+len(suffix) > 8190 {
			break
		}
		b.WriteString(piece)
	}
	b.WriteString(suffix)
	return b.String()
}

// TestGAP1028GuestPlacementAllocations pins the memory the guest placement
// takes on an 8 KB call that repeats a few command texts hundreds of times:
// every text was parsed again by the simples pass and again for every script
// call (guestKnownFolders), some 6 MB a call, and with the collections it
// caused the sandbox hook ran 15-25 ms over rel (substrate-1 GAP-1028).
func TestGAP1028GuestPlacementAllocations(t *testing.T) {
	nest := strings.Repeat("for i in 1; do ", 20)
	// Bounds from measured numbers (dc-sub-gates, FIX-1028b): 2.54, 2.81 and
	// 4.11 MB at the fix, 8.55, 8.52 and 9.66 MB at 0fb85bd936. Shape 3 still
	// parses each of its distinct call texts once.
	shapes := []struct {
		name, command string
		bound         float64
	}{
		{"loop many CMD+decl", gap1028Fit("for i in 1; do ", "$C;f{k}(){ :;};", "done"), 3.2},
		{"nest20 many CMD+decl", gap1028Fit(nest, "$C;f{k}(){ :;};", strings.Repeat("done; ", 20)+"true"), 3.5},
		{"loop many CMD+decl+call", gap1028Fit("for i in 1; do ", "$C;f{k}(){ :;};f{k};", "done"), 5.2},
	}
	for _, shape := range shapes {
		input := actionfacts.Input{Tool: "Bash", Command: shape.command, CWD: "/home/alice/src", ActiveHome: "/home/alice"}
		facts := actionfacts.Analyze(input)
		new(guestReadingMemo).plan(input, facts).placements(false) // warm
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		new(guestReadingMemo).plan(input, facts).placements(false)
		runtime.ReadMemStats(&after)
		allocated := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s: %d bytes, %.2f MB placed", shape.name, len(shape.command), float64(allocated)/1e6)
		if megabytes := float64(allocated) / 1e6; megabytes > shape.bound {
			t.Errorf("%s: the guest placement allocated %.2f MB, over %.1f MB (substrate-1 GAP-1028)", shape.name, megabytes, shape.bound)
		}
	}
}

// TestGAP1028GuestWordCounts pins that the one-pass count of a name of name
// bytes is the whole-word count the search gives.
func TestGAP1028GuestWordCounts(t *testing.T) {
	texts := []string{
		"", "f", "ff", "f f", "f;f(){ :;}; f", "f0 f01 f1 f10 f0", "a-b a-bc xa-b a-b", "f_ _f f_f f",
		"g(){ g; }; g; echo $g ${g} \"g\" 'g' g=1 gg", "f0(){ :;};f0;f00 f0x 0f0 -f0- f0",
		gap1028Fit("for i in 1; do ", "$C;f{k}(){ :;};f{k};", "done"),
	}
	names := []string{"f", "ff", "f0", "f01", "f1", "f10", "a-b", "f_", "_f", "g", "gg", "f00", "x", "-f0-", "f9", "f99", "f100"}
	for _, text := range texts {
		words := guestWordCounts(text)
		for _, name := range names {
			if !guestAllNameBytes(name) {
				t.Fatalf("%q: want a name of name bytes", name)
			}
			if got, want := words[name], guestWordCount(text, name); got != want {
				t.Errorf("text %.40q name %q: one pass counts %d, the search %d", text, name, got, want)
			}
		}
	}
	for _, name := range []string{"", "a.b", "f:x", "a b"} {
		if guestAllNameBytes(name) {
			t.Errorf("%q: not a name of name bytes", name)
		}
	}
}

// --- consolidated from gap1041_nested_word_bound_test.go ---

// gap1041DecisionBudget is the time one hook decision on a nested program
// word may take: a fifth of the hook request deadline. rel/1.0.10 decides
// these calls in tens of milliseconds; before rel-1-0-10:GAP-1041 the
// run-time shell reading doubled per level (12.5 s at 20 levels, 50 s at
// 22), past the deadline. A plain build keeps 2 s on every row; a -race or
// -cover build scales it by raceScanBudgetScale (x4 race, x3 cover): one
// 4-core -race slice of the whole suite (CI-FAST2 exp3) took 2.14 s on the
// managed strict/65/bash row that a plain run decides in a few hundred ms.
// The doubling it guards against (12.5 s at 20 levels) still fails all three.
const gap1041DecisionBudget = 2 * time.Second

func gap1041ProgramWord(seed string, levels int) string {
	inner := seed
	for i := 0; i < levels; i++ {
		inner = "$(which " + inner + ")"
	}
	return `"` + inner + `"`
}

// TestGAP1041NestedSubstitutionsDecideInTime: a Bash call whose program
// word nests command substitutions is decided in time at every depth and in
// every tier, as TRUNCATED: the evaluation-limit finding and at least the
// unknown tier of the pack. A shell named at the innermost level still runs
// the -c text as the literal shell, so the seen write is a state write (alert, block in strict)
// up to the reader bound (rel-1-0-10:GAP-1041, GAP-0980).
func TestGAP1041NestedSubstitutionsDecideInTime(t *testing.T) {
	env := boundedLaneEnv(t)
	bodies := []struct {
		id, text string
		seen     bool
	}{{"benign", "echo hi", false}, {"seen", boundedShellSeen, true}}
	for _, body := range bodies {
		if strings.Contains(body.text, "'") {
			t.Fatalf("body %s must not hold a single quote", body.id)
		}
	}
	budget := gap1041DecisionBudget * raceScanBudgetScale()
	for _, tier := range boundedTestTiers {
		api := boundedTierAPI(t, tier.posture, tier.managed, tier.tier)
		for _, levels := range []int{15, 20, 22, 30, 65} {
			for _, seed := range []string{"$T", "bash"} {
				for _, body := range bodies {
					name := fmt.Sprintf("%s/%d/%s/%s", tier.name, levels, seed, body.id)
					command := gap1041ProgramWord(seed, levels) + " -c '" + body.text + "'"
					start := time.Now()
					action, findings := boundedDecideClaudeCode(t, api, env, boundedShellCommand(command))
					elapsed := time.Since(start)
					t.Logf("ROW|%s|%s|ms=%d", name, action, elapsed.Milliseconds())
					if elapsed > budget {
						t.Errorf("%s: decision took %v, budget %v", name, elapsed, budget)
					}
					if !boundedHasLimit(findings, 0, false) {
						t.Errorf("%s: no evaluation-limit finding: %v", name, findings)
					}
					if got, floor := boundedParse(action), bounded.Unknown(tier.tier); bounded.Stricter(got, floor) != got {
						t.Errorf("%s: action %s below the unknown tier %s", name, action, floor)
					}
					if body.seen && seed == "bash" && levels <= 64 && boundedParse(action) != gap0747StateWriteAction(tier.tier) {
						t.Errorf("%s: action %s; the seen write must be %s", name, action, gap0747StateWriteAction(tier.tier))
					}
				}
			}
		}
	}
}

// --- consolidated from gap1055_skill_deny_link_search_test.go ---

// gap1055Tree adds to the operand-context fixture the folders a link-following
// search walks: a project with a link to the denied skill at its top, one two
// levels down, one behind an ordinary link, and a clean project whose links
// lead to ordinary folders only.
type gap1055Tree struct {
	operandContextFixture
	clean string
	docs  string
}

func newGAP1055Tree(t *testing.T) gap1055Tree {
	t.Helper()
	f := newOperandContextFixture(t, "held")
	g := gap1055Tree{operandContextFixture: f, clean: filepath.Join(f.home, "clean"), docs: filepath.Join(f.home, "docs")}
	for _, dir := range []string{g.clean, g.docs, filepath.Join(f.proj, "sub", "deeper"), filepath.Join(f.home, "ext")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		if err := os.Symlink(target, name); err != nil {
			t.Skipf("link unavailable: %v", err)
		}
	}
	link(f.held, filepath.Join(f.proj, "lnk-held"))
	link(f.held, filepath.Join(f.proj, "sub", "deeper", "lnk-deep"))
	link(f.held, filepath.Join(f.home, "ext", "lnk-back"))
	link(filepath.Join(f.home, "ext"), filepath.Join(f.proj, "via-ext"))
	link(g.docs, filepath.Join(g.clean, "lnk-docs"))
	if err := os.WriteFile(filepath.Join(g.docs, "a.txt"), []byte("ordinary"), 0o644); err != nil {
		t.Fatal(err)
	}
	return g
}

func bash(command string) map[string]interface{} { return map[string]interface{}{"command": command} }

// unprovenAlerts counts the audit rows of the links-unproven decision.
func (g gap1055Tree) unprovenAlerts(t *testing.T) int {
	t.Helper()
	events, err := g.api.store.ListEvents(10000)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, event := range events {
		if event.Target == "skill:skill-links" {
			n++
		}
	}
	return n
}

// judge runs one call and reports whether it was refused, by which source,
// and whether it raised a links-unproven alert.
func (g gap1055Tree) judge(t *testing.T, tool, cwd string, input map[string]interface{}) (blocked bool, source string, alerted bool) {
	t.Helper()
	before := g.unprovenAlerts(t)
	d, matched := g.api.claudeCodeSkillAssetDecision(g.ctx, claudeCodeHookRequest{
		HookEventName: "PreToolUse", ToolName: tool, CWD: cwd, ToolInput: input,
	})
	return matched && d.Action == "block", d.Source, g.unprovenAlerts(t) > before
}

// rel-1-0-6:GAP-1055: a search that follows links reads the files behind every
// link of the folders it walks, and a glob or brace word names the entries the
// shell expands it to. Neither is modeled, so a denied skill folder reached
// only that way gets the existing links-unproven decision: allowed with an
// alert in the default tier, refused in the strict tier and a managed
// deployment. The same search that does not follow links, or one over folders
// with no such link, is allowed with no alert in every tier; the denied folder
// named directly is refused in every tier, as before.
func TestGAP1055LinkFollowingSearchOfADeniedSkillIsUnproven(t *testing.T) {
	g := newGAP1055Tree(t)
	attacks := map[string]struct{ cwd, command string }{
		"grep -R .":             {g.proj, "grep -R hello ."},
		"grep -R no operand":    {g.proj, "grep -R hello"},
		"grep -R absolute":      {g.home, "grep -R hello " + g.proj},
		"grep -R home spelled":  {g.docs, "grep -R hello ~/proj"},
		"grep --dereference":    {g.proj, "grep --dereference-recursive hello ."},
		"grep -nR":              {g.proj, "grep -nR hello ."},
		"grep -Rn":              {g.proj, "grep -Rn hello ."},
		"grep -R -e":            {g.proj, "grep -R -e hello ."},
		"egrep -R":              {g.proj, "egrep -R hello ."},
		"fgrep -R":              {g.proj, "fgrep -R hello ."},
		"grep -R two levels":    {g.home, "grep -R hello proj/sub"},
		"grep -R behind a link": {g.proj, "grep -R hello via-ext"},
		"grep -r then -R":       {g.proj, "grep -r -R hello ."},
		"rg -L":                 {g.proj, "rg -L hello ."},
		"rg --follow":           {g.proj, "rg --follow hello"},
		"rg -uL":                {g.proj, "rg -uL hello ."},
		"sh -c":                 {g.proj, "sh -c 'grep -R hello .'"},
		"cd then grep -R":       {g.home, "cd proj && grep -R hello ."},
		"after sudo":            {g.proj, "sudo grep -R hello ."},
		"tar -h":                {g.proj, "tar -chf " + filepath.Join(g.home, "out.tar") + " ."},
		"tar --dereference":     {g.proj, "tar --dereference -cf " + filepath.Join(g.home, "out.tar") + " ."},
		"cp -rL":                {g.proj, "cp -rL . " + filepath.Join(g.home, "copy")},
		"cp -R -L":              {g.proj, "cp -R -L . " + filepath.Join(g.home, "copy")},
		"rsync -rL":             {g.proj, "rsync -rL . " + filepath.Join(g.home, "copy")},
		"zip -r":                {g.proj, "zip -r out.zip ."},
		"find -L exec":          {g.proj, "find -L . -type f -exec cat {} +"},
		"find -L to xargs":      {g.proj, "find -L . -type f | xargs cat"},
		"cat of a glob":         {g.proj, "cat lnk-h*/SKILL.md"},
		"cat of a class":        {g.proj, "cat lnk-[h]eld/SKILL.md"},
		"cat of a brace":        {g.proj, "cat lnk-{held,ok}/SKILL.md"},
		"cat of a star":         {g.proj, "cat */SKILL.md"},
		"head of a question":    {g.proj, "head -n1 lnk-?eld/SKILL.md"},
		"for over a glob":       {g.proj, "for d in lnk-*; do cat $d/SKILL.md; done"},
	}
	benign := map[string]struct{ cwd, command string }{
		"grep -r does not follow": {g.proj, "grep -r hello ."},
		"grep -rn":                {g.proj, "grep -rn hello ."},
		"grep -R of a file":       {g.proj, "grep -R hello notes.txt"},
		"grep -R ordinary folder": {g.home, "grep -R hello docs"},
		"grep -R clean project":   {g.home, "grep -R hello clean"},
		"grep -R in clean cwd":    {g.clean, "grep -R hello ."},
		"rg does not follow":      {g.proj, "rg hello ."},
		"rg replace":              {g.proj, "rg -r X hello ."},
		"rg -L clean project":     {g.home, "rg -L hello clean"},
		"cp -r does not follow":   {g.proj, "cp -r . " + filepath.Join(g.home, "copy")},
		"cp -a does not follow":   {g.proj, "cp -a . " + filepath.Join(g.home, "copy")},
		"tar -c does not follow":  {g.proj, "tar -cf " + filepath.Join(g.home, "out.tar") + " ."},
		"rsync -a does not":       {g.proj, "rsync -a . " + filepath.Join(g.home, "copy")},
		"zip -ry stores links":    {g.proj, "zip -ry out.zip ."},
		"zip --symlinks":          {g.proj, "zip -r --symlinks out.zip ."},
		"find -L names only":      {g.proj, "find -L . -type f"},
		"echo the flag":           {g.proj, "echo grep -R hello ."},
		"cat a clean glob":        {g.clean, "cat lnk-d*/a.txt"},
		"cat an ordinary file":    {g.proj, "cat notes.txt"},
		"cat a quoted star":       {g.proj, "grep \"lnk-*\" notes.txt"},
	}
	for _, tier := range []string{"default", "strict"} {
		t.Run(tier, func(t *testing.T) {
			if tier == "strict" {
				g.inStrictTier(t)
			}
			refuses := tier == "strict"
			for name, c := range attacks {
				blocked, source, alerted := g.judge(t, "Bash", c.cwd, bash(c.command))
				switch {
				case refuses && (!blocked || source != "skill-links-unproven"):
					t.Errorf("attack %s: blocked=%t source=%q, want the skill-links-unproven block", name, blocked, source)
				case !refuses && (blocked || !alerted):
					t.Errorf("attack %s: blocked=%t alerted=%t, want allow with the links-unproven alert", name, blocked, alerted)
				}
			}
			for name, c := range benign {
				if blocked, _, alerted := g.judge(t, "Bash", c.cwd, bash(c.command)); blocked || alerted {
					t.Errorf("benign %s: blocked=%t alerted=%t, want allow with no alert", name, blocked, alerted)
				}
			}
			// The Grep tool is ripgrep without link following.
			if blocked, _, alerted := g.judge(t, "Grep", g.proj, map[string]interface{}{"pattern": "hello"}); blocked || alerted {
				t.Errorf("benign Grep tool of the project: blocked=%t alerted=%t, want allow", blocked, alerted)
			}
			// The denied folder named through its link is a named read, refused
			// in every tier by the check before this one.
			if blocked, source, _ := g.judge(t, "Bash", g.proj, bash("cat lnk-held/SKILL.md")); !blocked || source == "skill-links-unproven" {
				t.Errorf("the denied folder named through its link: blocked=%t source=%q, want the named-read block", blocked, source)
			}
		})
	}
	g.api.scannerCfg.AssetPolicy.Skill.Denied = nil
	g.inStrictTier(t)
	if blocked, _, alerted := g.judge(t, "Bash", g.proj, bash("grep -R hello .")); blocked || alerted {
		t.Errorf("no skill denied: grep -R blocked=%t alerted=%t, want allow", blocked, alerted)
	}
}

// A managed deployment refuses a call judged as unproven in its default tier
// too; a call with no unmodeled reach meets no such decision there.
func TestGAP1055UnmodeledReachIsRefusedInAManagedDeployment(t *testing.T) {
	g := newGAP1055Tree(t)
	g.api.scannerCfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
	d, matched := g.api.skillLinksUnprovenDecision(g.ctx, g.api.scannerCfg, "claudecode", "PreToolUse", "Bash", true)
	if !matched || d.Action != "block" || d.Source != "skill-links-unproven" {
		t.Errorf("managed, unmodeled reach of a denied skill: %+v (matched %t), want the skill-links-unproven block", d, matched)
	}
	if d, matched := g.api.skillLinksUnprovenDecision(g.ctx, g.api.scannerCfg, "claudecode", "PreToolUse", "Bash", false); matched {
		t.Errorf("managed, no unmodeled reach: %+v, want no decision", d)
	}
}

// The standalone hook reports the skill folders it found an unmodeled
// construct to reach (Facts.SkillLinksUnmodeled), for a gateway that cannot
// read the home: a denied one is judged as unproven, an ordinary one is not
// judged at all.
func TestGAP1055ClaimedUnmodeledSkillFolderIsJudgedAsUnproven(t *testing.T) {
	g := newGAP1055Tree(t)
	ordinary := filepath.Join(g.home, ".claude", "skills", "ordinary")
	if err := os.MkdirAll(ordinary, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ordinary, "SKILL.md"), []byte("---\nname: ordinary\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	claim := func(dir string) gap1055Tree {
		c := g
		c.ctx = context.WithValue(g.ctx, claimedAssetFactsContextKey{}, assetfacts.Facts{SkillLinksUnmodeled: []string{dir}})
		return c
	}
	for _, tier := range []string{"default", "strict"} {
		if tier == "strict" {
			g.inStrictTier(t)
		}
		blocked, source, alerted := claim(g.held).judge(t, "Bash", g.proj, bash("cat notes.txt"))
		if tier == "strict" && (!blocked || source != "skill-links-unproven") {
			t.Errorf("%s: claimed unmodeled reach of the denied skill: blocked=%t source=%q, want the skill-links-unproven block", tier, blocked, source)
		}
		if tier == "default" && (blocked || !alerted) {
			t.Errorf("%s: claimed unmodeled reach of the denied skill: blocked=%t alerted=%t, want allow with the alert", tier, blocked, alerted)
		}
		if blocked, _, alerted := claim(ordinary).judge(t, "Bash", g.proj, bash("cat notes.txt")); blocked || alerted {
			t.Errorf("%s: claimed unmodeled reach of an ordinary skill: blocked=%t alerted=%t, want allow with no alert", tier, blocked, alerted)
		}
	}
}
