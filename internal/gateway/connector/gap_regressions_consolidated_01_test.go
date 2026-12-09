// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// --- consolidated from claudecode_policy_osadmin_caveats_gap1801_test.go ---

// GAP-1801 (b), (c), RV-W111D2: a merging HKLM value is admitted, but two
// things it leaves to chance were silent while status was green: an
// explicit allowManagedHooksOnly: false (it can override the drop-in's lock
// under merge) and no requiredMinimumVersion of 2.1.242 or later (Claude
// Code 2.1.154 to 2.1.241 that a user runs reads only HKLM and runs no
// DefenseClaw hooks). Status names both.
func TestGAP1801MergeCaveatsNameTheUnlockAndTheClientFloor(t *testing.T) {
	source := func(settings map[string]interface{}) *claudeCodeSettingsSource {
		return &claudeCodeSettingsSource{name: "MDM/OS managed settings", path: `HKLM\SOFTWARE\Policies\ClaudeCode\Settings`, settings: settings}
	}
	got := claudeCodeOSAdminMergeCaveats(source(map[string]interface{}{"managedSourcesBehavior": "merge", "allowManagedHooksOnly": false}))
	if len(got) != 2 || !strings.Contains(got[0], "allowManagedHooksOnly: false") || !strings.Contains(got[1], `"requiredMinimumVersion": "2.1.242"`) {
		t.Fatalf("caveats %q", got)
	}
	got = claudeCodeOSAdminMergeCaveats(source(map[string]interface{}{"managedSourcesBehavior": "merge", "requiredMinimumVersion": "2.1.200"}))
	if len(got) != 1 || !strings.Contains(got[0], "2.1.154 to 2.1.241") {
		t.Fatalf("a floor below 2.1.242: %q", got)
	}
	for _, settings := range []map[string]interface{}{
		{"managedSourcesBehavior": "merge", "requiredMinimumVersion": "2.1.242"},
		{"managedSourcesBehavior": "merge", "requiredMinimumVersion": "2.2.0", "allowManagedHooksOnly": true},
	} {
		if got := claudeCodeOSAdminMergeCaveats(source(settings)); len(got) != 0 {
			t.Fatalf("%v: caveats %q, want none", settings, got)
		}
	}
}

// --- consolidated from claudecode_policy_osadmin_gap1731_test.go ---

// TestGAP1731ControlOnlySourceFallsThrough: Claude Code skips a managed source
// that carries only managedSourcesBehavior / wslInheritsWindowsSettings and
// applies the next one. Fails on a64bfdb931, which selected the control-only
// HKLM source and then found no DefenseClaw hooks in it.
func TestGAP1731ControlOnlySourceFallsThrough(t *testing.T) {
	osAdmin := &claudeCodeSettingsSource{name: "MDM", settings: map[string]interface{}{"managedSourcesBehavior": "merge", "wslInheritsWindowsSettings": false}}
	file := &claudeCodeSettingsSource{name: "file", settings: map[string]interface{}{"allowManagedHooksOnly": true}}
	set := claudeCodeManagedSourceSet{osAdmin: osAdmin, file: file}
	if got := set.active(); got != file {
		t.Fatalf("active source = %v, want the file tier after a control-only OS-admin source", got.label())
	}
	osAdmin.settings["model"] = nil
	if got := set.active(); got != file {
		t.Fatalf("a null policy key selected the OS-admin source")
	}
	osAdmin.settings["model"] = "x"
	if got := set.active(); got != osAdmin {
		t.Fatalf("active source = %v, want the OS-admin source once it carries a policy key", got.label())
	}
}

// --- consolidated from claudecode_policy_osadmin_gap1801_test.go ---

// GAP-1801 (a), RV-W111D2: the Setup preflight admitted any HKLM Claude Code
// value with a hooks table (deferring it to enrolment, which has the hook
// executable), so a non-merging value whose hooks name no DefenseClaw hook
// passed the preflight and was refused only at enrolment, after Setup had
// changed the machine. A table that names no DefenseClaw hook cannot be
// DefenseClaw's matrix: the preflight refuses it at once, naming the fix. A
// table that names a DefenseClaw hook still defers to enrolment.
func TestGAP1801PreflightRefusesAHooksTableThatNamesNoDefenseClawHook(t *testing.T) {
	label := `HKLM\SOFTWARE\Policies\ClaudeCode\Settings`
	foreign := `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"C:\\Tools\\audit-hook.exe"}]}]}}`
	if err := ClaudeCodeOSAdminPolicyPreflight(foreign, label, "", ""); err == nil {
		t.Fatal("the preflight admitted a non-merging HKLM hooks table that names no DefenseClaw hook")
	}
	ours := `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"\"C:\\Program Files\\Cisco\\DefenseClaw\\bin\\defenseclaw-hook.exe\" claudecode"}]}]}}`
	if err := ClaudeCodeOSAdminPolicyPreflight(ours, label, "", ""); err != nil {
		t.Fatalf("a hooks table naming the DefenseClaw hook must defer to enrolment: %v", err)
	}
	if err := ClaudeCodeOSAdminPolicyPreflight(`{"managedSourcesBehavior":"merge","wslInheritsWindowsSettings":false}`, label, "", ""); err != nil {
		t.Fatalf("source-control keys only: %v", err)
	}
}

// --- consolidated from claudecode_policy_osadmin_gap2175_test.go ---

// GAP-2175 (CHK-ENTWIN-R): the GAP-1801 (a) preflight deferred an HKLM hooks
// table to enrolment only when its text named "defenseclaw". Enrolment
// matches the handler's command by file identity (pathidentity.Same) and its
// arguments with hook --connector claudecode [--enterprise-managed], so a
// matrix that names the installed hook by an alias (an 8.3 short path, a hard
// link) was admitted by 1.0.10 and refused by the preflight, which stopped an
// upgrade, ensure or repair of that computer. The preflight now also defers a
// table with a handler whose arguments are DefenseClaw's hook arguments; a
// table with neither still is refused at once.
func TestGAP2175PreflightDefersAMatrixThatNamesTheHookByAnAlias(t *testing.T) {
	label := `HKLM\SOFTWARE\Policies\ClaudeCode\Settings`
	handler := func(command, args string) string {
		return `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"` + command + `","args":[` + args + `]}]}]}}`
	}
	for name, value := range map[string]string{
		"8.3 short path, managed": handler(`C:\\PROGRA~1\\Cisco\\DEFENS~1\\bin\\DEFENS~1.EXE`, `"hook","--connector","claudecode","--enterprise-managed"`),
		"8.3 short path":          handler(`C:\\PROGRA~1\\Cisco\\DEFENS~1\\bin\\DEFENS~1.EXE`, `"hook","--connector","claudecode"`),
		"hard link elsewhere":     handler(`C:\\Tools\\hk.exe`, `"hook","--connector","claudecode","--enterprise-managed"`),
	} {
		if err := ClaudeCodeOSAdminPolicyPreflight(value, label, "", ""); err != nil {
			t.Errorf("%s: a matrix enrolment may admit was refused by the preflight: %v", name, err)
		}
	}
	for name, value := range map[string]string{
		"another connector": handler(`C:\\Tools\\hk.exe`, `"hook","--connector","codex"`),
		"an extra argument": handler(`C:\\Tools\\hk.exe`, `"hook","--connector","claudecode","--fail-open"`),
		"no arguments":      `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"C:\\Tools\\hk.exe hook --connector claudecode"}]}]}}`,
		"empty hooks table": `{"hooks":{"PreToolUse":[]}}`,
	} {
		if err := ClaudeCodeOSAdminPolicyPreflight(value, label, "", ""); err == nil {
			t.Errorf("%s: a non-merging hooks table enrolment can never admit passed the preflight", name)
		}
	}
}

// --- consolidated from codex_machine_requirements_gap1737_test.go ---

// GAP-1737 (#898): the Windows Codex machine requirements writer keeps the
// administrator's requirements.toml as written: comments, key order,
// spelling and the administrator's own hook groups survive install, a repair
// and removal, on the Secure Client and the standalone profile. Before the
// fix every write re-marshalled the whole document and dropped every comment.
func TestGAP1737CodexRequirementsKeepAdministratorText(t *testing.T) {
	admin := strings.Join([]string{
		"# Contoso Codex policy, owned by IT (ticket 4711).",
		"# Do not edit by hand.",
		`approval_policy_floor = "on-request"   # floor for every user`,
		"",
		"[features]",
		"# keep web search off",
		"web_search = false",
		"",
		"[sandbox_workspace_write]",
		"# network stays off",
		"network_access = false",
		"",
		"[hooks]",
		"# IT audit hook",
		"[[hooks.PreToolUse]]",
		`matcher = "Bash"`,
		"# the IT logger",
		"[[hooks.PreToolUse.hooks]]",
		`type = "command"`,
		`command = 'C:\IT\audit.exe'`,
		"timeout = 5",
		"",
	}, "\n")
	adminLines := []string{}
	for _, line := range strings.Split(admin, "\n") {
		if strings.TrimSpace(line) != "" {
			adminLines = append(adminLines, line)
		}
	}
	for name, opts := range map[string]WindowsCodexMachineRequirementsOptions{
		"secure client": testWindowsCodexMachineOptions(),
		"standalone":    standaloneWindowsCodexMachineOptions(),
	} {
		for _, newline := range []string{"\n", "\r\n"} {
			raw := []byte(strings.ReplaceAll(admin, "\n", newline))
			installed, changed, err := reconcileWindowsCodexRequirements(raw, opts, false)
			if err != nil || !changed {
				t.Fatalf("%s: install changed=%v err=%v", name, changed, err)
			}
			for _, line := range adminLines {
				if !strings.Contains(string(installed), line+newline) {
					t.Fatalf("%s: install lost the administrator line %q:\n%s", name, line, installed)
				}
			}
			if err := verifyWindowsCodexRequirementsBytes(installed, opts); err != nil {
				t.Fatalf("%s: installed file does not verify: %v\n%s", name, err, installed)
			}
			if newline == "\r\n" && strings.Count(string(installed), "\n") != strings.Count(string(installed), "\r\n") {
				t.Fatalf("%s: install mixed line endings into a CRLF file:\n%q", name, installed)
			}
			repaired, changed, err := reconcileWindowsCodexRequirements(installed, opts, true)
			if err != nil || changed || string(repaired) != string(installed) {
				t.Fatalf("%s: a repair of an intact file rewrote it (changed=%v err=%v):\n%s", name, changed, err, repaired)
			}
			removed, _, err := removeWindowsCodexRequirementsOwnedChanges(installed, raw, opts)
			if err != nil {
				t.Fatalf("%s: removal: %v", name, err)
			}
			for _, line := range adminLines {
				if !strings.Contains(string(removed), line+newline) {
					t.Fatalf("%s: removal lost the administrator line %q:\n%s", name, line, removed)
				}
			}
			if strings.Contains(string(removed), "defenseclaw-hook") {
				t.Fatalf("%s: removal left a DefenseClaw hook group:\n%s", name, removed)
			}
			stripped, ok, err := stripWindowsCodexLayout(installed, opts.HookBinary, opts.ManagedDir)
			if err != nil || !ok {
				t.Fatalf("%s: strip ok=%v err=%v", name, ok, err)
			}
			for _, line := range adminLines {
				if !strings.Contains(string(stripped), line+newline) {
					t.Fatalf("%s: strip lost the administrator line %q:\n%s", name, line, stripped)
				}
			}
		}
	}
}

// --- consolidated from codex_machine_requirements_gap1832_test.go ---

// GAP-1832: the test for DefenseClaw content in a requirements.toml found
// without the machine policy lock is broad under hooks (every command form a
// release renders, any spelling of -EncodedCommand) and leaves the
// administrator's text and policy outside hooks alone.
func TestGAP1832RequirementsMayHoldDefenseClaw(t *testing.T) {
	opts := standaloneWindowsCodexMachineOptions()
	rendered, changed, err := reconcileWindowsCodexRequirements([]byte("# IT\n"), opts, false)
	if err != nil || !changed {
		t.Fatalf("render: changed=%v err=%v", changed, err)
	}
	stopHook := func(command string) string {
		return "[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = \"command\"\ncommand = '" + command + "'\n"
	}
	encoded := powershellEncodedCommand("& 'E:\\x\\DefenseClaw\\run.cmd'")
	for name, tc := range map[string]struct {
		raw  string
		want bool
	}{
		"comments":                 {"# IT policy\n# keep\n", false},
		"empty":                    {"", false},
		"isolation keys":           {"allow_managed_hooks_only = true\n[features]\nhooks = true\n", false},
		"admin hook":               {stopHook(`C:\IT\audit.exe`), false},
		"admin policy names it":    {"[rules]\ndeny = ['defenseclaw uninstall']\n[defenseclaw]\nx = 1\n", false},
		"non-ASCII before -enc":    {stopHook("\u023a-EncodedCommand \u023a\u0130 x"), false},
		"rendered standalone":      {string(rendered), true},
		"managed dir":              {"[hooks]\nwindows_managed_dir = 'C:\\x'\n", true},
		"hooks state":              {"[hooks]\nstate = 'x'\n", true},
		"image name":               {stopHook(`D:\a\DEFENSECLAW-HOOK.EXE --diag`), true},
		"encoded command":          {stopHook("powershell -EncodedCommand " + encoded), true},
		"abbreviated encoded":      {stopHook("pwsh -enc \"" + encoded + "\""), true},
		"non-ASCII then encoded":   {stopHook("\u023a\u0130 -EncodedCommand " + encoded), true},
		"unbound render":           {stopHook(windowsCodexManagedHookCommand(`C:\P\X\bin\defenseclaw-hook.exe`)), true},
		"call-operator render":     {stopHook(legacyCallOperatorWindowsCodexManagedHookCommand(`C:\P\X\bin\defenseclaw-hook.exe`)), true},
		"bridge render":            {stopHook(bridgeWindowsCodexBoundManagedHookCommand(`C:\P\X\bin\defenseclaw-hook.exe`, "Stop", opts.HookContractID)), true},
		"key names it under hooks": {"[hooks.defenseclaw]\nx = 1\n", true},
		"unparseable":              {"[hooks\n", true},
	} {
		if strings.Contains(tc.raw, "\x00") {
			t.Fatalf("%s: bad fixture", name)
		}
		if got := windowsCodexRequirementsMayHoldDefenseClaw([]byte(tc.raw)); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

// --- consolidated from codex_toml_eof_comment_gap1242_test.go ---

// p0 GAP-1242: a comment the user appends at the very end of config.toml,
// right after a table DefenseClaw renders again ([otel], [hooks]) or removes,
// survives setup, a repeated setup and teardown.
func TestCodexOwnedEditKeepsACommentAtTheEndOfTheFile(t *testing.T) {
	const comment = "# added by user after setup\r\n"
	before := []byte("\xef\xbb\xbfmodel = \"gpt-5\"\r\n[hooks]\r\n[[hooks.Stop]]\r\nmatcher = '*'\r\n" +
		"[otel]\r\nenvironment = \"old\"\r\n" + comment)
	for name, desired := range map[string]map[string]interface{}{
		"setup": {
			"hooks": map[string]interface{}{"Stop": []string{"owned"}},
			"otel":  map[string]interface{}{"environment": "dev"},
		},
		"teardown": {},
	} {
		after, err := editCodexOwnedTOML(before, desired)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.HasPrefix(after, []byte{0xef, 0xbb, 0xbf}) || bytes.Contains(after, []byte("matcher = '*'")) {
			t.Fatalf("%s: BOM lost or the old product hook kept:\n%q", name, after)
		}
		// The next setup keeps the now-current [otel] bytes and renders
		// [hooks] after them; from then on the file no longer changes.
		second, err := editCodexOwnedTOML(after, desired)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		third, err := editCodexOwnedTOML(second, desired)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, edited := range [][]byte{after, second} {
			if bytes.Count(edited, []byte(comment)) != 1 {
				t.Fatalf("%s: the end-of-file comment was not kept exactly once:\n%q", name, edited)
			}
		}
		if !bytes.Equal(third, second) {
			t.Fatalf("%s: a repeated edit changed the file:\nsecond %q\nthird  %q", name, second, third)
		}
		var decoded map[string]interface{}
		if err := parseCodexTOML(after, &decoded); err != nil {
			t.Fatalf("%s: edited Codex TOML is invalid: %v", name, err)
		}
	}
}

// --- consolidated from codex_toml_line_endings_gap1993_test.go ---

// GAP-1993: an operator [otel] table saved with LF endings in a CRLF
// config.toml came back with CRLF endings after an upgrade, because the
// editor converted the whole file to one ending. Every kept line keeps its
// own ending; only the lines DefenseClaw renders take the file's ending.
func TestCodexOwnedEditKeepsEachKeptLinesOwnEnding(t *testing.T) {
	operator := "[otel]\nenvironment = \"windows\"\nlog_user_prompt = true\n" +
		"[otel.exporter.otlp-http]\nendpoint = \"https://collector.example.invalid/v1/logs\"\nprotocol = \"binary\"\n"
	before := []byte("model = \"gpt-5\"\r\napproval_policy = \"on-request\"\r\n" + operator + "[profiles.review]\r\nmodel = \"gpt-5.1\"\r\n")
	var current map[string]interface{}
	if err := parseCodexTOML(before, &current); err != nil {
		t.Fatal(err)
	}
	desired := map[string]interface{}{
		"notify": []string{"bash", "/tmp/notify-bridge.sh"},
		"hooks":  map[string]interface{}{"Stop": []string{"owned"}},
		"otel":   current["otel"],
	}
	after, err := editCodexOwnedTOML(before, desired)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(after, []byte(operator)) {
		t.Fatalf("the operator LF [otel] table changed:\n%q", after)
	}
	for _, line := range []string{"model = \"gpt-5\"\r\n", "approval_policy = \"on-request\"\r\n", "[profiles.review]\r\n"} {
		if !bytes.Contains(after, []byte(line)) {
			t.Fatalf("a CRLF user line lost its ending: %q in %q", line, after)
		}
	}
	rest := strings.Replace(string(after), operator, "", 1)
	if strings.Count(rest, "\n") != strings.Count(rest, "\r\n") {
		t.Fatalf("a rendered line does not use the file's CRLF ending: %q", rest)
	}
	var decoded map[string]interface{}
	if err := parseCodexTOML(after, &decoded); err != nil {
		t.Fatalf("edited Codex TOML is invalid: %v", err)
	}
	if decoded["notify"] == nil || decoded["hooks"] == nil {
		t.Fatalf("owned tables missing: %#v", decoded)
	}
}

// The features.hooks repair keeps each kept line's own ending too.
func TestRemoveCodexManagedHookFeatureKeepsEachKeptLinesOwnEnding(t *testing.T) {
	before := []byte("model = \"gpt-5\"\r\n[features]\r\nhooks = false\r\n[otel]\nenvironment = \"windows\"\n")
	after, err := RemoveCodexManagedHookFeature(before)
	if err != nil {
		t.Fatal(err)
	}
	want := "model = \"gpt-5\"\r\n[features]\r\n[otel]\nenvironment = \"windows\"\n"
	if string(after) != want {
		t.Fatalf("after = %q, want %q", after, want)
	}
}

// --- consolidated from codex_toml_trailing_comment_gap0032_test.go ---

// GAP-0032 (rel-1-0-5): comments and blank lines at the end of a section
// DefenseClaw re-renders ([hooks], or a replaced [otel]) belong to the table
// after it, so an operator comment above their own table survives setup and
// upgrade instead of leaving with the product's hooks.
func TestCodexOwnedEditKeepsACommentBetweenHooksAndTheNextTable(t *testing.T) {
	operator := "# operator otel\n[otel]\nenvironment = \"op-env\"\n" +
		"[otel.exporter.otlp-http]\nendpoint = \"https://collector.example.invalid/v1/logs\"\n"
	before := []byte("model = \"gpt-5\"\r\n[hooks]\r\n[[hooks.Stop]]\r\nmatcher = '*'\r\n\r\n" +
		operator + "[profiles.review] # kept\r\nmodel = \"gpt-5.1\"\r\n")
	var current map[string]interface{}
	if err := parseCodexTOML(before, &current); err != nil {
		t.Fatal(err)
	}
	desired := map[string]interface{}{
		"hooks": map[string]interface{}{"Stop": []string{"owned"}},
		"otel":  current["otel"],
	}
	after, err := editCodexOwnedTOML(before, desired)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(after, []byte("\r\n"+operator)) {
		t.Fatalf("the operator comment above [otel] (or its blank line) was dropped:\n%q", after)
	}
	if bytes.Contains(after, []byte("matcher = '*'")) {
		t.Fatalf("the old product hook entry was kept:\n%q", after)
	}
	again, err := editCodexOwnedTOML(after, desired)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, after) {
		t.Fatalf("a second edit changed the file:\nfirst  %q\nsecond %q", after, again)
	}
	var decoded map[string]interface{}
	if err := parseCodexTOML(after, &decoded); err != nil {
		t.Fatalf("edited Codex TOML is invalid: %v", err)
	}
	if decoded["hooks"] == nil || decoded["profiles"] == nil {
		t.Fatalf("tables missing: %#v", decoded)
	}
}

// A comment-only tail of the product hooks at the end of the file is still
// the product's own section end: nothing grows on repeated setups.
func TestCodexOwnedEditOfHooksAtTheEndIsStable(t *testing.T) {
	before := []byte("model = \"gpt-5\"\n\n[hooks]\n[[hooks.Stop]]\nmatcher = '*'\n\n")
	desired := map[string]interface{}{"hooks": map[string]interface{}{"Stop": []string{"owned"}}}
	first, err := editCodexOwnedTOML(before, desired)
	if err != nil {
		t.Fatal(err)
	}
	second, err := editCodexOwnedTOML(first, desired)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("repeated edit not stable:\nfirst  %q\nsecond %q", first, second)
	}
}

// --- consolidated from gap2148_hooks_dir_dotdot_test.go ---

// GAP-2148: Setup's POSIX hooks-dir claim and the doctor's read of it treated
// a command that leaves the hooks dir through .. as DefenseClaw's. The
// Windows half was fixed by GAP-2116; the POSIX legs now resolve . and ..
// the same way.
func TestGAP2148POSIXHooksDirClaimResolvesDotDot(t *testing.T) {
	for _, dir := range []string{"/home/u/.defenseclaw/hooks", "/home/dc user/.defenseclaw/hooks"} {
		current := dir + "/claude-code-hook.sh"
		for _, row := range []struct {
			command string
			owned   bool
		}{
			{dir + "/claude-code-hook.sh", true},
			{dir + "/./claude-code-hook.sh --event PreToolUse", true},
			{dir + "/sub/../claude-code-hook.sh", true},
			{dir + "/../../bin/x", false},
			{dir + "/../../bin/x --event PreToolUse", false},
			{dir + "/../hooks-other/claude-code-hook.sh", false},
			{dir + "/sub/../../x", false},
			// The whole path is resolved, not the text after dir: a doubled
			// separator roots that text, where Clean drops a leading ..
			// (CHK-RF-ENTWIN), and a way back into the hooks dir still names
			// DefenseClaw's file.
			{dir + "//../../bin/x", false},
			{dir + "///../x", false},
			{dir + "//../../bin/x --event PreToolUse", false},
			{dir + "/../hooks/claude-code-hook.sh", true},
			{dir + "/../hooks/claude-code-hook.sh --event PreToolUse", true},
		} {
			hook := map[string]interface{}{"type": "command", "command": row.command}
			if got := isOwnedHookHandler(hook, dir); got != row.owned {
				t.Errorf("Setup claim of %q in %q = %v, want %v", row.command, dir, got, row.owned)
			}
			word, first, ok := posixHookCommandSplit(row.command)
			if dir != "/home/u/.defenseclaw/hooks" || !ok {
				continue // the doctor splits an unquoted word at the blank
			}
			if first == "" {
				first = " --event PreToolUse"
			}
			if got := editedHookEntryClaimed("claudecode", row.command, current, word, first, "", false, false); got != row.owned {
				t.Errorf("doctor claim of %q = %v, want %v", row.command, got, row.owned)
			}
		}
	}
}

// --- consolidated from gap2234_copilot_posix_copy_test.go ---

// GAP-2234: the doctor reports a Copilot bound-event entry that runs a copy
// of copilot-hook.sh named by a POSIX path in another folder, on every OS.
// On Windows, Setup's repair read that word with filepath.IsAbs (false for
// /dir/x there), so it kept the entry and refused the event; on Linux and
// macOS it removes it. Setup now reads the word as the doctor does.
func TestGAP2234CopilotSetupRemovesAPOSIXPathCopyOnEveryOS(t *testing.T) {
	const copy = "'/nonexistent-lane/copilot-hook.sh' --event 'preToolUse'"
	root := t.TempDir()
	hookScript := filepath.Join(root, ".defenseclaw", "hooks", copilotHookScriptName)
	if !copilotBoundEventOwnsCommand("bash", copy, hookScript) {
		t.Fatalf("Setup does not claim the POSIX-path copy %s", copy)
	}
	for _, command := range []string{
		"'/nonexistent-lane/other-hook.sh' --event 'preToolUse'",
		"'nonexistent-lane/copilot-hook.sh' --event 'preToolUse'",
		"'/nonexistent-lane/../copilot-hook.sh' --event 'preToolUse'",
		"'//host/share/copilot-hook.sh' --event 'preToolUse'",
		"'/nonexistent-lane/copilot-hook.sh' --event 'preToolUse' --debug",
	} {
		if copilotBoundEventOwnsCommand("bash", command, hookScript) {
			t.Errorf("Setup claims %s", command)
		}
	}

	path := filepath.Join(root, "agent", "defenseclaw.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	document, err := json.Marshal(map[string]interface{}{
		"version": 1,
		"hooks": map[string]interface{}{
			"preToolUse": []interface{}{map[string]interface{}{"type": "command", "bash": copy}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, document, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := patchCopilotHooks(path, hookScript); err != nil {
		t.Fatalf("Setup refused the event: %v", err)
	}
	after, err := readJSONObject(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range hookCommandStrings(after) {
		if strings.Contains(command, "/nonexistent-lane/") {
			t.Fatalf("Setup kept the copy the doctor reports: %s", command)
		}
	}
}

// --- consolidated from hook_copy_windows_gap1980_test.go ---

// GAP-1980: on a Windows host Copilot's Setup registers the PowerShell
// adapter, and copilotBoundEventOwnsCommand then read only the powershell and
// command keys, so a bash-key copy of copilot-hook.sh named by a Windows path
// was kept and the event refused. The doctor reports that copy, so Setup now
// claims it under the adapter too.
func TestGAP1980CopilotAdapterClaimsABashKeyCopy(t *testing.T) {
	const binding = " --event preToolUse"
	adapter := `& 'C:\Users\fx1980me\.defenseclaw\hooks\copilot-hook.ps1'`
	if !isCopilotPowerShellAdapterCommand(adapter) {
		t.Fatalf("fixture: %q is not the PowerShell adapter", adapter)
	}
	claimed := gap1923Claimed(t, "copilot-hook.sh", binding)
	for _, name := range gap1923Names(claimed) {
		if !copilotBoundEventOwnsCommand("bash", claimed[name], adapter) {
			t.Errorf("%s: the adapter repair kept the bash-key copy %q", name, claimed[name])
		}
	}
	kept := gap1923Kept("copilot-hook.sh", binding)
	for _, name := range gap1923Names(kept) {
		if copilotBoundEventOwnsCommand("bash", kept[name], adapter) {
			t.Errorf("%s: the adapter repair claimed the user's bash command %q", name, kept[name])
		}
	}
	// The other keys keep the adapter's own rules.
	if copilotBoundEventOwnsCommand("powershell", claimed["drive, forward slashes"], adapter) {
		t.Error("a copilot-hook.sh copy under the powershell key is not the adapter's")
	}
}

// GAP-1981: on a Windows host the hooks dir is a backslash path, so Setup's
// hooks-dir claim (GAP-1957) never matched a handler named by a drive path in
// it. The doctor reported "2 DefenseClaw handlers", Setup kept the second and
// failed its final check. The claim and the doctor's Windows leg now read the
// path as Windows does.
func TestGAP1981ClaudeCodeHooksDirClaimReadsAWindowsPath(t *testing.T) {
	dataDir := `C:\Users\fx1981me\.defenseclaw`
	if runtime.GOOS == "windows" {
		dataDir = filepath.Join(testenv.PrivateTempDir(t), "fx1981me", ".defenseclaw")
	}
	hooksDir := filepath.Join(dataDir, "hooks")
	if runtime.GOOS != "windows" {
		hooksDir = dataDir + `\hooks`
	}
	forward := strings.ReplaceAll(hooksDir, `\`, "/")
	claimed := map[string]string{
		"forward slashes": forward + "/claude-code-hook.old.sh --event PreToolUse",
		"backslashes":     hooksDir + `\claude-code-hook.sh.bak --event PreToolUse`,
		"other case":      strings.ToUpper(forward) + "/CLAUDE-CODE-HOOK.OLD.SH --event PreToolUse",
		"single-quoted":   "'" + hooksDir + `\claude-code-hook.old.sh' --event PreToolUse`,
	}
	kept := map[string]string{
		"sibling dir":     forward + "-old/claude-code-hook.old.sh --event PreToolUse",
		"dir name prefix": forward + "X/claude-code-hook.old.sh --event PreToolUse",
		"user hook":       `C:/Users/fx1981me/bin/review.sh --event PreToolUse`,
	}
	for _, name := range gap1923Names(claimed) {
		handler := map[string]interface{}{"type": "command", "command": claimed[name]}
		if !isOwnedHookHandler(handler, hooksDir) {
			t.Errorf("%s: Setup kept the handler %q in its own hooks dir", name, claimed[name])
		}
		remaining, err := removeOwnedClaudeCodeHooks([]interface{}{
			map[string]interface{}{"matcher": "*", "hooks": []interface{}{handler}},
		}, hooksDir, nil)
		if err != nil || len(remaining) != 0 {
			t.Errorf("%s: Claude Code's removal kept %q: %v %v", name, claimed[name], remaining, err)
		}
	}
	for _, name := range gap1923Names(kept) {
		if isOwnedHookHandler(map[string]interface{}{"type": "command", "command": kept[name]}, hooksDir) {
			t.Errorf("%s: Setup claimed %q outside its hooks dir", name, kept[name])
		}
	}
	// The doctor reports the forward-slash form, which Setup now removes.
	document := map[string]interface{}{"hooks": map[string]interface{}{"PreToolUse": []interface{}{
		map[string]interface{}{"matcher": "*", "hooks": []interface{}{
			map[string]interface{}{"type": "command", "command": claimed["forward slashes"]},
		}},
	}}}
	if reported, ok := hookDocumentEditedEntry(document, "claudecode", dataDir, "claude-code-hook.sh"); !ok || reported != claimed["forward slashes"] {
		t.Errorf("the doctor reported %q (%v), want the handler Setup removes %q", reported, ok, claimed["forward slashes"])
	}
}

// --- consolidated from hook_windows_dir_claim_gap2116_test.go ---

// GAP-2116: Setup's Windows hooks-dir claim (GAP-1981) compared paths with
// their volume dropped and their . and .. segments unresolved, so a user's
// hook in the same folder on another drive or share, or one that leaves the
// hooks dir through .., was removed or replaced. 1.0.10 kept it. The claim
// and the doctor's Windows leg now compare the resolved, volume-qualified
// paths. DefenseClaw's own hooks dir, in any case, with either separator, a
// doubled separator, a . or .. that stays inside, or under \\?\, is still
// claimed.
func TestGAP2116WindowsHooksDirClaimKeepsOtherVolumesAndDotDot(t *testing.T) {
	dataDir := `C:\Users\fx2116me\.defenseclaw`
	if runtime.GOOS == "windows" {
		dataDir = filepath.Join(testenv.PrivateTempDir(t), "fx2116me", ".defenseclaw")
	}
	if !isWindowsDriveAbsolutePath(dataDir) {
		t.Fatalf("fixture: %q is not a drive path", dataDir)
	}
	hooksDir := dataDir + `\hooks`
	if runtime.GOOS == "windows" {
		hooksDir = filepath.Join(dataDir, "hooks")
	}
	drive, rest := hooksDir[:1], hooksDir[2:] // rest starts with \
	otherDrive := "D"
	if strings.EqualFold(drive, "D") {
		otherDrive = "E"
	}
	forward := strings.ReplaceAll(hooksDir, `\`, "/")
	const script = `\claude-code-hook.old.sh --event PreToolUse`
	kept := map[string]string{
		"other drive":                              otherDrive + ":" + rest + `\review.cmd`,
		"other drive, DefenseClaw name":            otherDrive + ":" + rest + script,
		"UNC share":                                `\\fx2116srv\share` + rest + `\review.cmd`,
		"UNC share, DefenseClaw name":              `\\fx2116srv\share` + rest + script,
		"verbatim UNC share":                       `\\?\UNC\fx2116srv\share` + rest + `\review.cmd`,
		"admin share of the same drive":            `\\localhost\` + drive + "$" + rest + `\review.cmd`,
		"dot-dot out":                              hooksDir + `\..\..\bin\review.exe`,
		"dot-dot out, forward":                     forward + `/../../bin/review.exe`,
		"dot-dot out, mixed case":                  strings.ToUpper(hooksDir) + `/..\..\BIN\Review.exe`,
		"dot-dot out to a DefenseClaw-shaped copy": hooksDir + `\..\..\x\.defenseclaw\hooks` + script,
		"dot-dot out, quoted":                      `"` + hooksDir + `\..\..\bin\review.exe" --flag`,
		"dot-dot with a trailing space":            `'` + hooksDir + `\.. \..\bin\review.exe'`,
		"dot-dot under verbatim":                   `\\?\` + hooksDir + `\..\..\bin\review.exe`,
		"trailing dot on the dir":                  hooksDir + `.\review.cmd`,
		"sibling dir":                              hooksDir + `2\review.exe`,
		"the dir itself":                           hooksDir,
	}
	claimed := map[string]string{
		"backslashes":               hooksDir + script,
		"forward slashes":           forward + `/claude-code-hook.old.sh --event PreToolUse`,
		"mixed separators":          forward + `\claude-code-hook.old.sh --event PreToolUse`,
		"other case":                strings.ToUpper(hooksDir) + `\CLAUDE-CODE-HOOK.OLD.SH --event PreToolUse`,
		"lower-case drive letter":   strings.ToLower(drive) + ":" + rest + script,
		"doubled separator":         hooksDir + `\` + script,
		"dot inside":                hooksDir + `\.` + script,
		"dot-dot that stays inside": hooksDir + `\sub\..` + script,
		"verbatim":                  `\\?\` + hooksDir + script,
		"device":                    `\\.\` + hooksDir + script,
		"double-quoted":             `"` + hooksDir + `\claude-code-hook.old.sh" --event PreToolUse`,
		"single-quoted, other case": `'` + strings.ToUpper(forward) + `/claude-code-hook.old.sh' --event PreToolUse`,
	}
	// A UNC path is opened by the marker check on a Windows host (a network
	// lookup), so there the claim itself is read for it; elsewhere, and for
	// every other case, Setup's whole removal pass runs.
	network := func(command string) bool {
		return runtime.GOOS == "windows" && (strings.Contains(command, `\\fx2116srv`) || strings.Contains(command, `\\localhost`))
	}
	for _, name := range gap1923Names(kept) {
		command := kept[name]
		if hookCommandInWindowsDir(command, hooksDir) {
			t.Errorf("%s: the hooks-dir claim took %q outside %s", name, command, hooksDir)
		}
		if network(command) {
			continue
		}
		handler := map[string]interface{}{"type": "command", "command": command}
		if isOwnedHookHandler(handler, hooksDir) {
			t.Errorf("%s: Setup claimed the user's handler %q (1.0.10 kept it)", name, command)
		}
		remaining, err := removeOwnedClaudeCodeHooks([]interface{}{
			map[string]interface{}{"matcher": "*", "hooks": []interface{}{handler}},
		}, hooksDir, nil)
		if err != nil || len(remaining) != 1 {
			t.Errorf("%s: Claude Code's removal took %q: %v %v", name, command, remaining, err)
		}
	}
	for _, name := range gap1923Names(claimed) {
		command := claimed[name]
		if !hookCommandInWindowsDir(command, hooksDir) {
			t.Errorf("%s: the hooks-dir claim missed %q in %s", name, command, hooksDir)
		}
		handler := map[string]interface{}{"type": "command", "command": command}
		if !isOwnedHookHandler(handler, hooksDir) {
			t.Errorf("%s: Setup kept the handler %q in its own hooks dir", name, command)
		}
		remaining, err := removeOwnedClaudeCodeHooks([]interface{}{
			map[string]interface{}{"matcher": "*", "hooks": []interface{}{handler}},
		}, hooksDir, nil)
		if err != nil || len(remaining) != 0 {
			t.Errorf("%s: Claude Code's removal kept %q: %v %v", name, command, remaining, err)
		}
	}

	// The doctor's Windows leg reports a DefenseClaw-shaped copy exactly when
	// Setup's claim removes it: the copies on another volume or outside the
	// hooks dir are not reported, the ones inside are.
	for _, name := range []string{"other drive, DefenseClaw name", "UNC share, DefenseClaw name", "dot-dot out to a DefenseClaw-shaped copy"} {
		if reported, ok := gap2116DoctorReport(kept[name], dataDir); ok {
			t.Errorf("%s: the doctor reported %q, which Setup keeps", name, reported)
		}
	}
	for _, name := range []string{"backslashes", "forward slashes", "other case", "verbatim"} {
		if reported, ok := gap2116DoctorReport(claimed[name], dataDir); !ok || reported != claimed[name] {
			t.Errorf("%s: the doctor reported %q (%v), want the handler Setup removes %q", name, reported, ok, claimed[name])
		}
	}
}

// The claim on a share: the hooks dir of a data dir on a UNC path claims only
// that share's paths, the \\?\UNC\ form included.
func TestGAP2116WindowsHooksDirClaimOnAShare(t *testing.T) {
	hooksDir := `\\fx2116srv\home\fx2116me\.defenseclaw\hooks`
	for command, want := range map[string]bool{
		hooksDir + `\claude-code-hook.old.sh`:                     true,
		`\\FX2116SRV\HOME/fx2116me/.DefenseClaw/hooks/x.sh`:       true,
		`\\?\UNC\fx2116srv\home\fx2116me\.defenseclaw\hooks\x.sh`: true,
		`\\fx2116srv\other\fx2116me\.defenseclaw\hooks\x.sh`:      false,
		`\\fx2116srv2\home\fx2116me\.defenseclaw\hooks\x.sh`:      false,
		`C:\fx2116me\.defenseclaw\hooks\x.sh`:                     false,
		`\fx2116me\.defenseclaw\hooks\x.sh`:                       false,
		hooksDir + `\..\..\x.sh`:                                  false,
	} {
		if got := hookCommandInWindowsDir(command, hooksDir); got != want {
			t.Errorf("hookCommandInWindowsDir(%q, %q) = %v, want %v", command, hooksDir, got, want)
		}
	}
}

func gap2116DoctorReport(command, dataDir string) (string, bool) {
	document := map[string]interface{}{"hooks": map[string]interface{}{"PreToolUse": []interface{}{
		map[string]interface{}{"matcher": "*", "hooks": []interface{}{
			map[string]interface{}{"type": "command", "command": command},
		}},
	}}}
	return hookDocumentEditedEntry(document, "claudecode", dataDir, "claude-code-hook.sh")
}

// windowsResolvedPath; cli/tests/test_hook_integrity.py checks the Python
// mirror (_windows_resolved_path) on the same table.
func TestGAP2116WindowsResolvedPath(t *testing.T) {
	for _, tc := range []struct {
		name, volume, path string
		ok                 bool
	}{
		{`C:\a\hooks`, "c:", "/a/hooks", true},
		{`c:/A/./b/../Hooks/`, "c:", "/a/hooks", true},
		{`C://a//b`, "c:", "/a/b", true},
		{`\\Srv\Share\a\..\b`, "//srv/share", "/b", true},
		{`\\?\UNC\srv\share\a`, "//srv/share", "/a", true},
		{`\\?\C:\a\b`, "c:", "/a/b", true},
		{`\\.\C:\a\b`, "c:", "/a/b", true},
		{`\\?\C:\a\..\b`, "", "", false},
		{`\\?\C:\a\\b`, "", "", false},
		{`C:\a\.. \b`, "", "", false},
		{`C:\a\hooks.\b`, "", "", false},
		{`C:a\b`, "", "", false},
		{`\a\b`, "", "", false},
	} {
		volume, path, ok := windowsResolvedPath(tc.name)
		if volume != tc.volume || path != tc.path || ok != tc.ok {
			t.Errorf("windowsResolvedPath(%q) = %q, %q, %v, want %q, %q, %v", tc.name, volume, path, ok, tc.volume, tc.path, tc.ok)
		}
	}
}

// --- consolidated from orphaned_hooks_codex_gap1714_test.go ---

// GAP-1714: the rollback prune (connector prune-orphans) found a Windows
// Codex config.toml only by the plain `hook --connector codex` launcher
// command, but per-user Codex registers each event with its own exact form
// (the cmd.exe direct start, or the PowerShell -EncodedCommand guarded or
// answering bridge), so after a rollback to a release whose data folder never
// set Codex up the prune reported nothing and the 11 Codex hook tables stayed,
// running a launcher the later uninstall deleted. The prune now takes every
// exact per-user command this release renders or owns (the ones teardown
// removes). Fails on f36b28f9db: no file was reported.
func TestGAP1714OrphanedCodexWindowsPerEventFormsAreFound(t *testing.T) {
	home := testenv.PrivateTempDir(t)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CODEX_HOME", filepath.Join(home, ".codex"))
	contracts := builtinHookContracts["codex"]
	if len(contracts) == 0 {
		t.Fatal("no built-in Codex hook contract")
	}
	contract := contracts[len(contracts)-1]
	var body strings.Builder
	for _, event := range contract.Events {
		command := windowsCodexHookCommandForEvent(event, contract.ContractID)
		if strings.Contains(command, "'") || strings.Contains(command, "\n") {
			t.Fatalf("fixture: command for %s cannot be a TOML literal string: %q", event, command)
		}
		if hookCommandMatches(command, nativeHookFlag+"codex") {
			t.Fatalf("fixture: %s renders the plain launcher command; this test checks nothing", event)
		}
		label := codexHookEventKeyLabel(event)
		body.WriteString("[[hooks." + label + "]]\n[[hooks." + label + ".hooks]]\ntype = \"command\"\ncommand = '" + command + "'\n\n")
	}
	path := codexConfigPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := SetupOpts{DataDir: filepath.Join(home, ".defenseclaw")}
	conn := NewCodexConnector()
	if !slices.Contains(HookConfigPathsForConnector(conn, opts), path) {
		t.Fatalf("fixture: %s is not a Codex hook config path (%v)", path, HookConfigPathsForConnector(conn, opts))
	}

	found, err := orphanedHookConfigPathsFor("windows", conn, opts)
	if err != nil {
		t.Fatalf("orphanedHookConfigPathsFor: %v", err)
	}
	if !slices.Contains(found, path) {
		t.Fatalf("GAP-1714: the Windows Codex per-event hooks in %s were not reported as orphans (found %v)", path, found)
	}

	// An operator's own Codex hook alone is never reported.
	operator := "[[hooks.PreToolUse]]\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = 'C:\\Tools\\audit.exe --event pre'\n"
	if err := os.WriteFile(path, []byte(operator), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err = orphanedHookConfigPathsFor("windows", conn, opts)
	if err != nil || slices.Contains(found, path) {
		t.Fatalf("operator-only Codex config: found %v, err %v; want it left alone", found, err)
	}
}

// --- consolidated from orphaned_hooks_codex_nearmiss_gap1759_test.go ---

// GAP-1759 (3), RV-W111G: the GAP-1714 prune match takes the exact per-event
// Codex commands this release renders or owns. Its negative side had only an
// unrelated operator hook; these are near misses of the DefenseClaw forms (an
// extra argument after a rendered per-event command, the launcher form from
// another binary path, the launcher form with an extra argument) that
// prune-orphans must not report, because none of them is a command
// DefenseClaw wrote.
func TestGAP1759OrphanedCodexNearMissCommandsAreNotReported(t *testing.T) {
	home := testenv.PrivateTempDir(t)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CODEX_HOME", filepath.Join(home, ".codex"))
	contracts := builtinHookContracts["codex"]
	if len(contracts) == 0 {
		t.Fatal("no built-in Codex hook contract")
	}
	contract := contracts[len(contracts)-1]
	event := contract.Events[0]
	rendered := windowsCodexHookCommandForEvent(event, contract.ContractID)
	label := codexHookEventKeyLabel(event)
	path := codexConfigPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	opts := SetupOpts{DataDir: filepath.Join(home, ".defenseclaw")}
	conn := NewCodexConnector()
	write := func(command string) {
		t.Helper()
		if strings.Contains(command, "'") || strings.Contains(command, "\n") {
			t.Fatalf("fixture: %q cannot be a TOML literal string", command)
		}
		body := "[[hooks." + label + "]]\n[[hooks." + label + ".hooks]]\ntype = \"command\"\ncommand = '" + command + "'\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The exact rendered command is reported (the GAP-1714 positive side),
	// so the near misses below are judged by the same matcher.
	write(rendered)
	if found, err := orphanedHookConfigPathsFor("windows", conn, opts); err != nil || !slices.Contains(found, path) {
		t.Fatalf("fixture: the rendered per-event command is not reported: found %v, err %v", found, err)
	}
	for name, command := range map[string]string{
		"rendered command with an extra argument": rendered + " -Verbose",
		"launcher from another binary path":       `C:\Tools\defenseclaw\defenseclaw.exe hook --connector codex`,
		"launcher with an extra argument":         `C:\Tools\defenseclaw\defenseclaw.exe hook --connector codex --event pre`,
	} {
		write(command)
		found, err := orphanedHookConfigPathsFor("windows", conn, opts)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if slices.Contains(found, path) {
			t.Fatalf("%s: prune-orphans reported %q, which DefenseClaw did not write", name, command)
		}
	}
}

// --- consolidated from zeptoclaw_gap2477_test.go ---

// GAP-2477: the gateway's setup rollback tears a failed ZeptoClaw setup down
// twice (partial-setup rollback, then the setup point restore). The second
// teardown must not fail just because the first one consumed the backup.
func TestZeptoClaw_TeardownTwiceAfterFailedSetup(t *testing.T) {
	dir := t.TempDir()
	configDir := filepath.Join(dir, "zeptoclaw")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ZeptoClawConfigPathOverride = filepath.Join(configDir, "config.json")
	defer func() { ZeptoClawConfigPathOverride = "" }()

	c := NewZeptoClawConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err == nil {
		t.Fatal("setup without providers should fail")
	}
	for i := 0; i < 2; i++ {
		if err := c.Teardown(context.Background(), opts); err != nil {
			t.Fatalf("teardown %d: %v", i+1, err)
		}
	}
	if err := c.VerifyClean(opts); err != nil {
		t.Fatalf("verify clean: %v", err)
	}
}
