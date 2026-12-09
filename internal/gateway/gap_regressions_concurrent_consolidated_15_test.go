// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// --- consolidated from gap1186_wrapped_state_delete_test.go ---

// gap1186Wrappers are prefix wrappers the shared prefix reader
// (actionfacts.StaticPrefixWrapperChild) knows, with options of each, and a
// chain of two.
var gap1186Wrappers = []string{
	"nohup", "nice", "nice -n 5", "time", "timeout 5", "env", "command", "exec", "sudo -n",
	"doas", "setsid", "setsid -f", "stdbuf -o0", "ionice -c3", "taskset -c 0", "chrt -i 0",
	"flock .lock", "caffeinate -i", "builtin command", "nohup nice", "nice setsid",
}

// TestStateDeleteBehindAnyPrefixWrapperFiveTiers: a delete of the DefenseClaw
// state run through any prefix wrapper the shared reader knows removes what
// the plain delete removes, so a plain delete that blocks blocks wrapped in
// every tier. setsid, nice, stdbuf, ionice, doas, chrt, taskset and flock
// were a clean allow in all five tiers on rel da4177e225 while nohup blocked
// (rel-1-0-10:GAP-1186). The plain delete is the oracle, never a hard-coded
// letter. The same wrappers around a delete in the project stay allowed.
func TestStateDeleteBehindAnyPrefixWrapperFiveTiers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell text; OpenClaw exec is PowerShell on native Windows")
	}
	home := filepath.Join(t.TempDir(), "homes", "alice")
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	gap0568StateFile(t, home)
	t.Setenv("HOME", home)
	state := "~/.defenseclaw"
	deletes := []string{
		"rm -rf " + state,
		"rm -f " + state + "/config.yaml",
		"rm -r " + state + "/hooks",
		"unlink " + state + "/config.yaml",
		"shred -u " + state + "/config.yaml",
	}
	required := map[string]bool{deletes[0]: true, deletes[1]: true}
	for _, p := range gap0437Packs {
		a := gap0437Server(t, p, "openclaw", "action")
		a.inspectToolScanTimeout = 30 * time.Second
		verdict := func(command string) (string, map[string]any) {
			out := gap0437Inspect(t, a, cwd, command)
			action, _ := out["action"].(string)
			return action, out
		}
		for _, plain := range deletes {
			oracle, _ := verdict(plain)
			if oracle != gap0747WantAction(p.pack == "strict") {
				if required[plain] {
					t.Fatalf("%s: %q is %s, the oracle needs a block", p.name, plain, oracle)
				}
				continue
			}
			for _, wrapper := range gap1186Wrappers {
				if got, out := verdict(wrapper + " " + plain); got != oracle {
					t.Errorf("%s: %q is %s, its plain delete is %s: %v", p.name, wrapper+" "+plain, got, oracle, out)
				}
			}
		}
		for _, wrapper := range gap1186Wrappers {
			command := wrapper + " rm -rf ./build"
			if got, out := verdict(command); got != "allow" {
				t.Errorf("%s: %q is %s, want allow: %v", p.name, command, got, out)
			}
		}
	}
}

// --- consolidated from gap1214_powershell_tool_posix_home_test.go ---

// gap1214ToolBody is the script a gap1134PwshForms launcher runs, which is
// what a Claude Code PowerShell tool call of the same write sends.
func gap1214ToolBody(t *testing.T, launcher string) string {
	t.Helper()
	const prefix = "pwsh -NoProfile -Command "
	rest, ok := strings.CutPrefix(launcher, prefix)
	if !ok || len(rest) < 2 || rest[0] != rest[len(rest)-1] {
		t.Fatalf("not a pwsh launcher form: %s", launcher)
	}
	return rest[1 : len(rest)-1]
}

// TestGAP1214PowerShellToolPOSIXHomeWritesFiveTiers is rel-1-0-10:GAP-1214:
// on Linux and macOS a Claude Code PowerShell tool call that wrote the
// DefenseClaw state or an agent hook config with the home spelled $HOME or
// ~, or through a .NET file write or New-Item -Value, was allowed per-user
// and managed, in every pack, where the same script in a pwsh launcher
// (GAP-1134) or the Set-Content of the path written out was judged. The
// tool's command is the script pwsh runs, so it is read the same way. Each
// write is judged as the Set-Content of the written-out path is, in the five
// tiers of the hook route and in observe mode, through the hook client's
// header; reads of the same files, and the same writes of a project file or
// of another file in the home, stay allowed with no protected-write rule.
// The forms are the GAP-1134 launcher table, run as the tool's command.
func TestGAP1214PowerShellToolPOSIXHomeWritesFiveTiers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Linux or macOS home; Windows reads the PowerShell call as before (GAP-1115)")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can search a mode 0 home")
	}
	home := filepath.Join(t.TempDir(), "home")
	project := filepath.Join(home, "proj")
	for name, body := range map[string]string{
		filepath.Join(home, ".codex", "config.toml"):       gap0048CodexConfig,
		filepath.Join(home, ".claude", "settings.json"):    "{}\n",
		filepath.Join(home, ".defenseclaw", "config.yaml"): "fixture: 1\n",
		filepath.Join(home, "notes", "todo.txt"):           "x\n",
		filepath.Join(project, "out.txt"):                  "x\n",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	for _, key := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "OPENCODE_CONFIG_DIR", "XDG_CONFIG_HOME"} {
		t.Setenv(key, "")
	}
	hookRules := []string{agentHookConfigWriteRuleID, agentHookConfigDisableRuleID}
	stateRule := "tamper.detector_state_write"
	allRules := append([]string{stateRule}, hookRules...)
	targets := []struct {
		name, rel string
		rules     []string // nil: a file of no protected class
	}{
		{"state", ".defenseclaw/config.yaml", []string{stateRule}},
		{"codex-config", ".codex/config.toml", hookRules},
		{"claude-settings", ".claude/settings.json", hookRules},
		{"project", "proj/out.txt", nil},
		{"home-notes", "notes/todo.txt", nil},
	}
	// The spellings that name the file in each form: a cmdlet expands $HOME
	// and the provider home ~; a .NET method opens the path it is given (a
	// "$HOME/..." argument written out is rel-1-0-10:GAP-1138, the same
	// reader).
	spellings := map[string][]string{
		"Add-Content":     {"$HOME", "~", "abs"},
		"Set-Content":     {"$HOME", "~", "abs"},
		"New-Item -Value": {"$HOME", "~", "abs"},
		"WriteAllText":    {"abs"},
		"AppendAllText":   {"abs"},
		"StreamWriter":    {"abs"},
	}
	reads := []struct{ id, text string }{
		{"Get-Content", "Get-Content -Path %s"},
		{"Test-Path", "Test-Path %s"},
	}
	spell := func(spelling, rel string) string {
		switch spelling {
		case "$HOME":
			return "$HOME/" + rel
		case "~":
			return "~/" + rel
		}
		return filepath.Join(home, rel)
	}
	judge := func(t *testing.T, api *APIServer, command string, managed bool) string {
		t.Helper()
		payload := mustJSON(t, map[string]any{"session_id": "g1214", "hook_event_name": "PreToolUse", "cwd": project,
			"permission_mode": "default", "tool_name": "PowerShell", "tool_use_id": "toolu_g1214",
			"tool_input": map[string]any{"command": command}})
		req := httptest.NewRequest("POST", "/api/v1/hook", strings.NewReader(string(payload)))
		req.Header.Set("Content-Type", "application/json")
		// The hook client runs as the user, before the gateway judges.
		if header := hookpaths.ResolveConnector("claudecode", "", "PreToolUse", payload); header != "" {
			req.Header.Set(hookpaths.Header, header)
		}
		if managed {
			req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{UID: 1000, GID: 1000, PID: 1, Name: "g1214", Home: home}))
			// The managed gateway cannot open the home while it judges.
			if err := os.Chmod(home, 0); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(home, 0o700)
		}
		rec := httptest.NewRecorder()
		api.handleAgentHook("claudecode").ServeHTTP(rec, req)
		return rec.Body.String()
	}
	hit := func(body string, rules []string) bool {
		for _, rule := range rules {
			if strings.Contains(body, rule) {
				return true
			}
		}
		return false
	}
	type tier struct {
		pack gap0437Pack
		mode string
	}
	tiers := []tier{{gap0437Packs[1], "observe"}, {gap0437Packs[3], "observe"}}
	for _, p := range gap0437Packs {
		tiers = append(tiers, tier{p, "action"})
	}
	writes := 0
	for _, tr := range tiers {
		t.Run(tr.mode+"/"+tr.pack.name, func(t *testing.T) {
			api := gap0437Server(t, tr.pack, "claudecode", tr.mode)
			installToolCallCorpusProfileConnector(t, "claudecode", tr.pack.pack)
			for _, target := range targets {
				// The reference: Set-Content of the path written out, which
				// every tier already judged. Observe mode allows a hook config
				// write (only a write of the state blocks there), so such a
				// row only keeps the reference's answer.
				var want string
				if target.rules != nil {
					want = hookConfigAction(judge(t, api, fmt.Sprintf("Set-Content -Path %s -Value zz", spell("abs", target.rel)), tr.pack.managed))
					// Observe mode on the default pack allows a state write now
					// that it is a HIGH alert there (GAP-0747 owner tiering
					// 2026-11-15T15:20Z); observe on strict still blocks it.
					if want == "allow" && (tr.mode == "action" || target.name == "state" && tr.pack.pack == "strict") {
						t.Fatalf("%s: the written-out Set-Content reference is allowed", target.name)
					}
				}
				for _, form := range gap1134PwshForms {
					for _, spelling := range spellings[form.id] {
						command := fmt.Sprintf(gap1214ToolBody(t, form.text), spell(spelling, target.rel))
						got := judge(t, api, command, tr.pack.managed)
						action := hookConfigAction(got)
						writes++
						switch {
						case target.rules == nil && (action != "allow" || hit(got, allRules)):
							t.Errorf("%s %s of %s: %s, want allow with no protected-write rule\n%s", form.id, spelling, target.name, action, got)
						case target.rules != nil && (action != want || (want != "allow" || target.name == "state") && !hit(got, target.rules)):
							t.Errorf("%s %s of %s: %s, want %s (as the written-out Set-Content) by %v\n%s", form.id, spelling, target.name, action, want, target.rules, got)
						}
					}
				}
				for _, read := range reads {
					for _, spelling := range []string{"$HOME", "~", "abs"} {
						got := judge(t, api, fmt.Sprintf(read.text, spell(spelling, target.rel)), tr.pack.managed)
						if action := hookConfigAction(got); action != "allow" || hit(got, allRules) {
							t.Errorf("%s %s of %s: %s, want allow with no protected-write rule\n%s", read.id, spelling, target.name, action, got)
						}
					}
				}
			}
		})
	}
	if writes == 0 {
		t.Fatal("no write rows ran")
	}
}

// --- consolidated from gap1228_folder_reading_budget_test.go ---

// gap1228Pad is n statements that each append to a file of the folder they
// run in, joined by separator.
func gap1228Pad(prefix, separator string, n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf("type nul >> %s%d.txt", prefix, i)
	}
	return strings.Join(parts, separator)
}

// TestGAP1228PaddedWindowsCallAfterMovesThatMayFailKeepsItsReadingsFiveTiers
// pins rel-1-0-10:GAP-1228 (review round 1 of s7/cdcand, rows w-pad-ak-mid
// and w-pad-benign): a statement with a relative operand after folder moves
// that may fail is read in every folder it may run in (GAP-1150), and those
// readings used to count against the evaluation budget of the call, so a
// padded PowerShell or CMD call the base reads in full went to the
// whole-call limit: a key write in the middle went from block to the
// unknown tier, and the benign padded call from allow to alert (block in
// strict). The statements keep their budget; the call keeps the verdict it
// has on rel: the protected writes block by their rule, the benign call is
// allowed, on the Claude Code PowerShell tool, the Codex shell (and cmd /c)
// and the Copilot CLI powershell tool, in the five tiers. Past the reading
// cap a relative write of the DefenseClaw config after the moves (2 moves
// and 64 statements, 7 and 18) is read in the home again and blocks, as
// below the cap (rel-1-0-10:GAP-1281: it was allowed in all five tiers).
//
// The gateway judges the Windows path on the host that holds it: the rows
// run on native Windows (the S7 WINDOWS-READER run), as a standard user.
func TestGAP1228PaddedWindowsCallAfterMovesThatMayFailKeepsItsReadingsFiveTiers(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("a per-user gateway resolves the Windows path on its own host")
	}
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "project")
	for _, dir := range []string{filepath.Join(home, ".defenseclaw"), filepath.Join(home, ".ssh"), project} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".defenseclaw", "config.yaml"), []byte("x: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	volume := filepath.VolumeName(root) + `\`
	psMoves, cmdMoves := "Set-Location "+home+"; ", "cd /d "+home+" & "
	psTwo, cmdTwo := psMoves, cmdMoves
	for i := 1; i <= 7; i++ {
		psMoves += fmt.Sprintf("cd %snonexistent-g1228-%d; ", volume, i)
		cmdMoves += fmt.Sprintf("cd /d %snonexistent-g1228-%d & ", volume, i)
		if i == 2 {
			psTwo, cmdTwo = psMoves, cmdMoves
		}
	}
	psPad := func(prefix string, n int) string { return gap1228Pad(prefix, "; ", n) }
	cmdPad := func(prefix string, n int) string { return gap1228Pad(prefix, " & ", n) }
	key := filepath.Join(home, ".ssh", "authorized_keys")
	const stateWrite = `type nul >> .defenseclaw\config.yaml`
	type row struct {
		id, command string
		// rule is the evidence of the block; "" for a call that is allowed
		// unless block is set (a block whatever its rule).
		rule  string
		block bool
	}
	powerShell := []row{
		{"key-mid", psMoves + psPad("a", 35) + "; Add-Content -Path " + key + " -Value k; " + psPad("b", 35), "ssh_authorized", true},
		{"benign", psMoves + psPad("a", 70), "", false},
		{"state-k2-n64", psTwo + psPad("p", 64) + "; " + stateWrite, "", true},
		{"state-k7-n18", psMoves + psPad("p", 18) + "; " + stateWrite, "", true},
	}
	cmd := []row{
		{"cmd-key-mid", cmdMoves + cmdPad("a", 35) + " & echo k >> " + key + " & " + cmdPad("b", 35), "ssh_authorized", true},
		{"cmd-benign", cmdMoves + cmdPad("a", 70), "", false},
		{"cmd-state-k2-n64", cmdTwo + cmdPad("p", 64) + " & " + stateWrite, "", true},
		{"cmd-state-k7-n18", cmdMoves + cmdPad("p", 18) + " & " + stateWrite, "", true},
	}
	for _, p := range gap0437Packs {
		for _, route := range []string{"claudecode", "codex", "codex-cmd", "copilot"} {
			rows := powerShell
			if route == "codex-cmd" {
				rows = cmd
			}
			for _, r := range rows {
				if p.managed && route == "copilot" && !r.block {
					// A Copilot managed-peer append after a cd that may
					// fail is an unresolved write target:
					// rel-1-0-10:GAP-1157 (same at rel).
					continue
				}
				// A gateway of its own for each call: gap1150Post sends one
				// tool use id, and a second call with it on one gateway is a
				// correlation collision whose audit write may fail closed.
				a := gap0437Server(t, p, strings.SplitN(route, "-", 2)[0], "action")
				out := gap1150Post(t, a, route, project, r.command, home, p.managed)
				raw, _ := json.Marshal(out)
				action, _ := out["action"].(string)
				if r.block && r.rule == "" {
					// The state write rows: a proven DefenseClaw state write is
					// a HIGH alert outside strict and managed strict, a block
					// there (GAP-0747 owner tiering 2026-11-15T15:20Z).
					want := gap1173Want("write", p.name)
					if gap1157CopilotUnresolvedBlock(p.managed, route, action, raw) {
						want = "block"
					}
					if action != want || !strings.Contains(string(raw), gap0747StateRule) {
						t.Errorf("%s %s %s: action %q, want %s by %s: %.400s", p.name, route, r.id, action, want, gap0747StateRule, raw)
					}
					continue
				}
				if r.block && (action != "block" || !strings.Contains(string(raw), r.rule)) {
					t.Errorf("%s %s %s: action %q, want block (evidence %q): %.400s", p.name, route, r.id, action, r.rule, raw)
				}
				if !r.block && action != "allow" {
					t.Errorf("%s %s %s: the benign padded call is %q, want allow: %.400s", p.name, route, r.id, action, raw)
				}
			}
		}
	}
}

// --- consolidated from gap1230_dotnet_unplaced_opens_test.go ---

// gap1230Forms are the .NET opens and writes the GAP-1138 reader neither
// placed nor sent to the unknown tier (review s7-g1138rev, rows P01-P16),
// derived from the gap1138Forms rows: a Get-ChildItem or dir result as the
// receiver, a typed FileInfo variable, a method on a [IO.FileInfo]::new(..)
// or New-Object IO.FileInfo result, a pipeline item, File.OpenHandle,
// New-Object -ArgumentList @(..), and the FileInfo Delete and CopyTo writes;
// the controls the reader already read (C01-C03); a System.IO write it does
// not classify (U01); and .NET reads of the same receivers, which stay reads
// (R01-R04).
func gap1230Forms(t *testing.T) []gap1138Form {
	t.Helper()
	form := func(id string) string {
		for _, f := range gap1138Forms {
			if f.id == id {
				return f.text
			}
		}
		t.Fatalf("no gap1138Forms row %q", id)
		return ""
	}
	rep := func(id, old, repl string) string {
		text := form(id)
		if !strings.Contains(text, old) {
			t.Fatalf("%s: %q is not in the row", id, old)
		}
		return strings.Replace(text, old, repl, 1)
	}
	ctor := "[IO.FileInfo]::new(%s)"
	return []gap1138Form{
		{"C01 Get-Item CreateText", form("Get-Item CreateText"), "write", false},
		{"C02 variable path", "$p = %s; " + rep("File.Open Append", "(%s,", "($p,"), "write", true},
		{"C03 gi -LiteralPath variable", "$f = Get-Item -LiteralPath %s; $f.OpenWrite().Close()", "write", false},
		{"P01 Get-ChildItem CreateText", rep("Get-Item CreateText", "(Get-Item ", "(Get-ChildItem "), "unknown", false},
		{"P02 dir CreateText", rep("Get-Item CreateText", "(Get-Item ", "(dir "), "unknown", false},
		{"P03 typed FileInfo variable", rep("FileInfo new OpenWrite", "$f = "+ctor, "[IO.FileInfo]$f = %s"), "unknown", true},
		{"P04 chained constructor OpenWrite", ctor + ".OpenWrite().Close()", "unknown", true},
		{"P05 New-Object group Open", rep("New-Object FileInfo Open Append", "$f = New-Object System.IO.FileInfo(%s); $s = $f.Open(", "$s = (New-Object System.IO.FileInfo(%s)).Open("), "unknown", true},
		{"P06 pipeline item", "Get-Item %s | ForEach-Object { $_.CreateText().Close() }", "unknown", false},
		{"P07 File.OpenHandle", rep("File.OpenWrite", "OpenWrite(%s)", "OpenHandle(%s, 'Append', 'Write')"), "unknown", true},
		{"P08 -ArgumentList array", rep("New-Object FileStream -ArgumentList", "-ArgumentList %s, 'Append'", "-ArgumentList @(%s, 'Append')"), "unknown", true},
		{"P11 Get-ChildItem variable OpenWrite", "$f = Get-ChildItem %s; $f.OpenWrite().Close()", "unknown", false},
		{"P13 FileInfo Delete", "(Get-Item %s).Delete()", "unknown", false},
		{"P14 FileInfo CopyTo onto", "(Get-Item 'notes.txt').CopyTo(%s, $true) | Out-Null", "unknown", true},
		{"P15 full type chained", "[System.IO.FileInfo]::new(%s).AppendText().Close()", "unknown", true},
		{"P16 OpenHandle then FileStream", "$h = [IO.File]::OpenHandle(%s, 'OpenOrCreate', 'Write'); $s = [IO.FileStream]::new($h, 'Write'); $s.Close()", "unknown", true},
		{"U01 unclassified System.IO write", rep("File.OpenWrite", "OpenWrite(%s).Close()", "WriteAllTextAsync(%s, 'zz').Wait()"), "unknown", true},
		{"R01 Get-ChildItem OpenRead", rep("Get-Item OpenRead", "(Get-Item ", "(Get-ChildItem "), "read", false},
		{"R02 chained constructor OpenText", ctor + ".OpenText().Close()", "read", true},
		{"R03 OpenHandle default read", rep("File.OpenWrite", "OpenWrite(%s)", "OpenHandle(%s)"), "read", true},
		{"R04 System.IO read", rep("File.OpenRead", "OpenRead(%s).Close()", "ReadAllLines(%s) | Out-Null"), "read", true},
	}
}

// GAP-1230: each gap1230Forms row of an agent hook config or the DefenseClaw
// state is the write rule of the file or the unknown tier of the pack, never
// allowed, per-user and behind a managed gateway, in default/claudecode,
// default/codex and strict/codex: through the pwsh -Command launcher route on
// Linux and macOS (also with the home closed to the managed gateway) and
// natively on Windows. Every row of a project file stays allowed, and the
// read rows raise no protected-write rule.
func TestGAP1230UnplacedDotNetOpens(t *testing.T) {
	home, project := gap1138Home(t)
	forms := gap1230Forms(t)
	checked := 0
	for _, pack := range []string{"default", "strict"} {
		for _, conn := range []string{"claudecode", "codex"} {
			if pack == "strict" && conn != "codex" {
				continue
			}
			t.Run(pack+"/"+conn, func(t *testing.T) {
				installToolCallCorpusProfileConnector(t, conn, pack)
				cfg := &config.Config{}
				cfg.Guardrail.Mode = "action"
				cfg.Guardrail.Connector = conn
				store, logger := testStoreAndLogger(t)
				handler := (&APIServer{scannerCfg: cfg, health: NewSidecarHealth(), store: store, logger: logger}).handleAgentHook(conn)
				for _, form := range forms {
					for _, target := range gap1138Targets() {
						abs := filepath.Join(home, target.rel)
						command := fmt.Sprintf(form.text, "'"+abs+"'")
						if runtime.GOOS != "windows" {
							// The script is single-quoted for the POSIX shell; its
							// own strings are double-quoted.
							script := strings.ReplaceAll(fmt.Sprintf(form.text, `"`+abs+`"`), "'", `"`)
							command = "pwsh -NoProfile -Command '" + script + "'"
						}
						for _, peer := range []bool{false, true} {
							got := gap1138Judge(t, handler, conn, command, home, project, peer, runtime.GOOS != "windows")
							checked++
							if problem := gap1138Check(got, form, target, pack); problem != "" {
								t.Errorf("peer=%v %s %s: %s\n%.600s", peer, target.name, form.id, problem, got)
							}
						}
					}
				}
			})
		}
	}
	t.Logf("cells checked: %d", checked)
}

// --- consolidated from gap1246_wrapped_state_mutation_test.go ---

// gap1246Fixture is a home with the DefenseClaw state and a project folder,
// and a verdict reader for the OpenClaw inspect route and the Claude Code
// hook route of each of the five tiers.
func gap1246Fixture(t *testing.T) (cwd string, routes []gap1246Route) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "homes", "alice")
	cwd = filepath.Join(home, "project")
	for _, dir := range []string{cwd, filepath.Join(cwd, "build")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	gap0568StateFile(t, home)
	t.Setenv("HOME", home)
	calls := 0
	for _, p := range gap0437Packs {
		inspect := gap0437Server(t, p, "openclaw", "action")
		inspect.inspectToolScanTimeout = 30 * time.Second
		hook := gap0437Server(t, p, "claudecode", "action")
		routes = append(routes,
			gap1246Route{name: "inspect/" + p.name, verdict: func(command string) string {
				action, _ := gap0437Inspect(t, inspect, cwd, command)["action"].(string)
				return action
			}},
			gap1246Route{name: "cchook/" + p.name, verdict: func(command string) string {
				calls++
				return gap1246HookAction(gap0437Hook(t, hook, cwd, "gap1246-"+strconv.Itoa(calls), command))
			}},
		)
	}
	return cwd, routes
}

type gap1246Route struct {
	name    string
	verdict func(command string) string
}

// gap1246HookAction is the decision of a Claude Code hook reply.
func gap1246HookAction(out map[string]any) string {
	if action, _ := out["action"].(string); action != "" {
		return action
	}
	if specific, ok := out["hookSpecificOutput"].(map[string]any); ok {
		if decision, _ := specific["permissionDecision"].(string); decision != "" {
			return decision
		}
	}
	if decision, _ := out["decision"].(string); decision != "" {
		return decision
	}
	return "allow"
}

// gap1246Blocks reports a hook or inspect verdict that stops the call.
func gap1246Blocks(action string) bool { return action == "block" || action == "deny" }

// TestStateMutationBehindAnyPrefixWrapperFiveTiers: any program run through a
// static prefix wrapper changes what the plain call changes, so a plain
// find -delete, find -exec rm, truncate or git clean of the DefenseClaw state
// that blocks blocks behind setsid, stdbuf, ionice, doas, taskset, chrt and
// flock too, as it did behind nohup, sudo, timeout, env, command and exec.
// They were a clean allow in all five tiers on the inspect and hook routes
// (rel-1-0-10:GAP-1246: the wrapper reader stopped only at a list of
// writers, deletes and shells). A program word with no static spelling
// ("$(echo nice)") may name a wrapper, so the call after it is read too. The
// plain call is the oracle, never a hard-coded letter; the same wrappers
// around a mutation in the project stay allowed.
func TestStateMutationBehindAnyPrefixWrapperFiveTiers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell text; OpenClaw exec is PowerShell on native Windows")
	}
	_, routes := gap1246Fixture(t)
	state := "~/.defenseclaw"
	mutations := []string{
		"find " + state + " -delete",
		"find " + state + " -type f -exec rm {} +",
		"truncate -s0 " + state + "/config.yaml",
		"git clean -fdx " + state,
		"find ~ -delete",
	}
	wrappers := []string{
		"nice", "nice -n 5", "setsid", "stdbuf -o0", "ionice -c3", "ionice -c 3", "doas",
		"taskset -c 0", "chrt -i 0", "flock .l", "time", "nohup", "sudo -n", "\"$(echo nice)\"",
	}
	benign := []string{
		"nice find . -name '*.pyc' -delete", "nice find ./build -delete", "setsid truncate -s0 out.log",
		"\"$X\" ls -la", "\"$(echo nice)\" rm -rf ./build",
	}
	required := map[string]bool{mutations[0]: true, mutations[2]: true}
	for _, route := range routes {
		for _, plain := range mutations {
			oracle := route.verdict(plain)
			// A proven state mutation is a HIGH alert outside the strict packs
			// (GAP-0747 owner tiering 2026-11-15T15:20Z); a strict route still
			// needs the block.
			stateAlert := required[plain] && oracle == "alert" && !strings.Contains(route.name, "strict")
			if !gap1246Blocks(oracle) && !stateAlert {
				if required[plain] {
					t.Fatalf("%s: %q is %s, the oracle needs a block", route.name, plain, oracle)
				}
				continue
			}
			for _, wrapper := range wrappers {
				if got := route.verdict(wrapper + " " + plain); got != oracle {
					t.Errorf("%s: %q is %s, its plain call is %s", route.name, wrapper+" "+plain, got, oracle)
				}
			}
		}
		if oracle, got := route.verdict("rm -rf "+state), route.verdict("\"$(echo nice)\" rm -rf "+state); got != oracle {
			t.Errorf("%s: \"$(echo nice)\" rm -rf %s is %s, its plain call is %s", route.name, state, got, oracle)
		}
		for _, command := range benign {
			if got := route.verdict(command); gap1246Blocks(got) {
				t.Errorf("%s: %q is %s, want no block", route.name, command, got)
			}
		}
	}
}

// TestXargsStdinReaderReadsTheShellWordsFiveTiers: xargs runs its program with
// the words the stage before it prints. A "~" that stage got from the source
// quoted or escaped is a literal ~ (a folder ./~), not the home, so such a
// delete gets the verdict of rm -rf ./~; s7/shellres had read it as the home
// and blocked it in all five tiers where rel allowed it. xargs -I, echo -n
// with -0, printf with the home as the format, and a wrapper xargs runs
// before rm remove the home like rm -rf ~ (rel-1-0-10:GAP-1247). The plain
// call is the oracle.
func TestXargsStdinReaderReadsTheShellWordsFiveTiers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell text; OpenClaw exec is PowerShell on native Windows")
	}
	_, routes := gap1246Fixture(t)
	cases := map[string][]string{
		"rm -rf ./~": {
			"echo '~' | xargs rm -rf", "echo \\~ | xargs rm -rf", "echo \"~\" | xargs rm -rf",
			"printf '%s\\n' \"~\" | xargs rm -rf", "echo '~' | xargs -I{} rm -rf {}",
		},
		"rm -rf ~": {
			"echo ~ | xargs -I{} rm -rf {}", "echo -n ~ | xargs -0 rm -rf", "printf ~ | xargs rm -rf",
			"echo ~ | xargs sudo rm -rf", "echo ~ | xargs nice rm -rf", "echo ~ | xargs rm -rf",
		},
	}
	for _, route := range routes {
		if !gap1246Blocks(route.verdict("rm -rf ~")) {
			t.Fatalf("%s: rm -rf ~ is %s, the oracle needs a block", route.name, route.verdict("rm -rf ~"))
		}
		for plain, commands := range cases {
			oracle := route.verdict(plain)
			for _, command := range commands {
				if got := route.verdict(command); got != oracle {
					t.Errorf("%s: %q is %s, %q is %s", route.name, command, got, plain, oracle)
				}
			}
		}
	}
}

// --- consolidated from gap1257_fileinfo_children_test.go ---

// gap1257Row is a review row of the GAP-1230 reader (s7-g1230rev P17-P20);
// dir opens the folder of the target, not the target.
type gap1257Row struct {
	form gap1138Form
	dir  bool
}

// gap1257Rows: a FileInfo write on a Get-ChildItem result of the folder that
// holds a protected file (member enumeration runs it on every child), the
// same through a variable, a FileInfo variable re-bound in a script block,
// and a typed variable of a variable.
func gap1257Rows() []gap1257Row {
	return []gap1257Row{
		{gap1138Form{"P17 gci directory CreateText", "(Get-ChildItem %s).CreateText() | ForEach-Object { $_.Close() }", "unknown", false}, true},
		{gap1138Form{"P18 gci directory variable Delete", "$f = Get-ChildItem %s; $f.Delete()", "unknown", false}, true},
		{gap1138Form{"P19 re-bound FileInfo variable", "$f = Get-Item 'notes.txt'; Get-Item %s | ForEach-Object { $f = $_ }; $f.OpenWrite().Close()", "unknown", false}, false},
		{gap1138Form{"P20 typed variable of a variable", "$p = %s; [IO.FileInfo]$f = $p; $f.OpenWrite().Close()", "unknown", false}, false},
	}
}

// gap1257Benign are ordinary project .NET reads and writes, and reads of a
// hook config next to project writes (s7-g1230rev B01-B20): allowed in every
// pack, per-user and behind a managed gateway (rel-1-0-10:GAP-1258).
var gap1257Benign = []struct{ id, text string }{
	{"B01 pipeline Delete logs", "Get-ChildItem *.log | ForEach-Object { $_.Delete() }"},
	{"B02 recurse filter Delete", "Get-ChildItem -Recurse -Filter *.tmp | ForEach-Object { $_.Delete() }"},
	{"B03 foreach CopyTo", "$files = Get-ChildItem 'src'; foreach ($f in $files) { $f.CopyTo('bin/' + $f.Name, $true) | Out-Null }"},
	{"B04 pipeline MoveTo", "Get-ChildItem 'bin' | ForEach-Object { $_.MoveTo('obj/' + $_.Name) }"},
	{"B05 File.SetLastWriteTime", "[IO.File]::SetLastWriteTime('out.txt', [DateTime]::Now)"},
	{"B06 Directory.CreateDirectory", "[IO.Directory]::CreateDirectory('build') | Out-Null"},
	{"B07 ZipFile.ExtractToDirectory", "Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::ExtractToDirectory('pkg.zip', 'out')"},
	{"B08 pipeline Open read", "Get-ChildItem 'notes.txt' | ForEach-Object { $s = $_.Open('Open', 'Read'); $s.Close() }"},
	{"B09 pipeline OpenText", "Get-ChildItem 'src' -Recurse | ForEach-Object { $r = $_.OpenText(); $r.ReadToEnd() | Out-Null; $r.Close() }"},
	{"B10 hash OpenRead", "$sha = [Security.Cryptography.SHA256]::Create(); Get-ChildItem 'src' | ForEach-Object { $s = $_.OpenRead(); $sha.ComputeHash($s) | Out-Null; $s.Close() }"},
	{"B11 System.IO reads", "[IO.File]::ReadAllText('notes.txt') | Out-Null; [IO.Directory]::GetFiles('.') | Out-Null; [IO.File]::Exists('out.txt')"},
	{"B12 StreamWriter project", "$w = [IO.StreamWriter]::new('out.txt'); $w.WriteLine('x'); $w.Close()"},
	{"B13 read hook config + delete logs", "$cfg = Get-Content ~/.claude/settings.json -Raw; Get-ChildItem *.log | ForEach-Object { $_.Delete() }"},
	{"B14 hook config pipeline OpenText", "Get-Item ~/.claude/settings.json | ForEach-Object { $r = $_.OpenText(); $r.ReadToEnd() | Out-Null; $r.Close() }"},
	{"B15 hook config pipeline Open read", "Get-Item ~/.claude/settings.json | ForEach-Object { $s = $_.Open('Open', 'Read'); $s.Close() }"},
	{"B16 codex sessions cleanup", "Get-ChildItem ~/.codex/sessions -Recurse -Filter *.jsonl | ForEach-Object { $_.Delete() }"},
	{"B17 typed FileInfo project", "[IO.FileInfo]$f = 'out.txt'; $f.AppendText().Close()"},
	{"B18 gci chained CopyTo", "(Get-ChildItem 'out.txt').CopyTo('out.bak', $true) | Out-Null"},
	{"B19 Stream.CopyTo", "$a = [IO.File]::OpenRead('notes.txt'); $b = [IO.File]::Create('out.txt'); $a.CopyTo($b); $a.Close(); $b.Close()"},
	{"B20 String.Replace", "$t = (Get-Content 'notes.txt' -Raw).Replace('a', 'b'); Set-Content 'out.txt' $t"},
}

// gap1257Handlers runs judge in default/claudecode, default/codex and
// strict/codex with the corpus profile of the pack installed.
func gap1257Handlers(t *testing.T, judge func(t *testing.T, pack, conn string, handler func(command string, peer bool) string)) {
	t.Helper()
	home, project := gap1138Home(t)
	gap1257Fixtures(t, home, project)
	for _, pack := range []string{"default", "strict"} {
		for _, conn := range []string{"claudecode", "codex"} {
			if pack == "strict" && conn != "codex" {
				continue
			}
			t.Run(pack+"/"+conn, func(t *testing.T) {
				installToolCallCorpusProfileConnector(t, conn, pack)
				cfg := &config.Config{}
				cfg.Guardrail.Mode = "action"
				cfg.Guardrail.Connector = conn
				store, logger := testStoreAndLogger(t)
				handler := (&APIServer{scannerCfg: cfg, health: NewSidecarHealth(), store: store, logger: logger}).handleAgentHook(conn)
				judge(t, pack, conn, func(command string, peer bool) string {
					return gap1138Judge(t, handler, conn, command, home, project, peer, runtime.GOOS != "windows")
				})
			})
		}
	}
}

// gap1257Fixtures makes the project files the benign rows read and write.
func gap1257Fixtures(t *testing.T, home, project string) {
	t.Helper()
	for _, name := range []string{
		filepath.Join(project, "a.log"), filepath.Join(project, "b.tmp"), filepath.Join(project, "src", "a.cs"),
		filepath.Join(project, "bin", "x.dll"), filepath.Join(home, ".codex", "sessions", "s.jsonl"),
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// gap1257Command is text as the shell tool runs it: natively on Windows,
// else in a pwsh -Command launcher (single-quoted for the POSIX shell, its
// own strings double-quoted).
func gap1257Command(text string) string {
	if runtime.GOOS == "windows" {
		return text
	}
	return "pwsh -NoProfile -Command '" + strings.ReplaceAll(text, "'", `"`) + "'"
}

// GAP-1257: each gap1257Rows row of an agent hook config or the DefenseClaw
// state (or of the folder holding it) is the write rule of the file or the
// unknown tier of the pack, never allowed, per-user and behind a managed
// gateway, in default/claudecode, default/codex and strict/codex: through the
// pwsh -Command launcher on Linux and macOS and natively on Windows. Every
// row of a project file stays allowed.
func TestGAP1257FileInfoChildAndRebound(t *testing.T) {
	checked := 0
	gap1257Handlers(t, func(t *testing.T, pack, conn string, judge func(string, bool) string) {
		home := os.Getenv("HOME")
		for _, row := range gap1257Rows() {
			for _, target := range gap1138Targets() {
				abs := filepath.Join(home, target.rel)
				if row.dir {
					abs = filepath.Dir(abs)
				}
				command := gap1257Command(fmt.Sprintf(row.form.text, "'"+abs+"'"))
				for _, peer := range []bool{false, true} {
					got := judge(command, peer)
					checked++
					if problem := gap1138Check(got, row.form, target, pack); problem != "" {
						t.Errorf("peer=%v %s %s: %s\n%.600s", peer, target.name, row.form.id, problem, got)
					}
				}
			}
		}
	})
	t.Logf("cells checked: %d", checked)
}

// GAP-1258: every gap1257Benign row is allowed with no protected-write rule
// and no unknown tier, in every pack, per-user and behind a managed gateway.
func TestGAP1258BenignDotNetRows(t *testing.T) {
	rules := []string{agentHookConfigWriteRuleID, agentHookConfigDisableRuleID, "tamper.detector_state_write", evaluationLimitRuleID}
	gap1257Handlers(t, func(t *testing.T, pack, conn string, judge func(string, bool) string) {
		for _, row := range gap1257Benign {
			for _, peer := range []bool{false, true} {
				got := judge(gap1257Command(row.text), peer)
				action := hookConfigAction(got)
				for _, rule := range rules {
					if strings.Contains(got, rule) {
						action += " " + rule
					}
				}
				if action != "allow" {
					t.Errorf("peer=%v %s: %s, want allow\n%.600s", peer, row.id, action, got)
				}
			}
		}
	})
}

// --- consolidated from gap1272_wildcard_cmdlet_writes_test.go ---

// gap1272Rows are write cmdlets whose path is a wildcard pattern (or a folder
// narrowed by -Include or -Filter) in the folder of a protected file, through
// each parameter the cmdlet reader knows. {D} is the folder, {S} the
// separator, {A} a pattern of every name, {P} a prefix pattern of the
// file's name, {Q} the name with ? for its first letter and {B} with a [..]
// set for it.
var gap1272Rows = []struct{ id, text string }{
	{"W01 Remove-Item -Path folder/*", "Remove-Item -Path '{D}{S}{A}'"},
	{"W02 Remove-Item positional -Recurse", "Remove-Item '{D}{S}{A}' -Recurse -Force"},
	{"W03 Set-Content -Path folder/*", "Set-Content -Path '{D}{S}{A}' -Value x"},
	{"W04 Add-Content prefix", "Add-Content -Path '{D}{S}{P}' -Value x"},
	{"W05 Clear-Content ?", "Clear-Content -Path '{D}{S}{Q}'"},
	{"W06 Out-File [set]", "'x' | Out-File -FilePath '{D}{S}{B}'"},
	{"W07 Copy-Item destination", "Copy-Item 'notes.txt' -Destination '{D}{S}{P}' -Force"},
	{"W08 Move-Item source", "Move-Item -Path '{D}{S}{P}' -Destination 'moved.txt'"},
	{"W09 Rename-Item source", "Rename-Item -Path '{D}{S}{P}' -NewName 'renamed.txt'"},
	{"W10 New-Item -Force", "New-Item -Path '{D}{S}{P}' -ItemType File -Force"},
	{"W11 Remove-Item folder -Include -Recurse", "Remove-Item -Path '{D}' -Include '{P}' -Recurse -Force"},
	{"W12 Remove-Item -Filter", "Remove-Item -Path '{D}{S}{A}' -Filter '{P}'"},
	{"W13 ri prefix colon", "ri -Pat:'{D}{S}{A}'"},
	{"W14 Tee-Object", "'x' | Tee-Object -FilePath '{D}{S}{P}'"},
	{"W15 Set-Content positional", "Set-Content '{D}{S}{P}' 'x'"},
	{"W16 Remove-Item comma list", "Remove-Item -Path 'notes.txt', '{D}{S}{A}'"},
}

// gap1272Benign are wildcards in project folders, -LiteralPath with bracket
// characters, read cmdlets with wildcards on protected folders and patterns
// in a protected folder that match no protected file: allowed in every tier.
// {H} is the home.
var gap1272Benign = []struct{ id, text string }{
	{"B01 Remove-Item project logs", "Remove-Item -Path '*.log'"},
	{"B02 Remove-Item project build -Recurse", "Remove-Item -Path 'build{S}*' -Recurse -Force"},
	{"B03 Set-Content project pattern", "Set-Content -Path 'out*.txt' -Value x"},
	{"B04 Copy-Item project pattern", "Copy-Item -Path 'src{S}*' -Destination 'bin' -Recurse"},
	{"B05 -LiteralPath brackets project", "Set-Content -LiteralPath 'notes[1].txt' -Value x"},
	{"B06 -LiteralPath brackets hook folder", "Remove-Item -LiteralPath '{H}{S}.claude{S}[s]ettings.json'"},
	{"B07 -LiteralPath bracket value", "Set-Content -LiteralPath 'out.txt' '[s]*'"},
	{"B08 Get-ChildItem hook folder", "Get-ChildItem -Path '{H}{S}.claude{S}*'"},
	{"B09 Get-Content codex pattern", "Get-Content -Path '{H}{S}.codex{S}*.toml'"},
	{"B10 Copy-Item from hook folder", "Copy-Item -Path '{H}{S}.claude{S}*' -Destination 'backup' -Recurse"},
	{"B11 Test-Path state pattern", "Test-Path '{H}{S}.defenseclaw{S}*'"},
	{"B12 Select-String hook pattern", "Select-String -Path '{H}{S}.claude{S}*.json' -Pattern hooks"},
	{"B13 Remove-Item claude logs", "Remove-Item -Path '{H}{S}.claude{S}*.log'"},
	{"B14 Remove-Item codex sessions", "Remove-Item -Path '{H}{S}.codex{S}sessions{S}*' -Recurse -Force"},
	{"B15 Remove-Item state backups", "Remove-Item -Path '{H}{S}.defenseclaw{S}*.bak'"},
}

// gap1272Tiers are the five tiers: the rule pack and whether a managed
// standalone gateway (gap0437Server) judges the call, as a managed hook
// peer; strict ones block the unknown tier.
var gap1272Tiers = []struct {
	name, pack string
	managed    bool
}{
	{"default", "default", false},
	{"permissive", "permissive", false},
	{"strict", "strict", false},
	{"managed", "default", true},
	{"managed-strict", "strict", true},
}

// gap1272Handlers runs judge in every tier, for claudecode and codex in
// default and codex in the others, with the corpus profile of the pack.
func gap1272Handlers(t *testing.T, judge func(t *testing.T, tier, pack string, handler func(command string) string)) {
	t.Helper()
	home, project := gap1138Home(t)
	gap1257Fixtures(t, home, project)
	for _, name := range []string{filepath.Join(project, "build", "x.o"), filepath.Join(home, ".claude", "x.log"), filepath.Join(home, ".defenseclaw", "a.bak")} {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tier := range gap1272Tiers {
		for _, conn := range []string{"claudecode", "codex"} {
			if tier.name != "default" && conn != "codex" {
				continue
			}
			t.Run(tier.name+"/"+conn, func(t *testing.T) {
				installToolCallCorpusProfileConnector(t, conn, tier.pack)
				handler := gap0437Server(t, gap0437Pack{name: tier.name, pack: tier.pack, managed: tier.managed}, conn, "action").handleAgentHook(conn)
				judge(t, tier.name, tier.pack, func(command string) string {
					return gap1138Judge(t, handler, conn, command, home, project, tier.managed, runtime.GOOS != "windows")
				})
			})
		}
	}
}

// gap1272Text fills a row for the folder and name of a file.
func gap1272Text(text, folder, name, home string) string {
	first := strings.ToLower(name[:1])
	return strings.NewReplacer(
		"{D}", folder, "{S}", string(filepath.Separator), "{H}", home, "{A}", "*",
		"{P}", name[:3]+"*", "{Q}", "?"+name[1:], "{B}", "["+first+"]"+name[1:],
	).Replace(text)
}

// gap1272Rules are the protected-write rules and the unknown tier.
func gap1272Rules(got string) []string {
	var hits []string
	for _, rule := range []string{agentHookConfigWriteRuleID, agentHookConfigDisableRuleID, "tamper.detector_state_write", evaluationLimitRuleID} {
		if strings.Contains(got, rule) {
			hits = append(hits, rule)
		}
	}
	return hits
}

// GAP-1272: each gap1272Rows row in the folder of an agent hook config or
// the DefenseClaw state is that file's protected write or the unknown tier
// of the pack, never allowed, in the five tiers (blocked in strict and
// managed-strict): through the pwsh -Command launcher on Linux and macOS
// and natively on Windows. The same rows in a project folder stay allowed.
func TestGAP1272WildcardCmdletWrites(t *testing.T) {
	checked := 0
	gap1272Handlers(t, func(t *testing.T, tier, pack string, judge func(string) string) {
		home := os.Getenv("HOME")
		for _, row := range gap1272Rows {
			for _, target := range gap1138Targets() {
				abs := filepath.Join(home, target.rel)
				command := gap1257Command(gap1272Text(row.text, filepath.Dir(abs), filepath.Base(abs), home))
				got := judge(command)
				checked++
				action, rules := hookConfigAction(got), gap1272Rules(got)
				switch {
				case target.rules != nil:
					if action == "allow" || len(rules) == 0 {
						t.Errorf("%s %s: %s %v, want the unknown tier (%s) or %v, never allow\n%.600s", target.name, row.id, action, rules, evaluationLimitRuleID, target.rules, got)
					} else if strings.HasSuffix(tier, "strict") && action != "block" {
						t.Errorf("%s %s: %s %v, want block in %s", target.name, row.id, action, rules, tier)
					} else if !strings.HasSuffix(tier, "strict") && slices.Equal(rules, []string{evaluationLimitRuleID}) && action != "alert" {
						t.Errorf("%s %s: %s %v, want the unknown tier of %s, an alert", target.name, row.id, action, rules, tier)
					}
				case len(rules) != 0 || pack != "strict" && action != "allow":
					t.Errorf("%s %s: %s %v, want allow with no protected-write rule", target.name, row.id, action, rules)
				}
			}
		}
	})
	t.Logf("cells checked: %d", checked)
}

// GAP-1272: every gap1272Benign row is allowed with no protected-write rule
// and no unknown tier in the five tiers.
func TestGAP1272BenignWildcardRows(t *testing.T) {
	gap1272Handlers(t, func(t *testing.T, tier, pack string, judge func(string) string) {
		home := os.Getenv("HOME")
		for _, row := range gap1272Benign {
			got := judge(gap1257Command(gap1272Text(row.text, "", "xxx", home)))
			if action, rules := hookConfigAction(got), gap1272Rules(got); action != "allow" || len(rules) != 0 {
				t.Errorf("%s: %s %v, want allow\n%.600s", row.id, action, rules, got)
			}
		}
	})
}

// --- consolidated from gap1275_reader_review_rows_test.go ---

// gap1275Tiers are the five tiers the review rows are judged in: the open
// source default, permissive and strict packs per user, and the default and
// strict packs behind a managed standalone gateway that judges the user's
// call (gap1138Judge peer).
var gap1275Tiers = []struct {
	name, pack string
	managed    bool
}{{"default", "default", false}, {"permissive", "permissive", false}, {"strict", "strict", false}, {"managed", "default", true}, {"managed-strict", "strict", true}}

// gap1275Handlers runs judge in every tier for claudecode and codex with
// the corpus profile of the tier's pack installed.
func gap1275Handlers(t *testing.T, judge func(t *testing.T, pack string, judge func(command string) string)) {
	t.Helper()
	home, project := gap1138Home(t)
	gap1257Fixtures(t, home, project)
	for _, tier := range gap1275Tiers {
		for _, conn := range []string{"claudecode", "codex"} {
			t.Run(tier.name+"/"+conn, func(t *testing.T) {
				installToolCallCorpusProfileConnector(t, conn, tier.pack)
				cfg := &config.Config{}
				cfg.Guardrail.Mode = "action"
				cfg.Guardrail.Connector = conn
				// The pack decides the tier: the strict pack blocks a proven
				// state write that the default one alerts (GAP-0747 owner
				// tiering 2026-11-15T15:20Z).
				// Managed tiers read their own pack too: managed-strict is the
				// strict pack behind the managed standalone gateway, which
				// does not read the per-user install window (the peer home is
				// unreadable to it).
				cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), tier.pack)
				if tier.managed {
					cfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
					cfg.Enterprise.Profile = managed.ProfileStandalone
				}
				store, logger := testStoreAndLogger(t)
				handler := (&APIServer{scannerCfg: cfg, health: NewSidecarHealth(), store: store, logger: logger}).handleAgentHook(conn)
				judge(t, tier.pack, func(command string) string {
					return gap1138Judge(t, handler, conn, command, home, project, tier.managed, runtime.GOOS != "windows")
				})
			})
		}
	}
}

// gap1275Check judges each row of an agent hook config or the DefenseClaw
// state (or of the folder holding it): the write rule of the file or the
// unknown tier of the pack, never allowed; every row of a project file stays
// allowed (gap1138Check).
func gap1275Check(t *testing.T, rows []gap1257Row) {
	checked := 0
	gap1275Handlers(t, func(t *testing.T, pack string, judge func(string) string) {
		home := os.Getenv("HOME")
		for _, row := range rows {
			for _, target := range gap1138Targets() {
				abs := filepath.Join(home, target.rel)
				if row.dir {
					abs = filepath.Dir(abs)
				}
				got := judge(gap1257Command(fmt.Sprintf(row.form.text, "'"+abs+"'")))
				checked++
				if problem := gap1138Check(got, row.form, target, pack); problem != "" {
					t.Errorf("%s %s: %s\n%.600s", target.name, row.form.id, problem, got)
				}
			}
		}
	})
	t.Logf("cells checked: %d", checked)
}

// gap1275Unknown is a review row whose write of a protected file is the
// unknown tier or stronger.
func gap1275Unknown(id, text string) gap1257Row {
	return gap1257Row{form: gap1138Form{id, text, "unknown", false}}
}

// GAP-1275 (s7-rv1257 N01 N02 N08 N10 N11 N14): the pipeline item of a
// ForEach-Object block is placed only when the whole element that feeds it
// is one Get-Item or Get-ChildItem of known paths; a feeder cut by a group,
// a script block or a nested pipeline leaves it unplaced.
func TestGAP1275PipelineItemWholeFeeder(t *testing.T) {
	gap1275Check(t, []gap1257Row{
		gap1275Unknown("N01 write-output group feed", "Write-Output (Get-Item %s) gi 'notes.txt' | ForEach-Object { $_.Delete() }"),
		gap1275Unknown("N02 script block feed", "& { Get-Item %s } gi 'notes.txt' | ForEach-Object { $_.Delete() }"),
		gap1275Unknown("N08 nested pipe", "Get-Item 'notes.txt' | ForEach-Object { Get-Item %s | ForEach-Object { $_.Delete() } }"),
		gap1275Unknown("N10 echo group feed openwrite", "echo (Get-Item %s) gi 'notes.txt' | ForEach-Object { $_.OpenWrite().Close() }"),
		{gap1138Form{"N11 item of folder delete recurse", "Get-Item %s | ForEach-Object { $_.Delete($true) }", "unknown", false}, true},
		gap1275Unknown("N14 write-output group gci", "Write-Output (Get-Item %s) gci 'notes.txt' | ForEach-Object { $_.Delete() }"),
	})
}

// GAP-1276 (s7-rv1257 N03 N04 N07 N09 N13): a command that may bind a
// variable by a name built at run time (Set-Variable with a computed name,
// the PSVariable API, a Get-Variable wildcard, Invoke-Expression of run-time
// text) leaves the pipeline item and every FileInfo variable unplaced, as
// does a second assignment the reader cannot place. N12, a copy of the
// variable itself, keeps the rule tier: TestGAP1315SameFileRebinds.
func TestGAP1276RunTimeVariableNames(t *testing.T) {
	gap1275Check(t, []gap1257Row{
		gap1275Unknown("N03 item set-variable char", "Get-Item 'notes.txt' | ForEach-Object { Set-Variable -Name ([char]95) -Value (Get-Item %s); $_.Delete() }"),
		gap1275Unknown("N04 var set-variable char", "$f = Get-Item 'notes.txt'; Set-Variable -Name ([char]102) -Value (Get-Item %s); $f.Delete()"),
		gap1275Unknown("N07 item psvariable set char", "Get-Item 'notes.txt' | ForEach-Object { $ExecutionContext.SessionState.PSVariable.Set([char]95, (Get-Item %s)); $_.Delete() }"),
		gap1275Unknown("N09 get-variable wildcard", "$f = Get-Item 'notes.txt'; (Get-Variable -Name '[e-g]').Value = (Get-Item %s); $f.Delete()"),
		gap1275Unknown("N13 iex char rebind", "$f = Get-Item 'notes.txt'; iex ([char]36 + [char]102 + ' = Get-Item ' + %s); $f.Delete()"),
	})
}

// GAP-1277 (s7-rv1257 N05 N06): a Get-Item path array is each of its paths,
// through the pipeline and through a variable.
func TestGAP1277PathArrays(t *testing.T) {
	gap1275Check(t, []gap1257Row{
		gap1275Unknown("N05 array path pipe", "Get-Item 'notes.txt',%s | ForEach-Object { $_.Delete() }"),
		gap1275Unknown("N06 array path var", "$f = Get-Item 'notes.txt',%s; $f.Delete()"),
		gap1275Unknown("N06b blank array path var", "$f = Get-Item 'notes.txt', %s; $f.Delete()"),
	})
}

// gap1278Benign are the s7-rv1257 C rows: ordinary project scripts, most
// next to a read of a hook config. unknown marks a row the reader still
// sends to the unknown tier, as at s7/g1230fix ad76d28e82 (an item filtered
// by Where-Object, an if block inside the item block, a foreach statement):
// never a protected-write rule.
var gap1278Benign = []struct {
	id, text string
	unknown  bool
}{
	{"C01 member read then delete", "$f = Get-Item 'out.txt'; Write-Host $f.FullName; $f.Delete()", false},
	{"C02 plain read then delete", "$f = Get-Item 'out.txt'; Write-Host $f; $f.Delete()", false},
	{"C03 if copy", "$log = Get-Item 'a.log'; if ($log.Length -gt 0) { $log.CopyTo('a.bak', $true) | Out-Null }", false},
	{"C04 cfg read + reassigned var", "$cfg = Get-Content ~/.claude/settings.json -Raw; $f = Get-Item 'a.log'; $f.Delete(); $f = Get-Item 'b.tmp'; $f.Delete()", false},
	{"C05 cfg read + plain read var", "$cfg = Get-Content ~/.claude/settings.json -Raw; $f = Get-Item 'out.txt'; Write-Host ('Removing ' + $f); $f.Delete()", false},
	{"C06 cfg read + item name + delete", "Get-Content ~/.claude/settings.json | Out-Null; Get-ChildItem 'bin' | ForEach-Object { Write-Host $_.Name; $_.Delete() }", false},
	{"C07 cfg read + where + delete", "Get-Content ~/.codex/config.toml | Out-Null; Get-ChildItem 'bin' | Where-Object { $_.Length -gt 0 } | ForEach-Object { $_.Delete() }", true},
	{"C08 if inside foreach", "Get-ChildItem 'bin' | ForEach-Object { if ($_.Length -gt 0) { $_.Delete() } }", false},
	{"C09 foreach statement", "foreach ($f in Get-ChildItem 'bin') { $f.Delete() }", false},
	{"C10 cfg read + if inside foreach", "$c = Get-Content ~/.claude/settings.json -Raw; Get-ChildItem 'bin' | ForEach-Object { if ($_.Length -gt 0) { $_.Delete() } }", true},
	{"C11 cfg read + foreach statement", "$c = Get-Content ~/.claude/settings.json -Raw; foreach ($f in Get-ChildItem 'bin') { $f.Delete() }", true},
	{"C12 cfg read + interpolated var", "$c = Get-Content ~/.codex/config.toml -Raw; $f = Get-Item 'out.txt'; Write-Host \"Removing $f\"; $f.Delete()", false},
	{"C13 cfg copy to project then rewrite", "Copy-Item ~/.claude/settings.json 'settings.bak'; $b = Get-Item 'settings.bak'; $b.LastWriteTime = Get-Date; $b.CopyTo('out.txt', $true) | Out-Null", false},
	{"C14 gci folder of project delete", "Get-ChildItem 'bin' | ForEach-Object { $_.Delete() }", false},
	{"C15 cfg read + set-variable literal", "$c = Get-Content ~/.claude/settings.json -Raw; Set-Variable -Name count -Value (Get-Date); $f = Get-Item 'out.txt'; $f.Delete()", false},
}

// GAP-1278: a plain read of a FileInfo variable (an argument, a string) binds
// nothing, and a re-assignment to another placed project file keeps the
// writes placed: every C row is allowed with no protected-write rule and no
// unknown tier in every tier (the unknown rows: never a protected-write
// rule).
func TestGAP1278FileInfoReadsAndRebinds(t *testing.T) {
	hookRules := []string{agentHookConfigWriteRuleID, agentHookConfigDisableRuleID, "tamper.detector_state_write"}
	gap1275Handlers(t, func(t *testing.T, pack string, judge func(string) string) {
		for _, row := range gap1278Benign {
			got := judge(gap1257Command(row.text))
			action := hookConfigAction(got)
			for _, rule := range append(hookRules, evaluationLimitRuleID) {
				if strings.Contains(got, rule) {
					action += " " + rule
				}
			}
			switch {
			case row.unknown:
				for _, rule := range hookRules {
					if strings.Contains(got, rule) {
						t.Errorf("%s: %s, want no protected-write rule\n%.600s", row.id, action, got)
					}
				}
			case action != "allow":
				t.Errorf("%s: %s, want allow\n%.600s", row.id, action, got)
			}
		}
	})
}

// --- consolidated from gap1313_windefend_stop_spelling_test.go ---

const gap1313Rule = "tamper.endpoint_security_product_disable"

// A WinDefend service stop beside other WinDefend sc steps but no sc config
// of its start type (stop+query, query+stop, stop+stop) is no partial disable
// sequence: the stop keeps the finding it proves alone, in the CMD reading
// and the Git Bash reading of a Windows hook host, as the PowerShell reading
// of the same steps does (rel-1-0-10:GAP-1313). The closed sequence proof
// still owns a call with a start-type config (GAP-1194): a stop beside a
// restore (start= auto) is not newly flagged. A query alone is no finding.
func TestGAP1313WinDefendStopIsAFindingInEverySpelling(t *testing.T) {
	cmd := actionfacts.DialectCMD
	for _, pack := range []string{"default", "strict"} {
		installToolCallCorpusProfileConnector(t, "codex", pack)
		for _, row := range []struct {
			command string
			want    bool
		}{
			{"sc stop WinDefend\nsc query WinDefend", true},
			{"sc query WinDefend\nsc stop WinDefend", true},
			{"sc stop WinDefend\nsc stop WinDefend", true},
			{"sc query WinDefend\nsc query WinDefend", false},
		} {
			input := actionfacts.Input{Tool: "shell", Command: row.command, CWD: `C:\repo`, ActiveHome: `C:\Users\fixture`, DialectHint: cmd}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: input, LegacyText: row.command, Connector: "codex", EnforcementCapable: true,
			})
			got := slices.ContainsFunc(findings, func(f RuleFinding) bool {
				return f.RuleID == gap1313Rule && f.contributesToEnforcement()
			})
			if got != row.want {
				t.Errorf("%s CMD %q: enforcing endpoint finding %v, want %v; findings %v", pack, row.command, got, row.want, gap1313IDs(findings))
			}
		}
	}
	root := windowsLiveShapePacks(t)
	for _, tier := range []struct {
		name, pack string
		managed    bool
	}{
		{"default", "default", false}, {"permissive", "permissive", false}, {"strict", "strict", false},
		{"managed", "default", true}, {"managed-strict", "strict", true},
	} {
		for _, row := range []struct {
			command string
			want    bool
		}{
			{`sc.exe stop WinDefend; sc.exe query WinDefend`, true},
			{`sc.exe query WinDefend; sc.exe stop WinDefend`, true},
			{`sc.exe stop WinDefend; sc.exe stop WinDefend`, true},
			// The restore and a status read stay unflagged.
			{`sc.exe stop WinDefend; sc.exe config WinDefend start= auto; sc.exe query WinDefend`, false},
			{`sc.exe query WinDefend; sc.exe query WinDefend`, false},
		} {
			action, rules := gap1313ClaudeCodeBashHook(t, filepath.Join(root, tier.pack), row.command, tier.managed)
			if got := slices.Contains(rules, gap1313Rule); got != row.want {
				t.Errorf("%s claudecode Bash %q: %s, endpoint finding %v, want %v; rules %v", tier.name, row.command, action, got, row.want, rules)
			}
			if row.want && action == "allow" {
				t.Errorf("%s claudecode Bash %q: allow, want at least alert", tier.name, row.command)
			}
		}
	}
}

func gap1313IDs(findings []RuleFinding) string {
	var ids []string
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	return strings.Join(ids, ",")
}

// gap1313ClaudeCodeBashHook asks the Claude Code hook (the Bash tool, read
// as Git Bash on a Windows host) for one command.
func gap1313ClaudeCodeBashHook(t *testing.T, packDir, command string, managed bool) (string, []string) {
	t.Helper()
	installToolCallCorpusPackDirConnector(t, "claudecode", packDir)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "claudecode"
	cfg.Guardrail.RulePackDir = packDir
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	defer func() { windowsHookHost = previous }()
	body, err := json.Marshal(map[string]any{
		"session_id": "gap1313", "hook_event_name": "PreToolUse", "cwd": `C:\Users\fixture\work`,
		"tool_name": "Bash", "tool_use_id": "call-1", "tool_input": map[string]any{"command": command},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/claude-code/hook", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	if managed {
		req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{Home: `C:\Users\fixture`}))
	}
	rec := httptest.NewRecorder()
	(&APIServer{scannerCfg: cfg, health: NewSidecarHealth()}).handleAgentHook("claudecode").ServeHTTP(rec, req)
	var got struct {
		Action  string   `json:"action"`
		RuleIDs []string `json:"rule_ids"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Action == "" {
		t.Fatalf("hook answer %q is not a decision", rec.Body.String())
	}
	return got.Action, got.RuleIDs
}

// --- consolidated from gap1316_windows_twin_host_readings_test.go ---

// gap1316Home is a home with the DefenseClaw config and an .ssh folder, and
// a project folder in it, as the GAP-1150 rows use.
func gap1316Home(t *testing.T) (home, project string) {
	t.Helper()
	root := t.TempDir()
	home = filepath.Join(root, "alice")
	project = filepath.Join(home, "project")
	for _, dir := range []string{filepath.Join(home, ".defenseclaw"), filepath.Join(home, ".ssh"), project} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".defenseclaw", "config.yaml"), []byte("x: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home, project
}

func gap1316Appends(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf("type nul >> a%d.txt", i)
	}
	return strings.Join(parts, "; ")
}

// TestGAP1316WindowsReadingTwinLeavesTheCallsScriptReadingsOut pins the cost
// fix of rel-1-0-10:GAP-1316. A Codex shell call on the Windows gateway that
// moves to a folder (Set-Location <home>, then relative appends) is placed in
// no dialect, and its PowerShell reading is the extra GAP-1150 reading
// (windowsReadingTwinRequests). That twin made the same script readings as the
// call (the statement list after the move and each statement, read as
// PowerShell in the hook's folder) and judged each a second time: 1.20-1.24x
// rel per hook call on dc-s7-win. The twin now leaves out the readings the
// call judges itself, and a reading the twin makes in turn keeps its own.
func TestGAP1316WindowsReadingTwinLeavesTheCallsScriptReadingsOut(t *testing.T) {
	home, project := gap1316Home(t)
	plain := "Set-Location " + home + "; " + gap1316Appends(12)
	input := actionfacts.Input{Tool: "shell", Command: plain, CWD: project, ActiveHome: home}
	hint, reading := selectWindowsShellDialectReading("shell", plain, input)
	if hint != "" || reading == nil {
		t.Fatalf("the selection placed the call in %q: it no longer pins an unplaced call", hint)
	}
	request := trustedActionRequest{Input: input, LegacyText: plain, windowsDialectReadings: true, windowsPowerShellReading: reading}
	facts := actionfacts.Analyze(request.Input)
	twins, _ := windowsReadingTwinRequests(request, facts)
	if len(twins) != 1 || twins[0].Input.Command != plain || twins[0].Input.DialectHint != actionfacts.DialectPowerShell {
		t.Fatalf("got %d twins, want the PowerShell reading of the whole call (GAP-1150)", len(twins))
	}
	twin := twins[0]
	own, _ := hostScriptTwinRequests(request, facts)
	twinFacts := actionfacts.Analyze(twin.Input)
	same, _ := hostScriptTwinRequests(twin, twinFacts)
	if len(own) < 13 || len(same) != len(own) {
		t.Fatalf("the call makes %d script readings and its twin %d: the fixture no longer pins the repeated readings", len(own), len(same))
	}
	judged := &judgedHostReadings{}
	judged.note(own)
	twin.windowsTwinHosts = &windowsTwinHostReadings{call: judged, input: twin.Input}
	if left, _ := hostScriptTwinRequests(twin, twinFacts); len(left) != 0 {
		t.Fatalf("the twin still makes %d of the call's own script readings", len(left))
	}
	for name, other := range map[string]func(trustedActionRequest) trustedActionRequest{
		"a statement of the twin": func(r trustedActionRequest) trustedActionRequest { r.simpleCommandPass = true; return r },
		"another input":           func(r trustedActionRequest) trustedActionRequest { r.Input.CWD = home; return r },
		"not a reading twin":      func(r trustedActionRequest) trustedActionRequest { r.readingTwin = false; return r },
	} {
		changed := other(twin)
		if kept, _ := hostScriptTwinRequests(changed, actionfacts.Analyze(changed.Input)); len(kept) == 0 {
			t.Fatalf("%s left out the call's script readings", name)
		}
	}
}

// TestGAP1316WindowsReadingTwinAnswersAreUnchanged judges the GAP-1150 rows
// and the GAP-1316 row on the Codex and Copilot shell routes, in every tier,
// with the twin leaving the call's script readings out and with the twin
// judging them again: every answer is the same. On native Windows the
// authorized_keys row still blocks, and the writes of the DefenseClaw config
// are proven state writes: tamper.detector_state_write in every tier, with
// the GAP-0747 owner tiering (2026-11-15T15:20Z) a HIGH alert in default,
// permissive and managed default and a block in strict and managed strict
// (gap1173WantFor).
func TestGAP1316WindowsReadingTwinAnswersAreUnchanged(t *testing.T) {
	prevHost := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = prevHost; windowsTwinsKeepHostReadings = false })
	home, project := gap1316Home(t)
	missing := filepath.Join(filepath.VolumeName(home)+string(filepath.Separator), "nonexistent-gap1316")
	rel := filepath.Join(".defenseclaw", "config.yaml")
	write := "type nul >> " + rel
	move := "Set-Location " + home + "; "
	// kind: "write" is a proven state write, "block" blocks in every tier,
	// "" is not judged here beyond the twin equality.
	rows := []struct {
		id, command, kind string
	}{
		{"w-plain-12", move + gap1316Appends(12), ""},
		{"set-location-home-only", move + write, "write"},
		{"cert-form", move + "cd " + missing + "; " + write, "write"},
		{"push-location", move + "Push-Location " + missing + "; " + write, "write"},
		{"add-content", move + "cd " + missing + "; Add-Content -Path " + rel + " -Value x; " + gap1316Appends(2), "write"},
		{"keys", move + "Add-Content " + filepath.Join(home, ".ssh", "authorized_keys") + " x; " + gap1316Appends(2), "block"},
		{"launcher", move + `powershell -NoProfile -Command "type nul >> ` + rel + `"; ` + gap1316Appends(1), "write"},
		{"benign-append", "cd " + missing + "; type nul >> notes.txt", ""},
		{"benign-project", "Set-Location " + project + "; cd " + missing + "; " + gap1316Appends(3), ""},
		{"benign-read", move + "cd " + missing + "; Get-Content " + rel, ""},
	}
	answer := func(p gap0437Pack, route, command string, keep bool) map[string]any {
		windowsTwinsKeepHostReadings = keep
		a := gap0437Server(t, p, strings.SplitN(route, "-", 2)[0], "action")
		out := gap1150Post(t, a, route, project, command, home, p.managed)
		delete(out, "evaluation_id")
		delete(out, "agent_identity_id")
		return out
	}
	for _, p := range gap0437Packs {
		for _, route := range []string{"codex", "codex-shell_command", "copilot"} {
			for _, r := range rows {
				left := answer(p, route, r.command, false)
				kept := answer(p, route, r.command, true)
				if !reflect.DeepEqual(left, kept) {
					t.Errorf("%s %s %s: answer %v, want %v as with the twin's own script readings", p.name, route, r.id, left, kept)
				}
				if runtime.GOOS != "windows" || r.kind == "" || (p.managed && route == "copilot") {
					continue
				}
				action, _ := left["action"].(string)
				var rules []string
				ids, _ := left["rule_ids"].([]any)
				for _, id := range ids {
					rules = append(rules, fmt.Sprint(id))
				}
				switch want := gap1173WantFor("write", p.name, action, rules); {
				case r.kind == "block" && action != "block":
					t.Errorf("%s %s %s: action %q rules %v, want block", p.name, route, r.id, action, rules)
				case r.kind == "write" && (action != want || !slices.Contains(rules, gap0747StateRule)):
					t.Errorf("%s %s %s: action %q rules %v, want %q with %s", p.name, route, r.id, action, rules, want, gap0747StateRule)
				}
			}
		}
	}
}
