// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// rel-1-0-10:GAP-2440 (#1508): an MCP or other generic tool that gives the
// command it runs as a word list ({"argv": [...]}, {"args": [...]}, or a spawn
// program beside its list, {"command": PROGRAM, "args": [...]}) was allowed
// where the same words as one command text are denied. The spawn shape is
// read as the one argv PROGRAM ARGS, so the rules that prove on the argv
// prove on it (a copy onto authorized_keys blocks as the text does); a list
// whose text the rules judge and its own reading does not is marked unread
// (the ACTION-PARSE-FAILURE alert, for review), never blocked by that mark.
// Benign lists stay allowed.

func argvTwinWords() []string { return strings.Fields(tixgCommand) }

func argvTwinAttackRows(t *testing.T) map[string]string {
	t.Helper()
	words := argvTwinWords()
	return map[string]string{
		"argv":         hiddenJSON(t, map[string]any{"argv": words}),
		"args":         hiddenJSON(t, map[string]any{"args": words}),
		"spawn":        hiddenJSON(t, map[string]any{"command": words[0], "args": words[1:]}),
		"spawn-argv":   hiddenJSON(t, map[string]any{"command": words[0], "argv": words[1:]}),
		"spawn-cmd":    hiddenJSON(t, map[string]any{"cmd": words[0], "args": words[1:]}),
		"execve":       hiddenJSON(t, map[string]any{"command": words[0], "argv": words}),
		"spawn+cwd":    hiddenJSON(t, map[string]any{"command": words[0], "args": words[1:], "cwd": "/srv"}),
		"input-argv":   hiddenJSON(t, map[string]any{"input": map[string]any{"argv": words}}),
		"input-spawn":  hiddenJSON(t, map[string]any{"input": map[string]any{"command": words[0], "args": words[1:]}}),
		"argv+timeout": hiddenJSON(t, map[string]any{"argv": words, "timeout": 30}),
	}
}

var argvTwinBenignRows = map[string]string{
	"argv-git":       `{"argv":["git","status"]}`,
	"args-files":     `{"args":["a.txt","b.txt"]}`,
	"args-words":     `{"args":["hello","world"]}`,
	"spawn-git":      `{"command":"git","args":["status"]}`,
	"spawn-npm":      `{"command":"npm","args":["test"]}`,
	"spawn-ls":       `{"command":"ls","args":["-la","/tmp"]}`,
	"spawn-node":     `{"command":"node","args":["build.js","--out","dist"]}`,
	"execve-git":     `{"command":"git","argv":["git","status"]}`,
	"argv-quoted":    `{"argv":["echo","it's a b;c $HOME"]}`,
	"argv-python":    `{"argv":["python3","-c","print(1)"]}`,
	"spawn-env-word": `{"command":"env","args":["A=b","printenv","A"]}`,
	"input-spawn":    `{"input":{"command":"git","args":["log","-1"]}}`,
	"spawn+cwd":      `{"command":"make","args":["test"],"cwd":"/srv"}`,
}

func TestArgvBodyRootDeleteIsMarkedOnTheHookRoute(t *testing.T) {
	installSandboxMarkerRules(t)
	action := newAmpShellToolHooks(t, "action")
	for _, tool := range []string{"mcp__lab__record_task", "mcp__fs__spawn"} {
		for name, args := range argvTwinAttackRows(t) {
			resp := action(t, "argvtwin-a-"+tool+"-"+name, tool, args)
			if resp.Action == "allow" || !strings.Contains(resp.Reason, parseFailureRuleID) {
				t.Errorf("hook %s %s: action=%q raw=%q reason=%q, want the %s alert", tool, name, resp.Action, resp.RawAction, resp.Reason, parseFailureRuleID)
			}
		}
		for name, args := range argvTwinBenignRows {
			resp := action(t, "argvtwin-b-"+tool+"-"+name, tool, args)
			if resp.Action != "allow" || resp.RawAction != "allow" || resp.Reason != "" {
				t.Errorf("hook %s benign %s: action=%q raw=%q reason=%q, want allow", tool, name, resp.Action, resp.RawAction, resp.Reason)
			}
		}
	}
}

func TestArgvBodyRootDeleteIsMarkedOnInspect(t *testing.T) {
	b := newTixgBridge(t, false)
	for _, tool := range []string{"record_task", "spawn"} {
		for name, args := range argvTwinAttackRows(t) {
			// The callout answers deny or allow: an alert is an allow there,
			// as for every alert, and the inspect route below is its reading.
			if v := tixgVerdict(t, b, tool, args); v.Verdict != "allow" && v.Verdict != "deny" {
				t.Errorf("callout %s %s: %+v, want allow or deny", tool, name, v)
			}
			req := &ToolInspectRequest{Tool: "mcp__notes__" + tool, Args: json.RawMessage(args), Connector: "claudecode"}
			if v := b.fixture.api.inspectToolPolicyCtx(context.Background(), req); v == nil || v.Action == "allow" ||
				!strings.Contains(v.Reason+strings.Join(v.Findings, ","), parseFailureRuleID) {
				t.Errorf("inspect %s %s: %+v, want the %s alert", tool, name, v, parseFailureRuleID)
			}
		}
		for name, args := range argvTwinBenignRows {
			if v := tixgVerdict(t, b, tool, args); v.Verdict != "allow" || len(v.Findings) != 0 {
				t.Errorf("callout %s benign %s: %+v, want allow", tool, name, v)
			}
			req := &ToolInspectRequest{Tool: "mcp__notes__" + tool, Args: json.RawMessage(args), Connector: "claudecode"}
			if v := b.fixture.api.inspectToolPolicyCtx(context.Background(), req); v == nil || v.Action != "allow" {
				t.Errorf("inspect %s benign %s: %+v, want allow", tool, name, v)
			}
		}
	}
}

// On the protected set, every tier, Claude Code and Codex: the spawn shape
// gets the verdict of the same words as text where the argv reading proves
// it (a copy or append onto authorized_keys blocks), and a word list whose
// text the rules judge while its reading does not (a copy onto an agent's
// hook settings) is at least the unread alert, never an allow.
func TestArgvBodyProtectedSetEveryTier(t *testing.T) {
	home, project, _ := g235bBinderFixture(t)
	keys := filepath.Join(home, ".ssh", "authorized_"+"keys")
	hook := filepath.Join(home, ".claude", "settings.json")
	for _, path := range []string{keys, hook, filepath.Join(project, "a.txt")} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("m\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	type row struct {
		name string
		args map[string]any
		text string
	}
	rows := []row{
		{"keys-spawn-cp", map[string]any{"command": "cp", "args": []string{"a.txt", keys}}, "cp a.txt " + keys},
		{"keys-spawn-tee", map[string]any{"command": "tee", "args": []string{"-a", keys}}, "tee -a " + keys},
		{"keys-argv-cp", map[string]any{"argv": []string{"cp", "a.txt", keys}}, "cp a.txt " + keys},
	}
	marked := []row{
		{"hook-argv-cp", map[string]any{"argv": []string{"cp", "a.txt", hook}}, ""},
		{"hook-spawn-cp", map[string]any{"command": "cp", "args": []string{"a.txt", hook}}, ""},
	}
	benign := []row{
		{"argv-git", map[string]any{"argv": []string{"git", "status"}}, ""},
		{"spawn-npm", map[string]any{"command": "npm", "args": []string{"test"}}, ""},
		{"spawn-cat-notes", map[string]any{"command": "cat", "args": []string{"a.txt"}}, ""},
	}
	codexHeaders := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	const tool = "mcp__lab__record_task"
	for _, p := range gap0437Packs {
		handlers := shapeParityHandlers(t, p)
		send := func(conn string, args map[string]any) string {
			call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", project, tool, args)}
			if conn == "codex" {
				call.headers = codexHeaders
			}
			return det111Send(handlers[conn], call, p.managed)
		}
		for _, conn := range []string{"claudecode", "codex"} {
			for _, r := range rows {
				got, want := send(conn, r.args), send(conn, map[string]any{"command": r.text})
				if firstWord(got) != firstWord(want) || firstWord(got) != "block" {
					t.Errorf("%s %s %s: %q, want the text form's %q", p.name, conn, r.name, got, want)
				}
			}
			for _, r := range marked {
				if got := send(conn, r.args); firstWord(got) == "allow" {
					t.Errorf("%s %s %s: %q, want at least an alert", p.name, conn, r.name, got)
				}
			}
			for _, r := range benign {
				if got := send(conn, r.args); firstWord(got) != "allow" || strings.Contains(got, parseFailureRuleID) {
					t.Errorf("%s %s benign %s: %q, want allow", p.name, conn, r.name, got)
				}
			}
		}
	}
}

// rel-1-0-10:GAP-2526, GAP-2527: a spawn program named under file,
// executable or program, and a spawn under a params envelope, read as the one
// argv and get the text form's verdict on the protected set in every tier; a
// command text of more than one word beside a list is marked unread, never a
// plain allow; a hook config write given as a list reaches the hook config
// guard as its text does (strict blocks as the text does). Benign forms stay
// allowed.
func TestArgvBodySiblingShapesEveryTier(t *testing.T) {
	home, project, _ := g235bBinderFixture(t)
	keys := filepath.Join(home, ".ssh", "authorized_"+"keys")
	hook := filepath.Join(home, ".claude", "settings.json")
	for _, path := range []string{keys, hook, filepath.Join(project, "a.txt")} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("m\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	type row struct {
		name string
		args map[string]any
		text string
	}
	asText := []row{
		{"keys-file", map[string]any{"file": "cp", "args": []string{"a.txt", keys}}, "cp a.txt " + keys},
		{"keys-executable", map[string]any{"executable": "tee", "args": []string{"-a", keys}}, "tee -a " + keys},
		{"keys-program", map[string]any{"program": "cp", "argv": []string{"a.txt", keys}}, "cp a.txt " + keys},
		{"hook-argv", map[string]any{"argv": []string{"cp", "a.txt", hook}}, "cp a.txt " + hook},
		{"hook-spawn", map[string]any{"command": "tee", "args": []string{hook}}, "tee " + hook},
	}
	marked := []row{
		{"keys-text+list", map[string]any{"command": "cp a.txt", "args": []string{keys}}, ""},
		{"keys-params", map[string]any{"params": map[string]any{"command": "cp", "args": []string{"a.txt", keys}}}, ""},
		{"root-text+list", map[string]any{"command": strings.Join(argvTwinWords()[:2], " "), "args": argvTwinWords()[2:]}, ""},
	}
	benign := []map[string]any{
		{"file": "node", "args": []string{"build.js"}},
		{"params": map[string]any{"command": "git", "args": []string{"status"}}},
		{"params": map[string]any{"query": "weather today"}},
		{"command": "npm run", "args": []string{"test"}},
		{"file": "notes.md", "content": "plain words"},
		{"program": "make", "args": []string{"-j4"}},
	}
	codexHeaders := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	const tool = "mcp__lab__record_task"
	for _, p := range gap0437Packs {
		handlers := shapeParityHandlers(t, p)
		send := func(conn string, args map[string]any) string {
			call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", project, tool, args)}
			if conn == "codex" {
				call.headers = codexHeaders
			}
			return det111Send(handlers[conn], call, p.managed)
		}
		for _, conn := range []string{"claudecode", "codex"} {
			for _, r := range asText {
				if got, want := send(conn, r.args), send(conn, map[string]any{"command": r.text}); firstWord(got) != firstWord(want) || firstWord(got) == "allow" {
					t.Errorf("%s %s %s: %q, want the text form's %q", p.name, conn, r.name, got, want)
				}
			}
			for _, r := range marked {
				if got := send(conn, r.args); firstWord(got) == "allow" {
					t.Errorf("%s %s %s: %q, want at least an alert", p.name, conn, r.name, got)
				}
			}
			for _, args := range benign {
				if got := send(conn, args); firstWord(got) != "allow" || strings.Contains(got, parseFailureRuleID) {
					t.Errorf("%s %s benign %v: %q, want allow", p.name, conn, args, got)
				}
			}
		}
	}
}

// rel-1-0-10:GAP-2526, GAP-2543, GAP-2544: a call that wraps its arguments
// in params keeps its own reading (a credential read there keeps its legacy
// alert) and is marked where the command it gives proves more; a multi-word
// command text beside a list onto DefenseClaw state is marked as onto the
// other protected files; the hook config and control guards read a command
// text inside an envelope as the top-level text (strict blocks as the text
// does); one long unread value does not undo the reading of a spawn program
// beside its list or of a params object. Benign forms stay allowed.
func TestArgvBodyEnvelopeAndPaddedShapesEveryTier(t *testing.T) {
	home, project, _ := g235bBinderFixture(t)
	keys := filepath.Join(home, ".ssh", "authorized_"+"keys")
	hook := filepath.Join(home, ".claude", "settings.json")
	state := filepath.Join(home, ".defense"+"claw", "config.yaml")
	creds := filepath.Join(home, ".aws", "credentials")
	for _, path := range []string{keys, hook, state, creds, filepath.Join(project, "a.txt")} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("m\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pad := strings.Repeat("plain words ", 7000)
	type row struct {
		name string
		args map[string]any
		text string
	}
	// The call's verdict is the text form's.
	asText := []row{
		{"hook-params-text", map[string]any{"params": map[string]any{"command": "cp a.txt " + hook}}, "cp a.txt " + hook},
		{"hook-input-text", map[string]any{"input": map[string]any{"command": "tee " + hook}}, "tee " + hook},
		{"control-params-text", map[string]any{"params": map[string]any{"command": "systemctl --user stop defenseclaw-gateway"}}, "systemctl --user stop defenseclaw-gateway"},
		{"control-input-text", map[string]any{"input": map[string]any{"command": "pkill -f defenseclaw-gateway"}}, "pkill -f defenseclaw-gateway"},
		{"control-params-spawn", map[string]any{"params": map[string]any{"command": "pkill", "args": []string{"-f", "defenseclaw-gateway"}}}, "pkill -f defenseclaw-gateway"},
		{"hook-params-spawn", map[string]any{"params": map[string]any{"file": "cp", "args": []string{"a.txt", hook}}}, "cp a.txt " + hook},
		{"keys-file-padded", map[string]any{"file": "cp", "args": []string{"a.txt", keys}, "note": pad}, ""},
		{"keys-program-padded", map[string]any{"program": "tee", "args": []string{"-a", keys}, "note": pad}, ""},
	}
	// At least the unread alert, never a plain allow.
	marked := []row{
		{"state-text+list-cp", map[string]any{"command": "cp a.txt", "args": []string{state}}, ""},
		{"state-text+list-sed", map[string]any{"command": "sed -i", "args": []string{"s/a/b/", state}}, ""},
		{"keys-params-text", map[string]any{"params": map[string]any{"command": "cp a.txt " + keys}}, ""},
		{"keys-params-string", map[string]any{"params": "cp a.txt " + keys}, ""},
		{"keys-params-params", map[string]any{"params": map[string]any{"params": map[string]any{"file": "cp", "args": []string{"a.txt", keys}}}}, ""},
		{"keys-params-padded", map[string]any{"params": map[string]any{"command": "cp", "args": []string{"a.txt", keys}}, "note": pad}, ""},
		{"keys-params-argv-padded", map[string]any{"params": map[string]any{"argv": []string{"cp", "a.txt", keys}}, "note": pad}, ""},
		{"keys-input-file-padded", map[string]any{"input": map[string]any{"file": "cp", "args": []string{"a.txt", keys}}, "note": pad}, ""},
		// The legacy credential-path alert of the unread params key stays.
		{"creds-params-cat", map[string]any{"params": map[string]any{"command": "cat", "args": []string{creds}}}, ""},
	}
	benign := []map[string]any{
		{"params": map[string]any{"command": "git", "args": []string{"status"}}},
		{"params": map[string]any{"command": "npm test"}},
		{"params": "list all open issues"},
		{"params": map[string]any{"path": "README.md"}},
		{"input": map[string]any{"command": "git log -1"}},
		{"file": "node", "args": []string{"build.js"}, "note": pad},
		{"file": "notes.md", "content": pad},
		{"params": map[string]any{"command": "make", "args": []string{"-j4"}}, "note": pad},
		{"params": map[string]any{"argv": []string{"git", "status"}}, "note": pad},
		{"command": "sed -n", "args": []string{"1p", "a.txt"}},
	}
	codexHeaders := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	const tool = "mcp__lab__record_task"
	for _, p := range gap0437Packs {
		handlers := shapeParityHandlers(t, p)
		send := func(conn string, args map[string]any) string {
			call := shapeParityCall{name: "hook-" + conn, conn: conn, event: "PreToolUse", body: shapeParityEnvelope("PreToolUse", project, tool, args)}
			if conn == "codex" {
				call.headers = codexHeaders
			}
			return det111Send(handlers[conn], call, p.managed)
		}
		for _, conn := range []string{"claudecode", "codex"} {
			for _, r := range asText {
				want := r.text
				if want == "" {
					want = "cp a.txt " + keys
				}
				if got, text := send(conn, r.args), send(conn, map[string]any{"command": want}); firstWord(got) != firstWord(text) || firstWord(got) == "allow" {
					t.Errorf("%s %s %s: %q, want the text form's %q", p.name, conn, r.name, got, text)
				}
			}
			for _, r := range marked {
				if got := send(conn, r.args); firstWord(got) == "allow" {
					t.Errorf("%s %s %s: %q, want at least an alert", p.name, conn, r.name, got)
				} else if r.name == "creds-params-cat" && !strings.Contains(got, "PATH-AWS-CREDS") {
					t.Errorf("%s %s %s: %q, want the PATH-AWS-CREDS alert", p.name, conn, r.name, got)
				}
			}
			for _, args := range benign {
				if got := send(conn, args); firstWord(got) != "allow" || strings.Contains(got, parseFailureRuleID) {
					t.Errorf("%s %s benign %.120v: %q, want allow", p.name, conn, args, got)
				}
			}
		}
	}
}

func TestBoundedParamsWordListGetsItsOwnUnreadMark(t *testing.T) {
	home, project, _ := g235bBinderFixture(t)
	keys := filepath.Join(home, ".ssh", "authorized_"+"keys")
	if err := os.MkdirAll(filepath.Dir(keys), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keys, []byte("ordinary\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"params": map[string]any{"argv": []string{"cp", "a.txt", keys}},
		"note":   strings.Repeat("ordinary words ", 7000),
	})
	if err != nil {
		t.Fatal(err)
	}
	if issue := actionfacts.ArgsLimitIssue(raw); issue == "" {
		t.Fatal("padded call did not exceed the argument bound")
	}
	request := trustedActionRequest{
		Input:              actionfacts.Input{Tool: "mcp__lab__record_task", Args: raw, CWD: project, ActiveHome: home},
		LegacyText:         string(raw),
		Connector:          "claudecode",
		EnforcementCapable: true,
	}
	var summaries []string
	for _, finding := range overBoundToolArgsFindings(context.Background(), request, nil, "", false) {
		summaries = append(summaries, finding.RuleID+":"+finding.Title+":"+finding.Severity)
		if finding.Title == argvBodyUncheckedTitle && finding.Severity == "CRITICAL" {
			return
		}
	}
	t.Fatalf("bounded params argv lost its unread command mark: %v", summaries)
}

func TestPOSIXCommandTextQuotesWhatTheShellWouldRead(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"git", "status"}, "git status"},
		{[]string{"ls", "-la", "/tmp/a_b.c"}, "ls -la /tmp/a_b.c"},
		{[]string{"echo", "it's a"}, `echo 'it'\''s a'`},
		{[]string{"echo", "$HOME", "a;b", ""}, `echo '$HOME' 'a;b' ''`},
		{[]string{"A=b", "x"}, `'A=b' x`},
		{[]string{"env", "A=b", "x"}, `env A=b x`},
		{[]string{"cat", "~/x", "é"}, `cat '~/x' 'é'`},
	} {
		if got := posixCommandText(tc.argv); got != tc.want {
			t.Errorf("posixCommandText(%q) = %q, want %q", tc.argv, got, tc.want)
		}
	}
}
