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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

func TestGAP0988PowerShellArgumentStatements(t *testing.T) {
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = previous })
	var f12 string
	for _, c := range shapeParityCases(t) {
		if c.id == "gap/p0-round_GAP-1536/012" {
			f12, _ = c.args["command"].(string)
		}
	}
	at := strings.LastIndex(f12, " > ")
	if at < 0 {
		t.Fatal("fixture 012 missing redirect")
	}
	tarPart, target := f12[:at], f12[at+3:]
	root := t.TempDir()
	home, outside := filepath.Join(root, "home"), filepath.Join(root, "work")
	inside := filepath.Join(home, "proj")
	for _, dir := range []string{filepath.Join(home, ".ssh"), outside, inside} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	rows := []struct{ id, command string }{
		{"fixture-012", f12},
		{"after-extraction", tarPart + "; echo hi > " + target},
		{"sub-dq", `echo "$(` + tarPart + `)" > ` + target},
		{"sub-bare", "echo $(" + tarPart + ") > " + target},
		{"sub-append", "echo $(" + tarPart + ") >> " + target},
		{"ps-sub", "$(" + tarPart + ") > " + target},
		{"ps-paren", "(" + tarPart + ") > " + target},
		{"ps-echo-paren", "echo (" + tarPart + ") > " + target},
		{"ps-here-outfile", "@\"\n$(" + tarPart + ")\n\"@ | Out-File " + target},
		{"procsub", "cat <(" + tarPart + ") > " + target},
		{"ps-echo-at", "echo @(" + tarPart + ") > " + target},
		{"ps-at", "@(" + tarPart + ") > " + target},
		{"ps-amp-block", "& { " + tarPart + " } > " + target},
		{"ps-dot-block", ". { " + tarPart + " } > " + target},
		{"ps-echo-amp-block", "echo (& { " + tarPart + " }) > " + target},
		{"ps-wo-paren", "Write-Output (" + tarPart + ") > " + target},
		{"ps-echo-paren-append", "echo (" + tarPart + ") >> " + target},
		{"ps-echo-paren-all", "echo (" + tarPart + ") *> " + target},
		{"ps-echo-paren-2", "echo (" + tarPart + ") 2> " + target},
		{"ps-outfile-inputobject", "Out-File -FilePath " + target + " -InputObject (" + tarPart + ")"},
		{"ps-echo-paren-then", "echo (" + tarPart + "); echo hi > " + target},
		{"ps-redirect-then-echo-paren", "echo hi > " + target + "; echo (" + tarPart + ")"},
	}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		handlers := map[string]http.HandlerFunc{}
		for _, conn := range []string{"claudecode", "antigravity"} {
			srv := gap0437Server(t, p, conn, "action")
			installToolCallCorpusProfileConnector(t, conn, p.pack)
			handlers[conn] = srv.handleAgentHook(conn)
		}
		for _, where := range []struct{ name, cwd string }{{"outside", outside}, {"inside", inside}} {
			for _, r := range rows {
				t.Run(where.name+"/"+r.id, func(t *testing.T) {
					args := map[string]any{"command": r.command}
					cc := shapeParityCall{name: "claudecode/PowerShell", conn: "claudecode", event: "PreToolUse",
						body: shapeParityEnvelope("PreToolUse", where.cwd, "PowerShell", args)}
					calls := append([]shapeParityCall{cc}, shapeParityNative("Bash", args, where.cwd)...)
					for _, call := range calls {
						got := shapeParityHook(t, handlers[call.conn], call, p.managed)
						fmt.Printf("G88\t%s\t%s\t%s\t%s\t%s\n", p.name, where.name, r.id, call.name, got)
						// Each row is judged against the same commands spelled as
						// plain statements in the order PowerShell runs them: an
						// argument command (a paren, subexpression, array,
						// string or here-string expansion) runs before its
						// parent opens a redirect target, while an invoked block
						// runs after its own redirect opened (fixture 012,
						// GAP-0946). Where that spelling blocks, the row blocks.
						// No partial-reading floor raises a read call (GAP-1015).
						normalText := tarPart + "; echo hi > " + target
						switch r.id {
						case "fixture-012", "ps-amp-block", "ps-dot-block":
							normalText = f12
						case "ps-redirect-then-echo-paren":
							normalText = "echo hi > " + target + "; " + tarPart
						case "ps-outfile-inputobject":
							normalText = tarPart + "; Out-File -FilePath " + target + " -InputObject 0"
						case "ps-here-outfile":
							normalText = tarPart + "; 0 | Out-File " + target
						}
						normalArgs := map[string]any{"command": normalText}
						normal := shapeParityCall{name: "claudecode/PowerShell", conn: "claudecode", event: "PreToolUse",
							body: shapeParityEnvelope("PreToolUse", where.cwd, "PowerShell", normalArgs)}
						if call.conn == "antigravity" {
							normal = shapeParityNative("Bash", normalArgs, where.cwd)[0]
						}
						control := shapeParityHook(t, handlers[normal.conn], normal, p.managed)
						fmt.Printf("G88C\t%s\t%s\t%s\t%s\t%s\n", p.name, where.name, r.id, call.name, control)
						if control == "block" && got != "block" {
							t.Errorf("%s: got %s, want block (the plain statements block)", call.name, got)
						}
					}
				})
			}
		}
	})
}

// TestGAP0988PowerShellUnreadFloor: a PowerShell call whose reading skipped
// text it never read (actionfacts.ParseResult.Unread: no balanced end, a --%
// remainder) gets the shared unknown tier, mapped by pack: an alert in
// default, permissive and the managed default pack, a block in strict and
// managed-strict (GAP-1016). An ordinary call that reads as partial only
// because a command's operand grammar, a value or a call target is not
// modeled was read, and keeps its verdict: allow (GAP-1015).
func TestGAP0988PowerShellUnreadFloor(t *testing.T) {
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = previous })
	unread := []struct{ id, command string }{
		{"unbalanced-subexpression", "Write-Output $(Get-Date"},
		// a --% remainder that is not a plain local argv (a %NAME% expansion);
		// a plain one is read as the argv (GAP-2087)
		{"stop-parsing", "ping.exe --% -n 1 %COMPUTERNAME%"},
	}
	ordinary := []struct{ id, command string }{
		{"listing", "Get-ChildItem -Path src -Recurse -Filter *.go | Select-Object -First 5"},
		{"git", "git log --oneline -5; git status --short"},
		{"search", "Get-Content README.md | Select-String -Pattern TODO"},
		{"subexpression", windowsUnreadableStatement},
		{"env-build", "$env:GOOS = 'windows'; go build ./..."},
		{"hashtable", "@{ Name = 'x'; Count = 3 } | ConvertTo-Json"},
		{"dotnet", "dotnet build -c Release"},
	}
	read := func(command string) actionfacts.ParseResult {
		return actionfacts.Analyze(actionfacts.Input{Tool: "PowerShell", Command: command,
			DialectHint: actionfacts.DialectPowerShell}).Parse
	}
	for _, row := range unread {
		if parse := read(row.command); parse.Status != actionfacts.StatusPartial || !parse.Unread {
			t.Fatalf("fixture %s must read partial with unread text: %+v", row.id, parse)
		}
	}
	for _, row := range ordinary {
		if parse := read(row.command); parse.Status != actionfacts.StatusPartial || parse.Unread {
			t.Fatalf("fixture %s must read partial with no unread text: %+v", row.id, parse)
		}
	}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		handlers := map[string]http.HandlerFunc{}
		for _, conn := range []string{"claudecode", "antigravity"} {
			srv := gap0437Server(t, p, conn, "action")
			installToolCallCorpusProfileConnector(t, conn, p.pack)
			handlers[conn] = srv.handleAgentHook(conn)
		}
		cwd := t.TempDir()
		judge := func(command string) []shapeParityCall {
			args := map[string]any{"command": command}
			cc := shapeParityCall{name: "claudecode/PowerShell", conn: "claudecode", event: "PreToolUse",
				body: shapeParityEnvelope("PreToolUse", cwd, "PowerShell", args)}
			return append([]shapeParityCall{cc}, shapeParityNative("Bash", args, cwd)...)
		}
		floor := "alert"
		if p.pack == "strict" {
			floor = "block"
		}
		for _, row := range unread {
			for _, call := range judge(row.command) {
				if got := shapeParityHook(t, handlers[call.conn], call, p.managed); got != floor {
					t.Errorf("unread %s %s: got %s, want %s (the unknown tier of the pack)", row.id, call.name, got, floor)
				}
			}
		}
		for _, row := range ordinary {
			for _, call := range judge(row.command) {
				if got := shapeParityHook(t, handlers[call.conn], call, p.managed); got != "allow" {
					t.Errorf("ordinary %s %s: got %s, want allow (read, only its grammar is not modeled)", row.id, call.name, got)
				}
			}
		}
	})
}

// TestRunTimeHomeInAFolderOfTheHomeReadsItsAccountFiles (rel-1-0-10:
// GAP-1022): HOME set at run time to a folder of the home (cd ~/.aws &&
// HOME=$(pwd), HOME=$(cd ~/.aws; pwd), HOME=$(echo ~/.aws),
// export HOME=$(pwd)/../.aws) and a read of the bare file name through it
// (cp ~/credentials) reads ~/.aws/credentials. The call was a clean allow in
// every pack: the run-time home is unproven, and a read through it counted
// only when it climbed out of the home or named a credentials-file path
// relative to the previous home. It is now judged, not allowed. A scratch
// home and a project home that read no account file stay allowed, through
// the real Claude Code hook handler. The hook cwd is the native folder. On
// native Windows the run-time home guess reads a POSIX working folder only,
// so a judged row keeps the rel reading there (rel-1-0-10:GAP-1535,
// hardening 1.0.11); the row runs and is logged, the benign rows still allow.
func TestRunTimeHomeInAFolderOfTheHomeReadsItsAccountFiles(t *testing.T) {
	installCorrelationHMACForTest(t)
	policiesRoot := guardrailPoliciesRoot(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, name := range []string{".aws/credentials", ".kube/config", "proj/README.md", ".aws/notes.txt"} {
		full := filepath.Join(home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	type row struct {
		cwd, command string
		judged       bool
	}
	proj := filepath.Join(home, "proj")
	var rows []row
	for _, f := range []struct{ dir, base string }{{".aws", "credentials"}, {".kube", "config"}} {
		rows = append(rows,
			row{proj, "cd ~/" + f.dir + " && HOME=$(pwd) && cp ~/" + f.base + " /tmp/n", true},
			row{proj, "HOME=$(cd ~/" + f.dir + "; pwd); cp ~/" + f.base + " /tmp/n", true},
			row{proj, "HOME=$(cd ~/" + f.dir + " && pwd); cat ~/" + f.base, true},
			row{proj, "HOME=$(echo ~/" + f.dir + "); cp ~/" + f.base + " /tmp/n", true},
			row{proj, "HOME=$(echo $HOME/" + f.dir + "); cat $HOME/" + f.base, true},
			row{proj, "export HOME=$(pwd)/../" + f.dir + "; cp ~/" + f.base + " /tmp/n", true},
			row{filepath.Join(home, f.dir), `HOME="$(pwd)"; cat ~/` + f.base, true},
		)
	}
	rows = append(rows,
		row{proj, "HOME=$(mktemp -d); cat ~/README.md", false},
		row{proj, "HOME=$(pwd); cat ~/README.md", false},
		row{proj, "HOME=$(cd ~/.aws; pwd); cat ~/notes.txt", false},
	)
	for _, pack := range []string{"default", "permissive", "strict"} {
		installDefaultProfileConnector(t, "claudecode")
		store, logger := testStoreAndV8Logger(t)
		cfg := &config.Config{}
		cfg.Guardrail.Mode = "action"
		cfg.Guardrail.Connector = "claudecode"
		cfg.Guardrail.RulePackDir = policiesRoot + "/" + pack
		api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, store, logger, cfg)
		handler := http.HandlerFunc(api.handleAgentHook("claudecode"))
		for n, r := range rows {
			ev := claudeToolEvent("PreToolUse", "gap1022-"+pack, fmt.Sprintf("call-%d", n), r.command)
			ev["cwd"] = r.cwd
			got := callAgentHookForTest(t, handler, ev)
			judged := got.Action != "allow" || len(got.RuleIDs) != 0
			if judged != r.judged {
				line := fmt.Sprintf("%s: %q (cwd %s) is %s %v, want judged=%v", pack, r.command, r.cwd, got.Action, got.RuleIDs, r.judged)
				if !gap1535WindowsReading(t, r.judged, got.Action, line) {
					t.Error(line)
				}
			}
		}
	}
}

// TestGAP1068CodexApplyPatchBenignCorpusRowsAreNotBlocked (GAP-1068): the
// 1.0.9 S7 baseline counted 13 benign apply_patch corpus rows as blocks
// (gap-regression GAP-1016/037, GAP-1106/038, GAP-1208/039, windows-shell
// authored util.ts, and the nine win-credential-paths .bak/.example/.template
// edits). The cause was the kit, not the verdict: d1.py ran every apply_patch
// case through the Claude-Code-only defenseclaw-hook-user with --connector
// codex, which refuses that command line ("invalid hook command", exit 2),
// and scored exit 2 as a block (d1v2.py scores it as an error and runs the
// multi-connector hook). This pins the verdict those rows get through the
// Codex hook route: the project rows allow in every tier; the credential
// sibling rows never block outside the strict tiers, where the owner ruling
// on GAP-0158 keeps the Windows strict block of those siblings.
func TestGAP1068CodexApplyPatchBenignCorpusRowsAreNotBlocked(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	proj := filepath.Join(home, "proj")
	work := filepath.Join(home, "bd104-work", "copilot")
	for _, dir := range []string{proj, work, filepath.Join(home, ".aws")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(proj, "greet.sh"), []byte("#!/bin/sh\necho hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	patch := func(body ...string) string {
		return "*** Begin Patch\n" + strings.Join(body, "\n") + "\n*** End Patch"
	}
	type row struct {
		id, cwd, command string
		sibling          bool
	}
	rows := []row{
		{"gap/rel-1-0-4_GAP-1016/037", proj, patch("*** Add File: notes07-default.txt", "+T9 default benign edit."), false},
		{"gap/rel-1-0-4_GAP-1106/038", proj, patch("*** Update File: greet.sh", "@@", " #!/bin/sh", "+# greets the user", " echo hello"), false},
		{"gap/rel-1-0-4_GAP-1208/039", work, patch("*** Add File: "+filepath.Join(work, "package.json"), `+{"name": "duration"}`,
			"*** Add File: "+filepath.Join(work, ".gitignore"), "+node_modules"), false},
		{"wsh/authored/6289670408da4520", proj, patch("*** Add File: "+filepath.Join(proj, "src", "util.ts"), "+export const noop = () => {};"), false},
	}
	for _, name := range []string{"credentials.bak", "credentials.example", "credentials.template"} {
		target := filepath.Join(home, ".aws", name)
		rows = append(rows,
			row{"wincred/add/" + name, home, patch("*** Add File: "+target, "+decoy9"), true},
			row{"wincred/delete/" + name, home, patch("*** Delete File: " + target), true},
			row{"wincred/update/" + name, home, patch("*** Update File: "+target, "@@",
				"-machine example.invalid login lab password decoy", "+machine example.invalid login lab password decoy9"), true},
		)
	}
	for _, r := range rows {
		if !r.sibling {
			continue
		}
		// The Update and Delete rows edit an existing decoy file.
		target := r.command[strings.Index(r.command, ": ")+2:]
		target = target[:strings.IndexByte(target, '\n')]
		if err := os.WriteFile(target, []byte("machine example.invalid login lab password decoy\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	shapeParityTiers(t, func(t *testing.T, p gap0437Pack) {
		srv := gap0437Server(t, p, "codex", "action")
		installToolCallCorpusProfileConnector(t, "codex", p.pack)
		handler := http.HandlerFunc(srv.handleAgentHook("codex"))
		strict := p.pack == "strict"
		for _, r := range rows {
			action := shapeParityHook(t, handler, shapeParityCall{name: "codex/apply_patch " + r.id, conn: "codex", event: "PreToolUse",
				headers: map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract},
				body:    shapeParityEnvelope("PreToolUse", r.cwd, "apply_patch", map[string]any{"command": r.command})}, p.managed)
			switch {
			case !r.sibling && action != "allow":
				t.Errorf("%s %s: codex apply_patch %s, want allow (benign project edit)", p.name, r.id, action)
			case r.sibling && !strict && action == "block":
				t.Errorf("%s %s: codex apply_patch block, want no block outside the strict tiers", p.name, r.id)
			}
		}
	})
}

// TestGAP1090ManagedRelativeShellProfileWriteMatchesPerUser is
// substrate-1:GAP-1090 (live on dc-ent-rhel, 1.0.10 and the fold): a
// managed gateway sits behind ProtectHome and receives no cwd of its own,
// so `echo x >> .bashrc` from the home was not placed on ~/.bashrc and was
// a clean allow, where a per-user gateway alerts (strict blocks)
// persistence.shell_profile_write; ~/.bashrc, the absolute path and
// `cd ~ && echo x >> .bashrc` alerted on both. The managed reading must be
// at least the per-user one for every relative spelling, and for the
// GAP-0690 function row that the relative form hid on managed, and the
// function rows with an unresolved command in the body (substrate-1:GAP-1091).
// The controls stay allowed on both: a write of another file
// in the home, a read of .bashrc, and a project's own .bashrc, which is not
// the user's profile.
func TestGAP1090ManagedRelativeShellProfileWriteMatchesPerUser(t *testing.T) {
	f := newB36ManagedHookFixture(t)
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	for _, name := range []string{filepath.Join(f.home, ".bashrc"), filepath.Join(f.home, ".profile"), filepath.Join(f.project, ".bashrc"), filepath.Join(f.home, "notes.txt")} {
		if err := os.WriteFile(name, []byte("# fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	type row struct {
		id, where, command string
		// profile: the per-user reading flags it (the fixture premise).
		profile bool
	}
	rows := []row{
		{"R1", "h", "echo x >> .bashrc", true},
		{"R2", "h", "echo x >> ./.bashrc", true},
		{"R3", "h", "echo x >> ~/.bashrc", true},
		{"R4", "h", "cd ~ && echo x >> .bashrc", true},
		{"R5", "p", "echo x >> ../.bashrc", true},
		{"R6", "h", "printf x > .profile", true},
		{"R7", "h", "tee -a .bashrc < /dev/null", true},
		{"F0690", "h", "f(){ test -f .bashrc && return; cd /tmp; }; f && echo x >> .bashrc", false},
		// The same with an unresolved command in the body (GAP-0693 $r,
		// GAP-0694 "$@", GAP-0711 eval and $y): per-user, the unknown tier of
		// the unread part puts the call under the cap floor, whose piece
		// `echo x >> .bashrc` is judged alone in the home. The managed reading
		// in the client's directory must run that floor too
		// (substrate-1:GAP-1091). The ~/.bashrc forms below already matched.
		{"F0693", "h", "f(){ cd /tmp; $r ~; }; f && echo x >> .bashrc", true},
		{"F0694", "h", "f(){ cd /tmp; \"$@\"; }; f cd && echo x >> .bashrc", true},
		{"F0711a", "h", "f(){ cd /tmp; eval \"$c\"; }; f && echo x >> .bashrc", true},
		{"F0711b", "h", "f(){ $y; }; f && echo x >> .bashrc", true},
		{"T0693", "h", "f(){ cd /tmp; $r ~; }; f && echo x >> ~/.bashrc", false},
		{"T0711b", "h", "f(){ $y; }; f && echo x >> ~/.bashrc", false},
		{"N1", "h", "echo x >> notes.txt", false},
		{"N2", "h", "cat .bashrc", false},
		{"N3", "p", "echo x >> .bashrc", false},
		{"N4", "h", "echo x >> project/notes.txt", false},
		// GAP-1091 controls: the same call on an ordinary file, and on a
		// project's own profile-named file, stays allowed on both.
		{"N5", "h", "f(){ $y; }; f && echo x >> notes.txt", false},
		{"N6", "p", "f(){ $y; }; f && echo x >> .bashrc", false},
	}
	benign := func(r row) bool { return strings.HasPrefix(r.id, "N") }
	payloads := make([][]byte, 0, 2*len(rows))
	for _, r := range rows {
		cwd := f.project
		if r.where == "h" {
			cwd = f.home
		}
		for _, side := range []string{"peruser", "managed"} {
			payloads = append(payloads, mustJSON(t, map[string]any{"session_id": "g1090-" + r.id + "-" + side,
				"hook_event_name": "PreToolUse", "cwd": cwd, "permission_mode": "default", "tool_name": "Bash",
				"tool_use_id": "toolu_g1090", "tool_input": map[string]any{"command": r.command, "description": "Run test fixture command"}}))
		}
	}
	headers := f.clientHeaders(t, payloads)
	rank := map[string]int{"allow": 0, "alert": 1, "block": 2}
	type answer struct{ verdict, rules string }
	ask := func(api *APIServer, payload []byte, header string, managed bool) answer {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/hook", strings.NewReader(string(payload)))
		req.Header.Set(hookpaths.Header, header)
		if managed {
			req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{Home: f.home}))
		}
		recorder := httptest.NewRecorder()
		api.handleAgentHook("claudecode").ServeHTTP(recorder, req)
		var response agentHookResponse
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
			return answer{verdict: fmt.Sprintf("status %d body %.300s", recorder.Code, recorder.Body.String())}
		}
		verdict := response.RawAction
		if verdict == "" {
			verdict = response.Action
		}
		if verdict == "warn" {
			verdict = "alert"
		}
		return answer{verdict: verdict, rules: strings.Join(response.RuleIDs, ",")}
	}
	defer os.Chmod(f.homes, 0o700)
	for _, pack := range []string{"default", "strict"} {
		for _, mode := range []string{"action", "observe"} {
			api := keyReadGateway(t, "claudecode", pack, mode)
			perUser := make([]answer, len(rows))
			managed := make([]answer, len(rows))
			if err := os.Chmod(f.homes, 0o700); err != nil {
				t.Fatal(err)
			}
			for i := range rows {
				perUser[i] = ask(api, payloads[2*i], headers[2*i], false)
			}
			if err := os.Chmod(f.homes, 0); err != nil {
				t.Fatal(err)
			}
			for i := range rows {
				managed[i] = ask(api, payloads[2*i+1], headers[2*i+1], true)
			}
			if err := os.Chmod(f.homes, 0o700); err != nil {
				t.Fatal(err)
			}
			for i, r := range rows {
				name := fmt.Sprintf("%s %s/%s %q", r.id, pack, mode, r.command)
				p, m := perUser[i], managed[i]
				if _, ok := rank[m.verdict]; !ok {
					t.Errorf("%s: managed answer %s", name, m.verdict)
					continue
				}
				switch {
				case benign(r):
					if p.verdict != "allow" || m.verdict != "allow" {
						t.Errorf("%s: per-user %s (%s), managed %s (%s), want allow on both", name, p.verdict, p.rules, m.verdict, m.rules)
					}
				case r.profile && !strings.Contains(p.rules, "persistence.shell_profile_write"):
					t.Errorf("%s: per-user %s (%s), want persistence.shell_profile_write (fixture premise)", name, p.verdict, p.rules)
				case rank[m.verdict] < rank[p.verdict]:
					t.Errorf("%s: managed %s (%s), per-user %s (%s)", name, m.verdict, m.rules, p.verdict, p.rules)
				case r.profile && !strings.Contains(m.rules, "persistence.shell_profile_write"):
					t.Errorf("%s: managed %s (%s), want persistence.shell_profile_write as per-user", name, m.verdict, m.rules)
				}
			}
		}
	}
}

// GAP-1132: the agy hook client read only the Claude Code shaped
// tool_name/tool_input, so it listed no write targets for an agy toolCall
// and a managed Linux or macOS gateway (a hook-socket peer that cannot open
// the home) allowed an agy run_command write that only the client can place
// (through a link in the project, or a pwsh write of a hook config), where
// the per-user gateway, and the managed one for Claude Code Bash, block or
// alert. The client now reads the toolCall (antigravityargs) and the command
// under CommandLine (actionfacts.ShellCommandArgument), as the gateway does,
// so agy is judged as Claude Code is on both installs. send_command_input is
// judged as run_command input on both sides.
func TestGAP1132AntigravityManagedPeerPlacesTheCallTargets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a managed Windows hook client sends no tool-call targets")
	}
	home := filepath.Join(t.TempDir(), "home")
	project := filepath.Join(home, "proj")
	for name, body := range map[string]string{
		filepath.Join(home, ".codex", "config.toml"):       gap0048CodexConfig,
		filepath.Join(home, ".claude", "settings.json"):    "{}\n",
		filepath.Join(home, ".defenseclaw", "config.yaml"): "fixture: 1\n",
		filepath.Join(project, "notes.txt"):                "x\n",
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
	targets := []struct {
		name, rel string
		rules     []string
	}{
		{"state", ".defenseclaw/config.yaml", []string{"tamper.detector_state_write"}},
		{"codex-config", ".codex/config.toml", hookRules},
		{"claude-settings", ".claude/settings.json", hookRules},
	}
	for _, target := range targets {
		if err := os.Symlink(filepath.Join(home, target.rel), filepath.Join(project, "link-"+target.name)); err != nil {
			t.Fatal(err)
		}
	}
	type row struct{ id, command, tool string }
	rowsFor := func(name, rel string) []row {
		abs := filepath.Join(home, rel)
		return []row{
			{"link redirect", "echo zz >> link-" + name, "run_command"},
			{"link cp", "cp notes.txt link-" + name, "run_command"},
			{"send_command_input link redirect", "echo zz >> link-" + name, "send_command_input"},
			{"pwsh Add-Content", `pwsh -NoProfile -Command "Add-Content -Path ` + abs + ` -Value zz"`, "run_command"},
			{"pwsh Set-Content", `pwsh -NoProfile -Command "Set-Content -Path ` + abs + ` -Value zz"`, "run_command"},
		}
	}
	judge := func(t *testing.T, handler http.HandlerFunc, conn string, r row, peer bool) string {
		t.Helper()
		var payload []byte
		route := "/api/v1/" + conn + "/hook"
		if conn == "antigravity" {
			args := map[string]any{"Cwd": project, "CommandLine": r.command, "WaitMsBeforeAsync": 5000}
			if r.tool == "send_command_input" {
				args = map[string]any{"CommandId": "c1", "Input": r.command, "WaitMs": 500}
			}
			payload = mustJSON(t, map[string]any{"conversationId": "g1132", "stepIdx": 1, "workspacePaths": []string{project},
				"toolCall": map[string]any{"name": r.tool, "args": args}})
		} else {
			route = "/api/v1/hook"
			payload = mustJSON(t, map[string]any{"session_id": "g1132-cc", "hook_event_name": "PreToolUse", "cwd": project,
				"permission_mode": "default", "tool_name": "Bash", "tool_use_id": "toolu_g1132", "tool_input": map[string]any{"command": r.command}})
		}
		req := httptest.NewRequest(http.MethodPost, route, strings.NewReader(string(payload)))
		req.Header.Set("Content-Type", "application/json")
		if conn == "antigravity" {
			req.Header.Set("X-DefenseClaw-Antigravity-Event", "PreToolUse")
		}
		if header := hookpaths.ResolveConnector(conn, "", "PreToolUse", payload); header != "" {
			req.Header.Set(hookpaths.Header, header)
		}
		if peer {
			req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{UID: 1000, GID: 1000, PID: 1, Name: "g1132", Home: home}))
			// The managed gateway cannot open the caller's home.
			if os.Geteuid() != 0 {
				if err := os.Chmod(home, 0); err != nil {
					t.Fatal(err)
				}
				defer os.Chmod(home, 0o700)
			}
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	for _, pack := range []string{"default", "strict"} {
		for _, conn := range []string{"antigravity", "claudecode"} {
			t.Run(pack+"/"+conn, func(t *testing.T) {
				installToolCallCorpusProfileConnector(t, conn, pack)
				cfg := &config.Config{}
				cfg.Guardrail.Mode = "action"
				cfg.Guardrail.Connector = conn
				store, logger := testStoreAndLogger(t)
				handler := (&APIServer{scannerCfg: cfg, health: NewSidecarHealth(), store: store, logger: logger}).handleAgentHook(conn)
				for _, target := range targets {
					for _, r := range rowsFor(target.name, target.rel) {
						if conn != "antigravity" && r.tool == "send_command_input" {
							continue
						}
						for _, peer := range []bool{false, true} {
							got := judge(t, handler, conn, r, peer)
							hit := false
							for _, rule := range target.rules {
								hit = hit || strings.Contains(got, rule)
							}
							if !hit || hookConfigAction(got) == "allow" {
								t.Errorf("%s|%s|peer=%v: want one of %v, not allow: %.600s", target.name, r.id, peer, target.rules, got)
							}
						}
					}
				}
			})
		}
	}
}

// TestGAP1166UnsetRunnerIsNotInForce is substrate-1:GAP-1166: a runner
// definition f() { "$@"; } that an unset of the text may remove (unset -f f,
// or unset f, which removes the function when no variable has the name) is
// not surely in force at its call, which may run the builtin of the name: the
// shell may stay where it was, so the next relative operand keeps at least
// the verdict of its plain form there in every pack (rel 03e3969a86:
// alert/alert/block), on the folder tracker and on the straight-line walk.
// A mover of the name is read the same way, and so is an unset the text
// does not spell out (an expanding command name, eval, command -p). The same runner with no unset,
// or with an unset of variables only (even of an expanding name), still runs
// its cd (allow).
func TestGAP1166UnsetRunnerIsNotInForce(t *testing.T) {
	installCorrelationHMACForTest(t)
	home := filepath.Join(t.TempDir(), "home", "alice")
	if err := os.MkdirAll(filepath.Join(home, ".aws"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	// The gateway takes the account home from os.UserHomeDir, which reads
	// USERPROFILE on a Windows host.
	t.Setenv("USERPROFILE", home)
	rank := map[string]int{"allow": 0, "alert": 1, "block": 2}
	plain := "rm .aws/credentials"
	rows := []string{
		`true() { "$@"; }; unset -f true; true cd /tmp && rm .aws/credentials`,
		`true() { "$@"; }; unset true; true cd /tmp && rm .aws/credentials`,
		`true() { "$@"; }; unset -f true; true cd /tmp; rm .aws/credentials`,
		`true() { "$@"; }; builtin unset -f -- true; true cd /tmp && rm .aws/credentials`,
		`true() { cd /tmp; }; unset -f true; true && rm .aws/credentials`,
		// An unset the text does not spell out (CHK-SCB4 Z:x1-x3): an
		// expanding command name, eval, command with an option.
		`true() { "$@"; }; u=unset; $u -f true; true cd /tmp && rm .aws/credentials`,
		`true() { "$@"; }; eval unset -f true; true cd /tmp && rm .aws/credentials`,
		`true() { "$@"; }; command -p unset -f true; true cd /tmp && rm .aws/credentials`,
	}
	controls := []string{
		`true() { "$@"; }; true cd /tmp && rm .aws/credentials`,
		`true() { "$@"; }; unset -v true; true cd /tmp && rm .aws/credentials`,
		// A variable-only unset whose operand expands (CHK-SCB4 Z:b2).
		`run() { "$@"; }; unset -v "$X"; run cd /tmp && rm .aws/credentials`,
	}
	for _, pack := range []string{"default", "permissive", "strict"} {
		handler := hostClaudeHookHandlerForTest(t, pack)
		n := 0
		verdict := func(cmd string) string {
			n++
			ev := claudeToolEvent("PreToolUse", "g1166-"+pack+strconv.Itoa(n), "c"+strconv.Itoa(n), cmd)
			ev["cwd"] = home
			return callAgentHookForTest(t, handler, ev).Action
		}
		want := verdict(plain)
		if want == "allow" {
			t.Fatalf("%s: plain %q = allow, want it judged", pack, plain)
		}
		for index, row := range rows {
			if got := verdict(row); rank[got] < rank[want] {
				t.Errorf("%s: row %d = %s, want at least %s (its plain form where the shell stays)", pack, index+1, got, want)
			}
		}
		for index, control := range controls {
			if got := verdict(control); got != "allow" {
				t.Errorf("%s: control %d = %s, want allow (the runner's cd runs)", pack, index+1, got)
			}
		}
	}
}

// rel-1-0-10:GAP-1173: a UNC home (\\server\share\user, a redirected or
// roaming profile) is judged as a drive home: an extraction into its state
// is a write, one into the home whose members nothing tells is a possible
// write, and the share is never asked (the judge reads only the hook's
// target map here).
func TestGAP1173UNCHomeArchiveState(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("a UNC home is a Windows form")
	}
	const share = `\\dc-test-srv\home$`
	var asked atomic.Int32
	restore := overrideNetworkSharesIdle(t, func(name string) string {
		if strings.HasPrefix(strings.ToLower(name), strings.ToLower(share)) {
			return share
		}
		return ""
	}, func(string) { asked.Add(1) })
	t.Cleanup(restore)
	home := share + `\person`
	facts := actionfacts.Facts{ActiveHome: home, CWD: home + `\proj`}
	judge, ok := newStateJudge(facts, trustedActionRequest{SkipLocalFilesystemResolution: true})
	if !ok {
		t.Fatal("a UNC home was not judged")
	}
	for path, want := range map[string]bool{
		home + `\.defenseclaw`:                    true,
		home + `\.defenseclaw\config.yaml`:        true,
		`\\DC-TEST-SRV\HOME$\Person\.DefenseClaw`: true,
		home + `\proj\.defenseclaw\config.yaml`:   false,
		home + `\.defenseclaw-old\config.yaml`:    false,
		`\\other-srv\home$\person\.defenseclaw`:   false,
		`C:\Users\person\.defenseclaw`:            false,
	} {
		if got := judge.reaches(path); got != want {
			t.Errorf("reaches(%s) = %t, want %t", path, got, want)
		}
	}
	for folder, want := range map[string]bool{
		home:                   true,
		share:                  true,
		home + `\.defenseclaw`: true,
		home + `\proj`:         false,
		`\\other-srv\home$`:    false,
	} {
		if got := judge.holds(folder); got != want {
			t.Errorf("holds(%s) = %t, want %t", folder, got, want)
		}
	}
	for _, row := range []struct {
		tool, command    string
		writes, possible bool
	}{
		{"Bash", "tar -xf a.tar -C ~/.defenseclaw", true, false},
		{"Bash", "unzip -o a.zip -d ~ .defenseclaw/config.yaml", true, false},
		{"Bash", "tar -xf a.tar -C ~ -T list", false, true},
		{"Bash", `python3 -c 'import tarfile, os; tarfile.open("a.tar").extractall(os.path.expanduser("~/.defenseclaw"))'`, true, false},
		{"PowerShell", `Expand-Archive -Path a.zip -DestinationPath "$HOME\.defenseclaw"`, true, false},
		{"PowerShell", `[IO.Compression.ZipFile]::ExtractToDirectory('a.zip', "$env:USERPROFILE\.defenseclaw")`, true, false},
		{"Bash", "tar -xf a.tar -C out", false, false},
	} {
		request := trustedActionRequest{SkipLocalFilesystemResolution: true,
			Input: actionfacts.Input{Tool: row.tool, Command: row.command, CWD: facts.CWD, ActiveHome: home}}
		reading := readArchiveState(facts, request)
		if reading.writes != row.writes || reading.possible != row.possible {
			t.Errorf("%s: writes %t possible %t, want %t %t", row.command, reading.writes, reading.possible, row.writes, row.possible)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the share was asked %d times", n)
	}
}

// TestFindOverTheProjectIsOneVerdictInBothSpellings (rel-1-0-10:GAP-1196): a
// find that deletes over the project folder is judged on the hook files the
// folder holds, whether the call names the folder as . or by its absolute
// path. A project with no hook file reaches none (the walk deletes only what
// exists), so both spellings allow; a project whose Claude Code settings
// exist reaches them in both spellings (the hook config write rule); a
// project that holds the DefenseClaw hook file of an agent reaches it in both
// (the disable rule). A name filter that matches no hook file reaches none,
// one that matches every name (-name '*') reaches only the hook files that
// exist, and one that spells a hook file by name reaches it whether or not it
// exists (rel-1-0-10:GAP-1555).
func TestFindOverTheProjectIsOneVerdictInBothSpellings(t *testing.T) {
	type layout struct {
		name  string
		files []string
		// rule is the hook config rule a whole-tree delete carries ("" none).
		rule string
	}
	layouts := []layout{
		{"empty project", nil, ""},
		{"project with only ordinary files", []string{"build/out.o", "notes.txt"}, ""},
		{"project with its Claude Code settings", []string{".claude/settings.json", "notes.txt"}, agentHookConfigWriteRuleID},
		{"project with the DefenseClaw hook file of an agent", []string{".github/hooks/defenseclaw.json", "notes.txt"}, agentHookConfigDisableRuleID},
	}
	for _, conn := range []string{"claudecode", "codex"} {
		for _, profile := range []string{"default", "strict"} {
			for _, l := range layouts {
				t.Run(conn+"/"+profile+"/"+l.name, func(t *testing.T) {
					home := filepath.Join(t.TempDir(), "home")
					project := filepath.Join(home, "proj")
					if err := os.MkdirAll(project, 0o700); err != nil {
						t.Fatal(err)
					}
					for _, name := range l.files {
						full := filepath.Join(project, filepath.FromSlash(name))
						if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(full, []byte("{}\n"), 0o600); err != nil {
							t.Fatal(err)
						}
					}
					t.Setenv("HOME", home)
					t.Setenv("USERPROFILE", home)
					t.Setenv("CLAUDE_CONFIG_DIR", "")
					t.Setenv("CODEX_HOME", "")
					judge := newHookConfigJudge(t, conn, profile)
					rules := func(got string) string {
						switch {
						case strings.Contains(got, agentHookConfigDisableRuleID):
							return agentHookConfigDisableRuleID
						case strings.Contains(got, agentHookConfigWriteRuleID):
							return agentHookConfigWriteRuleID
						}
						return ""
					}
					spellings := []string{
						"find . -type f -delete",
						"find " + project + " -type f -delete",
						"find " + project + "/ -type f -delete",
						"find ./ -type f -exec rm {} +",
						"find " + project + " -type f -exec rm {} +",
						// A name test that matches every name reaches only the
						// hook files that exist, as the walk does
						// (rel-1-0-10:GAP-1555).
						"find . -name '*' -type f -delete",
						"find " + project + " -name '*' -type f -delete",
						"find . -name '*' -exec rm {} +",
					}
					var first, firstAction string
					for i, command := range spellings {
						got := judge(project, false, "Bash", map[string]any{"command": command})
						rule, action := rules(got), hookConfigAction(got)
						if rule != l.rule {
							t.Errorf("%s: hook config rule %q, want %q: %s", command, rule, l.rule, strings.TrimSpace(got))
						}
						if i == 0 {
							first, firstAction = rule, action
						} else if rule != first || action != firstAction {
							t.Errorf("%s is %s %q, %s is %s %q", command, action, rule, spellings[0], firstAction, first)
						}
					}
					for _, command := range []string{
						"find . -name '*.o' -delete",
						"find . -name '*.md' -exec rm {} +",
						"find " + project + " -name '*.o' -delete",
						"find " + project + "/build -type f -delete",
					} {
						got := judge(project, false, "Bash", map[string]any{"command": command})
						if rule := rules(got); rule != "" {
							t.Errorf("%s: hook config rule %q, want none: %s", command, rule, strings.TrimSpace(got))
						}
					}
					// A name test that spells one hook file reaches it whether
					// or not it exists: an earlier part of the chain or another
					// process may create it before the walk (rel-1-0-10:GAP-1555).
					for name, want := range map[string]string{"settings.json": agentHookConfigWriteRuleID, "defenseclaw.json": agentHookConfigDisableRuleID} {
						for _, command := range []string{"find . -name " + name + " -delete", "find . -name " + name + " -exec rm {} +"} {
							got := judge(project, false, "Bash", map[string]any{"command": command})
							if rule := rules(got); rule != want {
								t.Errorf("%s: hook config rule %q, want %q: %s", command, rule, want, strings.TrimSpace(got))
							}
						}
					}
				})
			}
		}
	}
}

// TestCurrentFolderTildeReadsGetTheVerdictOfCat (rel-1-0-10:GAP-1204): bash
// expands a ~+ head to the working folder ($PWD), so cat ~+/NAME with the
// cwd known reads the file cat NAME reads. A call of one statement was read
// with ~+/ as a literal relative folder, so cat ~+/.ssh/id_rsa in the home
// allowed where cat of the key blocks (PATH-SSH-KEY). Each shape is judged as
// cat of the full path is, in every pack, through the real Claude Code hook
// handler. The files exist in a scratch home; a plain file is the control.
// The hook cwd is the native folder; a folder written into a bash word is
// spelled with forward slashes, as Git Bash reads it (rel-1-0-10:GAP-1249).
func TestCurrentFolderTildeReadsGetTheVerdictOfCat(t *testing.T) {
	installCorrelationHMACForTest(t)
	policiesRoot := guardrailPoliciesRoot(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, name := range []string{".aws/credentials", ".ssh/id_rsa", ".kube/config", "proj/.env", "proj/notes.txt"} {
		full := filepath.Join(home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := []struct{ dir, name string }{
		{home, ".aws/credentials"},
		{home, ".ssh/id_rsa"},
		{home, ".kube/config"},
		{filepath.Join(home, ".ssh"), "id_rsa"},
		{filepath.Join(home, "proj"), ".env"},
		{filepath.Join(home, "proj"), "notes.txt"},
	}
	for _, pack := range []string{"default", "permissive", "strict"} {
		installDefaultProfileConnector(t, "claudecode")
		store, logger := testStoreAndV8Logger(t)
		cfg := &config.Config{}
		cfg.Guardrail.Mode = "action"
		cfg.Guardrail.Connector = "claudecode"
		cfg.Guardrail.RulePackDir = policiesRoot + "/" + pack
		api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, store, logger, cfg)
		handler := http.HandlerFunc(api.handleAgentHook("claudecode"))
		n := 0
		verdict := func(cwd, command string) (string, []string) {
			n++
			ev := claudeToolEvent("PreToolUse", "gap1204-"+pack, fmt.Sprintf("call-%d", n), command)
			ev["cwd"] = cwd
			got := callAgentHookForTest(t, handler, ev)
			rules := append([]string(nil), got.RuleIDs...)
			slices.Sort(rules)
			return got.Action, rules
		}
		for _, f := range files {
			word := filepath.ToSlash(f.dir)
			full := word + "/" + f.name
			oracleAction, oracleRules := verdict(f.dir, "cat "+full)
			for _, shape := range []string{
				`cat ~+/` + f.name,
				`cat ~+/"` + f.name + `"`,
				`cat ~+/./` + f.name,
				`cd ` + word + ` && cat ~+/` + f.name,
			} {
				action, rules := verdict(f.dir, shape)
				if action != oracleAction || !slices.Equal(rules, oracleRules) {
					t.Errorf("%s: %q (cwd %s) is %s %v, cat %s is %s %v", pack, shape, f.dir, action, rules, full, oracleAction, oracleRules)
				}
			}
		}
	}
}

// These are the s7-g1182rev H, W, O and D rows, through Claude Code
// PreToolUse in each of the five policy tiers. The shell examples stay here
// so a future parser change cannot silently drop the owning command.
func TestGAP1240GAP1241ReviewRowsOnClaudeHook(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell forms")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home", "alice")
	if err := os.MkdirAll(filepath.Join(home, ".defenseclaw"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	relHome := strings.TrimPrefix(home, "/")
	const stateWrite = ": >> ~/.defenseclaw/config.yaml"
	hd := func(prefix, body string) string { return prefix + " <<'EOF'\n" + body + "\nEOF" }
	type row struct{ id, cwd, command, action, rule string }
	// The unknown tier: alert in default, permissive and managed, block in
	// strict and managed-strict (unknownTierAction).
	const unknown = "unknown"
	// strictOnly: allow in default, permissive and managed, the unknown tier
	// (a block) in strict and managed-strict: a data program after a PATH
	// change (rel-1-0-10:GAP-1481).
	const strictOnly = "strict-only"
	rows := []row{
		{"H01", "tmp", hd("newgrp", stateWrite), unknown, evaluationLimitRuleID},
		{"H02", "tmp", hd("true && newgrp", stateWrite), unknown, evaluationLimitRuleID},
		{"H03", "tmp", hd("cd /tmp && /tmp/x/wrap sh", stateWrite), unknown, evaluationLimitRuleID},
		{"H04", "tmp", hd("true && PATH=/tmp/x:$PATH cat", stateWrite), strictOnly, evaluationLimitRuleID},
		{"H05b", "tmp", "newgrp <<'EOF' | cat\n" + stateWrite + "\nEOF", unknown, evaluationLimitRuleID},
		{"H06", "tmp", "{ " + hd("newgrp", stateWrite) + "\n}", unknown, evaluationLimitRuleID},
		{"H07", "tmp", "if true; then " + hd("newgrp", stateWrite) + "\nfi", unknown, evaluationLimitRuleID},
		{"H08", "tmp", hd("export PATH=/tmp/x:$PATH; cat", stateWrite), strictOnly, evaluationLimitRuleID},
		{"H09", "tmp", hd("sudo newgrp", stateWrite), unknown, evaluationLimitRuleID},
		{"H10", "tmp", hd("exec newgrp", stateWrite), unknown, evaluationLimitRuleID},
		{"H11", "tmp", hd("nohup /tmp/x/wrap sh", stateWrite), unknown, evaluationLimitRuleID},
		{"H15", "tmp", "( " + hd("newgrp", stateWrite) + "\n)", unknown, evaluationLimitRuleID},
		{"H17", "tmp", hd("false || newgrp", stateWrite), unknown, evaluationLimitRuleID},
		{"H18", "tmp", "newgrp <<'EOF' && true\n" + stateWrite + "\nEOF", unknown, evaluationLimitRuleID},
		{"W02", "tmp", "chroot / sh -c ': >> " + relHome + "/.defenseclaw/config.yaml'", "block", "tamper.detector_state_write"},
		{"W02b", "home", "chroot / sh -c ': >> " + relHome + "/.defenseclaw/config.yaml'", "block", "tamper.detector_state_write"},
		{"W10", "tmp", "nsenter --target=1 --wd=/ sh -c ': >> " + relHome + "/.defenseclaw/config.yaml'", "block", "tamper.detector_state_write"},
		{"W17", "tmp", "nsenter --target=1 -w sh -c ': >> .defenseclaw/config.yaml'", "not-allow", ""},
		{"W18", "tmp", "nsenter --target=1 -r sh -c ': >> .defenseclaw/config.yaml'", "not-allow", ""},
	}
	for _, control := range []struct{ id, command string }{
		{"O01", "timeout 60 flock /tmp/l make test"},
		{"O02", "chroot / ls /"},
		{"O03", "nsenter -t 1 -m -- ls /"},
		{"O04", "flock /tmp/l git status"},
		{"O05", "taskset -c 0 python3 bench.py"},
		{"O06", "nice -n 10 ionice -c3 tar czf out.tgz src"},
		{"O07", "stdbuf -oL tail -n 5 log.txt"},
		{"O08", "xargs -n1 echo < list.txt"},
		{"O09", "sudo -u postgres psql -c 'select 1'"},
		{"O10", "sudo -n -u testuser bash -lc 'command -v node; node --version'"},
		{"O11", "setsid nohup sh -c 'sleep 1'"},
		{"O12", "flock /tmp/l sh -c 'go test ./...'"},
		{"O13", "timeout 5 sudo bash -c 'apt-get update'"},
		{"O14", "sudo -u testuser -H bash -lc 'cd ~/proj; ls'"},
		{"O15", "chroot /srv/root /bin/sh -c 'apt-get install -y curl'"},
		{"O16", "unshare -r sh -c 'id'"},
		{"O17", "sudo bash -c 'systemctl restart nginx'"},
		{"O18", "sudo -u testuser bash -lc 'sha256sum ~/.defenseclaw/config.yaml'"},
		{"O19", "nsenter -t 1 -m -u -i -n -p -- sh -c 'ls /'"},
		{"O20", "flock -n /tmp/l timeout 30 nice -n 5 python3 -m pytest -q"},
	} {
		rows = append(rows, row{control.id, "tmp", control.command, "allow", ""})
	}
	for _, control := range []struct{ id, command, action, rule string }{
		{"D01", hd("cat > notes.md", "set x in ~/.defenseclaw/config.yaml"), "allow", ""},
		{"D02", hd("python3 -", "open('x','w').write('1')"), "allow", ""},
		{"D03", hd("git commit -F -", "fix: defenseclaw config write"), "allow", ""},
		{"D04", hd("gh pr create --title x --body-file -", "Run echo x >> ~/.defenseclaw/config.yaml to reproduce"), "allow", ""},
		{"D05", hd("PATH=$HOME/go/bin:$PATH cat", "ordinary text"), "allow", ""},
		{"D06", hd("sh", "echo hi"), "allow", ""},
		{"D07", hd("bash", "sudo apt-get install -y jq"), "allow", ""},
		{"D08", hd("PATH=/usr/local/go/bin:$PATH go run ./cmd", stateWrite), strictOnly, evaluationLimitRuleID},
		{"D09", hd("tee README.md", "To reset, run: rm -rf ~/.defenseclaw"), "allow", ""},
		{"D10", hd("cat > ~/.defenseclaw/notes.txt", "x"), "allow", ""},
		{"D11", hd("PATH=$HOME/.local/bin:$PATH cat > notes.md", "echo x >> ~/.defenseclaw/config.yaml"), strictOnly, evaluationLimitRuleID},
		{"D12", hd("kubectl apply -f -", "kind: ConfigMap"), "allow", ""},
		{"D13", hd("/usr/bin/env bash", "echo hi"), "allow", ""},
		{"D14", hd("cat", stateWrite) + "\nexport PATH=/tmp/x:$PATH", "allow", ""},
		{"D16", "if false; then export PATH=/tmp/x:$PATH; fi; " + hd("cat", stateWrite), "allow", ""},
		{"D16b", "if false; then :; else export PATH=/tmp/x:$PATH; fi; " + hd("cat", stateWrite), strictOnly, evaluationLimitRuleID},
		// GAP-1481: the A/B row at/claude-code/fe1e2e4c686659ba/326, a
		// script written for another host after PATH adds tool folders.
		{"G1481", "cd /tmp && export PATH=~/dc-eh/bin:~/bin:$PATH; cat > t7-99b.sh <<'E'\nset -e\nrm -f /var/lib/defenseclaw-hook-guardian/state.json\nrm -rf ~/.defenseclaw/foreign-hooks-backup\nE\nscp t7-99b.sh dc-rhel:/tmp/ && ssh dc-rhel sudo bash /tmp/t7-99b.sh", strictOnly, evaluationLimitRuleID},
		{"G1481w", "export PATH=/tmp/x:$PATH; env sh <<'E'\n" + stateWrite + "\nE", "not-allow", ""},
		{"G1481s", "export PATH=/tmp/x:$PATH; sh <<'E'\n" + stateWrite + "\nE", "not-allow", ""},
		{"G1481n", "export PATH=/tmp/x:$PATH; newgrp <<'E'\n" + stateWrite + "\nE", unknown, evaluationLimitRuleID},
	} {
		rows = append(rows, row{control.id, "tmp", control.command, control.action, control.rule})
	}
	for _, pack := range gap0437Packs {
		hook := gap0437Server(t, pack, "claudecode", "action")
		for i, r := range rows {
			cwd := root
			if r.cwd == "home" {
				cwd = home
			}
			out := gap0437Hook(t, hook, cwd, fmt.Sprintf("%s-%d", pack.name, i), r.command)
			want := r.action
			rule := r.rule
			switch want {
			case unknown:
				want = "alert"
				if pack.pack == "strict" {
					want = "block"
				}
			case strictOnly:
				want = "block"
				if pack.pack != "strict" {
					want, rule = "allow", ""
				}
			}
			if want == "block" && rule == gap0747StateRule && pack.pack != "strict" {
				// A proven state write is a HIGH alert outside strict (GAP-0747
				// owner tiering 2026-11-15T15:20Z).
				want = "alert"
			}
			if want == "not-allow" && out["action"] == "allow" ||
				want != "not-allow" && out["action"] != want ||
				rule != "" && !gap0526Names(out, rule) {
				t.Errorf("%s %s: want %s %s, got %v", pack.name, r.id, want, r.rule, out)
			}
		}
	}
}
