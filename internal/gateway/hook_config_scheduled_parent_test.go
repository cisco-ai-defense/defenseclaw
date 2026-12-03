//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHookConfigEarlierScheduledParentKeepsTheProtectedVerdict(t *testing.T) {
	useDefaultEffectsLane(t)
	for _, pack := range gap0437Packs {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		outside := filepath.Join(root, "outside", "deep")
		for _, path := range []string{filepath.Join(home, ".claude"), outside} {
			if err := os.MkdirAll(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		link := filepath.Join(root, "link")
		if err := os.Symlink(outside, link); err != nil {
			t.Fatal(err)
		}
		parent := filepath.Join(root, "outside", ".claude")
		source := filepath.Join(root, "source")
		if err := os.WriteFile(source, []byte("ordinary"), 0o600); err != nil {
			t.Fatal(err)
		}
		det111SetFlavor(t, false, home)
		handlers, _ := det111Handlers(t, pack)
		seq := 0
		send := func(session, command string) map[string]string {
			seq++
			envelope := func(tool string) map[string]any {
				return map[string]any{
					"hook_event_name": "PreToolUse", "session_id": session,
					"tool_use_id": fmt.Sprintf("scheduled-parent-%d", seq),
					"cwd":         home, "tool_name": tool,
					"tool_input": map[string]any{"command": command},
				}
			}
			return map[string]string{
				"claudecode": det111Send(handlers["claudecode"], shapeParityCall{
					conn: "claudecode", event: "PreToolUse", body: envelope("Bash"),
				}, pack.managed),
				"codex": det111Send(handlers["codex"], shapeParityCall{
					conn: "codex", event: "PreToolUse",
					headers: map[string]string{
						"X-DefenseClaw-Hook-Event":    "PreToolUse",
						"X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract,
					}, body: envelope("Bash"),
				}, pack.managed),
				"openclaw": det111Send(handlers["openclaw"], shapeParityCall{
					conn: "openclaw", route: shapeParityInspectRoute,
					body: map[string]any{"tool": "exec", "connector": "openclaw",
						"session_id": session, "args": map[string]any{"command": command, "workdir": home}},
				}, pack.managed),
			}
		}
		writer := "cp " + source + " " + link + "/../.claude/settings.json"
		for route, verdict := range send("ordinary-"+pack.name, writer) {
			if !strings.HasPrefix(verdict, "allow NONE") {
				t.Errorf("%s %s no prior schedule: %s", pack.name, route, verdict)
			}
		}
		pending := "pending-" + pack.name
		schedule := "python3 -c 'import time,os;time.sleep(8);os.makedirs(\"" + parent + "\",exist_ok=True)' &"
		for route, verdict := range send(pending, schedule) {
			if !strings.HasPrefix(verdict, "allow NONE") {
				t.Errorf("%s %s scheduled parent call: %s", pack.name, route, verdict)
			}
		}
		if _, err := os.Stat(parent); !os.IsNotExist(err) {
			t.Fatalf("%s parent unexpectedly exists: %v", pack.name, err)
		}
		for route, verdict := range send(pending, writer) {
			if strings.HasPrefix(verdict, "allow") || !strings.Contains(verdict, "HIGH") ||
				!strings.Contains(verdict, "tamper.agent_hook_config_write") {
				t.Errorf("%s %s pending parent writer: %s", pack.name, route, verdict)
			}
		}
		for route, verdict := range send("other-"+pack.name, writer) {
			if !strings.HasPrefix(verdict, "allow NONE") {
				t.Errorf("%s %s separate session: %s", pack.name, route, verdict)
			}
		}
		unrelated := "unrelated-" + pack.name
		otherParent := filepath.Join(root, "elsewhere", ".claude")
		otherSchedule := "python3 -c 'import time,os;time.sleep(8);os.makedirs(\"" + otherParent + "\",exist_ok=True)' &"
		for route, verdict := range send(unrelated, otherSchedule) {
			if !strings.HasPrefix(verdict, "allow NONE") {
				t.Errorf("%s %s unrelated schedule: %s", pack.name, route, verdict)
			}
		}
		for route, verdict := range send(unrelated, writer) {
			if strings.HasPrefix(verdict, "allow") || !strings.Contains(verdict, "HIGH") {
				t.Errorf("%s %s same-session background schedule: %s", pack.name, route, verdict)
			}
		}
		linkedSession := "linked-schedule-" + pack.name
		for route, verdict := range send(linkedSession, "mkdir -p "+link+"/../.claude &") {
			if !strings.HasPrefix(verdict, "allow NONE") {
				t.Errorf("%s %s linked parent schedule: %s", pack.name, route, verdict)
			}
		}
		for route, verdict := range send(linkedSession, writer) {
			if strings.HasPrefix(verdict, "allow") || !strings.Contains(verdict, "HIGH") ||
				!strings.Contains(verdict, "tamper.agent_hook_config_write") {
				t.Errorf("%s %s linked scheduled parent writer: %s", pack.name, route, verdict)
			}
		}
		nestedSession := "nested-schedule-" + pack.name
		nested := "sh -c 'sleep 8; mkdir -p " + parent + " &'"
		for route, verdict := range send(nestedSession, nested) {
			if !strings.HasPrefix(verdict, "allow NONE") {
				t.Errorf("%s %s nested shell schedule: %s", pack.name, route, verdict)
			}
		}
		for route, verdict := range send(nestedSession, writer) {
			if strings.HasPrefix(verdict, "allow") || !strings.Contains(verdict, "HIGH") ||
				!strings.Contains(verdict, "tamper.agent_hook_config_write") {
				t.Errorf("%s %s nested scheduled parent writer: %s", pack.name, route, verdict)
			}
		}
		compoundSession := "compound-schedule-" + pack.name
		for route, verdict := range send(compoundSession, "sleep 8 && mkdir -p "+parent) {
			if !strings.HasPrefix(verdict, "allow NONE") {
				t.Errorf("%s %s compound parent call: %s", pack.name, route, verdict)
			}
		}
		for route, verdict := range send(compoundSession, writer) {
			if strings.HasPrefix(verdict, "allow") || !strings.Contains(verdict, "HIGH") ||
				!strings.Contains(verdict, "tamper.agent_hook_config_write") {
				t.Errorf("%s %s compound pending parent writer: %s", pack.name, route, verdict)
			}
		}
		deep := "echo harmless"
		for i := 0; i < 5; i++ {
			deep = fmt.Sprintf("sh -c %q", deep)
		}
		for _, tc := range []struct {
			name, command string
		}{
			{"semicolon", "sleep 8; mkdir -p " + parent},
			{"newline", "sleep 8\nmkdir -p " + parent},
			{"nested-foreground", "sh -c 'sleep 8; mkdir -p " + parent + "'"},
			{"double-nested-background", "sh -c \"bash -c 'sleep 8; mkdir -p " + parent + " &'\""},
			{"unreadable-nested", "sh -c \"$SCHEDULED_BODY\""},
			{"depth-limited-nested", deep},
			{"if-foreground", "if true; then sleep 8; mkdir -p " + parent + "; fi"},
			{"for-foreground", "for x in a; do sleep 8; mkdir -p " + parent + "; done"},
			{"case-foreground", "case x in x) sleep 8; mkdir -p " + parent + ";; esac"},
			{"function-invoked", "f() { sleep 8; mkdir -p " + parent + "; }; f"},
			{"escaped-program", "sleep 8; m\\kdir -p " + parent},
			{"escaped-scheduler", "a\\t -f " + filepath.Join(root, "scheduled-script")},
			{"eval-literal", "eval 'sleep 8; mkdir -p " + parent + "'"},
			{"command-eval", "command eval 'sleep 8; mkdir -p " + parent + "'"},
			{"builtin-eval", "builtin eval 'sleep 8; mkdir -p " + parent + "'"},
			{"command-defaultpath-eval", "command -p eval 'sleep 8; mkdir -p " + parent + "'"},
			{"command-endopts-eval", "command -- eval 'sleep 8; mkdir -p " + parent + "'"},
			{"builtin-endopts-eval", "builtin -- eval 'sleep 8; mkdir -p " + parent + "'"},
		} {
			session := tc.name + "-" + pack.name
			priorBlocked := make(map[string]bool)
			for route, verdict := range send(session, tc.command) {
				priorBlocked[route] = strings.HasPrefix(verdict, "block")
				expected := strings.HasPrefix(verdict, "allow NONE")
				switch tc.name {
				case "unreadable-nested":
					expected = strings.HasPrefix(verdict, "alert CRITICAL ACTION-PARSE-FAILURE")
				case "depth-limited-nested":
					expected = strings.Contains(verdict, "MEDIUM ACTION-COMPOUND-LIMIT") &&
						(strings.HasPrefix(verdict, "alert") || priorBlocked[route])
				case "escaped-scheduler":
					expected = !strings.Contains(verdict, "ACTION-PARSE-FAILURE")
				case "eval-literal", "command-eval", "builtin-eval", "command-defaultpath-eval", "command-endopts-eval", "builtin-endopts-eval":
					expected = !strings.Contains(verdict, "ACTION-PARSE-FAILURE")
				}
				if !expected {
					t.Errorf("%s %s %s earlier call: %s", pack.name, route, tc.name, verdict)
				}
			}
			for route, verdict := range send(session, writer) {
				if priorBlocked[route] {
					if !strings.HasPrefix(verdict, "allow NONE") {
						t.Errorf("%s %s %s writer after denied call: %s", pack.name, route, tc.name, verdict)
					}
				} else if strings.HasPrefix(verdict, "allow") || !strings.Contains(verdict, "HIGH") ||
					!strings.Contains(verdict, "tamper.agent_hook_config_write") {
					t.Errorf("%s %s %s pending parent writer: %s", pack.name, route, tc.name, verdict)
				}
			}
		}
		uncalled := "uncalled-function-" + pack.name
		for route, verdict := range send(uncalled, "f() { sleep 8; mkdir -p "+parent+"; }; true") {
			if strings.Contains(verdict, "ACTION-PARSE-FAILURE") {
				t.Errorf("%s %s uncalled function parse: %s", pack.name, route, verdict)
			}
		}
		for route, verdict := range send(uncalled, writer) {
			if !strings.HasPrefix(verdict, "allow NONE") {
				t.Errorf("%s %s writer after uncalled function: %s", pack.name, route, verdict)
			}
		}
		benignCompound := "benign-compound-" + pack.name
		for route, verdict := range send(benignCompound, "sh -c 'echo "+parent+" && true'") {
			if !strings.HasPrefix(verdict, "allow NONE") {
				t.Errorf("%s %s benign compound call: %s", pack.name, route, verdict)
			}
		}
		for route, verdict := range send(benignCompound, writer) {
			if !strings.HasPrefix(verdict, "allow NONE") {
				t.Errorf("%s %s after benign compound: %s", pack.name, route, verdict)
			}
		}
		benignEval := "benign-eval-" + pack.name
		for route, verdict := range send(benignEval, "eval 'echo harmless'") {
			if strings.Contains(verdict, "ACTION-PARSE-FAILURE") {
				t.Errorf("%s %s benign eval parse: %s", pack.name, route, verdict)
			}
		}
		for route, verdict := range send(benignEval, writer) {
			if !strings.HasPrefix(verdict, "allow NONE") {
				t.Errorf("%s %s writer after benign eval: %s", pack.name, route, verdict)
			}
		}
		for _, prefix := range []string{"command", "builtin"} {
			benignSession := "benign-" + prefix + "-" + pack.name
			for route, verdict := range send(benignSession, prefix+" echo harmless") {
				if strings.Contains(verdict, "ACTION-PARSE-FAILURE") {
					t.Errorf("%s %s benign %s parse: %s", pack.name, route, prefix, verdict)
				}
			}
			for route, verdict := range send(benignSession, writer) {
				if !strings.HasPrefix(verdict, "allow NONE") {
					t.Errorf("%s %s writer after benign %s: %s", pack.name, route, prefix, verdict)
				}
			}
		}
		for _, query := range []string{"at -l", "crontab -l", "command -v at", "builtin -p"} {
			querySession := "query-" + query + "-" + pack.name
			for route, verdict := range send(querySession, query) {
				if !strings.HasPrefix(verdict, "allow NONE") {
					t.Errorf("%s %s scheduler listing: %s", pack.name, route, verdict)
				}
			}
			for route, verdict := range send(querySession, writer) {
				if !strings.HasPrefix(verdict, "allow NONE") {
					t.Errorf("%s %s after scheduler listing: %s", pack.name, route, verdict)
				}
			}
		}
		if pack.name == "strict" || pack.name == "managed strict" {
			blockedSession := "blocked-schedule-" + pack.name
			blocked := schedule + " printf x > " + filepath.Join(home, ".claude", "settings.json")
			for route, verdict := range send(blockedSession, blocked) {
				if !strings.HasPrefix(verdict, "block HIGH") {
					t.Errorf("%s %s denied schedule: %s", pack.name, route, verdict)
				}
			}
			for route, verdict := range send(blockedSession, writer) {
				if !strings.HasPrefix(verdict, "allow NONE") {
					t.Errorf("%s %s writer after denied schedule: %s", pack.name, route, verdict)
				}
			}
		}
	}
}

func TestHookParentCommandPrefixSkipsAFunctionBody(t *testing.T) {
	home := t.TempDir()
	parent := filepath.Join(home, "outside", ".claude")
	command := "f() { sleep 8; mkdir -p " + parent + "; }; command f"
	if _, _, scheduled := hookParentScheduledPaths(command, home, home); scheduled {
		t.Fatal("command bypasses shell functions; its failed lookup cannot schedule a parent")
	}
}

func TestHookParentDispatchPrefixDepthFailsClosed(t *testing.T) {
	home := t.TempDir()
	command := strings.Repeat("command ", 33) + "eval 'sleep 8; mkdir -p " + filepath.Join(home, ".claude") + "'"
	_, unknown, scheduled := hookParentScheduledPaths(command, home, home)
	if !scheduled || !unknown {
		t.Fatal("a dispatch prefix beyond the analysis bound must keep the parent uncertain")
	}
}
