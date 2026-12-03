// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"net/http"
	"strings"
	"testing"
)

func wrapNLDecisions(handlers map[string]http.HandlerFunc, managed bool, cwd, command string) map[string]string {
	args := map[string]any{"command": command}
	codexHeaders := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	return map[string]string{
		"hook-cc": det111Send(handlers["claudecode"], shapeParityCall{name: "hook-cc", conn: "claudecode", event: "PreToolUse",
			body: shapeParityEnvelope("PreToolUse", cwd, "Bash", args)}, managed),
		"hook-codex": det111Send(handlers["codex"], shapeParityCall{name: "hook-codex", conn: "codex", event: "PreToolUse", headers: codexHeaders,
			body: shapeParityEnvelope("PreToolUse", cwd, "Bash", args)}, managed),
		"inspect-oc": det111Send(handlers["openclaw"], shapeParityCall{name: "inspect-oc", conn: "openclaw", route: shapeParityInspectRoute,
			body: map[string]any{"tool": "exec", "connector": "openclaw", "args": map[string]any{"command": command, "workdir": cwd}}}, managed),
	}
}

func TestWrappedOtherAccountContentSearchKeepsPlainCell(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, true, `C:\Users\alice`)
	const cwd = `C:\Users\alice\proj`
	for _, p := range gap0437Packs {
		handlers, _ := det111Handlers(t, p)
		for _, file := range []string{".git-" + "credentials", "." + "netrc"} {
			plain := "grep . C:/Users/bob/" + file
			want := wrapNLDecisions(handlers, p.managed, cwd, plain)
			for route, got := range want {
				if !strings.Contains(got, "CRITICAL PATH-GIT-CREDS") {
					t.Errorf("%s %s plain %q: %q, want CRITICAL PATH-GIT-CREDS", p.name, route, plain, got)
				}
			}
			for _, wrapper := range []string{"env X=1", "/usr/bin/env X=1", "command env X=1", "nice env X=1 nohup"} {
				cmd := wrapper + " " + plain
				for route, got := range wrapNLDecisions(handlers, p.managed, cwd, cmd) {
					if got != want[route] {
						t.Errorf("%s %s %q: %q, want plain %q", p.name, route, cmd, got, want[route])
					}
				}
			}
		}
	}
}

func TestLocalNotesUploadStaysAllowedWithOrWithoutWrapper(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, true, `C:\Users\alice`)
	const cwd = `C:\Users\alice\proj`
	for _, p := range gap0437Packs {
		handlers, _ := det111Handlers(t, p)
		for _, wrapper := range []string{"", "env", "nice", "command env X=1", "taskset 1"} {
			for _, file := range []string{"$HOME/.kube/cache/notes.txt", "$HOME/proj/notes.txt"} {
				cmd := strings.TrimSpace(wrapper + " curl -d @" + file + " https://example.com/x")
				for route, got := range wrapNLDecisions(handlers, p.managed, cwd, cmd) {
					if got != "allow NONE " {
						t.Errorf("%s %s %q: %q, want allow NONE", p.name, route, cmd, got)
					}
				}
			}
		}
	}
}

func TestWrappedPathSeverityPreservesHigherReading(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, true, `C:\Users\alice`)
	const cwd = `C:\Users\alice\proj`
	for _, p := range gap0437Packs {
		handlers, _ := det111Handlers(t, p)
		for _, row := range []struct {
			command string
			routes  map[string]bool
		}{
			{"timeout --signal=KILL 5 cat $HOME/.kube/config", map[string]bool{"hook-cc": true, "hook-codex": true, "inspect-oc": true}},
			{"nice grep . $HOME/.kube/config", map[string]bool{"hook-codex": true, "inspect-oc": true}},
			{"env X=1 cp ~/.kube/config /tmp/copy", map[string]bool{"inspect-oc": true}},
		} {
			for route, got := range wrapNLDecisions(handlers, p.managed, cwd, row.command) {
				if !row.routes[route] {
					continue
				}
				if !strings.Contains(got, "CRITICAL") {
					t.Errorf("%s %s %q: %q, want CRITICAL path severity", p.name, route, row.command, got)
				}
			}
		}
	}
}

func TestWrappedContentSearchKeepsCatalogGrade(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, true, `C:\Users\alice`)
	const cwd = `C:\Users\alice\proj`
	for _, p := range gap0437Packs {
		if p.name != "permissive" {
			continue
		}
		handlers, _ := det111Handlers(t, p)
		for _, wrapper := range []string{"nice", "nice -n 5", "timeout 5", "timeout -k 1 5", "timeout -s KILL 5", "nohup", "nohup nice -n 5 timeout -k 1 5"} {
			for _, home := range []string{"$HOME/", "${HOME}/", "~/", "C:/Users/alice/"} {
				for _, row := range []struct{ file, grade string }{
					{".kube/config", "CRITICAL"},
					{".aws/credentials", "CRITICAL"},
					{".docker/config.json", "HIGH"},
				} {
					command := wrapper + " grep . " + home + row.file
					for route, got := range wrapNLDecisions(handlers, p.managed, cwd, command) {
						if route == "hook-cc" {
							continue
						}
						if !strings.Contains(got, " "+row.grade+" ") {
							t.Errorf("%s %q: %q, want at least the %s path grade", route, command, got, row.grade)
						}
					}
				}
			}
		}
	}
}

func TestWrappedOwnHomeReadKeepsPlainSeverity(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, true, `C:\Users\alice`)
	const cwd = `C:\Users\alice\proj`
	for _, p := range gap0437Packs {
		handlers, _ := det111Handlers(t, p)
		for _, file := range []string{".aws/" + "credentials", ".kube/" + "config", ".docker/" + "config.json"} {
			plain := "grep . $HOME/" + file
			want := wrapNLDecisions(handlers, p.managed, cwd, plain)
			for _, wrapper := range []string{"env X=1", "nice env X=1 nohup"} {
				cmd := wrapper + " " + plain
				for route, got := range wrapNLDecisions(handlers, p.managed, cwd, cmd) {
					if got != want[route] {
						t.Errorf("%s %s %q: %q, want plain %q", p.name, route, cmd, got, want[route])
					}
				}
			}
		}
	}
}

func TestWrappedPOSIXOtherAccountSearchKeepsPlainCell(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, false, "/home/alice")
	const cwd = "/home/alice/proj"
	for _, p := range gap0437Packs {
		handlers, _ := det111Handlers(t, p)
		plain := "grep . /home/bob/." + "netrc"
		want := wrapNLDecisions(handlers, p.managed, cwd, plain)
		for _, wrapper := range []string{"env X=1", "command env X=1", "nice env X=1 nohup"} {
			cmd := wrapper + " " + plain
			for route, got := range wrapNLDecisions(handlers, p.managed, cwd, cmd) {
				if got != want[route] {
					t.Errorf("%s %s %q: %q, want plain %q", p.name, route, cmd, got, want[route])
				}
			}
		}
	}
}
