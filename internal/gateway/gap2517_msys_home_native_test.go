// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2517, built on every host so a native Windows run judges
// it with the Git Bash spelling the host itself gives: a search or read of
// another account credentials file spelled /c/Users/<acct> is judged as the
// drive spelling C:/Users/<acct>, and egrep and fgrep of its git token keep
// the cell 1.0.11 gave them.
func TestGAP2517MSYSDriveMountHomeOnTheHookRoute(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, true, `C:\Users\alice`)
	const cwd = `C:\Users\alice\proj`
	files := []string{".git-" + "credentials", "." + "netrc", ".aws/" + "credentials"}
	want := map[string]string{"default": "alert CRITICAL", "strict": "block CRITICAL", "permissive": "alert CRITICAL",
		"managed": "block CRITICAL", "managed-strict": "block CRITICAL"}
	programs := []string{"grep x", "egrep x", "fgrep x", "rg x", "cat"}
	// Every call the checks below make; the egrep and fgrep cells are in it.
	var reqs []verdictTableReq
	for _, file := range files {
		for _, program := range programs {
			reqs = append(reqs, verdictTableBash(program+" /c/Users/bob/"+file), verdictTableBash(program+" C:/Users/bob/"+file))
		}
	}
	for _, p := range gap0437Packs {
		handlers := verdictTableHandlers(t, p)
		answer := verdictTableAnswers(t, reqs, func(tool string, args map[string]any) map[string]string {
			return map[string]string{"hook-cc": det111Send(handlers["claudecode"], shapeParityCall{name: "hook-cc", conn: "claudecode", event: "PreToolUse",
				body: shapeParityEnvelope("PreToolUse", cwd, tool, args)}, p.managed)}
		})
		send := func(cmd string) string { return answer("Bash", map[string]any{"command": cmd})["hook-cc"] }
		for _, file := range files {
			for _, program := range programs {
				msys := program + " /c/Users/bob/" + file
				if got, drive := send(msys), send(program+" C:/Users/bob/"+file); got != drive {
					t.Errorf("%s %q: %q, want %q (the drive spelling)", p.name, msys, got, drive)
				}
			}
		}
		for _, program := range []string{"egrep", "fgrep"} {
			cmd := program + " x /c/Users/bob/.git-" + "credentials"
			if got := send(cmd); !strings.HasPrefix(got, want[p.name]+" ") || !strings.Contains(got, "PATH-GIT-CREDS") {
				t.Errorf("%s %q: %q, want %s PATH-GIT-CREDS", p.name, cmd, got, want[p.name])
			}
		}
	}
}
