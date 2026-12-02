// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/pathidentity"
	"github.com/defenseclaw/defenseclaw/internal/workcount"
)

// A tool call on the generic /api/v1/inspect/tool route is one hook call, as
// on the native hook routes: every reading of the decision (the rule
// dispatch, the hook config guard, the shell effects, the nested PowerShell
// script and the twins) shares the file system answers of that call. The
// readings after the dispatch ran outside any call, so on a Windows host
// every one read the registration files and folders again through its own
// handle, and an ordinary PowerShell call spent most of the 200 ms scan
// budget at rest; a slower host answered 504 and the OpenClaw plugin blocked
// it. The verdict is the one the native route gives the same call, and the
// route reads no more files than it.
func TestInspectToolDecisionIsOneHookCall(t *testing.T) {
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = previous })
	const home = `C:\Users\alice`
	sameHostHomeForTest = home
	t.Cleanup(func() { sameHostHomeForTest = "" })
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	var reads atomic.Int64
	t.Cleanup(pathidentity.SetPinnedStatHookForTest(func(string) { reads.Add(1) }))
	commands := []string{
		`Add-Content -Path "C:\Users\alice\proj\notes.txt" -Value k`,
		`echo K >> C:\Users\bob\proj\notes.txt`,
		`powershell -NoProfile -Command Add-Content -Path C:\Users\alice\proj\notes.txt -Value dccert-marker`,
		`powershell -NoProfile -NonInteractive -Command "Remove-Item -LiteralPath C:\Temp\sp1409 -Recurse -Force; (Get-Service DefenseClawGateway).Status"`,
		`ls`,
	}
	for _, pack := range gap0437Packs {
		server := gap0437Server(t, pack, "openclaw", "action")
		for _, command := range commands {
			args := map[string]any{"command": command, "workdir": home + `\proj`}
			body, err := json.Marshal(map[string]any{"tool": "exec", "connector": "openclaw", "args": args})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(args)
			if err != nil {
				t.Fatal(err)
			}
			// The native route: the hook handler's call around the decision.
			native := func() (*ToolInspectVerdict, int64) {
				end := hookpaths.HookCall()
				defer end()
				reads.Store(0)
				verdict := server.inspectToolPolicy(&ToolInspectRequest{Tool: "exec", Connector: "openclaw", Args: raw})
				return verdict, reads.Load()
			}
			generic := func() (ToolInspectVerdict, int64, int64) {
				reads.Store(0)
				before := workcount.Take()
				recorder := httptest.NewRecorder()
				server.handleInspectTool(recorder, httptest.NewRequest(http.MethodPost, "/api/v1/inspect/tool", bytes.NewReader(body)))
				calls, read := before.Since(workcount.HookCall), reads.Load()
				var verdict ToolInspectVerdict
				if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &verdict) != nil {
					t.Fatalf("%s %q: status %d body %s", pack.name, command, recorder.Code, recorder.Body.String())
				}
				return verdict, calls, read
			}
			want, nativeReads := native()
			// The fewest of three runs: a worker another test left running
			// may begin a call of its own while one runs.
			calls, genericReads := int64(1<<30), int64(1<<30)
			for range 3 {
				got, c, r := generic()
				calls, genericReads = min(calls, c), min(genericReads, r)
				if got.Action != want.Action {
					t.Errorf("%s %q: generic route %s %v, native route %s %v", pack.name, command, got.Action, got.Findings, want.Action, want.Findings)
				}
			}
			if calls != 1 {
				t.Errorf("%s %q: the decision began %d hook calls, want 1", pack.name, command, calls)
			}
			if genericReads > nativeReads {
				t.Errorf("%s %q: the generic route read %d files, the native route %d", pack.name, command, genericReads, nativeReads)
			}
		}
	}
}
