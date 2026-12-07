// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/copilotargs"
)

// copilotCLIPascalFixture reads a hook body Copilot CLI sent to a
// PascalCase hook command (testdata/copilot-cli-pascal, captured live).
func copilotCLIPascalFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "copilot-cli-pascal", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// copilotCLIDeny reports the Copilot CLI's own deny: a top-level
// permissionDecision, the only field a CLI preToolUse hook reads.
func copilotCLIDeny(stdout string) bool {
	var answer struct {
		Decision string          `json:"permissionDecision"`
		Specific json.RawMessage `json:"hookSpecificOutput"`
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	return json.Unmarshal([]byte(strings.TrimSpace(lines[len(lines)-1])), &answer) == nil &&
		answer.Decision == "deny" && answer.Specific == nil
}

// Copilot CLI 1.0.17 to 1.0.20 run DefenseClaw's managed VS Code Local hook
// file (PascalCase keys, --hook-surface vscode-local) as their own events
// and send the CLI body. The call is the CLI delivery of the bound event: it
// reaches the gateway as the CLI event without the Local dialect, and every
// deny, the gateway's or the hook's own closed answer, is the CLI deny the
// agent reads. The Local deny (hookSpecificOutput, exit 0) let the tool run.
func TestCopilotCLIRunsLocalHookFileAsItsOwnEvent(t *testing.T) {
	for _, version := range []string{"1.0.18", "1.0.20"} {
		body := copilotCLIPascalFixture(t, version+"-PreToolUse.json")
		local := func(o *Options) {
			o.HookSurface = copilotVSCodeLocalSurface
			o.Event = "PreToolUse"
			o.FailMode = "closed"
			o.Stdin = strings.NewReader(body)
		}

		allow := ok(`{"action":"allow"}`)
		res := run(t, "copilot", allow, local)
		if allow.gotReq == nil || allow.gotReq.Header.Get("X-DefenseClaw-Copilot-Event") != "preToolUse" ||
			allow.gotReq.Header.Get(HookDialectHeader) != "" || res.code != 0 {
			t.Fatalf("%s allow: code=%d req=%v", version, res.code, allow.gotReq)
		}

		block := ok(`{"action":"block","reason":"marker","hook_output":{"permissionDecision":"deny","permissionDecisionReason":"marker"}}`)
		if res := run(t, "copilot", block, local); !copilotCLIDeny(res.stdout) && res.code != blockExit {
			t.Fatalf("%s gateway block: code=%d stdout=%q, want the CLI deny", version, res.code, res.stdout)
		}

		refused := &stubRT{status: 400, body: `{"error":"harness_event_mismatch","reason":"` + MalformedHookPayloadReason + `"}`}
		if res := run(t, "copilot", refused, local); !copilotCLIDeny(res.stdout) {
			t.Fatalf("%s refused event: code=%d stdout=%q, want the CLI deny", version, res.code, res.stdout)
		}
	}

	// The Local body (Copilot CLI 1.0.21 and later, VS Code) keeps the
	// Local dialect and its deny.
	localBody := copilotCLIPascalFixture(t, "1.0.21-PreToolUse.json")
	rt := ok(`{"action":"allow"}`)
	res := run(t, "copilot", rt, func(o *Options) {
		o.HookSurface = copilotVSCodeLocalSurface
		o.Event = "PreToolUse"
		o.Stdin = strings.NewReader(localBody)
	})
	if rt.gotReq == nil || rt.gotReq.Header.Get(HookDialectHeader) != copilotVSCodeLocalSurface ||
		rt.gotReq.Header.Get("X-DefenseClaw-Copilot-Event") != "PreToolUse" || res.code != 0 {
		t.Fatalf("Local body: code=%d req=%v", res.code, rt.gotReq)
	}
	refused := &stubRT{status: 400, body: `{"error":"harness_event_mismatch","reason":"` + MalformedHookPayloadReason + `"}`}
	res = run(t, "copilot", refused, func(o *Options) {
		o.HookSurface = copilotVSCodeLocalSurface
		o.Event = "PreToolUse"
		o.Stdin = strings.NewReader(strings.Replace(localBody, `"PreToolUse"`, `"PostToolUse"`, 1))
	})
	if res.code != 0 || !copilotDualDeny(res.stdout) {
		t.Fatalf("mismatched Local body: code=%d stdout=%q, want the deny both harnesses read", res.code, res.stdout)
	}
}

// copilotDualDeny reports the Local hook file's deny: hookSpecificOutput for
// VS Code and the top-level permissionDecision for the Copilot CLI, which
// also runs the file and reads only that field.
func copilotDualDeny(stdout string) bool {
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	var answer struct {
		Decision string `json:"permissionDecision"`
		Specific struct {
			Event    string `json:"hookEventName"`
			Decision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	return json.Unmarshal([]byte(strings.TrimSpace(lines[len(lines)-1])), &answer) == nil &&
		answer.Decision == "deny" && answer.Specific.Event == "PreToolUse" && answer.Specific.Decision == "deny"
}

// Every captured body: Copilot CLI 1.0.18 and 1.0.20 send the CLI body to the
// PascalCase hook file and are CLI deliveries of the mapped event; 1.0.21
// sends the Local body and is not.
func TestCapturedCopilotCLIPascalBodies(t *testing.T) {
	for _, tc := range []struct{ file, bound, want string }{
		{"1.0.18-SessionStart.json", "SessionStart", "sessionStart"},
		{"1.0.18-UserPromptSubmit.json", "UserPromptSubmit", "userPromptSubmitted"},
		{"1.0.18-PreToolUse.json", "PreToolUse", "preToolUse"},
		{"1.0.18-PostToolUse.json", "PostToolUse", "postToolUse"},
		{"1.0.20-SessionStart.json", "SessionStart", "sessionStart"},
		{"1.0.20-UserPromptSubmit.json", "UserPromptSubmit", "userPromptSubmitted"},
		{"1.0.20-PreToolUse.json", "PreToolUse", "preToolUse"},
		{"1.0.21-PreToolUse.json", "PreToolUse", ""},
		{"1.0.21-PostToolUse.json", "PostToolUse", ""},
	} {
		got, ok := copilotargs.LocalBindingCLIEvent(tc.bound, []byte(copilotCLIPascalFixture(t, tc.file)))
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s: LocalBindingCLIEvent = %q, %v; want %q", tc.file, got, ok, tc.want)
		}
	}
}

// The Local hook file's own closed answer and the gateway's Local block are
// the deny both harnesses read (a hookSpecificOutput-only deny let Copilot
// CLI 1.0.18 and 1.0.21 run the tool in a captured run).
func TestCopilotLocalDenyCarriesTheCLIDecision(t *testing.T) {
	for _, action := range []string{"block", "confirm"} {
		out := copilotVSCodeLocalOutput("PreToolUse", action, "r")
		var answer struct {
			Decision string `json:"permissionDecision"`
			Specific struct {
				Decision string `json:"permissionDecision"`
			} `json:"hookSpecificOutput"`
		}
		want := map[string]string{"block": "deny", "confirm": "ask"}[action]
		if json.Unmarshal([]byte(out), &answer) != nil || answer.Decision != "deny" || answer.Specific.Decision != want {
			t.Fatalf("%s: %s", action, out)
		}
		if !nativeOutputAgrees(copilotVSCodeLocalSpec, "PreToolUse", action, out) {
			t.Fatalf("%s: own deny %s does not agree", action, out)
		}
	}
	// A Local deny without the CLI decision (an earlier gateway's) does not
	// agree, so the hook renders its own.
	if nativeOutputAgrees(copilotVSCodeLocalSpec, "PreToolUse", "block",
		`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"r"}}`) {
		t.Fatal("a hookSpecificOutput-only deny agrees")
	}
}
