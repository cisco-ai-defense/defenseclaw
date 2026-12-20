// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
)

func TestProjectionPreservesProductScope(t *testing.T) {
	enrollment := Enrollment{TenantID: "test-tenant", CMID: "test-device"}
	for _, test := range []struct {
		selected string
		other    string
		events   []string
	}{
		{selected: "claudecode", other: "codex", events: []string{"UserPromptSubmit", "PreToolUse"}},
		{selected: "codex", other: "claudecode", events: []string{"UserPromptSubmit", "PreToolUse"}},
		{selected: "cursor", other: "copilot", events: []string{"beforeSubmitPrompt", "preToolUse", "beforeShellExecution"}},
		{selected: "copilot", other: "cursor", events: []string{"preToolUse", "permissionRequest"}},
	} {
		t.Run(test.selected, func(t *testing.T) {
			directive := Directive{
				TenantID:  enrollment.TenantID,
				SurfaceID: avcagentid.ProductSurfaceID(enrollment.CMID, test.selected),
				Revision:  1,
				Engaged:   true,
			}
			var state State
			state, err := state.Apply(enrollment, directive)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(state.Project(enrollment))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), enrollment.TenantID) || strings.Contains(string(raw), enrollment.CMID) {
				t.Fatal("projection discloses enrollment details")
			}
			projection, ok := decodeHookProjection(raw)
			if !ok {
				t.Fatal("projected state did not decode")
			}
			for _, event := range test.events {
				if !projection.Blocks(test.selected, event) || projection.Blocks(test.other, event) {
					t.Errorf("projection did not isolate the target for %s", event)
				}
			}
			if projection.Blocks(test.selected, "Stop") {
				t.Error("projection blocked Stop")
			}
			directive.Revision++
			directive.Engaged = false
			state, err = state.Apply(enrollment, directive)
			if err != nil {
				t.Fatal(err)
			}
			for _, event := range test.events {
				if state.Project(enrollment).Blocks(test.selected, event) {
					t.Errorf("release did not remove the hook block for %s", event)
				}
			}
		})
	}
}

func TestProjectionRequiresRecognizedSmallDocument(t *testing.T) {
	for _, raw := range []string{
		"",
		`{"claude_code":true,"codex":true}`,
		`{"version":2,"claude_code":true,"codex":false}`,
		`{"version":1,"claude_code":"true","codex":false}`,
		`{"version":1,"claude_code":true}`,
		`{"version":1,"claude_code":true,"codex":null}`,
		`{"version":1,"claude_code":true,"codex":false,"codex":true}`,
		`{"version":1,"claude_code":true,"codex":false,"extra":true}`,
		`{"version":1,"claude_code":true,"codex":false} {}`,
		`{"version":1,"claude_code":true,"codex":false,"cursor":true}`,
		`{"version":2,"claude_code":true,"codex":false,"cursor":true}`,
		`{"version":2,"claude_code":true,"codex":false,"cursor":true,"copilot":null}`,
		strings.Repeat(" ", maxHookProjectionSize) + `{"version":1,"claude_code":true,"codex":false}`,
	} {
		if _, ok := decodeHookProjection([]byte(raw)); ok {
			t.Errorf("accepted an invalid projection (bytes: %d)", len(raw))
		}
	}
	projection, ok := decodeHookProjection([]byte(`{"codex":false,"claude_code":false,"version":1}`))
	if !ok || projection != (HookProjection{Version: 1}) {
		t.Fatal("explicit release should be trusted")
	}
}

func TestInstalledProjectionPrefersExpandedVersionAndPreservesLegacyDecision(t *testing.T) {
	legacy := HookProjection{Version: legacyHookProjectionVersion, ClaudeCode: true}
	expanded := HookProjection{Version: hookProjectionVersion, Cursor: true}
	path := filepath.Join("install", "quarantine", LegacyHookProjectionName)
	for _, present := range []bool{false, true} {
		projection, ok := readInstalledHookProjection(path, func(path string) (HookProjection, bool) {
			switch filepath.Base(path) {
			case HookProjectionName:
				return expanded, present
			case LegacyHookProjectionName:
				return legacy, true
			default:
				t.Errorf("unexpected projection %q", path)
				return HookProjection{}, false
			}
		})
		if !ok || projection.VerifiedFor("cursor") != present ||
			projection.Blocks("cursor", "preToolUse") != present ||
			projection.Blocks("claudecode", "PreToolUse") == present {
			t.Errorf("expanded present %t yielded %+v, verified %t", present, projection, ok)
		}
	}
}

func TestQuarantineNativeTurnStopPreservesTheToolDenial(t *testing.T) {
	for _, test := range []struct {
		connector, event string
		want             map[string]any
	}{
		{"claudecode", "PreToolUse", map[string]any{"continue": false, "stopReason": Message}},
		{"copilot", "permissionRequest", map[string]any{"interrupt": true}},
		{"codex", "PreToolUse", nil},
		{"copilot", "preToolUse", nil},
		{"cursor", "preToolUse", nil},
	} {
		t.Run(test.connector+"/"+test.event, func(t *testing.T) {
			output := map[string]any{"testDenial": "deny"}
			AddNativeTurnStop(test.connector, test.event, output)
			if output["testDenial"] != "deny" || len(output) != len(test.want)+1 {
				t.Fatalf("unexpected output: %#v", output)
			}
			for name, value := range test.want {
				if output[name] != value {
					t.Errorf("%s = %v, want %v", name, output[name], value)
				}
			}
		})
	}
}
