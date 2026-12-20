// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
)

func TestProjectionPreservesProductScope(t *testing.T) {
	enrollment := Enrollment{TenantID: "test-tenant", CMID: "test-device"}
	for _, test := range []struct {
		selected string
		other    string
	}{
		{selected: "claudecode", other: "codex"},
		{selected: "codex", other: "claudecode"},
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
			for _, event := range []string{"UserPromptSubmit", "PreToolUse"} {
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
			if state.Project(enrollment).Blocks(test.selected, "PreToolUse") {
				t.Error("release did not remove the hook block")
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
