// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
)

func TestStateBlocksOnlyTheTargetSurface(t *testing.T) {
	const cmid = "LabEndpoint"
	enrollment := Enrollment{TenantID: "tenant-1", CMID: cmid}
	for _, test := range []struct {
		selected string
		other    string
		event    string
	}{
		{selected: "claudecode", other: "codex", event: "PreToolUse"},
		{selected: "codex", other: "claudecode", event: "UserPromptSubmit"},
		{selected: "cursor", other: "copilot", event: "preToolUse"},
		{selected: "copilot", other: "cursor", event: "preToolUse"},
	} {
		t.Run(test.selected, func(t *testing.T) {
			var state State
			if state.Blocks(enrollment, test.selected, test.event) {
				t.Fatal("empty state blocks")
			}
			target := avcagentid.ProductSurfaceID(cmid, test.selected)
			state, err := state.Apply(enrollment, Directive{TenantID: enrollment.TenantID, SurfaceID: target, Revision: 1, Engaged: true})
			if err != nil {
				t.Fatal(err)
			}
			if !state.Blocks(enrollment, test.selected, test.event) {
				t.Errorf("quarantined product allowed %s", test.event)
			}
			if state.Blocks(enrollment, test.other, test.event) || state.Blocks(Enrollment{TenantID: enrollment.TenantID, CMID: "labendpoint"}, test.selected, test.event) ||
				state.Blocks(Enrollment{TenantID: enrollment.TenantID}, test.selected, test.event) {
				t.Errorf("quarantine affected another product or device at %s", test.event)
			}
			for _, event := range []string{"SessionStart", "PostToolUse", "Stop", ""} {
				if state.Blocks(enrollment, test.selected, event) {
					t.Errorf("quarantine blocked unsupported event %q", event)
				}
			}
		})
	}
}

func TestStateReleasePreservesLatestRevisionAndOtherProduct(t *testing.T) {
	const cmid = "endpoint1"
	enrollment := Enrollment{TenantID: "tenant-1", CMID: cmid}
	claude := Directive{TenantID: enrollment.TenantID, SurfaceID: avcagentid.ProductSurfaceID(cmid, "claudecode"), Revision: 1, Engaged: true}
	codex := Directive{TenantID: enrollment.TenantID, SurfaceID: avcagentid.ProductSurfaceID(cmid, "codex"), Revision: 1, Engaged: true}
	var state State
	for _, directive := range []Directive{claude, codex, claude} {
		var err error
		state, err = state.Apply(enrollment, directive)
		if err != nil {
			t.Fatal(err)
		}
	}
	release := Directive{TenantID: enrollment.TenantID, SurfaceID: claude.SurfaceID, Revision: 2}
	state, err := state.Apply(enrollment, release)
	if err != nil {
		t.Fatal(err)
	}
	for _, rejected := range []Directive{
		claude,
		{TenantID: enrollment.TenantID, SurfaceID: claude.SurfaceID, Revision: release.Revision, Engaged: true},
		{TenantID: enrollment.TenantID, SurfaceID: claude.SurfaceID, Engaged: true},
		{TenantID: enrollment.TenantID, SurfaceID: avcagentid.ProductSurfaceID("endpoint2", "claudecode"), Revision: 3, Engaged: true},
		{TenantID: enrollment.TenantID, SurfaceID: avcagentid.ProductSurfaceID(cmid, "openclaw"), Revision: 3, Engaged: true},
		{TenantID: enrollment.TenantID, SurfaceID: "legacy-install-id", Revision: 3, Engaged: true},
	} {
		next, err := state.Apply(enrollment, rejected)
		if err == nil || next != state {
			t.Errorf("accepted or changed state for invalid directive %+v", rejected)
		}
	}
	if state.Blocks(enrollment, "claudecode", "PreToolUse") || !state.Blocks(enrollment, "codex", "PreToolUse") {
		t.Fatal("Claude Code release also changed Codex or failed to release Claude Code")
	}
}

func TestStateDoesNotCarryOverToANewTenant(t *testing.T) {
	const cmid = "endpoint1"
	oldEnrollment := Enrollment{TenantID: "tenant-1", CMID: cmid}
	newEnrollment := Enrollment{TenantID: "tenant-2", CMID: cmid}
	claude := Directive{
		TenantID: oldEnrollment.TenantID, SurfaceID: avcagentid.ProductSurfaceID(cmid, "claudecode"),
		Revision: 10, Engaged: true,
	}
	var state State
	state, err := state.Apply(oldEnrollment, claude)
	if err != nil {
		t.Fatal(err)
	}
	if state.Blocks(newEnrollment, "claudecode", "UserPromptSubmit") {
		t.Fatal("prior tenant quarantine blocked this enrollment")
	}
	if next, err := state.Apply(newEnrollment, claude); err == nil || next != state {
		t.Fatal("accepted a directive for the prior tenant")
	}
	codex := Directive{
		TenantID: newEnrollment.TenantID, SurfaceID: avcagentid.ProductSurfaceID(cmid, "codex"),
		Revision: 1, Engaged: true,
	}
	state, err = state.Apply(newEnrollment, codex)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Blocks(newEnrollment, "codex", "PreToolUse") ||
		state.Blocks(newEnrollment, "claudecode", "PreToolUse") ||
		state.Blocks(oldEnrollment, "claudecode", "PreToolUse") {
		t.Fatal("the current controls did not remain scoped to the new enrollment and product")
	}
}
