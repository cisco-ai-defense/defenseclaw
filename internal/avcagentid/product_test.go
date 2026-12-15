// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package avcagentid

import "testing"

func TestProductSurfaceCatalog(t *testing.T) {
	const device = "Device-A"
	for _, tc := range []struct{ connector, key string }{
		{"amp", "amp.amp"},
		{"antigravity", "google.antigravity"},
		{"claudecode", "anthropic.claude-code"},
		{"claudedesktop", "anthropic.claude-desktop"},
		{"codex", "openai.codex"},
		{"copilot", "github.copilot"},
		{"cursor", "anysphere.cursor"},
		{"devin", "cognition.devin"},
		{"hermes", "nousresearch.hermes-agent"},
		{"kiro", "amazon.kiro"},
		{"openclaw", "openclaw.openclaw"},
		{"opencode", "opencode.opencode"},
		{"cowork", "anthropic.claude-code"},
		{"claudecowork", "anthropic.claude-code"},
	} {
		t.Run(tc.connector, func(t *testing.T) {
			wantID := "urn:cisco:defenseclaw:v1:cmid:" + device + ":product:" + tc.key
			if id := ProductSurfaceID(device, tc.connector); id != wantID {
				t.Fatalf("surface ID = %q, want %q", id, wantID)
			}
			cmid, key, ok := ParseProductSurfaceID(wantID)
			if !ok || cmid != device || key != tc.key {
				t.Fatalf("parsed surface = (%q, %q, %v), want (%q, %q, true)", cmid, key, ok, device, tc.key)
			}
		})
	}
	if id := ProductSurfaceID(device, "zeptoclaw"); id != "" {
		t.Fatalf("ZeptoClaw surface ID = %q, want unresolved", id)
	}
	for _, key := range []string{"microsoft.copilot", "openai.Codex", "invented.zeptoclaw"} {
		if IsProductSurfaceID("urn:cisco:defenseclaw:v1:cmid:" + device + ":product:" + key) {
			t.Errorf("unexpected DefenseClaw surface for %q", key)
		}
	}
}
