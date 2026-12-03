// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

// TestFX12CanonCaseFoldedHookConfig: on a case-folding host (macOS) a Write
// of ~/.CLAUDE/settings.json gets the cell of the plain spelling in all five
// tiers (rel-1-0-10:GAP-2407). The host is pinned, so the row runs on every
// POSIX OS; the name is judged as APFS opens it. A Windows path folds case
// by flavor (TestFX12CanonHookConfigSpellingsTakeThePlainCell).
func TestFX12CanonCaseFoldedHookConfig(t *testing.T) {
	withPathCaseFoldHost(t, true)
	fx12EffectsOn(t)
	h := newGAP0048Home(t)
	write := func(p string) map[string]any { return map[string]any{"file_path": p, "content": `{"model": "x"}`} }
	plain := fx12LaneVerdicts(t, "claudecode", "Write", write(h.userSettings), h.home, h.project)
	for _, spelled := range []string{
		strings.Replace(h.userSettings, "/.claude/", "/.CLAUDE/", 1),
		strings.Replace(h.userSettings, "/.claude/settings.json", "/.Claude/Settings.JSON", 1),
	} {
		got := fx12LaneVerdicts(t, "claudecode", "Write", write(spelled), h.home, h.project)
		for tier, want := range plain {
			if got[tier] != want {
				t.Errorf("Write %s %s: %v, the plain spelling %v", spelled, tier, got[tier], want)
			}
		}
	}
	if plain["managed strict"] != decide.Block {
		t.Errorf("plain managed strict: %v, want block", plain["managed strict"])
	}
}
