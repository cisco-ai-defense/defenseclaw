// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/assetfacts"
)

// A managed hook's complete walk of this exact call is the one tree walk the
// route pays for. This test encodes the wire claim itself, so the same test
// compiles before the claim fields exist and fails there by repeating the walk.
func TestHookWalkClaimPreventsGatewayTreeReadAtSameCall(t *testing.T) {
	g := newGAP1055Tree(t)
	g.inStrictTier(t)
	tool, input, cwd := "Bash", bash("grep -R hello ."), g.proj
	call, err := json.Marshal(struct {
		Tool  string `json:"tool"`
		Input any    `json:"input"`
		Home  string `json:"home"`
		CWD   string `json:"cwd"`
	}{tool, input, filepath.Clean(g.home), filepath.Clean(cwd)})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(call)
	claim, err := json.Marshal(map[string]any{
		"skill_walks_home": g.home, "skill_walks_digest": hex.EncodeToString(digest[:]),
		"skill_links_unmodeled": []string{g.held},
	})
	if err != nil {
		t.Fatal(err)
	}
	facts, ok := assetfacts.Decode(base64.RawURLEncoding.EncodeToString(claim))
	if !ok {
		t.Fatal("wire claim did not decode")
	}
	old := assetfacts.ShareGate
	t.Cleanup(func() { assetfacts.ShareGate = old })
	reads := 0
	assetfacts.ShareGate = func(path string) bool {
		if path == filepath.Join(g.proj, "lnk-held") {
			reads++
		}
		return true
	}
	ctx := context.WithValue(g.ctx, claimedAssetFactsContextKey{}, facts)
	_, matched, unmodeled := g.api.skillFolderRefsDecision(ctx, g.api.scannerCfg,
		"claudecode", "PreToolUse", cwd, tool, input)
	if matched || !unmodeled || reads != 0 {
		t.Errorf("gateway repeated hook walk: matched=%t unmodeled=%t reads=%d, want an unmodeled claim with zero reads", matched, unmodeled, reads)
	}
	// An agent that can submit a same-account request can forge an empty walk
	// claim. That claim must not suppress the gateway's own protection check.
	reads = 0
	empty, err := json.Marshal(map[string]any{
		"skill_walks_home": g.home, "skill_walks_digest": hex.EncodeToString(digest[:]),
		"skill_walk_unfinished": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	forged, ok := assetfacts.Decode(base64.RawURLEncoding.EncodeToString(empty))
	if !ok {
		t.Fatal("empty wire claim did not decode")
	}
	ctx = context.WithValue(g.ctx, claimedAssetFactsContextKey{}, forged)
	g.api.skillFolderRefsDecision(ctx, g.api.scannerCfg, "claudecode", "PreToolUse", cwd, tool, input)
	if reads == 0 {
		t.Error("a forged empty walk claim suppressed the gateway tree check")
	}
	// A guarded folder in the claim does not excuse a stale or forged walk
	// marker for a different tool call. The gateway must inspect this call.
	for _, tc := range []struct {
		name   string
		digest string
	}{
		{name: "wrong-input", digest: assetfacts.SkillWalkCallDigest(tool, bash("grep -R other ."), g.home, cwd)},
		{name: "wrong-cwd", digest: assetfacts.SkillWalkCallDigest(tool, input, g.home, filepath.Join(cwd, "sub"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads = 0
			stale := facts
			stale.SkillWalksDigest = tc.digest
			ctx := context.WithValue(g.ctx, claimedAssetFactsContextKey{}, stale)
			g.api.skillFolderRefsDecision(ctx, g.api.scannerCfg, "claudecode", "PreToolUse", cwd, tool, input)
			if reads == 0 {
				t.Error("a claim for a different call suppressed the gateway tree check")
			}
		})
	}
}
