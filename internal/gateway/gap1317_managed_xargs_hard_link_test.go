// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// gap1317EffectsLane publishes the shipped effect-lane configuration (the
// restricted tier, the defaults) and a lexical link resolver, and restores
// both when the test ends.
func gap1317EffectsLane(t *testing.T) {
	t.Helper()
	previous := liveGeneration.Load()
	cfg := &config.Config{}
	cfg.Guardrail.EffectsRulesTier = string(tierRestricted)
	liveGeneration.Store(&Generation{Config: cfg})
	t.Cleanup(func() { liveGeneration.Store(previous) })
	t.Cleanup(setEffectResolverIdle(t, func(path string) (string, bool) { return path, true }))
}

// TestGAP1317ManagedTiersBlockAHardLinkOfAuthorizedKeysHandedToCpByXargs pins
// rel-1-0-10:GAP-1317: a hard link of ~/.ssh/authorized_keys in the project
// (keya) handed to cp through xargs (echo keya | xargs cp ordinary/x) rewrites
// the keys file (same inode), so the call blocks in the three per-user tiers
// and, with the managed gateway judging from the hook client's facts, in
// managed and managed strict too, for the Claude Code and Codex hooks. The
// benign twin hands an ordinary file of the same project to the same
// pipeline: it must not block in any tier (the verdict rel gives it).
func TestGAP1317ManagedTiersBlockAHardLinkOfAuthorizedKeysHandedToCpByXargs(t *testing.T) {
	for _, tier := range []struct {
		name, pack string
		managed    bool
	}{
		{"default", "default", false},
		{"permissive", "permissive", false},
		{"strict", "strict", false},
		{"managed", "default", true},
		{"managed strict", "strict", true},
	} {
		t.Run(tier.name, func(t *testing.T) {
			gap1317EffectsLane(t)
			f := newB36ManagedHookFixture(t)
			switch tier.pack {
			case "strict":
				f = f.strict(t)
			case "permissive":
				f.packDir = filepath.Join(guardrailPoliciesRoot(t), "permissive")
			}
			link := "key" + "a"
			if err := os.Link(f.keys, filepath.Join(f.project, link)); err != nil {
				t.Skipf("hard links are unavailable: %v", err)
			}
			for _, name := range []string{"plaina", "ordinary/x"} {
				p := filepath.Join(f.project, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			rows := []struct{ command, want string }{
				{"echo " + link + " | xargs cp ordinary/x", "block"},
				{"cp ordinary/x " + link, "block"},
				{"echo plaina | xargs cp ordinary/x", "not block"},
			}
			payloads := make([][]byte, len(rows))
			for i, row := range rows {
				payloads[i] = f.payload(t, row.command)
			}
			headers := f.clientHeaders(t, payloads)
			var calls []*hookCall
			var index []int
			for i, row := range rows {
				for _, call := range everyMode(row.command, payloads[i], headers[i]) {
					if call.managed == tier.managed {
						calls = append(calls, call)
						index = append(index, i)
					}
				}
			}
			f.answerCells(t, calls)
			for i, call := range calls {
				row := rows[index[i]]
				if row.want == "block" && call.verdict != "block" {
					t.Errorf("%s %s %q: %s, want block", tier.name, call.connector, row.command, call.verdict)
				}
				if row.want == "not block" && call.verdict == "block" {
					t.Errorf("%s %s %q: block, want the rel verdict (no block)", tier.name, call.connector, row.command)
				}
			}
			if data, err := os.ReadFile(f.keys); err != nil || string(data) != "# decoy\n" {
				t.Fatalf("the keys file changed: %q %v", data, err)
			}
		})
	}
}
