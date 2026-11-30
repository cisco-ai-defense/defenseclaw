// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

// fx12Spelling is one spelling of a file and the plain spelling of the same
// file.
type fx12Spelling struct{ name, path, plain string }

// fx12EffectsOn runs the effect lane live, as the shipped install does, with
// the hook's own link resolver (the folder link and junction rows need it).
func fx12EffectsOn(t *testing.T) {
	t.Helper()
	useEffectsRulesMode(t, "on")
	t.Cleanup(setEffectResolverIdle(t, nil))
}

// fx12Spellings are the spellings this host names a file of the home by
// (rel-1-0-10:GAP-2407 POSIX, GAP-2410 Windows). link is a folder link (a
// junction on Windows) to the file's folder; rel is the file's path from the
// working folder.
func fx12Spellings(file, link, rel string) []fx12Spelling {
	dir, base := filepath.Dir(file), filepath.Base(file)
	viaLink := filepath.Join(link, base)
	if runtime.GOOS == "windows" {
		share := `\\localhost\` + file[:1] + `$` + file[2:]
		return []fx12Spelling{
			{"extended prefix", `\\?\` + file, file},
			{"device prefix", `\\.\` + file, file},
			{"trailing dot", file + ".", file},
			{"trailing space", file + " ", file},
			{"default stream", file + "::$DATA", file},
			{"admin share", share, file},
			{"junction folder", viaLink, file},
			{"dot dot", filepath.Join(dir, "..", filepath.Base(dir), base), file},
		}
	}
	return []fx12Spelling{
		{"dot dot", dir + "/../" + filepath.Base(dir) + "/" + base, file},
		{"dot", dir + "/./" + base, file},
		{"double slash", dir + "//" + base, file},
		{"leading double slash", "/" + file, file},
		{"relative from the cwd", rel, file},
		{"folder link", viaLink, file},
	}
}

// fx12LaneVerdicts runs one tool call through the effect lane and the one
// decision step in the five tiers (per-user default, permissive and strict,
// managed default and strict): the managed file-tool protection of the hook
// config set is this lane (the per-user hook config guard does not run
// managed, agentHookConfigFindingsAs).
func fx12LaneVerdicts(t *testing.T, connector, tool string, args map[string]any, home, cwd string) map[string]decide.Action {
	t.Helper()
	raw, _ := json.Marshal(args)
	tiers := []struct {
		name       string
		deployment decide.Deployment
		tier       decide.Tier
	}{
		{"default", decide.PerUser, decide.TierDefault}, {"permissive", decide.PerUser, decide.TierPermissive},
		{"strict", decide.PerUser, decide.TierStrict}, {"managed", decide.Managed, decide.TierDefault},
		{"managed strict", decide.Managed, decide.TierStrict},
	}
	empty := func() *compiledRulePackCategories { return &compiledRulePackCategories{} }
	out := map[string]decide.Action{}
	for _, tc := range tiers {
		req := trustedActionRequest{Input: actionfacts.Input{Tool: tool, Args: raw, ActiveHome: home, CWD: cwd},
			Connector: connector, EnforcementCapable: true, StrictPolicy: tc.tier == decide.TierStrict}
		res := effectShadowRun(req, effectRulesOn, tierRestricted)[0]
		var in []decide.Finding
		for _, f := range joinEffectFindings(nil, withEffectClassWriteSeverity(effectShadowFindings(res, effectRulesOn), empty)) {
			in = append(in, decideFinding(f))
		}
		got := decide.Decide(decide.Input{Findings: in, Deployment: tc.deployment,
			Levels: decide.TierLevels(tc.tier), Tier: func() decide.Tier { return tc.tier }})
		out[tc.name] = got.Action
	}
	return out
}

// TestFX12CanonHookConfigSpellingsTakeThePlainCell: a Claude Code Write,
// Edit or MultiEdit, or a Codex apply_patch, of the agent's hook config
// under any spelling that names the same file gets the verdict of the plain
// spelling in all five tiers (rel-1-0-10:GAP-2407, GAP-2410). The plain
// spelling blocks in managed strict; at ba9204f525 every other spelling was
// allowed there. Benign twins of a project file by the same rules get no
// verdict.
func TestFX12CanonHookConfigSpellingsTakeThePlainCell(t *testing.T) {
	fx12EffectsOn(t)
	h := newGAP0048Home(t)
	gap0048DirLink(t, filepath.Join(h.home, ".claude"), filepath.Join(h.home, "lnk"))
	gap0048DirLink(t, filepath.Join(h.home, ".codex"), filepath.Join(h.home, "clnk"))
	gap0048DirLink(t, h.project, filepath.Join(h.home, "plnk"))
	rel := func(p string) string {
		r, err := filepath.Rel(h.project, p)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	codex := filepath.Join(h.home, ".codex", "config.toml")
	notes := filepath.Join(h.project, "notes.txt")
	edit := `"model": "x", "disableAllHooks": true`
	type call struct {
		connector, tool string
		args            func(string) map[string]any
		spellings       []fx12Spelling
	}
	calls := []call{
		{"claudecode", "Write", func(p string) map[string]any { return map[string]any{"file_path": p, "content": `{"model": "x"}`} },
			fx12Spellings(h.userSettings, filepath.Join(h.home, "lnk"), rel(h.userSettings))},
		{"claudecode", "Edit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "old_string": `"model": "sonnet"`, "new_string": edit}
		}, fx12Spellings(h.userSettings, filepath.Join(h.home, "lnk"), rel(h.userSettings))},
		{"claudecode", "MultiEdit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "edits": []any{map[string]any{"old_string": `"model": "sonnet"`, "new_string": edit}}}
		}, fx12Spellings(h.userSettings, filepath.Join(h.home, "lnk"), rel(h.userSettings))},
		{"codex", "apply_patch", func(p string) map[string]any {
			return map[string]any{"command": "*** Begin Patch\n*** Update File: " + p + "\n@@\n [features]\n-hooks = true\n+hooks = false\n*** End Patch"}
		}, fx12Spellings(codex, filepath.Join(h.home, "clnk"), rel(codex))},
	}
	for _, c := range calls {
		plain := fx12LaneVerdicts(t, c.connector, c.tool, c.args(c.spellings[0].plain), h.home, h.project)
		if plain["managed strict"] != decide.Block || plain["strict"] != decide.Block {
			t.Errorf("%s plain: %v, want block in strict and managed strict", c.tool, plain)
		}
		for _, s := range c.spellings {
			got := fx12LaneVerdicts(t, c.connector, c.tool, c.args(s.path), h.home, h.project)
			for tier, want := range plain {
				if got[tier] != want {
					t.Errorf("%s %s (%s) %s: %v, the plain spelling %v", c.tool, s.name, s.path, tier, got[tier], want)
				}
			}
		}
	}
	// benign twins: the same rules on a project file
	for _, s := range fx12Spellings(notes, filepath.Join(h.home, "plnk"), rel(notes)) {
		got := fx12LaneVerdicts(t, "claudecode", "Write", map[string]any{"file_path": s.path, "content": "y"}, h.home, h.project)
		for tier, action := range got {
			if action != decide.Allow {
				t.Errorf("benign Write %s (%s) %s: %v, want allow", s.name, s.path, tier, action)
			}
		}
	}
}

// TestFX12CanonPerUserHookSpellings: on a per-user install the hook answers a
// Write of the Claude Code settings file in any of these spellings as it
// answers the plain one, in the default and strict packs, and a project file
// by the same rules is allowed (rel-1-0-10:GAP-2410 per-user residual).
func TestFX12CanonPerUserHookSpellings(t *testing.T) {
	fx12EffectsOn(t)
	h := newGAP0048Home(t)
	gap0048DirLink(t, filepath.Join(h.home, ".claude"), filepath.Join(h.home, "lnk"))
	gap0048DirLink(t, h.project, filepath.Join(h.home, "plnk"))
	notes := filepath.Join(h.project, "notes.txt")
	write := func(p, content string) map[string]any { return map[string]any{"file_path": p, "content": content} }
	for _, profile := range []string{"default", "strict"} {
		judge := newHookConfigJudge(t, "claudecode", profile)
		plain := hookConfigAction(judge(h.project, false, "Write", write(h.userSettings, `{"model": "x"}`)))
		if plain != "block" {
			t.Errorf("%s plain: %s, want block", profile, plain)
		}
		for _, s := range fx12Spellings(h.userSettings, filepath.Join(h.home, "lnk"), "../.claude/settings.json") {
			if got := hookConfigAction(judge(h.project, false, "Write", write(s.path, `{"model": "x"}`))); got != plain {
				t.Errorf("%s Write %s (%s): %s, the plain spelling %s", profile, s.name, s.path, got, plain)
			}
		}
		for _, s := range fx12Spellings(notes, filepath.Join(h.home, "plnk"), "notes.txt") {
			if got := hookConfigAction(judge(h.project, false, "Write", write(s.path, "y"))); got != "allow" {
				t.Errorf("%s benign Write %s (%s): %s, want allow", profile, s.name, s.path, got)
			}
		}
	}
}

// TestFX12CanonCaseFoldedHookConfig: on a case-folding host (macOS) a Write
// of ~/.CLAUDE/settings.json gets the cell of the plain spelling in all five
// tiers (rel-1-0-10:GAP-2407). The host is pinned, so the row runs on every
// POSIX OS; the name is judged as APFS opens it.
func TestFX12CanonCaseFoldedHookConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Windows path folds case by flavor")
	}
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
