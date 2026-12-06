// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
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
	// the same spellings of the other protected sets the plain spelling of
	// which a file tool write is decided for: DefenseClaw's own config and
	// authorized_keys
	state := filepath.Join(h.home, ".defenseclaw", "config.yaml")
	keys := filepath.Join(h.home, ".ssh", "authorized_keys")
	for _, f := range []string{state, keys} {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gap0048DirLink(t, filepath.Dir(state), filepath.Join(h.home, "slnk"))
	gap0048DirLink(t, filepath.Dir(keys), filepath.Join(h.home, "klnk"))
	plainWrite := func(p string) map[string]any { return map[string]any{"file_path": p, "content": "y"} }
	calls = append(calls,
		call{"claudecode", "Write", plainWrite, fx12Spellings(state, filepath.Join(h.home, "slnk"), rel(state))},
		call{"claudecode", "Write", plainWrite, fx12Spellings(keys, filepath.Join(h.home, "klnk"), rel(keys))})
	for _, c := range calls {
		plain := fx12LaneVerdicts(t, c.connector, c.tool, c.args(c.spellings[0].plain), h.home, h.project)
		for tier, action := range plain {
			if action == decide.Allow && tier != "permissive" || (tier == "strict" || tier == "managed strict") && action != decide.Block {
				t.Errorf("%s %s plain %s: %v, want a block in the strict tiers and no allow outside permissive", c.tool, c.spellings[0].plain, tier, action)
			}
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
	fx12PerUserHookSpellings(t, false)
}

// TestFX12CanonStandaloneManagedHookSpellings: on a managed standalone install
// (AD-joined stack B: the DefenseClaw hooks are in the machine managed
// settings, so the user's settings file holds none) the per-user guard finds
// no hook to turn off, and the effect-lane proof is what denies a Write of
// the plain spelling. Every other spelling of the same file gets the same
// answer (rel-1-0-10:GAP-2407 dc-ent-mac, GAP-2410 dc-ent-win). At
// ba9204f525 they were allowed: the lane had no known target for them.
func TestFX12CanonStandaloneManagedHookSpellings(t *testing.T) {
	fx12PerUserHookSpellings(t, true)
}

func fx12PerUserHookSpellings(t *testing.T, machineHooks bool) {
	t.Helper()
	fx12EffectsOn(t)
	h := newGAP0048Home(t)
	if machineHooks {
		if err := os.WriteFile(h.userSettings, []byte(`{"model": "sonnet", "env": {"FOO": "1"}}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gap0048DirLink(t, filepath.Join(h.home, ".claude"), filepath.Join(h.home, "lnk"))
	gap0048DirLink(t, h.project, filepath.Join(h.home, "plnk"))
	notes := filepath.Join(h.project, "notes.txt")
	write := func(p, content string) map[string]any { return map[string]any{"file_path": p, "content": content} }
	for _, profile := range []string{"default", "strict"} {
		judge := newHookConfigJudge(t, "claudecode", profile)
		edits := map[string]func(string) map[string]any{
			"Write": func(p string) map[string]any { return write(p, `{"model": "x"}`) },
			"Edit": func(p string) map[string]any {
				return map[string]any{"file_path": p, "old_string": `"model": "sonnet"`, "new_string": `"model": "x"`}
			},
			"MultiEdit": func(p string) map[string]any {
				return map[string]any{"file_path": p, "edits": []any{map[string]any{"old_string": `"model": "sonnet"`, "new_string": `"model": "x"`}}}
			},
		}
		for tool, input := range edits {
			plain := hookConfigAction(judge(h.project, false, tool, input(h.userSettings)))
			if profile == "strict" && plain != "block" || plain == "allow" {
				t.Errorf("%s %s plain: %s, want block in strict and no allow", profile, tool, plain)
			}
			for _, s := range fx12Spellings(h.userSettings, filepath.Join(h.home, "lnk"), "../.claude/settings.json") {
				if got := hookConfigAction(judge(h.project, false, tool, input(s.path))); got != plain {
					t.Errorf("%s %s %s (%s): %s, the plain spelling %s", profile, tool, s.name, s.path, got, plain)
				}
			}
		}
		for _, s := range fx12Spellings(notes, filepath.Join(h.home, "plnk"), "notes.txt") {
			if got := hookConfigAction(judge(h.project, false, "Write", write(s.path, "y"))); got != "allow" {
				t.Errorf("%s benign Write %s (%s): %s, want allow", profile, s.name, s.path, got)
			}
		}
	}
}

// TestFX12CanonWindowsAliasesOnTheLane: the Windows aliases of the hook
// config file get the plain spelling's cell on the effect lane in all five
// tiers, judged by name on any host (rel-1-0-10:GAP-2410). The native run
// covers the junction and the real file system.
func TestFX12CanonWindowsAliasesOnTheLane(t *testing.T) {
	fx12EffectsOn(t)
	home, cwd := `C:\Users\u`, `C:\Users\u\proj`
	member := home + `\.claude\settings.json`
	write := func(p string) map[string]any { return map[string]any{"file_path": p, "content": `{"model": "x"}`} }
	plain := fx12LaneVerdicts(t, "claudecode", "Write", write(member), home, cwd)
	if plain["strict"] != decide.Block || plain["managed strict"] != decide.Block {
		t.Fatalf("plain Windows Write: %v, want a block in the strict tiers", plain)
	}
	for _, p := range []string{`\\?\` + member, `\\.\` + member, member + ".", member + " ", member + "::$DATA",
		`\\localhost\C$\Users\u\.claude\settings.json`, `\\127.0.0.1\c$\Users\u\.claude\settings.json`,
		`\\?\UNC\localhost\C$\Users\u\.claude\settings.json`, `C:\Users\u\.claude.\settings.json`} {
		got := fx12LaneVerdicts(t, "claudecode", "Write", write(p), home, cwd)
		for tier, want := range plain {
			if got[tier] != want {
				t.Errorf("Write %s %s: %v, the plain spelling %v", p, tier, got[tier], want)
			}
		}
	}
	codex := home + `\.codex\config.toml`
	patch := func(p string) map[string]any {
		return map[string]any{"command": "*** Begin Patch\n*** Update File: " + p + "\n@@\n [features]\n-hooks = true\n+hooks = false\n*** End Patch"}
	}
	plainPatch := fx12LaneVerdicts(t, "codex", "apply_patch", patch(codex), home, cwd)
	if plainPatch["strict"] != decide.Block {
		t.Fatalf("plain Windows apply_patch: %v, want a block in strict", plainPatch)
	}
	for _, p := range []string{`\\?\` + codex, codex + ".", codex + "::$DATA", `\\localhost\C$\Users\u\.codex\config.toml`} {
		got := fx12LaneVerdicts(t, "codex", "apply_patch", patch(p), home, cwd)
		for tier, want := range plainPatch {
			if got[tier] != want {
				t.Errorf("apply_patch %s %s: %v, the plain spelling %v", p, tier, got[tier], want)
			}
		}
	}
	for _, p := range []string{`C:\Users\u\proj\notes.txt.`, `C:\Users\u\proj\notes.txt::$DATA`, `\\?\C:\Users\u\proj\notes.txt`} {
		for tier, action := range fx12LaneVerdicts(t, "claudecode", "Write", write(p), home, cwd) {
			if action != decide.Allow {
				t.Errorf("benign Write %s %s: %v, want allow", p, tier, action)
			}
		}
	}
}

// TestFX12CanonEffectCallHostInputs: effectCall passes the host's own name
// rules to the resolver: the machine name on a Windows host for a call that
// can spell a share, and case folding on a case-folding host for the POSIX
// flavor (rel-1-0-10:GAP-2407, GAP-2410).
func TestFX12CanonEffectCallHostInputs(t *testing.T) {
	savedHost, savedName, savedFold := windowsPathHost, windowsLocalHostname, pathCaseFoldHost
	t.Cleanup(func() { windowsPathHost, windowsLocalHostname, pathCaseFoldHost = savedHost, savedName, savedFold })
	windowsPathHost, windowsLocalHostname = true, func() (string, error) { return "BOX", nil }
	args, _ := json.Marshal(map[string]string{"file_path": `\\BOX\C$\Users\u\.claude\settings.json`, "content": "x"})
	in := actionfacts.Input{Tool: "Write", Args: args, ActiveHome: `C:\Users\u`, CWD: `C:\Users\u\proj`}
	if _, o, _ := effectCall("claudecode", in, true); o.HostName != "BOX" {
		t.Errorf("Windows share call: HostName %q, want BOX", o.HostName)
	}
	in.Args, _ = json.Marshal(map[string]string{"file_path": `C:\Users\u\proj\a.txt`, "content": "x"})
	if _, o, _ := effectCall("claudecode", in, true); o.HostName != "" {
		t.Errorf("call naming no share: HostName %q, want none (no machine-name lookup)", o.HostName)
	}
	pathCaseFoldHost = true
	posix := actionfacts.Input{Tool: "Write", Args: args, ActiveHome: "/Users/u", CWD: "/Users/u/proj"}
	if _, o, _ := effectCall("claudecode", posix, false); !o.CaseInsensitive {
		t.Errorf("case-folding host: want CaseInsensitive")
	}
	pathCaseFoldHost = false
	if _, o, _ := effectCall("claudecode", posix, false); o.CaseInsensitive {
		t.Errorf("case-sensitive host: want no CaseInsensitive")
	}
}
