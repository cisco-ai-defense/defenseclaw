// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package configcatalog

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	policyassets "github.com/defenseclaw/defenseclaw/policies"
)

var repoRules = sync.OnceValues(func() (*RulesCatalog, error) {
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}
	return BuildRules(RulesInput{Root: root})
})

func rulesByID(t *testing.T) (*RulesCatalog, map[string]Rule) {
	t.Helper()
	cat, err := repoRules()
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]Rule, len(cat.Rules))
	for _, r := range cat.Rules {
		out[r.ID] = r
	}
	return cat, out
}

// yamlRuleIDs reads the rule IDs of the rule files under dir with a plain
// YAML decode, independent of the rule-pack loader.
func yamlRuleIDs(t *testing.T, dir string) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Rules []struct {
				ID string `yaml:"id"`
			} `yaml:"rules"`
		}
		if err := yaml.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, r := range doc.Rules {
			if ids[r.ID] {
				t.Fatalf("%s: duplicate rule %s", f, r.ID)
			}
			ids[r.ID] = true
		}
	}
	return ids
}

func TestRulesCatalogCountsMatchPackYAML(t *testing.T) {
	cat, byID := rulesByID(t)
	all := map[string]bool{}
	for _, preset := range Presets {
		want := yamlRuleIDs(t, filepath.Join(repoRoot, "policies/guardrail", preset, "rules"))
		got := map[string]bool{}
		for id, r := range byID {
			if _, ok := r.Presets[preset]; ok {
				got[id] = true
			}
		}
		if len(got) != len(want) || cat.Meta.Counts.ByPreset[preset] != len(want) {
			t.Errorf("%s: catalog has %d rules (meta %d), the pack YAML %d", preset, len(got), cat.Meta.Counts.ByPreset[preset], len(want))
		}
		for id := range want {
			all[id] = true
			if !got[id] {
				t.Errorf("%s: rule %s is missing", preset, id)
			}
		}
		pack := findPack(t, cat, preset)
		if pack.RuleCount != len(want) {
			t.Errorf("%s pack rule_count %d, want %d", preset, pack.RuleCount, len(want))
		}
	}
	// Strict ships every default rule and its own strict-only rules.
	if cat.Meta.Counts.ByPreset["strict"] <= cat.Meta.Counts.ByPreset["default"] {
		t.Errorf("strict %d rules, want more than default %d", cat.Meta.Counts.ByPreset["strict"], cat.Meta.Counts.ByPreset["default"])
	}

	dirs, err := filepath.Glob(filepath.Join(repoRoot, "policies/guardrail-use-cases/*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) != len(cat.Protections) {
		t.Fatalf("%d protection directories, %d protections", len(dirs), len(cat.Protections))
	}
	for _, dir := range dirs {
		name := filepath.Base(dir)
		want := yamlRuleIDs(t, filepath.Join(dir, "rules"))
		var prot *Protection
		for i := range cat.Protections {
			if cat.Protections[i].Name == name {
				prot = &cat.Protections[i]
			}
		}
		if prot == nil {
			t.Fatalf("protection %s missing", name)
		}
		if len(prot.RuleIDs) != len(want) || prot.Activatable != (len(want) > 0) {
			t.Errorf("protection %s: %d rules activatable %v, YAML %d", name, len(prot.RuleIDs), prot.Activatable, len(want))
		}
		if len(want) > 0 && cat.Meta.Counts.ByProtection[name] != len(want) {
			t.Errorf("protection %s meta count %d, want %d", name, cat.Meta.Counts.ByProtection[name], len(want))
		}
		for id := range want {
			all[id] = true
			if r, ok := byID[id]; !ok || !slices.Contains(r.ProtectionIDs, name) {
				t.Errorf("rule %s does not name protection %s", id, name)
			}
		}
	}
	if len(all) != len(cat.Rules) || cat.Meta.Counts.Rules != len(all) {
		t.Errorf("catalog has %d rules, the YAML %d distinct IDs", len(cat.Rules), len(all))
	}
}

func TestRulesCatalogCoversGuardrailRuleIDs(t *testing.T) {
	cat, byID := rulesByID(t)
	judges := map[string]bool{}
	for _, j := range cat.JudgeFindings {
		judges[j.ID] = true
		if !j.ReadOnly || !strings.HasPrefix(j.ID, "JUDGE-") {
			t.Errorf("judge finding %+v is not a read-only JUDGE- ID", j)
		}
	}
	ids, err := policyassets.GuardrailRuleIDs()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if _, rule := byID[id]; !rule && !judges[id] {
			t.Errorf("GuardrailRuleIDs has %s, which the catalog lacks", id)
		}
	}
}

func TestRulesCatalogFields(t *testing.T) {
	cat, byID := rulesByID(t)
	classes := map[string]bool{CanBlockToolCalls: true, CanBlockToolCallsWithProof: true, CanBlockContentOnly: true,
		CanBlockAlertsAtMost: true, CanBlockRecordsOnly: true, CanBlockNoEffect: true}
	groups := map[string]bool{}
	for _, g := range cat.Groups {
		groups[g.ID] = true
	}
	for _, r := range cat.Rules {
		if r.Title == "" || r.Category == "" || r.Source == "" || !groups[r.Group] {
			t.Errorf("%s: incomplete rule %+v", r.ID, r)
		}
		if !classes[r.CanBlock] {
			t.Errorf("%s: can_block %q", r.ID, r.CanBlock)
		}
		for p := range r.Presets {
			if !classes[r.CanBlockByPreset[p]] || r.EnforcementByPreset[p] == "" {
				t.Errorf("%s: preset %s has no class", r.ID, p)
			}
		}
		switch r.Engine {
		case "cel", "regex", "builtin":
		default:
			t.Errorf("%s: engine %q", r.ID, r.Engine)
		}
	}
	if !sort.SliceIsSorted(cat.Rules, func(i, j int) bool { return cat.Rules[i].ID < cat.Rules[j].ID }) {
		t.Fatal("rules are not sorted by id")
	}

	for id, want := range map[string]string{
		// A semantic owner caps exact destructive SQL at an alert.
		"impact.sql_destructive_mutation": CanBlockAlertsAtMost,
		// An alias of the alert-only CMD-CHMOD-WORLD owner.
		"CMD-CHOWN-ROOT": CanBlockAlertsAtMost,
		// A pattern-only C2 destination needs a typed ActionFact.
		"C2-WEBHOOK-SITE": CanBlockToolCallsWithProof,
		// Never matches; a Go reader selects it (cli.IsShippedToolCallRegexRule).
		"CMD-SECRET-REVEAL": CanBlockToolCallsWithProof,
		// Never matches and no Go lane names it.
		"CMD-NETCAT-LISTEN": CanBlockNoEffect,
	} {
		if got := byID[id].CanBlock; got != want {
			t.Errorf("%s can_block %s, want %s", id, got, want)
		}
	}
	for _, r := range cat.Rules {
		switch r.Category {
		case "secret", "enterprise-data", "trust-exploit":
			if !r.ToolCallOnly && r.Engine == "regex" && r.CanBlock != CanBlockContentOnly {
				t.Errorf("content rule %s can_block %s, want content_only", r.ID, r.CanBlock)
			}
		}
	}
	if !slices.Contains(byID["PATH-SSH-KEY"].Surfaces, "kernel_linux") {
		t.Errorf("PATH-SSH-KEY surfaces %v, want the kernel control", byID["PATH-SSH-KEY"].Surfaces)
	}
	if got := byID["credential.windows_lsass_memory_dump"].Platforms; !slices.Contains(got, "windows") {
		t.Errorf("windows rule platforms %v", got)
	}
}

func TestRulesCatalogGroupsAreComplete(t *testing.T) {
	cat, _ := rulesByID(t)
	seen := map[string]string{}
	for _, g := range cat.Groups {
		for _, id := range append(append([]string{}, g.RuleIDs...), g.JudgeFindings...) {
			if prev, dup := seen[id]; dup {
				t.Errorf("%s is in %s and %s", id, prev, g.ID)
			}
			seen[id] = g.ID
		}
	}
	for _, r := range cat.Rules {
		if seen[r.ID] != r.Group {
			t.Errorf("rule %s group %s, groups list %s", r.ID, r.Group, seen[r.ID])
		}
	}
	for _, j := range cat.JudgeFindings {
		if seen[j.ID] != j.Group {
			t.Errorf("judge finding %s group %s, groups list %s", j.ID, j.Group, seen[j.ID])
		}
	}
}

func TestRulesCatalogRefusesUngroupedRule(t *testing.T) {
	root := t.TempDir()
	src, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"policies/guardrail", "policies/guardrail-use-cases"} {
		if err := copyTree(filepath.Join(src, dir), filepath.Join(root, dir)); err != nil {
			t.Fatal(err)
		}
	}
	groups := filepath.Join(root, "policies/guardrail/rule-groups.yaml")
	data, err := os.ReadFile(groups)
	if err != nil {
		t.Fatal(err)
	}
	trimmed := bytes.Replace(data, []byte("      - C2-WEBHOOK-SITE\n"), nil, 1)
	if bytes.Equal(trimmed, data) {
		t.Fatal("fixture: C2-WEBHOOK-SITE is not listed")
	}
	if err := os.WriteFile(groups, trimmed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildRules(RulesInput{Root: root}); err == nil || !strings.Contains(err.Error(), "C2-WEBHOOK-SITE is in no group") {
		t.Fatalf("an ungrouped rule must fail the build, got %v", err)
	}
	stale := append(append([]byte{}, data...), []byte("  - id: stale\n    title: Stale\n    rules:\n      - NO-SUCH-RULE\n")...)
	if err := os.WriteFile(groups, stale, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildRules(RulesInput{Root: root}); err == nil || !strings.Contains(err.Error(), "NO-SUCH-RULE") {
		t.Fatalf("a grouped unknown rule must fail the build, got %v", err)
	}
}

func TestRulesCatalogDeterministic(t *testing.T) {
	cat, err := repoRules()
	if err != nil {
		t.Fatal(err)
	}
	first, err := Render(cat)
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	again, err := BuildRules(RulesInput{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	second, err := Render(again)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("two builds of the rules catalog differ")
	}
	// The catalog is metadata only: no rule pattern or expression.
	_, byID := rulesByID(t)
	rp, err := guardrail.LoadRulePack(filepath.Join(root, "policies/guardrail/default"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range rp.RuleFiles {
		for _, def := range file.Rules {
			if len(def.Pattern) > 12 && bytes.Contains(first, []byte(def.Pattern)) {
				t.Fatalf("rule %s pattern is in the catalog", def.ID)
			}
			if _, ok := byID[def.ID]; !ok {
				t.Fatalf("rule %s missing", def.ID)
			}
		}
	}
}

func findPack(t *testing.T, cat *RulesCatalog, name string) Pack {
	t.Helper()
	for _, p := range cat.Packs {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("pack %s missing", name)
	return Pack{}
}

func copyTree(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
}

// TestRelativeSourceThroughASymlinkedRoot: the policy loader reports resolved
// paths, so a repository root reached through a symlink (/tmp on macOS) must
// still give repository-relative sources, and a file outside it is refused.
func TestRelativeSourceThroughASymlinkedRoot(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "policies"), 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(repo, "policies", "c2.yaml")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "repo")
	if err := os.Symlink(repo, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(file)
	if err != nil {
		t.Fatal(err)
	}
	got, err := relativeSource(link, resolved)
	if err != nil || got != "policies/c2.yaml" {
		t.Fatalf("relativeSource(%s, %s) = %q, %v; want policies/c2.yaml", link, resolved, got, err)
	}
	if got, err := relativeSource(filepath.Join(repo, "policies"), filepath.Join(t.TempDir(), "other.yaml")); err == nil {
		t.Fatalf("a file outside the root gave %q", got)
	}
}
