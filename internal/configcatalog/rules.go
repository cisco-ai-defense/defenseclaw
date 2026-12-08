// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package configcatalog

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/cli"
	"github.com/defenseclaw/defenseclaw/internal/gateway"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"github.com/defenseclaw/defenseclaw/policies/kernel"
)

// Presets are the built-in rule packs, in catalog order.
var Presets = []string{"default", "strict", "permissive"}

// Can-block classes, the classes of the console rules view (agent-security-ui
// lib/slim.mjs: canBlockOf).
const (
	CanBlockToolCalls          = "tool_calls"
	CanBlockToolCallsWithProof = "tool_calls_with_proof"
	CanBlockContentOnly        = "content_only"
	CanBlockAlertsAtMost       = "alerts_at_most"
	CanBlockRecordsOnly        = "records_only"
	CanBlockNoEffect           = "no_effect"
)

// Tool-call lanes of a rule in one preset (enforcement_by_preset).
const (
	LaneSeverityMapped = "severity_mapped"
	LaneCodeProof      = "code_proof_lanes"
	LaneAlertOnly      = "alert_only"
	LaneDetectionOnly  = "detection_only"
	LaneNeverFires     = "never_fires"
	LaneNotScanned     = "not_scanned"
)

// neverMatches is the pattern of a rule that only an expression or a Go
// lane fires.
const neverMatches = "a^"

// RulesCatalog is the rules catalog document.
type RulesCatalog struct {
	Meta          RulesMeta      `json:"_meta"`
	Rules         []Rule         `json:"rules"`
	Groups        []RuleGroup    `json:"groups"`
	Packs         []Pack         `json:"packs"`
	Protections   []Protection   `json:"protections"`
	JudgeFindings []JudgeFinding `json:"judge_findings"`
}

// RulesMeta identifies the packs a rules catalog describes.
type RulesMeta struct {
	Generator        string      `json:"generator"`
	GeneratorVersion int         `json:"generator_version"`
	ProductVersion   string      `json:"product_version"`
	Counts           RulesCounts `json:"counts"`
}

// RulesCounts summarises the catalog.
type RulesCounts struct {
	Rules         int            `json:"rules"`
	ByPreset      map[string]int `json:"by_preset"`
	ByProtection  map[string]int `json:"by_protection"`
	CanBlock      map[string]int `json:"can_block"`
	JudgeFindings int            `json:"judge_findings"`
	Groups        int            `json:"groups"`
}

// Rule is one detection rule ID.
type Rule struct {
	ID           string   `json:"id"`
	Title        string   `json:"title"`
	Category     string   `json:"category"`
	Group        string   `json:"group"`
	Tags         []string `json:"tags"`
	Surfaces     []string `json:"surfaces"`
	ToolCallOnly bool     `json:"tool_call_only"`
	// Engine is cel (an expression decides on tool calls), regex (the
	// pattern decides) or builtin (only a Go lane emits it).
	Engine     string  `json:"engine"`
	Confidence float64 `json:"confidence"`
	// Platforms are the platform tags of the rule (windows, macos, linux,
	// posix, cloud, database, kubernetes, active-directory, container,
	// source-control); empty for every platform.
	Platforms []string              `json:"platforms"`
	Presets   map[string]RulePreset `json:"presets"`
	InPresets []string              `json:"in_presets"`
	// Protections are the protection packs that ship the rule; one that
	// also ships in a preset replaces that rule when the protection is on.
	Protections   []RuleProtection `json:"protections"`
	ProtectionIDs []string         `json:"protection_ids"`
	// CanBlock is canBlockOf(Enforcement). CanBlockByPreset describes what
	// each preset can block if the rule is enabled; Presets[p].Enabled says
	// whether that shipped preset currently activates the rule. A console
	// must use both fields when showing active protection.
	CanBlock            string              `json:"can_block"`
	CanBlockByPreset    map[string]string   `json:"can_block_by_preset"`
	SurfacesByPreset    map[string][]string `json:"surfaces_by_preset"`
	Enforcement         Enforcement         `json:"enforcement"`
	EnforcementByPreset map[string]string   `json:"enforcement_by_preset"`
	Source              string              `json:"source"`
}

// RulePreset is the shipped state of a rule in one preset.
type RulePreset struct {
	Enabled  bool   `json:"enabled"`
	Severity string `json:"severity"`
}

// RuleProtection is the rule as one protection pack ships it.
type RuleProtection struct {
	Pack              string   `json:"pack"`
	Enabled           bool     `json:"enabled"`
	Severity          string   `json:"severity"`
	ReplacesBase      bool     `json:"replaces_base"`
	ReplacesInPresets []string `json:"replaces_in_presets"`
	CanBlock          string   `json:"can_block"`
	Source            string   `json:"source"`
}

// Enforcement is how the gateway can act on a rule's match, the fields
// canBlockOf reads.
type Enforcement struct {
	// Class is inert when the rule never fires anywhere, else active.
	Class string `json:"class"`
	// ContentSurfaces is severity_mapped when content scans (prompt,
	// completion, tool result) run the rule and map its severity to the
	// action, never_fires when its pattern never matches, not_scanned for an
	// action or tool-call-only rule.
	ContentSurfaces string `json:"content_surfaces"`
	// ToolCallCertainty is static (the expression decides), code_proof_required
	// (a Go check must prove the call), capped_at_alert, detection_only,
	// never_fires, or not_scanned for a content rule.
	ToolCallCertainty string `json:"tool_call_certainty"`
	// CodeOwned is set when Go code owns the rule: a semantic owner, an exact
	// fallback contract, or a shipped tool-call rule a Go reader selects.
	CodeOwned bool `json:"code_owned"`
}

// RuleGroup is one console rule group.
type RuleGroup struct {
	ID            string                     `json:"id"`
	Title         string                     `json:"title"`
	Description   string                     `json:"description"`
	RuleIDs       []string                   `json:"rule_ids"`
	JudgeFindings []string                   `json:"judge_findings"`
	ByPreset      map[string]GroupPresetInfo `json:"by_preset"`
}

// GroupPresetInfo counts a group's rules in one preset.
type GroupPresetInfo struct {
	Present int `json:"present"`
	Enabled int `json:"enabled"`
}

// Pack is one built-in rule pack.
type Pack struct {
	Name               string          `json:"name"`
	Posture            string          `json:"posture"`
	FilesDigest        string          `json:"files_digest"`
	RuleCount          int             `json:"rule_count"`
	EnabledRuleCount   int             `json:"enabled_rule_count"`
	SuppressionCount   int             `json:"suppression_count"`
	SensitiveToolCount int             `json:"sensitive_tool_count"`
	LocalPatternCount  int             `json:"local_pattern_count"`
	Judges             map[string]bool `json:"judges"`
}

// Protection is one add-on protection pack.
type Protection struct {
	Name        string   `json:"name"`
	Title       string   `json:"title"`
	Summary     string   `json:"summary"`
	Activatable bool     `json:"activatable"`
	RuleIDs     []string `json:"rule_ids"`
	Replaces    []string `json:"replaces"`
	Source      string   `json:"source"`
}

// JudgeFinding is one LLM judge finding ID, read-only in a policy.
type JudgeFinding struct {
	ID       string                 `json:"id"`
	Judge    string                 `json:"judge"`
	Title    string                 `json:"title"`
	Group    string                 `json:"group"`
	Presets  map[string]JudgePreset `json:"presets"`
	ReadOnly bool                   `json:"read_only"`
}

// JudgePreset is a judge finding's state in one preset.
type JudgePreset struct {
	Enabled             bool              `json:"enabled"`
	Severity            string            `json:"severity"`
	SeverityByDirection map[string]string `json:"severity_by_direction"`
}

// RulesInput is what BuildRules reads.
type RulesInput struct {
	// Root is the repository root.
	Root           string
	ProductVersion string
}

const (
	packsDir       = "policies/guardrail"
	protectionsDir = "policies/guardrail-use-cases"
	groupsFile     = "policies/guardrail/rule-groups.yaml"
)

type ruleDef struct {
	def      guardrail.RuleDefYAML
	category string
	source   string
}

// BuildRules reads the built-in packs, the protections, the rule groups and
// the gateway's code registries into the rules catalog.
func BuildRules(in RulesInput) (*RulesCatalog, error) {
	root := in.Root
	kernelRules := map[string]bool{}
	set, err := kernel.Load()
	if err != nil {
		return nil, fmt.Errorf("load kernel controls: %w", err)
	}
	for _, c := range set.Controls {
		kernelRules[c.RuleID] = true
	}

	cat := &RulesCatalog{}
	presetDefs := map[string]map[string]ruleDef{}
	var judges []judgeEntry
	for _, preset := range Presets {
		dir := filepath.Join(root, packsDir, preset)
		rp, err := guardrail.LoadRulePack(dir)
		if err != nil {
			return nil, fmt.Errorf("load rule pack %s: %w", preset, err)
		}
		defs := map[string]ruleDef{}
		for _, file := range rp.RuleFiles {
			source, err := relativeSource(root, file.SourcePath)
			if err != nil {
				return nil, err
			}
			for _, def := range file.Rules {
				if _, dup := defs[def.ID]; dup {
					return nil, fmt.Errorf("rule pack %s: duplicate rule %s", preset, def.ID)
				}
				defs[def.ID] = ruleDef{def: def, category: file.Category, source: source}
			}
		}
		presetDefs[preset] = defs
		summary := rp.Summary()
		pack := Pack{
			Name: preset, Posture: rp.Posture(), FilesDigest: summary.FilesDigest,
			RuleCount: summary.RuleCount, EnabledRuleCount: summary.EnabledRuleCount,
			SuppressionCount: summary.SuppressionCount, SensitiveToolCount: summary.SensitiveToolCount,
			LocalPatternCount: summary.LocalPatternCount, Judges: map[string]bool{},
		}
		for _, name := range sortedKeys(rp.JudgeConfigs) {
			j := rp.JudgeConfigs[name]
			if j == nil {
				continue
			}
			pack.Judges[name] = j.Enabled
			for _, catName := range sortedKeys(j.Categories) {
				c := j.Categories[catName]
				judges = append(judges, judgeEntry{preset: preset, judge: name, title: catName, enabled: j.Enabled,
					id: c.FindingID, severity: c.EffectiveSeverity("", ""),
					severityByDirection: map[string]string{"prompt": c.EffectiveSeverity("prompt", ""), "completion": c.EffectiveSeverity("completion", "")}})
			}
		}
		cat.Packs = append(cat.Packs, pack)
	}

	protections, protectionDefs, err := loadProtections(root, presetDefs)
	if err != nil {
		return nil, err
	}
	cat.Protections = protections

	groups, err := loadGroups(filepath.Join(root, groupsFile))
	if err != nil {
		return nil, err
	}

	ids := map[string]bool{}
	for _, defs := range presetDefs {
		for id := range defs {
			ids[id] = true
		}
	}
	for _, defs := range protectionDefs {
		for id := range defs {
			ids[id] = true
		}
	}

	counts := RulesCounts{ByPreset: map[string]int{}, ByProtection: map[string]int{}, CanBlock: map[string]int{}}
	for _, id := range sortedKeys(ids) {
		rule, err := buildRule(id, presetDefs, protectionDefs, protections, kernelRules)
		if err != nil {
			return nil, err
		}
		group, ok := groups.ruleGroup[id]
		if !ok {
			return nil, fmt.Errorf("rule %s is in no group; add it to %s", id, groupsFile)
		}
		rule.Group = group
		for _, p := range rule.InPresets {
			counts.ByPreset[p]++
		}
		for _, p := range rule.ProtectionIDs {
			counts.ByProtection[p]++
		}
		counts.CanBlock[rule.CanBlock]++
		cat.Rules = append(cat.Rules, rule)
	}

	cat.JudgeFindings, err = buildJudgeFindings(judges, groups)
	if err != nil {
		return nil, err
	}
	if err := groups.checkKnown(ids, cat.JudgeFindings); err != nil {
		return nil, err
	}
	cat.Groups = groups.render(cat.Rules, cat.JudgeFindings)

	counts.Rules = len(cat.Rules)
	counts.JudgeFindings = len(cat.JudgeFindings)
	counts.Groups = len(cat.Groups)
	cat.Meta = RulesMeta{
		Generator: "cmd/generate-config-catalogs", GeneratorVersion: GeneratorVersion,
		ProductVersion: in.ProductVersion, Counts: counts,
	}
	return cat, nil
}

func relativeSource(root, path string) (string, error) {
	if path == "" {
		return "", errors.New("rule file without a source path")
	}
	// The policy loader reports resolved paths; resolve the root too so a
	// checkout under a symlink (/tmp on macOS) still names repository files.
	if resolved, err := winpath.EvalLinks(root); err == nil {
		root = resolved
	}
	if resolved, err := winpath.EvalLinks(path); err == nil {
		path = resolved
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return "", fmt.Errorf("rule file %s: %w", path, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("rule file %s is outside the repository root %s", path, root)
	}
	return filepath.ToSlash(rel), nil
}

func buildRule(id string, presetDefs map[string]map[string]ruleDef, protectionDefs map[string]map[string]ruleDef,
	protections []Protection, kernelRules map[string]bool) (Rule, error) {
	codeLane := cli.IsShippedToolCallRegexRule(id)
	// The first definition, in preset then protection order, gives the
	// rule's own fields.
	var first *ruleDef
	firstPosture := ""
	for _, p := range Presets {
		if d, ok := presetDefs[p][id]; ok {
			first, firstPosture = &d, p
			break
		}
	}
	if first == nil {
		for _, prot := range protections {
			if d, ok := protectionDefs[prot.Name][id]; ok {
				first = &d
				break
			}
		}
	}
	if first == nil {
		return Rule{}, fmt.Errorf("rule %s has no definition", id)
	}
	own := gateway.RuleCodeOwnershipFor(id)
	proofRequired := protectedCredentialNeedsProof(id)
	r := Rule{
		ID: id, Title: first.def.Title, Category: first.category,
		Tags: append([]string{}, first.def.Tags...), ToolCallOnly: first.def.ToolCallOnly,
		Engine: engineOf(first.def), Confidence: first.def.Confidence,
		Platforms: platformsOf(first.def.Tags), Presets: map[string]RulePreset{}, InPresets: []string{},
		Protections: []RuleProtection{}, ProtectionIDs: []string{},
		CanBlockByPreset: map[string]string{}, SurfacesByPreset: map[string][]string{}, EnforcementByPreset: map[string]string{},
		Source: first.source,
	}
	r.Enforcement = enforcementOf(*first, own, firstPosture == "strict", codeLane, proofRequired)
	r.CanBlock = canBlockOf(r.Enforcement)
	for _, p := range Presets {
		d, ok := presetDefs[p][id]
		if !ok {
			continue
		}
		r.InPresets = append(r.InPresets, p)
		r.Presets[p] = RulePreset{Enabled: d.def.Enabled == nil || *d.def.Enabled, Severity: d.def.Severity}
		e := enforcementOf(d, own, p == "strict", codeLane, proofRequired)
		lane := laneOf(e)
		r.EnforcementByPreset[p] = lane
		r.CanBlockByPreset[p] = canBlockOf(e)
		r.SurfacesByPreset[p] = surfacesOf(e, kernelRules[id])
	}
	for _, prot := range protections {
		d, ok := protectionDefs[prot.Name][id]
		if !ok {
			continue
		}
		replacesIn := []string{}
		for _, p := range Presets {
			if _, in := presetDefs[p][id]; in {
				replacesIn = append(replacesIn, p)
			}
		}
		r.ProtectionIDs = append(r.ProtectionIDs, prot.Name)
		r.Protections = append(r.Protections, RuleProtection{
			Pack: prot.Name, Enabled: d.def.Enabled == nil || *d.def.Enabled, Severity: d.def.Severity,
			ReplacesBase: len(replacesIn) > 0, ReplacesInPresets: replacesIn, CanBlock: canBlockOf(enforcementOf(d, own, false, codeLane, proofRequired)), Source: d.source,
		})
	}
	r.Surfaces = surfacesOf(r.Enforcement, kernelRules[id])
	return r, nil
}

func engineOf(def guardrail.RuleDefYAML) string {
	switch {
	case strings.TrimSpace(def.Expression) != "":
		return "cel"
	case strings.TrimSpace(def.Pattern) != neverMatches:
		return "regex"
	}
	return "builtin"
}

// platformTags are the rule tags that name a platform.
var platformTags = map[string]bool{
	"windows": true, "macos": true, "linux": true, "posix": true, "cloud": true, "database": true,
	"kubernetes": true, "active-directory": true, "container": true, "source-control": true,
}

func platformsOf(tags []string) []string {
	out := []string{}
	for _, t := range tags {
		if platformTags[t] {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

// protectedCredentialNeedsProof follows the gateway's protected-write row.
// Those rules can also represent alert-only reads; a CEL match alone is not
// enough to determine whether their action can block.
func protectedCredentialNeedsProof(id string) bool {
	if !strings.HasPrefix(id, "PATH-") {
		return false
	}
	for _, row := range decide.Builtin().Rows {
		if row.ID == decide.RowKnownProtectedWrite {
			return slices.Contains(row.Rules, id)
		}
	}
	return false
}

// enforcementOf derives how the gateway acts on one rule definition from the
// definition and the code registries (internal/gateway: RuleCodeOwnershipFor):
//
//   - A rule of a content category (secret, enterprise-data, trust-exploit),
//     unless tool-call only, runs in the content scans, which map its
//     severity to the action (gateway rules.go: allowsCategory).
//   - A rule of an action category (command, sensitive-path, cognitive-file,
//     c2) or a tool-call-only rule is judged by the trusted tool-call
//     dispatcher (trusted_action_dispatch.go): an expression, its own or its
//     semantic owner's for an alias, decides it statically on the call's
//     facts unless the owner caps it or a decision-table row requires proof;
//     a pattern rule blocks only with a typed
//     ActionFact, a sensitive-path matcher or an exact fallback contract
//     proving the call (filterTrustedLegacyActionContext,
//     filterExactFallbackFindings).
//   - A rule whose pattern never matches and that has no expression fires
//     only from a Go lane: an exact fallback contract or a shipped tool-call
//     rule a Go reader selects (internal/cli: IsShippedToolCallRegexRule);
//     with neither it never fires.
func enforcementOf(d ruleDef, own gateway.RuleCodeOwnership, strict, codeLane, proofRequired bool) Enforcement {
	def := d.def
	hasExpr := strings.TrimSpace(def.Expression) != ""
	// An alias fires when its owner's finding, proven on the call, claims
	// it, under the owner's ceilings.
	decided := hasExpr || own.AliasOf != ""
	patternLive := strings.TrimSpace(def.Pattern) != neverMatches
	e := Enforcement{Class: "active", ContentSurfaces: LaneNotScanned, ToolCallCertainty: LaneNotScanned,
		CodeOwned: own.Semantic || own.Exact || own.SensitivePath || codeLane}
	toolCall := def.ToolCallOnly || gateway.RuleActionCategory(d.category)
	if !toolCall {
		if patternLive {
			e.ContentSurfaces = LaneSeverityMapped
		} else {
			e.ContentSurfaces = LaneNeverFires
		}
	} else {
		switch {
		case decided && own.SemanticDetectionOnly:
			e.ToolCallCertainty = LaneDetectionOnly
		case strict && ((decided && own.SemanticStrictBlocksProven) || (own.Exact && own.ExactStrictBlocksProven)):
			// The expression finds a candidate; the Go contract must prove the
			// pipe to an interpreter before the strict tier can block it.
			e.ToolCallCertainty = "code_proof_required"
		case decided && own.SemanticAlertOnly:
			e.ToolCallCertainty = "capped_at_alert"
		case decided && own.SemanticStrictEnforced && !strict:
			e.ToolCallCertainty = "capped_at_alert"
		case proofRequired:
			// Credential reads and writes take the gateway's typed proof
			// rows; a matching expression alone cannot establish a block.
			e.ToolCallCertainty = "code_proof_required"
		case hasExpr:
			// The expression decides on the call's facts, with the owner's
			// Go prerequisite when it has one: a static decision either way.
			e.ToolCallCertainty = "static"
		case own.CodeAlertOnly, own.Exact && own.ExactAlertOnly:
			e.ToolCallCertainty = "capped_at_alert"
		case own.Exact && own.ExactDetectionOnly:
			e.ToolCallCertainty = LaneDetectionOnly
		case own.Exact, own.SensitivePath, own.AliasOf != "", patternLive, codeLane:
			e.ToolCallCertainty = "code_proof_required"
		default:
			e.ToolCallCertainty = LaneNeverFires
		}
	}
	if e.ContentSurfaces != LaneSeverityMapped &&
		(e.ToolCallCertainty == LaneNeverFires || e.ToolCallCertainty == LaneNotScanned) {
		e.Class = "inert"
	}
	return e
}

// laneOf is the enforcement_by_preset lane of an enforcement.
func laneOf(e Enforcement) string {
	switch e.ToolCallCertainty {
	case "static":
		return LaneSeverityMapped
	case "code_proof_required":
		return LaneCodeProof
	case "capped_at_alert":
		return LaneAlertOnly
	case LaneDetectionOnly:
		return LaneDetectionOnly
	case LaneNeverFires:
		return LaneNeverFires
	}
	if e.ContentSurfaces == LaneNeverFires {
		return LaneNeverFires
	}
	return LaneNotScanned
}

// canBlockOf maps an enforcement to its can-block class, as the console does
// (agent-security-ui lib/slim.mjs: canBlockOf).
func canBlockOf(e Enforcement) string {
	if e.Class == "inert" {
		return CanBlockNoEffect
	}
	switch e.ToolCallCertainty {
	case "static":
		return CanBlockToolCalls
	case "code_proof_required":
		return CanBlockToolCallsWithProof
	case "capped_at_alert":
		return CanBlockAlertsAtMost
	case LaneNeverFires:
		return CanBlockNoEffect
	}
	if e.ContentSurfaces == LaneSeverityMapped {
		return CanBlockContentOnly
	}
	return CanBlockRecordsOnly
}

func surfacesOf(e Enforcement, kernel bool) []string {
	out := []string{}
	if e.ContentSurfaces == LaneSeverityMapped {
		out = append(out, "prompt", "completion", "tool_result", "tool_call")
	} else if e.ToolCallCertainty != LaneNeverFires && e.ToolCallCertainty != LaneNotScanned {
		out = append(out, "tool_call")
	}
	if kernel {
		out = append(out, "kernel_linux")
	}
	return out
}

// loadProtections reads policies/guardrail-use-cases: each directory is a
// protection; one without rules is a contract only, not activatable.
func loadProtections(root string, presetDefs map[string]map[string]ruleDef) ([]Protection, map[string]map[string]ruleDef, error) {
	base := filepath.Join(root, protectionsDir)
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil, nil, fmt.Errorf("read protections: %w", err)
	}
	var out []Protection
	defs := map[string]map[string]ruleDef{}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		dir := filepath.Join(base, name)
		title, summary, err := readmeSummary(filepath.Join(dir, "README.md"))
		if err != nil {
			return nil, nil, fmt.Errorf("protection %s: %w", name, err)
		}
		p := Protection{Name: name, Title: title, Summary: summary, RuleIDs: []string{}, Replaces: []string{},
			Source: protectionsDir + "/" + name}
		files := []string{}
		rulesDir := filepath.Join(dir, "rules")
		ruleEntries, readErr := os.ReadDir(rulesDir)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("protection %s: read rules: %w", name, readErr)
		}
		for _, ruleEntry := range ruleEntries {
			if !ruleEntry.IsDir() && strings.HasSuffix(ruleEntry.Name(), ".yaml") {
				files = append(files, filepath.Join(rulesDir, ruleEntry.Name()))
			}
		}
		sort.Strings(files)
		pd := map[string]ruleDef{}
		for _, f := range files {
			file, err := decodeRulesFile(f)
			if err != nil {
				return nil, nil, fmt.Errorf("protection %s: %w", name, err)
			}
			source, err := relativeSource(root, f)
			if err != nil {
				return nil, nil, err
			}
			for _, def := range file.Rules {
				if _, dup := pd[def.ID]; dup {
					return nil, nil, fmt.Errorf("protection %s: duplicate rule %s", name, def.ID)
				}
				pd[def.ID] = ruleDef{def: def, category: file.Category, source: source}
				p.RuleIDs = append(p.RuleIDs, def.ID)
				for _, preset := range Presets {
					if _, in := presetDefs[preset][def.ID]; in {
						p.Replaces = append(p.Replaces, def.ID)
						break
					}
				}
			}
		}
		sort.Strings(p.RuleIDs)
		sort.Strings(p.Replaces)
		p.Activatable = len(p.RuleIDs) > 0
		defs[name] = pd
		out = append(out, p)
	}
	return out, defs, nil
}

func decodeRulesFile(path string) (*guardrail.RulesFileYAML, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return guardrail.DecodeStrictRulesFile(data, filepath.Base(path))
}

// readmeSummary is a README's first heading and first paragraph.
func readmeSummary(path string) (string, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	var title string
	var para []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if title == "" {
			if t, ok := strings.CutPrefix(line, "# "); ok {
				title = strings.TrimSpace(t)
			}
			continue
		}
		if line == "" {
			if len(para) > 0 {
				break
			}
			continue
		}
		para = append(para, line)
	}
	if title == "" {
		return "", "", errors.New("README has no title")
	}
	return strings.ReplaceAll(title, "`", ""), strings.ReplaceAll(strings.Join(para, " "), "`", ""), nil
}

type judgeEntry struct {
	preset, judge, title, id, severity string
	severityByDirection                map[string]string
	enabled                            bool
}

func buildJudgeFindings(entries []judgeEntry, groups *groupIndex) ([]JudgeFinding, error) {
	byID := map[string]*JudgeFinding{}
	for _, e := range entries {
		if e.id == "" {
			continue
		}
		f, ok := byID[e.id]
		if !ok {
			group, grouped := groups.judgeGroup[e.id]
			if !grouped {
				return nil, fmt.Errorf("judge finding %s is in no group; add it to %s", e.id, groupsFile)
			}
			f = &JudgeFinding{ID: e.id, Judge: e.judge, Title: e.title, Group: group, Presets: map[string]JudgePreset{}, ReadOnly: true}
			byID[e.id] = f
		}
		f.Presets[e.preset] = JudgePreset{Enabled: e.enabled, Severity: e.severity, SeverityByDirection: e.severityByDirection}
	}
	out := make([]JudgeFinding, 0, len(byID))
	for _, id := range sortedKeys(byID) {
		out = append(out, *byID[id])
	}
	return out, nil
}

// groupIndex is the parsed rule-groups file.
type groupIndex struct {
	groups     []groupDef
	ruleGroup  map[string]string
	judgeGroup map[string]string
}

type groupDef struct {
	ID            string   `yaml:"id"`
	Title         string   `yaml:"title"`
	Description   string   `yaml:"description"`
	Rules         []string `yaml:"rules"`
	JudgeFindings []string `yaml:"judge_findings"`
}

func loadGroups(path string) (*groupIndex, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rule groups: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var doc struct {
		Version int        `yaml:"version"`
		Groups  []groupDef `yaml:"groups"`
	}
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse %s: %w", groupsFile, err)
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf("%s: version is %d, want 1", groupsFile, doc.Version)
	}
	idx := &groupIndex{groups: doc.Groups, ruleGroup: map[string]string{}, judgeGroup: map[string]string{}}
	seenGroup := map[string]bool{}
	for _, g := range doc.Groups {
		if g.ID == "" || strings.TrimSpace(g.Title) == "" {
			return nil, fmt.Errorf("%s: a group needs an id and a title", groupsFile)
		}
		if seenGroup[g.ID] {
			return nil, fmt.Errorf("%s: duplicate group %s", groupsFile, g.ID)
		}
		seenGroup[g.ID] = true
		for _, id := range g.Rules {
			if prev, dup := idx.ruleGroup[id]; dup {
				return nil, fmt.Errorf("%s: rule %s is in groups %s and %s", groupsFile, id, prev, g.ID)
			}
			idx.ruleGroup[id] = g.ID
		}
		for _, id := range g.JudgeFindings {
			if prev, dup := idx.judgeGroup[id]; dup {
				return nil, fmt.Errorf("%s: judge finding %s is in groups %s and %s", groupsFile, id, prev, g.ID)
			}
			idx.judgeGroup[id] = g.ID
		}
	}
	return idx, nil
}

// checkKnown refuses a grouped ID that no pack, protection or judge has.
func (g *groupIndex) checkKnown(rules map[string]bool, judges []JudgeFinding) error {
	known := map[string]bool{}
	for _, j := range judges {
		known[j.ID] = true
	}
	for _, id := range sortedKeys(g.ruleGroup) {
		if !rules[id] {
			return fmt.Errorf("%s lists rule %s, which no pack or protection ships", groupsFile, id)
		}
	}
	for _, id := range sortedKeys(g.judgeGroup) {
		if !known[id] {
			return fmt.Errorf("%s lists judge finding %s, which no judge has", groupsFile, id)
		}
	}
	return nil
}

func (g *groupIndex) render(rules []Rule, judges []JudgeFinding) []RuleGroup {
	out := make([]RuleGroup, 0, len(g.groups))
	byID := map[string]*RuleGroup{}
	for _, def := range g.groups {
		out = append(out, RuleGroup{ID: def.ID, Title: def.Title, Description: def.Description,
			RuleIDs: []string{}, JudgeFindings: []string{}, ByPreset: map[string]GroupPresetInfo{}})
	}
	for i := range out {
		byID[out[i].ID] = &out[i]
		for _, p := range Presets {
			out[i].ByPreset[p] = GroupPresetInfo{}
		}
	}
	for _, r := range rules {
		grp := byID[r.Group]
		grp.RuleIDs = append(grp.RuleIDs, r.ID)
		for p, st := range r.Presets {
			info := grp.ByPreset[p]
			info.Present++
			if st.Enabled {
				info.Enabled++
			}
			grp.ByPreset[p] = info
		}
	}
	for _, j := range judges {
		grp := byID[j.Group]
		grp.JudgeFindings = append(grp.JudgeFindings, j.ID)
	}
	return out
}
