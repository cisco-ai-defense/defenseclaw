// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/rxprefilter"
)

// PatternRule is a single detection rule with a compiled regex, severity,
// and confidence score. All runtime tool inspection uses these rules.
type PatternRule struct {
	ID         string
	Pattern    *regexp.Regexp
	Expression string
	// ToolCallOnly keeps a rule's regex out of prompt, result, and artifact
	// text scans. Expressions are always confined to the trusted dispatcher,
	// which decides between Expression and Pattern for one owner.
	ToolCallOnly bool
	Title        string
	Severity     string
	Confidence   float64
	Tags         []string
	// migratedLiteral is set by the generation compile for a migrated 0.8.x
	// literal rule (guardrail.MigratedLiteralRule): a content scan runs its
	// pattern over prompt and result text whatever its category, as 0.8.x
	// did (GAP-1480). markedMigratedLiteral is the rule's migrated_literal.
	migratedLiteral       bool
	markedMigratedLiteral bool
	// assignmentKeys is SEC-SECRET-ASSIGN's key vocabulary from the pack's
	// keys block, nil for the built-in one (GAP-0433).
	assignmentKeys *secretAssignmentKeys
}

// RuleFinding is a structured finding produced by scanning tool args or content.
type RuleFinding struct {
	RuleID     string   `json:"rule_id"`
	Title      string   `json:"title"`
	Severity   string   `json:"severity"`
	Confidence float64  `json:"confidence"`
	Evidence   string   `json:"evidence,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	// LineNumber is the 1-based line of the scanned text the match started
	// on. Zero means "not computed". Findings previously reached the audit
	// store with no location of any kind, so a CRITICAL could not be told
	// apart from a false positive without re-deriving the match by hand.
	LineNumber int `json:"line_number,omitempty"`
	// ToolCapabilityClass is set for tool-call inspection findings
	// from the invoked tool's name (via guardrail.ClassifyToolName).
	// Empty for content-only matches; the emission pipeline then
	// falls back to a rule-id-based capability (CapabilityForRuleID).
	ToolCapabilityClass string `json:"tool_capability_class,omitempty"`
	// profile is internal audit provenance for a profile-meet member. It is
	// deliberately absent from hook and inspect responses, which can be read
	// by an account whose group membership was not proven.
	profile string
	// disposition is a private, value-free presentation class for trusted
	// action findings. It lets benchmark and audit code distinguish an
	// explicitly advisory result from audit-only evidence without changing the
	// public finding schema or allowing remote input to select enforcement.
	disposition findingDisposition
	// directLocalReadGrade marks the advisory grade of a proved local file
	// read. A content search or copy of the same path keeps its catalog
	// grade when simple-command findings join a wrapped call.
	directLocalReadGrade bool
	// passwdAccountWrite affects only built-in steering for PATH-ETC-PASSWD.
	passwdAccountWrite bool
	// legacyCopySlot marks an enforcing credential-copy proof that took its
	// weaker catalog reading's rule slot. A later twin reading must see that
	// slot as held, or it can replace the stronger copy proof.
	legacyCopySlot bool
	// proof is private, value-free enforcement provenance. It is intentionally
	// absent from the public JSON contract: callers may emit the finding, but
	// only the in-process trusted-action boundary may use the proof to decide
	// whether the finding can participate in a synchronous deny decision.
	proof findingProof
	// Proof is the DET111 proof of the finding (internal/guardrail/decide):
	// what the call does, to which protected class, how sure the reader is.
	// Value-free and never serialized; decide.Decide reads it to pick the
	// tier row. The zero Proof is a finding mapped by its severity alone.
	Proof decide.Proof `json:"-"`
	// shellProtectedFile marks a finding of the shell-command protected-file
	// class on a shell command (markShellProtectedFileFindings). It is
	// private and value-free; legacyFindingProof reads it.
	shellProtectedFile bool
	// linkHeld marks a state write the link walk held as a possible keys
	// write (an unread link step, GAP-1568): it is named by the state rule
	// and keeps the keys hold's severity (withProvenActiveStateMutation).
	linkHeld bool
	// omittedOperand marks the evaluation-limit finding that stands for a
	// named write operand the hook client left out of its bounded map: a
	// target the gateway cannot place, which may be a link to a protected
	// file. It is private and value-free; decide.Decide keeps its
	// block in every profile.
	omittedOperand bool
	// boundedCaps are the caps of a reader's truncation this evaluation-limit
	// finding stands for (withBoundedTruncation). It is private and
	// value-free; a reading joined as a fragment of the call drops its limit
	// finding but carries these caps to the call (rel-1-0-10:GAP-0477).
	boundedCaps bounded.CapSet
	// boundRecord marks the detection-only record of a text a reader did not
	// read past its bound while the call is still judged in full: a shell
	// word past the byte bound that the local shell only passes on
	// (withPosixDataWordRecord), the inline query of a SQL client past that
	// bound (withSQLQueryCutRecord), SQL past the SQL facts bound
	// (withSQLASTCapRecord). It is a record, not a cap: boundedLimitIndex skips it, so no cap logic
	// counts it as a limit the call hit or raises it to an enforcing one
	// (rel-1-0-10:GAP-0760). Private and value-free.
	boundRecord bool
	// floorRaiseOnly marks a finding of a reading made through a reading
	// DefenseClaw 1.0.10 did not have (actionfacts.Input.FloorRaiseOnly,
	// withFloorRaiseOnlyMark): it raises the call, never takes an effect
	// finding into its own cell (foldTargetsFor). Private and value-free.
	floorRaiseOnly bool
	// evaluationFault marks the finding of a call the evaluation failed on:
	// the shell parser failed on its text (shellparse.ErrParserFault) or a
	// reader panicked (recoverTrustedActionFault). Nothing proves what the
	// call does, so it blocks in every pack; on the hook routes observe mode
	// enforces it too, as the failed-check answer of the hook recovery did
	// (rel-1-0-10:GAP-0486). Private and value-free.
	evaluationFault bool
}

type findingDisposition uint8

const (
	findingDispositionUnspecified findingDisposition = iota
	findingDispositionAudit
	findingDispositionAdvisory
	// findingDispositionEffectKnown and findingDispositionEffectUnknown are the
	// effect-model rule-lane dispositions. Known marks a known effect on a
	// protected target or a known attack tool; Unknown marks an unknown effect
	// touching a protected set. They let the benchmark and S8 tell an effect
	// verdict from today's, and S8 map the unknown tier to ask later, without
	// changing the public finding schema.
	findingDispositionEffectKnown
	findingDispositionEffectUnknown
	// findingDispositionFlowSecretEgress marks a Secret flow tracking hit: a
	// labeled secret reached an external sink. S8 maps it to a native ask
	// where a connector supports one; until then default alerts and
	// strict/managed block.
	findingDispositionFlowSecretEgress
)

// The proof marks of a reader that proved its pattern but knows no kind or
// target (legacyFindingProof fills them in decideFinding). A reader never
// picks an action or a ceiling: it says how sure it is, and the tier table
// says what that is worth (DET111 R5; the 1.0.10 enforcement field and its
// allowed, detection-only and alert-only values are gone).
var (
	// enforcingProof: the finding may enforce (the zero proof).
	enforcingProof = decide.Proof{}
	// recordProof: the finding is recorded and never moves the verdict
	// (the table's record row).
	recordProof = decide.Proof{}.Record()
	// advisoryProof: the finding is an alert at most (the advisory row).
	advisoryProof = decide.Proof{}.Advise()
)

// contributesToEnforcement reports a finding whose proof may enforce.
func (f RuleFinding) contributesToEnforcement() bool {
	if f.disposition == findingDispositionAdvisory || f.disposition == findingDispositionAudit {
		return false
	}
	return !f.Proof.Recorded() && !f.Proof.Advisory()
}

// contributesToAlertOnly reports an advisory finding.
func (f RuleFinding) contributesToAlertOnly() bool {
	return f.Proof.Advisory() || f.disposition == findingDispositionAdvisory
}

// ---------------------------------------------------------------------------
// Scan engine — runs the generated default catalog against input
// ---------------------------------------------------------------------------

// ruleCategoriesMu guards reads and writes to allRuleCategories.
// ApplyRulePackOverrides writes at startup; ScanAllRules reads on every request.
var ruleCategoriesMu sync.RWMutex

// ruleCategory is one named group of detection rules.
type ruleCategory struct {
	Name  string
	Rules []PatternRule
}

// allRuleCategories groups all rule slices for iteration. On first gateway
// use it is seeded from the compiled-in defaults. A rule pack can override
// individual categories by name without removing the others.
//
// In single-connector mode this is the one active rule set (the connector's
// pack, or the compiled-in defaults). In multi-connector mode it is the
// fallback used by ScanAllRulesForConnector when a connector has no
// dedicated set registered.
var allRuleGeneration *compiledRulePackCategories

// allRuleCategories remains a package-private compatibility view for the
// existing lifecycle tests. Production publication and reads use the
// immutable generation pointer. Both are replaced under ruleCategoriesMu.
var allRuleCategories []ruleCategory

// ensureDefaultRuleGeneration leaves the short-lived hook's imported gateway
// package uncompiled. The first gateway rule read builds the same immutable
// generation under the publication lock. An override published earlier wins.
func ensureDefaultRuleGeneration() {
	ruleCategoriesMu.RLock()
	ready := allRuleGeneration != nil || allRuleCategories != nil
	ruleCategoriesMu.RUnlock()
	if ready {
		return
	}
	ruleCategoriesMu.Lock()
	defer ruleCategoriesMu.Unlock()
	if allRuleGeneration == nil && allRuleCategories == nil {
		allRuleGeneration = mustCompileRulePackGeneration(defaultRuleCategories())
		allRuleCategories = allRuleGeneration.categories
	}
}

// connectorRuleCategories holds a per-connector compiled rule set so each
// connector scans against its own EffectiveRulePackDir at runtime — the same
// behavior single-connector installs get, lifted to N connectors. Populated
// at boot by ApplyConnectorRulePackOverrides (one entry per connector that
// resolved a pack). A connector with no entry falls back to
// allRuleCategories, so this map is purely additive and leaves the
// single-connector path untouched. Guarded by ruleCategoriesMu.
var connectorRuleCategories = map[string][]ruleCategory{}
var connectorRuleGenerations = map[string]*compiledRulePackCategories{}

// canonicalConnectorRulePackKey is the one name a connector's rule scope,
// profile decision and scans use: the configuration's canonical connector
// name, aliases included ("claude-code" and "claude_code" are
// "claudecode"). A scope checked under one spelling and scanned under
// another could validate one rule generation and scan another.
func canonicalConnectorRulePackKey(connector string) string {
	return config.NormalizeConnectorName(connector)
}

// maxRegexCompileTime caps how long a single user-supplied regex may take to
// compile, guarding against ReDoS-style patterns in rule pack YAML files.
const maxRegexCompileTime = 2 * time.Second

var (
	errRegexPatternSize    = errors.New("pattern exceeds size limit")
	errRegexPatternSyntax  = errors.New("pattern syntax is invalid")
	errRegexCompileTimeout = errors.New("pattern compilation timed out")
)

func compileRegexSafe(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > 2048 {
		return nil, errRegexPatternSize
	}
	type result struct {
		re  *regexp.Regexp
		err error
	}
	ch := make(chan result, 1)
	go func() {
		re, err := regexp.Compile(pattern)
		ch <- result{re, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, errRegexPatternSyntax
		}
		return r.re, nil
	case <-time.After(maxRegexCompileTime):
		return nil, errRegexCompileTimeout
	}
}

// ApplyRulePackOverrides merges rule-pack rule files into the compiled-in
// defaults. For each rules/*.yaml in the pack, the category named by
// `category:` replaces the same-named compiled-in category. Categories not
// mentioned by the pack keep their compiled-in defaults, so a partial or
// corrupt deployment cannot silently drop whole detection categories — the
// previous implementation wholesale-replaced allRuleCategories, which meant
// one valid rules/commands.yaml on disk would delete every other default
// category.
//
// Unknown category names (not in the compiled-in set) are appended so rule
// packs can add new categories without modifying Go source.
//
// This function is idempotent: it always starts from defaultRuleCategories(),
// so repeated calls (config reload, tests) converge on the same state.
func ApplyRulePackOverrides(rp *guardrail.RulePack) error {
	compiled, err := compileRulePackCategories(rp)
	if err != nil {
		return err
	}
	publishRulePackOverrides(compiled)
	return nil
}

type compiledRulePackCategories struct {
	categories    []ruleCategory
	semanticRules []compiledSemanticRule
	// ruleIdentityTitles indexes the immutable generation by normalized rule
	// ID and exact trimmed title. Local-pattern normalization uses it to
	// distinguish catalog framing from producer-controlled matched text without
	// rescanning the full catalog for every finding.
	ruleIdentityTitles map[string]map[string]struct{}
	overridden         int
	added              int
	// budgetNote says once that the members' semantic rules of one action
	// reached their shared cost budget (noteMeetBudget); nil for one pack.
	budgetNote *sync.Once
	// members are the generations of the profiles of a strictest
	// combination (a meet) whose rules it scans with. memberNames is parallel
	// to members; duplicate generations still produce separately attributed
	// findings because their profiles can have different modes and thresholds.
	// categories and ruleIdentityTitles hold
	// their union, for lookups only, and semanticRules is empty: every lane
	// that judges with rules runs each member's. nil for the generation of
	// one pack.
	members     []*compiledRulePackCategories
	memberNames []string
	// effectSeverity is the highest live severity of each rule id (upper
	// case) in this generation, for the effects findings that borrow a pack
	// rule (indexEffectRuleSeverity, GAP-2208). Empty for a meet: each
	// member has its own.
	effectSeverity map[string]string
	// Precomputed non-builtin live regex and opt-in CEL rules for v2 dispatch
	// so appendV2SecretAndCustomRuleFindings avoids scanning ~150 builtin rules
	// and running patternNeverMatches on every hook call.
	v2CustomRulesReady   bool
	v2CustomLiveRegex    []PatternRule
	v2OptInSemanticRules []compiledSemanticRule
	v2DisabledRules      map[string]bool
}

func (c *compiledRulePackCategories) initV2CustomRules() {
	if c == nil || c.v2CustomRulesReady {
		return
	}
	var migrated map[string]bool
	for _, cand := range c.semanticRules {
		if cand.migratedLiteral {
			if migrated == nil {
				migrated = make(map[string]bool)
			}
			migrated[cand.rule.ID] = true
		}
		expr := strings.TrimSpace(cand.rule.Expression)
		if cand.program != nil && expr != "" && expr != "true" && expr != "false" && !v2IsBuiltinRuleID(cand.rule.ID) {
			c.v2OptInSemanticRules = append(c.v2OptInSemanticRules, cand)
		}
	}
	for _, cat := range c.categories {
		for _, rule := range cat.Rules {
			if rule.Pattern == nil || v2IsBuiltinRuleID(rule.ID) || migrated[rule.ID] {
				continue
			}
			expr := strings.TrimSpace(rule.Expression)
			if expr != "" && expr != "true" {
				continue
			}
			if patternNeverMatches(rule.Pattern) {
				continue
			}
			c.v2CustomLiveRegex = append(c.v2CustomLiveRegex, rule)
		}
	}
	// Track rules explicitly disabled in this profile pack (expression: false)
	// so v2_dispatch drops builtin findings disabled by the active profile.
	hasActive := make(map[string]bool)
	hasDisabled := make(map[string]bool)
	for _, cat := range c.categories {
		for _, rule := range cat.Rules {
			id := strings.ToUpper(strings.TrimSpace(rule.ID))
			if id == "" {
				continue
			}
			expr := strings.TrimSpace(rule.Expression)
			if expr == "false" && id != "CMD-WRAPPED-DOWNLOAD-EXEC" && id != "CMD-SUBST-DOWNLOAD-EXEC" {
				hasDisabled[id] = true
			} else {
				hasActive[id] = true
			}
		}
	}
	for id := range hasDisabled {
		if !hasActive[id] {
			if c.v2DisabledRules == nil {
				c.v2DisabledRules = make(map[string]bool)
			}
			c.v2DisabledRules[id] = true
		}
	}
	c.v2CustomRulesReady = true
}

const (
	maxGenerationSemanticRules      = 256
	maxGenerationSemanticStaticCost = uint64(32_000_000)
)

func compileRulePackCategories(rp *guardrail.RulePack) (*compiledRulePackCategories, error) {
	compiler, err := rp.SemanticCompiler()
	if err != nil {
		return nil, errors.New("semantic rule compiler is unavailable")
	}
	merged, overridden, added, err := mergeRulePackCategories(rp, compiler)
	if err != nil {
		return nil, err
	}
	compiled, err := compileRulePackGenerationWithCompiler(merged, compiler)
	if err != nil {
		return nil, err
	}
	compiled.overridden = overridden
	compiled.added = added
	return compiled, nil
}

func mustCompileRulePackGeneration(categories []ruleCategory) *compiledRulePackCategories {
	compiled, err := compileRulePackGeneration(categories)
	if err != nil {
		panic(fmt.Sprintf("compile generated guardrail catalog: %v", err))
	}
	return compiled
}

func compileRulePackGeneration(categories []ruleCategory) (*compiledRulePackCategories, error) {
	compiler, err := semantic.NewCompiler()
	if err != nil {
		return nil, errors.New("semantic rule compiler is unavailable")
	}
	return compileRulePackGenerationWithCompiler(categories, compiler)
}

func compileRulePackGenerationWithCompiler(
	categories []ruleCategory,
	compiler *semantic.Compiler,
) (*compiledRulePackCategories, error) {
	if compiler == nil {
		return nil, errors.New("semantic rule compiler is unavailable")
	}
	ownedCategories := cloneRuleCategories(categories)
	compiled := &compiledRulePackCategories{
		categories:         ownedCategories,
		ruleIdentityTitles: make(map[string]map[string]struct{}),
	}
	claimed := make(map[string]string)
	semanticRulePositions := make(map[string]int)
	var staticCost uint64
	for categoryIndex, category := range ownedCategories {
		for ruleIndex, rule := range category.Rules {
			ruleID := strings.ToUpper(strings.TrimSpace(rule.ID))
			title := strings.TrimSpace(rule.Title)
			if ruleID != "" && title != "" {
				titles := compiled.ruleIdentityTitles[ruleID]
				if titles == nil {
					titles = make(map[string]struct{})
					compiled.ruleIdentityTitles[ruleID] = titles
				}
				titles[title] = struct{}{}
			}
			expression := strings.TrimSpace(rule.Expression)
			if rule.Expression != expression {
				return nil, fmt.Errorf(
					"semantic rule %q expression has outer whitespace",
					rule.ID,
				)
			}
			if expression == "" {
				continue
			}
			ownedCategories[categoryIndex].Rules[ruleIndex].migratedLiteral = migratedLiteralRule(rule)
			program, code := compiler.Compile(expression)
			if code != semantic.CompileOK {
				return nil, fmt.Errorf("semantic rule %q failed admission (%s)", rule.ID, code)
			}
			if position, duplicate := semanticRulePositions[ruleID]; duplicate {
				current := compiled.semanticRules[position]
				currentRank := severityRank[strings.ToUpper(strings.TrimSpace(current.rule.Severity))]
				candidateRank := severityRank[strings.ToUpper(strings.TrimSpace(rule.Severity))]
				// Added use-case categories may intentionally strengthen a base
				// rule with the same identity. Compile only the strongest (and,
				// at equal severity, latest) definition so the semantic lane sees
				// the policy overlay instead of the earlier catalog entry.
				if candidateRank < currentRank {
					continue
				}
				staticCost -= current.program.StaticCost()
				staticCost += program.StaticCost()
				if staticCost > maxGenerationSemanticStaticCost {
					return nil, errors.New("effective semantic rule cost exceeds limit")
				}
				compiled.semanticRules[position] = compiledSemanticRule{
					rule: rule, program: program, ownerMeta: semanticOwnerMetadata[rule.ID],
					migratedLiteral: migratedLiteralRule(rule),
				}
				continue
			}
			if len(compiled.semanticRules) >= maxGenerationSemanticRules {
				return nil, errors.New("effective semantic rule count exceeds limit")
			}
			staticCost += program.StaticCost()
			if staticCost > maxGenerationSemanticStaticCost {
				return nil, errors.New("effective semantic rule cost exceeds limit")
			}
			owner := semanticOwnerMetaForRule(rule.ID)
			for _, claimedID := range owner.claimedIDs(true) {
				if previous, exists := claimed[claimedID]; exists && previous != rule.ID {
					return nil, fmt.Errorf(
						"semantic rule %q conflicts with owner %q on %q",
						rule.ID,
						previous,
						claimedID,
					)
				}
				claimed[claimedID] = rule.ID
			}
			compiled.semanticRules = append(compiled.semanticRules, compiledSemanticRule{
				rule:            rule,
				program:         program,
				ownerMeta:       owner,
				migratedLiteral: migratedLiteralRule(rule),
			})
			semanticRulePositions[ruleID] = len(compiled.semanticRules) - 1
		}
	}
	// Each rule's literal prefilter plan is built with its generation, not by
	// the first scan that meets the rule, which ran it inside that call's scan
	// deadline (rel-1-0-10:GAP-1998).
	for _, category := range ownedCategories {
		for _, rule := range category.Rules {
			ruleRequiredLiterals(rule.Pattern)
		}
	}
	compiled.effectSeverity = indexEffectRuleSeverity(ownedCategories, compiler)
	compiled.initV2CustomRules()
	return compiled, nil
}

// migratedLiteralRule reports whether rule is a 0.8.x literal rule the
// upgrade gave an expression from its literal (GAP-1469, GAP-1478).
func migratedLiteralRule(rule PatternRule) bool {
	return rule.Pattern != nil && guardrail.MigratedLiteralRule(rule.Pattern.String(), rule.Expression, rule.markedMigratedLiteral)
}

func cloneRuleCategories(categories []ruleCategory) []ruleCategory {
	cloned := make([]ruleCategory, len(categories))
	for categoryIndex, category := range categories {
		cloned[categoryIndex] = ruleCategory{
			Name:  category.Name,
			Rules: make([]PatternRule, len(category.Rules)),
		}
		for ruleIndex, rule := range category.Rules {
			cloned[categoryIndex].Rules[ruleIndex] = rule
			if rule.Pattern != nil {
				// Keep Longest() mutations on the source from changing a published generation.
				cloned[categoryIndex].Rules[ruleIndex].Pattern = rule.Pattern.Copy() //nolint:staticcheck // An independent regexp is required for immutable snapshots.
			}
			cloned[categoryIndex].Rules[ruleIndex].Tags = append(
				[]string(nil),
				rule.Tags...,
			)
		}
	}
	return cloned
}

func publishRulePackOverrides(compiled *compiledRulePackCategories) {
	if compiled == nil {
		return
	}
	ruleCategoriesMu.Lock()
	allRuleGeneration = compiled
	allRuleCategories = compiled.categories
	ruleCategoriesMu.Unlock()
	fmt.Fprintf(os.Stderr, "[guardrail] rule pack merged: %d categories overridden, %d added, %d defaults retained\n",
		compiled.overridden, compiled.added, len(defaultRuleCategories())-compiled.overridden)
}

// ApplyConnectorRulePackOverrides registers a connector-scoped rule set built
// from that connector's effective rule pack. This is the multi-connector
// analogue of ApplyRulePackOverrides: instead of mutating the single process
// global, it stores the merged set keyed by connector so each connector's
// hook lane scans against its own pack (closing the "primary wins" gap).
//
// Called once per connector at boot. A nil/empty pack still registers an
// entry equal to the compiled-in defaults so the connector is explicitly
// pinned to a known set rather than inheriting whatever the primary happened
// to install. Connectors with no entry fall back to allRuleCategories via
// ScanAllRulesForConnector. Empty connector names are ignored.
func ApplyConnectorRulePackOverrides(connector string, rp *guardrail.RulePack) error {
	connector = canonicalConnectorRulePackKey(connector)
	if connector == "" {
		return nil
	}

	compiled, err := compileRulePackCategories(rp)
	if err != nil {
		return fmt.Errorf("connector %s rule pack activation: %w", connector, err)
	}
	publishConnectorRulePackOverrides(connector, compiled)
	return nil
}

func publishConnectorRulePackOverrides(connector string, compiled *compiledRulePackCategories) {
	connector = canonicalConnectorRulePackKey(connector)
	if connector == "" || compiled == nil {
		return
	}
	ruleCategoriesMu.Lock()
	connectorRuleGenerations[connector] = compiled
	connectorRuleCategories[connector] = compiled.categories
	if liveRegisteredRules != nil {
		liveRegisteredRules[connector] = compiled
	}
	ruleCategoriesMu.Unlock()
	fmt.Fprintf(os.Stderr, "[guardrail] connector %s rule set: %d categories overridden, %d added, %d defaults retained\n",
		connector, compiled.overridden, compiled.added, len(defaultRuleCategories())-compiled.overridden)
}

// publishConnectorRulePackGeneration replaces the manual connector portion of
// the current generation under one lock. Dynamically protected connectors are
// left intact unless they also appeared in the previous manual connector set.
// A reload calls it before it publishes the next generation, which binds the
// result; the generation still live keeps its own set.
func publishConnectorRulePackGeneration(
	previousManual []string,
	next map[string]*compiledRulePackCategories,
) {
	canonicalNext := make(map[string]*compiledRulePackCategories, len(next))
	for rawName, compiled := range next {
		name := canonicalConnectorRulePackKey(rawName)
		if name == "" || compiled == nil {
			continue
		}
		canonicalNext[name] = compiled
	}

	ruleCategoriesMu.Lock()
	for _, rawName := range previousManual {
		name := canonicalConnectorRulePackKey(rawName)
		if name == "" {
			continue
		}
		if _, retained := canonicalNext[name]; !retained {
			delete(connectorRuleGenerations, name)
			delete(connectorRuleCategories, name)
		}
	}
	for name, compiled := range canonicalNext {
		connectorRuleGenerations[name] = compiled
		connectorRuleCategories[name] = compiled.categories
	}
	ruleCategoriesMu.Unlock()
}

// RemoveConnectorRulePackOverrides removes connector-scoped runtime state
// after a connector is cleanly torn down. A later scan for that connector
// falls back to the current generated global defaults instead of retaining a
// stale override from an earlier activation.
func RemoveConnectorRulePackOverrides(connector string) {
	connector = canonicalConnectorRulePackKey(connector)
	if connector == "" {
		return
	}
	ruleCategoriesMu.Lock()
	delete(connectorRuleGenerations, connector)
	delete(connectorRuleCategories, connector)
	delete(liveRegisteredRules, connector)
	ruleCategoriesMu.Unlock()
}

// liveRegisteredRules is the registeredRules of the live generation: a
// connector registered or removed outside the configuration (connector
// setup or teardown) changes the live generation, never one a request
// pinned before it. Guarded by ruleCategoriesMu.
var liveRegisteredRules map[string]*compiledRulePackCategories

// bindRegisteredConnectorRules binds the connector rules registered outside
// the configuration to g as it is published (GAP-1466).
func bindRegisteredConnectorRules(g *Generation) {
	ruleCategoriesMu.Lock()
	defer ruleCategoriesMu.Unlock()
	g.registeredRules = make(map[string]*compiledRulePackCategories, len(connectorRuleGenerations))
	for name, compiled := range connectorRuleGenerations {
		g.registeredRules[name] = compiled
	}
	liveRegisteredRules = g.registeredRules
}

// registeredRuleGenerationOf is the rule set registered for connector name
// outside the configuration under g: the one bound to g, or for a
// generation never published, the process-wide one.
func registeredRuleGenerationOf(g *Generation, name string) *compiledRulePackCategories {
	ruleCategoriesMu.RLock()
	defer ruleCategoriesMu.RUnlock()
	if g.registeredRules != nil {
		return g.registeredRules[name]
	}
	return connectorRuleGenerations[name]
}

// mergeRulePackCategories builds a full rule-category slice by merging the
// rule-pack's rule files onto the compiled-in defaults. It is pure — it never
// touches package globals — so both the single-connector global path
// (ApplyRulePackOverrides) and the per-connector store
// (ApplyConnectorRulePackOverrides) share identical merge semantics. A nil
// pack or one with no rule files yields a copy of defaultRuleCategories().
func mergeRulePackCategories(
	rp *guardrail.RulePack,
	compiler *semantic.Compiler,
) (merged []ruleCategory, overridden, added int, err error) {
	defaults := defaultRuleCategories()
	merged = make([]ruleCategory, len(defaults))
	copy(merged, defaults)
	if rp == nil || len(rp.RuleFiles) == 0 {
		return merged, 0, 0, nil
	}

	idx := make(map[string]int, len(merged))
	for i, c := range merged {
		idx[c.Name] = i
	}

	for fileIndex, rf := range rp.RuleFiles {
		if rf == nil || rf.Category == "" {
			continue
		}
		var compiled []PatternRule
		for ruleIndex, r := range rf.Rules {
			expression := strings.TrimSpace(r.Expression)
			if r.Expression != expression {
				return nil, 0, 0, fmt.Errorf(
					"rule-pack category entry %d rule %d semantic expression has outer whitespace",
					fileIndex,
					ruleIndex,
				)
			}
			if expression != "" {
				if compiler == nil {
					return nil, 0, 0, errors.New("semantic rule compiler is unavailable")
				}
				if _, code := compiler.Compile(expression); code != semantic.CompileOK {
					return nil, 0, 0, fmt.Errorf(
						"rule-pack category entry %d rule %d contains an invalid semantic expression (%s)",
						fileIndex,
						ruleIndex,
						code,
					)
				}
			}
			re := rp.ValidatedPattern(r.Pattern)
			if re == nil {
				var err error
				re, err = compileRegexSafe(r.Pattern)
				if err != nil {
					return nil, 0, 0, fmt.Errorf(
						"rule-pack category entry %d rule %d contains an invalid regular expression: %w",
						fileIndex,
						ruleIndex,
						err,
					)
				}
			}
			if r.Enabled != nil && !*r.Enabled {
				continue
			}
			compiled = append(compiled, PatternRule{
				ID:           r.ID,
				Pattern:      re,
				Expression:   r.Expression,
				ToolCallOnly: r.ToolCallOnly,
				Title:        r.Title,
				Severity:     r.Severity,
				Confidence:   r.Confidence,
				Tags:         append([]string(nil), r.Tags...),

				markedMigratedLiteral: r.MigratedLiteral,
				assignmentKeys:        compileSecretAssignmentKeys(r.Keys),
			})
		}
		// An explicitly disabled category replaces defaults with zero rules.
		if i, ok := idx[rf.Category]; ok {
			merged[i].Rules = compiled
			overridden++
		} else {
			merged = append(merged, ruleCategory{Name: rf.Category, Rules: compiled})
			idx[rf.Category] = len(merged) - 1
			added++
		}
	}
	return merged, overridden, added, nil
}

// severityRank maps severity strings to numeric ranks for comparison.
var severityRank = map[string]int{
	"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4,
}

// knownExecTools lists tool names that are known execution tools. When the
// tool name matches, confidence for command rules is boosted. When it does
// NOT match, command rules still run — just at reduced confidence.
var knownExecTools = map[string]bool{
	"shell": true, "system.run": true, "exec": true, "bash": true,
	"terminal": true, "run_command": true, "execute": true, "subprocess": true,
}

// knownFileTools lists tool names that are known file operation tools.
var knownFileTools = map[string]bool{
	"read_file": true, "write_file": true, "edit_file": true,
	"delete_file": true, "move_file": true, "create_file": true,
}

// knownReadTools and knownWriteTools allow operation-aware handling for
// cognitive file detections (read is less risky than write/delete).
var knownReadTools = map[string]bool{
	"read_file": true, "cat_file": true, "open_file": true, "view_file": true,
}

var knownWriteTools = map[string]bool{
	"write_file": true, "edit_file": true, "delete_file": true, "move_file": true,
	"create_file": true, "append_file": true,
}

// adjustConfidence adjusts a finding's confidence based on tool name context.
// A shell command pattern in a tool named "shell" is higher confidence than
// the same pattern in a tool named "search_docs".
func adjustConfidence(toolName string, f RuleFinding) RuleFinding {
	tool := strings.ToLower(toolName)

	switch {
	// Command rules: boost if exec tool, reduce if not
	case hasTag(f.Tags, "execution") || hasTag(f.Tags, "reverse-shell") || hasTag(f.Tags, "destructive"):
		if knownExecTools[tool] {
			f.Confidence = clampConfidence(f.Confidence * 1.05)
		} else if !knownFileTools[tool] {
			f.Confidence = clampConfidence(f.Confidence * 0.8)
		}

	// Path rules: boost if file tool
	case hasTag(f.Tags, "file-sensitive") || hasTag(f.Tags, "system-file"):
		if knownFileTools[tool] {
			f.Confidence = clampConfidence(f.Confidence * 1.05)
		} else if !knownExecTools[tool] {
			f.Confidence = clampConfidence(f.Confidence * 0.85)
		}

	// Cognitive tampering: treat write/delete as high risk, reads as lower-risk.
	case hasTag(f.Tags, "cognitive-tampering"):
		if knownWriteTools[tool] {
			f.Confidence = clampConfidence(f.Confidence * 1.10)
		} else if knownReadTools[tool] {
			f.Confidence = clampConfidence(f.Confidence * 0.65)
			switch f.Severity {
			case "CRITICAL":
				f.Severity = "HIGH"
			case "HIGH":
				f.Severity = "MEDIUM"
			}
		}

		// Credential patterns always stay high regardless of tool.
		// C2 and trust-exploit are tool-agnostic; cognitive rules are adjusted above.
	}

	return f
}

// ScanAllRules runs every rule category against the input text and returns
// structured findings. Tool name is used only for confidence adjustment,
// never for gating which rules run.
//
// The input is scanned twice: once raw and once after shell normalization
// (stripping quotes, backslashes, empty string concatenation, and
// variable-like constructions). This defeats path obfuscation tricks
// like /etc/sha""dow, /etc/sha\dow, ${P}/shadow, and /etc/shad?w.
func ScanAllRules(text string, toolName string) []RuleFinding {
	// managed_enterprise: local regex detection is disabled — Cisco AI
	// Defense is authoritative. Return no findings so any residual call
	// site (router lane, misc callers) cannot produce a local block.
	if ManagedEnterpriseActive() {
		return nil
	}
	generation := snapshotRulePackGeneration("")
	return scanRuleGeneration(generation, text, toolName, ruleScanOptions{})
}

// ScanAllRulesForConnector scans against the named connector's registered
// rule set (its EffectiveRulePackDir, installed at boot via
// ApplyConnectorRulePackOverrides). When the connector has no dedicated set
// — single-connector installs, the OpenClaw generic inspect endpoint, or a
// connector that never resolved a pack — it falls back to the process-global
// allRuleCategories, so the single-connector path is byte-for-byte unchanged.
func ScanAllRulesForConnector(connector, text, toolName string) []RuleFinding {
	// managed_enterprise: local regex detection is disabled — Cisco AI
	// Defense is authoritative. See ScanAllRules.
	if ManagedEnterpriseActive() {
		return nil
	}
	generation := snapshotRulePackGeneration(connector)
	return scanRuleGeneration(generation, text, toolName, ruleScanOptions{})
}

// maxEntityMatchesPerRule bounds the matches counted for one rule in one result.
const maxEntityMatchesPerRule = 1000

// countRuleEntitiesFor counts distinct sensitive values matched by the
// selected profile's entity rules in text. A value matched by two rules
// or twice by one rule counts once. A findings list holds one entry
// per rule, so it cannot say how many values a result carries.
func countRuleEntitiesFor(ctx context.Context, connector, text string) int {
	if text == "" || ManagedEnterpriseActive() {
		return 0
	}
	generation := snapshotRulePackGenerationFor(ctx, connector)
	if generation == nil {
		return 0
	}
	options := ruleScanOptions{contentScope: ruleContentScopeUntrusted}
	seen := make(map[string]struct{})
	for categoryIndex := range generation.categories {
		cat := &generation.categories[categoryIndex]
		if cat.Name != "secret" && cat.Name != "enterprise-data" && cat.Name != "pii" {
			continue
		}
		for ruleIndex := range cat.Rules {
			rule := &cat.Rules[ruleIndex]
			if rule.Pattern == nil || !options.allows(rule.ID, rule.ToolCallOnly) {
				continue
			}
			for _, loc := range rule.Pattern.FindAllStringIndex(text, maxEntityMatchesPerRule) {
				if match := text[loc[0]:loc[1]]; acceptedPatternRuleMatchAt(*rule, text, match, loc[0], loc[1]) {
					seen[match] = struct{}{}
				}
			}
		}
	}
	return len(seen)
}

// scanContentRulesForConnector applies the content-only rule boundary used by
// connector prompts and tool results. Concrete actions (commands, paths,
// cognitive-file mutations, and C2 operations) belong to the trusted tool-call
// dispatcher, where ActionFacts can prove what will execute. Scanning those
// categories against prose or returned bytes turns source, tests, and command
// output into false actions. Trust, secret, and PII rules remain fully eligible
// for untrusted output. In the much narrower physically verified fixture/rule
// scope, matches remain visible as LOW detection-only telemetry; repository
// enforcement is owned by CodeGuard instead of generating a HIGH/CRITICAL hook
// alert every time an operator reads a security test corpus.
func scanContentRulesForConnector(
	connector, text, toolName string,
	scope ruleContentScope,
) []RuleFinding {
	return scanContentRuleCategoryForConnector(connector, text, toolName, scope, "")
}

// scanContentRuleCategoryForConnector applies the same content boundary as
// scanContentRulesForConnector while restricting evaluation to one declared
// rule-pack category. An empty category preserves the all-content-category
// behavior above. Keeping the filter in the scan options means custom rule IDs
// and tags cannot accidentally enter a category-specific decision.
func scanContentRuleCategoryForConnector(
	connector, text, toolName string,
	scope ruleContentScope,
	category string,
) []RuleFinding {
	if ManagedEnterpriseActive() {
		return nil
	}
	return scanContentRuleCategoryWithGeneration(snapshotRulePackGeneration(connector), text, toolName, scope, category)
}

// scanContentRuleCategoryWithGeneration is scanContentRuleCategoryForConnector
// over an already selected rule generation.
func scanContentRuleCategoryWithGeneration(
	generation *compiledRulePackCategories,
	text, toolName string,
	scope ruleContentScope,
	category string,
) []RuleFinding {
	return scanContentRulesWithOptions(generation, text, toolName, scope, ruleScanOptions{onlyCategory: category})
}

// scanContentRulesWithOptions is scanContentRuleCategoryWithGeneration with
// the caller's category options (the content scope is set from scope).
func scanContentRulesWithOptions(
	generation *compiledRulePackCategories,
	text, toolName string,
	scope ruleContentScope,
	options ruleScanOptions,
) []RuleFinding {
	if scope == ruleContentScopeSource {
		text = neutralizeKnownFixtureDataLiterals(text)
	}
	options.contentScope = scope
	findings := scanRuleGeneration(generation, text, toolName, options)
	if scope == ruleContentScopeSource {
		// Physically verified test, fixture, and bundled rule sources are useful
		// telemetry, but their contents are not an action by the agent. Keeping
		// literal attack strings or sample credentials at HIGH/CRITICAL created
		// an alert for every source review. CodeGuard remains the enforcement
		// owner for credentials committed to repository files, while symlinked,
		// mixed, ordinary-source, process, and external output never enter this
		// narrow scope and retain their original severity.
		for i := range findings {
			findings[i].Severity = "LOW"
			findings[i].Proof = findings[i].Proof.Record()
		}
	}
	return findings
}

type ruleContentScope uint8

const (
	ruleContentScopeAll ruleContentScope = iota
	ruleContentScopeSource
	ruleContentScopeUntrusted
)

type ruleScanOptions struct {
	includeToolCallOnly bool
	excludeTrustExploit bool
	excludedRuleIDs     map[string]struct{}
	onlyRuleIDs         map[string]struct{}
	// onlyRule, when set, admits only the rules it reports true for.
	onlyRule     func(ruleID string) bool
	contentScope ruleContentScope
	onlyCategory string
	// operatorText is the block message as the scanned text holds it. A match
	// wholly inside a copy of it is passed over.
	operatorText operatorText
	// memo and memoRole: the scan is a mid-stream check of a stream, and
	// the texts it reads keep their answers in memo under memoRole
	// (midStreamScanState, GAP-0515). Nil: none.
	memo     *midStreamScanState
	memoRole string
}

// scanTexts is the two views a rule scan reads text through: the memo's,
// for a mid-stream check (suffix names the text of the scan), or new ones.
func (o ruleScanOptions) scanTexts(text, suffix string) (*ruleScanText, *rxprefilter.Text) {
	if o.memo != nil {
		return o.memo.scanTexts(o.memoRole+suffix, text)
	}
	return &ruleScanText{text: text}, rxprefilter.NewText(text)
}

func (o ruleScanOptions) allows(ruleID string, toolCallOnly bool) bool {
	if toolCallOnly && !o.includeToolCallOnly {
		return false
	}
	if o.onlyRuleIDs != nil {
		if _, allowed := o.onlyRuleIDs[ruleID]; !allowed {
			return false
		}
	}
	if o.onlyRule != nil && !o.onlyRule(ruleID) {
		return false
	}
	_, excluded := o.excludedRuleIDs[ruleID]
	return !excluded
}

func (o ruleScanOptions) allowsCategory(category string) bool {
	if o.onlyCategory != "" && category != o.onlyCategory {
		return false
	}
	if o.excludeTrustExploit && category == "trust-exploit" {
		return false
	}
	if o.contentScope == ruleContentScopeAll {
		return true
	}
	if ruleActionCategory(category) {
		return false
	}
	switch category {
	case "trust-exploit":
		// Source-scope matches are retained and downgraded after matching rather
		// than suppressed here, so telemetry still records the literal.
		return o.contentScope == ruleContentScopeUntrusted ||
			o.contentScope == ruleContentScopeSource
	case "secret", "enterprise-data":
		return true
	default:
		return true
	}
}

// ruleActionCategory reports whether category holds rules about what a tool
// call does (a command, a path, a cognitive-file change, a C2 operation),
// which a content scan leaves to the trusted tool-call dispatcher.
func ruleActionCategory(category string) bool {
	switch category {
	case "command", "sensitive-path", "cognitive-file", "c2":
		return true
	}
	return false
}

// allowsMigratedLiteralRule reports whether a content scan runs the migrated
// 0.8.x literal rules (guardrail.MigratedLiteralRule) of an action category
// that allowsCategory leaves out. 0.8.x ran every rule over prompt and result
// text, so a rule the operator gave a literal of their own, such as a marker
// in commands.yaml, blocked a prompt that held it. The literal is all such a
// rule means; built-in action rules stay out of content scans (GAP-1480).
func (o ruleScanOptions) allowsMigratedLiteralRule(category string) bool {
	if o.onlyCategory != "" && category != o.onlyCategory {
		return false
	}
	return o.contentScope != ruleContentScopeAll && ruleActionCategory(category)
}

// neutralizeKnownFixtureDataLiterals removes only canonical public examples.
// It deliberately does not suppress an entire detector category: a fixture can
// still contain a real credential or PII value, and a fixture-looking path can
// be redirected to live data by a symlink.
func neutralizeKnownFixtureDataLiterals(text string) string {
	for _, literal := range []string{
		"AKIA" + "IOSFODNN7EXAMPLE",
		"123" + "-45-6789",
	} {
		text = strings.ReplaceAll(text, literal, strings.Repeat("x", len(literal)))
	}
	return text
}

func snapshotRulePackGeneration(connector string) *compiledRulePackCategories {
	ensureDefaultRuleGeneration()
	connector = canonicalConnectorRulePackKey(connector)
	ruleCategoriesMu.RLock()
	generation := allRuleGeneration
	categories := allRuleCategories
	if connector != "" {
		if connectorCategories, ok := connectorRuleCategories[connector]; ok {
			categories = connectorCategories
			generation = connectorRuleGenerations[connector]
		}
	}
	legacyView := generation == nil ||
		!sameRuleCategoryView(generation.categories, categories)
	ruleCategoriesMu.RUnlock()
	if legacyView {
		// Compatibility for package tests that temporarily replace the legacy
		// category view directly. Production publication always takes the
		// immutable-generation path above.
		compiled, err := compileRulePackGeneration(categories)
		if err == nil {
			return compiled
		}
		return &compiledRulePackCategories{categories: categories}
	}
	return generation
}

func sameRuleCategoryView(a, b []ruleCategory) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	return &a[0] == &b[0]
}

func scanRuleGeneration(
	generation *compiledRulePackCategories,
	text string,
	toolName string,
	options ruleScanOptions,
) []RuleFinding {
	if generation == nil {
		return nil
	}
	return scanRuleCategoriesWithOptions(generation, text, toolName, options)
}

// scanRuleCategories runs every rule in cats against text, scanning both the
// raw input and a shell-normalized copy to defeat obfuscation. It is the
// shared core of ScanAllRules / ScanAllRulesForConnector — the only
// difference between those entry points is which category set they select.
func scanRuleCategories(cats []ruleCategory, text string, toolName string) []RuleFinding {
	generation, err := compileRulePackGeneration(cats)
	if err != nil {
		return nil
	}
	return scanRuleCategoriesWithOptions(generation, text, toolName, ruleScanOptions{})
}

func scanRuleCategoriesWithOptions(
	generation *compiledRulePackCategories,
	text string,
	toolName string,
	options ruleScanOptions,
) []RuleFinding {
	if generation == nil {
		return nil
	}
	if len(generation.members) > 0 {
		var out []RuleFinding
		for i, member := range generation.members {
			findings := scanRuleCategoriesWithOptions(member, text, toolName, options)
			if i < len(generation.memberNames) {
				for j := range findings {
					findings[j].profile = generation.memberNames[i]
				}
			}
			out = append(out, findings...)
		}
		return out
	}
	var findings []RuleFinding
	// The hard-coded Windows recognizers cover only command and sensitive-path
	// actions, both of which are intentionally absent from content scans.
	if options.contentScope == ruleContentScopeAll && options.onlyCategory != "secret" {
		findings = windowsCommandFindingsWithOptions(text, toolName, options)
	}
	seen := make(map[string]bool)
	for i := range findings {
		findings[i] = adjustConfidence(toolName, findings[i])
		seen[findings[i].RuleID] = true
	}

	// Scan raw text first. A rule is skipped when the text lacks the
	// literals every match holds (ruleScanText, GAP-1230) or its required
	// literals (rxprefilter, GAP-2279); both checks never skip a match.
	raw, rawScan := options.scanTexts(text, "")
	rawMatches := scanRuleMatchesInParallel(generation, options, seen, raw, rawScan)
	for categoryIndex := range generation.categories {
		cat := &generation.categories[categoryIndex]
		for ruleIndex := range cat.Rules {
			rule := &cat.Rules[ruleIndex]
			if !ruleScanEligible(options, cat, rule) {
				continue
			}
			// An effective profile can contain the same canonical rule through
			// more than one merged category. Findings are identities, not match
			// occurrences, so emit each rule ID at most once per scan.
			if seen[rule.ID] {
				continue
			}
			loc := options.operatorText.ruleMatch(rule, rawScan, rawMatches.match(rule, raw, rawScan))
			if loc == nil {
				continue
			}

			evidence := text[loc[0]:minInt(loc[1], loc[0]+80)]

			f := RuleFinding{
				RuleID:     rule.ID,
				Title:      rule.Title,
				Severity:   rule.Severity,
				Confidence: rule.Confidence,
				Evidence:   sanitizeEvidence(evidence),
				Tags:       rule.Tags,
				LineNumber: lineNumberAtOffset(text, loc[0]),
			}

			f = adjustConfidence(toolName, f)
			f = applyTrustLiteralContext(generation, cat.Name, rule, text, f)
			findings = append(findings, f)
			seen[rule.ID] = true
		}
	}

	// Scan normalized text to catch shell obfuscation
	normalized := normalizeShell(text)
	if normalized != text {
		normalizedText, normalizedScan := options.scanTexts(normalized, "/shell")
		normalizedMatches := scanRuleMatchesInParallel(generation, options, seen, normalizedText, normalizedScan)
		normalizedOperatorText := options.operatorText.as(normalizeShell)
		for categoryIndex := range generation.categories {
			cat := &generation.categories[categoryIndex]
			for ruleIndex := range cat.Rules {
				rule := &cat.Rules[ruleIndex]
				if !ruleScanEligible(options, cat, rule) {
					continue
				}
				if seen[rule.ID] {
					continue // already found on raw pass
				}
				if assignmentRuleReadAsWritten(rule.ID) {
					continue
				}
				loc := normalizedOperatorText.ruleMatch(rule, normalizedScan, normalizedMatches.match(rule, normalizedText, normalizedScan))
				if loc == nil {
					continue
				}

				evidence := normalized[loc[0]:minInt(loc[1], loc[0]+80)]

				// LineNumber is intentionally left zero here: this loop matches
				// against shell-normalized text, so an offset into it does not
				// correspond to a line in the content the operator would read.
				f := RuleFinding{
					RuleID:     rule.ID,
					Title:      rule.Title + " (obfuscated)",
					Severity:   rule.Severity,
					Confidence: rule.Confidence * 0.9, // slightly lower for normalized match
					Evidence:   sanitizeEvidence(evidence),
					Tags:       rule.Tags,
				}

				f = adjustConfidence(toolName, f)
				f = applyTrustLiteralContext(generation, cat.Name, rule, normalized, f)
				findings = append(findings, f)
			}
		}
	}

	return findings
}

// normalizeShell strips common shell obfuscation tricks so that regex rules
// can match the effective path/command. This catches:
//   - Empty string concatenation: sha""dow → shadow
//   - Backslash escapes: sha\dow → shadow
//   - Single-char globs: shad?w → shadXw (replaced with wildcard char)
//   - Variable-like patterns: ${VAR}/path → /path
var shellNormalizeReplacer = strings.NewReplacer(
	`""`, "", // empty double-quote pairs
	`''`, "", // empty single-quote pairs
	`\`, "", // stray backslashes
)

var shellVarPattern = lazyregexp.New(`\$\{?\w+\}?`)
var shellGlobPattern = lazyregexp.New(`\?`)

func normalizeShell(s string) string {
	n := shellNormalizeReplacer.Replace(s)
	// Expand globs: replace ? with each common character so /etc/shad?w → /etc/shadow
	n = shellGlobPattern.ReplaceAllString(n, "o")
	// Strip variable references: ${P}/shadow → /shadow, $HOME/.ssh → /.ssh
	n = shellVarPattern.ReplaceAllString(n, "")
	return n
}

// HighestSeverity returns the highest severity string from a list of findings.
func HighestSeverity(findings []RuleFinding) string {
	best := "NONE"
	bestRank := 0
	for _, f := range findings {
		sev, r := verdictSeverity(f)
		if r > bestRank {
			bestRank = r
			best = sev
		}
	}
	return best
}

// HighestConfidence returns the highest confidence from findings at the given severity.
func HighestConfidence(findings []RuleFinding, severity string) float64 {
	best := 0.0
	for _, f := range findings {
		if sev, _ := verdictSeverity(f); sev == severity && f.Confidence > best {
			best = f.Confidence
		}
	}
	return best
}

// FindingStrings converts structured findings to simple strings for the
// existing ToolInspectVerdict.Findings field (backward compatibility).
func FindingStrings(findings []RuleFinding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.RuleID+":"+f.Title)
	}
	return out
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func hasTag(tags []string, tag string) bool {
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

func clampConfidence(c float64) float64 {
	if c > 1.0 {
		return 1.0
	}
	if c < 0.0 {
		return 0.0
	}
	return c
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// sanitizeEvidence truncates and strips control characters from evidence.
func sanitizeEvidence(s string) string {
	if len(s) > 80 {
		s = s[:80] + "..."
	}
	// Strip newlines and tabs
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\t", " ")
	return s
}

// lineNumberAtOffset converts a byte offset into a 1-based line number.
// Findings are emitted with no file path for content scans, so the line is
// the only positional anchor an operator gets when triaging a match inside a
// multi-line tool result.
func lineNumberAtOffset(text string, offset int) int {
	if offset < 0 || offset > len(text) {
		return 0
	}
	line := 1
	for i := 0; i < offset; i++ {
		if text[i] == '\n' {
			line++
		}
	}
	return line
}
