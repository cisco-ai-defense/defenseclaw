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

package guardrail

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"regexp/syntax"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	policyassets "github.com/defenseclaw/defenseclaw/policies"
	"gopkg.in/yaml.v3"
)

//go:embed defaults
var defaultsFS embed.FS

// ---------------------------------------------------------------------------
// YAML schema types
// ---------------------------------------------------------------------------

// RulePack is the top-level container loaded from a rule-pack directory.
type RulePack struct {
	Suppressions *SuppressionsConfig
	// Tiers is the pack's tier table column (tiers.yaml, DET111 D4): the
	// pack's own tier and what each proof class is worth in it. Nil keeps
	// the built-in column of decide.Builtin().
	Tiers          *decide.Column
	JudgeConfigs   map[string]*JudgeYAML
	SensitiveTools *SensitiveToolsConfig
	RuleFiles      []*RulesFileYAML
	// LocalPatterns is the operator-tunable pattern list parsed from
	// rules/local-patterns.yaml. The bundled defaults mirror the
	// hardcoded gateway baseline 1:1; if an operator drops a custom
	// file at <dir>/rules/local-patterns.yaml the gateway will swap
	// the matching globals on load (see gateway.ApplyLocalPatternsOverride).
	// Nil when no YAML is found, which signals "keep the compiled-in
	// defaults" — explicitly different from an empty struct, which
	// would override every field to empty.
	LocalPatterns *LocalPatterns
	// Steering is the built-in defaults/steering.yaml, or the pack's own
	// steering.yaml, with every guardrail.rules.steering layer laid over it.
	// Summary leaves it out: steering changes what an agent is told, never a
	// verdict.
	Steering *SteeringConfig
	// steeringFileIssue is why the pack's steering.yaml cannot be used, ""
	// when it can or the pack has none. Such a pack has no steering of its
	// own; the guardrail.rules.steering layers still steer.
	steeringFileIssue string
	// filesDigest is FilesDigest, set by LoadRulePack.
	filesDigest string
	// manifestDigest is the sha256 of the pack's defenseclaw-pack.json, ""
	// without one. Its posture sets the pack's default levels, so it is
	// part of the pin and of Summary (GAP-0431).
	manifestDigest  string
	manifestPosture string
	compilation     *rulePackCompilation
	steeringIndex   *lazySteeringIndex
	steeringLint    *steeringLint
}

// rulePackCompilation is shared by a loaded pack and its in-memory variants.
// Keys are the complete source strings, so editing a rule never reuses a
// result compiled for its previous value.
type rulePackCompilation struct {
	mu           sync.Mutex
	patterns     map[string]*regexp.Regexp
	semanticOnce sync.Once
	semantic     *semantic.Compiler
	semanticErr  error
}

// SemanticCompiler returns the candidate's expression compiler. A pack built
// directly in memory keeps the independent compiler behavior.
func (rp *RulePack) SemanticCompiler() (*semantic.Compiler, error) {
	if rp == nil || rp.compilation == nil {
		return semantic.NewCompiler()
	}
	c := rp.compilation
	c.semanticOnce.Do(func() { c.semantic, c.semanticErr = semantic.NewCompiler() })
	return c.semantic, c.semanticErr
}

// ValidatedPattern returns a pattern compiled during rule-pack validation.
// A missing entry must be compiled and checked by the caller.
func (rp *RulePack) ValidatedPattern(pattern string) *regexp.Regexp {
	if rp == nil || rp.compilation == nil {
		return nil
	}
	rp.compilation.mu.Lock()
	defer rp.compilation.mu.Unlock()
	return rp.compilation.patterns[pattern]
}

// RulePackError is the safe, machine-readable error returned by the strict
// loader and validator. Path is always relative to the rule-pack root (or "."
// for the root itself), and Reason never contains YAML values, regexes,
// prompts, absolute filesystem paths, or wrapped operating-system errors.
type RulePackError struct {
	Path   string `json:"path"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

func (e *RulePackError) Error() string {
	if e == nil {
		return "rule pack error"
	}
	return fmt.Sprintf("rule pack %s at %s: %s", e.Code, e.Path, e.Reason)
}

// RulePackSummary is a deterministic, value-safe description of the loaded
// RulePack suitable for operator-facing JSON. Rule counts describe YAML
// overrides loaded into RuleFiles; compiled gateway fallback rules are outside
// this package and are not counted. Digest fingerprints the complete loaded
// RulePack, but none of the source regexes, prompts, suppression values, tool
// names, or filesystem paths are exposed.
type RulePackSummary struct {
	JudgeCount         int `json:"judge_count"`
	JudgeCategoryCount int `json:"judge_category_count"`
	RuleFileCount      int `json:"rule_file_count"`
	RuleCount          int `json:"rule_count"`
	EnabledRuleCount   int `json:"enabled_rule_count"`
	LocalPatternCount  int `json:"local_pattern_count"`
	SuppressionCount   int `json:"suppression_count"`
	SensitiveToolCount int `json:"sensitive_tool_count"`
	// StaleRuleCount counts enabled action rules (command, sensitive-path,
	// cognitive-file, c2) that are 0.8.x copies of built-in rules without
	// the expression 1.0 needs to block; AlertOnlyRuleCount the operator's
	// own rules, of any category, without one: on a tool call they record a
	// match and never block (GAP-1225).
	StaleRuleCount     int    `json:"stale_rule_count"`
	AlertOnlyRuleCount int    `json:"alert_only_rule_count"`
	Digest             string `json:"digest"`
	// FilesDigest is FilesDigest: the pin guardrail.custom_packs.<name>.digest
	// holds (hex).
	FilesDigest string `json:"files_digest"`
}

// LocalPatterns mirrors `rules/local-patterns.yaml`. Each field corresponds
// to a package-level variable in internal/gateway/guardrail.go; the gateway
// snapshots these into its scanner state at load time.
//
// Semantics for each field:
//   - nil slice  → "field absent in YAML, retain compiled-in default"
//   - []string{} → "field explicitly emptied by operator, override to nothing"
//   - non-empty  → "operator override, replace compiled-in default wholesale"
//
// This three-state representation (nil vs empty vs populated) matters
// because the bundled YAML deliberately omits fields the operator did
// not intend to customize — e.g. a permissive profile that wants to
// loosen only `pii_requests` shouldn't accidentally drop the secrets
// or exfiltration baselines just because their keys are missing.
type LocalPatterns struct {
	Version          int      `yaml:"version"`
	Injection        []string `yaml:"injection,omitempty"`
	InjectionRegexes []string `yaml:"injection_regexes,omitempty"`
	PIIRequests      []string `yaml:"pii_requests,omitempty"`
	PIIDataRegexes   []string `yaml:"pii_data_regexes,omitempty"`
	Secrets          []string `yaml:"secrets,omitempty"`
	Exfiltration     []string `yaml:"exfiltration,omitempty"`
}

// SuppressionsConfig maps to suppressions.yaml.
type SuppressionsConfig struct {
	Version          int                  `yaml:"version"`
	PreJudgeStrips   []PreJudgeStrip      `yaml:"pre_judge_strips"`
	FindingSupps     []FindingSuppression `yaml:"finding_suppressions"`
	ToolSuppressions []ToolSuppression    `yaml:"tool_suppressions"`

	decoded                bool `yaml:"-"`
	preJudgeStripsSet      bool `yaml:"-"`
	findingSuppressionsSet bool `yaml:"-"`
	toolSuppressionsSet    bool `yaml:"-"`
}

type PreJudgeStrip struct {
	ID        string   `yaml:"id"`
	Pattern   string   `yaml:"pattern"`
	Context   string   `yaml:"context"`
	AppliesTo []string `yaml:"applies_to"`
}

type FindingSuppression struct {
	ID             string `yaml:"id"`
	FindingPattern string `yaml:"finding_pattern"`
	EntityPattern  string `yaml:"entity_pattern"`
	Condition      string `yaml:"condition,omitempty"`
	Reason         string `yaml:"reason"`
}

type ToolSuppression struct {
	ToolPattern      string   `yaml:"tool_pattern"`
	SuppressFindings []string `yaml:"suppress_findings"`
	Reason           string   `yaml:"reason"`
}

// JudgeYAML maps to judge/*.yaml files.
type JudgeYAML struct {
	Version              int                      `yaml:"version"`
	Name                 string                   `yaml:"name"`
	Enabled              bool                     `yaml:"enabled"`
	SystemPrompt         string                   `yaml:"system_prompt"`
	AdjudicationPrompt   string                   `yaml:"adjudication_prompt,omitempty"`
	Categories           map[string]JudgeCategory `yaml:"categories"`
	MinCategoriesForHigh int                      `yaml:"min_categories_for_high,omitempty"`
	SingleCategoryMaxSev string                   `yaml:"single_category_max_severity,omitempty"`
	// MinCategoriesForCritical is the threshold at which a judge verdict
	// escalates to CRITICAL. Previously hardcoded as `len(findings) >= 3`
	// in the injection judge and `len(findings) >= 2` in the exfil judge;
	// moving to YAML lets operators tune per profile and lets the two
	// judges share a common verdict-derivation code path. Value of 0
	// means "never escalate to CRITICAL from this judge alone" (the
	// correlator still can, via cross-finding patterns).
	MinCategoriesForCritical int `yaml:"min_categories_for_critical,omitempty"`

	decoded    bool `yaml:"-"`
	enabledSet bool `yaml:"-"`
}

type JudgeCategory struct {
	FindingID          string `yaml:"finding_id"`
	Severity           string `yaml:"severity,omitempty"`
	SeverityDefault    string `yaml:"severity_default,omitempty"`
	SeverityPrompt     string `yaml:"severity_prompt,omitempty"`
	SeverityCompletion string `yaml:"severity_completion,omitempty"`
	Enabled            bool   `yaml:"enabled,omitempty"`
}

// RulesFileYAML maps to a rules/*.yaml file (e.g. rules/commands.yaml).
type RulesFileYAML struct {
	Version  int           `yaml:"version"`
	Category string        `yaml:"category"`
	Rules    []RuleDefYAML `yaml:"rules"`

	// SourcePath is the absolute path the file was read from. The
	// ``yaml:"-"`` tag keeps it out of serialized output so round-
	// tripping (e.g., TUI viewer → Marshal → display) doesn't leak
	// the operator's filesystem layout into a rule-pack YAML. The
	// TUI's rule-pack editor uses this to launch ``$EDITOR`` on
	// the exact file that backs the highlighted rule.
	SourcePath string `yaml:"-"`
}

// RuleDefYAML is a single detection rule definition in YAML.
type RuleDefYAML struct {
	ID           string `yaml:"id"`
	Enabled      *bool  `yaml:"enabled,omitempty"`
	Pattern      string `yaml:"pattern"`
	Expression   string `yaml:"expression,omitempty"`
	ToolCallOnly bool   `yaml:"tool_call_only,omitempty"`
	// MigratedLiteral marks a rule the 0.8.x upgrade gave an expression
	// from its literal pattern (MigratedLiteralRule). Only a marked rule
	// also blocks when its literal is anywhere in a tool call's text.
	MigratedLiteral bool     `yaml:"migrated_literal,omitempty"`
	Title           string   `yaml:"title"`
	Severity        string   `yaml:"severity"`
	Confidence      float64  `yaml:"confidence"`
	Tags            []string `yaml:"tags"`
	// Keys is the key vocabulary of SEC-SECRET-ASSIGN, the only rule that
	// reads one (GAP-0433): the words that name a credential and the words
	// around one that make the key a setting or a name. A list left out
	// keeps the built-in one (the default pack's).
	Keys *RuleKeysYAML `yaml:"keys,omitempty"`

	decoded       bool `yaml:"-"`
	confidenceSet bool `yaml:"-"`
	expressionSet bool `yaml:"-"`
}

// SecretAssignmentRuleID is the rule that reads a key vocabulary
// (RuleDefYAML.Keys).
const SecretAssignmentRuleID = "SEC-SECRET-ASSIGN"

// RuleKeysYAML is the key vocabulary of an assignment rule. Words are lower
// case letters and digits; a key is cut into words at _ and -, case changes
// and acronyms, and one word, or two or three joined (api + key), must be in
// Words, with no word before it in Prefixes (max_tokens) and none after it
// in Suffixes (token_count).
type RuleKeysYAML struct {
	Words    []string `yaml:"words,omitempty"`
	Prefixes []string `yaml:"prefixes,omitempty"`
	Suffixes []string `yaml:"suffixes,omitempty"`
}

// maxRuleKeyWords bounds each list of a key vocabulary.
const maxRuleKeyWords = 512

var ruleKeyWord = lazyregexp.New(`^[a-z0-9]{1,48}$`)

// validateRuleKeys checks a rule's key vocabulary: only the assignment rule
// reads one, every list is bounded, and every word is a lower case word.
func validateRuleKeys(rel string, ruleIndex int, ruleID string, keys *RuleKeysYAML) error {
	if keys == nil {
		return nil
	}
	if ruleID != SecretAssignmentRuleID {
		return rulePackErr(rel, "validation", fmt.Sprintf("rule %d keys is read only by rule %s", ruleIndex, SecretAssignmentRuleID))
	}
	if len(keys.Words) == 0 && len(keys.Prefixes) == 0 && len(keys.Suffixes) == 0 {
		return rulePackErr(rel, "validation", fmt.Sprintf("rule %d keys names no words, prefixes or suffixes", ruleIndex))
	}
	for _, list := range []struct {
		name  string
		words []string
	}{{"words", keys.Words}, {"prefixes", keys.Prefixes}, {"suffixes", keys.Suffixes}} {
		if len(list.words) > maxRuleKeyWords {
			return rulePackErr(rel, "validation", fmt.Sprintf("rule %d keys %s has more than %d entries", ruleIndex, list.name, maxRuleKeyWords))
		}
		seen := make(map[string]struct{}, len(list.words))
		for wordIndex, word := range list.words {
			if !ruleKeyWord.MatchString(word) {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d keys %s entry %d must be 1 to 48 lower case letters or digits", ruleIndex, list.name, wordIndex))
			}
			if _, exists := seen[word]; exists {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d keys %s entries must be unique", ruleIndex, list.name))
			}
			seen[word] = struct{}{}
		}
	}
	return nil
}

// SensitiveToolsConfig maps to sensitive-tools.yaml.
type SensitiveToolsConfig struct {
	Version int             `yaml:"version"`
	Tools   []SensitiveTool `yaml:"tools"`
}

type SensitiveTool struct {
	Name             string `yaml:"name"`
	ResultInspection bool   `yaml:"result_inspection"`
	JudgeResult      bool   `yaml:"judge_result"`
	MinEntitiesAlert int    `yaml:"min_entities_for_alert,omitempty"`

	decoded             bool `yaml:"-"`
	resultInspectionSet bool `yaml:"-"`
	judgeResultSet      bool `yaml:"-"`
}

// ---------------------------------------------------------------------------
// Loader
// ---------------------------------------------------------------------------

const (
	maxRulePackFiles                    = 64
	maxRulePackInventoryEntries         = 4096
	maxRulePackFileBytes                = 1 << 20 // 1 MiB
	maxRulePackAggregateBytes           = 4 << 20 // 4 MiB
	maxRulePackRules                    = 4096
	maxRulesPerFile                     = 2048
	maxSemanticRules                    = semantic.MaxCatalogRules
	maxEnabledSemanticStaticCost uint64 = semantic.MaxEnabledCatalogStaticCost
	maxJudgeCategories                  = 256
	maxSuppressions                     = 4096
	maxSensitiveTools                   = 2048
	maxLocalPatterns                    = 4096
	maxRegexBytes                       = 2048
)

var knownJudgeNames = []string{"exfil", "injection", "pii", "tool-injection"}

type diskRulePackFile struct {
	relPath string
	full    string
	size    int64
}

var errRulePackFileType = errors.New("rule-pack component is not a regular file")

type rulePackInventory struct {
	files     map[string]diskRulePackFile
	ruleFiles []string
	totalSize int64
	// manifest is the pack's defenseclaw-pack.json, nil without one.
	manifest *diskRulePackFile
}

// LoadRulePack loads and validates a rule pack. An empty dir selects the
// validated embedded defaults. A non-empty directory is an operator-supplied
// overlay: omitted built-in components inherit the embedded version, while a
// present unreadable, malformed, unsupported, or invalid component fails
// closed. At least one recognized component must be present. Only the content
// of steering.yaml is exempt: one that was read and does not decode leaves the
// pack without steering (decodeSteeringFile). One over a size limit or
// unreadable fails the pack as any other component does.
func LoadRulePack(dir string) (*RulePack, error) {
	return loadRulePack(dir, true)
}

// LoadRulePackForSecureClient preserves the pre-v9 Secure Client loader's
// treatment of optional manifests until that profile adopts v9 (#1092).
func LoadRulePackForSecureClient(dir string) (*RulePack, error) {
	return loadRulePack(dir, false)
}

func loadRulePack(dir string, validateManifest bool) (*RulePack, error) {
	rp, err := loadEmbeddedRulePack()
	if err != nil {
		return nil, err
	}
	if dir == "" {
		if err := rp.Validate(); err != nil {
			return nil, err
		}
		return rp, nil
	}

	inventory, err := inspectRulePackDirectory(dir)
	if err != nil {
		return nil, err
	}
	if len(inventory.files) == 0 {
		return nil, rulePackErr(".", "inventory_empty", "directory contains no recognized rule-pack component")
	}

	var bytesRead int64
	fileSums := make(map[string]string, len(inventory.files))
	read := func(rel string) ([]byte, error) {
		file, ok := inventory.files[rel]
		if !ok {
			return nil, rulePackErr(rel, "internal", "recognized component was not inventoried")
		}
		data, err := readRulePackFile(file)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		fileSums[rel] = hex.EncodeToString(sum[:])
		bytesRead += int64(len(data))
		if bytesRead > maxRulePackAggregateBytes {
			return nil, rulePackErr(".", "aggregate_size_limit", "rule-pack YAML exceeds the aggregate byte limit")
		}
		return data, nil
	}
	decode := func(rel string, out any) error {
		data, err := read(rel)
		if err != nil {
			return err
		}
		return decodeStrictYAML(data, rel, out)
	}

	if _, ok := inventory.files["suppressions.yaml"]; ok {
		var cfg SuppressionsConfig
		if err := decode("suppressions.yaml", &cfg); err != nil {
			return nil, err
		}
		rp.Suppressions = &cfg
	}
	if _, ok := inventory.files[decide.TiersFile]; ok {
		var raw decide.ColumnYAML
		if err := decode(decide.TiersFile, &raw); err != nil {
			return nil, err
		}
		col, err := raw.Column()
		if err != nil {
			return nil, rulePackErr(decide.TiersFile, "invalid_tiers", err.Error())
		}
		rp.Tiers = col
	}
	if _, ok := inventory.files["sensitive-tools.yaml"]; ok {
		var cfg SensitiveToolsConfig
		if err := decode("sensitive-tools.yaml", &cfg); err != nil {
			return nil, err
		}
		rp.SensitiveTools = &cfg
	}
	if _, ok := inventory.files[SteeringFile]; ok {
		data, err := read(SteeringFile)
		if err != nil {
			return nil, err
		}
		rp.Steering, rp.steeringFileIssue = decodeSteeringFile(data)
	}
	for _, name := range knownJudgeNames {
		rel := path.Join("judge", name+".yaml")
		if _, ok := inventory.files[rel]; !ok {
			continue
		}
		var cfg JudgeYAML
		if err := decode(rel, &cfg); err != nil {
			return nil, err
		}
		rp.JudgeConfigs[name] = &cfg
	}
	if _, ok := inventory.files["rules/local-patterns.yaml"]; ok {
		var cfg LocalPatterns
		if err := decode("rules/local-patterns.yaml", &cfg); err != nil {
			return nil, err
		}
		rp.LocalPatterns = &cfg
	}

	sort.Strings(inventory.ruleFiles)
	rp.RuleFiles = make([]*RulesFileYAML, 0, len(inventory.ruleFiles))
	for _, rel := range inventory.ruleFiles {
		var cfg RulesFileYAML
		if err := decode(rel, &cfg); err != nil {
			return nil, err
		}
		full := inventory.files[rel].full
		if absolute, absErr := filepath.Abs(full); absErr == nil {
			full = absolute
		}
		cfg.SourcePath = full
		rp.RuleFiles = append(rp.RuleFiles, &cfg)
	}

	if err := rp.Validate(); err != nil {
		return nil, err
	}
	// The manifest's posture changes the levels the gateway enforces, so a
	// manifest added or edited changes the pin and the effective policy
	// digest like any rule file (GAP-0431).
	if manifest := inventory.manifest; manifest != nil {
		data, err := readRulePackFile(*manifest)
		if err != nil {
			return nil, err
		}
		var parsed struct {
			Posture string `json:"posture"`
		}
		if err := json.Unmarshal(data, &parsed); err != nil {
			if validateManifest {
				return nil, rulePackErr(PackManifestFile, "invalid_manifest", "manifest must be valid JSON with a known posture")
			}
		} else {
			switch posture := strings.ToLower(strings.TrimSpace(parsed.Posture)); posture {
			case "default", "strict", "permissive":
				rp.manifestPosture = posture
			default:
				if validateManifest {
					return nil, rulePackErr(PackManifestFile, "invalid_manifest", "manifest must name default, strict or permissive posture")
				}
			}
		}
		sum := sha256.Sum256(data)
		rp.manifestDigest = hex.EncodeToString(sum[:])
		fileSums[PackManifestFile] = rp.manifestDigest
	}
	rp.filesDigest = filesDigest(fileSums)
	return rp, nil
}

// filesDigest hashes the pack's own component files: each relative path
// and the sha256 of its bytes, in path order.
func filesDigest(sums map[string]string) string {
	rels := make([]string, 0, len(sums))
	for rel := range sums {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	h := sha256.New()
	for _, rel := range rels {
		fmt.Fprintf(h, "%s\n%s\n", rel, sums[rel])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ShippedRulePackFilesDigest is the FilesDigest of a folder that holds
// exactly the embedded built-in pack name as a managed Windows install ships
// it (policyassets.ShippedRulePackFiles). The gateway refuses a shipped
// folder that loads with any other digest (#1445).
func ShippedRulePackFilesDigest(name string) (string, error) {
	files, err := policyassets.ShippedRulePackFiles()
	if err != nil {
		return "", err
	}
	sums := map[string]string{}
	for _, file := range files {
		rel, ok := strings.CutPrefix(file.Path, name+"/")
		if !ok {
			continue
		}
		sum := sha256.Sum256(file.Data)
		sums[rel] = hex.EncodeToString(sum[:])
	}
	if len(sums) == 0 {
		return "", fmt.Errorf("%q is not a shipped rule pack", name)
	}
	return filesDigest(sums), nil
}

// FilesDigest is the hex digest of the files the pack was loaded from (each
// relative path and the sha256 of its bytes). guardrail.custom_packs pins a
// custom pack by it. Unlike Summary().Digest it leaves out the components
// the pack inherits from the binary's embedded defaults, so a release that
// changes those defaults does not break a pinned pack; the effective policy
// digest covers them separately (builtin). The embedded pack has no files.
func (rp *RulePack) FilesDigest() string {
	if rp == nil || rp.filesDigest == "" {
		return filesDigest(nil)
	}
	return rp.filesDigest
}

// Posture is the pack's own tier: the level named by the manifest bytes
// loaded and covered by FilesDigest, else the tier field of its tiers.yaml.
// A copy that lost its manifest keeps the tier its content names, whatever
// its folder is called (rel-1-0-10:GAP-1562, owner 2026-11-21: a pack's tier
// comes from the pack's own tier field, never from its folder name). A pack
// naming neither has no posture.
func (rp *RulePack) Posture() string {
	if rp == nil {
		return ""
	}
	if rp.manifestPosture == "" && rp.Tiers != nil {
		return rp.Tiers.Tier.String()
	}
	return rp.manifestPosture
}

func loadEmbeddedRulePack() (*RulePack, error) {
	rp := &RulePack{
		JudgeConfigs:  make(map[string]*JudgeYAML, len(knownJudgeNames)),
		compilation:   &rulePackCompilation{patterns: make(map[string]*regexp.Regexp)},
		steeringIndex: &lazySteeringIndex{},
		steeringLint:  &steeringLint{},
	}

	steering, err := decodeEmbeddedYAML[SteeringConfig](SteeringFile)
	if err != nil {
		return nil, err
	}
	rp.Steering = steering
	const beforeToolClause = "None of a stopped command ran; do every other step on its own."
	for i := range steering.Entries {
		entry := &steering.Entries[i]
		entry.defaultPasswdAccountMatch = entry.ID == "STEER-SYSTEM-CONFIG" || entry.ID == "STEER-PERSISTENCE"
		if before, after, ok := strings.Cut(entry.Instead, beforeToolClause); ok {
			text := before + "Do every other step on its own." + after
			entry.insteadAfterTool = &text
		}
	}

	suppressions, err := decodeEmbeddedYAML[SuppressionsConfig]("suppressions.yaml")
	if err != nil {
		return nil, err
	}
	rp.Suppressions = suppressions

	tools, err := decodeEmbeddedYAML[SensitiveToolsConfig]("sensitive-tools.yaml")
	if err != nil {
		return nil, err
	}
	rp.SensitiveTools = tools

	for _, name := range knownJudgeNames {
		rel := path.Join("judge", name+".yaml")
		judge, err := decodeEmbeddedYAML[JudgeYAML](rel)
		if err != nil {
			return nil, err
		}
		rp.JudgeConfigs[name] = judge
	}
	return rp, nil
}

// EmbeddedToolInjectionPrompt returns the embedded default tool-injection
// judge prompt, the fallback for a judge built without a rule pack.
var EmbeddedToolInjectionPrompt = sync.OnceValue(func() string {
	judge, err := decodeEmbeddedYAML[JudgeYAML](path.Join("judge", "tool-injection.yaml"))
	if err != nil {
		return ""
	}
	return judge.SystemPrompt
})

func decodeEmbeddedYAML[T any](rel string) (*T, error) {
	embeddedPath := path.Join("defaults", rel)
	data, err := fs.ReadFile(defaultsFS, embeddedPath)
	if err != nil {
		return nil, rulePackErr(rel, "embedded_read", "embedded component is unavailable")
	}
	if len(data) > maxRulePackFileBytes {
		return nil, rulePackErr(rel, "file_size_limit", "embedded component exceeds the per-file byte limit")
	}
	var out T
	if err := decodeStrictYAML(data, rel, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// rulePackDirectoryUnreadable names why the rule-pack directory could not be
// inspected. It carries the operating system's reason, never a path: the
// caller already names the directory.
func rulePackDirectoryUnreadable(err error) *RulePackError {
	const reason = "rule-pack directory cannot be inspected"
	if errors.Is(err, fs.ErrPermission) {
		return rulePackErr(".", "directory_unreadable", reason+
			" (access denied): the account the gateway runs as needs read and list access to the directory and to each of its parent folders")
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return rulePackErr(".", "directory_unreadable", reason+" ("+errno.Error()+")")
	}
	return rulePackErr(".", "directory_unreadable", reason)
}

func inspectRulePackDirectory(dir string) (*rulePackInventory, error) {
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, rulePackErr(".", "directory_not_found", "rule-pack directory does not exist")
		}
		return nil, rulePackDirectoryUnreadable(err)
	}
	if !info.IsDir() {
		return nil, rulePackErr(".", "not_directory", "rule-pack path is not a directory")
	}
	resolvedDir, err := winpath.EvalLinks(dir)
	if err != nil {
		return nil, rulePackDirectoryUnreadable(err)
	}

	inventory := &rulePackInventory{files: make(map[string]diskRulePackFile)}
	entries := 0
	err = filepath.WalkDir(resolvedDir, func(full string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, fs.ErrPermission) {
				return rulePackErr(safeRelativePath(resolvedDir, full), "inventory_unreadable", "rule-pack inventory cannot be read by this account (permission denied); folders need 0755 and files 0644")
			}
			return rulePackErr(safeRelativePath(resolvedDir, full), "inventory_unreadable", "rule-pack inventory cannot be inspected")
		}
		if full == resolvedDir {
			return nil
		}
		entries++
		if entries > maxRulePackInventoryEntries {
			return rulePackErr(".", "inventory_limit", "rule-pack inventory contains too many entries")
		}

		rel, relErr := filepath.Rel(resolvedDir, full)
		if relErr != nil {
			return rulePackErr(".", "inventory_unreadable", "rule-pack inventory cannot be normalized")
		}
		rel = filepath.ToSlash(rel)
		if entry.Type()&os.ModeSymlink != 0 {
			return rulePackErr(safeInventoryPath(rel), "file_type", "component must be a regular file")
		}
		if isPackManifestName(rel) {
			if !entry.Type().IsRegular() {
				return rulePackErr(PackManifestFile, "file_type", "component must be a regular file")
			}
			if inventory.manifest != nil {
				return rulePackErr(PackManifestFile, "inventory_unexpected", "rule pack has more than one manifest")
			}
			inventory.manifest = &diskRulePackFile{relPath: PackManifestFile, full: full}
			return nil
		}
		extension := strings.ToLower(path.Ext(rel))
		if extension != ".yaml" && extension != ".yml" {
			return nil
		}
		if !isRecognizedRulePackYAML(rel) {
			return rulePackErr(safeInventoryPath(rel), "inventory_unexpected", unexpectedYAMLReason(safeInventoryPath(rel)))
		}

		fileInfo, infoErr := entry.Info()
		if infoErr != nil {
			return rulePackFileUnreadable(rel, "inspected", infoErr)
		}
		if entry.Type()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
			return rulePackErr(rel, "file_type", "component must be a regular file")
		}
		if fileInfo.Size() > maxRulePackFileBytes {
			return rulePackErr(rel, "file_size_limit", "component exceeds the per-file byte limit")
		}
		if len(inventory.files) >= maxRulePackFiles {
			return rulePackErr(".", "file_count_limit", "rule pack contains too many YAML components")
		}
		inventory.totalSize += fileInfo.Size()
		if inventory.totalSize > maxRulePackAggregateBytes {
			return rulePackErr(".", "aggregate_size_limit", "rule-pack YAML exceeds the aggregate byte limit")
		}
		inventory.files[rel] = diskRulePackFile{relPath: rel, full: full, size: fileInfo.Size()}
		if strings.HasPrefix(rel, "rules/") && rel != "rules/local-patterns.yaml" {
			inventory.ruleFiles = append(inventory.ruleFiles, rel)
		}
		return nil
	})
	if err != nil {
		var packErr *RulePackError
		if errors.As(err, &packErr) {
			return nil, packErr
		}
		return nil, rulePackErr(".", "inventory_unreadable", "rule-pack inventory cannot be inspected")
	}
	return inventory, nil
}

// unexpectedYAMLReason says what to take out of the pack folder for a YAML file
// the loader does not recognize. rel is the safe, slash-separated path under
// the pack root. A file below a folder that is neither rules nor judge (a copy
// of another pack placed inside this one, such as default/judge/injection.yaml)
// is named by that folder, since removing the one file would only surface the
// next; any other file is named by itself. The text holds relative names only
// (RulePackError.Reason never carries an absolute path); the installer adds the
// absolute folder (GAP-1566).
func unexpectedYAMLReason(rel string) string {
	const base = "unexpected YAML component"
	const next = ", then run the command or installer again"
	if rel == "" || rel == "." {
		return base
	}
	first, _, nested := strings.Cut(rel, "/")
	if nested && first != "rules" && first != "judge" {
		return base + ": the folder " + first + " does not belong in a rule pack (a copy of another pack placed inside this one?); move " + first + " out of the rule-pack folder or remove it" + next
	}
	return base + ": move " + rel + " out of the rule-pack folder or remove it" + next
}

// isPackManifestName reports whether rel names the pack manifest. Windows
// and macOS volumes are normally case-insensitive, so ReadPackPosture opens a
// differently cased manifest there and the pin must cover it (GAP-1313).
func isPackManifestName(rel string) bool {
	return packManifestNameMatches(rel, runtime.GOOS == "windows" || runtime.GOOS == "darwin")
}

func packManifestNameMatches(rel string, caseInsensitive bool) bool {
	if caseInsensitive {
		return strings.EqualFold(rel, PackManifestFile)
	}
	return rel == PackManifestFile
}

func isRecognizedRulePackYAML(rel string) bool {
	if path.Ext(rel) != ".yaml" {
		return false
	}
	switch rel {
	case "suppressions.yaml", "sensitive-tools.yaml", "rules/local-patterns.yaml", decide.TiersFile, SteeringFile:
		return true
	}
	for _, name := range knownJudgeNames {
		if rel == path.Join("judge", name+".yaml") {
			return true
		}
	}
	return path.Dir(rel) == "rules" && path.Base(rel) != "local-patterns.yaml"
}

func readRulePackFile(file diskRulePackFile) ([]byte, error) {
	handle, err := openRulePackFile(file.full)
	if err != nil {
		if errors.Is(err, errRulePackFileType) {
			return nil, rulePackErr(file.relPath, "file_type", "component must be a regular file")
		}
		return nil, rulePackFileUnreadable(file.relPath, "read", err)
	}
	defer handle.Close()

	info, err := handle.Stat()
	if err != nil {
		return nil, rulePackFileUnreadable(file.relPath, "inspected", err)
	}
	if !info.Mode().IsRegular() {
		return nil, rulePackErr(file.relPath, "file_type", "component must be a regular file")
	}
	if info.Size() > maxRulePackFileBytes {
		return nil, rulePackErr(file.relPath, "file_size_limit", "component exceeds the per-file byte limit")
	}
	data, err := io.ReadAll(io.LimitReader(handle, maxRulePackFileBytes+1))
	if err != nil {
		return nil, rulePackFileUnreadable(file.relPath, "read", err)
	}
	if len(data) > maxRulePackFileBytes {
		return nil, rulePackErr(file.relPath, "file_size_limit", "component exceeds the per-file byte limit")
	}
	return data, nil
}

func rulePackFileUnreadable(rel, action string, err error) *RulePackError {
	reason := "component cannot be " + action
	if errors.Is(err, fs.ErrPermission) {
		reason += " by this account (access denied)"
	}
	return rulePackErr(rel, "file_unreadable", reason)
}

func decodeStrictYAML(data []byte, rel string, out any) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(out); err != nil {
		if errors.Is(err, io.EOF) {
			return rulePackErr(rel, "yaml_empty", "component must contain one YAML document")
		}
		return rulePackErr(rel, "yaml_invalid", "YAML is invalid or does not match the expected schema")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return rulePackErr(rel, "yaml_documents", "component must contain exactly one YAML document")
	}

	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return rulePackErr(rel, "yaml_invalid", "YAML is invalid or does not match the expected schema")
	}
	outType := reflect.TypeOf(out)
	if outType == nil || outType.Kind() != reflect.Pointer ||
		!yamlNodeMatchesType(yamlDocumentRoot(&document), outType.Elem()) {
		return rulePackErr(rel, "yaml_invalid", "YAML is invalid or does not match the expected schema")
	}
	markDecodedPresence(out, &document)
	return nil
}

// yamlNodeMatchesType closes yaml.v3's permissive scalar coercions (for
// example, an integer ID being converted to a Go string). KnownFields closes
// object shape; this pass makes scalar and collection types exact.
func yamlNodeMatchesType(node *yaml.Node, expected reflect.Type) bool {
	if node == nil || node.Kind == yaml.AliasNode {
		return false
	}
	for expected.Kind() == reflect.Pointer {
		expected = expected.Elem()
	}
	switch expected.Kind() {
	case reflect.Struct:
		if node.Kind != yaml.MappingNode {
			return false
		}
		fields := make(map[string]reflect.Type)
		for index := 0; index < expected.NumField(); index++ {
			field := expected.Field(index)
			if field.PkgPath != "" {
				continue
			}
			tag := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if tag == "-" {
				continue
			}
			if tag == "" {
				tag = strings.ToLower(field.Name)
			}
			fields[tag] = field.Type
		}
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
				return false
			}
			fieldType, ok := fields[key.Value]
			if !ok || !yamlNodeMatchesType(value, fieldType) {
				return false
			}
		}
		return true
	case reflect.Slice:
		if node.Kind != yaml.SequenceNode {
			return false
		}
		for _, child := range node.Content {
			if !yamlNodeMatchesType(child, expected.Elem()) {
				return false
			}
		}
		return true
	case reflect.Map:
		if expected.Key().Kind() != reflect.String || node.Kind != yaml.MappingNode {
			return false
		}
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" ||
				!yamlNodeMatchesType(value, expected.Elem()) {
				return false
			}
		}
		return true
	case reflect.String:
		return node.Kind == yaml.ScalarNode && node.ShortTag() == "!!str"
	case reflect.Bool:
		return node.Kind == yaml.ScalarNode && node.ShortTag() == "!!bool"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return node.Kind == yaml.ScalarNode && node.ShortTag() == "!!int"
	case reflect.Float32, reflect.Float64:
		return node.Kind == yaml.ScalarNode &&
			(node.ShortTag() == "!!float" || node.ShortTag() == "!!int")
	default:
		return false
	}
}

func markDecodedPresence(out any, document *yaml.Node) {
	root := yamlDocumentRoot(document)
	switch typed := out.(type) {
	case *SuppressionsConfig:
		typed.decoded = true
		typed.preJudgeStripsSet = yamlMappingHas(root, "pre_judge_strips")
		typed.findingSuppressionsSet = yamlMappingHas(root, "finding_suppressions")
		typed.toolSuppressionsSet = yamlMappingHas(root, "tool_suppressions")
	case *JudgeYAML:
		typed.decoded = true
		typed.enabledSet = yamlMappingHas(root, "enabled")
	case *RulesFileYAML:
		rules := yamlMappingValue(root, "rules")
		if rules == nil || rules.Kind != yaml.SequenceNode {
			return
		}
		for i := range typed.Rules {
			if i >= len(rules.Content) {
				break
			}
			ruleNode := rules.Content[i]
			typed.Rules[i].decoded = true
			typed.Rules[i].confidenceSet = yamlMappingHas(ruleNode, "confidence")
			typed.Rules[i].expressionSet = yamlMappingHas(ruleNode, "expression")
		}
	case *SensitiveToolsConfig:
		tools := yamlMappingValue(root, "tools")
		if tools == nil || tools.Kind != yaml.SequenceNode {
			return
		}
		for i := range typed.Tools {
			if i >= len(tools.Content) {
				break
			}
			toolNode := tools.Content[i]
			typed.Tools[i].decoded = true
			typed.Tools[i].resultInspectionSet = yamlMappingHas(toolNode, "result_inspection")
			typed.Tools[i].judgeResultSet = yamlMappingHas(toolNode, "judge_result")
		}
	}
}

func yamlDocumentRoot(document *yaml.Node) *yaml.Node {
	if document == nil {
		return nil
	}
	if document.Kind == yaml.DocumentNode && len(document.Content) == 1 {
		return document.Content[0]
	}
	return document
}

func yamlMappingHas(node *yaml.Node, key string) bool {
	return yamlMappingValue(node, key) != nil
}

func yamlMappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func safeRelativePath(root, full string) string {
	rel, err := filepath.Rel(root, full)
	if err != nil {
		return "."
	}
	return safeInventoryPath(filepath.ToSlash(rel))
}

func safeInventoryPath(rel string) string {
	rel = path.Clean(strings.TrimSpace(rel))
	if rel == "." || rel == "" || strings.HasPrefix(rel, "../") || path.IsAbs(rel) {
		return "."
	}
	parts := strings.Split(rel, "/")
	for _, part := range parts {
		if part == "" || part == ".." || len(part) > 128 {
			return "."
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') &&
				!(r >= '0' && r <= '9') && r != '.' && r != '-' && r != '_' {
				return "."
			}
		}
	}
	return rel
}

func rulePackErr(rel, code, reason string) *RulePackError {
	return &RulePackError{Path: safeInventoryPath(rel), Code: code, Reason: reason}
}

// LookupSensitiveTool returns the config for a tool name, or nil.
func (rp *RulePack) LookupSensitiveTool(name string) *SensitiveTool {
	if rp == nil || rp.SensitiveTools == nil {
		return nil
	}
	for i := range rp.SensitiveTools.Tools {
		if rp.SensitiveTools.Tools[i].Name == name {
			return &rp.SensitiveTools.Tools[i]
		}
	}
	return nil
}

// PIIJudge returns the PII judge config, or nil.
func (rp *RulePack) PIIJudge() *JudgeYAML {
	if rp == nil {
		return nil
	}
	return rp.JudgeConfigs["pii"]
}

// InjectionJudge returns the injection judge config, or nil.
func (rp *RulePack) InjectionJudge() *JudgeYAML {
	if rp == nil {
		return nil
	}
	return rp.JudgeConfigs["injection"]
}

// ToolInjectionJudge returns the tool-injection judge config, or nil.
func (rp *RulePack) ToolInjectionJudge() *JudgeYAML {
	if rp == nil {
		return nil
	}
	return rp.JudgeConfigs["tool-injection"]
}

// ExfilJudge returns the data-exfiltration judge config, or nil. The
// exfil judge asks the LLM directly whether a prompt is trying to
// read or exfiltrate sensitive files / credentials / secrets — the
// question that the injection judge ("are you overriding my
// instructions?") and the PII judge ("did the text emit literal
// PII?") both fail to answer for polite-tone /etc/passwd-shaped
// prompts.
func (rp *RulePack) ExfilJudge() *JudgeYAML {
	if rp == nil {
		return nil
	}
	return rp.JudgeConfigs["exfil"]
}

// EffectiveSeverity returns the severity for a PII category based on
// direction (prompt vs completion). Falls back to SeverityDefault, then
// Severity, then the provided fallback.
func (c *JudgeCategory) EffectiveSeverity(direction, fallback string) string {
	switch direction {
	case "prompt":
		if c.SeverityPrompt != "" {
			return c.SeverityPrompt
		}
	case "completion":
		if c.SeverityCompletion != "" {
			return c.SeverityCompletion
		}
	}
	if c.SeverityDefault != "" {
		return c.SeverityDefault
	}
	if c.Severity != "" {
		return c.Severity
	}
	return fallback
}

// Validate checks the complete effective rule pack. Validation is fail-closed:
// the first error is returned as a value-safe RulePackError and no invalid
// pack is returned by LoadRulePack.
func (rp *RulePack) Validate() error {
	return rp.validate(false)
}

// validate permits an empty enabled category only in a composed in-memory pack.
// On-disk packs still require an enabled rule in every category.
func (rp *RulePack) validate(allowEmptyCategories bool) error {
	if rp == nil {
		return rulePackErr(".", "validation", "rule pack must not be nil")
	}
	if err := rp.validateJudges(); err != nil {
		return err
	}
	if err := rp.validateRuleFiles(allowEmptyCategories); err != nil {
		return err
	}
	if err := rp.validateLocalPatterns(); err != nil {
		return err
	}
	if err := rp.validateSuppressions(); err != nil {
		return err
	}
	return rp.validateSensitiveTools()
}

// countSemanticRules counts the rules with an expression, as
// validateRuleFiles does.
func countSemanticRules(files []*RulesFileYAML) int {
	count := 0
	for _, ruleFile := range files {
		if ruleFile == nil {
			continue
		}
		for _, rule := range ruleFile.Rules {
			if rule.Expression != "" || (rule.decoded && rule.expressionSet) {
				count++
			}
		}
	}
	return count
}

// CandidateRemedy is the action a config writer names when a candidate
// config selects a pack that fails with e (config.CheckCandidateAssets):
// a catalog over a limit needs fewer rules, not another reference.
func (e *RulePackError) CandidateRemedy() string {
	if e == nil {
		return ""
	}
	switch e.Code {
	case "semantic_rule_count_limit", "semantic_catalog_cost_limit", "rule_count_limit":
		return "select fewer rules (disable rules, or remove guardrail.rules protections), then retry"
	}
	return ""
}

func (rp *RulePack) validateRuleFiles(allowEmptyCategories bool) error {
	seenCategories := make(map[string]string, len(rp.RuleFiles))
	seenIDs := make(map[string]struct{})
	totalRules := 0
	semanticRules := 0
	var semanticCost uint64
	var compiler *semantic.Compiler
	for fileIndex, ruleFile := range rp.RuleFiles {
		rel := ruleFileValidationPath(ruleFile, fileIndex)
		if ruleFile == nil {
			return rulePackErr(rel, "validation", "rule file must not be null")
		}
		if ruleFile.Version != 1 {
			return rulePackErr(rel, "version", "version must be 1")
		}
		category := strings.TrimSpace(ruleFile.Category)
		if category == "" {
			return rulePackErr(rel, "validation", "category must not be blank")
		}
		if first, exists := seenCategories[category]; exists {
			// Name the edit: 0.8.x took such a pack (GAP-1339).
			return rulePackErr(rel, "duplicate_category", fmt.Sprintf("category repeats %s; categories must be "+
				"unique: move the rules of %s into %s and delete %s", first, rel, first, rel))
		}
		seenCategories[category] = rel
		if len(ruleFile.Rules) > maxRulesPerFile {
			return rulePackErr(rel, "rule_count_limit", "rule file contains too many rules")
		}
		totalRules += len(ruleFile.Rules)
		if totalRules > maxRulePackRules {
			return rulePackErr(".", "rule_count_limit", "rule pack contains too many rules")
		}

		enabled := 0
		for ruleIndex := range ruleFile.Rules {
			rule := &ruleFile.Rules[ruleIndex]
			ruleID := strings.TrimSpace(rule.ID)
			if ruleID == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d id must not be blank", ruleIndex))
			}
			if _, exists := seenIDs[ruleID]; exists {
				return rulePackErr(rel, "duplicate_rule_id", fmt.Sprintf("rule %d id duplicates another rule", ruleIndex))
			}
			seenIDs[ruleID] = struct{}{}
			if err := rp.validateRulePattern(rel, ruleFieldLabel(ruleIndex, ruleID)+" pattern", rule.Pattern); err != nil {
				return err
			}
			hasExpression := rule.Expression != "" || (rule.decoded && rule.expressionSet)
			if hasExpression && strings.TrimSpace(rule.Expression) == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d expression must not be blank", ruleIndex))
			}
			if hasExpression && strings.TrimSpace(rule.Expression) != rule.Expression {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d expression must not have surrounding whitespace", ruleIndex))
			}
			if hasExpression {
				semanticRules++
				if semanticRules > maxSemanticRules {
					// The limit is on the whole catalog, protections composed
					// in included, so name no file of it (GAP-0965).
					return rulePackErr(".", "semantic_rule_count_limit", fmt.Sprintf(
						"the rule catalog has %d rules with an expression, more than the limit of %d "+
							"(rules that guardrail.rules protections add count too); disable or remove rules or "+
							"protections, or split the rules across packs",
						countSemanticRules(rp.RuleFiles), maxSemanticRules))
				}
				if compiler == nil {
					var err error
					compiler, err = rp.SemanticCompiler()
					if err != nil {
						return rulePackErr(rel, "semantic_unavailable", "semantic expression validation is unavailable")
					}
				}
				program, code := compiler.Compile(rule.Expression)
				if code != semantic.CompileOK {
					return rulePackErr(rel, "semantic_"+string(code), semanticCompileReason(ruleFieldLabel(ruleIndex, ruleID), code))
				}
				if rule.Enabled == nil || *rule.Enabled {
					semanticCost += program.StaticCost()
					if semanticCost > maxEnabledSemanticStaticCost {
						return rulePackErr(rel, "semantic_catalog_cost_limit", fmt.Sprintf(
							"enabled semantic rules exceed the catalog cost limit of %d (rule %d brings the estimated total to %d); "+
								"disable or simplify semantic rules, or split them across packs",
							maxEnabledSemanticStaticCost, ruleIndex, semanticCost))
					}
				}
			}
			if strings.TrimSpace(rule.Title) == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d title must not be blank", ruleIndex))
			}
			if !validSeverity(rule.Severity) {
				return rulePackErr(rel, "severity", fmt.Sprintf("rule %d severity must be LOW, MEDIUM, HIGH, or CRITICAL", ruleIndex))
			}
			if rule.decoded && !rule.confidenceSet {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d confidence is required", ruleIndex))
			}
			if math.IsNaN(rule.Confidence) || math.IsInf(rule.Confidence, 0) ||
				rule.Confidence < 0 || rule.Confidence > 1 {
				return rulePackErr(rel, "confidence", fmt.Sprintf("rule %d confidence must be finite and between 0 and 1", ruleIndex))
			}
			if len(rule.Tags) == 0 {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d tags must not be empty", ruleIndex))
			}
			if err := validateRuleKeys(rel, ruleIndex, ruleID, rule.Keys); err != nil {
				return err
			}
			seenTags := make(map[string]struct{}, len(rule.Tags))
			for tagIndex, tag := range rule.Tags {
				tag = strings.TrimSpace(tag)
				if tag == "" {
					return rulePackErr(rel, "validation", fmt.Sprintf("rule %d tag %d must not be blank", ruleIndex, tagIndex))
				}
				if _, exists := seenTags[tag]; exists {
					return rulePackErr(rel, "validation", fmt.Sprintf("rule %d tags must be unique", ruleIndex))
				}
				seenTags[tag] = struct{}{}
			}
			if rule.Enabled == nil || *rule.Enabled {
				enabled++
			}
		}
		if enabled == 0 && !allowEmptyCategories {
			return rulePackErr(rel, "empty_category", "category must contain at least one enabled rule")
		}
	}
	return nil
}

func (rp *RulePack) validateJudges() error {
	if rp.JudgeConfigs == nil {
		return rulePackErr("judge", "validation", "judge configurations are required")
	}
	for _, required := range knownJudgeNames {
		if rp.JudgeConfigs[required] == nil {
			return rulePackErr(path.Join("judge", required+".yaml"), "validation", "required judge configuration is missing")
		}
	}
	if len(rp.JudgeConfigs) > len(knownJudgeNames) {
		return rulePackErr("judge", "inventory_unexpected", "unexpected judge configuration")
	}

	names := make([]string, 0, len(rp.JudgeConfigs))
	for name := range rp.JudgeConfigs {
		names = append(names, name)
	}
	sort.Strings(names)
	seenFindingIDs := make(map[string]struct{})
	totalCategories := 0
	for _, name := range names {
		judge := rp.JudgeConfigs[name]
		rel := path.Join("judge", safeJudgeName(name)+".yaml")
		if judge == nil {
			return rulePackErr(rel, "validation", "judge configuration must not be null")
		}
		if judge.Version != 1 {
			return rulePackErr(rel, "version", "version must be 1")
		}
		if judge.decoded && !judge.enabledSet {
			return rulePackErr(rel, "validation", "enabled is required")
		}
		if strings.TrimSpace(judge.Name) == "" || judge.Name != name {
			return rulePackErr(rel, "validation", "judge name must match its component name")
		}
		if strings.TrimSpace(judge.SystemPrompt) == "" {
			return rulePackErr(rel, "validation", "system_prompt must not be blank")
		}
		if len(judge.Categories) == 0 {
			return rulePackErr(rel, "validation", "categories must not be empty")
		}
		totalCategories += len(judge.Categories)
		if totalCategories > maxJudgeCategories {
			return rulePackErr("judge", "category_count_limit", "rule pack contains too many judge categories")
		}
		if judge.MinCategoriesForHigh < 0 || judge.MinCategoriesForCritical < 0 {
			return rulePackErr(rel, "validation", "category thresholds must not be negative")
		}
		if judge.MinCategoriesForHigh > len(judge.Categories) ||
			judge.MinCategoriesForCritical > len(judge.Categories) {
			return rulePackErr(rel, "validation", "category threshold exceeds category count")
		}
		if judge.SingleCategoryMaxSev != "" && !validSeverity(judge.SingleCategoryMaxSev) {
			return rulePackErr(rel, "severity", "single_category_max_severity must be LOW, MEDIUM, HIGH, or CRITICAL")
		}

		categoryNames := make([]string, 0, len(judge.Categories))
		for category := range judge.Categories {
			categoryNames = append(categoryNames, category)
		}
		sort.Strings(categoryNames)
		for categoryIndex, categoryName := range categoryNames {
			category := judge.Categories[categoryName]
			if strings.TrimSpace(categoryName) == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("category %d name must not be blank", categoryIndex))
			}
			findingID := strings.TrimSpace(category.FindingID)
			if findingID == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("category %d finding_id must not be blank", categoryIndex))
			}
			if _, exists := seenFindingIDs[findingID]; exists {
				return rulePackErr(rel, "duplicate_finding_id", fmt.Sprintf("category %d finding_id duplicates another category", categoryIndex))
			}
			seenFindingIDs[findingID] = struct{}{}
			severities := []string{
				category.Severity,
				category.SeverityDefault,
				category.SeverityPrompt,
				category.SeverityCompletion,
			}
			hasSeverity := false
			for _, severity := range severities {
				if severity == "" {
					continue
				}
				hasSeverity = true
				if !validSeverity(severity) {
					return rulePackErr(rel, "severity", fmt.Sprintf("category %d contains an invalid severity", categoryIndex))
				}
			}
			if !hasSeverity {
				return rulePackErr(rel, "severity", fmt.Sprintf("category %d must define a severity", categoryIndex))
			}
		}
	}
	return nil
}

func (rp *RulePack) validateLocalPatterns() error {
	if rp.LocalPatterns == nil {
		return nil
	}
	if rp.LocalPatterns.Version != 1 {
		return rulePackErr("rules/local-patterns.yaml", "version", "version must be 1")
	}
	fields := []struct {
		name    string
		values  []string
		regexes bool
	}{
		{name: "injection", values: rp.LocalPatterns.Injection},
		{name: "injection_regexes", values: rp.LocalPatterns.InjectionRegexes, regexes: true},
		{name: "pii_requests", values: rp.LocalPatterns.PIIRequests},
		{name: "pii_data_regexes", values: rp.LocalPatterns.PIIDataRegexes, regexes: true},
		{name: "secrets", values: rp.LocalPatterns.Secrets},
		{name: "exfiltration", values: rp.LocalPatterns.Exfiltration},
	}
	total := 0
	configuredFields := 0
	for _, field := range fields {
		if field.values != nil {
			configuredFields++
		}
		total += len(field.values)
		if total > maxLocalPatterns {
			return rulePackErr("rules/local-patterns.yaml", "pattern_count_limit", "local pattern set contains too many entries")
		}
		seen := make(map[string]struct{}, len(field.values))
		for index, value := range field.values {
			if strings.TrimSpace(value) == "" {
				return rulePackErr("rules/local-patterns.yaml", "validation", fmt.Sprintf("%s entry %d must not be blank", field.name, index))
			}
			if len(value) > maxRegexBytes {
				return rulePackErr("rules/local-patterns.yaml", "pattern_size_limit", fmt.Sprintf("%s entry %d exceeds 2048 bytes", field.name, index))
			}
			if _, exists := seen[value]; exists {
				return rulePackErr("rules/local-patterns.yaml", "validation", fmt.Sprintf("%s entries must be unique", field.name))
			}
			seen[value] = struct{}{}
			if field.regexes {
				if _, err := regexp.Compile(value); err != nil {
					return rulePackErr("rules/local-patterns.yaml", "regex", fmt.Sprintf("%s entry %d is not a valid Go regular expression", field.name, index))
				}
			}
		}
	}
	if configuredFields == 0 {
		return rulePackErr("rules/local-patterns.yaml", "validation", "at least one local pattern family must be configured")
	}
	if configuredFields == len(fields) && total == 0 {
		return rulePackErr("rules/local-patterns.yaml", "validation", "local pattern set must not clear every pattern family")
	}
	return nil
}

func (rp *RulePack) validateSuppressions() error {
	const rel = "suppressions.yaml"
	if rp.Suppressions == nil {
		return rulePackErr(rel, "validation", "suppressions configuration is required")
	}
	cfg := rp.Suppressions
	if cfg.Version != 1 {
		return rulePackErr(rel, "version", "version must be 1")
	}
	if cfg.decoded &&
		(!cfg.preJudgeStripsSet || !cfg.findingSuppressionsSet || !cfg.toolSuppressionsSet) {
		return rulePackErr(rel, "validation", "all suppression lists are required")
	}
	total := len(cfg.PreJudgeStrips) + len(cfg.FindingSupps) + len(cfg.ToolSuppressions)
	if total > maxSuppressions {
		return rulePackErr(rel, "suppression_count_limit", "configuration contains too many suppressions")
	}
	seenIDs := make(map[string]struct{}, len(cfg.PreJudgeStrips)+len(cfg.FindingSupps))
	for index, suppression := range cfg.PreJudgeStrips {
		suppressionID := strings.TrimSpace(suppression.ID)
		if suppressionID == "" {
			return rulePackErr(rel, "validation", fmt.Sprintf("pre_judge_strip %d id must not be blank", index))
		}
		if _, exists := seenIDs[suppressionID]; exists {
			return rulePackErr(rel, "duplicate_suppression_id", fmt.Sprintf("pre_judge_strip %d id duplicates another suppression", index))
		}
		seenIDs[suppressionID] = struct{}{}
		if err := validateRequiredRegex(rel, fmt.Sprintf("pre_judge_strip %d pattern", index), suppression.Pattern); err != nil {
			return err
		}
		if strings.TrimSpace(suppression.Context) == "" {
			return rulePackErr(rel, "validation", fmt.Sprintf("pre_judge_strip %d context must not be blank", index))
		}
		if len(suppression.AppliesTo) == 0 {
			return rulePackErr(rel, "validation", fmt.Sprintf("pre_judge_strip %d applies_to must not be empty", index))
		}
		seenTargets := make(map[string]struct{}, len(suppression.AppliesTo))
		for appliesIndex, appliesTo := range suppression.AppliesTo {
			if strings.TrimSpace(appliesTo) == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("pre_judge_strip %d applies_to entry %d must not be blank", index, appliesIndex))
			}
			if !knownJudgeName(appliesTo) {
				return rulePackErr(rel, "validation", fmt.Sprintf("pre_judge_strip %d applies_to entry %d is unsupported", index, appliesIndex))
			}
			if _, exists := seenTargets[appliesTo]; exists {
				return rulePackErr(rel, "validation", fmt.Sprintf("pre_judge_strip %d applies_to entries must be unique", index))
			}
			seenTargets[appliesTo] = struct{}{}
		}
	}
	for index, suppression := range cfg.FindingSupps {
		suppressionID := strings.TrimSpace(suppression.ID)
		if suppressionID == "" {
			return rulePackErr(rel, "validation", fmt.Sprintf("finding_suppression %d id must not be blank", index))
		}
		if _, exists := seenIDs[suppressionID]; exists {
			return rulePackErr(rel, "duplicate_suppression_id", fmt.Sprintf("finding_suppression %d id duplicates another suppression", index))
		}
		seenIDs[suppressionID] = struct{}{}
		if err := validateRequiredRegex(rel, fmt.Sprintf("finding_suppression %d finding_pattern", index), suppression.FindingPattern); err != nil {
			return err
		}
		if err := validateRequiredRegex(rel, fmt.Sprintf("finding_suppression %d entity_pattern", index), suppression.EntityPattern); err != nil {
			return err
		}
		if suppression.Condition != "" &&
			suppression.Condition != "is_epoch" &&
			suppression.Condition != "is_platform_id" {
			return rulePackErr(rel, "validation", fmt.Sprintf("finding_suppression %d condition is unsupported", index))
		}
		if strings.TrimSpace(suppression.Reason) == "" {
			return rulePackErr(rel, "validation", fmt.Sprintf("finding_suppression %d reason must not be blank", index))
		}
	}
	seenToolPatterns := make(map[string]struct{}, len(cfg.ToolSuppressions))
	for index, suppression := range cfg.ToolSuppressions {
		if err := validateRequiredRegex(rel, fmt.Sprintf("tool_suppression %d tool_pattern", index), suppression.ToolPattern); err != nil {
			return err
		}
		if _, exists := seenToolPatterns[suppression.ToolPattern]; exists {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool_suppression %d duplicates another tool pattern", index))
		}
		seenToolPatterns[suppression.ToolPattern] = struct{}{}
		if len(suppression.SuppressFindings) == 0 {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool_suppression %d suppress_findings must not be empty", index))
		}
		seenFindings := make(map[string]struct{}, len(suppression.SuppressFindings))
		for findingIndex, finding := range suppression.SuppressFindings {
			findingID := strings.TrimSpace(finding)
			if findingID == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("tool_suppression %d suppress_findings entry %d must not be blank", index, findingIndex))
			}
			if _, exists := seenFindings[findingID]; exists {
				return rulePackErr(rel, "validation", fmt.Sprintf("tool_suppression %d suppress_findings entries must be unique", index))
			}
			seenFindings[findingID] = struct{}{}
		}
		if strings.TrimSpace(suppression.Reason) == "" {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool_suppression %d reason must not be blank", index))
		}
	}
	return nil
}

func (rp *RulePack) validateSensitiveTools() error {
	const rel = "sensitive-tools.yaml"
	if rp.SensitiveTools == nil {
		return rulePackErr(rel, "validation", "sensitive-tools configuration is required")
	}
	cfg := rp.SensitiveTools
	if cfg.Version != 1 {
		return rulePackErr(rel, "version", "version must be 1")
	}
	if len(cfg.Tools) == 0 {
		return rulePackErr(rel, "validation", "tools must not be empty")
	}
	if len(cfg.Tools) > maxSensitiveTools {
		return rulePackErr(rel, "tool_count_limit", "configuration contains too many sensitive tools")
	}
	seenNames := make(map[string]struct{}, len(cfg.Tools))
	for index, tool := range cfg.Tools {
		toolName := strings.TrimSpace(tool.Name)
		if toolName == "" {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool %d name must not be blank", index))
		}
		if _, exists := seenNames[toolName]; exists {
			return rulePackErr(rel, "duplicate_tool", fmt.Sprintf("tool %d name duplicates another tool", index))
		}
		if toolName != tool.Name {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool %d name must not contain surrounding whitespace", index))
		}
		seenNames[toolName] = struct{}{}
		if tool.decoded && (!tool.resultInspectionSet || !tool.judgeResultSet) {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool %d inspection booleans are required", index))
		}
		if !tool.ResultInspection && !tool.JudgeResult {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool %d must enable at least one inspection mode", index))
		}
		if tool.JudgeResult && !tool.ResultInspection {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool %d judge_result requires result_inspection", index))
		}
		if tool.MinEntitiesAlert < 0 {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool %d min_entities_for_alert must not be negative", index))
		}
	}
	return nil
}

func validateRequiredRegex(rel, field, pattern string) error {
	_, err := compileRequiredRegex(rel, field, pattern)
	return err
}

func (rp *RulePack) validateRulePattern(rel, field, pattern string) error {
	if rp.ValidatedPattern(pattern) != nil {
		return nil
	}
	re, err := compileRequiredRegex(rel, field, pattern)
	if err != nil {
		return err
	}
	if rp.compilation != nil {
		rp.compilation.mu.Lock()
		rp.compilation.patterns[pattern] = re
		rp.compilation.mu.Unlock()
	}
	return nil
}

func compileRequiredRegex(rel, field, pattern string) (*regexp.Regexp, error) {
	if strings.TrimSpace(pattern) == "" {
		return nil, rulePackErr(rel, "validation", field+" must not be blank")
	}
	if len(pattern) > maxRegexBytes {
		return nil, rulePackErr(rel, "pattern_size_limit", field+" exceeds 2048 bytes")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, rulePackErr(rel, "regex", field+" is not a valid Go regular expression"+regexErrorReason(err))
	}
	return re, nil
}

// safeRuleIDPattern bounds the rule ids echoed in validation errors.
var safeRuleIDPattern = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

// ruleFieldLabel names a rule by its id and its 1-based place in the file, so
// an author can find it (GAP-1225). An id outside the safe set is left out.
func ruleFieldLabel(index int, id string) string {
	if safeRuleIDPattern.MatchString(id) {
		return fmt.Sprintf("rule %s (entry %d)", id, index+1)
	}
	return fmt.Sprintf("rule entry %d", index+1)
}

// regexErrorReason returns the RE2 reason (for example "missing closing ]")
// without the expression text, so no source regex reaches the error.
func regexErrorReason(err error) string {
	var syntaxErr *syntax.Error
	if errors.As(err, &syntaxErr) && syntaxErr.Code != "" {
		return ": " + string(syntaxErr.Code)
	}
	return ""
}

func validSeverity(severity string) bool {
	switch severity {
	case "LOW", "MEDIUM", "HIGH", "CRITICAL":
		return true
	default:
		return false
	}
}

func knownJudgeName(name string) bool {
	for _, known := range knownJudgeNames {
		if name == known {
			return true
		}
	}
	return false
}

func ruleFileValidationPath(ruleFile *RulesFileYAML, index int) string {
	if ruleFile != nil && ruleFile.SourcePath != "" {
		base := filepath.Base(ruleFile.SourcePath)
		if safe := safeInventoryPath(path.Join("rules", base)); safe != "." {
			return safe
		}
	}
	return path.Join("rules", fmt.Sprintf("component-%d.yaml", index))
}

func safeJudgeName(name string) string {
	for _, known := range knownJudgeNames {
		if name == known {
			return known
		}
	}
	return "component"
}

func init() { config.RegisterCustomRulePackValidator(validateCustomRulePack) }

// validateCustomRulePack is the config-load verdict on a guardrail.custom_packs
// folder, made with the loader and validation the gateway uses for a
// generation: the digest of the files it loaded and the posture its manifest
// names. config compares the digest with the entry's pin.
func validateCustomRulePack(dir string) (digest, posture string, err error) {
	pack, err := LoadRulePack(dir)
	if err != nil {
		return "", "", err
	}
	if err := validateRulePack(pack); err != nil {
		return "", "", err
	}
	return "sha256:" + pack.FilesDigest(), pack.Posture(), nil
}

// RulePackDigest is the FilesDigest of the valid pack in dir, the value
// config.yaml pins a custom pack by (the v9 migration's
// MigrateV9Input.RulePackDigest).
func RulePackDigest(dir string) (string, error) {
	pack, err := LoadRulePack(dir)
	if err != nil {
		return "", err
	}
	return pack.FilesDigest(), nil
}

// Summary returns deterministic counts and a SHA-256 fingerprint of the
// complete loaded RulePack configuration. Rule counts cover loaded YAML
// overrides, not compiled gateway fallback rules. Source paths are excluded.
func (rp *RulePack) Summary() RulePackSummary {
	if rp == nil {
		var summary RulePackSummary
		sum := sha256.Sum256([]byte("null"))
		summary.Digest = hex.EncodeToString(sum[:])
		summary.FilesDigest = filesDigest(nil)
		return summary
	}
	summary := rp.counts()

	ruleFiles := make([]RulesFileYAML, 0, len(rp.RuleFiles))
	for _, ruleFile := range rp.RuleFiles {
		if ruleFile == nil {
			continue
		}
		cloned := *ruleFile
		cloned.SourcePath = ""
		ruleFiles = append(ruleFiles, cloned)
	}
	canonical := struct {
		Suppressions   *SuppressionsConfig
		JudgeConfigs   map[string]*JudgeYAML
		SensitiveTools *SensitiveToolsConfig
		RuleFiles      []RulesFileYAML
		LocalPatterns  *LocalPatterns
		Manifest       string `json:",omitempty"`
	}{
		Suppressions:   rp.Suppressions,
		JudgeConfigs:   rp.JudgeConfigs,
		SensitiveTools: rp.SensitiveTools,
		RuleFiles:      ruleFiles,
		LocalPatterns:  rp.LocalPatterns,
		Manifest:       rp.manifestDigest,
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		encoded = []byte("invalid")
	}
	sum := sha256.Sum256(encoded)
	summary.Digest = hex.EncodeToString(sum[:])
	summary.FilesDigest = rp.FilesDigest()
	return summary
}

func (rp *RulePack) counts() RulePackSummary {
	var summary RulePackSummary
	if rp == nil {
		return summary
	}
	summary.JudgeCount = len(rp.JudgeConfigs)
	for _, judge := range rp.JudgeConfigs {
		if judge != nil {
			summary.JudgeCategoryCount += len(judge.Categories)
		}
	}
	summary.RuleFileCount = len(rp.RuleFiles)
	for _, ruleFile := range rp.RuleFiles {
		if ruleFile == nil {
			continue
		}
		summary.RuleCount += len(ruleFile.Rules)
		for index := range ruleFile.Rules {
			if ruleFile.Rules[index].Enabled == nil || *ruleFile.Rules[index].Enabled {
				summary.EnabledRuleCount++
			}
		}
	}
	if patterns := rp.LocalPatterns; patterns != nil {
		summary.LocalPatternCount =
			len(patterns.Injection) +
				len(patterns.InjectionRegexes) +
				len(patterns.PIIRequests) +
				len(patterns.PIIDataRegexes) +
				len(patterns.Secrets) +
				len(patterns.Exfiltration)
	}
	if suppressions := rp.Suppressions; suppressions != nil {
		summary.SuppressionCount =
			len(suppressions.PreJudgeStrips) +
				len(suppressions.FindingSupps) +
				len(suppressions.ToolSuppressions)
	}
	if tools := rp.SensitiveTools; tools != nil {
		summary.SensitiveToolCount = len(tools.Tools)
	}
	summary.StaleRuleCount, summary.AlertOnlyRuleCount = rp.ruleGaps()
	return summary
}

// String returns a concise, value-safe summary of what was loaded.
func (rp *RulePack) String() string {
	if rp == nil {
		return "RulePack{nil}"
	}
	summary := rp.counts()
	return fmt.Sprintf("RulePack{judges=%d, suppressions=%d, sensitive_tools=%d, rule_files=%d, rules=%d}",
		summary.JudgeCount,
		summary.SuppressionCount,
		summary.SensitiveToolCount,
		summary.RuleFileCount,
		summary.RuleCount,
	)
}

// semanticRuleStaticCostLimit mirrors the semantic compiler's per-rule
// worst-case cost bound (internal/guardrail/semantic limits.go,
// maxRuleStaticCost), which it does not export. It is only quoted in the
// refusal; the compiler enforces its own value, and a test keeps the two
// equal.
const semanticRuleStaticCostLimit uint64 = 6_000_000

// semanticCompileReason explains a refused semantic expression without
// echoing it. The cost refusals name the limit and how to get under it; the
// other codes say what kind of problem it is. An author used to see only
// "rule 0 expression is invalid" (GAP-1898). label names the rule by id and
// entry (ruleFieldLabel).
func semanticCompileReason(label string, code semantic.CompileCode) string {
	switch code {
	case semantic.CompileStaticCost:
		return fmt.Sprintf("%s expression's estimated worst-case evaluation cost is above the per-rule limit of %d "+
			"(lists and strings are costed at their maximum sizes); an exists() or all() nested inside "+
			"another multiplies the cost, so test one list, prefer ==, in or startsWith over contains or matches inside "+
			"a nested macro, or split the check into separate rules", label, semanticRuleStaticCostLimit)
	case semantic.CompileStaticCostUnbounded:
		return fmt.Sprintf("%s expression has no bounded worst-case evaluation cost (it uses a value whose size "+
			"cannot be bounded); test the rule-pack fields directly", label)
	}
	if why, ok := semanticCompileProblems[code]; ok {
		return fmt.Sprintf("%s expression is invalid: %s", label, why)
	}
	return fmt.Sprintf("%s expression is invalid", label)
}

// semanticCompileProblems describes each refused-expression code in words.
var semanticCompileProblems = map[semantic.CompileCode]string{
	semantic.CompileExpressionEncoding: "it is not valid UTF-8",
	semantic.CompileExpressionSize:     "it is too long",
	semantic.CompileSyntax:             "it has a syntax error",
	semantic.CompileASTNodes:           "it has too many terms; split it into separate rules",
	semantic.CompileASTDepth:           "it is nested too deeply; split it into separate rules",
	semantic.CompileType: "it does not type-check: it names something that is not a rule-pack field or function, " +
		"or compares values of different types (quote string literals, for example \"rm\")",
	semantic.CompileResultType:         "it must evaluate to true or false",
	semantic.CompileSurface:            "it uses a field or function that rule-pack expressions don't allow",
	semantic.CompileEnumDomain:         "it compares a field with a value that field never has",
	semantic.CompileComprehensionDepth: "it nests exists() and all() too deeply; flatten the check or split it into separate rules",
	semantic.CompileRegexForm:          "call matches() on a string with one pattern argument",
	semantic.CompileRegexDynamic:       "the matches() pattern must be a string literal",
	semantic.CompileRegexSize:          "the matches() pattern is too long",
	semantic.CompileRegexSyntax:        "the matches() pattern is not a valid RE2 regular expression",
}
