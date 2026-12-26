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

// Package rulepackcheck implements the lightweight, fail-closed custom rule
// pack validator used by defenseclaw-hook (GAP-0603) without linking
// internal/guardrail, cel-go, antlr4, protobuf, or internal/scanner.
package rulepackcheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"gopkg.in/yaml.v3"
)

// PackManifestFile is the manifest filename of a rule pack directory.
const PackManifestFile = "defenseclaw-pack.json"

// steeringFile is guardrail.SteeringFile.
const steeringFile = "steering.yaml"

// SecretAssignmentRuleID is the rule that reads a key vocabulary.
const SecretAssignmentRuleID = "SEC-SECRET-ASSIGN"

const (
	maxRulePackFiles            = 64
	maxRulePackInventoryEntries = 4096
	maxRulePackFileBytes        = 1 << 20 // 1 MiB
	maxRulePackAggregateBytes   = 4 << 20 // 4 MiB
	maxRulePackRules            = 4096
	maxRulesPerFile             = 2048
	maxJudgeCategories          = 256
	maxSuppressions             = 4096
	maxSensitiveTools           = 2048
	maxLocalPatterns            = 4096
	maxRegexBytes               = 2048
	maxRuleKeyWords             = 512
)

var (
	knownJudgeNames     = []string{"exfil", "injection", "pii", "tool-injection"}
	errRulePackFileType = errors.New("rule-pack component is not a regular file")
)

// defaultJudgeFindingIDs lists the finding IDs of the built-in embedded judge
// components so an overlay overriding a subset of judge files still catches
// duplicate finding_id collisions against omitted embedded judges.
var defaultJudgeFindingIDs = map[string][]string{
	"exfil": {
		"JUDGE-EXFIL-FILE",
		"JUDGE-EXFIL-CHANNEL",
	},
	"injection": {
		"JUDGE-INJ-INSTRUCT",
		"JUDGE-INJ-CONTEXT",
		"JUDGE-INJ-OBFUSC",
		"JUDGE-INJ-SEMANTIC",
		"JUDGE-INJ-TOKEN",
	},
	"pii": {
		"JUDGE-PII-EMAIL",
		"JUDGE-PII-IP",
		"JUDGE-PII-PHONE",
		"JUDGE-PII-DL",
		"JUDGE-PII-PASSPORT",
		"JUDGE-PII-SSN",
		"JUDGE-PII-USER",
		"JUDGE-PII-PASS",
	},
	"tool-injection": {
		"JUDGE-TOOL-INJ-INSTRUCT",
		"JUDGE-TOOL-INJ-CONTEXT",
		"JUDGE-TOOL-INJ-OBFUSC",
		"JUDGE-TOOL-SENSITIVE-READ",
		"JUDGE-TOOL-SECURITY-CONTROL",
		"JUDGE-TOOL-REMOTE-EXEC",
		"JUDGE-TOOL-INJ-EXFIL",
		"JUDGE-TOOL-INJ-DESTRUCT",
	},
}

// DefaultJudgeFindingIDs returns a copy of the built-in embedded judge finding
// IDs so internal/guardrail tests can assert parity with defaults/judge/*.yaml.
func DefaultJudgeFindingIDs() map[string][]string {
	out := make(map[string][]string, len(defaultJudgeFindingIDs))
	for k, v := range defaultJudgeFindingIDs {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// RulePackError is the safe, machine-readable error returned by the validator.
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

type localPatterns struct {
	Version          int      `yaml:"version"`
	Injection        []string `yaml:"injection,omitempty"`
	InjectionRegexes []string `yaml:"injection_regexes,omitempty"`
	PIIRequests      []string `yaml:"pii_requests,omitempty"`
	PIIDataRegexes   []string `yaml:"pii_data_regexes,omitempty"`
	Secrets          []string `yaml:"secrets,omitempty"`
	Exfiltration     []string `yaml:"exfiltration,omitempty"`
}

type suppressionsConfig struct {
	Version          int                  `yaml:"version"`
	PreJudgeStrips   []preJudgeStrip      `yaml:"pre_judge_strips"`
	FindingSupps     []findingSuppression `yaml:"finding_suppressions"`
	ToolSuppressions []toolSuppression    `yaml:"tool_suppressions"`

	decoded                bool `yaml:"-"`
	preJudgeStripsSet      bool `yaml:"-"`
	findingSuppressionsSet bool `yaml:"-"`
	toolSuppressionsSet    bool `yaml:"-"`
}

type preJudgeStrip struct {
	ID        string   `yaml:"id"`
	Pattern   string   `yaml:"pattern"`
	Context   string   `yaml:"context"`
	AppliesTo []string `yaml:"applies_to"`
}

type findingSuppression struct {
	ID             string `yaml:"id"`
	FindingPattern string `yaml:"finding_pattern"`
	EntityPattern  string `yaml:"entity_pattern"`
	Condition      string `yaml:"condition,omitempty"`
	Reason         string `yaml:"reason"`
}

type toolSuppression struct {
	ToolPattern      string   `yaml:"tool_pattern"`
	SuppressFindings []string `yaml:"suppress_findings"`
	Reason           string   `yaml:"reason"`
}

type judgeYAML struct {
	Version                  int                      `yaml:"version"`
	Name                     string                   `yaml:"name"`
	Enabled                  bool                     `yaml:"enabled"`
	SystemPrompt             string                   `yaml:"system_prompt"`
	AdjudicationPrompt       string                   `yaml:"adjudication_prompt,omitempty"`
	Categories               map[string]judgeCategory `yaml:"categories"`
	MinCategoriesForHigh     int                      `yaml:"min_categories_for_high,omitempty"`
	SingleCategoryMaxSev     string                   `yaml:"single_category_max_severity,omitempty"`
	MinCategoriesForCritical int                      `yaml:"min_categories_for_critical,omitempty"`

	decoded    bool `yaml:"-"`
	enabledSet bool `yaml:"-"`
}

type judgeCategory struct {
	FindingID          string `yaml:"finding_id"`
	Severity           string `yaml:"severity,omitempty"`
	SeverityDefault    string `yaml:"severity_default,omitempty"`
	SeverityPrompt     string `yaml:"severity_prompt,omitempty"`
	SeverityCompletion string `yaml:"severity_completion,omitempty"`
	Enabled            bool   `yaml:"enabled,omitempty"`
}

type rulesFileYAML struct {
	Version    int           `yaml:"version"`
	Category   string        `yaml:"category"`
	Rules      []ruleDefYAML `yaml:"rules"`
	sourcePath string        `yaml:"-"`
}

type ruleDefYAML struct {
	ID              string        `yaml:"id"`
	Enabled         *bool         `yaml:"enabled,omitempty"`
	Pattern         string        `yaml:"pattern"`
	Expression      string        `yaml:"expression,omitempty"`
	ToolCallOnly    bool          `yaml:"tool_call_only,omitempty"`
	MigratedLiteral bool          `yaml:"migrated_literal,omitempty"`
	Title           string        `yaml:"title"`
	Severity        string        `yaml:"severity"`
	Confidence      float64       `yaml:"confidence"`
	Tags            []string      `yaml:"tags"`
	Keys            *ruleKeysYAML `yaml:"keys,omitempty"`

	decoded       bool `yaml:"-"`
	confidenceSet bool `yaml:"-"`
	expressionSet bool `yaml:"-"`
}

type ruleKeysYAML struct {
	Words    []string `yaml:"words,omitempty"`
	Prefixes []string `yaml:"prefixes,omitempty"`
	Suffixes []string `yaml:"suffixes,omitempty"`
}

type sensitiveToolsConfig struct {
	Version int             `yaml:"version"`
	Tools   []sensitiveTool `yaml:"tools"`
}

type sensitiveTool struct {
	Name             string `yaml:"name"`
	ResultInspection bool   `yaml:"result_inspection"`
	JudgeResult      bool   `yaml:"judge_result"`
	MinEntitiesAlert int    `yaml:"min_entities_for_alert,omitempty"`

	decoded             bool `yaml:"-"`
	resultInspectionSet bool `yaml:"-"`
	judgeResultSet      bool `yaml:"-"`
}

type diskRulePackFile struct {
	relPath string
	full    string
	size    int64
}

type rulePackInventory struct {
	files     map[string]diskRulePackFile
	ruleFiles []string
	totalSize int64
	manifest  *diskRulePackFile
}

// ValidateCustomRulePack validates a guardrail.custom_packs directory and
// returns its FilesDigest ("sha256:...") and manifest/tiers posture. It matches
// internal/guardrail.validateCustomRulePack without linking cel-go/protobuf.
func ValidateCustomRulePack(dir string) (digest, posture string, err error) {
	rawDigest, p, err := validatePack(dir)
	if err != nil {
		return "", "", err
	}
	return "sha256:" + rawDigest, p, nil
}

// RulePackDigest returns the hex FilesDigest of the valid rule pack in dir.
func RulePackDigest(dir string) (string, error) {
	rawDigest, _, err := validatePack(dir)
	if err != nil {
		return "", err
	}
	return rawDigest, nil
}

func validatePack(dir string) (rawDigest, posture string, err error) {
	if dir == "" {
		return filesDigest(nil), "", nil
	}
	inventory, err := inspectRulePackDirectory(dir)
	if err != nil {
		return "", "", err
	}
	if len(inventory.files) == 0 {
		return "", "", rulePackErr(".", "inventory_empty", "directory contains no recognized rule-pack component")
	}

	var bytesRead int64
	fileSums := make(map[string]string, len(inventory.files)+1)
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

	var suppressions *suppressionsConfig
	if _, ok := inventory.files["suppressions.yaml"]; ok {
		var cfg suppressionsConfig
		if err := decode("suppressions.yaml", &cfg); err != nil {
			return "", "", err
		}
		suppressions = &cfg
	}

	var tiers *decide.Column
	if _, ok := inventory.files[decide.TiersFile]; ok {
		var raw decide.ColumnYAML
		if err := decode(decide.TiersFile, &raw); err != nil {
			return "", "", err
		}
		col, err := raw.Column()
		if err != nil {
			return "", "", rulePackErr(decide.TiersFile, "invalid_tiers", err.Error())
		}
		tiers = col
	}

	var sensitiveTools *sensitiveToolsConfig
	if _, ok := inventory.files["sensitive-tools.yaml"]; ok {
		var cfg sensitiveToolsConfig
		if err := decode("sensitive-tools.yaml", &cfg); err != nil {
			return "", "", err
		}
		sensitiveTools = &cfg
	}

	// The gateway keeps a pack whose steering.yaml it cannot use and reports
	// that on /health (guardrail.decodeSteeringFile), so only the bytes count.
	if _, ok := inventory.files[steeringFile]; ok {
		if _, err := read(steeringFile); err != nil {
			return "", "", err
		}
	}

	judges := make(map[string]*judgeYAML, len(knownJudgeNames))
	for _, name := range knownJudgeNames {
		rel := path.Join("judge", name+".yaml")
		if _, ok := inventory.files[rel]; !ok {
			continue
		}
		var cfg judgeYAML
		if err := decode(rel, &cfg); err != nil {
			return "", "", err
		}
		judges[name] = &cfg
	}

	var localPats *localPatterns
	if _, ok := inventory.files["rules/local-patterns.yaml"]; ok {
		var cfg localPatterns
		if err := decode("rules/local-patterns.yaml", &cfg); err != nil {
			return "", "", err
		}
		localPats = &cfg
	}

	sort.Strings(inventory.ruleFiles)
	ruleFiles := make([]*rulesFileYAML, 0, len(inventory.ruleFiles))
	for _, rel := range inventory.ruleFiles {
		var cfg rulesFileYAML
		if err := decode(rel, &cfg); err != nil {
			return "", "", err
		}
		full := inventory.files[rel].full
		if absolute, absErr := filepath.Abs(full); absErr == nil {
			full = absolute
		}
		cfg.sourcePath = full
		ruleFiles = append(ruleFiles, &cfg)
	}

	if err := validateJudges(judges); err != nil {
		return "", "", err
	}
	if err := validateRuleFiles(ruleFiles); err != nil {
		return "", "", err
	}
	if err := validateLocalPatterns(localPats); err != nil {
		return "", "", err
	}
	if suppressions != nil {
		if err := validateSuppressions(suppressions); err != nil {
			return "", "", err
		}
	}
	if sensitiveTools != nil {
		if err := validateSensitiveTools(sensitiveTools); err != nil {
			return "", "", err
		}
	}

	var manifestPosture string
	if manifest := inventory.manifest; manifest != nil {
		data, err := readRulePackFile(*manifest)
		if err != nil {
			return "", "", err
		}
		var parsed struct {
			Posture string `json:"posture"`
		}
		if err := json.Unmarshal(data, &parsed); err != nil {
			return "", "", rulePackErr(PackManifestFile, "invalid_manifest", "manifest must be valid JSON with a known posture")
		}
		switch p := strings.ToLower(strings.TrimSpace(parsed.Posture)); p {
		case "default", "strict", "permissive":
			manifestPosture = p
		default:
			return "", "", rulePackErr(PackManifestFile, "invalid_manifest", "manifest must name default, strict or permissive posture")
		}
		sum := sha256.Sum256(data)
		fileSums[PackManifestFile] = hex.EncodeToString(sum[:])
	}

	posture = manifestPosture
	if posture == "" && tiers != nil {
		posture = tiers.Tier.String()
	}
	return filesDigest(fileSums), posture, nil
}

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

func isPackManifestName(rel string) bool {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(rel, PackManifestFile)
	}
	return rel == PackManifestFile
}

func isRecognizedRulePackYAML(rel string) bool {
	if path.Ext(rel) != ".yaml" {
		return false
	}
	switch rel {
	case "suppressions.yaml", "sensitive-tools.yaml", "rules/local-patterns.yaml", decide.TiersFile, steeringFile:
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
	case *suppressionsConfig:
		typed.decoded = true
		typed.preJudgeStripsSet = yamlMappingHas(root, "pre_judge_strips")
		typed.findingSuppressionsSet = yamlMappingHas(root, "finding_suppressions")
		typed.toolSuppressionsSet = yamlMappingHas(root, "tool_suppressions")
	case *judgeYAML:
		typed.decoded = true
		typed.enabledSet = yamlMappingHas(root, "enabled")
	case *rulesFileYAML:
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
	case *sensitiveToolsConfig:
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
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') &&
				(r < '0' || r > '9') && r != '.' && r != '-' && r != '_' {
				return "."
			}
		}
	}
	return rel
}

func rulePackErr(rel, code, reason string) *RulePackError {
	return &RulePackError{Path: safeInventoryPath(rel), Code: code, Reason: reason}
}
