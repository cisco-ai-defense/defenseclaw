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

// Package aicatalog holds the embedded AI signature catalog and its pure
// parsing/validation logic with zero external dependencies, so lightweight
// binaries such as defenseclaw-sensor-helper do not link SQLite or OTel.
package aicatalog

import (
	"embed"
	"encoding/json"
	"fmt"
	"strings"
)

//go:embed ai_signatures.json
var aiSignatureFS embed.FS

const aiSignatureCatalogVersion = 1

const (
	SignalSupportedConnector = "supported_connector"
	SignalAICLI              = "ai_cli"
	SignalActiveProcess      = "active_process"
	SignalEditorExtension    = "editor_extension"
	SignalMCPServer          = "mcp_server"
	SignalSkill              = "skill"
	SignalRule               = "rule"
	SignalPlugin             = "plugin"
	SignalPackageDependency  = "package_dependency"
	SignalEnvVarName         = "env_var_name"
	SignalShellHistoryMatch  = "shell_history_match"
	SignalProviderDomain     = "provider_domain"
	SignalWorkspaceArtifact  = "workspace_artifact"
	SignalDesktopApp         = "desktop_app"
	SignalLocalAIEndpoint    = "local_ai_endpoint"
	SignalLocalModel         = "local_model"
)

// AllowedSignalCategories lists every valid AI signal category.
var AllowedSignalCategories = map[string]bool{
	SignalSupportedConnector: true,
	SignalAICLI:              true,
	SignalActiveProcess:      true,
	SignalEditorExtension:    true,
	SignalMCPServer:          true,
	SignalSkill:              true,
	SignalRule:               true,
	SignalPlugin:             true,
	SignalPackageDependency:  true,
	SignalEnvVarName:         true,
	SignalShellHistoryMatch:  true,
	SignalProviderDomain:     true,
	SignalWorkspaceArtifact:  true,
	SignalDesktopApp:         true,
	SignalLocalAIEndpoint:    true,
	SignalLocalModel:         true,
}

// AISignatureComponent declares a high-fidelity sub-identity that the
// `package_manifest` detector can resolve a matched package name to.
type AISignatureComponent struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Framework string `json:"framework,omitempty"`
	Vendor    string `json:"vendor,omitempty"`
}

// AISignature describes one known AI surface or provider family.
type AISignature struct {
	ID                 string                 `json:"id"`
	Name               string                 `json:"name"`
	Vendor             string                 `json:"vendor"`
	Category           string                 `json:"category"`
	Confidence         float64                `json:"confidence,omitempty"`
	CuratorConfidence  float64                `json:"curator_confidence,omitempty"`
	Specificity        float64                `json:"specificity,omitempty"`
	SupportedConnector string                 `json:"supported_connector,omitempty"`
	BinaryNames        []string               `json:"binary_names,omitempty"`
	ProcessNames       []string               `json:"process_names,omitempty"`
	ApplicationNames   []string               `json:"application_names,omitempty"`
	ConfigPaths        []string               `json:"config_paths,omitempty"`
	ExtensionIDs       []string               `json:"extension_ids,omitempty"`
	JetBrainsPluginIDs []string               `json:"jetbrains_plugin_ids,omitempty"`
	ZedExtensionIDs    []string               `json:"zed_extension_ids,omitempty"`
	VimPlugins         []string               `json:"vim_plugins,omitempty"`
	MCPPaths           []string               `json:"mcp_paths,omitempty"`
	SkillPaths         []string               `json:"skill_paths,omitempty"`
	RulePaths          []string               `json:"rule_paths,omitempty"`
	PluginPaths        []string               `json:"plugin_paths,omitempty"`
	PackageNames       []string               `json:"package_names,omitempty"`
	EnvVarNames        []string               `json:"env_var_names,omitempty"`
	DomainPatterns     []string               `json:"domain_patterns,omitempty"`
	HistoryPatterns    []string               `json:"history_patterns,omitempty"`
	LocalEndpoints     []string               `json:"local_endpoints,omitempty"`
	Components         []AISignatureComponent `json:"components,omitempty"`
}

type aiSignatureCatalog struct {
	Version    int           `json:"version"`
	ID         string        `json:"id,omitempty"`
	Name       string        `json:"name,omitempty"`
	Signatures []AISignature `json:"signatures"`
}

var promotedAgentKinds = map[string]string{
	"aider":          "aider",
	"continue":       "continue",
	"cline":          "cline",
	"claude-desktop": "claudedesktop",
}

// AgentKindForSignature returns the connector slug that identifies this
// signature's owning agent, or "" if it is not associated with a first-class
// agent.
func AgentKindForSignature(sig AISignature) string {
	if sig.SupportedConnector != "" {
		return sig.SupportedConnector
	}
	return promotedAgentKinds[sig.ID]
}

// LoadAISignatures returns the embedded catalog after basic validation.
func LoadAISignatures() ([]AISignature, error) {
	raw, err := aiSignatureFS.ReadFile("ai_signatures.json")
	if err != nil {
		return nil, fmt.Errorf("ai signature catalog: read embedded catalog: %w", err)
	}
	return ParseAISignatureCatalog("builtin", raw)
}

// ParseAISignatureCatalog decodes, normalizes, and validates a JSON signature
// catalog document.
func ParseAISignatureCatalog(source string, raw []byte) ([]AISignature, error) {
	var cat aiSignatureCatalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		return nil, fmt.Errorf("ai signature catalog: parse %s: %w", source, err)
	}
	if cat.Version != aiSignatureCatalogVersion {
		return nil, fmt.Errorf("ai signature catalog: %s: unsupported version %d", source, cat.Version)
	}
	seen := map[string]bool{}
	if len(cat.Signatures) == 0 {
		return nil, fmt.Errorf("ai signature catalog: %s: signatures must not be empty", source)
	}
	for i := range cat.Signatures {
		NormalizeAISignature(&cat.Signatures[i])
		if err := ValidateAISignature(cat.Signatures[i]); err != nil {
			return nil, err
		}
		if seen[cat.Signatures[i].ID] {
			return nil, fmt.Errorf("ai signature catalog: %s: duplicate id %q", source, cat.Signatures[i].ID)
		}
		seen[cat.Signatures[i].ID] = true
	}
	return cat.Signatures, nil
}

// NormalizeAISignature canonicalizes identifier/category fields and clamps
// confidence/specificity bounds.
func NormalizeAISignature(sig *AISignature) {
	sig.ID = NormalizeAIID(sig.ID)
	sig.Category = NormalizeAICategory(sig.Category)
	sig.SupportedConnector = NormalizeAIID(sig.SupportedConnector)
	sig.Name = strings.TrimSpace(sig.Name)
	sig.Vendor = strings.TrimSpace(sig.Vendor)
	if sig.Confidence <= 0 {
		sig.Confidence = 0.5
	}
	if sig.Confidence > 1 {
		sig.Confidence = 1
	}
	if sig.CuratorConfidence <= 0 {
		sig.CuratorConfidence = sig.Confidence
	}
	if sig.CuratorConfidence > 1 {
		sig.CuratorConfidence = 1
	}
	if sig.Specificity <= 0 {
		sig.Specificity = 0.7
	}
	if sig.Specificity > 1 {
		sig.Specificity = 1
	}
}

// ValidateAISignature enforces schema and size invariants on one signature.
func ValidateAISignature(sig AISignature) error {
	if sig.ID == "" {
		return fmt.Errorf("ai signature catalog: id is required")
	}
	if len(sig.ID) > 96 {
		return fmt.Errorf("ai signature catalog: %s: id is too long", sig.ID)
	}
	if sig.Name == "" {
		return fmt.Errorf("ai signature catalog: %s: name is required", sig.ID)
	}
	if sig.Vendor == "" {
		return fmt.Errorf("ai signature catalog: %s: vendor is required", sig.ID)
	}
	if sig.Category == "" {
		return fmt.Errorf("ai signature catalog: %s: category is required", sig.ID)
	}
	if !AllowedSignalCategories[sig.Category] {
		return fmt.Errorf("ai signature catalog: %s: unsupported category %q", sig.ID, sig.Category)
	}
	for field, values := range map[string][]string{
		"binary_names":         sig.BinaryNames,
		"process_names":        sig.ProcessNames,
		"application_names":    sig.ApplicationNames,
		"config_paths":         sig.ConfigPaths,
		"extension_ids":        sig.ExtensionIDs,
		"jetbrains_plugin_ids": sig.JetBrainsPluginIDs,
		"zed_extension_ids":    sig.ZedExtensionIDs,
		"vim_plugins":          sig.VimPlugins,
		"mcp_paths":            sig.MCPPaths,
		"skill_paths":          sig.SkillPaths,
		"rule_paths":           sig.RulePaths,
		"plugin_paths":         sig.PluginPaths,
		"package_names":        sig.PackageNames,
		"env_var_names":        sig.EnvVarNames,
		"domain_patterns":      sig.DomainPatterns,
		"history_patterns":     sig.HistoryPatterns,
		"local_endpoints":      sig.LocalEndpoints,
	} {
		if err := validateSignatureValues(sig.ID, field, values); err != nil {
			return err
		}
	}
	if len(sig.Components) > 1024 {
		return fmt.Errorf("ai signature catalog: %s: components has too many entries", sig.ID)
	}
	for i, comp := range sig.Components {
		if strings.TrimSpace(comp.Ecosystem) == "" {
			return fmt.Errorf("ai signature catalog: %s: components[%d].ecosystem is required", sig.ID, i)
		}
		if strings.TrimSpace(comp.Name) == "" {
			return fmt.Errorf("ai signature catalog: %s: components[%d].name is required", sig.ID, i)
		}
		if len(comp.Ecosystem) > 64 || len(comp.Name) > 256 ||
			len(comp.Framework) > 256 || len(comp.Vendor) > 128 {
			return fmt.Errorf("ai signature catalog: %s: components[%d] field too long", sig.ID, i)
		}
		for _, value := range []string{comp.Ecosystem, comp.Name, comp.Framework, comp.Vendor} {
			if strings.ContainsRune(value, '\x00') {
				return fmt.Errorf("ai signature catalog: %s: components[%d] entry contains NUL", sig.ID, i)
			}
		}
	}
	return nil
}

// ResolveComponent finds the most specific component declared for a signature
// that matches value (typically a lower-case package name).
func (sig AISignature) ResolveComponent(value, ecosystem string) *AISignatureComponent {
	if len(sig.Components) == 0 {
		return nil
	}
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return nil
	}
	ecosystem = strings.ToLower(strings.TrimSpace(ecosystem))
	if ecosystem == "" && len(value) <= 3 {
		return nil
	}
	var best *AISignatureComponent
	for i := range sig.Components {
		c := &sig.Components[i]
		if c == nil {
			continue
		}
		if ecosystem != "" && strings.ToLower(c.Ecosystem) != ecosystem {
			continue
		}
		if strings.ToLower(c.Name) != value {
			continue
		}
		if best == nil || len(c.Name) > len(best.Name) {
			best = c
		}
	}
	if best != nil {
		return best
	}
	if ecosystem != "" {
		return nil
	}
	for i := range sig.Components {
		c := &sig.Components[i]
		if c == nil || strings.ToLower(c.Name) != value {
			continue
		}
		if best == nil || len(c.Name) > len(best.Name) {
			best = c
		}
	}
	return best
}

func validateSignatureValues(id, field string, values []string) error {
	if len(values) > 256 {
		return fmt.Errorf("ai signature catalog: %s: %s has too many entries", id, field)
	}
	for _, value := range values {
		if len(value) > 1024 {
			return fmt.Errorf("ai signature catalog: %s: %s entry is too long", id, field)
		}
		if strings.ContainsRune(value, '\x00') {
			return fmt.Errorf("ai signature catalog: %s: %s entry contains NUL", id, field)
		}
	}
	return nil
}

// NormalizeAIID normalizes a signature or connector identifier.
func NormalizeAIID(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	var b strings.Builder
	lastDash := false
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// NormalizeAICategory normalizes an AI signal category name.
func NormalizeAICategory(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	var b strings.Builder
	lastUnderscore := false
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
			lastUnderscore = false
			continue
		}
		if !lastUnderscore {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	return strings.Trim(b.String(), "_")
}
