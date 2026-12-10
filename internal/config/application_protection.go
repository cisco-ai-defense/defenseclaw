// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"runtime"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/managed"
)

const (
	DefaultApplicationProtectionMinConfidence = 0.80
	DefaultApplicationProtectionGoneAfterMin  = 60
)

// ApplicationProtectionConfig controls automatic hook-native connector
// activation from AI-discovery supported_connector signals. It is an overlay
// on top of the existing manual setup / guardrail / asset-policy control
// plane: manual guardrail.connectors entries remain authoritative, while
// discovered connectors may inherit global policy or opt into a per-connector
// application_protection override.
type ApplicationProtectionConfig struct {
	Enabled           bool                                            `mapstructure:"enabled"            yaml:"enabled"`
	MinConfidence     float64                                         `mapstructure:"min_confidence"     yaml:"min_confidence"`
	RemoveWhenGone    bool                                            `mapstructure:"remove_when_gone"   yaml:"remove_when_gone"`
	GoneAfterMin      int                                             `mapstructure:"gone_after_min"     yaml:"gone_after_min"`
	IncludeConnectors []string                                        `mapstructure:"include_connectors" yaml:"include_connectors,omitempty"`
	ExcludeConnectors []string                                        `mapstructure:"exclude_connectors" yaml:"exclude_connectors,omitempty"`
	Guardrail         PerConnectorGuardrailConfig                     `mapstructure:"guardrail"          yaml:"guardrail,omitempty"`
	AssetPolicy       ApplicationProtectionAssetPolicyConfig          `mapstructure:"asset_policy"       yaml:"asset_policy,omitempty"`
	Connectors        map[string]ApplicationProtectionConnectorConfig `mapstructure:"connectors"         yaml:"connectors,omitempty"`
}

// ApplicationProtectionConnectorConfig is the per-connector automatic
// protection overlay. Empty fields inherit from the global application
// protection block and the existing guardrail / asset_policy blocks.
type ApplicationProtectionConnectorConfig struct {
	Enabled       *bool                                  `mapstructure:"enabled"        yaml:"enabled,omitempty"`
	MinConfidence *float64                               `mapstructure:"min_confidence" yaml:"min_confidence,omitempty"`
	Guardrail     PerConnectorGuardrailConfig            `mapstructure:"guardrail"      yaml:"guardrail,omitempty"`
	AssetPolicy   ApplicationProtectionAssetPolicyConfig `mapstructure:"asset_policy"  yaml:"asset_policy,omitempty"`
}

// ApplicationProtectionAssetPolicyConfig intentionally carries only the mode
// override requested for automatic protection. Full asset allow/deny/registry
// policy remains owned by asset_policy.
type ApplicationProtectionAssetPolicyConfig struct {
	Mode string `mapstructure:"mode" yaml:"mode,omitempty"`
}

// DefaultApplicationProtectionConfig returns the fresh-install defaults used
// by both DefaultConfig() and viper defaults.
func DefaultApplicationProtectionConfig() ApplicationProtectionConfig {
	return ApplicationProtectionConfig{
		// Automatic connector activation mutates third-party agent config. Keep
		// it opt-in so upgrading an unmanaged/OSS install does not start writing
		// hooks merely because AI discovery recognized a local agent.
		Enabled:        false,
		MinConfidence:  DefaultApplicationProtectionMinConfidence,
		RemoveWhenGone: false,
		GoneAfterMin:   DefaultApplicationProtectionGoneAfterMin,
		Guardrail: PerConnectorGuardrailConfig{
			Mode: "observe",
		},
		AssetPolicy: ApplicationProtectionAssetPolicyConfig{
			Mode: AssetPolicyModeObserve,
		},
	}
}

func (a *ApplicationProtectionConfig) connectorOverride(connector string) (ApplicationProtectionConnectorConfig, bool) {
	if a == nil || connector == "" || len(a.Connectors) == 0 {
		return ApplicationProtectionConnectorConfig{}, false
	}
	if pc, ok := a.Connectors[connector]; ok {
		return pc, true
	}
	want := normalizeConnectorKey(connector)
	if want == "" {
		return ApplicationProtectionConnectorConfig{}, false
	}
	for name, pc := range a.Connectors {
		if normalizeConnectorKey(name) == want {
			return pc, true
		}
	}
	return ApplicationProtectionConnectorConfig{}, false
}

// EffectiveMinConfidence resolves the confidence threshold for a connector.
func (a *ApplicationProtectionConfig) EffectiveMinConfidence(connector string) float64 {
	if a == nil {
		return DefaultApplicationProtectionMinConfidence
	}
	if pc, ok := a.connectorOverride(connector); ok && pc.MinConfidence != nil {
		return *pc.MinConfidence
	}
	if a.MinConfidence >= 0 {
		return a.MinConfidence
	}
	return DefaultApplicationProtectionMinConfidence
}

// EffectiveEnabled resolves the per-connector automatic-protection switch.
func (a *ApplicationProtectionConfig) EffectiveEnabled(connector string) bool {
	if a == nil || !a.Enabled {
		return false
	}
	if pc, ok := a.connectorOverride(connector); ok && pc.Enabled != nil {
		return *pc.Enabled
	}
	return true
}

// AllowsConnector applies include/exclude filters. Exclude wins over include;
// an empty include list means "all supported hook-native connectors".
func (a *ApplicationProtectionConfig) AllowsConnector(connector string) bool {
	name := normalizeConnectorKey(connector)
	if name == "" {
		return false
	}
	for _, raw := range a.ExcludeConnectors {
		if normalizeConnectorKey(raw) == name {
			return false
		}
	}
	if len(a.IncludeConnectors) == 0 {
		return true
	}
	for _, raw := range a.IncludeConnectors {
		if normalizeConnectorKey(raw) == name {
			return true
		}
	}
	return false
}

// Validate checks automatic-protection value invariants. It deliberately does
// not validate connector identity against the runtime registry; unknown
// connector names are surfaced by the gateway controller with a skipped reason.
func (a *ApplicationProtectionConfig) Validate() error {
	if a == nil {
		return nil
	}
	if err := validateConfidence("application_protection.min_confidence", a.MinConfidence); err != nil {
		return err
	}
	if a.GoneAfterMin < 0 {
		return fmt.Errorf("application_protection.gone_after_min must be >= 0")
	}
	if err := validateConnectorList("application_protection.include_connectors", a.IncludeConnectors); err != nil {
		return err
	}
	if err := validateConnectorList("application_protection.exclude_connectors", a.ExcludeConnectors); err != nil {
		return err
	}
	if err := validateGuardrailMode(a.Guardrail.Mode); err != nil {
		return fmt.Errorf("application_protection.guardrail: %w", err)
	}
	if err := validateGuardrailHookFailMode(a.Guardrail.HookFailMode); err != nil {
		return fmt.Errorf("application_protection.guardrail: %w", err)
	}
	if a.Guardrail.HILT != nil {
		if err := validateGuardrailMinSeverity(a.Guardrail.HILT.MinSeverity); err != nil {
			return fmt.Errorf("application_protection.guardrail: %w", err)
		}
	}
	if err := rejectGuardrailLevelOverlay(a.Guardrail); err != nil {
		return fmt.Errorf("application_protection.guardrail: %w", err)
	}
	if err := validateAssetPolicyMode(a.AssetPolicy.Mode); err != nil {
		return fmt.Errorf("application_protection.asset_policy: %w", err)
	}

	names := make([]string, 0, len(a.Connectors))
	for name := range a.Connectors {
		names = append(names, name)
	}
	sort.Strings(names)
	seen := make(map[string]string, len(names))
	for _, name := range names {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("application_protection.connectors: empty connector name is not allowed")
		}
		norm := normalizeConnectorKey(name)
		if prev, dup := seen[norm]; dup {
			return fmt.Errorf("application_protection.connectors: %q and %q refer to the same connector %q; keep only one", prev, name, norm)
		}
		seen[norm] = name
	}
	for _, name := range names {
		pc := a.Connectors[name]
		if pc.MinConfidence != nil {
			if err := validateConfidence(fmt.Sprintf("application_protection.connectors[%q].min_confidence", name), *pc.MinConfidence); err != nil {
				return err
			}
		}
		if err := validateGuardrailMode(pc.Guardrail.Mode); err != nil {
			return fmt.Errorf("application_protection.connectors[%q].guardrail: %w", name, err)
		}
		if err := validateGuardrailHookFailMode(pc.Guardrail.HookFailMode); err != nil {
			return fmt.Errorf("application_protection.connectors[%q].guardrail: %w", name, err)
		}
		if pc.Guardrail.HILT != nil {
			if err := validateGuardrailMinSeverity(pc.Guardrail.HILT.MinSeverity); err != nil {
				return fmt.Errorf("application_protection.connectors[%q].guardrail: %w", name, err)
			}
		}
		if err := rejectGuardrailLevelOverlay(pc.Guardrail); err != nil {
			return fmt.Errorf("application_protection.connectors[%q].guardrail: %w", name, err)
		}
		if err := validateAssetPolicyMode(pc.AssetPolicy.Mode); err != nil {
			return fmt.Errorf("application_protection.connectors[%q].asset_policy: %w", name, err)
		}
	}
	return nil
}

// rejectGuardrailLevelOverlay refuses block_at / alert_at in an
// application_protection guardrail overlay. The overlay shares
// PerConnectorGuardrailConfig with guardrail.connectors, but the gateway
// reads tool-call levels only from guardrail.block_at / alert_at and
// guardrail.connectors, so accepting them here would silently do nothing.
func rejectGuardrailLevelOverlay(pc PerConnectorGuardrailConfig) error {
	for _, field := range []struct{ key, value string }{
		{"block_at", pc.BlockAt},
		{"alert_at", pc.AlertAt},
	} {
		if strings.TrimSpace(field.value) != "" {
			return fmt.Errorf(
				"%s is not supported in application_protection; the gateway reads it only from guardrail.%s and guardrail.connectors.<name>.%s",
				field.key, field.key, field.key,
			)
		}
	}
	return nil
}

func validateConnectorList(path string, names []string) error {
	seen := map[string]string{}
	for _, name := range names {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("%s: empty connector name is not allowed", path)
		}
		norm := normalizeConnectorKey(name)
		if prev, dup := seen[norm]; dup {
			return fmt.Errorf("%s: %q and %q refer to the same connector %q; keep only one", path, prev, name, norm)
		}
		seen[norm] = name
	}
	return nil
}

func validateConfidence(path string, v float64) error {
	if v < 0 || v > 1 {
		return fmt.Errorf("%s must be between 0 and 1", path)
	}
	return nil
}

func validateAssetPolicyMode(mode string) error {
	switch strings.TrimSpace(mode) {
	case "", AssetPolicyModeObserve, AssetPolicyModeAction:
		return nil
	default:
		return fmt.Errorf("invalid asset_policy mode %q (want \"observe\" or \"action\")", mode)
	}
}

func (c *Config) manualConnectorConfigured(connector string) bool {
	if c == nil {
		return false
	}
	want := normalizeConnectorKey(connector)
	if want == "" {
		return false
	}
	for _, name := range c.ActiveConnectors() {
		if normalizeConnectorKey(name) == want {
			return true
		}
	}
	return false
}

// ManualConnectorConfigured reports whether a connector is part of the manual
// setup control plane (guardrail.connectors, guardrail.connector, or claw.mode).
func (c *Config) ManualConnectorConfigured(connector string) bool {
	return c.manualConnectorConfigured(connector)
}

// ConnectorDisabled reports whether the manual setup control plane names
// connector and guardrail.connectors.<name>.enabled: false turns it off. The
// hook gates answer such a connector allow without a scan, the standalone
// lifecycle removes its hooks and machine policy, and the managed hook
// socket lets a call of it through to that answer instead of refusing it as
// an unenrolled account (rel-1-0-6:GAP-0325).
func (c *Config) ConnectorDisabled(connector string) bool {
	return c != nil && c.manualConnectorConfigured(connector) && !c.Guardrail.EffectiveEnabled(connector)
}

// DisabledConnectors lists the guardrail.connectors entries that enabled:
// false turns off, by their canonical names, sorted.
func (g *GuardrailConfig) DisabledConnectors() []string {
	if g == nil {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	for name, pc := range g.Connectors {
		key := normalizeConnectorKey(name)
		if key == "" || seen[key] || pc.Enabled == nil || *pc.Enabled {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func (c *Config) appProtectionGuardrailOverride(connector string) (PerConnectorGuardrailConfig, bool) {
	if c == nil || !c.ApplicationProtection.Enabled || c.manualConnectorConfigured(connector) {
		return PerConnectorGuardrailConfig{}, false
	}
	overlay := c.ApplicationProtection.Guardrail
	if pc, ok := c.ApplicationProtection.connectorOverride(connector); ok {
		overlay = pc.Guardrail
	}
	// A profile's own connectors[c] entry wins over the automatic-protection
	// overlay (see guardrail_profiles.go). Only derived configurations carry
	// one.
	return c.Guardrail.profileConnectorOverlay(connector, overlay), true
}

// EffectiveGuardrailModeForConnector resolves manual per-connector guardrail
// config first, then automatic-protection guardrail overrides, then global
// guardrail mode.
func (c *Config) EffectiveGuardrailModeForConnector(connector string) string {
	if c == nil {
		return "observe"
	}
	if mode, ok := c.Guardrail.hermesProfileModeFor(connector); ok && !c.SecureClientIntegration() {
		return mode
	}
	if pc, ok := c.appProtectionGuardrailOverride(connector); ok {
		// guardrail.cascade.admin.locked [mode]: the top-level value decides
		// for an automatically protected connector too. The load strips a
		// locked overlay mode, and a stripped key inherits the top level; it
		// is never the observe default of an overlay that sets no mode
		// (GAP-0580).
		if !c.SecureClientIntegration() && c.Guardrail.Cascade.Admin.locked("mode") {
			return c.Guardrail.EffectiveMode(connector)
		}
		if m := strings.TrimSpace(pc.Mode); m != "" {
			return m
		}
		return "observe"
	}
	return c.Guardrail.EffectiveMode(connector)
}

func (c *Config) EffectiveGuardrailEnabledForConnector(connector string) bool {
	if c == nil {
		return true
	}
	if c.manualConnectorConfigured(connector) {
		return c.Guardrail.EffectiveEnabled(connector)
	}
	return c.ApplicationProtection.EffectiveEnabled(connector)
}

func (c *Config) EffectiveHILTForConnector(connector string) HILTConfig {
	if c == nil {
		return HILTConfig{}
	}
	if pc, ok := c.appProtectionGuardrailOverride(connector); ok && pc.HILT != nil {
		return *pc.HILT
	}
	return c.Guardrail.EffectiveHILT(connector)
}

func (c *Config) EffectiveBlockMessageForConnector(connector string) string {
	if c == nil {
		return ""
	}
	if pc, ok := c.appProtectionGuardrailOverride(connector); ok && pc.BlockMessage != "" {
		return pc.BlockMessage
	}
	return c.Guardrail.EffectiveBlockMessage(connector)
}

func (c *Config) EffectiveRulePackDirForConnector(connector string) string {
	if c == nil {
		return ""
	}
	return c.ResolveRulePackDir(c.EffectiveRulePackRefForConnector(connector))
}

func (c *Config) EffectiveHookFailModeForConnector(connector string) string {
	return c.effectiveHookFailModeForConnector(connector, false)
}

// EffectiveActionHookFailModeForConnector applies the installed hook's fail
// mode precedence to an action-mode decision selected by a request profile.
func (c *Config) EffectiveActionHookFailModeForConnector(connector string) string {
	return c.effectiveHookFailModeForConnector(connector, true)
}

// effectiveHookFailModeForConnector is the hook fail-mode resolver for every
// failure that is not a gateway outage. A standalone managed host may use an
// administrator's explicit open during an outage. Secure Client is always
// open: its hooks never fail closed, so an explicit closed is not honored
// there. A per-user install is closed here, including values retained from
// an older config: its outage mode follows its policy tier
// (EffectiveHookOutageFailModeForConnector, HookOutageFailMode).
func (c *Config) effectiveHookFailModeForConnector(connector string, _ bool) string {
	if c == nil {
		return "closed"
	}
	if managed.IsManagedEnterprise(c.DeploymentMode) {
		if c.secureClientHookFailModes() {
			return "open"
		}
		if mode := c.configuredHookFailModeForConnector(connector); mode != "" {
			return mode
		}
		return "closed"
	}
	return "closed"
}

// secureClientHookFailModes reports whether the Secure Client hook fail-mode
// contract (always open, never closed) applies: the config resolved the Secure
// Client profile (SecureClientIntegration, from the protected config and its
// pins, never from a process flag alone). A managed Config whose profile the
// loader never resolved (a struct literal) reports Secure Client elsewhere
// (EnterpriseProfile), but not for hook fail modes on Linux, where Secure
// Client does not exist and the loader resolves standalone: an unresolved
// profile can never open hooks there (GAP-0002).
func (c *Config) secureClientHookFailModes() bool {
	return c.SecureClientIntegration() &&
		(runtime.GOOS != "linux" || managed.NormalizeEnterpriseProfile(c.Enterprise.Profile) != "")
}

// configuredHookFailModeForConnector is the explicit hook fail mode the
// config sets for connector, canonicalized (explicitHookFailMode): the
// automatic-protection overlay first, then the connector's own value, then
// the global one. It is "" when none is set.
func (c *Config) configuredHookFailModeForConnector(connector string) string {
	if pc, ok := c.appProtectionGuardrailOverride(connector); ok {
		if mode := strings.TrimSpace(pc.HookFailMode); mode != "" {
			return explicitHookFailMode(mode)
		}
	}
	if pc, ok := c.Guardrail.connectorOverride(connector); ok {
		if mode := strings.TrimSpace(pc.HookFailMode); mode != "" {
			return explicitHookFailMode(mode)
		}
	}
	if mode := strings.TrimSpace(c.Guardrail.HookFailMode); mode != "" {
		return explicitHookFailMode(mode)
	}
	return ""
}

// explicitHookFailMode canonicalizes a non-empty configured fail mode: the
// "open" sentinel (any case) is open and every other value is closed.
func explicitHookFailMode(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), "open") {
		return "open"
	}
	return "closed"
}

// EffectiveAssetPolicyModeForConnector resolves static asset_policy connector
// overrides first, then automatic-protection connector mode, then the global
// asset_policy mode.
func (c *Config) EffectiveAssetPolicyModeForConnector(connector string) string {
	if c == nil {
		return AssetPolicyModeObserve
	}
	if pc, ok := c.AssetPolicy.connectorOverride(connector); ok {
		if m := strings.TrimSpace(pc.Mode); m != "" {
			return m
		}
	}
	if !c.ApplicationProtection.Enabled || c.manualConnectorConfigured(connector) {
		if m := strings.TrimSpace(c.AssetPolicy.Mode); m != "" {
			return m
		}
		return AssetPolicyModeObserve
	}
	if pc, ok := c.ApplicationProtection.connectorOverride(connector); ok {
		if m := strings.TrimSpace(pc.AssetPolicy.Mode); m != "" {
			return m
		}
	}
	if m := strings.TrimSpace(c.ApplicationProtection.AssetPolicy.Mode); m != "" {
		return m
	}
	return AssetPolicyModeObserve
}
