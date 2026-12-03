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

package config

import (
	"fmt"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// HermesConnectorMinProductVersion is the first release that reads
// connectors.hermes (Hermes named profiles, GitHub #1472).
const HermesConnectorMinProductVersion = "1.0.12"

// HermesMaxProfiles bounds connectors.hermes.profiles. The Hermes profile
// scan Setup and Verify run is bounded the same way.
const HermesMaxProfiles = 64

// HermesConnectorConfig is connectors.hermes (Preview, 1.0.12).
type HermesConnectorConfig struct {
	// Profiles are the Hermes named profiles DefenseClaw guards besides the
	// default one, keyed by Hermes profile id. Empty keeps the 1.0.11
	// default-profile connector, which refuses a Hermes home that has named
	// profiles.
	Profiles map[string]HermesProfileConfig `mapstructure:"profiles" yaml:"profiles,omitempty"`
}

// HermesProfileConfig is connectors.hermes.profiles.<id>.
type HermesProfileConfig struct {
	// Mode is the guardrail mode of the profile's events (observe or
	// action). Empty inherits the hermes connector mode.
	Mode string `mapstructure:"mode" yaml:"mode,omitempty"`
}

// HermesProfileID reports whether name is a Hermes named-profile id this
// configuration accepts: the Hermes id pattern ^[a-z0-9][a-z0-9_-]{0,63}$,
// never "default" (the root HERMES_HOME). Unlike the profile scan
// (connector.hermesProfileEntryName) it takes no trailing newline and no
// upper case: a configured name is the canonical id.
func HermesProfileID(name string) bool {
	if name == "default" || len(name) == 0 || len(name) > 64 {
		return false
	}
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case i > 0 && (r == '_' || r == '-'):
		default:
			return false
		}
	}
	return true
}

// HermesProfileNames is the sorted list of selected Hermes profiles.
func (c *Config) HermesProfileNames() []string {
	if c == nil || len(c.Connectors.Hermes.Profiles) == 0 {
		return nil
	}
	names := make([]string, 0, len(c.Connectors.Hermes.Profiles))
	for name := range c.Connectors.Hermes.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// HermesProfileMode is the configured mode of a selected Hermes profile
// (normalized, "" when it inherits) and whether the profile is selected.
func (c *Config) HermesProfileMode(name string) (string, bool) {
	if c == nil {
		return "", false
	}
	profile, ok := c.Connectors.Hermes.Profiles[name]
	if !ok {
		return "", false
	}
	return strings.ToLower(strings.TrimSpace(profile.Mode)), true
}

// ValidateHermesConnector checks connectors.hermes. A refusal is a
// SettingError at connectors.hermes.profiles (or one profile's mode).
func (c *Config) ValidateHermesConnector() error {
	if c == nil || len(c.Connectors.Hermes.Profiles) == 0 {
		return nil
	}
	if len(c.Connectors.Hermes.Profiles) > HermesMaxProfiles {
		return settingErrorAt("connectors.hermes.profiles", fmt.Errorf("config: connectors.hermes.profiles lists %d profiles; at most %d are supported", len(c.Connectors.Hermes.Profiles), HermesMaxProfiles))
	}
	// The guardian covers the default Hermes profile only; a managed device
	// must not carry a selection it would not enforce.
	if managed.IsManagedEnterprise(c.DeploymentMode) {
		return settingErrorAt("connectors.hermes.profiles", fmt.Errorf("config: connectors.hermes.profiles (Hermes named profiles) is not supported on managed installs yet"))
	}
	if c.SecureClientIntegration() {
		return settingErrorAt("connectors.hermes.profiles", fmt.Errorf("config: connectors.hermes.profiles is not supported with the Secure Client integration"))
	}
	for _, name := range c.HermesProfileNames() {
		if !HermesProfileID(name) {
			return settingErrorAt("connectors.hermes.profiles", fmt.Errorf("config: connectors.hermes.profiles: %q is not a Hermes profile id (lowercase letters, digits, - and _, starting with a letter or digit, at most 64; default is the main profile and is always guarded)", name))
		}
		switch mode, _ := c.HermesProfileMode(name); mode {
		case "", "observe", "action":
		default:
			return settingErrorAt("connectors.hermes.profiles."+name+".mode", fmt.Errorf("config: connectors.hermes.profiles.%s.mode %q must be observe or action", name, c.Connectors.Hermes.Profiles[name].Mode))
		}
	}
	return nil
}

// UsesMinProductVersion112Keys reports the 1.0.12 keys cfg sets, which a
// signed bundle may carry only with min_product_version 1.0.12 or later.
func (c *Config) UsesMinProductVersion112Keys() []string {
	if c == nil || len(c.Connectors.Hermes.Profiles) == 0 {
		return nil
	}
	return []string{"connectors.hermes"}
}

// WithHermesProfileMode returns a copy of c whose hermes connector mode is
// mode, for one hook request from a Hermes named profile (Preview, GitHub
// #1472). Precedence for that request, highest first: the Secure Client
// integration (no overlay), guardrail.cascade.admin.locked mode, the
// identity guardrail profile's own mode, then mode, then the usual
// resolution (connector_hooks.hermes.mode, guardrail.connectors.hermes,
// the application-protection overlay, guardrail.mode). mode "" returns c.
// The copy shares everything else with c and is read-only.
func (c *Config) WithHermesProfileMode(mode string) *Config {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if c == nil || mode == "" {
		return c
	}
	out := *c
	out.Guardrail.hermesProfileMode = mode
	return &out
}

// hermesProfileModeFor is the Hermes named-profile mode of a per-request
// copy for connector hermes, unless the cascade locks the mode or the
// identity guardrail profile sets one.
func (g *GuardrailConfig) hermesProfileModeFor(connector string) (string, bool) {
	if g == nil || g.hermesProfileMode == "" || normalizeConnectorKey(connector) != "hermes" {
		return "", false
	}
	if g.hermesModeOverridesProfiles() {
		return "", false
	}
	return g.hermesProfileMode, true
}

// hermesModeOverridesProfiles reports whether a mode above the Hermes named
// profiles decides for hermes: guardrail.cascade.admin.locked mode or the
// identity guardrail profile's own mode.
func (g *GuardrailConfig) hermesModeOverridesProfiles() bool {
	return g.Cascade.Admin.locked("mode") || strings.TrimSpace(g.ProfileModeForConnector("hermes")) != ""
}

// HermesStrictestMode is the strictest of the hermes connector mode and the
// mode of every selected Hermes named profile: action when any is action.
// Setup-time decisions (admission, the rendered hooks, status) and a hook
// event whose profile is not selected or cannot be told use it, so no
// profile's events run under a weaker mode than configured for them. As for
// a hook request, the Secure Client integration, a cascade lock on mode and
// the identity guardrail profile's mode leave the profile modes out.
func (c *Config) HermesStrictestMode() string {
	mode := c.EffectiveGuardrailModeForConnector("hermes")
	if c == nil || strings.EqualFold(strings.TrimSpace(mode), "action") ||
		c.SecureClientIntegration() || c.Guardrail.hermesModeOverridesProfiles() {
		return mode
	}
	for _, name := range c.HermesProfileNames() {
		if profileMode, _ := c.HermesProfileMode(name); profileMode == "action" {
			return "action"
		}
	}
	return mode
}

// SetupGuardrailModeForConnector is the mode setup-time decisions read for
// connector: HermesStrictestMode for hermes, else the connector mode.
func (c *Config) SetupGuardrailModeForConnector(connector string) string {
	if normalizeConnectorKey(connector) == "hermes" {
		return c.HermesStrictestMode()
	}
	return c.EffectiveGuardrailModeForConnector(connector)
}
