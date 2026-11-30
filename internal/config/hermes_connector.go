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
