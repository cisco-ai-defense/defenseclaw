// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Priority selection and machine owner selection.
//
//	guardrail:
//	  profile_selection: priority        # strictest (the default) or priority
//	  default_profile: default            # ranks below every other profile; no priority
//	  profiles:
//	    default:     {...}
//	    engineering: {priority: 1, machine_overlay: eng-strict, ...}
//	    contractors: {priority: 2, ...}    # no machine_overlay: config.yaml's machine settings
//	enterprise:
//	  owner_selection:
//	    population: enrolled
//	    overlays: {eng-strict: policies/machine/eng-strict.yaml}
//
// Under priority a subject gets the matching profile with the lowest
// priority number; the strictest-meet rule is not used. The machine owner is
// the profile that ranks highest among the enrolled users of the machine
// (internal/enterpriseowner); its machine_overlay, a bundle file holding only
// machine-level keys, is deep-merged over config.yaml at bundle apply.

// guardrail.profile_selection values.
const (
	ProfileSelectionStrictest = "strictest"
	ProfileSelectionPriority  = "priority"
)

// OwnerSelectionPopulationEnrolled is the only enterprise.owner_selection
// population: the accounts the hook guardian's targets manifest enrolls.
const OwnerSelectionPopulationEnrolled = "enrolled"

// ProfileSelectionMinProductVersion is the first release that reads
// guardrail.profile_selection, guardrail.profiles.<p>.priority,
// guardrail.profiles.<p>.machine_overlay and enterprise.owner_selection.
// Older releases validate config.yaml against a closed schema and refuse the
// whole file when any of them is present.
const ProfileSelectionMinProductVersion = "1.0.13"

// MaxOwnerOverlays bounds enterprise.owner_selection.overlays (the schema's
// maxProperties).
const MaxOwnerOverlays = 100

// MaxProfilePriority matches the closed config schema's maximum.
const MaxProfilePriority = 1024

// EnterpriseOwnerSelectionConfig is enterprise.owner_selection.
type EnterpriseOwnerSelectionConfig struct {
	// Population is who counts as the people on the machine: "enrolled".
	Population string `mapstructure:"population" yaml:"population,omitempty"`
	// Overlays maps an overlay key (the policy key the control plane
	// renders) to its bundle path, policies/machine/<key>.yaml.
	Overlays map[string]string `mapstructure:"overlays" yaml:"overlays,omitempty"`
}

// Empty reports whether enterprise.owner_selection is absent.
func (o EnterpriseOwnerSelectionConfig) Empty() bool {
	return strings.TrimSpace(o.Population) == "" && len(o.Overlays) == 0
}

// EffectiveProfileSelection is guardrail.profile_selection with the default
// (strictest) for an unset value.
func (g *GuardrailConfig) EffectiveProfileSelection() string {
	if g == nil {
		return ProfileSelectionStrictest
	}
	if strings.EqualFold(strings.TrimSpace(g.ProfileSelection), ProfileSelectionPriority) {
		return ProfileSelectionPriority
	}
	return ProfileSelectionStrictest
}

// PrioritySelection reports guardrail.profile_selection: priority.
func (g *GuardrailConfig) PrioritySelection() bool {
	return g.EffectiveProfileSelection() == ProfileSelectionPriority
}

// ProfilePriority is the priority of profile name (0 when it has none:
// the default profile, or a strictest configuration).
func (g *GuardrailConfig) ProfilePriority(name string) int {
	if g == nil {
		return 0
	}
	return g.Profiles[strings.TrimSpace(name)].Priority
}

// OwnerSelectionEnabled reports whether machine owner selection is on: the
// standalone profile, priority selection and at least one overlay. Off,
// nothing resolves an owner and no work starts (enterpriseowner.Enabled).
func (c *Config) OwnerSelectionEnabled() bool {
	return c != nil && c.StandaloneEnterprise() && c.Guardrail.PrioritySelection() &&
		len(c.Enterprise.OwnerSelection.Overlays) > 0
}

// OwnerOverlayPath is the bundle path of the overlay a profile names ("" for
// a profile without machine_overlay or an unknown profile).
func (c *Config) OwnerOverlayPath(profile string) string {
	if c == nil {
		return ""
	}
	key := strings.TrimSpace(c.Guardrail.Profiles[strings.TrimSpace(profile)].MachineOverlay)
	if key == "" {
		return ""
	}
	return c.Enterprise.OwnerSelection.Overlays[key]
}

// OwnerOverlayKeys are the keys of enterprise.owner_selection.overlays,
// sorted.
func (c *Config) OwnerOverlayKeys() []string {
	if c == nil {
		return nil
	}
	keys := make([]string, 0, len(c.Enterprise.OwnerSelection.Overlays))
	for key := range c.Enterprise.OwnerSelection.Overlays {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// validOwnerOverlayPath is the schema pattern of an overlay path:
// policies/machine/<name>.yaml.
func validOwnerOverlayPath(key, path string) bool {
	rest, ok := strings.CutPrefix(path, "policies/machine/")
	if !ok {
		return false
	}
	name, ok := strings.CutSuffix(rest, ".yaml")
	return ok && guardrailProfileNamePattern.MatchString(name) && key != ""
}

// validateProfileSelection checks guardrail.profile_selection, every
// profile's priority and machine_overlay, and enterprise.owner_selection.
//
//   - profile_selection is strictest or priority ("" is strictest).
//   - A priority is unique among the profiles, in either mode.
//   - Under priority every profile except guardrail.default_profile has a
//     priority, and the default profile has none: it ranks below every
//     other profile. Under strictest a priority is kept and unused.
//   - machine_overlay needs priority selection, names an
//     enterprise.owner_selection.overlays key, and is refused on the default
//     profile, whose machine settings are config.yaml's own.
//   - enterprise.owner_selection needs the standalone profile and priority
//     selection; population is enrolled; each overlay path is
//     policies/machine/<key>.yaml.
func (c *Config) validateProfileSelection() error {
	g := &c.Guardrail
	switch strings.TrimSpace(g.ProfileSelection) {
	case "", ProfileSelectionStrictest, ProfileSelectionPriority:
	default:
		return settingErrorAt("guardrail.profile_selection",
			fmt.Errorf("guardrail.profile_selection: %q is not strictest or priority", g.ProfileSelection))
	}
	priority := g.PrioritySelection()
	if priority && c.SecureClientIntegration() {
		return settingErrorAt("guardrail.profile_selection",
			errors.New("guardrail.profile_selection: priority is not supported with the Secure Client integration"))
	}
	names := make([]string, 0, len(g.Profiles))
	for name := range g.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	def := strings.TrimSpace(g.DefaultProfile)
	ranked := map[int]string{}
	for _, name := range names {
		p := g.Profiles[name]
		path := "guardrail.profiles[" + fmt.Sprintf("%q", name) + "]"
		if p.Priority < 0 {
			return settingErrorAt(path+".priority", fmt.Errorf("%s.priority: %d is below 1", path, p.Priority))
		}
		if p.Priority > MaxProfilePriority {
			return settingErrorAt(path+".priority", fmt.Errorf("%s.priority: %d is above %d", path, p.Priority, MaxProfilePriority))
		}
		if p.Priority > 0 {
			if other, dup := ranked[p.Priority]; dup {
				return settingErrorAt(path+".priority",
					fmt.Errorf("%s.priority: %d is also the priority of profile %q; every profile needs its own priority", path, p.Priority, other))
			}
			ranked[p.Priority] = name
		}
		if priority && name == def && p.Priority != 0 {
			return settingErrorAt(path+".priority",
				fmt.Errorf("%s.priority: the default profile ranks below every other profile and takes no priority; remove it", path))
		}
		if priority && name != def && p.Priority == 0 {
			return settingErrorAt(path+".priority",
				fmt.Errorf("%s.priority: guardrail.profile_selection is priority, so every profile except the default profile needs a priority (1 is the highest)", path))
		}
		overlay := strings.TrimSpace(p.MachineOverlay)
		if overlay == "" {
			continue
		}
		switch {
		case !priority:
			return settingErrorAt(path+".machine_overlay",
				fmt.Errorf("%s.machine_overlay: needs guardrail.profile_selection: priority (the machine owner is the highest-priority profile)", path))
		case name == def:
			return settingErrorAt(path+".machine_overlay",
				fmt.Errorf("%s.machine_overlay: the default profile's machine settings are config.yaml's own; remove it", path))
		case c.Enterprise.OwnerSelection.Overlays[overlay] == "":
			return settingErrorAt(path+".machine_overlay",
				fmt.Errorf("%s.machine_overlay: %q is not a key of enterprise.owner_selection.overlays", path, overlay))
		}
	}
	return c.validateOwnerSelection(priority)
}

func (c *Config) validateOwnerSelection(priority bool) error {
	o := c.Enterprise.OwnerSelection
	if o.Empty() {
		return nil
	}
	const where = "enterprise.owner_selection"
	if !c.StandaloneEnterprise() {
		return settingErrorAt(where, errors.New(where+": applies only to the standalone enterprise profile"))
	}
	if !priority {
		return settingErrorAt(where, errors.New(where+": needs guardrail.profile_selection: priority (the machine owner is the highest-priority profile)"))
	}
	if strings.TrimSpace(o.Population) != OwnerSelectionPopulationEnrolled {
		return settingErrorAt(where+".population", fmt.Errorf("%s.population: %q is not enrolled", where, o.Population))
	}
	if len(o.Overlays) > MaxOwnerOverlays {
		return settingErrorAt(where+".overlays", fmt.Errorf("%s.overlays: %d overlays; at most %d", where, len(o.Overlays), MaxOwnerOverlays))
	}
	keys := make([]string, 0, len(o.Overlays))
	for key := range o.Overlays {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !guardrailProfileNamePattern.MatchString(key) {
			return settingErrorAt(where+".overlays", fmt.Errorf("%s.overlays: invalid overlay key %q (want lowercase letters, digits, '-' or '_', at most 64)", where, key))
		}
		if path := o.Overlays[key]; !validOwnerOverlayPath(key, path) {
			return settingErrorAt(where+".overlays."+key, fmt.Errorf("%s.overlays.%s: %q is not a bundle path policies/machine/<name>.yaml", where, key, path))
		}
	}
	return nil
}

// ProfileSelectionMinVersionKeysInRaw lists the 1.0.12 profile selection
// keys a config.yaml (or an owner overlay) writes, read from the YAML itself
// so an explicit value of any kind counts: an older device refuses the key
// whatever its value. A signed bundle that sets one needs
// min_product_version 1.0.12 or later (enterprisebundle.CheckKeyProductFloor).
func ProfileSelectionMinVersionKeysInRaw(raw []byte) []string {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil || doc == nil {
		return nil
	}
	var keys []string
	if guardrail, ok := doc["guardrail"].(map[string]any); ok {
		if _, set := guardrail["profile_selection"]; set {
			keys = append(keys, "guardrail.profile_selection")
		}
		if profiles, ok := guardrail["profiles"].(map[string]any); ok {
			priority, overlay := false, false
			for _, entry := range profiles {
				p, ok := entry.(map[string]any)
				if !ok {
					continue
				}
				_, hasPriority := p["priority"]
				_, hasOverlay := p["machine_overlay"]
				priority, overlay = priority || hasPriority, overlay || hasOverlay
			}
			if priority {
				keys = append(keys, "guardrail.profiles.<p>.priority")
			}
			if overlay {
				keys = append(keys, "guardrail.profiles.<p>.machine_overlay")
			}
		}
	}
	if enterprise, ok := doc["enterprise"].(map[string]any); ok {
		if _, set := enterprise["owner_selection"]; set {
			keys = append(keys, "enterprise.owner_selection")
		}
	}
	return slices.Clip(keys)
}
