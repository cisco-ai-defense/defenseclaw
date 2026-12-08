// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"slices"
	"strings"
	"testing"
)

// priorityFixture is the shape the control plane renders: a default
// profile with no priority, ranked profiles, one with a
// machine overlay, on a standalone managed device.
func priorityFixture() *Config {
	cfg := &Config{DeploymentMode: "managed_enterprise"}
	cfg.Enterprise.Profile = "standalone"
	cfg.Enterprise.OwnerSelection = EnterpriseOwnerSelectionConfig{
		Population: "enrolled",
		Overlays:   map[string]string{"eng-strict": "policies/machine/eng-strict.yaml"},
	}
	cfg.Guardrail = GuardrailConfig{
		ProfileSelection: "priority",
		DefaultProfile:   "default",
		Profiles: map[string]GuardrailProfile{
			"default":     {Mode: "observe"},
			"engineering": {Mode: "action", Priority: 1, MachineOverlay: "eng-strict"},
			"contractors": {Mode: "action", Priority: 2},
		},
		ProfileAssignments: []ProfileAssignment{
			{Profile: "engineering", Match: ProfileMatch{Groups: []string{"eng"}}},
			{Profile: "contractors", Match: ProfileMatch{Groups: []string{"contractors"}}},
		},
	}
	return cfg
}

func TestValidateProfileSelection(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{name: "valid priority", mutate: func(*Config) {}},
		{name: "strictest keeps priorities unused", mutate: func(c *Config) {
			c.Guardrail.ProfileSelection = "strictest"
			p := c.Guardrail.Profiles["engineering"]
			p.MachineOverlay = ""
			c.Guardrail.Profiles["engineering"] = p
			c.Enterprise.OwnerSelection = EnterpriseOwnerSelectionConfig{}
		}},
		{name: "unset selection is strictest", mutate: func(c *Config) {
			c.Guardrail.ProfileSelection = ""
			for name, p := range c.Guardrail.Profiles {
				p.Priority, p.MachineOverlay = 0, ""
				c.Guardrail.Profiles[name] = p
			}
			c.Enterprise.OwnerSelection = EnterpriseOwnerSelectionConfig{}
		}},
		{name: "unknown selection", mutate: func(c *Config) { c.Guardrail.ProfileSelection = "first" }, want: `"first" is not strictest or priority`},
		{name: "duplicate priority", mutate: func(c *Config) {
			p := c.Guardrail.Profiles["contractors"]
			p.Priority = 1
			c.Guardrail.Profiles["contractors"] = p
		}, want: `priority: 1 is also the priority of profile`},
		{name: "duplicate priority under strictest", mutate: func(c *Config) {
			c.Guardrail.ProfileSelection = "strictest"
			c.Enterprise.OwnerSelection = EnterpriseOwnerSelectionConfig{}
			p := c.Guardrail.Profiles["engineering"]
			p.MachineOverlay = ""
			c.Guardrail.Profiles["engineering"] = p
			p = c.Guardrail.Profiles["contractors"]
			p.Priority = 1
			c.Guardrail.Profiles["contractors"] = p
		}, want: `is also the priority of profile`},
		{name: "missing priority", mutate: func(c *Config) {
			p := c.Guardrail.Profiles["contractors"]
			p.Priority = 0
			c.Guardrail.Profiles["contractors"] = p
		}, want: `every profile except the default profile needs a priority`},
		{name: "priority on the default profile", mutate: func(c *Config) {
			p := c.Guardrail.Profiles["default"]
			p.Priority = 3
			c.Guardrail.Profiles["default"] = p
		}, want: `the default profile ranks below every other profile and takes no priority`},
		{name: "negative priority", mutate: func(c *Config) {
			p := c.Guardrail.Profiles["contractors"]
			p.Priority = -1
			c.Guardrail.Profiles["contractors"] = p
		}, want: `is below 1`},
		{name: "priority above schema maximum", mutate: func(c *Config) {
			p := c.Guardrail.Profiles["contractors"]
			p.Priority = 1025
			c.Guardrail.Profiles["contractors"] = p
		}, want: `is above 1024`},
		{name: "overlay under strictest", mutate: func(c *Config) {
			c.Guardrail.ProfileSelection = "strictest"
		}, want: `machine_overlay: needs guardrail.profile_selection: priority`},
		{name: "unknown overlay", mutate: func(c *Config) {
			p := c.Guardrail.Profiles["contractors"]
			p.MachineOverlay = "other"
			c.Guardrail.Profiles["contractors"] = p
		}, want: `"other" is not a key of enterprise.owner_selection.overlays`},
		{name: "overlay on the default profile", mutate: func(c *Config) {
			p := c.Guardrail.Profiles["default"]
			p.MachineOverlay = "eng-strict"
			c.Guardrail.Profiles["default"] = p
		}, want: `default profile's machine settings are config.yaml's own`},
		{name: "owner selection without priority", mutate: func(c *Config) {
			c.Guardrail.ProfileSelection = "strictest"
			p := c.Guardrail.Profiles["engineering"]
			p.MachineOverlay = ""
			c.Guardrail.Profiles["engineering"] = p
		}, want: `enterprise.owner_selection: needs guardrail.profile_selection: priority`},
		{name: "owner selection population", mutate: func(c *Config) {
			c.Enterprise.OwnerSelection.Population = "sessions"
		}, want: `population: "sessions" is not enrolled`},
		{name: "owner selection path", mutate: func(c *Config) {
			c.Enterprise.OwnerSelection.Overlays["eng-strict"] = "../etc/passwd"
		}, want: `is not a bundle path policies/machine/<name>.yaml`},
		{name: "owner selection outside standalone", mutate: func(c *Config) {
			c.Enterprise.Profile = "secure_client"
			c.Guardrail.Profiles, c.Guardrail.ProfileAssignments, c.Guardrail.DefaultProfile = nil, nil, ""
			c.Guardrail.ProfileSelection = ""
		}, want: `applies only to the standalone enterprise profile`},
		{name: "priority under Secure Client", mutate: func(c *Config) {
			c.Enterprise.Profile = "secure_client"
			c.Enterprise.OwnerSelection = EnterpriseOwnerSelectionConfig{}
			c.Guardrail.Profiles, c.Guardrail.ProfileAssignments, c.Guardrail.DefaultProfile = nil, nil, ""
		}, want: `priority is not supported with the Secure Client integration`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := priorityFixture()
			tc.mutate(cfg)
			err := cfg.ValidateGuardrailProfiles()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("ValidateGuardrailProfiles() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateGuardrailProfiles() = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestProfileSelectionAccessors(t *testing.T) {
	cfg := priorityFixture()
	if !cfg.Guardrail.PrioritySelection() || cfg.Guardrail.EffectiveProfileSelection() != ProfileSelectionPriority {
		t.Fatal("priority selection not reported")
	}
	if !cfg.OwnerSelectionEnabled() {
		t.Fatal("owner selection should be on: standalone, priority and an overlay")
	}
	if got := cfg.OwnerOverlayPath("engineering"); got != "policies/machine/eng-strict.yaml" {
		t.Fatalf("OwnerOverlayPath(engineering) = %q", got)
	}
	if got := cfg.OwnerOverlayPath("contractors"); got != "" {
		t.Fatalf("OwnerOverlayPath(contractors) = %q, want none", got)
	}
	if got := cfg.OwnerOverlayKeys(); !slices.Equal(got, []string{"eng-strict"}) {
		t.Fatalf("OwnerOverlayKeys() = %v", got)
	}
	var unset GuardrailConfig
	if unset.EffectiveProfileSelection() != ProfileSelectionStrictest || unset.PrioritySelection() {
		t.Fatal("an unset guardrail.profile_selection must be strictest")
	}
	cfg.Enterprise.OwnerSelection.Overlays = nil
	if cfg.OwnerSelectionEnabled() {
		t.Fatal("owner selection must be off without overlays")
	}
	cfg = priorityFixture()
	cfg.Guardrail.ProfileSelection = "strictest"
	if cfg.OwnerSelectionEnabled() {
		t.Fatal("owner selection must be off under strictest")
	}
}

func TestProfileSelectionMinVersionKeysInRaw(t *testing.T) {
	raw := []byte(`
guardrail:
  profile_selection: strictest
  profiles:
    a: {priority: 1}
    b: {machine_overlay: x}
enterprise:
  owner_selection: {population: enrolled}
`)
	got := ProfileSelectionMinVersionKeysInRaw(raw)
	want := []string{"guardrail.profile_selection", "guardrail.profiles.<p>.priority", "guardrail.profiles.<p>.machine_overlay", "enterprise.owner_selection"}
	if !slices.Equal(got, want) {
		t.Fatalf("ProfileSelectionMinVersionKeysInRaw() = %v, want %v", got, want)
	}
	if got := ProfileSelectionMinVersionKeysInRaw([]byte("guardrail:\n  profiles:\n    a: {mode: action}\n")); len(got) != 0 {
		t.Fatalf("a 1.0.10 config lists %v", got)
	}
}

// TestPriorityConfigLoadsThroughTheSchema loads the rendered shape through
// the closed schema and the runtime loader, as a bundle apply does.
func TestPriorityConfigLoadsThroughTheSchema(t *testing.T) {
	raw := []byte(`config_version: 9
guardrail:
  profile_selection: priority
  default_profile: default
  profiles:
    default: {mode: observe}
    engineering: {mode: action, priority: 1}
    contractors: {mode: action, priority: 2}
  profile_assignments:
    - {profile: engineering, match: {groups: [eng]}}
    - {profile: contractors, match: {groups: [contractors]}}
`)
	if err := ValidateV8SchemaBytes("config.yaml", raw); err != nil {
		t.Fatalf("schema refuses the rendered priority keys: %v", err)
	}
	bad := []byte("config_version: 9\nguardrail:\n  profile_selection: first\n")
	if err := ValidateV8SchemaBytes("config.yaml", bad); err == nil {
		t.Fatal("schema accepted profile_selection: first")
	}
	bad = []byte("config_version: 9\nguardrail:\n  profiles:\n    a: {priority: 0}\n")
	if err := ValidateV8SchemaBytes("config.yaml", bad); err == nil {
		t.Fatal("schema accepted priority 0")
	}
	bad = []byte("config_version: 9\nguardrail:\n  profiles:\n    a: {priority: 1025}\n")
	if err := ValidateV8SchemaBytes("config.yaml", bad); err == nil {
		t.Fatal("schema accepted priority 1025")
	}
}
