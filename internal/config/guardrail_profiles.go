// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
)

// Identity-based guardrail profiles.
//
// A profile is a named set of guardrail policy overrides that applies to the
// subjects an ordered list of assignments selects:
//
//	guardrail:
//	  profiles:
//	    contractors: {mode: action, block_at: medium, connectors: {codex: {mode: observe}}}
//	  profile_assignments:          # keys AND, values OR
//	    - {profile: contractors, match: {groups: ["CORP\\Contractors"]}}
//	  default_profile: ""           # "" keeps today's guardrail.* behaviour
//	  profile_selection: strictest  # or priority: the lowest profiles.<p>.priority wins
//
// When several assignments match, strictest (the default) applies the
// profile that enforces at least what each of the others does, else their
// strictest combination; priority applies the matching profile with the
// lowest priority number (guardrail_profile_priority.go).
//
// Precedence for a decision governed by a profile:
// profile.connectors[c] > profile field > guardrail.connectors[c] >
// application_protection overlay > global guardrail.*.
//
// Only verified subjects (a kernel- or credential-verified user and the
// directory facts resolved for it) select a profile. Headers, hook payloads
// and claimed facts never do. Profiles are rejected outright under the
// Secure Client integration, so that deployment is unchanged.

// GuardrailProfile is one entry of guardrail.profiles. Every field is
// optional; an unset field inherits through the precedence chain above.
type GuardrailProfile struct {
	// Description is free text shown by `defenseclaw guardrail profile`.
	Description string `mapstructure:"description" yaml:"description,omitempty"`
	// Mode is "observe" or "action"; empty inherits.
	Mode string `mapstructure:"mode" yaml:"mode,omitempty"`
	// BlockAt and AlertAt are the lowest severities that block and alert
	// (CRITICAL, HIGH, MEDIUM or LOW in any case); empty inherits.
	BlockAt string `mapstructure:"block_at" yaml:"block_at,omitempty"`
	AlertAt string `mapstructure:"alert_at" yaml:"alert_at,omitempty"`
	// HILT overrides the human-in-the-loop block; nil inherits.
	HILT *HILTConfig `mapstructure:"hilt" yaml:"hilt,omitempty"`
	// RulePackDir selects a rule pack for subjects of this profile; empty
	// inherits. It is a v8 key, rejected in config_version 9 (use RulePack).
	RulePackDir string `mapstructure:"rule_pack_dir" yaml:"rule_pack_dir,omitempty"`
	// RulePack and Rules override the pack and its customisation for
	// subjects of this profile; empty / nil inherit.
	RulePack string                `mapstructure:"rule_pack" yaml:"rule_pack,omitempty"`
	Rules    *GuardrailRulesConfig `mapstructure:"-"         yaml:"rules,omitempty"`
	// BlockMessage overrides the message shown when a decision blocks.
	BlockMessage string `mapstructure:"block_message" yaml:"block_message,omitempty"`
	// Connectors holds per-connector overrides inside the profile, keyed by
	// connector name. Their enabled and hook_fail_mode keys are rejected
	// like the profile's own.
	Connectors map[string]PerConnectorGuardrailConfig `mapstructure:"connectors" yaml:"connectors,omitempty"`
	// Sandbox tightens sandbox.admin for subjects of this profile (only
	// request_access overrides); nil adds nothing. See
	// TightenSandboxAdmin.
	Sandbox *SandboxAdminConfig `mapstructure:"sandbox" yaml:"sandbox,omitempty"`
	// Cascade is the profile's guardrail.cascade scope (cascade.go); nil
	// inherits.
	Cascade *CascadeScope `mapstructure:"cascade" yaml:"cascade,omitempty"`
	// Routing tightens routing.admin (and routing.*) for subjects of this
	// profile; nil adds nothing. See TightenRoutingPolicy.
	Routing *RoutingPolicyConfig `mapstructure:"routing" yaml:"routing,omitempty"`
	// Priority ranks the profile under guardrail.profile_selection: priority
	// (1 is the highest; 0 is unset). MachineOverlay names the
	// enterprise.owner_selection.overlays entry that applies when the profile
	// owns the machine. Neither changes what the profile enforces, so the
	// profile digest does not cover them; the effective policy digest covers
	// the whole config.yaml (guardrail_profile_priority.go).
	Priority       int    `mapstructure:"priority"        yaml:"priority,omitempty"`
	MachineOverlay string `mapstructure:"machine_overlay" yaml:"machine_overlay,omitempty"`

	// Enabled and HookFailMode are NOT allowed in a profile: both are baked
	// into the hooks installed on the machine, so they cannot vary by
	// subject. The fields exist only so Validate can reject them with a
	// clear message; the v8 schema rejects them too.
	Enabled      *bool  `mapstructure:"enabled" yaml:"enabled,omitempty"`
	HookFailMode string `mapstructure:"hook_fail_mode" yaml:"hook_fail_mode,omitempty"`
}

// ProfileAssignment is one entry of guardrail.profile_assignments. Every
// assignment whose Match selects the subject is a candidate; the selection
// rule (guardrail.profile_selection) picks among them. Order does not decide.
type ProfileAssignment struct {
	// Profile names an entry of guardrail.profiles.
	Profile string `mapstructure:"profile" yaml:"profile"`
	// Match selects the subjects the profile applies to.
	Match ProfileMatch `mapstructure:"match" yaml:"match"`
}

// ProfileMatch selects subjects. Set keys combine with AND and the values of
// one key combine with OR; at least one key must be set. Groups and Users
// compare against verified directory facts only.
type ProfileMatch struct {
	// Groups are directory groups: DOMAIN\Group names, group names, or SIDs
	// (including Entra S-1-12-1-... SIDs).
	Groups []string `mapstructure:"groups" yaml:"groups,omitempty"`
	// Users are principals (UPN or DOMAIN\user), account names, uids or
	// SIDs.
	Users []string `mapstructure:"users" yaml:"users,omitempty"`
	// Connectors are connector names, for example codex or claudecode.
	Connectors []string `mapstructure:"connectors" yaml:"connectors,omitempty"`
	// Agents are stable agent identities (defenseclaw.agent.identity.id,
	// "agt-" followed by 16 hex digits).
	Agents []string `mapstructure:"agents" yaml:"agents,omitempty"`
	// Substrate selects Agent Substrate actors (PLAN §7.3). A match that
	// carries it never selects a host subject, which has no atespace.
	Substrate *ProfileMatchSubstrate `mapstructure:"substrate" yaml:"substrate,omitempty"`
}

// ProfileMatchSubstrate selects Substrate actors by atespace, template
// ("<atespace>/<name>") or verified workload principal. Set keys combine
// with AND. An atespace glob matches only atespaces DefenseClaw created or
// lists (E3).
type ProfileMatchSubstrate struct {
	Atespaces []string `mapstructure:"atespaces" yaml:"atespaces,omitempty"`
	Templates []string `mapstructure:"templates" yaml:"templates,omitempty"`
	Workloads []string `mapstructure:"workloads" yaml:"workloads,omitempty"`
}

// Empty reports whether no Substrate selector is set.
func (m *ProfileMatchSubstrate) Empty() bool {
	return m == nil || len(m.Atespaces) == 0 && len(m.Templates) == 0 && len(m.Workloads) == 0
}

// Empty reports whether no host selector key is set. Substrate selectors
// do not count: they never select a host subject.
func (m ProfileMatch) Empty() bool {
	return len(m.Groups) == 0 && len(m.Users) == 0 && len(m.Connectors) == 0 && len(m.Agents) == 0
}

// HasProfiles reports whether any profile configuration is present.
func (g *GuardrailConfig) HasProfiles() bool {
	return g != nil && (len(g.Profiles) > 0 || len(g.ProfileAssignments) > 0 || strings.TrimSpace(g.DefaultProfile) != "")
}

var (
	guardrailProfileNamePattern = lazyregexp.New(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	agentIdentityPattern        = lazyregexp.New(`^agt-[0-9a-f]{16}$`)
)

// errProfileForbiddenKey explains why enabled and hook_fail_mode cannot live
// in a profile.
const errProfileForbiddenKey = "is not allowed in a guardrail profile (it is baked into the installed hooks); set it on guardrail or guardrail.connectors instead"

// ValidateGuardrailProfiles checks guardrail.profiles,
// guardrail.profile_assignments and guardrail.default_profile. It runs at
// load, after GuardrailConfig.Validate, because the Secure Client rejection
// needs the deployment profile.
func (c *Config) ValidateGuardrailProfiles() error {
	if c == nil {
		return nil
	}
	if err := c.Guardrail.validateProfiles(c.SecureClientIntegration()); err != nil {
		return err
	}
	if err := c.validateProfileSelection(); err != nil {
		return err
	}
	if err := c.validateSandboxProfiles(); err != nil {
		return err
	}
	if err := c.validateSecureClientRouting(); err != nil {
		return err
	}
	return c.validateRoutingProfiles()
}

// UnknownGuardrailProfileError is a profile name that an assignment or
// guardrail.default_profile uses and guardrail.profiles does not define. The
// text is the loader's, and config validate places it at Field (GAP-0288).
type UnknownGuardrailProfileError struct {
	// Where is the setting as the loader names it, Field the YAML path of the
	// profile name it holds.
	Where, Field string
	Profile      string
	// Defined are the profile names guardrail.profiles defines, sorted.
	Defined []string
}

func (e *UnknownGuardrailProfileError) Error() string {
	return fmt.Sprintf("%s: unknown profile %q", e.Where, e.Profile)
}

func (g *GuardrailConfig) validateProfiles(secureClient bool) error {
	if !g.HasProfiles() {
		return nil
	}
	if secureClient {
		return errors.New("guardrail.profiles, guardrail.profile_assignments and guardrail.default_profile are not supported with the Secure Client integration")
	}
	names := make([]string, 0, len(g.Profiles))
	for name := range g.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !guardrailProfileNamePattern.MatchString(name) {
			return fmt.Errorf("guardrail.profiles: invalid profile name %q (want lowercase letters, digits, '-' or '_', at most 64)", name)
		}
		if err := g.Profiles[name].validate(); err != nil {
			return profileSettingError(name, err)
		}
	}
	for i, assignment := range g.ProfileAssignments {
		if _, ok := g.Profiles[assignment.Profile]; !ok {
			return &UnknownGuardrailProfileError{
				Where:   fmt.Sprintf("guardrail.profile_assignments[%d]", i),
				Field:   fmt.Sprintf("guardrail.profile_assignments[%d].profile", i),
				Profile: assignment.Profile, Defined: names,
			}
		}
		if assignment.Match.Empty() && assignment.Match.Substrate.Empty() {
			return settingErrorAt(fmt.Sprintf("guardrail.profile_assignments[%d]", i),
				fmt.Errorf("guardrail.profile_assignments[%d]: match needs at least one of groups, users, connectors, agents or substrate; use guardrail.default_profile for everyone else", i))
		}
		if sub := assignment.Match.Substrate; sub != nil {
			if err := sub.validate(fmt.Sprintf("guardrail.profile_assignments[%d].match.substrate", i)); err != nil {
				return settingErrorAt(fmt.Sprintf("guardrail.profile_assignments[%d].match.substrate", i), err)
			}
		}
		// A selector that is only white space is trimmed to nothing at match
		// time and selects nobody, while the assignment looked set
		// (GAP-1052).
		for _, selector := range []struct {
			key    string
			values []string
		}{{"groups", assignment.Match.Groups}, {"users", assignment.Match.Users}} {
			key := selector.key
			for _, value := range selector.values {
				if strings.TrimSpace(value) == "" {
					return settingErrorAt(fmt.Sprintf("guardrail.profile_assignments[%d].match.%s", i, key),
						fmt.Errorf("guardrail.profile_assignments[%d].match.%s: an entry is empty; name a %s or remove the entry", i, key, strings.TrimSuffix(key, "s")))
				}
			}
		}
		for _, agent := range assignment.Match.Agents {
			if !agentIdentityPattern.MatchString(agent) {
				return settingErrorAt(fmt.Sprintf("guardrail.profile_assignments[%d].match.agents", i),
					fmt.Errorf("guardrail.profile_assignments[%d].match.agents: %q is not an agent identity (want agt- followed by 16 hex digits)", i, agent))
			}
		}
	}
	if def := strings.TrimSpace(g.DefaultProfile); def != "" {
		if _, ok := g.Profiles[def]; !ok {
			return &UnknownGuardrailProfileError{
				Where: "guardrail.default_profile", Field: "guardrail.default_profile", Profile: def, Defined: names,
			}
		}
	}
	return nil
}

func (p GuardrailProfile) validate() error {
	if p.Enabled != nil {
		return errors.New("enabled " + errProfileForbiddenKey)
	}
	if p.HookFailMode != "" {
		return errors.New("hook_fail_mode " + errProfileForbiddenKey)
	}
	if err := validateGuardrailMode(p.Mode); err != nil {
		return err
	}
	if err := validateGuardrailLevel("block_at", p.BlockAt); err != nil {
		return err
	}
	if err := validateGuardrailLevel("alert_at", p.AlertAt); err != nil {
		return err
	}
	if p.HILT != nil {
		if err := validateGuardrailMinSeverity(p.HILT.MinSeverity); err != nil {
			return err
		}
	}
	connectors := make([]string, 0, len(p.Connectors))
	for name := range p.Connectors {
		connectors = append(connectors, name)
	}
	sort.Strings(connectors)
	seen := make(map[string]string, len(connectors))
	for _, name := range connectors {
		if strings.TrimSpace(name) == "" {
			return errors.New("connectors: empty connector name is not allowed")
		}
		if norm := normalizeConnectorKey(name); norm != "" {
			if prev, dup := seen[norm]; dup {
				return fmt.Errorf("connectors: %q and %q refer to the same connector %q; keep only one", prev, name, norm)
			}
			seen[norm] = name
		}
		pc := p.Connectors[name]
		if pc.Enabled != nil {
			return fmt.Errorf("connectors[%q]: enabled %s", name, errProfileForbiddenKey)
		}
		if pc.HookFailMode != "" {
			return fmt.Errorf("connectors[%q]: hook_fail_mode %s", name, errProfileForbiddenKey)
		}
		if err := validateGuardrailMode(pc.Mode); err != nil {
			return fmt.Errorf("connectors[%q]: %w", name, err)
		}
		if err := validateGuardrailLevel("block_at", pc.BlockAt); err != nil {
			return fmt.Errorf("connectors[%q]: %w", name, err)
		}
		if err := validateGuardrailLevel("alert_at", pc.AlertAt); err != nil {
			return fmt.Errorf("connectors[%q]: %w", name, err)
		}
		if pc.HILT != nil {
			if err := validateGuardrailMinSeverity(pc.HILT.MinSeverity); err != nil {
				return fmt.Errorf("connectors[%q]: %w", name, err)
			}
		}
	}
	return nil
}

// DerivedForProfile returns the effective configuration for subjects of the
// named profile: a deep copy of c with the profile's overrides applied. The
// empty name returns c unchanged.
//
// Every set profile field is written over guardrail.*, over every
// guardrail.connectors entry, and over application_protection.guardrail and
// its connector overlays, so the existing Effective*ForConnector resolvers
// yield the documented precedence:
//
//	profile.connectors[c] > profile field > guardrail.connectors[c] >
//	application_protection overlay > global guardrail.*
//
// profile.connectors[c] is layered by the resolvers themselves
// (policyOverride), so a profile can tune a connector without making it a
// member of guardrail.connectors. A profile mode also replaces the legacy
// per-connector hook mode (claude_code.mode, codex.mode, connector_hooks)
// for its subjects. enabled and hook_fail_mode are never copied: both are
// baked into the installed hooks. Connector membership, enablement and hook
// fail mode therefore keep reading the base configuration.
//
// The result is read-only. It must not be cloned through YAML or JSON, which
// drops the unexported profile connector layer.
func (c *Config) DerivedForProfile(name string) (*Config, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return c, nil
	}
	if c == nil {
		return nil, fmt.Errorf("guardrail profile %q: configuration is unavailable", name)
	}
	profile, ok := c.Guardrail.Profiles[name]
	if !ok {
		return nil, fmt.Errorf("guardrail profile %q is not defined", name)
	}
	base, err := copyConfigSharingProfiles(c)
	if err != nil {
		return nil, fmt.Errorf("guardrail profile %q: %w", name, err)
	}
	return deriveProfileFrom(base, name, profile), nil
}

// deriveProfileFrom applies profile to a shallow copy of base, a private
// copy of the configuration (copyConfigSharingProfiles) that every profile
// derived from it shares read-only. applyGuardrailProfile writes entries of
// guardrail.connectors, application_protection.connectors and
// connector_hooks, so the copy gets its own of those maps. One copy for all
// profiles instead of one each: with 1,000 profiles the copies took a fifth
// of the gateway start (GAP-0276).
func deriveProfileFrom(base *Config, name string, profile GuardrailProfile) *Config {
	out := *base
	out.Guardrail.Connectors = maps.Clone(base.Guardrail.Connectors)
	out.ApplicationProtection.Connectors = maps.Clone(base.ApplicationProtection.Connectors)
	out.ConnectorHooks = maps.Clone(base.ConnectorHooks)
	applyGuardrailProfile(&out, profile)
	out.Guardrail.profileName = name
	return &out
}

// DerivedGuardrailProfile is one precomputed profile: its derived
// configuration and the digest of its derived guardrail policy.
type DerivedGuardrailProfile struct {
	Name   string
	Config *Config
	Digest string
	// Sandbox is the profile's sandbox floor F: sandbox.admin tightened
	// by the profile's sandbox section. SandboxDigest is "sha256:..." of
	// F's canonical JSON and the content of every pack it references.
	Sandbox             SandboxAdminConfig
	SandboxDigest       string
	policySandboxDigest string
}

// DeriveGuardrailProfiles derives every profile in guardrail.profiles. The
// gateway calls it at load and on every reload; nil means no profiles.
func (c *Config) DeriveGuardrailProfiles() (map[string]DerivedGuardrailProfile, error) {
	if c == nil || len(c.Guardrail.Profiles) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(c.Guardrail.Profiles))
	for name := range c.Guardrail.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	base, err := copyConfigSharingProfiles(c)
	if err != nil {
		return nil, fmt.Errorf("guardrail profiles: %w", err)
	}
	out := make(map[string]DerivedGuardrailProfile, len(names))
	for _, name := range names {
		profile := c.Guardrail.Profiles[name]
		derived := deriveProfileFrom(base, name, profile)
		floor, floorDigest, err := c.SandboxFloor(name)
		if err != nil {
			return nil, fmt.Errorf("guardrail profile %q: %w", name, err)
		}
		// Only a profile with its own sandbox section digests it, so the
		// digest of every other profile is unchanged.
		sandboxDigest := ""
		if profile.Sandbox != nil {
			sandboxDigest = floorDigest
		}
		digest, err := guardrailPolicyDigest(derived, sandboxDigest, nil)
		if err != nil {
			return nil, fmt.Errorf("guardrail profile %q: %w", name, err)
		}
		out[name] = DerivedGuardrailProfile{Name: name, Config: derived, Digest: digest, Sandbox: floor, SandboxDigest: floorDigest, policySandboxDigest: sandboxDigest}
	}
	return out, nil
}

// guardrailPolicyDigestView is the canonical form of a derived guardrail
// block that a profile digest covers: every value a profile can change and
// every value it inherits from. Secret-bearing guardrail settings (the
// upstream and judge LLM blocks) are deliberately left out, so a digest never
// commits to a credential.
type guardrailPolicyDigestView struct {
	Version               int                                    `json:"v"`
	Mode                  string                                 `json:"mode"`
	BlockAt               string                                 `json:"block_at"`
	AlertAt               string                                 `json:"alert_at"`
	HILT                  HILTConfig                             `json:"hilt"`
	RulePackDir           string                                 `json:"rule_pack_dir"`
	RulePack              string                                 `json:"rule_pack,omitempty"`
	Rules                 *GuardrailRulesConfig                  `json:"rules,omitempty"`
	ProfileRules          *GuardrailRulesConfig                  `json:"profile_rules,omitempty"`
	BlockMessage          string                                 `json:"block_message"`
	Connectors            map[string]PerConnectorGuardrailConfig `json:"connectors"`
	ProfileConnectors     map[string]PerConnectorGuardrailConfig `json:"profile_connectors"`
	AutoProtectionEnabled bool                                   `json:"application_protection_enabled"`
	AutoProtection        PerConnectorGuardrailConfig            `json:"application_protection"`
	AutoConnectors        map[string]PerConnectorGuardrailConfig `json:"application_protection_connectors"`
	HookModes             map[string]string                      `json:"hook_modes"`
	// Sandbox is the profile's sandbox floor digest (Config.SandboxFloor),
	// set only for a profile with a sandbox section.
	Sandbox string `json:"sandbox,omitempty"`
	// CiscoTrustLevel is guardrail.cisco_trust_level when it is not the
	// default (full): it decides whether Cisco AI Defense verdicts block, so
	// a policy that changed only it digested the same (GAP-0934). The
	// default is left out, so the digest of a policy at full is unchanged.
	CiscoTrustLevel string `json:"cisco_trust_level,omitempty"`
	// Cascade and ProfileCascade are guardrail.cascade and the profile's
	// own cascade scope, left out when unset so the digest of a policy
	// without them is unchanged.
	Cascade        *CascadeConfig `json:"cascade,omitempty"`
	ProfileCascade *CascadeScope  `json:"profile_cascade,omitempty"`
}

// GuardrailPolicyDigest returns "sha256:" + the hex SHA-256 of the canonical
// JSON of cfg's guardrail policy (see guardrailPolicyDigestView). Map keys
// marshal sorted and struct fields in declaration order, so equal policies
// always yield the same digest.
func GuardrailPolicyDigest(cfg *Config) (string, error) {
	return guardrailPolicyDigest(cfg, "", nil)
}

// GuardrailPolicyDigestWithPathRewrite computes the bundle form of the
// guardrail component. The caller rewrites paths only for hashing; the live
// config still names the directory from which rule packs are loaded.
func GuardrailPolicyDigestWithPathRewrite(cfg *Config, rewrite func(string) string) (string, error) {
	return guardrailPolicyDigest(cfg, "", rewrite)
}

// DigestWithPathRewrite computes the bundle form of a derived profile digest,
// retaining the sandbox component that was already derived from its source.
func (p DerivedGuardrailProfile) DigestWithPathRewrite(rewrite func(string) string) (string, error) {
	return guardrailPolicyDigest(p.Config, p.policySandboxDigest, rewrite)
}

// guardrailPolicyDigest is GuardrailPolicyDigest with a profile's sandbox
// floor digest ("" for none).
func guardrailPolicyDigest(cfg *Config, sandboxDigest string, rewrite func(string) string) (string, error) {
	if cfg == nil {
		return "", errors.New("guardrail policy digest: configuration is unavailable")
	}
	// The digest covers no other profile, so another profile's
	// steering_enabled does not decide what a false here means.
	covered := *cfg
	covered.Guardrail.Profiles = nil
	cfg = covered.WithoutSteeringOff()
	g := cfg.Guardrail
	view := guardrailPolicyDigestView{
		Version:               1,
		Mode:                  strings.TrimSpace(g.Mode),
		BlockAt:               canonicalGuardrailLevel(g.BlockAt),
		AlertAt:               canonicalGuardrailLevel(g.AlertAt),
		HILT:                  g.HILT,
		RulePackDir:           g.RulePackDir,
		RulePack:              g.RulePack,
		ProfileRules:          g.profileRules,
		BlockMessage:          g.BlockMessage,
		Connectors:            digestConnectors(g.Connectors),
		AutoProtectionEnabled: cfg.ApplicationProtection.Enabled,
		AutoProtection:        cfg.ApplicationProtection.Guardrail,
		HookModes: map[string]string{
			"claude_code": cfg.ClaudeCode.Mode,
			"codex":       cfg.Codex.Mode,
		},
		Sandbox: sandboxDigest,
	}
	if level := g.EffectiveCiscoTrustLevel(); level != CiscoTrustFull {
		view.CiscoTrustLevel = level
	}
	if rewrite != nil {
		view.RulePackDir = rewrite(view.RulePackDir)
	}
	if !g.Rules.IsZero() {
		rules := g.Rules
		view.Rules = &rules
	}
	if !g.Cascade.IsZero() {
		cascade := g.Cascade
		view.Cascade = &cascade
	}
	view.ProfileCascade = g.profileCascade
	if len(g.profileConnectors) > 0 {
		view.ProfileConnectors = g.profileConnectors
	}
	if len(cfg.ApplicationProtection.Connectors) > 0 {
		view.AutoConnectors = make(map[string]PerConnectorGuardrailConfig, len(cfg.ApplicationProtection.Connectors))
		for name, pc := range cfg.ApplicationProtection.Connectors {
			view.AutoConnectors[name] = pc.Guardrail
		}
	}
	for name, hook := range cfg.ConnectorHooks {
		view.HookModes["connector_hooks."+name] = hook.Mode
	}
	data, err := json.Marshal(view)
	if err != nil {
		return "", fmt.Errorf("guardrail policy digest: %w", err)
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// digestConnectors is the connector overrides with enabled: true cleared
// (true is the default, so it digests like the unset key, GAP-0032) and the
// block_at and alert_at levels upper-cased.
func digestConnectors(in map[string]PerConnectorGuardrailConfig) map[string]PerConnectorGuardrailConfig {
	if len(in) == 0 {
		return in
	}
	out := make(map[string]PerConnectorGuardrailConfig, len(in))
	for name, pc := range in {
		if pc.Enabled != nil && *pc.Enabled {
			pc.Enabled = nil
		}
		// The levels take any case, as the global ones do (GAP-0329).
		pc.BlockAt, pc.AlertAt = canonicalGuardrailLevel(pc.BlockAt), canonicalGuardrailLevel(pc.AlertAt)
		out[name] = pc
	}
	return out
}

// WithoutSteeringOff is c as a digest covers it: while no rules scope sets
// steering_enabled true, a copy without any steering_enabled: false, because
// steering is off with the key unset too. Under a true a false can turn a
// scope off, so c is returned as written.
func (c *Config) WithoutSteeringOff() *Config {
	on, off := false, false
	unset := func(rules *GuardrailRulesConfig) *GuardrailRulesConfig {
		if rules == nil || rules.SteeringEnabled == nil {
			return rules
		}
		on, off = on || *rules.SteeringEnabled, true
		without := *rules
		without.SteeringEnabled = nil
		if without.IsZero() {
			return nil
		}
		return &without
	}
	unsetEach := func(connectors map[string]PerConnectorGuardrailConfig) map[string]PerConnectorGuardrailConfig {
		out := maps.Clone(connectors)
		for name, connector := range out {
			connector.Rules = unset(connector.Rules)
			out[name] = connector
		}
		return out
	}
	out := *c
	g, automatic := &out.Guardrail, &out.ApplicationProtection
	unset(&g.Rules)
	g.Rules.SteeringEnabled = nil
	g.profileRules = unset(g.profileRules)
	g.Connectors, g.profileConnectors = unsetEach(g.Connectors), unsetEach(g.profileConnectors)
	g.Profiles = maps.Clone(g.Profiles)
	for name, profile := range g.Profiles {
		profile.Rules, profile.Connectors = unset(profile.Rules), unsetEach(profile.Connectors)
		g.Profiles[name] = profile
	}
	automatic.Guardrail.Rules = unset(automatic.Guardrail.Rules)
	automatic.Connectors = maps.Clone(automatic.Connectors)
	for name, connector := range automatic.Connectors {
		connector.Guardrail.Rules = unset(connector.Guardrail.Rules)
		automatic.Connectors[name] = connector
	}
	if on || !off {
		return c
	}
	return &out
}

// HILTBlockedByThreshold reports a valid but inert approval setting. Blocking
// takes precedence over confirmation, so no finding at or above min_severity
// can reach an approval prompt when the block threshold is at or below it.
// Callers pass the resolved block level, including the selected pack default.
func HILTBlockedByThreshold(hilt HILTConfig, blockAt string) bool {
	if !hilt.Enabled {
		return false
	}
	rank := func(level string) int {
		switch canonicalGuardrailLevel(level) {
		case "LOW":
			return 1
		case "MEDIUM":
			return 2
		case "HIGH":
			return 3
		case "CRITICAL":
			return 4
		default:
			return 0
		}
	}
	minimum := rank(hilt.MinSeverity)
	if minimum == 0 {
		minimum = rank("HIGH")
	}
	return rank(blockAt) > 0 && minimum >= rank(blockAt)
}

// policyFields returns the profile's policy fields in the per-connector
// shape the overlay helpers take.
func (p GuardrailProfile) policyFields() PerConnectorGuardrailConfig {
	return PerConnectorGuardrailConfig{
		Mode:         p.Mode,
		HILT:         p.HILT,
		BlockMessage: p.BlockMessage,
		RulePackDir:  p.RulePackDir,
		RulePack:     p.RulePack,
		BlockAt:      p.BlockAt,
		AlertAt:      p.AlertAt,
	}
}

// overlayGuardrailPolicy writes every set policy field of src over dst.
// withLevels false skips block_at and alert_at, which the
// application_protection overlays do not support. enabled and
// hook_fail_mode are never copied.
func overlayGuardrailPolicy(dst, src PerConnectorGuardrailConfig, withLevels bool) PerConnectorGuardrailConfig {
	if mode := strings.TrimSpace(src.Mode); mode != "" {
		dst.Mode = mode
	}
	if src.HILT != nil {
		hilt := *src.HILT
		dst.HILT = &hilt
	}
	if src.BlockMessage != "" {
		dst.BlockMessage = src.BlockMessage
	}
	// One scope selects one pack: a rule_pack replaces an inherited
	// rule_pack_dir and the other way round.
	if strings.TrimSpace(src.RulePackDir) != "" {
		dst.RulePackDir = src.RulePackDir
		dst.RulePack = ""
	}
	if strings.TrimSpace(src.RulePack) != "" {
		dst.RulePack = src.RulePack
		dst.RulePackDir = ""
	}
	if withLevels {
		if level := canonicalGuardrailLevel(src.BlockAt); level != "" {
			dst.BlockAt = level
		}
		if level := canonicalGuardrailLevel(src.AlertAt); level != "" {
			dst.AlertAt = level
		}
	}
	return dst
}

// applyGuardrailProfile writes profile over a deep copy (see
// DerivedForProfile).
func applyGuardrailProfile(out *Config, profile GuardrailProfile) {
	fields := profile.policyFields()
	g := &out.Guardrail
	if mode := strings.TrimSpace(fields.Mode); mode != "" {
		g.Mode = mode
	}
	if fields.HILT != nil {
		g.HILT = *fields.HILT
	}
	if fields.BlockMessage != "" {
		g.BlockMessage = fields.BlockMessage
	}
	if strings.TrimSpace(fields.RulePackDir) != "" {
		g.RulePackDir = fields.RulePackDir
		g.RulePack = ""
	}
	if strings.TrimSpace(fields.RulePack) != "" {
		g.RulePack = fields.RulePack
		g.RulePackDir = ""
	}
	g.profileRules = nil
	if profile.Rules != nil && !profile.Rules.IsZero() {
		rules := *profile.Rules
		g.profileRules = &rules
	}
	if level := canonicalGuardrailLevel(fields.BlockAt); level != "" {
		g.BlockAt = level
	}
	if level := canonicalGuardrailLevel(fields.AlertAt); level != "" {
		g.AlertAt = level
	}
	for name, pc := range g.Connectors {
		g.Connectors[name] = overlayGuardrailPolicy(pc, fields, true)
	}
	ap := &out.ApplicationProtection
	ap.Guardrail = overlayGuardrailPolicy(ap.Guardrail, fields, false)
	for name, pc := range ap.Connectors {
		pc.Guardrail = overlayGuardrailPolicy(pc.Guardrail, fields, false)
		ap.Connectors[name] = pc
	}
	g.profileCascade = profile.Cascade
	g.profileMode = strings.TrimSpace(fields.Mode)
	if g.profileMode != "" {
		clearHookModes(out, "")
	}
	g.profileConnectors = nil
	for name, pc := range profile.Connectors {
		key := normalizeConnectorKey(name)
		if key == "" {
			continue
		}
		if g.profileConnectors == nil {
			g.profileConnectors = make(map[string]PerConnectorGuardrailConfig, len(profile.Connectors))
		}
		entry := overlayGuardrailPolicy(PerConnectorGuardrailConfig{}, pc, true)
		entry.Rules = pc.Rules
		entry.Cascade = pc.Cascade
		g.profileConnectors[key] = entry
		if strings.TrimSpace(pc.Mode) != "" {
			clearHookModes(out, key)
		}
	}
}

// clearHookModes resets the legacy per-connector hook mode (claude_code.mode,
// codex.mode, connector_hooks.<c>.mode) to inherit, for one normalized
// connector or, with "", for all, so the guardrail chain carrying the
// profile's mode decides.
func clearHookModes(out *Config, connector string) {
	if connector == "" || connector == "claudecode" {
		out.ClaudeCode.Mode = ""
	}
	if connector == "" || connector == "codex" {
		out.Codex.Mode = ""
	}
	for name, hook := range out.ConnectorHooks {
		if connector == "" || normalizeConnectorKey(name) == connector {
			hook.Mode = ""
			out.ConnectorHooks[name] = hook
		}
	}
}

// policyOverride is connectorOverride plus, on a derived configuration, the
// profile's own connectors[c] entry, which wins field by field. Connector
// membership (HasConnector), enablement and hook fail mode keep reading
// connectorOverride: a profile never changes which hooks are installed.
func (g *GuardrailConfig) policyOverride(connector string) (PerConnectorGuardrailConfig, bool) {
	pc, ok := g.connectorOverride(connector)
	if g == nil || len(g.profileConnectors) == 0 {
		return pc, ok
	}
	if profile, hit := g.profileConnectors[normalizeConnectorKey(connector)]; hit && strings.TrimSpace(connector) != "" {
		return overlayGuardrailPolicy(pc, profile, true), true
	}
	return pc, ok
}

// ProfileModeForConnector is the guardrail mode the profile of a derived
// configuration sets itself for connector: its connectors[c].mode, else its
// mode. It is "" when the profile sets neither and on a configuration that
// is not derived for a profile, where the mode comes from the global
// settings alone.
func (g *GuardrailConfig) ProfileModeForConnector(connector string) string {
	if g == nil {
		return ""
	}
	if strings.TrimSpace(connector) != "" {
		if pc, ok := g.profileConnectors[normalizeConnectorKey(connector)]; ok {
			if mode := strings.TrimSpace(pc.Mode); mode != "" {
				return mode
			}
		}
	}
	return g.profileMode
}

// profileConnectorOverlay layers the profile's connectors[c] entry over an
// application_protection overlay. block_at and alert_at stay with the
// guardrail chain, which reads them through policyOverride.
func (g *GuardrailConfig) profileConnectorOverlay(connector string, overlay PerConnectorGuardrailConfig) PerConnectorGuardrailConfig {
	if g == nil || len(g.profileConnectors) == 0 || strings.TrimSpace(connector) == "" {
		return overlay
	}
	if profile, hit := g.profileConnectors[normalizeConnectorKey(connector)]; hit {
		return overlayGuardrailPolicy(overlay, profile, false)
	}
	return overlay
}

// copyConfigSharingProfiles is DeepCopy for a derived configuration:
// the copy shares c's profile table and assignments instead of copying
// them. A derived configuration is read-only, and the copy used to carry
// every profile again, so deriving P profiles copied P tables of P
// profiles (500 profiles took 4 s, 1000 took 17 s and 2000 took 68 s, at
// every start and reload of the gateway).
func copyConfigSharingProfiles(c *Config) (*Config, error) {
	slim := *c
	slim.Guardrail.Profiles, slim.Guardrail.ProfileAssignments = nil, nil
	out, err := slim.DeepCopy()
	if err != nil {
		return nil, err
	}
	out.Guardrail.Profiles, out.Guardrail.ProfileAssignments = c.Guardrail.Profiles, c.Guardrail.ProfileAssignments
	return out, nil
}

// DeepCopy copies c through JSON, which keeps nil and empty maps and slices
// apart; the cloneConfig of the gateway and every derived profile use it.
// JSON drops the standalone AI Defense credential binding Load records, so
// it is copied explicitly: without it a copy took the AI Defense key from
// api_key_env in the service environment instead of the protected credential
// (GAP-1483).
func (c *Config) DeepCopy() (*Config, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("copy configuration: %w", err)
	}
	var out Config
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("copy configuration: %w", err)
	}
	out.legacyOpenShellPackDir = c.legacyOpenShellPackDir
	out.offlineInspection = c.offlineInspection
	out.openClawNotInstalled = c.openClawNotInstalled
	out.offlineVendorPolicyDir, out.offlineVendorPolicyRoot = c.offlineVendorPolicyDir, c.offlineVendorPolicyRoot
	// The custom_packs verdict the loader recorded belongs to the load, not to
	// the copy: a copy never re-reads a folder that has changed since.
	out.Guardrail.customPackBase, out.Guardrail.customRulePackChecks = c.Guardrail.customPackBase, maps.Clone(c.Guardrail.customRulePackChecks)
	// The verified policy module and the fallback verdict belong to the load,
	// like the custom_packs verdict.
	out.Guardrail.Cascade.policySource, out.Guardrail.Cascade.invalid = c.Guardrail.Cascade.policySource, c.Guardrail.Cascade.invalid
	out.Guardrail.Cascade.ignored, out.Guardrail.Cascade.candidateErr = c.Guardrail.Cascade.ignored, c.Guardrail.Cascade.candidateErr
	aid := c.CiscoAIDefense
	out.CiscoAIDefense.aiDefenseGeneration = aid.aiDefenseGeneration
	out.CiscoAIDefense.aoProxyEndpoint = aid.aoProxyEndpoint
	out.CiscoAIDefense.protectedCredentialRequired = aid.protectedCredentialRequired
	out.CiscoAIDefense.protectedCredential, out.CiscoAIDefense.protectedSecretsDir = aid.protectedCredential, aid.protectedSecretsDir
	// Preserve whether emergency_stop was explicitly declared in YAML so
	// managed startup reconcile (diffConfigs) does not see a spurious change
	// against DeepCopy() when emergency_stop: is present in managed config.yaml.
	out.EmergencyStop.declared = c.EmergencyStop.declared
	return &out, nil
}
