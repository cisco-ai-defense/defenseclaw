// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package configcatalog builds the machine-readable catalogs a management
// console ingests for one DefenseClaw release: the settings catalog, every
// config.yaml key from the configuration schema with its scope and the reason
// a bundle may not set it, and the rules catalog, every rule of the shipped
// rule packs with its presets and can-block class. cmd/generate-config-catalogs
// writes both under schemas/config/catalog/ and make check-catalogs fails on
// drift.
package configcatalog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
)

// GeneratorVersion changes when the catalog format or a derivation rule
// changes, so a consumer can tell two catalogs of one release apart.
const GeneratorVersion = 1

// Scopes of a setting.
const (
	ScopeMachine = "machine"
	ScopeProfile = "profile"
	ScopeBoth    = "both"
)

// Reasons a bundle never sets a key. The console shows such a key read-only,
// as set on the device.
const (
	LockedInlineSecret   = "inline_secret"
	LockedEnvSecret      = "env_secret"
	LockedPinned         = "pinned"
	LockedDeviceIdentity = "device_identity"
	LockedRemovedInV9    = "removed_in_v9"
)

// Profile override modes.
const (
	OverrideReplace = "replace"
	OverrideTighten = "tighten_only"
)

// SettingsCatalog is the settings catalog document.
type SettingsCatalog struct {
	Meta     SettingsMeta   `json:"_meta"`
	Settings []Setting      `json:"settings"`
	Defs     map[string]any `json:"$defs"`
}

// SettingsMeta identifies the schema and release a settings catalog
// describes.
type SettingsMeta struct {
	Generator        string         `json:"generator"`
	GeneratorVersion int            `json:"generator_version"`
	ProductVersion   string         `json:"product_version"`
	BaselineRelease  string         `json:"baseline_release"`
	SchemaPath       string         `json:"schema_path"`
	SchemaID         string         `json:"schema_id"`
	SchemaSHA256     string         `json:"schema_sha256"`
	ConfigVersion    int            `json:"config_version"`
	Counts           SettingsCounts `json:"counts"`
}

// SettingsCounts summarises the catalog.
type SettingsCounts struct {
	Settings   int            `json:"settings"`
	Leaves     int            `json:"leaves"`
	Lists      int            `json:"object_lists"`
	Scope      map[string]int `json:"scope"`
	Locked     map[string]int `json:"locked"`
	Unreleased int            `json:"unreleased"`
}

// Setting is one config.yaml key.
type Setting struct {
	Path string `json:"path"`
	// Kind is the editor shape: boolean, integer, number, string, enum,
	// duration, env_name, credential, string_list, enum_list,
	// credential_list, map, object, object_list, union or json.
	Kind string `json:"kind"`
	// Type is the JSON Schema type (a string, a list, or null for a union
	// without one).
	Type        any            `json:"type"`
	ValueSchema any            `json:"value_schema"`
	Default     any            `json:"default,omitempty"`
	Enum        []any          `json:"enum,omitempty"`
	Constraints map[string]any `json:"constraints,omitempty"`
	Description string         `json:"description,omitempty"`
	Scope       string         `json:"scope"`
	// ProfileOverride is how a guardrail profile may set the key: replace
	// the machine value, or only tighten it (routing and sandbox). Empty for
	// a machine-only key.
	ProfileOverride string `json:"profile_override,omitempty"`
	// ProfilePath is the profile form of a scope "both" key.
	ProfilePath  string `json:"profile_path,omitempty"`
	LockedReason any    `json:"locked_reason"`
	LockedSource string `json:"locked_source,omitempty"`
	// MinProductVersion is the first release whose schema has the key; null
	// for a key no release has yet.
	MinProductVersion any  `json:"min_product_version"`
	RemovedIn         any  `json:"removed_in"`
	SecretReference   bool `json:"secret_reference"`
	Deprecated        bool `json:"deprecated"`
}

// SettingsInput is what BuildSettings reads.
type SettingsInput struct {
	Schema     []byte
	SchemaPath string
	History    *History
	// ProductVersion stamps a release build: keys no recorded release has
	// get it as their minimum version. Empty for the committed catalog.
	ProductVersion string
}

// constraintKeywords are the JSON Schema keywords copied into constraints.
var constraintKeywords = []string{
	"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
	"minLength", "maxLength", "pattern", "format",
	"minItems", "maxItems", "uniqueItems", "minProperties", "maxProperties",
}

// BuildSettings flattens the configuration schema and classifies every key.
func BuildSettings(in SettingsInput) (*SettingsCatalog, error) {
	var root schemaNode
	if err := json.Unmarshal(in.Schema, &root); err != nil {
		return nil, fmt.Errorf("parse schema: %w", err)
	}
	leaves, err := flattenSchema(root)
	if err != nil {
		return nil, err
	}
	removedV9, err := v9RemovedPaths(root)
	if err != nil {
		return nil, err
	}
	paths := make(map[string]bool, len(leaves))
	for p := range leaves {
		paths[p] = true
	}
	locks, err := newLockRules(paths)
	if err != nil {
		return nil, err
	}
	history := in.History
	if history == nil {
		history = &History{Introduced: map[string]string{}}
	}

	counts := SettingsCounts{Scope: map[string]int{}, Locked: map[string]int{}}
	settings := make([]Setting, 0, len(leaves))
	for _, p := range sortedKeys(leaves) {
		l := leaves[p]
		s := Setting{
			Path:        p,
			Kind:        l.kind,
			Type:        jsonType(l, root),
			ValueSchema: l.raw,
			Default:     l.resolved["default"],
			Enum:        l.enum,
			Description: strings.TrimSpace(stringOf(l.resolved["description"])),
			RemovedIn:   l.removedIn,
			Deprecated:  l.deprecated,
		}
		for _, k := range constraintKeywords {
			if v, ok := l.resolved[k]; ok {
				if s.Constraints == nil {
					s.Constraints = map[string]any{}
				}
				s.Constraints[k] = v
			}
		}
		if s.RemovedIn == nil && removedV9.covers(p) {
			s.RemovedIn = float64(config.ConfigVersionV9)
		}
		s.Scope, s.ProfilePath, s.ProfileOverride = scopeOf(p, paths)
		if reason, source := locks.classify(p, s.RemovedIn); reason != "" {
			s.LockedReason, s.LockedSource = reason, source
			counts.Locked[reason]++
		} else {
			counts.Locked["none"]++
		}
		s.SecretReference = secretReference(p, l)
		if v, ok := history.Introduced[p]; ok {
			s.MinProductVersion = v
		} else if in.ProductVersion != "" {
			s.MinProductVersion = in.ProductVersion
		} else {
			counts.Unreleased++
		}
		counts.Scope[s.Scope]++
		if l.kind == "object_list" {
			counts.Lists++
		} else {
			counts.Leaves++
		}
		settings = append(settings, s)
	}
	counts.Settings = len(settings)

	sum := sha256.Sum256(in.Schema)
	defs, _ := root["$defs"].(map[string]any)
	return &SettingsCatalog{
		Meta: SettingsMeta{
			Generator:        "cmd/generate-config-catalogs",
			GeneratorVersion: GeneratorVersion,
			ProductVersion:   in.ProductVersion,
			BaselineRelease:  history.Latest(),
			SchemaPath:       in.SchemaPath,
			SchemaID:         stringOf(root["$id"]),
			SchemaSHA256:     hex.EncodeToString(sum[:]),
			ConfigVersion:    config.MaxSupportedConfigVersion,
			Counts:           counts,
		},
		Settings: settings,
		Defs:     defs,
	}, nil
}

func stringOf(v any) string {
	s, _ := v.(string)
	return s
}

// jsonType is the key's JSON Schema type; for a oneOf/anyOf without one, the
// sorted types its variants allow (a const or enum gives its values' type).
func jsonType(l *leaf, root schemaNode) any {
	if t, ok := l.resolved["type"]; ok {
		return t
	}
	seen := map[string]bool{}
	for _, v := range l.enum {
		seen[valueType(v)] = true
	}
	variantTypes(l.resolved, root, seen, 0)
	if len(seen) == 0 {
		return nil
	}
	types := sortedKeys(seen)
	if len(types) == 1 {
		return types[0]
	}
	return types
}

func variantTypes(n schemaNode, root schemaNode, seen map[string]bool, depth int) {
	if depth > maxFlattenDepth {
		return
	}
	for _, k := range []string{"oneOf", "anyOf"} {
		list, _ := n[k].([]any)
		for _, v := range list {
			m, _ := v.(map[string]any)
			m = resolveRef(m, root)
			switch t := m["type"].(type) {
			case string:
				seen[t] = true
				continue
			case []any:
				for _, x := range t {
					seen[stringOf(x)] = true
				}
				continue
			}
			if c, ok := m["const"]; ok {
				seen[valueType(c)] = true
				continue
			}
			if e, ok := m["enum"].([]any); ok {
				for _, x := range e {
					seen[valueType(x)] = true
				}
				continue
			}
			variantTypes(m, root, seen, depth+1)
		}
	}
}

// resolveRef follows a local $ref chain; sibling keywords are dropped, which
// is enough for reading a type.
func resolveRef(m map[string]any, root schemaNode) map[string]any {
	defs, _ := root["$defs"].(map[string]any)
	for i := 0; i < maxFlattenDepth; i++ {
		ref, ok := m["$ref"].(string)
		if !ok {
			return m
		}
		target, _ := defs[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
		if target == nil {
			return m
		}
		m = target
	}
	return m
}

func valueType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		if x == float64(int64(x)) {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	}
	return "object"
}

const profilePrefix = "guardrail.profiles.<key>."

// profileTwins maps a machine key prefix to its guardrail profile form. A
// profile (internal/config/guardrail_profiles.go: GuardrailProfile) carries
// the guardrail levels, rules and messages, cascade, routing (tightening
// routing.*, TightenRoutingPolicy) and sandbox (tightening openshell.admin,
// TightenSandboxAdmin), each also per connector.
var profileTwins = []struct{ machine, profile string }{
	{"guardrail.connectors.<key>.", profilePrefix + "connectors.<key>."},
	{"routing.", profilePrefix + "routing."},
	{"openshell.admin.", profilePrefix + "sandbox."},
	{"guardrail.", profilePrefix},
}

// scopeOf is the key's scope, its profile form and how a profile may set it.
func scopeOf(path string, paths map[string]bool) (scope, profilePath, override string) {
	if rest, ok := strings.CutPrefix(path, profilePrefix); ok {
		return ScopeProfile, "", profileOverride(rest)
	}
	if strings.HasPrefix(path, "guardrail.profiles.") || strings.HasPrefix(path, "guardrail.profile_assignments") ||
		path == "guardrail.default_profile" {
		// Profile selection is the machine's: it says which profile a
		// subject gets.
		return ScopeMachine, "", ""
	}
	for _, twin := range profileTwins {
		rest, ok := strings.CutPrefix(path, twin.machine)
		if !ok {
			continue
		}
		candidate := twin.profile + rest
		if paths[candidate] {
			return ScopeBoth, candidate, profileOverride(strings.TrimPrefix(candidate, profilePrefix))
		}
		break
	}
	return ScopeMachine, "", ""
}

// profileOverride is how a profile sets the key at rest (the path below
// guardrail.profiles.<key>.): routing and sandbox only tighten the machine
// floor.
func profileOverride(rest string) string {
	if strings.HasPrefix(rest, "routing.") || strings.HasPrefix(rest, "sandbox.") {
		return OverrideTighten
	}
	return OverrideReplace
}

// secretReference reports whether the key names a credential instead of
// holding one: a *_credential / credential key the bundle collects into
// secret_refs (enterprisebundle.IsConfigCredentialKey), or a value of the
// schema's credential name types.
func secretReference(path string, l *leaf) bool {
	if hasRef(l.refs, "credentialName", "secretCredentialRef") {
		return true
	}
	switch l.kind {
	case "credential", "credential_list":
		return true
	}
	return enterprisebundle.IsConfigCredentialKey(lastSegment(path))
}

// lastSegment is the last key name of path, without list markers.
func lastSegment(path string) string {
	seg := path[strings.LastIndex(path, ".")+1:]
	if i := strings.Index(seg, "["); i >= 0 {
		seg = seg[:i]
	}
	return seg
}

// lockRule is one never-bundled key pattern.
type lockRule struct {
	reason string
	// match is an exact path, a prefix ending in "." or "[" or "_", or a
	// regular expression in /.../.
	match  string
	re     *regexp.Regexp
	source string
}

func (r lockRule) matches(path string) bool {
	switch {
	case r.re != nil:
		return r.re.MatchString(path)
	case strings.HasSuffix(r.match, ".") || strings.HasSuffix(r.match, "_"):
		return strings.HasPrefix(path, r.match)
	}
	return path == r.match
}

// lockTable lists the keys a bundle never sets, by the DefenseClaw code that
// refuses or owns them. The first matching rule wins; removal in
// config_version 9 and inline secrets are checked by classify itself.
var lockTable = []lockRule{
	// Device identity and device-written state: the enrollment, not a
	// policy, sets them.
	{reason: LockedDeviceIdentity, match: "tenant_id", source: "enrollment identity; a bundle is bound to the device's tenant by its trust anchors (internal/enterprisebundle/verify.go: Verify, CodeTenantMismatch)"},
	{reason: LockedDeviceIdentity, match: "workspace_id", source: "enrollment identity (internal/config/config.go: Config.WorkspaceID)"},
	{reason: LockedDeviceIdentity, match: "gateway.device_key_file", source: "the device key the gateway signs with (internal/config/config.go: GatewayConfig.DeviceKeyFile)"},
	{reason: LockedDeviceIdentity, match: "enterprise.account_join.", source: "enrollment secret hashes and generation, provisioned by device enrollment (internal/config/account_join.go)"},
	{reason: LockedDeviceIdentity, match: "enterprise.cowork_vm_sensor.", source: "per-device sensor identity and package digests; the schema forces deployment_mode and enterprise.profile with it (schema allOf, internal/config/enterprise.go: EnterpriseCoworkVMSensorConfig)"},
	{reason: LockedDeviceIdentity, match: "registries.sources[].last_", source: "runtime state the device writes after a sync (schema $defs.registrySource)"},
	// Pinned by the managed lifecycle.
	{reason: LockedPinned, match: "config_version", source: "renderer-owned: config_version 9 (internal/config/observability_v8_types.go: MaxSupportedConfigVersion)"},
	{reason: LockedPinned, match: "deployment_mode", source: "must be managed_enterprise (internal/config/managed_standalone_validate.go: ValidateManagedStandaloneConfig)"},
	{reason: LockedPinned, match: "enterprise.profile", source: "must be standalone (internal/config/managed_standalone_validate.go: ValidateManagedStandaloneConfig)"},
	{reason: LockedPinned, match: "data_dir", source: "must be the managed layout's data folder (internal/config/managed_standalone_validate.go: ValidateManagedStandaloneConfig; internal/enterprisebundle/effective.go)"},
	{reason: LockedPinned, match: "gateway.api_bind", source: "must be 127.0.0.1 (internal/config/managed_standalone_validate.go: ValidateManagedStandaloneListener)"},
	{reason: LockedPinned, match: "gateway.api_port", source: "must be the socket unit's port on Linux and macOS; Windows Setup owns it (internal/config/managed_standalone_validate.go: ValidateManagedStandaloneListener)"},
	{reason: LockedPinned, match: "guardrail.host", source: "the guardrail proxy must bind to loopback on a managed host (internal/config/config.go: ValidateManagedGuardrailProxyBind)"},
	// Environment-variable secrets: a managed service never sees the
	// variable, so DefenseClaw refuses the name and asks for the
	// *_credential twin.
	{reason: LockedEnvSecret, match: `/^observability\.destinations\[kind=[a-z0-9_]+\]\.(token_env|bearer_env)$/`, source: "token_env and bearer_env are refused on a managed host (internal/config/managed_env_secret_refs.go: ScanManagedEnvSecretReferences); use token_credential or bearer_credential"},
	{reason: LockedEnvSecret, match: "routing.systemone.api_key_env", source: "refused on a managed host (internal/config/managed_routing_validate.go: validateManagedRouting); use routing.systemone.credential"},
	{reason: LockedEnvSecret, match: `/^routing\.(models\[\]|route_only\.upstreams\.<key>)\.bedrock\.(access_key_env|secret_key_env|session_token_env)$/`, source: "Bedrock *_env names are refused on a managed host (internal/config/managed_routing_validate.go: managedBedrockEnvRefusal); use the *_credential twin"},
}

type lockRules struct{ rules []lockRule }

// newLockRules compiles the table and refuses an entry that matches no key:
// a renamed key must not leave a stale lock behind.
func newLockRules(paths map[string]bool) (*lockRules, error) {
	out := &lockRules{rules: make([]lockRule, len(lockTable))}
	copy(out.rules, lockTable)
	for i := range out.rules {
		r := &out.rules[i]
		if strings.HasPrefix(r.match, "/") && strings.HasSuffix(r.match, "/") {
			r.re = regexp.MustCompile(strings.Trim(r.match, "/"))
		}
		matched := false
		for p := range paths {
			if r.matches(p) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("locked-key rule %q matches no schema key", r.match)
		}
	}
	return out, nil
}

// classify is the key's locked reason and its source, "" when a bundle may
// set it.
func (l *lockRules) classify(path string, removedIn any) (string, string) {
	if v, ok := removedIn.(float64); ok && int(v) <= config.MaxSupportedConfigVersion {
		return LockedRemovedInV9, fmt.Sprintf("removed in config_version %d (schema x-defenseclaw-removed-in and $defs.v9SourceConstraints); the renderer writes config_version %d", int(v), config.MaxSupportedConfigVersion)
	}
	for _, r := range l.rules {
		if r.reason != LockedEnvSecret && r.matches(path) {
			return r.reason, r.source
		}
	}
	if !strings.HasSuffix(path, "_env") && enterprisebundle.IsConfigSecretKey(lastSegment(path)) {
		return LockedInlineSecret, "a literal secret is refused in a bundle (internal/enterprisebundle/secrets.go: CheckInlineSecrets; internal/config/enterprise.go: standaloneInlineSecrets); name an enterprise credential instead"
	}
	for _, r := range l.rules {
		if r.reason == LockedEnvSecret && r.matches(path) {
			return r.reason, r.source
		}
	}
	return "", ""
}

// removedPaths are the key prefixes $defs.v9SourceConstraints forbids.
type removedPaths []string

func (r removedPaths) covers(path string) bool {
	for _, p := range r {
		if path == p || strings.HasPrefix(path, p+".") || strings.HasPrefix(path, p+"[") {
			return true
		}
	}
	return false
}

// v9RemovedPaths walks $defs.v9SourceConstraints, whose false properties are
// the v8 keys a config_version 9 source may not carry.
func v9RemovedPaths(root schemaNode) (removedPaths, error) {
	defs, _ := root["$defs"].(map[string]any)
	constraints, ok := defs["v9SourceConstraints"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("schema has no $defs.v9SourceConstraints")
	}
	var out removedPaths
	var walk func(prefix string, n map[string]any)
	walk = func(prefix string, n map[string]any) {
		if props, ok := n["properties"].(map[string]any); ok {
			for _, k := range sortedKeys(props) {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				switch v := props[k].(type) {
				case bool:
					if !v {
						out = append(out, p)
					}
				case map[string]any:
					walk(p, v)
				}
			}
		}
		if items, ok := n["items"].(map[string]any); ok {
			walk(prefix+"[]", items)
		}
		if ap, ok := n["additionalProperties"].(map[string]any); ok {
			walk(prefix+".<key>", ap)
		}
	}
	walk("", constraints)
	sort.Strings(out)
	return out, nil
}
