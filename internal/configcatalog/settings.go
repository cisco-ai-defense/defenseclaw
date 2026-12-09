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
	"slices"
	"sort"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
)

// GeneratorVersion changes when the catalog format or a derivation rule
// changes, so a consumer can tell two catalogs of one release apart.
const GeneratorVersion = 8

// Scopes of a setting.
const (
	ScopeMachine = "machine"
	ScopeProfile = "profile"
	ScopeBoth    = "both"
)

// Reasons a bundle never sets a key. The console shows such a key read-only,
// as set on the device.
const (
	LockedInlineSecret             = "inline_secret"
	LockedEnvSecret                = "env_secret"
	LockedPinned                   = "pinned"
	LockedDeviceIdentity           = "device_identity"
	LockedRemovedInVersion         = "removed_in_version"
	LockedUnsupportedConfigVersion = "unsupported_config_version"
	LockedWrongSandboxScope        = "wrong_sandbox_scope"
)

// Managed bundles currently render config_version 9, including in 1.0.12.
// The schema also accepts version 10 for non-bundle configurations.
const managedBundleConfigVersion = config.ConfigVersionV9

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
	Generator                  string         `json:"generator"`
	GeneratorVersion           int            `json:"generator_version"`
	ProductVersion             string         `json:"product_version"`
	BaselineRelease            string         `json:"baseline_release"`
	SchemaPath                 string         `json:"schema_path"`
	SchemaID                   string         `json:"schema_id"`
	SchemaSHA256               string         `json:"schema_sha256"`
	ConfigVersion              int            `json:"config_version"`
	ManagedBundleConfigVersion int            `json:"managed_bundle_config_version"`
	Counts                     SettingsCounts `json:"counts"`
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
	Type        any `json:"type"`
	ValueSchema any `json:"value_schema"`
	Default     any `json:"default,omitempty"`
	// Enum lists finite choices in the value schema. Open union branches may
	// accept more values; value_schema remains the validation authority. For
	// enum_list and maps, these are members or map values.
	Enum []any `json:"enum,omitempty"`
	// VariantFieldChoices are finite values of fields in an object branch of
	// a union. The object must still satisfy value_schema as a whole.
	VariantFieldChoices map[string][]any `json:"variant_field_choices,omitempty"`
	// WholeListChoices are exact list constants, separate from Enum members.
	WholeListChoices []any          `json:"whole_list_choices,omitempty"`
	Constraints      map[string]any `json:"constraints,omitempty"`
	Description      string         `json:"description,omitempty"`
	Scope            string         `json:"scope"`
	// ProfileOverride is how a guardrail profile may set the key: replace
	// the machine value, or only tighten it (routing and sandbox). Empty for
	// a machine-only key.
	ProfileOverride string `json:"profile_override,omitempty"`
	// ProfilePath is the profile form of a scope "both" key.
	ProfilePath string `json:"profile_path,omitempty"`
	// ConfigVersions lists the schema versions in which this path is accepted.
	ConfigVersions []int  `json:"config_versions"`
	LockedReason   any    `json:"locked_reason"`
	LockedSource   string `json:"locked_source,omitempty"`
	// OwnerOverlayAllowed combines the overlay's forbidden-key list with the
	// managed bundle's key locks. The signer still validates each value.
	OwnerOverlayAllowed bool `json:"owner_overlay_allowed"`
	// BundleDisallowedValueForms are value shapes the managed signer refuses.
	BundleDisallowedValueForms []string `json:"bundle_disallowed_value_forms,omitempty"`
	// MinProductVersion is the first release whose schema has the key; null
	// for a key no release has yet.
	MinProductVersion any `json:"min_product_version"`
	// EnumMinProductVersion gives a newer floor for values added after the key.
	EnumMinProductVersion         map[string]string            `json:"enum_min_product_version,omitempty"`
	VariantFieldMinProductVersion map[string]map[string]string `json:"variant_field_min_product_version,omitempty"`
	WholeListMinProductVersion    map[string]string            `json:"whole_list_min_product_version,omitempty"`
	RemovedIn                     any                          `json:"removed_in"`
	SecretReference               bool                         `json:"secret_reference"`
	Deprecated                    bool                         `json:"deprecated"`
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
	v10Only, err := v10OnlyPaths(root)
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
			Path:                p,
			Kind:                l.kind,
			Type:                jsonType(l, root),
			ValueSchema:         l.raw,
			Default:             l.resolved["default"],
			Enum:                l.enum,
			VariantFieldChoices: l.variantFields,
			WholeListChoices:    l.wholeListChoices,
			Description:         strings.TrimSpace(stringOf(l.resolved["description"])),
			RemovedIn:           l.removedIn,
			Deprecated:          l.deprecated,
		}
		if strings.HasPrefix(p, "observability.destinations[kind=") && strings.HasSuffix(p, "].headers") {
			s.BundleDisallowedValueForms = []string{"header_env_reference"}
		}
		if p == "routing.models[].bedrock.auth" || p == "routing.route_only.upstreams.<key>.bedrock.auth" {
			s.BundleDisallowedValueForms = []string{"profile"}
		}
		if p == "guardrail.judge.trace" {
			s.BundleDisallowedValueForms = []string{"true"}
		}
		if p == "substrate.admin.locked" && slices.Contains(config.SandboxHostOnlyKeys, "locked workdir.*") {
			s.BundleDisallowedValueForms = []string{"workdir_lock"}
		}
		if p == "routing.decisions[].conditions[].type" {
			s.EnumMinProductVersion = map[string]string{
				"connector":  config.RoutingMinProductVersion,
				"api_family": config.RoutingMinProductVersion,
				"request":    config.RoutingMinProductVersion,
			}
		}
		switch p {
		case "config_version":
			s.EnumMinProductVersion = map[string]string{"10": "1.0.12"}
		case "guardrail.profiles.<key>.sandbox.runtimes", "openshell.admin.runtimes",
			"sandbox.admin.runtimes", "substrate.admin.runtimes":
			s.EnumMinProductVersion = map[string]string{"box": "1.0.12"}
		}
		if err := applyEnumHistoryFloors(&s, history, in.ProductVersion); err != nil {
			return nil, err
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
		for _, version := range []int{8, 9, 10} {
			if removed, ok := s.RemovedIn.(float64); ok && int(removed) <= version {
				continue
			}
			if version < 10 && v10Only.covers(p) {
				continue
			}
			s.ConfigVersions = append(s.ConfigVersions, version)
		}
		s.Scope, s.ProfilePath, s.ProfileOverride = scopeOf(p, paths)
		if reason, source := locks.classify(p, s.RemovedIn, s.ConfigVersions); reason != "" {
			s.LockedReason, s.LockedSource = reason, source
			counts.Locked[reason]++
		} else {
			counts.Locked["none"]++
		}
		s.OwnerOverlayAllowed = s.LockedReason == nil && enterprisebundle.OwnerOverlayAllowsPath(p)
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
			Generator:                  "cmd/generate-config-catalogs",
			GeneratorVersion:           GeneratorVersion,
			ProductVersion:             in.ProductVersion,
			BaselineRelease:            history.Latest(),
			SchemaPath:                 in.SchemaPath,
			SchemaID:                   stringOf(root["$id"]),
			SchemaSHA256:               hex.EncodeToString(sum[:]),
			ConfigVersion:              config.MaxSupportedConfigVersion,
			ManagedBundleConfigVersion: managedBundleConfigVersion,
			Counts:                     counts,
		},
		Settings: settings,
		Defs:     defs,
	}, nil
}

func applyEnumHistoryFloors(setting *Setting, history *History, productVersion string) error {
	seen := map[string]string{}
	for _, value := range setting.Enum {
		historyKey, err := enumHistoryKey(value)
		if err != nil {
			return fmt.Errorf("%s enum value: %w", setting.Path, err)
		}
		catalogKey := historyKey
		if text, ok := value.(string); ok {
			catalogKey = text
		}
		if prior, ok := seen[catalogKey]; ok && prior != historyKey {
			return fmt.Errorf("%s enum values %s and %s have the same catalog floor key", setting.Path, prior, historyKey)
		}
		seen[catalogKey] = historyKey
		floor := choiceHistoryFloor(history, setting.Path, historyKey, productVersion)
		if floor == "" {
			continue
		}
		if setting.EnumMinProductVersion == nil {
			setting.EnumMinProductVersion = map[string]string{}
		}
		if old := setting.EnumMinProductVersion[catalogKey]; old == "" || semver.Compare("v"+floor, "v"+old) > 0 {
			setting.EnumMinProductVersion[catalogKey] = floor
		}
	}
	for field, values := range setting.VariantFieldChoices {
		seen := map[string]string{}
		for _, value := range values {
			valueKey, err := enumHistoryKey(value)
			if err != nil {
				return fmt.Errorf("%s.%s choice: %w", setting.Path, field, err)
			}
			catalogKey := valueKey
			if s, ok := value.(string); ok {
				catalogKey = s
			}
			if prior, ok := seen[catalogKey]; ok && prior != valueKey {
				return fmt.Errorf("%s.%s choices %s and %s collide", setting.Path, field, prior, valueKey)
			}
			seen[catalogKey] = valueKey
			historyKey, err := enumHistoryKey(map[string]any{"field": field, "value": value})
			if err != nil {
				return err
			}
			floor := choiceHistoryFloor(history, setting.Path, historyKey, productVersion)
			if floor == "" {
				continue
			}
			if setting.VariantFieldMinProductVersion == nil {
				setting.VariantFieldMinProductVersion = map[string]map[string]string{}
			}
			if setting.VariantFieldMinProductVersion[field] == nil {
				setting.VariantFieldMinProductVersion[field] = map[string]string{}
			}
			setting.VariantFieldMinProductVersion[field][catalogKey] = floor
		}
	}
	for _, value := range setting.WholeListChoices {
		catalogKey, err := enumHistoryKey(value)
		if err != nil {
			return fmt.Errorf("%s whole-list choice: %w", setting.Path, err)
		}
		historyKey, err := enumHistoryKey(map[string]any{"whole_list": value})
		if err != nil {
			return err
		}
		floor := choiceHistoryFloor(history, setting.Path, historyKey, productVersion)
		if floor == "" {
			continue
		}
		if setting.WholeListMinProductVersion == nil {
			setting.WholeListMinProductVersion = map[string]string{}
		}
		setting.WholeListMinProductVersion[catalogKey] = floor
	}
	return nil
}

func choiceHistoryFloor(history *History, path, key, productVersion string) string {
	floor := history.EnumIntroduced[path][key]
	if floor == "" && history.EnumValues != nil && !slices.Contains(history.EnumValues[path], key) {
		return productVersion
	}
	return floor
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
	if l.kind != "enum_list" && l.kind != "string_list" && l.kind != "map" && l.kind != "union" {
		for _, v := range l.enum {
			seen[valueType(v)] = true
		}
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
// profile carries the guardrail levels, rules and messages, cascade, routing
// (tightening routing.*, TightenRoutingPolicy) and sandbox constraints
// (TightenSandboxAdmin), each also per connector. The sandbox twin covers
// config_version 9 openshell.admin, version 10 sandbox.admin and the
// substrate.admin actor floor. Keys refused by a legacy floor have no twin.
var profileTwins = []struct{ machine, profile string }{
	{"guardrail.connectors.<key>.", profilePrefix + "connectors.<key>."},
	{"routing.admin.allowed_aliases", profilePrefix + "routing.allowed_aliases"},
	{"routing.admin.denied_providers", profilePrefix + "routing.denied_providers"},
	{"routing.", profilePrefix + "routing."},
	{"openshell.admin.", profilePrefix + "sandbox."},
	{"sandbox.admin.", profilePrefix + "sandbox."},
	{"substrate.admin.", profilePrefix + "sandbox."},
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
	if wrongSandboxScope(path) != "" {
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

func wrongSandboxScope(path string) string {
	within := func(prefix, key string) bool {
		root := prefix + key
		return path == root || strings.HasPrefix(path, root+".") || strings.HasPrefix(path, root+"[")
	}
	for _, key := range config.SandboxSubstrateOnlyKeys {
		if within("openshell.admin.", key) || within("sandbox.admin.", key) {
			return "this is an Agent Substrate key; use substrate.admin or a guardrail profile sandbox"
		}
	}
	for _, key := range config.SandboxHostOnlyKeys {
		if key == "locked workdir.*" {
			continue // a forbidden value form of substrate.admin.locked, not the whole key
		}
		if within("substrate.admin.", key) {
			return "this is a host sandbox key; Agent Substrate actors do not use it"
		}
	}
	return ""
}

// profileOverride is how a profile sets the key at rest (the path below
// guardrail.profiles.<key>.): routing and sandbox only tighten the machine
// floor.
func profileOverride(rest string) string {
	if rest == "sandbox.request_access" {
		return OverrideReplace
	}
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
// refuses or owns them. The first matching rule wins. Removed source keys
// and inline secrets are checked by classify itself.
var lockTable = []lockRule{
	// Device identity and device-written state: the enrollment, not a
	// policy, sets them.
	{reason: LockedDeviceIdentity, match: "tenant_id", source: "enrollment identity; a bundle is bound to the device's tenant by its trust anchors"},
	{reason: LockedDeviceIdentity, match: "workspace_id", source: "enrollment identity"},
	{reason: LockedDeviceIdentity, match: "gateway.device_key_file", source: "the device key the gateway signs with"},
	{reason: LockedDeviceIdentity, match: "enterprise.cowork_vm_sensor.", source: "per-device sensor identity and package digests; the schema forces deployment_mode and enterprise.profile with it (schema allOf)"},
	{reason: LockedDeviceIdentity, match: "registries.sources[].last_", source: "runtime state the device writes after a sync"},
	// Pinned by the managed lifecycle.
	{reason: LockedPinned, match: "config_version", source: fmt.Sprintf("renderer-owned: managed bundles use config_version %d", managedBundleConfigVersion)},
	{reason: LockedPinned, match: "deployment_mode", source: "must be managed_enterprise"},
	{reason: LockedPinned, match: "enterprise.profile", source: "must be standalone"},
	{reason: LockedPinned, match: "data_dir", source: "must be the managed layout's data folder"},
	{reason: LockedPinned, match: "gateway.api_bind", source: "must be 127.0.0.1"},
	{reason: LockedPinned, match: "gateway.api_port", source: "must be the socket unit's port on Linux and macOS; Windows Setup owns it"},
	{reason: LockedPinned, match: "guardrail.host", source: "the guardrail proxy must bind to loopback on a managed host"},
	// Environment-variable secrets: a managed service never sees the
	// variable, so DefenseClaw refuses the name and asks for the
	// *_credential twin.
	{reason: LockedEnvSecret, match: `/^observability\.destinations\[kind=[a-z0-9_]+\]\.(token_env|bearer_env)$/`, source: "token_env and bearer_env are refused on a managed host; use token_credential or bearer_credential"},
	{reason: LockedEnvSecret, match: "routing.systemone.api_key_env", source: "refused on a managed host; use routing.systemone.credential"},
	{reason: LockedEnvSecret, match: `/^routing\.(models\[\]|route_only\.upstreams\.<key>)\.bedrock\.(access_key_env|secret_key_env|session_token_env)$/`, source: "Bedrock *_env names are refused on a managed host; use the *_credential twin"},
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
func (l *lockRules) classify(path string, removedIn any, versions []int) (string, string) {
	if v, ok := removedIn.(float64); ok && int(v) <= managedBundleConfigVersion {
		return LockedRemovedInVersion, fmt.Sprintf("removed in config_version %d; managed bundles use config_version %d", int(v), managedBundleConfigVersion)
	}
	if !containsVersion(versions, managedBundleConfigVersion) {
		return LockedUnsupportedConfigVersion, fmt.Sprintf("not accepted in managed bundle config_version %d", managedBundleConfigVersion)
	}
	if source := wrongSandboxScope(path); source != "" {
		return LockedWrongSandboxScope, source
	}
	for _, r := range l.rules {
		if r.reason != LockedEnvSecret && r.matches(path) {
			return r.reason, r.source
		}
	}
	if !strings.HasSuffix(path, "_env") && enterprisebundle.IsConfigSecretKey(lastSegment(path)) {
		return LockedInlineSecret, "a literal secret is refused in a bundle; name an enterprise credential instead"
	}
	for _, r := range l.rules {
		if r.reason == LockedEnvSecret && r.matches(path) {
			return r.reason, r.source
		}
	}
	return "", ""
}

func containsVersion(versions []int, want int) bool {
	for _, version := range versions {
		if version == want {
			return true
		}
	}
	return false
}

// removedPaths are key prefixes forbidden by a schema version constraint.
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
// the v8 keys the current source version may not carry.
func v9RemovedPaths(root schemaNode) (removedPaths, error) {
	defs, _ := root["$defs"].(map[string]any)
	constraints, ok := defs["v9SourceConstraints"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("schema has no $defs.v9SourceConstraints")
	}
	return falsePropertyPaths(constraints), nil
}

// v10OnlyPaths reads the schema condition that forbids version-10-only keys
// when config_version is 8 or 9. The catalog must not advertise them as
// editable in a managed bundle, which still renders version 9.
func v10OnlyPaths(root schemaNode) (removedPaths, error) {
	conditions, ok := root["allOf"].([]any)
	if !ok {
		// Small schema fixtures need not define the production version split.
		return nil, nil
	}
	for _, raw := range conditions {
		condition, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		predicate, _ := condition["if"].(map[string]any)
		properties, _ := predicate["properties"].(map[string]any)
		version, _ := properties["config_version"].(map[string]any)
		enum, _ := version["enum"].([]any)
		if len(enum) != 2 || enum[0] != float64(8) || enum[1] != float64(9) {
			continue
		}
		then, ok := condition["then"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("schema has no version 8/9 exclusion body")
		}
		paths := falsePropertyPaths(then)
		if len(paths) == 0 {
			return nil, fmt.Errorf("schema has no version 10-only paths")
		}
		return paths, nil
	}
	return nil, fmt.Errorf("schema has no version 8/9 exclusion")
}

func falsePropertyPaths(constraints map[string]any) removedPaths {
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
	return out
}
