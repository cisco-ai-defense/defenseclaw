// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package configcatalog

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"golang.org/x/mod/semver"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
)

const repoRoot = "../.."

var repoSettings = sync.OnceValues(func() (*SettingsCatalog, error) {
	schema, err := os.ReadFile(filepath.Join(repoRoot, "schemas/config/v8/defenseclaw-config.schema.json"))
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(repoRoot, "schemas/config/catalog/settings-history.json"))
	if err != nil {
		return nil, err
	}
	history, err := ParseHistory(data)
	if err != nil {
		return nil, err
	}
	return BuildSettings(SettingsInput{Schema: schema, SchemaPath: "schemas/config/v8/defenseclaw-config.schema.json", History: history})
})

func settingsByPath(t *testing.T) map[string]Setting {
	t.Helper()
	cat, err := repoSettings()
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]Setting, len(cat.Settings))
	for _, s := range cat.Settings {
		out[s.Path] = s
	}
	return out
}

// fixtureSchema exercises each flattening shape: a map of objects, a map of
// scalars, a list of objects, a discriminated list, a removed key and its
// v9 constraint, a credential reference, a secret and a profile twin.
const fixtureSchema = `{
  "$id": "https://example.test/config.schema.json",
  "type": "object",
  "properties": {
    "config_version": {"enum": [8, 9]},
    "deployment_mode": {"type": "string", "enum": ["managed_enterprise"]},
    "tenant_id": {"type": "string"},
    "gateway": {"type": "object", "properties": {
      "token": {"type": "string"},
      "api_bind": {"type": "string"},
      "api_port": {"type": "integer", "minimum": 1, "maximum": 65535, "default": 18970},
      "device_key_file": {"type": "string"}
    }},
    "guardrail": {"type": "object", "properties": {
      "host": {"type": "string"},
      "block_at": {"$ref": "#/$defs/level"},
      "labels": {"type": "object", "additionalProperties": {"type": "string"}},
      "connectors": {"type": "object", "additionalProperties": {"type": "object", "properties": {"mode": {"type": "string"}}}},
      "profiles": {"type": "object", "additionalProperties": {"$ref": "#/$defs/profile"}}
    }},
    "data_dir": {"type": "string"},
    "enterprise": {"type": "object", "properties": {"profile": {"type": "string"}}},
    "routing": {"type": "object", "properties": {"systemone": {"type": "object", "properties": {"api_key_env": {"$ref": "#/$defs/envName"}}}}},
    "observability": {"type": "object", "properties": {"destinations": {"type": "array", "items": {"oneOf": [
      {"type": "object", "properties": {"kind": {"const": "splunk_hec"}, "token_env": {"$ref": "#/$defs/envName"}, "token_credential": {"$ref": "#/$defs/credentialName"}}},
      {"type": "object", "properties": {"kind": {"const": "otlp"}, "endpoint": {"type": "string"}}}
    ]}}}},
    "skill_actions": {"type": "object", "deprecated": true, "x-defenseclaw-removed-in": 9, "properties": {"critical": {"type": "string"}}},
    "watch": {"type": "object", "properties": {"allow_list_bypass_scan": {"type": "boolean"}, "paths": {"type": "array", "items": {"type": "string"}}}},
    "webhooks": {"type": "array", "items": {"type": "object", "properties": {"url": {"type": "string"}}}},
    "registries": {"type": "object", "properties": {"sources": {"type": "array", "items": {"type": "object", "properties": {"last_sync": {"type": "string"}}}}}},
    "enterprise_unused": {"type": "object", "properties": {"account_join": {"type": "object"}}}
  },
  "$defs": {
    "level": {"type": "string", "enum": ["HIGH", "CRITICAL"]},
    "envName": {"type": "string"},
    "credentialName": {"type": "string"},
    "profile": {"type": "object", "additionalProperties": false, "properties": {
      "block_at": {"$ref": "#/$defs/level"},
      "connectors": {"type": "object", "additionalProperties": {"type": "object", "properties": {"mode": {"type": "string"}}}}
    }},
    "v9SourceConstraints": {"properties": {"watch": {"properties": {"allow_list_bypass_scan": false}}}}
  }
}`

// fixtureTable narrows the lock table to the fixture's keys.
func withFixtureLocks(t *testing.T) {
	t.Helper()
	saved := lockTable
	keep := map[string]bool{
		"tenant_id": true, "gateway.device_key_file": true, "registries.sources[].last_": true,
		"config_version": true, "deployment_mode": true, "enterprise.profile": true, "data_dir": true,
		"gateway.api_bind": true, "gateway.api_port": true, "guardrail.host": true,
		"routing.systemone.api_key_env":                                              true,
		`/^observability\.destinations\[kind=[a-z0-9_]+\]\.(token_env|bearer_env)$/`: true,
	}
	var rules []lockRule
	for _, r := range saved {
		if keep[r.match] {
			rules = append(rules, r)
		}
	}
	lockTable = rules
	t.Cleanup(func() { lockTable = saved })
}

func TestBuildSettingsFixtureShapes(t *testing.T) {
	withFixtureLocks(t)
	history := &History{Releases: []string{"1.0.0"}, Introduced: map[string]string{"gateway.token": "1.0.0"}}
	cat, err := BuildSettings(SettingsInput{Schema: []byte(fixtureSchema), SchemaPath: "fixture.json", History: history})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Setting{}
	var paths []string
	for _, s := range cat.Settings {
		got[s.Path] = s
		paths = append(paths, s.Path)
	}
	want := []string{
		"config_version", "data_dir", "deployment_mode", "enterprise.profile", "enterprise_unused.account_join",
		"gateway.api_bind", "gateway.api_port", "gateway.device_key_file", "gateway.token",
		"guardrail.block_at", "guardrail.connectors.<key>.mode", "guardrail.host", "guardrail.labels",
		"guardrail.profiles.<key>.block_at", "guardrail.profiles.<key>.connectors.<key>.mode",
		"observability.destinations", "observability.destinations[kind=otlp].endpoint",
		"observability.destinations[kind=otlp].kind", "observability.destinations[kind=splunk_hec].kind",
		"observability.destinations[kind=splunk_hec].token_credential", "observability.destinations[kind=splunk_hec].token_env",
		"registries.sources", "registries.sources[].last_sync", "routing.systemone.api_key_env",
		"skill_actions.critical", "tenant_id", "watch.allow_list_bypass_scan", "watch.paths", "webhooks", "webhooks[].url",
	}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("paths:\n got %q\nwant %q", paths, want)
	}
	checks := []struct {
		path, kind, scope, locked string
	}{
		{"guardrail.labels", "map", ScopeMachine, ""},
		{"observability.destinations", "object_list", ScopeMachine, ""},
		{"watch.paths", "string_list", ScopeMachine, ""},
		{"guardrail.block_at", "enum", ScopeBoth, ""},
		{"guardrail.connectors.<key>.mode", "string", ScopeBoth, ""},
		{"guardrail.profiles.<key>.block_at", "enum", ScopeProfile, ""},
		{"gateway.token", "string", ScopeMachine, LockedInlineSecret},
		{"gateway.api_port", "integer", ScopeMachine, LockedPinned},
		{"tenant_id", "string", ScopeMachine, LockedDeviceIdentity},
		{"registries.sources[].last_sync", "string", ScopeMachine, LockedDeviceIdentity},
		{"routing.systemone.api_key_env", "env_name", ScopeMachine, LockedEnvSecret},
		{"observability.destinations[kind=splunk_hec].token_env", "env_name", ScopeMachine, LockedEnvSecret},
		{"observability.destinations[kind=splunk_hec].token_credential", "credential", ScopeMachine, ""},
		{"skill_actions.critical", "string", ScopeMachine, LockedRemovedInV9},
		{"watch.allow_list_bypass_scan", "boolean", ScopeMachine, LockedRemovedInV9},
		{"webhooks[].url", "string", ScopeMachine, ""},
	}
	for _, c := range checks {
		s, ok := got[c.path]
		if !ok {
			t.Fatalf("%s missing", c.path)
		}
		locked, _ := s.LockedReason.(string)
		if s.Kind != c.kind || s.Scope != c.scope || locked != c.locked {
			t.Errorf("%s = kind %s scope %s locked %q, want %s %s %q", c.path, s.Kind, s.Scope, locked, c.kind, c.scope, c.locked)
		}
	}
	if s := got["guardrail.block_at"]; s.ProfilePath != "guardrail.profiles.<key>.block_at" || s.ProfileOverride != OverrideReplace {
		t.Errorf("guardrail.block_at profile form = %q %q", s.ProfilePath, s.ProfileOverride)
	}
	if s := got["observability.destinations[kind=splunk_hec].token_credential"]; !s.SecretReference {
		t.Error("token_credential is not a secret reference")
	}
	if s := got["skill_actions.critical"]; !s.Deprecated || s.RemovedIn != float64(9) {
		t.Errorf("skill_actions.critical deprecated %v removed_in %v, want inherited from its parent", s.Deprecated, s.RemovedIn)
	}
	if s := got["watch.allow_list_bypass_scan"]; s.RemovedIn != float64(9) {
		t.Errorf("v9SourceConstraints key removed_in = %v, want 9", s.RemovedIn)
	}
	if s := got["gateway.api_port"]; s.Default != float64(18970) || s.Constraints["maximum"] != float64(65535) {
		t.Errorf("gateway.api_port default %v constraints %v", s.Default, s.Constraints)
	}
	if s := got["guardrail.block_at"]; !reflect.DeepEqual(s.ValueSchema, map[string]any{"$ref": "#/$defs/level"}) {
		t.Errorf("value_schema = %v, want the $ref as written", s.ValueSchema)
	}
	if got["gateway.token"].MinProductVersion != "1.0.0" || got["tenant_id"].MinProductVersion != nil {
		t.Errorf("min_product_version from history: token %v tenant %v", got["gateway.token"].MinProductVersion, got["tenant_id"].MinProductVersion)
	}
	if cat.Meta.Counts.Unreleased != len(cat.Settings)-1 {
		t.Errorf("unreleased = %d, want %d", cat.Meta.Counts.Unreleased, len(cat.Settings)-1)
	}

	stamped, err := BuildSettings(SettingsInput{Schema: []byte(fixtureSchema), History: history, ProductVersion: "1.0.11"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range stamped.Settings {
		if s.Path == "tenant_id" && s.MinProductVersion != "1.0.11" {
			t.Errorf("a release build gives unreleased keys its version, got %v", s.MinProductVersion)
		}
	}
	if stamped.Meta.ProductVersion != "1.0.11" || stamped.Meta.Counts.Unreleased != 0 {
		t.Errorf("stamped meta = %+v", stamped.Meta)
	}
}

func TestLockRuleMatchingNoKeyFails(t *testing.T) {
	saved := lockTable
	t.Cleanup(func() { lockTable = saved })
	lockTable = append(append([]lockRule(nil), saved...), lockRule{reason: LockedPinned, match: "no.such.key"})
	schema, err := os.ReadFile(filepath.Join(repoRoot, "schemas/config/v8/defenseclaw-config.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildSettings(SettingsInput{Schema: schema}); err == nil || !strings.Contains(err.Error(), "no.such.key") {
		t.Fatalf("a stale lock rule must fail the build, got %v", err)
	}
}

// TestSettingsCatalogCoversEverySchemaKeyOnce checks the flattening against
// an independent walk: every property name the schema declares appears in a
// catalog path, and no path appears twice.
func TestSettingsCatalogCoversEverySchemaKeyOnce(t *testing.T) {
	cat, err := repoSettings()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	segments := map[string]bool{}
	for _, s := range cat.Settings {
		if seen[s.Path] {
			t.Fatalf("%s appears twice", s.Path)
		}
		seen[s.Path] = true
		for _, seg := range strings.FieldsFunc(s.Path, func(r rune) bool { return r == '.' }) {
			if i := strings.Index(seg, "["); i >= 0 {
				seg = seg[:i]
			}
			segments[seg] = true
		}
	}
	if !sort.SliceIsSorted(cat.Settings, func(i, j int) bool { return cat.Settings[i].Path < cat.Settings[j].Path }) {
		t.Fatal("settings are not sorted by path")
	}
	schema, err := os.ReadFile(filepath.Join(repoRoot, "schemas/config/v8/defenseclaw-config.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(schema, &root); err != nil {
		t.Fatal(err)
	}
	for key := range root["properties"].(map[string]any) {
		found := false
		for p := range seen {
			if p == key || strings.HasPrefix(p, key+".") || strings.HasPrefix(p, key+"[") {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("top-level key %s has no catalog entry", key)
		}
	}
	// Every property name reachable from the top level, through $refs,
	// names a path segment, or sits inside the value schema of a key edited
	// as one value (a map, a union, a list). v9SourceConstraints only
	// repeats names.
	defs := root["$defs"].(map[string]any)
	inValue := map[string]bool{}
	var collect func(n any, seen map[string]bool)
	collect = func(n any, seen map[string]bool) {
		switch v := n.(type) {
		case map[string]any:
			if ref, ok := v["$ref"].(string); ok {
				name := strings.TrimPrefix(ref, "#/$defs/")
				if !seen[name] {
					seen[name] = true
					collect(defs[name], seen)
				}
			}
			if props, ok := v["properties"].(map[string]any); ok {
				for name := range props {
					inValue[name] = true
				}
			}
			for _, child := range v {
				collect(child, seen)
			}
		case []any:
			for _, child := range v {
				collect(child, seen)
			}
		}
	}
	for _, s := range cat.Settings {
		switch s.Kind {
		case "map", "union", "json", "object", "string_list", "enum_list":
			collect(s.ValueSchema, map[string]bool{})
		}
	}
	visited := map[string]bool{}
	var walk func(n any)
	walk = func(n any) {
		switch v := n.(type) {
		case map[string]any:
			if ref, ok := v["$ref"].(string); ok {
				name := strings.TrimPrefix(ref, "#/$defs/")
				if !visited[name] {
					visited[name] = true
					walk(defs[name])
				}
			}
			if props, ok := v["properties"].(map[string]any); ok {
				for name, p := range props {
					if b, isBool := p.(bool); isBool && !b {
						continue
					}
					if !segments[name] && !inValue[name] {
						t.Errorf("schema property %q is in no catalog path", name)
					}
					walk(p)
				}
			}
			for k, child := range v {
				if k != "properties" && k != "$defs" && k != "allOf" {
					walk(child)
				}
			}
		case []any:
			for _, child := range v {
				walk(child)
			}
		}
	}
	props := root["properties"].(map[string]any)
	for _, p := range props {
		walk(p)
	}
	if got := cat.Meta.Counts.Leaves + cat.Meta.Counts.Lists; got != len(cat.Settings) {
		t.Fatalf("counts %d leaves + %d lists != %d settings", cat.Meta.Counts.Leaves, cat.Meta.Counts.Lists, len(cat.Settings))
	}
}

// TestLockedClassificationKnownKeys pins the classification of the keys the
// console must show read-only, and proves each claim against the code that
// enforces it.
func TestLockedClassificationKnownKeys(t *testing.T) {
	byPath := settingsByPath(t)
	want := map[string]string{
		"gateway.token":                 LockedInlineSecret,
		"deployment_mode":               LockedPinned,
		"enterprise.profile":            LockedPinned,
		"gateway.api_port":              LockedPinned,
		"gateway.api_bind":              LockedPinned,
		"guardrail.host":                LockedPinned,
		"data_dir":                      LockedPinned,
		"config_version":                LockedPinned,
		"tenant_id":                     LockedDeviceIdentity,
		"workspace_id":                  LockedDeviceIdentity,
		"gateway.device_key_file":       LockedDeviceIdentity,
		"routing.systemone.api_key_env": LockedEnvSecret,
		"observability.destinations[kind=splunk_hec].token_env":  LockedEnvSecret,
		"observability.destinations[kind=http_jsonl].bearer_env": LockedEnvSecret,
		"routing.models[].bedrock.secret_key_env":                LockedEnvSecret,
		"skill_actions.critical.file":                            LockedRemovedInV9,
		"guardrail.rule_pack_dir":                                LockedRemovedInV9,
		"scanners.skill_scanner.virustotal_api_key":              LockedRemovedInV9,
	}
	apiKeys := 0
	for p := range byPath {
		if strings.HasSuffix(p, ".api_key") {
			apiKeys++
			want[p] = LockedInlineSecret
		}
	}
	if apiKeys < 5 {
		t.Fatalf("found %d *.api_key keys, want the LLM and AI Defense keys", apiKeys)
	}
	for p, reason := range want {
		s, ok := byPath[p]
		if !ok {
			t.Errorf("%s is not in the catalog", p)
			continue
		}
		if s.LockedReason != reason || s.LockedSource == "" {
			t.Errorf("%s locked_reason = %v (%q), want %s", p, s.LockedReason, s.LockedSource, reason)
		}
	}
	for _, p := range []string{"guardrail.block_at", "observability.destinations[kind=splunk_hec].token_credential",
		"routing.systemone.credential", "webhooks[].url", "llm.bedrock.access_key_env", "gateway.token_env"} {
		if s := byPath[p]; s.LockedReason != nil {
			t.Errorf("%s locked as %v; a bundle may set it", p, s.LockedReason)
		}
	}

	// The code agrees: a literal token is refused in a bundle, an env
	// secret reference is found on a managed host, and the listener keys
	// are pinned.
	bundle := &enterprisebundle.Bundle{Files: map[string][]byte{enterprisebundle.ConfigName: []byte("gateway:\n  token: literal-value\n")}}
	if err := enterprisebundle.CheckInlineSecrets(bundle); err == nil {
		t.Error("CheckInlineSecrets accepted a literal gateway.token")
	}
	refs := config.ScanManagedEnvSecretReferences([]byte("observability:\n  destinations:\n    - kind: splunk_hec\n      token_env: HEC_TOKEN\n"))
	if len(refs.Fields) != 1 {
		t.Errorf("ScanManagedEnvSecretReferences = %+v, want token_env", refs)
	}
	cfg := &config.Config{}
	cfg.Gateway.APIPort = config.DefaultGatewayAPIPort + 1
	if err := config.ValidateManagedStandaloneListener(cfg, "linux"); err == nil {
		t.Error("ValidateManagedStandaloneListener accepted another api_port")
	}
	cfg = &config.Config{}
	cfg.Gateway.APIBind = "0.0.0.0"
	if err := config.ValidateManagedStandaloneListener(cfg, "linux"); err == nil {
		t.Error("ValidateManagedStandaloneListener accepted another api_bind")
	}
}

func TestScopeFollowsGuardrailProfiles(t *testing.T) {
	byPath := settingsByPath(t)
	for p, s := range byPath {
		switch {
		case strings.HasPrefix(p, profilePrefix):
			if s.Scope != ScopeProfile {
				t.Errorf("%s scope %s, want profile", p, s.Scope)
			}
		case s.Scope == ScopeBoth:
			twin, ok := byPath[s.ProfilePath]
			if !ok || twin.Scope != ScopeProfile {
				t.Errorf("%s names profile form %q, which is not a profile key", p, s.ProfilePath)
			}
		}
	}
	for p, override := range map[string]string{
		"guardrail.block_at":                           OverrideReplace,
		"guardrail.cascade.unknown":                    OverrideReplace,
		"openshell.admin.allow_yolo":                   OverrideTighten,
		"guardrail.connectors.<key>.block_at":          OverrideReplace,
		"guardrail.profiles.<key>.sandbox.allow_mount": OverrideTighten,
	} {
		s := byPath[p]
		if s.ProfileOverride != override {
			t.Errorf("%s profile_override %q, want %q", p, s.ProfileOverride, override)
		}
	}
	for _, p := range []string{"guardrail.enabled", "guardrail.hook_fail_mode", "guardrail.default_profile"} {
		if s := byPath[p]; s.Scope != ScopeMachine {
			t.Errorf("%s scope %s; a profile may not set it", p, s.Scope)
		}
	}
}

func TestSettingsCatalogDeterministic(t *testing.T) {
	cat, err := repoSettings()
	if err != nil {
		t.Fatal(err)
	}
	first, err := Render(cat)
	if err != nil {
		t.Fatal(err)
	}
	schema, err := os.ReadFile(filepath.Join(repoRoot, "schemas/config/v8/defenseclaw-config.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(repoRoot, "schemas/config/catalog/settings-history.json"))
	if err != nil {
		t.Fatal(err)
	}
	history, err := ParseHistory(data)
	if err != nil {
		t.Fatal(err)
	}
	again, err := BuildSettings(SettingsInput{Schema: schema, SchemaPath: "schemas/config/v8/defenseclaw-config.schema.json", History: history})
	if err != nil {
		t.Fatal(err)
	}
	second, err := Render(again)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("two builds of the settings catalog differ")
	}
}

func TestMinProductVersionFollowsKeyFloors(t *testing.T) {
	byPath := settingsByPath(t)
	// The keys enterprisebundle.CheckKeyProductFloor requires a newer
	// min_product_version for: the catalog must not offer them to older
	// devices.
	floors := map[string]string{
		"enterprise.identity.trusted_connectors": config.TrustedConnectorsMinProductVersion,
		"connectors.agent_gateway.":              config.TrustedConnectorsMinProductVersion,
		"guardrail.chains.root_scope":            config.TrustedConnectorsMinProductVersion,
		"enterprise.account_join.":               config.AccountJoinMinProductVersion,
		"connectors.openclaw.":                   config.OpenClawConnectorMinProductVersion,
		"routing.route_only.":                    config.RoutingMinProductVersion,
		"observability.tokenomics.":              config.TokenomicsMinProductVersion,
		"observability.pricing.":                 config.TokenomicsMinProductVersion,
	}
	for prefix, floor := range floors {
		matched := 0
		for p, s := range byPath {
			if p != prefix && !strings.HasPrefix(p, prefix) {
				continue
			}
			matched++
			v, _ := s.MinProductVersion.(string)
			if v != "" && semver.Compare("v"+v, "v"+floor) < 0 {
				t.Errorf("%s min_product_version %s is below the %s floor", p, v, floor)
			}
		}
		if matched == 0 {
			t.Errorf("no catalog key under %s", prefix)
		}
	}
}

func TestRecordReleaseIntroducesAndDropsKeys(t *testing.T) {
	v1 := `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}},"$defs":{}}`
	v2 := `{"type":"object","properties":{"a":{"type":"string"},"c":{"type":"string"}},"$defs":{}}`
	v3 := `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"},"c":{"type":"string"}},"$defs":{}}`
	h := &History{}
	for _, step := range []struct{ release, schema string }{{"1.0.0", v1}, {"1.0.1", v2}, {"1.0.2", v3}} {
		if err := h.RecordRelease(step.release, []byte(step.schema)); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]string{"a": "1.0.0", "b": "1.0.2", "c": "1.0.1"}
	if !reflect.DeepEqual(h.Introduced, want) {
		t.Fatalf("introduced = %v, want %v", h.Introduced, want)
	}
	if err := h.RecordRelease("1.0.1", []byte(v3)); err == nil {
		t.Fatal("recording an older release must fail")
	}
	rendered, err := Render(h)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseHistory(rendered)
	if err != nil || !reflect.DeepEqual(parsed.Introduced, want) || parsed.Latest() != "1.0.2" {
		t.Fatalf("round trip = %+v, %v", parsed, err)
	}
	if _, err := ParseHistory([]byte(`{"releases":["1.0.0"],"introduced":{"a":"1.0.5"}}`)); err == nil {
		t.Fatal("a key naming an unrecorded release must fail")
	}
}
