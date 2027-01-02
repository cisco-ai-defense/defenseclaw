// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/managed"
)

var codeASTLanguageNames = []string{"python", "javascript", "typescript", "tsx", "perl", "ruby", "powershell"}

const (
	codeASTStandaloneHead   = "config_version: 9\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\n"
	codeASTSecureClientHead = "config_version: 8\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: secure_client\n"
)

// loadManagedCodeAST loads a managed document through the schema and the
// runtime loader of a goos device: Secure Client has no Linux profile.
func loadManagedCodeAST(t *testing.T, goos, raw string) (*Config, error) {
	t.Helper()
	t.Setenv(managed.EnterpriseProfileEnv, "")
	t.Setenv(managed.DeploymentModeEnv, "")
	previous := runningV8ProfileHost
	runningV8ProfileHost = func() v8ProfileHost { return v8ProfileHost{goos: goos} }
	defer func() { runningV8ProfileHost = previous }()
	if err := ValidateV8SchemaBytesForPlatform("config.yaml", []byte(raw), goos); err != nil {
		return nil, err
	}
	return LoadRuntimeV8InspectionCandidateForLayout("/opt/defenseclaw/etc/config.yaml", []byte(raw), "/opt/defenseclaw/data", goos)
}

func codeASTLaneDoc(value string) string {
	return "guardrail:\n  cascade:\n    lanes:\n      code_ast: " + value + "\n"
}

// The lane ships at alert on a per-user install and on a standalone managed
// device; every value of its list is the mode it runs with.
func TestCodeASTModeDefaultsToAlertAndTakesItsValues(t *testing.T) {
	cfg := loadCascadeDoc(t, "guardrail:\n  enabled: true\n")
	standalone, err := loadManagedCodeAST(t, "linux", codeASTStandaloneHead)
	if err != nil {
		t.Fatalf("standalone: %v", err)
	}
	for name, c := range map[string]*Config{"per-user": cfg, "standalone": standalone, "DefaultConfig": DefaultConfig()} {
		for _, connector := range []string{"", "codex", "claudecode"} {
			if got := c.EffectiveCodeASTMode(connector); got != CascadeLaneAlert {
				t.Errorf("%s %q: default mode = %q, want alert", name, connector, got)
			}
		}
	}
	if !cfg.ResolveCascade("codex").IsDefault() {
		t.Error("the shipped lane makes an empty cascade non-default")
	}
	for _, v := range []string{"off", "shadow", "alert", "block"} {
		cfg := loadCascadeDoc(t, codeASTLaneDoc(v))
		if inv := cfg.Guardrail.Cascade.Invalid(); inv != nil {
			t.Fatalf("%s: invalid: %s", v, inv.Message())
		}
		if got := cfg.EffectiveCodeASTMode("codex"); got != v {
			t.Errorf("%s: mode = %q", v, got)
		}
		standalone, err := loadManagedCodeAST(t, "linux", codeASTStandaloneHead+codeASTLaneDoc(v))
		if err != nil {
			t.Fatalf("standalone %s: %v", v, err)
		}
		if got := standalone.EffectiveCodeASTMode("codex"); got != v {
			t.Errorf("standalone %s: mode = %q", v, got)
		}
	}
}

func TestCodeASTModeRefusesOtherValues(t *testing.T) {
	for _, v := range []string{"on", "Alert", "BLOCK", "'alert '", "enabled", "true", "''", "null"} {
		raw := "config_version: 9\n" + codeASTLaneDoc(v)
		if err := ValidateCandidate(filepath.Join(t.TempDir(), DefaultConfigName), []byte(raw)); err == nil || !strings.Contains(err.Error(), "code_ast") {
			t.Errorf("%s: ValidateCandidate = %v, want a refusal naming the lane", v, err)
		}
	}
	// A config that skipped the loader never runs the lane live by a typo.
	c := &Config{}
	c.Guardrail.Cascade.Lanes = CascadeLaneValues{CascadeLaneCodeAST: "blocked"}
	if err := c.ValidateCascade(false); err == nil || !strings.Contains(err.Error(), "off, shadow, alert, block") {
		t.Errorf("ValidateCascade = %v, want the allowed values", err)
	}
	if got := c.EffectiveCodeASTMode(""); got != CascadeLaneShadow {
		t.Errorf("refused value reads as %q, want shadow", got)
	}
}

// The lane is process-wide and lockable: no connector or profile scope sets
// it, and a lock on it keeps the administrator's value.
func TestCodeASTLaneIsGlobalAndLockable(t *testing.T) {
	scope := "  connectors:\n    codex:\n      cascade:\n        lanes:\n          code_ast: \"off\"\n"
	for _, lock := range []string{"", "lanes.code_ast", "lanes", "*"} {
		body := "guardrail:\n  cascade:\n    lanes:\n      code_ast: block\n"
		if lock != "" {
			body += "    admin:\n      locked: [\"" + lock + "\"]\n"
			clean := loadCascadeDoc(t, body)
			if inv := clean.Guardrail.Cascade.Invalid(); inv != nil {
				t.Fatalf("lock %q refused: %s", lock, inv.Message())
			}
			// "*" also locks mode, which the shipped application_protection sets.
			if err := CascadeCandidateError(clean); err != nil && lock != "*" {
				t.Fatalf("lock %q: writers refuse it: %v", lock, err)
			}
			if !clean.Guardrail.Cascade.Admin.locked("lanes." + CascadeLaneCodeAST) {
				t.Errorf("lock %q does not lock the lane", lock)
			}
		}
		cfg := loadCascadeDoc(t, body+scope)
		if CascadeCandidateError(cfg) == nil {
			t.Errorf("lock %q: writers accept a connector override", lock)
		}
		named := false
		for _, ig := range cfg.Guardrail.Cascade.Ignored() {
			named = named || strings.HasPrefix(ig.Path, "guardrail.connectors.codex.cascade")
		}
		if !named {
			t.Errorf("lock %q: the override is not named: %+v", lock, cfg.Guardrail.Cascade.Ignored())
		}
		if got := cfg.EffectiveCodeASTMode("codex"); got != CascadeLaneBlock {
			t.Errorf("lock %q: codex = %q, want block", lock, got)
		}
	}
}

func TestCodeASTLanguagesDefaultOnAndToggle(t *testing.T) {
	none := loadCascadeDoc(t, "guardrail:\n  enabled: true\n")
	for _, c := range []*Config{none, DefaultConfig(), nil} {
		for _, lang := range codeASTLanguageNames {
			if !c.CodeASTLanguageEnabled(lang) {
				t.Errorf("%s is off by default", lang)
			}
		}
		if c.CodeASTLanguageEnabled("cobol") || c.CodeASTLanguageEnabled("") {
			t.Error("a language the lane does not read is on")
		}
	}
	for key, covers := range map[string][]string{
		"python": {"python"}, "javascript": {"javascript", "typescript", "tsx"}, "perl": {"perl"}, "ruby": {"ruby"}, "powershell": {"powershell"},
	} {
		for _, value := range []string{"true", "false"} {
			cfg := loadCascadeDoc(t, "guardrail:\n  code_ast:\n    languages:\n      "+key+": "+value+"\n")
			for _, lang := range codeASTLanguageNames {
				want := true
				for _, c := range covers {
					want = want && (c != lang || value == "true")
				}
				if got := cfg.CodeASTLanguageEnabled(lang); got != want {
					t.Errorf("%s: %s: %s enabled = %v, want %v", key, value, lang, got, want)
				}
			}
			// An explicit value survives a write; the language switches never
			// change the lane's mode.
			out, err := yaml.Marshal(cfg.Guardrail)
			if err != nil || !strings.Contains(string(out), key+": "+value) {
				t.Errorf("%s: %s lost on marshal: %v", key, value, err)
			}
			if got := cfg.EffectiveCodeASTMode(""); got != CascadeLaneAlert {
				t.Errorf("%s: %s: mode = %q", key, value, got)
			}
		}
	}
	if out, err := yaml.Marshal(none.Guardrail); err != nil || strings.Contains(string(out), "code_ast") {
		t.Errorf("an unset block is written: %v\n%s", err, out)
	}
	for _, body := range []string{"languages: {cobol: true}", "languages: {python: maybe}", "language: {python: true}", "mode: alert"} {
		raw := "config_version: 9\nguardrail:\n  code_ast:\n    " + body + "\n"
		if err := ValidateV8SchemaBytes("config.yaml", []byte(raw)); err == nil {
			t.Errorf("schema accepted guardrail.code_ast %s", body)
		}
	}
}

// enterprise.inspection.code_ast only tightens what runs on a standalone
// managed device: inherit keeps the lane value, off wins over it.
func TestEnterpriseInspectionCodeAST(t *testing.T) {
	inspection := func(v string) string { return "  inspection:\n    code_ast: " + v + "\n" }
	for _, lane := range []string{"", "off", "shadow", "alert", "block"} {
		for _, device := range []string{"inherit", "off"} {
			body := codeASTStandaloneHead + inspection(device)
			want := CascadeLaneAlert
			if lane != "" {
				body, want = body+codeASTLaneDoc(lane), lane
			}
			if device == "off" {
				want = CascadeLaneOff
			}
			cfg, err := loadManagedCodeAST(t, "linux", body)
			if err != nil {
				t.Fatalf("lane %q device %q: %v", lane, device, err)
			}
			if got := cfg.EffectiveCodeASTMode("codex"); got != want {
				t.Errorf("lane %q device %q: mode = %q, want %q", lane, device, got, want)
			}
		}
	}
	for _, v := range []string{"on", "alert", "block", "disabled"} {
		if _, err := loadManagedCodeAST(t, "linux", codeASTStandaloneHead+inspection(v)); err == nil {
			t.Errorf("schema accepted %q", v)
		}
		cfg := &Config{DeploymentMode: "managed_enterprise", Enterprise: EnterpriseConfig{Profile: "standalone", Inspection: EnterpriseInspectionConfig{CodeAST: v}}}
		if err := validateEnterpriseConfig(cfg); err == nil || !strings.Contains(err.Error(), "enterprise.inspection.code_ast") {
			t.Errorf("%q: validateEnterpriseConfig = %v", v, err)
		}
	}
	for _, v := range []string{"inherit", "off"} {
		// Per-user: the enterprise block applies only to a managed deployment.
		if _, err := loadManagedCodeAST(t, "linux", "config_version: 9\nenterprise:\n"+inspection(v)); err == nil || !strings.Contains(err.Error(), "requires deployment_mode") {
			t.Errorf("per-user accepted enterprise.inspection.code_ast %s: %v", v, err)
		}
		if _, err := loadManagedCodeAST(t, "darwin", codeASTSecureClientHead+inspection(v)); err == nil || !strings.Contains(err.Error(), "apply only to the standalone profile") {
			t.Errorf("Secure Client accepted enterprise.inspection.code_ast %s: %v", v, err)
		}
	}
}

// Secure Client: the lane never runs, and every new key is refused.
func TestCodeASTSecureClientInvariance(t *testing.T) {
	plain, err := loadManagedCodeAST(t, "darwin", codeASTSecureClientHead)
	if err != nil {
		t.Fatalf("a Secure Client config without the keys: %v", err)
	}
	off := false
	forced := &Config{DeploymentMode: "managed_enterprise", Enterprise: EnterpriseConfig{Profile: "secure_client"}}
	forced.Guardrail.Cascade.Lanes = CascadeLaneValues{CascadeLaneCodeAST: CascadeLaneBlock}
	forced.Guardrail.CodeAST.Languages.Python = &off
	unprofiled := &Config{DeploymentMode: "managed_enterprise"}
	for name, c := range map[string]*Config{"loaded": plain, "forced": forced, "unprofiled": unprofiled} {
		if !c.SecureClientIntegration() {
			t.Fatalf("%s is not Secure Client", name)
		}
		if got := c.EffectiveCodeASTMode("claudecode"); got != CascadeLaneOff {
			t.Errorf("%s: mode = %q, want off", name, got)
		}
		for _, lang := range codeASTLanguageNames {
			if c.CodeASTLanguageEnabled(lang) {
				t.Errorf("%s: %s is on", name, lang)
			}
		}
	}
	if err := forced.ValidateCascade(false); err == nil || !strings.Contains(err.Error(), "Secure Client") {
		t.Errorf("guardrail.cascade.lanes.code_ast: ValidateCascade = %v", err)
	}
	if err := forced.ValidateCodeAST(); err == nil || !strings.Contains(err.Error(), "guardrail.code_ast") {
		t.Errorf("guardrail.code_ast: ValidateCodeAST = %v", err)
	}
	if err := plain.ValidateCodeAST(); err != nil {
		t.Errorf("no key: ValidateCodeAST = %v", err)
	}
	for _, v := range []string{"true", "false"} {
		if _, err := loadManagedCodeAST(t, "darwin", codeASTSecureClientHead+"guardrail:\n  code_ast:\n    languages:\n      python: "+v+"\n"); err == nil || !strings.Contains(err.Error(), "guardrail.code_ast") {
			t.Errorf("python: %s: load = %v, want a refusal naming the key", v, err)
		}
	}
	// A cascade does not stop a load (it falls back); every writer refuses it.
	cfg, err := loadManagedCodeAST(t, "darwin", codeASTSecureClientHead+codeASTLaneDoc("block"))
	if err != nil {
		t.Fatal(err)
	}
	if CascadeCandidateError(cfg) == nil || cfg.EffectiveCodeASTMode("") != CascadeLaneOff {
		t.Errorf("Secure Client cascade: candidate error %v, mode %q", CascadeCandidateError(cfg), cfg.EffectiveCodeASTMode(""))
	}
	var nilConfig *Config
	if nilConfig.EffectiveCodeASTMode("") != CascadeLaneOff {
		t.Error("nil config runs the lane")
	}
}

func TestGuardrailPolicyDigestCoversCodeAST(t *testing.T) {
	digest := func(languages CodeASTLanguagesConfig) string {
		t.Helper()
		cfg := &Config{Guardrail: GuardrailConfig{Mode: "action", CodeAST: CodeASTConfig{Languages: languages}}}
		got, err := GuardrailPolicyDigest(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Guardrail.CodeAST.Languages != languages {
			t.Fatal("digesting changed the configuration")
		}
		return got
	}
	on, off := true, false
	unset := digest(CodeASTLanguagesConfig{})
	if digest(CodeASTLanguagesConfig{Python: &on, PowerShell: &on}) != unset {
		t.Error("a language set to its default changed the digest")
	}
	seen := map[string]string{unset: "unset"}
	for name, l := range map[string]CodeASTLanguagesConfig{
		"python": {Python: &off}, "javascript": {JavaScript: &off}, "perl": {Perl: &off}, "ruby": {Ruby: &off}, "powershell": {PowerShell: &off},
	} {
		got := digest(l)
		if other, dup := seen[got]; dup {
			t.Errorf("%s off digests like %s", name, other)
		}
		seen[got] = name
	}
}

func TestCodeASTReleaseFloors(t *testing.T) {
	for raw, want := range map[string]string{
		codeASTLaneDoc("off"): "guardrail.cascade.lanes.code_ast",
		"guardrail:\n  code_ast:\n    languages:\n      perl: false\n":                  "guardrail.code_ast",
		"enterprise:\n  inspection:\n    code_ast: inherit\n":                           "enterprise.inspection.code_ast",
		"guardrail:\n  cascade:\n    admin:\n      locked: [unknown, lanes.code_ast]\n": "guardrail.cascade.admin.locked: lanes.code_ast",
	} {
		keys, floor := ReleaseKeyFloorsInRaw([]byte(raw))
		if floor != "1.0.15" || !strings.Contains(strings.Join(keys, "\n"), want) {
			t.Errorf("%s: keys %v, floor %q; want %s at 1.0.15", raw, keys, floor, want)
		}
	}
	if _, floor := ReleaseKeyFloorsInRaw([]byte("guardrail:\n  cascade:\n    admin:\n      locked: [lanes]\n")); floor != "1.0.10" {
		t.Errorf("a lock on every lane needs %q, want 1.0.10", floor)
	}
}
