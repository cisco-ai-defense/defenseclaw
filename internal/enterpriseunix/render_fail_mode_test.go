// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// The runtime descriptor names each connector the administrator's config
// resolves open (owner decision 2026-10-20), so the `--enterprise-managed`
// hook runtime can honor it; none when nothing is open.
func TestOpenHookConnectorsFollowTheAdministratorsConfig(t *testing.T) {
	loaded := &config.Config{DeploymentMode: "managed_enterprise"}
	loaded.Enterprise.Profile = "standalone"
	loaded.Guardrail.Connectors = map[string]config.PerConnectorGuardrailConfig{
		"codex": {HookFailMode: "open"},
		"kiro":  {HookFailMode: "closed"},
	}
	cfg := &validatedConfig{Connectors: []string{"kiro", "codex"}, Loaded: loaded}
	if got := strings.Join(openHookConnectors(cfg, []string{"codex", "claudecode"}), ","); got != "codex" {
		t.Fatalf("open hook connectors = %q, want codex", got)
	}
	loaded.Guardrail.HookFailMode = "open"
	if got := strings.Join(openHookConnectors(cfg, []string{"claudecode"}), ","); got != "claudecode,codex" {
		t.Fatalf("global open: open hook connectors = %q, want claudecode,codex", got)
	}
	loaded.Guardrail.HookFailMode = ""
	loaded.Guardrail.Connectors = nil
	if got := openHookConnectors(cfg, []string{"codex"}); got != nil {
		t.Fatalf("unset fail mode: open hook connectors = %q, want none", got)
	}
	if got := openHookConnectors(nil, nil); got != nil {
		t.Fatalf("no config: %q", got)
	}
}

// GAP-0362 (LEAD DECISION): an administrator's explicit per-connector open
// for a connector outside the enrolled list (Hermes registered per user on a
// managed host) reaches the descriptor, so the native managed hook honours
// it during an outage; a closed peer stays closed.
func TestOpenHookConnectorsKeepAnExplicitOpenOutsideTheEnrolledList(t *testing.T) {
	loaded := &config.Config{DeploymentMode: "managed_enterprise"}
	loaded.Enterprise.Profile = "standalone"
	loaded.Guardrail.Connectors = map[string]config.PerConnectorGuardrailConfig{
		"codex":      {HookFailMode: "open"},
		"claudecode": {HookFailMode: "closed"},
		"hermes":     {HookFailMode: "open"},
		"kiro":       {HookFailMode: "closed"},
	}
	cfg := &validatedConfig{Connectors: []string{"codex", "claudecode"}, Loaded: loaded}
	if got := strings.Join(openHookConnectors(cfg, []string{"codex", "claudecode"}), ","); got != "codex,hermes" {
		t.Fatalf("open hook connectors = %q, want codex,hermes", got)
	}
}

// The descriptor tells the hooks to read no script only when the config turns
// the code_ast lane off, by the lane or by enterprise.inspection.
func TestRenderDescriptorCodeASTScriptBodies(t *testing.T) {
	for name, tc := range map[string]struct {
		lane, inspection string
		want             bool
	}{
		"default": {}, "shadow": {lane: config.CascadeLaneShadow},
		"lane off":       {lane: config.CascadeLaneOff, want: true},
		"inspection off": {lane: config.CascadeLaneBlock, inspection: config.EnterpriseInspectionCodeASTOff, want: true},
	} {
		loaded := &config.Config{DeploymentMode: "managed_enterprise"}
		loaded.Enterprise.Profile = "standalone"
		loaded.Enterprise.Inspection.CodeAST = tc.inspection
		if tc.lane != "" {
			loaded.Guardrail.Cascade.Lanes = config.CascadeLaneValues{config.CascadeLaneCodeAST: tc.lane}
		}
		env := &Env{GOOS: "linux", Layout: managed.StandaloneLayout{APIAddr: managed.StandaloneAPIAddr, HookSocketPath: "/run/defenseclaw/hook.sock"}}
		data, err := env.renderDescriptor(renderInputs{
			Account: Account{Name: "defenseclaw", UID: 995, GID: 985}, PolicyViewDigests: map[string]string{},
			Config: &validatedConfig{Connectors: []string{"codex"}, Loaded: loaded},
		})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		d, err := managed.ParseRuntimeDescriptor(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if d.CodeASTScriptBodiesDisabled != tc.want || strings.Contains(string(data), "code_ast") != tc.want {
			t.Errorf("%s: disabled = %v, want %v", name, d.CodeASTScriptBodiesDisabled, tc.want)
		}
	}
}
