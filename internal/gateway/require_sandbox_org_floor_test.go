// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// TestRequireSandboxRefusalDoesNotBlameAProfileWithoutARule pins GAP-2395: a
// host run the organization's openshell.admin.required_for refuses is not
// attributed to the caller's profile when that profile has no sandbox rule.
func TestRequireSandboxRefusalDoesNotBlameAProfileWithoutARule(t *testing.T) {
	useSandboxAvailability(t, sandboxDevicesUsable)
	api, _ := requireSandboxTestAPI(t, "", "claudecode")
	cfg := api.scannerCfg
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"smkb-dev": {Description: "Developers"},
		"smkb-strict": {Description: "Strict", Sandbox: &config.SandboxAdminConfig{
			RequiredFor: []string{"codex"}}},
	}
	cfg.Guardrail.DefaultProfile = "smkb-dev"
	api.initGuardrailProfiles(cfg)
	if api.guardrailProfileSet() == nil {
		t.Fatal("profiles did not load")
	}
	project := requireSandboxProject(t)
	for _, tc := range []struct {
		name     string
		runtimes []string
		want     string
	}{
		{"openshell", []string{config.SandboxRuntimeOpenShell}, sandboxapi.HostRunRefused("claudecode", "", project, "it-security@example.com")},
		{"box", []string{config.SandboxRuntimeBox}, sandboxapi.HostRunNoManagedRuntime("claudecode", "", "", "it-security@example.com")},
		{"substrate", []string{config.SandboxRuntimeSubstrate}, sandboxapi.HostRunRefusedSubstrate("claudecode", "", "", "it-security@example.com")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api.scannerCfg.Sandbox.Admin.Runtimes = tc.runtimes
			out := postRequireSandboxHook(t, api, requireSandboxHooks[0], project, nil, nil)
			if out["reason"] != tc.want {
				t.Fatalf("reason = %v, want %q (no profile named)", out["reason"], tc.want)
			}
		})
	}
}

func TestRequireSandboxProfileRuntimeFloorNamesProfile(t *testing.T) {
	useSandboxAvailability(t, sandboxDevicesUsable)
	for _, tc := range []struct {
		name, runtime, want string
	}{
		{"box", config.SandboxRuntimeBox, sandboxapi.HostRunNoManagedRuntime("claudecode", "", "smkb-dev", "it-security@example.com")},
		{"substrate", config.SandboxRuntimeSubstrate, sandboxapi.HostRunRefusedSubstrate("claudecode", "", "smkb-dev", "it-security@example.com")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api, _ := requireSandboxTestAPI(t, "", "claudecode")
			cfg := api.scannerCfg
			cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
				"smkb-dev": {Description: "Developers", Sandbox: &config.SandboxAdminConfig{Runtimes: []string{tc.runtime}}},
			}
			cfg.Guardrail.DefaultProfile = "smkb-dev"
			api.initGuardrailProfiles(cfg)
			project := requireSandboxProject(t)
			out := postRequireSandboxHook(t, api, requireSandboxHooks[0], project, nil, nil)
			if out["reason"] != tc.want {
				t.Fatalf("reason = %v, want %q", out["reason"], tc.want)
			}
		})
	}
}

func TestRequireSandboxProfileRemovesSubstrateRoute(t *testing.T) {
	useSandboxAvailability(t, sandboxDevicesUsable)
	api, _ := requireSandboxTestAPI(t, "", "claudecode")
	cfg := api.scannerCfg
	cfg.Sandbox.Admin.Runtimes = []string{config.SandboxRuntimeBox, config.SandboxRuntimeSubstrate}
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"smkb-dev": {Description: "Developers", Sandbox: &config.SandboxAdminConfig{
			Runtimes: []string{config.SandboxRuntimeBox}}},
	}
	cfg.Guardrail.DefaultProfile = "smkb-dev"
	api.initGuardrailProfiles(cfg)
	project := requireSandboxProject(t)
	out := postRequireSandboxHook(t, api, requireSandboxHooks[0], project, nil, nil)
	want := sandboxapi.HostRunNoManagedRuntime("claudecode", "", "smkb-dev", "it-security@example.com")
	if out["reason"] != want {
		t.Fatalf("profile Box-only floor reason = %v, want %q", out["reason"], want)
	}
}

func TestRequireSandboxOrgRequirementProfileOpenShellFloorDoesNotBlameProfile(t *testing.T) {
	useSandboxAvailability(t, sandboxDevicesUsable)
	api, _ := requireSandboxTestAPI(t, "", "claudecode")
	cfg := api.scannerCfg
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"smkb-dev": {Description: "Developers", Sandbox: &config.SandboxAdminConfig{
			Runtimes: []string{config.SandboxRuntimeOpenShell}}},
	}
	cfg.Guardrail.DefaultProfile = "smkb-dev"
	api.initGuardrailProfiles(cfg)
	project := requireSandboxProject(t)
	out := postRequireSandboxHook(t, api, requireSandboxHooks[0], project, nil, nil)
	want := sandboxapi.HostRunRefused("claudecode", "", project, "it-security@example.com")
	if out["reason"] != want {
		t.Fatalf("organization-only requirement reason = %v, want %q", out["reason"], want)
	}
}

func TestRequireSandboxOrgBoxFloorProfileRequirementDoesNotBlameProfile(t *testing.T) {
	useSandboxAvailability(t, sandboxDevicesUsable)
	api, _ := requireSandboxTestAPI(t, "", "claudecode")
	cfg := api.scannerCfg
	cfg.Sandbox.Admin.Runtimes = []string{config.SandboxRuntimeBox}
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"smkb-dev": {Description: "Developers", Sandbox: &config.SandboxAdminConfig{
			RequiredFor: []string{"claudecode"}}},
	}
	cfg.Guardrail.DefaultProfile = "smkb-dev"
	api.initGuardrailProfiles(cfg)
	project := requireSandboxProject(t)
	out := postRequireSandboxHook(t, api, requireSandboxHooks[0], project, nil, nil)
	want := sandboxapi.HostRunNoManagedRuntime("claudecode", "", "", "it-security@example.com")
	if out["reason"] != want {
		t.Fatalf("organization Box floor blamed profile requirement: reason=%v, want=%q", out["reason"], want)
	}
}
