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
	"github.com/defenseclaw/defenseclaw/internal/sandboxreg"
)

func TestRequiredByProfile(t *testing.T) {
	cfg := &config.Config{}
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"a": {Sandbox: &config.SandboxAdminConfig{RequiredFor: []string{"claudecode"}}},
		"b": {},
	}
	if got := requiredByProfile(cfg, "a", "claudecode"); got != "a" {
		t.Errorf("profile that requires = %q, want a", got)
	}
	if got := requiredByProfile(cfg, "a", "codex"); got != "" {
		t.Errorf("another connector = %q, want empty", got)
	}
	if got := requiredByProfile(cfg, "b", "claudecode"); got != "" {
		t.Errorf("profile without a rule = %q, want empty", got)
	}
	if got := requiredByProfile(cfg, "", "claudecode"); got != "" {
		t.Errorf("no profile = %q, want empty", got)
	}
}

func TestSandboxRegistrationConstraintSourcesUsePinnedMembers(t *testing.T) {
	cfg := &config.Config{}
	cfg.Sandbox.Admin.UserApprovals = config.OpenShellUserApprovalsSession
	cfg.Sandbox.Admin.EgressAllowOnly = []string{"org.example"}
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"current": {Sandbox: &config.SandboxAdminConfig{EgressAllowOnly: []string{"profile.example"}}},
		"created": {Sandbox: &config.SandboxAdminConfig{EgressBlock: []string{"pinned.example"}}},
	}
	created := "withheld display label"
	reg := sandboxreg.Registration{Profile: "strictest combination", ProfileMembers: []string{"current"},
		CreateProfile: &created, CreateProfileMembers: []string{"created"}}
	got := sandboxRegistrationConstraintSources(cfg, reg)
	for key, want := range map[string]string{
		"user_approvals": "organization",
		"egress_allow_only:organization:org.example": "organization",
		"egress_allow_only:profile:profile.example":  "profile",
		"egress_block:pinned.example":                "profile",
	} {
		if got[key] != want {
			t.Fatalf("%s source = %q, want %q; all=%v", key, got[key], want, got)
		}
	}
}

func TestSandboxConstraintSources(t *testing.T) {
	off := false
	cfg := &config.Config{}
	cfg.Sandbox.Admin.AllowUnblock = &off
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"a": {Sandbox: &config.SandboxAdminConfig{AllowUnblock: &off,
			UserApprovals: config.OpenShellUserApprovalsNone, EgressBlock: []string{"blocked.example"}}},
	}
	got := sandboxConstraintSources(cfg, "a")
	if got["allow_unblock"] != "organization" || got["user_approvals"] != "profile" || got["egress_block"] != "profile" {
		t.Fatalf("constraint sources = %v", got)
	}
	cfg.Sandbox.Admin.UserApprovals = config.OpenShellUserApprovalsNone
	cfg.Sandbox.Admin.EgressBlock = []string{"other.example"}
	got = sandboxConstraintSources(cfg, "a")
	if got["user_approvals"] != "organization" || got["egress_block"] != "organization" {
		t.Fatalf("base floor should own keys it sets: %v", got)
	}
	if got["egress_block:other.example"] != "organization" || got["egress_block:blocked.example"] != "profile" {
		t.Fatalf("egress pattern sources = %v", got)
	}
}

func TestRuntimeFloorProfileUsesCallerFloorLookup(t *testing.T) {
	cfg := &config.Config{}
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"a": {Sandbox: &config.SandboxAdminConfig{Runtimes: []string{config.SandboxRuntimeBox}}},
	}
	floor := config.SandboxAdminConfig{Runtimes: []string{config.SandboxRuntimeBox}}
	lookedUp := false
	lookup := func(_ *config.Config, profile string) (config.SandboxAdminConfig, string, error) {
		if profile != "" {
			t.Fatalf("organization floor lookup profile = %q", profile)
		}
		lookedUp = true
		return config.SandboxAdminConfig{Runtimes: []string{config.SandboxRuntimeBox, config.SandboxRuntimeSubstrate}}, "", nil
	}
	if got := runtimeFloorProfile(cfg, "a", floor, lookup); got != "a" || !lookedUp {
		t.Fatalf("profile attribution = %q; caller lookup used = %t", got, lookedUp)
	}
}
