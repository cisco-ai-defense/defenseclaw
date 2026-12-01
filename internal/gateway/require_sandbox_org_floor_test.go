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
	"github.com/defenseclaw/defenseclaw/internal/openshell/sandboxapi"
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
		"smkb-strict": {Description: "Strict", Sandbox: &config.OpenShellAdminConfig{
			RequiredFor: []string{"codex"}}},
	}
	cfg.Guardrail.DefaultProfile = "smkb-dev"
	api.initGuardrailProfiles(cfg)
	if api.guardrailProfileSet() == nil {
		t.Fatal("profiles did not load")
	}
	project := requireSandboxProject(t)
	out := postRequireSandboxHook(t, api, requireSandboxHooks[0], project, nil, nil)
	want := sandboxapi.HostRunRefused("claudecode", "", project, "it-security@example.com")
	if out["reason"] != want {
		t.Fatalf("reason = %v, want %q (no profile named)", out["reason"], want)
	}
}
