// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// TestManagedRuntimeGuidanceMatchesBoxAndSubstrateFloors keeps the comments
// alongside the managed launch decision aligned with the actual floor rules.
func TestManagedRuntimeGuidanceMatchesBoxAndSubstrateFloors(t *testing.T) {
	boxOnly := config.SandboxAdminConfig{Runtimes: []string{config.SandboxRuntimeBox}}
	if !boxOnly.NoManagedRuntime() || !boxOnly.AllowsRuntime(config.SandboxRuntimeBox) ||
		boxOnly.AllowsRuntime(config.SandboxRuntimeOpenShell) || boxOnly.AllowsRuntime(config.SandboxRuntimeSubstrate) {
		t.Fatal("Box-only floor must refuse a managed host launch without granting an actor")
	}
	substrateOnly := config.SandboxAdminConfig{Runtimes: []string{config.SandboxRuntimeSubstrate}}
	if substrateOnly.NoManagedRuntime() || substrateOnly.AllowsRuntime(config.SandboxRuntimeOpenShell) ||
		!substrateOnly.AllowsRuntime(config.SandboxRuntimeSubstrate) {
		t.Fatal("Substrate-only floor must direct a managed launch to the actor")
	}
	unset := config.SandboxAdminConfig{}
	for _, runtime := range []string{config.SandboxRuntimeOpenShell, config.SandboxRuntimeBox, config.SandboxRuntimeSubstrate} {
		if !unset.AllowsRuntime(runtime) {
			t.Fatalf("unset floor omitted registered runtime %q", runtime)
		}
	}

	authority, err := os.ReadFile("sandbox_authority_routes.go")
	if err != nil {
		t.Fatal(err)
	}
	decision := string(authority)
	start := strings.Index(decision, "if floor.NoManagedRuntime() {")
	if start < 0 {
		t.Fatal("managed runtime refusal branch is missing")
	}
	guidance := decision[max(0, start-350):start]
	if !strings.Contains(guidance, "A floor without a managed runtime cannot start a sandbox here.") ||
		strings.Contains(guidance, "whatever OpenShell") || strings.Contains(guidance, "caller's agents run on Agent") {
		t.Fatalf("managed runtime refusal guidance misstates Box-only behavior: %q", guidance)
	}

	configSource, err := os.ReadFile(filepath.Join("..", "config", "openshell.go"))
	if err != nil {
		t.Fatal(err)
	}
	comment := string(configSource)
	start = strings.Index(comment, "Runtimes []string `mapstructure:")
	if start < 0 {
		t.Fatal("runtime floor field is missing")
	}
	guidance = comment[max(0, start-420):start]
	if !strings.Contains(guidance, "openshell or box") ||
		!strings.Contains(guidance, "substrate (an Agent") ||
		!strings.Contains(guidance, "Unset allows every registered runtime") {
		t.Fatalf("runtime floor field guidance omits Box or unset semantics: %q", guidance)
	}
}
