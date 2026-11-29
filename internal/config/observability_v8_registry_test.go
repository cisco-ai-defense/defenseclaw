// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/observability/taxonomy"
)

// TestObservabilityV8CompileRefusesWithoutTheRegistries pins the fail-closed
// half of rel-1-0-10:GAP-1829: in a program that does not link
// internal/observability (the hook), the v8 observability compile refuses
// every source, the valid one included, and each registry lookup refuses
// instead of skipping its check.
func TestObservabilityV8CompileRefusesWithoutTheRegistries(t *testing.T) {
	if _, err := CompileObservabilityV8(nil); err != nil {
		t.Fatalf("with the registries linked: %v", err)
	}
	linked := observabilityV8Registered
	t.Cleanup(func() { observabilityV8Registered = linked })
	observabilityV8Registered = func() (taxonomy.Registry, bool) { return taxonomy.Registry{}, false }

	if _, err := CompileObservabilityV8(nil); !errors.Is(err, errObservabilityV8RegistryNotLinked) {
		t.Fatalf("CompileObservabilityV8 without the registries = %v, want %v", err, errObservabilityV8RegistryNotLinked)
	}
	if _, err := ParseCompileObservabilityV8("config.yaml", []byte("config_version: 8\nobservability: {}\n"),
		ObservabilityV8CompileOptions{DefaultDataDir: t.TempDir()}); !errors.Is(err, errObservabilityV8RegistryNotLinked) {
		t.Fatalf("ParseCompileObservabilityV8 without the registries = %v, want %v", err, errObservabilityV8RegistryNotLinked)
	}
	if observabilityV8IsRegisteredEventName("guardrail.evaluation") ||
		observabilityV8IsRegisteredEventNameForSignal(taxonomy.SignalLogs, "guardrail.evaluation") ||
		observabilityV8IsGatewayEvent("scan") || observabilityV8IsAuditAction("scan") {
		t.Fatal("a registry lookup accepted a name without the registries")
	}
	if err := observabilityV8CheckCustomResourceAttributes(map[string]string{}); !errors.Is(err, errObservabilityV8RegistryNotLinked) {
		t.Fatalf("resource attribute check without the registries = %v", err)
	}
}
