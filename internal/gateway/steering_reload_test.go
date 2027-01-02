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
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
)

// An operator's edit of an entry, and switching steering off, reach the next
// block after the config reload, with no gateway restart.
func TestSteeringEditReachesTheNextBlockAfterAReload(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	resetConnectorRuleCategories(t)
	fixture := newSidecarV8BootstrapFixture(t, config.ConfigVersionV9, "")
	sidecar := fixture.sidecar
	echoes := retiredSteeringEchoes.Load()
	t.Cleanup(func() {
		retiredSteeringEchoes.Store(echoes)
		audit.SetPolicyStamp(nil)
	})
	write := func(rules string) []byte {
		t.Helper()
		raw := []byte(fmt.Sprintf("config_version: 9\ndata_dir: %q\nobservability: {}\nguardrail:\n  mode: action\n  connector: codex\n  rules: {%s}\n",
			fixture.dataDir, rules))
		if err := os.WriteFile(fixture.configPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	entry := func(instead string) string {
		return `steering: [{id: OPS-DELETE, finding_pattern: CMD-RM-RF, instead: "` + instead + `"}]`
	}
	const before, edited = "Move the folder to the project trash directory.", "Ask the storage owner to archive the folder."

	raw := write("steering_enabled: true, " + entry(before))
	initial, err := config.LoadRuntimeV8File(fixture.configPath)
	if err != nil {
		t.Fatal(err)
	}
	sidecar.publishConfig(initial)
	if bound, err := sidecar.BootstrapObservabilityRuntime(t.Context(), fixture.configPath, raw); err != nil || !bound {
		t.Fatalf("bootstrap: bound=%t err=%v", bound, err)
	}
	boot := identityGeneration(t, initial)
	boot.N = 1
	sidecar.publishGeneration(boot)
	manager := newConfigManagerWithSnapshot(fixture.configPath, initial, nil, sidecar.health,
		sidecar.observabilityV8ActivePlanDigest(), sidecar.applyConfigReloadSnapshot)
	manager.bindInitialObservabilityV8Plan(sidecar.observabilityV8ActivePlan())
	api := &APIServer{scannerCfg: initial}
	api.SetGenerationSource(sidecar.Generation)

	block := func() string {
		return nativeDecisionReason(steeringHookAnswer(t, api, t.Context(), "codex", steeringDeleteCall))
	}
	if got := block(); !strings.Contains(got, before) {
		t.Fatalf("control: before the edit the block reads %q", got)
	}
	reload := func(rules string) string {
		t.Helper()
		write(rules)
		if err := manager.Reload(t.Context(), "test"); err != nil {
			t.Fatal(err)
		}
		return block()
	}
	if got := reload("steering_enabled: true, " + entry(edited)); !strings.Contains(got, edited) || strings.Contains(got, before) {
		t.Errorf("after the edit the block reads %q, want %q", got, edited)
	}
	if got := reload("steering_enabled: false, " + entry(edited)); got != steeringDeleteBlock {
		t.Errorf("after steering went off the block reads %q, want %q", got, steeringDeleteBlock)
	}
	if got := reload("steering_enabled: true, " + entry(edited)); !strings.Contains(got, edited) {
		t.Errorf("after steering came back on the block reads %q, want %q", got, edited)
	}
}
