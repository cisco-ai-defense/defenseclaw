// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package configcatalog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The committed catalog is what a management console consumes. Keep the
// profile-priority settings in it when the schema gains the feature.
func TestPriorityProfileKeysInPublishedCatalog(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, "schemas/config/catalog/settings-catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	var catalog SettingsCatalog
	if err := json.Unmarshal(data, &catalog); err != nil {
		t.Fatal(err)
	}
	byPath := make(map[string]Setting, len(catalog.Settings))
	for _, setting := range catalog.Settings {
		byPath[setting.Path] = setting
	}
	for _, path := range []string{
		"guardrail.profile_selection",
		"guardrail.profiles.<key>.priority",
		"guardrail.profiles.<key>.machine_overlay",
		"enterprise.owner_selection.population",
		"enterprise.owner_selection.overlays",
	} {
		if _, ok := byPath[path]; !ok {
			t.Errorf("published catalog is missing %s", path)
			continue
		}
		if byPath[path].LockedReason != nil {
			t.Errorf("%s is marked read-only in the published catalog", path)
		}
	}
	selection := byPath["guardrail.profile_selection"]
	if selection.Scope != ScopeMachine || selection.Kind != "enum" || selection.Default != "strictest" ||
		!slices.Contains(selection.Enum, any("priority")) {
		t.Errorf("profile selection editor = scope %q kind %q default %v values %v", selection.Scope, selection.Kind, selection.Default, selection.Enum)
	}
	priority := byPath["guardrail.profiles.<key>.priority"]
	if priority.Scope != ScopeProfile || priority.Kind != "integer" || priority.Constraints["minimum"] != float64(1) ||
		priority.Constraints["maximum"] != float64(1024) {
		t.Errorf("profile priority editor = scope %q kind %q bounds %v", priority.Scope, priority.Kind, priority.Constraints)
	}
	if owner := byPath["enterprise.owner_selection.population"]; owner.Scope != ScopeMachine {
		t.Errorf("owner selection scope = %q, want machine", owner.Scope)
	}
	if overlays := byPath["enterprise.owner_selection.overlays"]; overlays.Scope != ScopeMachine || overlays.Kind != "map" {
		t.Errorf("owner overlays editor = scope %q kind %q, want machine map", overlays.Scope, overlays.Kind)
	}
}
