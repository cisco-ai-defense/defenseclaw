// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package v8catalog

import (
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	_ "github.com/defenseclaw/defenseclaw/internal/config/fullconfig"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	observabilityredaction "github.com/defenseclaw/defenseclaw/internal/observability/redaction"
)

func TestObservabilityV8RedactionProfileCatalogDefaultParity(t *testing.T) {
	plan := mustCompileObservabilityV8(t, nil)
	catalog, err := FromPlan(plan)
	if err != nil {
		t.Fatal(err)
	}

	wantNames := []observabilityredaction.ProfileName{
		observabilityredaction.ProfileContent,
		observabilityredaction.ProfileNone,
		observabilityredaction.ProfileSensitive,
		observabilityredaction.ProfileStrict,
	}
	if got := catalog.Names(); !reflect.DeepEqual(got, wantNames) {
		t.Fatalf("catalog names = %v, want %v", got, wantNames)
	}

	for _, effective := range plan.Snapshot().Profiles {
		profile, ok := catalog.Resolve(observabilityredaction.ProfileName(effective.Name))
		if !ok {
			t.Fatalf("catalog is missing %q", effective.Name)
		}
		if profile.Name() != observabilityredaction.ProfileName(effective.Name) ||
			profile.Base() != observabilityredaction.ProfileName(effective.Name) {
			t.Fatalf("built-in identity for %q = name %q, base %q", effective.Name, profile.Name(), profile.Base())
		}
		assertEffectiveProfileParity(t, effective, profile)
	}

}

func TestObservabilityV8PlanResolvesImmutableLocalProfiles(t *testing.T) {
	plan := mustCompileObservabilityV8(t, &config.ObservabilityV8Source{
		Buckets: map[observability.Bucket]config.ObservabilityV8BucketPolicySource{
			observability.BucketSecurityFinding: {RedactionProfile: "strict"},
		},
	})
	for _, bucket := range observability.Buckets() {
		got, err := plan.ResolveLocalRedactionProfile(bucket)
		if err != nil {
			t.Fatalf("bucket %s: %v", bucket, err)
		}
		want := observabilityredaction.ProfileNone
		if bucket == observability.BucketSecurityFinding {
			want = observabilityredaction.ProfileStrict
		}
		if got != want {
			t.Errorf("bucket %s local profile = %q, want %q", bucket, got, want)
		}
	}
	if _, err := plan.ResolveLocalRedactionProfile("future.unreviewed"); err == nil {
		t.Fatal("unreviewed bucket resolved a local profile")
	}
}

func TestObservabilityV8RedactionProfileCatalogCustomParityAndCopySafety(t *testing.T) {
	plan := mustCompileObservabilityV8(t, &config.ObservabilityV8Source{
		RedactionProfiles: map[string]config.ObservabilityV8RedactionProfileSource{
			"zeta": {Extends: "strict"},
			"alpha": {
				Extends:   "sensitive",
				Detectors: []config.ObservabilityV8DetectorGroup{config.ObservabilityV8DetectorPII, config.ObservabilityV8DetectorCredentials},
				FieldClasses: map[config.ObservabilityV8FieldClass]config.ObservabilityV8FieldMode{
					config.ObservabilityV8FieldEvidence:   config.ObservabilityV8ModeWhole,
					config.ObservabilityV8FieldPath:       config.ObservabilityV8ModeRemove,
					config.ObservabilityV8FieldCredential: config.ObservabilityV8ModeWhole,
				},
			},
		},
	})
	snapshot := plan.Snapshot()
	catalog, err := buildObservabilityV8RedactionProfileCatalog(snapshot.Profiles)
	if err != nil {
		t.Fatal(err)
	}

	wantNames := []observabilityredaction.ProfileName{
		"alpha",
		observabilityredaction.ProfileContent,
		observabilityredaction.ProfileNone,
		observabilityredaction.ProfileSensitive,
		observabilityredaction.ProfileStrict,
		"zeta",
	}
	if got := catalog.Names(); !reflect.DeepEqual(got, wantNames) {
		t.Fatalf("catalog names = %v, want deterministic lexical order %v", got, wantNames)
	}
	reversed := append([]config.ObservabilityV8EffectiveProfile(nil), snapshot.Profiles...)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	reorderedCatalog, err := buildObservabilityV8RedactionProfileCatalog(reversed)
	if err != nil {
		t.Fatal(err)
	}
	if got := reorderedCatalog.Names(); !reflect.DeepEqual(got, wantNames) {
		t.Fatalf("reordered catalog names = %v, want %v", got, wantNames)
	}

	alphaEffective := effectiveProfileByName(t, snapshot.Profiles, "alpha")
	alpha, ok := catalog.Resolve("alpha")
	if !ok {
		t.Fatal("custom profile alpha is missing")
	}
	if alpha.Base() != observabilityredaction.ProfileSensitive {
		t.Fatalf("alpha base = %q", alpha.Base())
	}
	assertEffectiveProfileParity(t, alphaEffective, alpha)
	if got := alpha.DetectorGroups(); !reflect.DeepEqual(got, []observabilityredaction.DetectorGroup{
		observabilityredaction.DetectorGroupCredentials,
		observabilityredaction.DetectorGroupPII,
	}) {
		t.Fatalf("alpha detector groups = %v", got)
	}

	// Mutating both the adapter input and accessor results must not mutate the
	// catalog's immutable profiles.
	for index := range snapshot.Profiles {
		if snapshot.Profiles[index].Name == "alpha" {
			snapshot.Profiles[index].Name = "changed"
			snapshot.Profiles[index].Detectors[0] = config.ObservabilityV8DetectorSecrets
			snapshot.Profiles[index].FieldClasses[config.ObservabilityV8FieldEvidence] = config.ObservabilityV8ModeRemove
		}
	}
	groups := alpha.DetectorGroups()
	groups[0] = observabilityredaction.DetectorGroupSecrets
	alphaAgain, ok := catalog.Resolve("alpha")
	if !ok || alphaAgain.Name() != "alpha" {
		t.Fatal("catalog changed after source mutation")
	}
	if got, _ := alphaAgain.Mode(observability.FieldClassEvidence); got != observabilityredaction.ModeWhole {
		t.Fatalf("alpha evidence mode changed to %q", got)
	}
	if got := alphaAgain.DetectorGroups(); !reflect.DeepEqual(got, []observabilityredaction.DetectorGroup{
		observabilityredaction.DetectorGroupCredentials,
		observabilityredaction.DetectorGroupPII,
	}) {
		t.Fatalf("alpha detector groups changed to %v", got)
	}
}

func TestObservabilityV8RedactionAdapterMapsCompleteVocabulary(t *testing.T) {
	profileNames := map[string]observabilityredaction.ProfileName{
		"none":      observabilityredaction.ProfileNone,
		"sensitive": observabilityredaction.ProfileSensitive,
		"content":   observabilityredaction.ProfileContent,
		"strict":    observabilityredaction.ProfileStrict,
	}
	if got := len(observabilityredaction.BuiltInProfiles()); len(profileNames) != got {
		t.Fatalf("profile-name adapter covers %d built-ins, runtime exposes %d", len(profileNames), got)
	}
	for _, profile := range observabilityredaction.BuiltInProfiles() {
		if _, ok := profileNames[string(profile.Name())]; !ok {
			t.Errorf("runtime built-in profile %q is not covered", profile.Name())
		}
	}
	for source, want := range profileNames {
		got, ok := adaptObservabilityV8ProfileName(source)
		if !ok || got != want {
			t.Errorf("profile name %q = %q/%t, want %q/true", source, got, ok, want)
		}
	}
	if _, ok := adaptObservabilityV8ProfileName("future"); ok {
		t.Fatal("unknown profile name was mapped")
	}

	detectorGroups := map[config.ObservabilityV8DetectorGroup]observabilityredaction.DetectorGroup{
		config.ObservabilityV8DetectorPII:         observabilityredaction.DetectorGroupPII,
		config.ObservabilityV8DetectorCredentials: observabilityredaction.DetectorGroupCredentials,
		config.ObservabilityV8DetectorSecrets:     observabilityredaction.DetectorGroupSecrets,
	}
	if got := len(observabilityredaction.DetectorGroups()); len(detectorGroups) != got {
		t.Fatalf("detector-group adapter covers %d groups, runtime exposes %d", len(detectorGroups), got)
	}
	for _, group := range observabilityredaction.DetectorGroups() {
		found := false
		for _, mapped := range detectorGroups {
			found = found || mapped == group
		}
		if !found {
			t.Errorf("runtime detector group %q is not covered", group)
		}
	}
	for source, want := range detectorGroups {
		got, err := adaptObservabilityV8DetectorGroups([]config.ObservabilityV8DetectorGroup{source}, "test")
		if err != nil || len(got) != 1 || got[0] != want {
			t.Errorf("detector group %q = %v, %v; want [%q], nil", source, got, err, want)
		}
	}

	fieldClasses := map[config.ObservabilityV8FieldClass]observability.FieldClass{
		config.ObservabilityV8FieldMetadata:   observability.FieldClassMetadata,
		config.ObservabilityV8FieldIdentifier: observability.FieldClassIdentifier,
		config.ObservabilityV8FieldContent:    observability.FieldClassContent,
		config.ObservabilityV8FieldReason:     observability.FieldClassReason,
		config.ObservabilityV8FieldEvidence:   observability.FieldClassEvidence,
		config.ObservabilityV8FieldError:      observability.FieldClassError,
		config.ObservabilityV8FieldPath:       observability.FieldClassPath,
		config.ObservabilityV8FieldCredential: observability.FieldClassCredential,
	}
	if got := len(observability.FieldClasses()); len(fieldClasses) != got {
		t.Fatalf("field-class adapter covers %d classes, runtime exposes %d", len(fieldClasses), got)
	}
	for _, class := range observability.FieldClasses() {
		found := false
		for _, mapped := range fieldClasses {
			found = found || mapped == class
		}
		if !found {
			t.Errorf("runtime field class %q is not covered", class)
		}
	}
	for source, want := range fieldClasses {
		got, ok := adaptObservabilityV8FieldClass(source)
		if !ok || got != want {
			t.Errorf("field class %q = %q/%t, want %q/true", source, got, ok, want)
		}
	}

	fieldModes := map[config.ObservabilityV8FieldMode]observabilityredaction.TransformationMode{
		config.ObservabilityV8ModePreserve: observabilityredaction.ModePreserve,
		config.ObservabilityV8ModeDetect:   observabilityredaction.ModeDetect,
		config.ObservabilityV8ModeWhole:    observabilityredaction.ModeWhole,
		config.ObservabilityV8ModeHash:     observabilityredaction.ModeHash,
		config.ObservabilityV8ModeRemove:   observabilityredaction.ModeRemove,
	}
	for source, want := range fieldModes {
		got, ok := adaptObservabilityV8FieldMode(source)
		if !ok || got != want {
			t.Errorf("field mode %q = %q/%t, want %q/true", source, got, ok, want)
		}
	}

	if _, err := adaptObservabilityV8DetectorGroups([]config.ObservabilityV8DetectorGroup{"future"}, "test"); err == nil {
		t.Error("unknown detector group was mapped")
	}
	if _, ok := adaptObservabilityV8FieldClass("future"); ok {
		t.Error("unknown field class was mapped")
	}
	if _, ok := adaptObservabilityV8FieldMode("future"); ok {
		t.Error("unknown field mode was mapped")
	}
}

func TestObservabilityV8RedactionProfileCatalogRejectsMutatedEffectiveSnapshots(t *testing.T) {
	defaultProfiles := func() []config.ObservabilityV8EffectiveProfile {
		return mustCompileObservabilityV8(t, nil).Snapshot().Profiles
	}
	customProfiles := func() []config.ObservabilityV8EffectiveProfile {
		return mustCompileObservabilityV8(t, &config.ObservabilityV8Source{
			RedactionProfiles: map[string]config.ObservabilityV8RedactionProfileSource{
				"custom": {Extends: "sensitive"},
			},
		}).Snapshot().Profiles
	}

	tests := []struct {
		name   string
		base   func() []config.ObservabilityV8EffectiveProfile
		mutate func([]config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile
	}{
		{name: "empty", base: defaultProfiles, mutate: func([]config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile { return nil }},
		{name: "effective profile limit", base: defaultProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			return make([]config.ObservabilityV8EffectiveProfile, len(values)+config.ObservabilityV8MaxRedactionProfiles+1)
		}},
		{name: "missing built-in", base: defaultProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			return values[1:]
		}},
		{name: "duplicate", base: defaultProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			return append(values, cloneObservabilityV8Profile(values[0]))
		}},
		{name: "empty name", base: defaultProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			values[0].Name = ""
			return values
		}},
		{name: "built-in flag", base: defaultProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			values[1].BuiltIn = false
			return values
		}},
		{name: "built-in extends", base: defaultProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			values[1].Extends = "strict"
			return values
		}},
		{name: "unknown built-in", base: defaultProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			values[0].Name = "future"
			return values
		}},
		{name: "built-in mode drift", base: defaultProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			values[1].FieldClasses[config.ObservabilityV8FieldContent] = config.ObservabilityV8ModeWhole
			return values
		}},
		{name: "built-in group drift", base: defaultProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			values[1].Detectors = values[1].Detectors[:2]
			return values
		}},
		{name: "built-in duplicate group", base: defaultProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			values[1].Detectors[1] = values[1].Detectors[0]
			return values
		}},
		{name: "built-in unknown group", base: defaultProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			values[1].Detectors[0] = "future"
			return values
		}},
		{name: "custom marked built-in", base: customProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			effectiveProfilePointerByName(t, values, "custom").BuiltIn = true
			return values
		}},
		{name: "custom bad base", base: customProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			effectiveProfilePointerByName(t, values, "custom").Extends = "legacy-v7"
			return values
		}},
		{name: "custom missing field", base: customProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			delete(effectiveProfilePointerByName(t, values, "custom").FieldClasses, config.ObservabilityV8FieldContent)
			return values
		}},
		{name: "custom unknown field", base: customProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			profile := effectiveProfilePointerByName(t, values, "custom")
			delete(profile.FieldClasses, config.ObservabilityV8FieldContent)
			profile.FieldClasses["future"] = config.ObservabilityV8ModeWhole
			return values
		}},
		{name: "custom unknown mode", base: customProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			effectiveProfilePointerByName(t, values, "custom").FieldClasses[config.ObservabilityV8FieldContent] = "future"
			return values
		}},
		{name: "custom invalid strength", base: customProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			effectiveProfilePointerByName(t, values, "custom").FieldClasses[config.ObservabilityV8FieldContent] = config.ObservabilityV8ModePreserve
			return values
		}},
		{name: "custom empty resolved groups", base: customProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			effectiveProfilePointerByName(t, values, "custom").Detectors = []config.ObservabilityV8DetectorGroup{}
			return values
		}},
		{name: "custom duplicate group", base: customProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			profile := effectiveProfilePointerByName(t, values, "custom")
			profile.Detectors = append(profile.Detectors, profile.Detectors[0])
			return values
		}},
		{name: "custom unknown group", base: customProfiles, mutate: func(values []config.ObservabilityV8EffectiveProfile) []config.ObservabilityV8EffectiveProfile {
			effectiveProfilePointerByName(t, values, "custom").Detectors[0] = "future"
			return values
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			profiles := test.mutate(test.base())
			if _, err := buildObservabilityV8RedactionProfileCatalog(profiles); err == nil {
				t.Fatal("mutated effective snapshot was accepted")
			}
		})
	}

	var nilPlan *config.ObservabilityV8Plan
	if _, err := FromPlan(nilPlan); err == nil {
		t.Fatal("nil plan produced a profile catalog")
	}
}

func TestObservabilityV8RedactionAdapterDiagnosticsAreDeterministic(t *testing.T) {
	profiles := mustCompileObservabilityV8(t, nil).Snapshot().Profiles
	profiles[1].FieldClasses[config.ObservabilityV8FieldContent] = "future-content"
	profiles[1].FieldClasses[config.ObservabilityV8FieldEvidence] = "future-evidence"

	var first string
	for attempt := 0; attempt < 32; attempt++ {
		_, err := buildObservabilityV8RedactionProfileCatalog(profiles)
		if err == nil {
			t.Fatal("invalid modes were accepted")
		}
		if attempt == 0 {
			first = err.Error()
		} else if err.Error() != first {
			t.Fatalf("diagnostic changed between attempts: %q != %q", err, first)
		}
	}
}

func assertEffectiveProfileParity(
	t *testing.T,
	effective config.ObservabilityV8EffectiveProfile,
	profile observabilityredaction.Profile,
) {
	t.Helper()
	groups, err := adaptObservabilityV8DetectorGroups(effective.Detectors, "test")
	if err != nil {
		t.Fatal(err)
	}
	if !sameObservabilityV8DetectorGroups(groups, profile.DetectorGroups()) {
		t.Fatalf("%s detector groups = %v, want %v", effective.Name, profile.DetectorGroups(), groups)
	}
	for sourceClass, sourceMode := range effective.FieldClasses {
		class, classOK := adaptObservabilityV8FieldClass(sourceClass)
		mode, modeOK := adaptObservabilityV8FieldMode(sourceMode)
		got, gotOK := profile.Mode(class)
		if !classOK || !modeOK || !gotOK || got != mode {
			t.Fatalf("%s/%s mode = %q/%t, want %q", effective.Name, sourceClass, got, gotOK, mode)
		}
	}
}

func effectiveProfileByName(t *testing.T, profiles []config.ObservabilityV8EffectiveProfile, name string) config.ObservabilityV8EffectiveProfile {
	t.Helper()
	for _, profile := range profiles {
		if profile.Name == name {
			return profile
		}
	}
	t.Fatalf("effective profile %q is missing", name)
	return config.ObservabilityV8EffectiveProfile{}
}

func effectiveProfilePointerByName(t *testing.T, profiles []config.ObservabilityV8EffectiveProfile, name string) *config.ObservabilityV8EffectiveProfile {
	t.Helper()
	for index := range profiles {
		if profiles[index].Name == name {
			return &profiles[index]
		}
	}
	t.Fatalf("effective profile %q is missing", name)
	return nil
}

// TestV7CompatibleUpgradeProfileCompiles pins the exact profile the v7->v8
// upgrade emits, mirroring V7_COMPATIBLE_FIELD_CLASSES in
// cli/defenseclaw/observability/v8_migration.py.
//
// The two live in different languages and only meet during an upgrade, on a
// user's machine, at gateway start. The JSON schema constrains the mode
// vocabulary but not the per-class rules, so a profile that every Python gate
// accepts can still be refused here -- which is what happened: the migration
// asked for identifier "whole", reproducing what the retired legacy-v7
// built-in did, and custom profiles may not touch the class records join on.
// The upgrade then failed after mutating the target. Pin it on this side too.
func TestV7CompatibleUpgradeProfileCompiles(t *testing.T) {
	emitted := map[config.ObservabilityV8FieldClass]config.ObservabilityV8FieldMode{
		"metadata": "preserve", "identifier": "preserve",
		"content": "whole", "reason": "whole",
		"evidence": "whole", "error": "whole",
		"path": "whole", "credential": "whole",
	}

	plan, err := config.CompileObservabilityV8(&config.ObservabilityV8Source{
		RedactionProfiles: map[string]config.ObservabilityV8RedactionProfileSource{
			"v7-compatible": {Extends: "strict", FieldClasses: emitted},
		},
	})
	if err != nil {
		t.Fatalf("the upgrade's v7-compatible profile no longer compiles: %v", err)
	}
	catalog, err := FromPlan(plan)
	if err != nil {
		t.Fatalf("the upgrade's v7-compatible profile is not loadable: %v", err)
	}
	profile, ok := catalog.Resolve("v7-compatible")
	if !ok {
		t.Fatal("the upgrade's v7-compatible profile is missing from the catalog")
	}

	// Every class v7 redacted stays redacted. A future edit that relaxes one
	// of these silently reveals, on upgrade, data the source config hid.
	for class, want := range map[observability.FieldClass]observabilityredaction.TransformationMode{
		observability.FieldClassContent:    observabilityredaction.ModeWhole,
		observability.FieldClassReason:     observabilityredaction.ModeWhole,
		observability.FieldClassEvidence:   observabilityredaction.ModeWhole,
		observability.FieldClassError:      observabilityredaction.ModeWhole,
		observability.FieldClassPath:       observabilityredaction.ModeWhole,
		observability.FieldClassCredential: observabilityredaction.ModeWhole,
	} {
		got, ok := profile.Mode(class)
		if !ok {
			t.Fatalf("%s has no resolved mode", class)
		}
		if got != want {
			t.Errorf("%s = %q, want %q -- the upgrade would reveal what v7 redacted", class, got, want)
		}
	}
}

// TestRetiredLegacyV7ProfileNameCannotBeReclaimed keeps the removed built-in's
// name from coming back as a custom profile.
//
// Nothing else stops it: the name would compile, bucket policies could select
// it, and the audit writer would store it -- but the lifecycle decoder rejects
// that stored name, so the projection is dropped in silence instead of the
// configuration being refused. Refusing at compile time puts the error in
// front of the operator who wrote it.
func TestRetiredLegacyV7ProfileNameCannotBeReclaimed(t *testing.T) {
	_, err := config.CompileObservabilityV8(&config.ObservabilityV8Source{
		RedactionProfiles: map[string]config.ObservabilityV8RedactionProfileSource{
			"legacy-v7": {Extends: "sensitive"},
		},
	})
	if err == nil {
		t.Fatal("a custom profile reclaimed the retired legacy-v7 name")
	}
	if !strings.Contains(err.Error(), "retired") {
		t.Errorf("error = %q, want it to say the name is retired", err)
	}

	// An ordinary custom name still works, so this is a reservation and not a
	// blanket refusal of custom profiles.
	if _, err := config.CompileObservabilityV8(&config.ObservabilityV8Source{
		RedactionProfiles: map[string]config.ObservabilityV8RedactionProfileSource{
			"v7-compatible": {Extends: "strict"},
		},
	}); err != nil {
		t.Fatalf("an ordinary custom profile was refused: %v", err)
	}
}

func mustCompileObservabilityV8(t *testing.T, source *config.ObservabilityV8Source) *config.ObservabilityV8Plan {
	t.Helper()
	plan, err := config.CompileObservabilityV8(source)
	if err != nil {
		t.Fatalf("CompileObservabilityV8: %v", err)
	}
	return plan
}

func cloneObservabilityV8Profile(source config.ObservabilityV8EffectiveProfile) config.ObservabilityV8EffectiveProfile {
	result := source
	result.Detectors = append([]config.ObservabilityV8DetectorGroup(nil), source.Detectors...)
	result.FieldClasses = make(map[config.ObservabilityV8FieldClass]config.ObservabilityV8FieldMode, len(source.FieldClasses))
	for class, mode := range source.FieldClasses {
		result.FieldClasses[class] = mode
	}
	return result
}
