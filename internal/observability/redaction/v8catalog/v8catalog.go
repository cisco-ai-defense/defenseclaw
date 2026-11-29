// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

// Package v8catalog adapts the resolved redaction profiles of a v8
// observability plan (internal/config) to the runtime redaction catalog. It
// lived in internal/config until rel-1-0-10:GAP-1829, which keeps the
// redaction runtime out of every program that links internal/config without
// the observability stack (the hook).
package v8catalog

import (
	"fmt"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	observabilityredaction "github.com/defenseclaw/defenseclaw/internal/observability/redaction"
)

// FromPlan adapts the plan's resolved profile snapshot to the runtime
// redaction namespace. The adapter revalidates the complete effective
// representation instead of trusting that its producer was the v8 compiler.
func FromPlan(plan *config.ObservabilityV8Plan) (observabilityredaction.ProfileCatalog, error) {
	if plan == nil {
		return observabilityredaction.ProfileCatalog{}, fmt.Errorf("observability v8 redaction profile catalog: plan is nil")
	}
	return buildObservabilityV8RedactionProfileCatalog(plan.RedactionProfiles())
}

func buildObservabilityV8RedactionProfileCatalog(
	profiles []config.ObservabilityV8EffectiveProfile,
) (observabilityredaction.ProfileCatalog, error) {
	builtIns := observabilityredaction.BuiltInProfiles()
	if len(profiles) > len(builtIns)+config.ObservabilityV8MaxRedactionProfiles {
		return observabilityredaction.ProfileCatalog{}, fmt.Errorf(
			"observability.redaction_profiles: got %d effective profiles, maximum is %d",
			len(profiles), len(builtIns)+config.ObservabilityV8MaxRedactionProfiles,
		)
	}
	seen := make(map[string]struct{}, len(profiles))
	custom := make([]observabilityredaction.Profile, 0, len(profiles))

	for index, effective := range profiles {
		path := fmt.Sprintf("observability.redaction_profiles[%d]", index)
		if effective.Name == "" {
			return observabilityredaction.ProfileCatalog{}, fmt.Errorf("%s.name: must not be empty", path)
		}
		if _, duplicate := seen[effective.Name]; duplicate {
			return observabilityredaction.ProfileCatalog{}, fmt.Errorf("%s.name: profile %q is duplicated", path, effective.Name)
		}
		seen[effective.Name] = struct{}{}

		profileName := observabilityredaction.ProfileName(effective.Name)
		builtIn, isBuiltInName := observabilityredaction.BuiltInProfile(profileName)
		if isBuiltInName {
			if err := validateObservabilityV8EffectiveBuiltIn(effective, builtIn, path); err != nil {
				return observabilityredaction.ProfileCatalog{}, err
			}
			continue
		}
		if effective.BuiltIn {
			return observabilityredaction.ProfileCatalog{}, fmt.Errorf("%s: unknown built-in profile %q", path, effective.Name)
		}

		adapted, err := adaptObservabilityV8EffectiveCustomProfile(effective, path)
		if err != nil {
			return observabilityredaction.ProfileCatalog{}, err
		}
		custom = append(custom, adapted)
	}

	for _, builtIn := range builtIns {
		name := builtIn.Name()
		if _, ok := seen[string(name)]; !ok {
			return observabilityredaction.ProfileCatalog{}, fmt.Errorf("observability.redaction_profiles: required built-in profile %q is missing", name)
		}
	}

	catalog, err := observabilityredaction.NewProfileCatalog(custom)
	if err != nil {
		return observabilityredaction.ProfileCatalog{}, fmt.Errorf("observability.redaction_profiles: construct runtime catalog: %w", err)
	}
	return catalog, nil
}

func validateObservabilityV8EffectiveBuiltIn(
	effective config.ObservabilityV8EffectiveProfile,
	want observabilityredaction.Profile,
	path string,
) error {
	if !effective.BuiltIn {
		return fmt.Errorf("%s.built_in: required built-in profile %q is marked custom", path, effective.Name)
	}
	if effective.Extends != "" {
		return fmt.Errorf("%s.extends: built-in profile must not extend another profile", path)
	}
	groups, err := adaptObservabilityV8DetectorGroups(effective.Detectors, path+".detectors")
	if err != nil {
		return err
	}
	if !sameObservabilityV8DetectorGroups(groups, want.DetectorGroups()) {
		return fmt.Errorf("%s.detectors: built-in profile %q detector groups drifted from the runtime contract", path, effective.Name)
	}
	modes, err := adaptObservabilityV8FieldModes(effective.FieldClasses, path+".field_classes")
	if err != nil {
		return err
	}
	for _, class := range observability.FieldClasses() {
		wantMode, ok := want.Mode(class)
		if !ok || modes[class] != wantMode {
			return fmt.Errorf("%s.field_classes.%s: built-in profile %q mode drifted from the runtime contract", path, class, effective.Name)
		}
	}
	return nil
}

func adaptObservabilityV8EffectiveCustomProfile(
	effective config.ObservabilityV8EffectiveProfile,
	path string,
) (observabilityredaction.Profile, error) {
	if effective.BuiltIn {
		return observabilityredaction.Profile{}, fmt.Errorf("%s.built_in: custom profile is marked built-in", path)
	}
	base, ok := adaptObservabilityV8ProfileName(effective.Extends)
	if !ok || (base != observabilityredaction.ProfileSensitive &&
		base != observabilityredaction.ProfileContent &&
		base != observabilityredaction.ProfileStrict) {
		return observabilityredaction.Profile{}, fmt.Errorf("%s.extends: expected sensitive, content, or strict", path)
	}
	groups, err := adaptObservabilityV8DetectorGroups(effective.Detectors, path+".detectors")
	if err != nil {
		return observabilityredaction.Profile{}, err
	}
	modes, err := adaptObservabilityV8FieldModes(effective.FieldClasses, path+".field_classes")
	if err != nil {
		return observabilityredaction.Profile{}, err
	}
	profile, err := observabilityredaction.NewCustomProfile(
		observabilityredaction.ProfileName(effective.Name),
		base,
		groups,
		modes,
	)
	if err != nil {
		return observabilityredaction.Profile{}, fmt.Errorf("%s: invalid effective custom profile: %w", path, err)
	}
	return profile, nil
}

func adaptObservabilityV8ProfileName(value string) (observabilityredaction.ProfileName, bool) {
	switch value {
	case string(observabilityredaction.ProfileNone):
		return observabilityredaction.ProfileNone, true
	case string(observabilityredaction.ProfileSensitive):
		return observabilityredaction.ProfileSensitive, true
	case string(observabilityredaction.ProfileContent):
		return observabilityredaction.ProfileContent, true
	case string(observabilityredaction.ProfileStrict):
		return observabilityredaction.ProfileStrict, true
	default:
		return "", false
	}
}

func adaptObservabilityV8DetectorGroups(
	values []config.ObservabilityV8DetectorGroup,
	path string,
) ([]observabilityredaction.DetectorGroup, error) {
	// Effective profiles contain a fully resolved detector selection. Preserve
	// an empty selection as explicitly empty so corruption cannot turn it into
	// NewCustomProfile's nil-means-inherit input.
	result := make([]observabilityredaction.DetectorGroup, 0, len(values))
	seen := make(map[observabilityredaction.DetectorGroup]struct{}, len(values))
	for _, value := range values {
		var group observabilityredaction.DetectorGroup
		switch value {
		case config.ObservabilityV8DetectorPII:
			group = observabilityredaction.DetectorGroupPII
		case config.ObservabilityV8DetectorCredentials:
			group = observabilityredaction.DetectorGroupCredentials
		case config.ObservabilityV8DetectorSecrets:
			group = observabilityredaction.DetectorGroupSecrets
		default:
			return nil, fmt.Errorf("%s: unknown detector group %q", path, value)
		}
		if _, duplicate := seen[group]; duplicate {
			return nil, fmt.Errorf("%s: duplicate detector group %q", path, value)
		}
		seen[group] = struct{}{}
		result = append(result, group)
	}
	return result, nil
}

func adaptObservabilityV8FieldModes(
	values map[config.ObservabilityV8FieldClass]config.ObservabilityV8FieldMode,
	path string,
) (map[observability.FieldClass]observabilityredaction.TransformationMode, error) {
	canonicalClasses := observability.FieldClasses()
	if len(values) != len(canonicalClasses) {
		return nil, fmt.Errorf("%s: expected exactly %d canonical field classes, got %d", path, len(canonicalClasses), len(values))
	}
	result := make(map[observability.FieldClass]observabilityredaction.TransformationMode, len(values))
	for _, fieldClass := range [...]config.ObservabilityV8FieldClass{
		config.ObservabilityV8FieldMetadata,
		config.ObservabilityV8FieldIdentifier,
		config.ObservabilityV8FieldContent,
		config.ObservabilityV8FieldReason,
		config.ObservabilityV8FieldEvidence,
		config.ObservabilityV8FieldError,
		config.ObservabilityV8FieldPath,
		config.ObservabilityV8FieldCredential,
	} {
		mode, present := values[fieldClass]
		if !present {
			return nil, fmt.Errorf("%s.%s: canonical field class is missing", path, fieldClass)
		}
		adaptedClass, ok := adaptObservabilityV8FieldClass(fieldClass)
		if !ok {
			return nil, fmt.Errorf("%s: adapter does not map canonical field class %q", path, fieldClass)
		}
		adaptedMode, ok := adaptObservabilityV8FieldMode(mode)
		if !ok {
			return nil, fmt.Errorf("%s.%s: unknown transformation mode %q", path, fieldClass, mode)
		}
		result[adaptedClass] = adaptedMode
	}
	for _, fieldClass := range canonicalClasses {
		if _, ok := result[fieldClass]; !ok {
			return nil, fmt.Errorf("%s.%s: runtime field class is not mapped by the adapter", path, fieldClass)
		}
	}
	return result, nil
}

func adaptObservabilityV8FieldClass(value config.ObservabilityV8FieldClass) (observability.FieldClass, bool) {
	switch value {
	case config.ObservabilityV8FieldMetadata:
		return observability.FieldClassMetadata, true
	case config.ObservabilityV8FieldIdentifier:
		return observability.FieldClassIdentifier, true
	case config.ObservabilityV8FieldContent:
		return observability.FieldClassContent, true
	case config.ObservabilityV8FieldReason:
		return observability.FieldClassReason, true
	case config.ObservabilityV8FieldEvidence:
		return observability.FieldClassEvidence, true
	case config.ObservabilityV8FieldError:
		return observability.FieldClassError, true
	case config.ObservabilityV8FieldPath:
		return observability.FieldClassPath, true
	case config.ObservabilityV8FieldCredential:
		return observability.FieldClassCredential, true
	default:
		return "", false
	}
}

func adaptObservabilityV8FieldMode(value config.ObservabilityV8FieldMode) (observabilityredaction.TransformationMode, bool) {
	switch value {
	case config.ObservabilityV8ModePreserve:
		return observabilityredaction.ModePreserve, true
	case config.ObservabilityV8ModeDetect:
		return observabilityredaction.ModeDetect, true
	case config.ObservabilityV8ModeWhole:
		return observabilityredaction.ModeWhole, true
	case config.ObservabilityV8ModeHash:
		return observabilityredaction.ModeHash, true
	case config.ObservabilityV8ModeRemove:
		return observabilityredaction.ModeRemove, true
	default:
		return "", false
	}
}

func sameObservabilityV8DetectorGroups(left, right []observabilityredaction.DetectorGroup) bool {
	if len(left) != len(right) {
		return false
	}
	seen := make(map[observabilityredaction.DetectorGroup]struct{}, len(left))
	for _, group := range left {
		seen[group] = struct{}{}
	}
	for _, group := range right {
		if _, ok := seen[group]; !ok {
			return false
		}
	}
	return true
}
