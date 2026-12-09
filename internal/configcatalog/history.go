// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package configcatalog

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"golang.org/x/mod/semver"
)

// History records, for each config.yaml key, the first DefenseClaw release
// whose configuration schema has it. A device validates config.yaml against
// its own closed schema and refuses the whole file for an unknown key, so a
// console leaves out every key newer than a device group's oldest release.
//
// The file is updated once per release (RecordRelease) from that release's
// schema; the catalog of a later build reads it.
type History struct {
	Doc            string                       `json:"_doc"`
	Releases       []string                     `json:"releases"`
	Introduced     map[string]string            `json:"introduced"`
	EnumValues     map[string][]string          `json:"enum_values"`
	EnumIntroduced map[string]map[string]string `json:"enum_introduced,omitempty"`
}

const historyDoc = "First DefenseClaw release whose config schema has each settings-catalog key. " +
	"Finite scalar, item, whole-list and object-variant field choices are tracked from the first release recorded with value history. " +
	"Written by go run ./cmd/generate-config-catalogs --record-release VERSION after each release; do not edit by hand."

// ParseHistory decodes a history file.
func ParseHistory(data []byte) (*History, error) {
	var h History
	if err := json.Unmarshal(data, &h); err != nil {
		return nil, fmt.Errorf("parse settings history: %w", err)
	}
	if h.Introduced == nil {
		h.Introduced = map[string]string{}
	}
	for i, r := range h.Releases {
		if !semver.IsValid("v" + r) {
			return nil, fmt.Errorf("settings history: release %q is not a version", r)
		}
		if i > 0 && semver.Compare("v"+h.Releases[i-1], "v"+r) >= 0 {
			return nil, fmt.Errorf("settings history: release %q must follow %q", r, h.Releases[i-1])
		}
	}
	for p, r := range h.Introduced {
		if !h.hasRelease(r) {
			return nil, fmt.Errorf("settings history: %s names release %q, which is not recorded", p, r)
		}
	}
	if h.EnumValues == nil && len(h.EnumIntroduced) != 0 {
		return nil, fmt.Errorf("settings history: enum introductions require a recorded value baseline")
	}
	for p, values := range h.EnumValues {
		seen := map[string]bool{}
		for _, value := range values {
			if seen[value] || !json.Valid([]byte(value)) {
				return nil, fmt.Errorf("settings history: %s has duplicate or invalid enum value %q", p, value)
			}
			seen[value] = true
		}
	}
	for p, values := range h.EnumIntroduced {
		for value, release := range values {
			if !h.hasRelease(release) || !slices.Contains(h.EnumValues[p], value) {
				return nil, fmt.Errorf("settings history: %s enum value %q has invalid release %q", p, value, release)
			}
		}
	}
	return &h, nil
}

func (h *History) hasRelease(r string) bool {
	for _, x := range h.Releases {
		if x == r {
			return true
		}
	}
	return false
}

// Latest is the newest recorded release, "" when none is.
func (h *History) Latest() string {
	if h == nil || len(h.Releases) == 0 {
		return ""
	}
	return h.Releases[len(h.Releases)-1]
}

// RecordRelease adds release with the keys of its schema: a key no earlier
// release has is introduced in release, and a key the release no longer has
// is dropped, so a key added again later gets the later release.
func (h *History) RecordRelease(release string, schema []byte) error {
	if !semver.IsValid("v" + release) {
		return fmt.Errorf("release %q is not a version", release)
	}
	if latest := h.Latest(); latest != "" && semver.Compare("v"+release, "v"+latest) <= 0 {
		return fmt.Errorf("release %s is not newer than the last recorded release %s", release, latest)
	}
	var root schemaNode
	if err := json.Unmarshal(schema, &root); err != nil {
		return fmt.Errorf("parse schema: %w", err)
	}
	leaves, err := flattenSchema(root)
	if err != nil {
		return err
	}
	if h.Introduced == nil {
		h.Introduced = map[string]string{}
	}
	for p := range h.Introduced {
		if _, ok := leaves[p]; !ok {
			delete(h.Introduced, p)
		}
	}
	for p := range leaves {
		if _, ok := h.Introduced[p]; !ok {
			h.Introduced[p] = release
		}
	}
	currentEnums := make(map[string][]string)
	for p, leaf := range leaves {
		addChoice := func(value any) error {
			key, err := enumHistoryKey(value)
			if err != nil {
				return err
			}
			if !slices.Contains(currentEnums[p], key) {
				currentEnums[p] = append(currentEnums[p], key)
			}
			return nil
		}
		for _, value := range leaf.enum {
			if err := addChoice(value); err != nil {
				return fmt.Errorf("settings history: %s enum value: %w", p, err)
			}
		}
		for field, values := range leaf.variantFields {
			for _, value := range values {
				if err := addChoice(map[string]any{"field": field, "value": value}); err != nil {
					return fmt.Errorf("settings history: %s.%s choice: %w", p, field, err)
				}
			}
		}
		for _, value := range leaf.wholeListChoices {
			if err := addChoice(map[string]any{"whole_list": value}); err != nil {
				return fmt.Errorf("settings history: %s whole-list choice: %w", p, err)
			}
		}
		if len(currentEnums[p]) > 0 {
			sort.Strings(currentEnums[p])
		}
	}
	if h.EnumValues != nil {
		if h.EnumIntroduced == nil {
			h.EnumIntroduced = map[string]map[string]string{}
		}
		for p, values := range currentEnums {
			for _, value := range values {
				if !slices.Contains(h.EnumValues[p], value) {
					if h.EnumIntroduced[p] == nil {
						h.EnumIntroduced[p] = map[string]string{}
					}
					h.EnumIntroduced[p][value] = release
				}
			}
		}
		for p, values := range h.EnumIntroduced {
			for value := range values {
				if !slices.Contains(currentEnums[p], value) {
					delete(values, value)
				}
			}
			if len(values) == 0 {
				delete(h.EnumIntroduced, p)
			}
		}
	}
	h.EnumValues = currentEnums
	h.Releases = append(h.Releases, release)
	h.Doc = historyDoc
	return nil
}

// enumHistoryKey keeps value types distinct in history (for example, 10 and
// "10"). The catalog uses the readable value as its per-value floor key.
func enumHistoryKey(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}
