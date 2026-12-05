// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package configcatalog

import (
	"encoding/json"
	"fmt"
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
	Doc        string            `json:"_doc"`
	Releases   []string          `json:"releases"`
	Introduced map[string]string `json:"introduced"`
}

const historyDoc = "First DefenseClaw release whose config schema has each settings-catalog key. " +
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
	for _, r := range h.Releases {
		if !semver.IsValid("v" + r) {
			return nil, fmt.Errorf("settings history: release %q is not a version", r)
		}
	}
	for p, r := range h.Introduced {
		if !h.hasRelease(r) {
			return nil, fmt.Errorf("settings history: %s names release %q, which is not recorded", p, r)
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
	h.Releases = append(h.Releases, release)
	sort.Slice(h.Releases, func(i, j int) bool { return semver.Compare("v"+h.Releases[i], "v"+h.Releases[j]) < 0 })
	h.Doc = historyDoc
	return nil
}
