// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The settings catalog a management console reads states the bounds the
// gateway keeps a config steering entry to, at every rules scope: the schema
// takes up to 4096 characters, and an entry outside the bounds is left out.
func TestSettingsCatalogStatesTheGatewaySteeringBounds(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, "schemas/config/catalog/settings-catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Settings []struct {
			Path        string `json:"path"`
			Description string `json:"description"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(data, &catalog); err != nil {
		t.Fatal(err)
	}
	accepts := func(id string) bool {
		_, reason := checkSteeringEntry(SteeringEntry{ID: id, Instead: "Ask the user before running this step.", Preventive: true}, nil)
		return reason == ""
	}
	idMin, idMax := 0, 0
	for idMin < 4096 && !accepts(strings.Repeat("A", idMin)) {
		idMin++
	}
	for idMax < 4096 && accepts(strings.Repeat("A", idMax+1)) {
		idMax++
	}
	var first, rest []rune
	for r := rune(' '); r <= '~'; r++ {
		if accepts(string(r)) {
			first = append(first, r)
		}
		if accepts("A" + string(r)) {
			rest = append(rest, r)
		}
	}
	if string(first) != "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ" || string(rest) != "-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_" {
		t.Errorf("the gateway takes ids starting with %q and going on with %q, which the id bound below does not describe", string(first), string(rest))
	}
	text := fmt.Sprintf("%d to %d bytes once trimmed", MinSteeringTextBytes, MaxSteeringTextBytes)
	want := map[string]string{
		"id":              fmt.Sprintf("%d to %d upper-case letters, digits, '_', '.' or '-', starting with a letter or digit", idMin, idMax),
		"finding_pattern": fmt.Sprintf("at most %d bytes", maxRegexBytes),
		"instead":         text,
		"why":             text,
	}
	scopes := map[string]int{}
	for _, setting := range catalog.Settings {
		_, field, ok := strings.Cut(setting.Path, ".steering[].")
		bound, checked := want[field]
		if !ok || !checked {
			continue
		}
		scopes[field]++
		if !strings.Contains(setting.Description, bound) {
			t.Errorf("%s description %q does not state %q", setting.Path, setting.Description, bound)
		}
	}
	for field := range want {
		if scopes[field] != scopes["instead"] || scopes[field] == 0 {
			t.Errorf("catalog has steering[].%s at %d rules scopes and instead at %d", field, scopes[field], scopes["instead"])
		}
	}
}
