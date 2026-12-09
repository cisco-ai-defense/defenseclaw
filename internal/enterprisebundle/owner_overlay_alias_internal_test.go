// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisebundle

import (
	"bytes"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestOwnerOverlayDoesNotChangeAliasedSibling(t *testing.T) {
	base, err := parseConfigNode([]byte("codex: &shared\n  mode: observe\nopenclaw: *shared\n"))
	if err != nil {
		t.Fatal(err)
	}
	over, err := parseConfigNode([]byte("codex:\n  mode: enforce\n"))
	if err != nil {
		t.Fatal(err)
	}
	base, err = expandOwnerYAMLAliases(base, map[*yaml.Node]bool{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	mergeYAMLMapping(base.Content[0], over.Content[0])
	var raw bytes.Buffer
	if err := yaml.NewEncoder(&raw).Encode(base); err != nil {
		t.Fatal(err)
	}
	var got map[string]map[string]string
	if err := yaml.Unmarshal(raw.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["codex"]["mode"] != "enforce" || got["openclaw"]["mode"] != "observe" {
		t.Fatalf("owner overlay changed another key: %v", got)
	}
}
