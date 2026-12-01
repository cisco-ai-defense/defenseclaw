// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSandboxKeyTableBothDirections(t *testing.T) {
	for _, tc := range []struct{ v10, v9 string }{
		{"sandbox.enabled", "openshell.enabled"},
		{"sandbox.ingress_port", "openshell.ingress_port"},
		{"sandbox.egress.block[0]", "openshell.egress.block[0]"},
		{"sandbox.admin.allowed_credentials", "openshell.admin.allowed_credentials"},
		{"sandbox.workdir.undo_ignored.max_mb", "openshell.workdir.undo_ignored.max_mb"},
		{"sandbox.openshell.binary", "openshell.binary"},
		{"sandbox.openshell.egress_port", "openshell.egress_port"},
		{"sandbox.openshell.gateway.name", "openshell.gateway.name"},
		{"sandbox.openshell.upstream_telemetry", "openshell.upstream_telemetry"},
		{"sandbox.openshell.trusted_ca_bundle", "openshell.trusted_ca_bundle"},
		{"enterprise.sandbox.openshell", "enterprise.openshell"},
		{"enterprise.sandbox.openshell.driver", "enterprise.openshell.driver"},
		{"guardrail.mode", "guardrail.mode"},
		{"enterprise.profile", "enterprise.profile"},
	} {
		if got, ok := SandboxKeyV9(tc.v10); !ok || got != tc.v9 {
			t.Errorf("SandboxKeyV9(%q) = %q, %v; want %q", tc.v10, got, ok, tc.v9)
		}
		if got, ok := SandboxKeyV10(tc.v9); !ok || got != tc.v10 {
			t.Errorf("SandboxKeyV10(%q) = %q, %v; want %q", tc.v9, got, ok, tc.v10)
		}
		if got, ok := SandboxKeyFor(ConfigVersionV9, tc.v10); !ok || got != tc.v9 {
			t.Errorf("SandboxKeyFor(9, %q) = %q, %v", tc.v10, got, ok)
		}
		if got, ok := SandboxKeyFor(ConfigVersionV10, tc.v10); !ok || got != tc.v10 {
			t.Errorf("SandboxKeyFor(10, %q) = %q, %v", tc.v10, got, ok)
		}
	}
	for _, v10only := range []string{"sandbox", "sandbox.openshell", "sandbox.backend", "sandbox.box.binary", "enterprise.sandbox", "enterprise.sandbox.box"} {
		if got, ok := SandboxKeyV9(v10only); ok {
			t.Errorf("SandboxKeyV9(%q) = %q, true; config_version 9 has no place for it", v10only, got)
		}
		if got := SandboxDisplayKey(ConfigVersionV9, v10only); got != v10only {
			t.Errorf("SandboxDisplayKey(9, %q) = %q", v10only, got)
		}
	}
	if _, ok := SandboxKeyV10("openshell"); ok {
		t.Error("the whole openshell block splits in two; SandboxKeyV10 must not name one path for it")
	}
	// Every OpenShell-only key is one the model holds under
	// SandboxOpenShellConfig, and no shared key is also OpenShell-only.
	for _, key := range SandboxOpenShellOnlyKeys {
		if IsSandboxSharedKey(key) {
			t.Errorf("%s is both shared and OpenShell-only", key)
		}
	}
}

func parseRoot(t *testing.T, src string) (*yaml.Node, *yaml.Node) {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatal(err)
	}
	return &doc, doc.Content[0]
}

func encodeNode(t *testing.T, doc *yaml.Node) string {
	t.Helper()
	var b strings.Builder
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

const sandboxV9Doc = `config_version: 9
openshell:
  enabled: true
  binary: /opt/openshell/bin/openshell
  pack: balanced
  ingress_port: 19001
  egress_port: 19002
  # the team's proxy root
  trusted_ca_bundle: ~/corp.pem
  upstream_telemetry: true
  egress:
    block: [paste.example]
  admin:
    egress_allow_only: [api.github.com]
enterprise:
  profile: standalone
  openshell:
    install: setup
    driver: vm
`

const sandboxV10Doc = `config_version: 9
sandbox:
  enabled: true
  pack: balanced
  ingress_port: 19001
  egress:
    block: [paste.example]
  admin:
    egress_allow_only: [api.github.com]
  openshell:
    binary: /opt/openshell/bin/openshell
    egress_port: 19002
    # the team's proxy root
    trusted_ca_bundle: ~/corp.pem
    upstream_telemetry: true
enterprise:
  profile: standalone
  sandbox:
    openshell:
      install: setup
      driver: vm
`

func TestMapLegacySandboxNodeMovesEveryKey(t *testing.T) {
	doc, root := parseRoot(t, sandboxV9Doc)
	changed, err := MapLegacySandboxNode(root)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	_, want := parseRoot(t, sandboxV10Doc)
	if got, w := encodeNode(t, doc), encodeNode(t, &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{want}}); got != w {
		t.Fatalf("mapped:\n%s\nwant:\n%s", got, w)
	}
	// A moved value keeps the user's line, so a message about it points at
	// the file.
	section := v8YAMLMapValue(root, SandboxKey)
	if bin := v8YAMLMapValue(v8YAMLMapValue(section, "openshell"), "binary"); bin == nil || bin.Line != 4 {
		t.Fatalf("binary line = %+v, want 4", bin)
	}
	// The inverse gives the old document back.
	back, err := MapSandboxNodeToV9(root)
	if err != nil || !back {
		t.Fatalf("inverse changed=%v err=%v", back, err)
	}
	_, orig := parseRoot(t, sandboxV9Doc)
	reordered := encodeNode(t, doc)
	for _, key := range []string{"enabled", "binary", "pack", "ingress_port", "egress_port", "trusted_ca_bundle", "upstream_telemetry", "egress", "admin"} {
		if v8YAMLMapValue(v8YAMLMapValue(root, LegacySandboxKey), key) == nil {
			t.Errorf("inverse lost openshell.%s:\n%s", key, reordered)
		}
	}
	if v8YAMLMapValue(v8YAMLMapValue(v8YAMLMapValue(root, "enterprise"), "openshell"), "driver") == nil ||
		v8YAMLMapValue(v8YAMLMapValue(root, "enterprise"), "sandbox") != nil {
		t.Errorf("inverse did not restore enterprise.openshell:\n%s", reordered)
	}
	_ = orig
}

func TestMapLegacySandboxNodeRefusesBothBlocks(t *testing.T) {
	for _, src := range []string{
		"config_version: 9\nopenshell:\n  enabled: true\nsandbox:\n  enabled: false\n",
		"config_version: 9\nenterprise:\n  openshell:\n    install: setup\n  sandbox:\n    openshell: {}\n",
	} {
		_, root := parseRoot(t, src)
		var conflict *LegacySandboxConflictError
		if _, err := MapLegacySandboxNode(root); !errors.As(err, &conflict) {
			t.Errorf("%q: err = %v, want a conflict", src, err)
		}
		if _, err := MapSandboxNodeToV9(root); !errors.As(err, &conflict) {
			t.Errorf("%q: inverse err = %v, want a conflict", src, err)
		}
	}
}

func TestMapSandboxNodeToV9RefusesV10OnlyKeys(t *testing.T) {
	for _, tc := range []struct{ src, path string }{
		{"sandbox:\n  backend: box\n", "sandbox.backend"},
		{"sandbox:\n  box:\n    binary: /x\n", "sandbox.box"},
		{"sandbox:\n  openshell: 3\n", "sandbox.openshell"},
		{"enterprise:\n  sandbox:\n    box: {}\n", "enterprise.sandbox.box"},
	} {
		doc, root := parseRoot(t, "config_version: 10\n"+tc.src)
		before := encodeNode(t, doc)
		var only *V10OnlySandboxKeyError
		if _, err := MapSandboxNodeToV9(root); !errors.As(err, &only) || only.Path != tc.path {
			t.Errorf("%q: err = %v, want %s refused", tc.src, err, tc.path)
		}
		if after := encodeNode(t, doc); after != before {
			t.Errorf("%q: a refused inverse changed the document:\n%s", tc.src, after)
		}
	}
	_, root := parseRoot(t, "config_version: 10\nsandbox:\n  backend: openshell\n  enabled: true\n")
	if _, err := MapSandboxNodeToV9(root); err != nil {
		t.Fatal(err)
	}
	if section := v8YAMLMapValue(root, LegacySandboxKey); v8YAMLMapValue(section, "backend") != nil || v8YAMLMapValue(section, "enabled") == nil {
		t.Fatalf("backend: openshell must be dropped and enabled kept")
	}
}

func TestMapLegacySandboxSourceOnlyBelowV10(t *testing.T) {
	v9 := []byte(sandboxV9Doc)
	mapped, err := MapLegacySandboxSource(v9)
	if err != nil {
		t.Fatal(err)
	}
	var plain map[string]any
	if err := yaml.Unmarshal(mapped, &plain); err != nil {
		t.Fatal(err)
	}
	if _, ok := plain["openshell"]; ok {
		t.Fatalf("mapped source still has openshell:\n%s", mapped)
	}
	if string(v9) != sandboxV9Doc {
		t.Fatal("the source bytes were changed")
	}
	v10 := []byte(strings.Replace(sandboxV9Doc, "config_version: 9", "config_version: 10", 1))
	if out, err := MapLegacySandboxSource(v10); err != nil || string(out) != string(v10) {
		t.Fatalf("a config_version 10 source must pass through unchanged: %v", err)
	}
	if out, err := MapLegacySandboxSource([]byte("config_version: 9\nguardrail: {}\n")); err != nil || string(out) != "config_version: 9\nguardrail: {}\n" {
		t.Fatalf("a source without a sandbox block must pass through: %q %v", out, err)
	}
}

// A config_version 9 file loads its openshell: keys onto the sandbox model:
// shared keys at Sandbox, the OpenShell-only ones at Sandbox.OpenShell.
func TestLoadV9OpenShellBlockOntoSandboxModel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	src := "config_version: 9\nopenshell:\n  enabled: true\n  binary: /opt/os/openshell\n  pack: strict\n  ingress_port: 19101\n  egress_port: 19102\n  upstream_telemetry: true\n  egress:\n    block: [paste.example]\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Sandbox
	if !s.Enabled || s.Pack != "strict" || s.IngressPort != 19101 || len(s.Egress.Block) != 1 {
		t.Fatalf("shared keys = %+v", s)
	}
	if s.OpenShell.Binary != "/opt/os/openshell" || s.OpenShell.EgressPort != 19102 || !s.OpenShell.UpstreamTelemetry {
		t.Fatalf("OpenShell-only keys = %+v", s.OpenShell)
	}
	if s.OpenShell.TokenDelivery != DefaultOpenShellTokenDelivery {
		t.Fatalf("token_delivery default = %q", s.OpenShell.TokenDelivery)
	}
	if cfg.ConfigVersion != ConfigVersionV9 {
		t.Fatalf("ConfigVersion = %d; the file's version must be kept", cfg.ConfigVersion)
	}
}

// Below config_version 10 the schema refuses the new blocks, so a file
// cannot hold the sandbox keys in both places.
func TestSchemaRefusesSandboxBlockBelowV10(t *testing.T) {
	for _, src := range []string{
		"config_version: 9\nsandbox:\n  enabled: true\n",
		"config_version: 9\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\n  sandbox:\n    openshell:\n      install: setup\n",
	} {
		if err := ValidateV8SchemaBytes("config.yaml", []byte(src)); err == nil {
			t.Errorf("%q: the schema accepted a config_version 10 block in a config_version 9 file", src)
		}
	}
	if err := ValidateV8SchemaBytes("config.yaml", []byte("config_version: 9\nopenshell:\n  enabled: true\n")); err != nil {
		t.Fatalf("config_version 9 openshell: refused: %v", err)
	}
}
