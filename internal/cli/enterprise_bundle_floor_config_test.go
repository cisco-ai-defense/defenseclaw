// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cli

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
	"github.com/defenseclaw/defenseclaw/internal/enterpriseunix"
)

// writeFloorCheckConfig writes the deployed config.yaml of the floor-check
// test device.
func writeFloorCheckConfig(t *testing.T, body string) {
	t.Helper()
	env, err := newUnixLifecycleEnv(runtime.GOOS)
	if err != nil {
		t.Fatal(err)
	}
	path := env.P(env.Layout.ConfigPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// GAP-2035: a managed rollback to 1.0.10 over a config that sets
// ai_discovery.include_skill_manifests failed in the 1.0.10 postinstall
// (config_invalid) after its files replaced 1.0.11's. floor-check, run by the
// older preinstall before any file is replaced, refuses it and names the key.
func TestGAP2035FloorCheckRefusesADowngradeOverNewerConfigKeys(t *testing.T) {
	d := newRouteFloorDevice(t) // routing off: route-only lets every release in
	writeFloorCheckConfig(t, "deployment_mode: managed_enterprise\nai_discovery:\n  enabled: true\n  include_skill_manifests: true\n")
	msg := refusedWithFloorExit(t, d.floorCheck("1.0.10"), "config_newer_than_release")
	if !strings.Contains(msg, "ai_discovery.include_skill_manifests, which DefenseClaw 1.0.10 does not have") || !strings.Contains(msg, "ensure --config") {
		t.Fatalf("refusal = %q; want the key, the release and the fix", msg)
	}
	if !d.rendered(t, "alice") || !d.rendered(t, "bob") {
		t.Fatal("a refused downgrade took the route renders back")
	}
	for _, version := range []string{"1.0.11", "v1.0.11-rc.2", "1.0.12"} {
		if err := d.floorCheck(version); err != nil {
			t.Fatalf("floor-check %s = %v; want the same or a later release let in", version, err)
		}
	}
}

func TestFloorCheckSkillScanReleaseBoundary(t *testing.T) {
	for _, version := range []string{"1.0.11", "1.0.12", "1.0.13", "1.0.14"} {
		for _, enabled := range []string{"true", "false"} {
			t.Run(version+"/enabled="+enabled, func(t *testing.T) {
				d := newRouteFloorDevice(t)
				writeFloorCheckConfig(t, "ai_discovery:\n  enabled: true\n  skill_scan:\n    enabled: "+enabled+"\n    upload_origin: https://uploads.example\n")
				err := d.floorCheck(version)
				if version == "1.0.14" {
					if err != nil {
						t.Fatalf("supporting release refused skill_scan: %v", err)
					}
					return
				}
				msg := refusedWithFloorExit(t, err, "config_newer_than_release")
				if !strings.Contains(msg, "ai_discovery.skill_scan, which DefenseClaw "+version+" does not have") {
					t.Fatalf("refusal does not name skill_scan and the target release: %q", msg)
				}
			})
		}
	}
}

// GAP-2069: the package scripts append " Nothing was changed." to the
// refusal, which ran into the last sentence of the config and route refusals
// ("... then install the older package again Nothing was changed."). Every
// floor-check refusal ends with a full stop, so each platform prints the
// same two sentences.
func TestGAP2069FloorCheckRefusalsEndWithAFullStop(t *testing.T) {
	d := newRouteFloorDevice(t)
	writeFloorCheckConfig(t, "deployment_mode: managed_enterprise\nai_discovery:\n  include_skill_manifests: true\n")
	msg := refusedWithFloorExit(t, d.floorCheck("1.0.10"), "config_newer_than_release")
	if !strings.HasSuffix(msg, "then install the older package again.") {
		t.Fatalf("config refusal = %q; want it to end with \"install the older package again.\"", msg)
	}
	if got := msg + " Nothing was changed."; !strings.Contains(got, "again. Nothing was changed.") {
		t.Fatalf("script-joined text = %q; want the two sentences apart", got)
	}
	writeFloorCheckConfig(t, "ai_discovery: [unclosed\n")
	msg = refusedWithFloorExit(t, d.floorCheck("1.0.10"), "could not be read")
	if !strings.HasSuffix(msg, "install the older package again.") {
		t.Fatalf("unreadable-config refusal = %q; want a full stop at the end", msg)
	}
	routed := newRouteFloorDevice(t)
	routed.routed = []string{"claudecode"}
	msg = refusedWithFloorExit(t, routed.floorCheck("1.0.9"), "route_only_downgrade_refused")
	if !strings.HasSuffix(msg, ".") || strings.HasSuffix(msg, "..") {
		t.Fatalf("route refusal = %q; want exactly one full stop at the end", msg)
	}
}

func TestGAP2035FloorCheckNewerConfigKeyShapes(t *testing.T) {
	for _, test := range []struct {
		name, body, version string
		want                []string // nil: let in
	}{
		{name: "only keys the release has", version: "1.0.10",
			body: "ai_discovery:\n  enabled: true\nsubstrate:\n  enabled: false\n"},
		{name: "a key set to null still counts", version: "1.0.10",
			body: "ai_discovery:\n  include_skill_content_hashes:\n", want: []string{"ai_discovery.include_skill_content_hashes"}},
		{name: "a 1.0.11 key under a 1.0.10 block", version: "1.0.10",
			body: "substrate:\n  enabled: true\n  bundles:\n    oci:\n      enabled: false\n", want: []string{"substrate.bundles.oci"}},
		{name: "the block itself for a release before it", version: "1.0.9",
			body: "substrate:\n  bundles:\n    oci:\n      enabled: false\n", want: []string{"substrate"}},
		{name: "a key in a list item and in a map entry", version: "1.0.9",
			body: "routing:\n  models:\n    - name: a\n    - name: b\n      bedrock: {region: x}\nguardrail:\n  profiles:\n    p1:\n      cascade: {}\n",
			want: []string{"guardrail.profiles.p1.cascade", "routing.models[1].bedrock"}},
		{name: "a pre-release of the older release", version: "1.0.10-rc.1",
			body: "enterprise:\n  openshell:\n    allow_downgrade: true\n", want: []string{"enterprise.openshell.allow_downgrade"}},
		{name: "the Hermes connector block for a release before 1.0.12", version: "1.0.11",
			body: "connectors:\n  hermes:\n    profiles:\n      beta: {mode: action}\n", want: []string{"connectors.hermes"}},
		{name: "the Hermes connector block for 1.0.12", version: "1.0.12",
			body: "connectors:\n  hermes:\n    profiles:\n      beta: {mode: action}\n"},
		{name: "bare local base ID requires 1.0.12", version: "1.0.11",
			body: "openshell:\n  image:\n    base: sha256:" + strings.Repeat("a", 64) + "\n", want: []string{"openshell.image.base"}},
		{name: "Plane D in a supported plane list", version: "1.0.11",
			body: "ai_discovery:\n  runtime:\n    planes: [a, c, d]\n", want: []string{"ai_discovery.runtime.planes entry d"}},
		{name: "Plane D with accepted spacing and case", version: "1.0.11",
			body: "ai_discovery:\n  runtime:\n    planes: [a, ' D ']\n", want: []string{"ai_discovery.runtime.planes entry d"}},
		{name: "file-drop keys on a down-level release", version: "1.0.11",
			body: "ai_discovery:\n  runtime:\n    enable_file_drop_detection: false\n    file_drop_roots: []\n",
			want: []string{"ai_discovery.runtime.enable_file_drop_detection", "ai_discovery.runtime.file_drop_roots"}},
		{name: "existing plane selection", version: "1.0.11",
			body: "ai_discovery:\n  runtime:\n    planes: [a, b, c]\n"},
		{name: "Plane D and file-drop refused on 1.0.12", version: "1.0.12",
			body: "ai_discovery:\n  runtime:\n    planes: [a, c, d]\n    enable_file_drop_detection: true\n",
			want: []string{"ai_discovery.runtime.enable_file_drop_detection", "ai_discovery.runtime.planes entry d"}},
		{name: "release with Plane D and file-drop support", version: "1.0.13",
			body: "ai_discovery:\n  runtime:\n    planes: [a, c, d]\n    enable_file_drop_detection: true\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			d := newRouteFloorDevice(t)
			writeFloorCheckConfig(t, test.body)
			err := d.floorCheck(test.version)
			if test.want == nil {
				if err != nil {
					t.Fatalf("floor-check %s = %v; want it let in", test.version, err)
				}
				return
			}
			msg := refusedWithFloorExit(t, err, "config_newer_than_release")
			if !strings.Contains(msg, "the managed config sets "+strings.Join(test.want, ", ")+", which") {
				t.Fatalf("refusal = %q; want exactly %v named", msg, test.want)
			}
		})
	}
}

func TestFloorCheckListItemKeysIntroducedIn1011(t *testing.T) {
	for _, tc := range []struct {
		name, key, config string
		routingRule       bool
	}{
		{
			name:   "budget warning",
			key:    "routing.admin.budgets[0].warn_at_percent",
			config: "routing:\n  admin:\n    budgets:\n      - {id: daily, warn_at_percent: 0}\n",
		},
		{
			name:        "substrate-only rule",
			key:         "routing.admin.rules[0].match.substrate",
			config:      "routing:\n  admin:\n    rules:\n      - {id: example, match: {substrate: {atespaces: [example]}}}\n",
			routingRule: true,
		},
		{
			name:        "substrate and groups rule",
			key:         "routing.admin.rules[0].match.substrate",
			config:      "routing:\n  admin:\n    rules:\n      - {id: example, match: {groups: [example], substrate: {atespaces: [example]}}}\n",
			routingRule: true,
		},
		{
			name:   "secret echo",
			key:    "substrate.secrets[0].inject.allow_echo",
			config: "substrate:\n  secrets:\n    - {name: example, inject: {allow_echo: false}}\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newRouteFloorDevice(t)
			writeFloorCheckConfig(t, tc.config)
			msg := refusedWithFloorExit(t, d.floorCheck("1.0.10"), tc.key)
			if tc.routingRule {
				if strings.Contains(msg, "Remove "+tc.key) || strings.Contains(msg, "config unset") ||
					!strings.Contains(msg, "1.0.11 or later") ||
					!strings.Contains(msg, "administrator to edit or remove the listed routing rules") ||
					!strings.Contains(msg, "ensure --config") {
					t.Fatalf("refusal = %q; want compatible version and managed routing rule guidance", msg)
				}
			} else if !strings.Contains(msg, "Remove "+tc.key+" from the managed config") {
				t.Fatalf("refusal = %q; want managed config removal guidance", msg)
			}
			if err := d.floorCheck("1.0.11"); err != nil {
				t.Fatalf("DefenseClaw 1.0.11 supports %s: %v", tc.key, err)
			}
		})
	}
}

func TestFloorCheckPricingTierDowngrade(t *testing.T) {
	d := newRouteFloorDevice(t)
	const base = "observability:\n  pricing:\n    models:\n      - {provider: bedrock, model: haiku, input_per_mtok: 0.1, output_per_mtok: 0.5}\n      - provider: anthropic\n        model: haiku\n        input_per_mtok: 0.1\n        output_per_mtok: 0.5\n"
	writeFloorCheckConfig(t, base)
	if err := d.floorCheck("1.0.11"); err != nil {
		t.Fatalf("config with base rates: %v", err)
	}
	writeFloorCheckConfig(t, base+"        long_context: {above_input_tokens: 100000, input_per_mtok: 0.5, output_per_mtok: 2.5}\n")
	refusedWithFloorExit(t, d.floorCheck("1.0.11"), "observability.pricing.models[1].long_context")
	if err := d.floorCheck("1.0.12"); err != nil {
		t.Fatalf("config with long-context rates: %v", err)
	}
}

// The code syntax-tree lane is new in 1.0.15. A lock on it is a value 1.0.14
// refuses under a key it has, which would drop the whole cascade there.
func TestFloorCheckCodeASTReleaseBoundary(t *testing.T) {
	for _, test := range []struct{ name, body, version, want string }{
		{"lane", "guardrail:\n  cascade:\n    lanes:\n      code_ast: \"off\"\n", "1.0.14", "guardrail.cascade.lanes.code_ast"},
		{"languages", "guardrail:\n  code_ast:\n    languages:\n      perl: false\n", "1.0.14", "guardrail.code_ast"},
		{"device switch", "enterprise:\n  inspection:\n    code_ast: inherit\n", "1.0.14", "enterprise.inspection.code_ast"},
		{"lock", "guardrail:\n  cascade:\n    admin:\n      locked: [unknown, lanes.code_ast]\n", "1.0.14", "guardrail.cascade.admin.locked entry lanes.code_ast"},
		{"lock before the cascade", "guardrail:\n  cascade:\n    admin:\n      locked: [lanes.code_ast]\n", "1.0.9", "guardrail.cascade"},
		{"lock on every lane", "guardrail:\n  cascade:\n    admin:\n      locked: [lanes]\n", "1.0.14", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			d := newRouteFloorDevice(t)
			writeFloorCheckConfig(t, test.body)
			if err := d.floorCheck("1.0.15"); err != nil {
				t.Fatalf("supporting release refused: %v", err)
			}
			err := d.floorCheck(test.version)
			if test.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			msg := refusedWithFloorExit(t, err, "config_newer_than_release")
			if !strings.Contains(msg, test.want+", which DefenseClaw "+test.version+" does not have") {
				t.Fatalf("refusal = %q; want %s named", msg, test.want)
			}
		})
	}
}

func TestGAP2035FloorCheckRefusesAnUnreadableConfigBeforeADowngrade(t *testing.T) {
	d := newRouteFloorDevice(t)
	writeFloorCheckConfig(t, "ai_discovery: [unclosed\n")
	refusedWithFloorExit(t, d.floorCheck("1.0.10"), "could not be read")
	// 1.0.11 lacks connectors.hermes (1.0.12), 1.0.12 lacks priority/file-drop/semantic keys (1.0.13),
	// 1.0.13 lacks emergency_stop (1.0.14), and 1.0.14 lacks the code_ast keys (1.0.15).
	refusedWithFloorExit(t, d.floorCheck("1.0.11"), "could not be read")
	refusedWithFloorExit(t, d.floorCheck("1.0.12"), "could not be read")
	refusedWithFloorExit(t, d.floorCheck("1.0.13"), "could not be read")
	refusedWithFloorExit(t, d.floorCheck("1.0.14"), "could not be read")
	if err := d.floorCheck("1.0.15"); err != nil {
		t.Fatalf("floor-check 1.0.15 = %v; a release that has every key must not read the config", err)
	}
}

// GAP-2104: when the lifecycle environment cannot be built, the floor-check
// refusal ends with a full stop like every other one, so the package
// scripts' " Nothing was changed." does not run into it.
func TestGAP2104FloorCheckEnvRefusalEndsWithAFullStop(t *testing.T) {
	anchorsInstallDevice(t)
	previous := newUnixLifecycleEnv
	newUnixLifecycleEnv = func(string) (*enterpriseunix.Env, error) {
		return nil, errors.New("layout: open /etc/defenseclaw/layout.json: permission denied")
	}
	t.Cleanup(func() { newUnixLifecycleEnv = previous })
	cmd := newEnterpriseBundleFloorCheckCommand()
	cmd.SetArgs([]string{"--product-version", "1.0.10"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	msg := refusedWithFloorExit(t, cmd.Execute(), "state_invalid")
	if !strings.HasSuffix(msg, "permission denied.") || strings.HasSuffix(msg, "..") {
		t.Fatalf("env refusal = %q; want exactly one full stop at the end", msg)
	}
	var bundleErr *enterprisebundle.Error
	if err := cmd.Execute(); !errors.As(err, &bundleErr) || bundleErr.Code != enterprisebundle.CodeStateInvalid {
		t.Fatalf("env refusal = %v; want the typed state_invalid error kept under the full stop", err)
	}
}
