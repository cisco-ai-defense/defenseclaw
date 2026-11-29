// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// v8CompileVerdictCases are v8 sources and the verdict of
// config.ParseCompileObservabilityV8 in a program with the hook's config link
// set (internal/config without internal/config/fullconfig) and in one with the
// full config (every other program that links internal/config). The same
// verdicts held before rel-1-0-10:GAP-1829 moved the observability vocabulary
// to internal/observability/taxonomy and the generated registries behind
// taxonomy.Registry: without the full config every source is refused (the
// schema check and the registries are not linked), never accepted; with it a
// valid source compiles and a bad observability block is refused with the
// same error class.
var v8CompileVerdictCases = []struct {
	name, source, hookSet, full string
}{
	{
		name:    "valid",
		source:  "config_version: 8\nobservability: {}\n",
		hookSet: "refused:not-linked", full: "accepted",
	},
	{
		name:    "schema-invalid",
		source:  "config_version: 8\nobservability:\n  metric_policy:\n    temporality: invalid\n",
		hookSet: "refused:not-linked", full: "refused:schema",
	},
	{
		// The action is checked against the generated producer registry.
		name: "unregistered-action",
		source: "config_version: 8\nobservability:\n  destinations:\n    - name: console\n      kind: console\n" +
			"      routes:\n        - name: bad\n          signals: [logs]\n          selector:\n            actions: [made-up-action]\n",
		hookSet: "refused:not-linked", full: "refused:semantic:unregistered",
	},
}

func TestV8ObservabilityCompileVerdictPerLinkSet(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two probe programs")
	}
	gotool := goToolOrSkip(t)
	dir := t.TempDir()
	build := func(name string, tags ...string) string {
		t.Helper()
		out := filepath.Join(dir, name)
		if runtime.GOOS == "windows" {
			out += ".exe"
		}
		args := []string{"build", "-o", out}
		if len(tags) > 0 {
			args = append(args, "-tags", strings.Join(tags, ","))
		}
		cmd := exec.Command(gotool, append(args, "./testdata/v8compileprobe")...)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build %s: %v\n%s", name, err, output)
		}
		return out
	}
	hookSet, full := build("probe-hookset"), build("probe-full", "v8probefull")
	dataDir := filepath.Join(dir, "data")
	for _, tc := range v8CompileVerdictCases {
		t.Run(tc.name, func(t *testing.T) {
			source := filepath.Join(dir, tc.name+".yaml")
			if err := os.WriteFile(source, []byte(tc.source), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, probe := range []struct{ path, want string }{{hookSet, tc.hookSet}, {full, tc.full}} {
				out, err := exec.Command(probe.path, source, dataDir).Output()
				if err != nil {
					t.Fatalf("%s: %v", filepath.Base(probe.path), err)
				}
				if got := strings.TrimSpace(string(out)); got != probe.want {
					t.Errorf("%s: verdict %q, want %q", filepath.Base(probe.path), got, probe.want)
				}
			}
		})
	}
}

// TestHookBinaryNeverCompilesAV8ObservabilityBlock pins why the hook keeps
// the verdict of rel without the observability stack (rel-1-0-10:GAP-1829):
// it never reads a v8 observability block. No path of the hook reaches the
// v8 compile, so the linker leaves it out of the binary, before the change
// and after it. A hook path that compiled one would refuse every source
// (TestV8ObservabilityCompileVerdictPerLinkSet) and must link the full
// config instead.
func TestHookBinaryNeverCompilesAV8ObservabilityBlock(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the hook")
	}
	gotool := goToolOrSkip(t)
	out := filepath.Join(t.TempDir(), "defenseclaw-hook")
	cmd := exec.Command(gotool, "build", "-trimpath", "-buildvcs=false", "-o", out, ".")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}
	symbols, err := exec.Command(gotool, "tool", "nm", out).Output()
	if err != nil {
		t.Fatalf("go tool nm: %v", err)
	}
	for _, line := range strings.Split(string(symbols), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := fields[len(fields)-1]
		for _, compile := range []string{".ParseCompileObservabilityV8", ".CompileObservabilityV8", ".LoadRuntimeV8File"} {
			if name == linkTestModule+"/internal/config"+compile {
				t.Errorf("defenseclaw-hook links %s", name)
			}
		}
	}
}
