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

package compile

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	profiles "github.com/defenseclaw/defenseclaw/internal/sandbox/profileid"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func renderFixture(t *testing.T) LaunchPlan {
	t.Helper()
	files := fileFixture(t)
	oldBase := filepath.Dir(files.BoxDir)
	newBase := filepath.Join(filepath.Dir(oldBase), "bx-0123456789ab")
	if err := os.Rename(oldBase, newBase); err != nil {
		t.Fatal(err)
	}
	files.BoxDir = filepath.Join(newBase, "view")
	files.PrivateDir = filepath.Join(newBase, "private")
	files.SandboxHome = filepath.Join(newBase, "agent", "home")
	files.HookFailures = filepath.Join(newBase, "agent", "hook-failures")
	program := filepath.Join(newBase, "agent", "bin", "codex")
	if err := os.MkdirAll(filepath.Dir(program), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, []byte("fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	files.Executables = []string{program}
	return LaunchPlan{
		Files: files, Host: hostSnapshot(netip.MustParseAddr("198.51.100.9")),
		IngressPort: 48189, Command: []string{program, "exec"},
		Env: map[string]string{"LANG": "C.UTF-8", "CODEX_HOME": filepath.Join(files.SandboxHome, ".codex")},
	}
}

func TestRenderBoxAcceptsOnlyFixedHarnessStartupEnvironment(t *testing.T) {
	skipBoxLaunchOnWindows(t)
	plan := renderFixture(t)
	plan.Env["DISABLE_UPDATES"] = "1"
	plan.Env["CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG"] = "1"
	plan.Env["CLAUDE_CONFIG_DIR"] = filepath.Join(plan.Files.SandboxHome, ".claude")
	if _, err := Render(resolvedNetwork(t, "balanced", "codex"), plan); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, value string }{
		{"DISABLE_UPDATES", "0"},
		{"CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG", "0"},
		{"CLAUDE_CONFIG_DIR", filepath.Join(plan.Files.Workspace, ".claude")},
		{"CODEX_HOME", plan.Files.SandboxHome},
	} {
		bad := renderFixture(t)
		bad.Env[tc.name] = tc.value
		if _, err := Render(resolvedNetwork(t, "balanced", "codex"), bad); err == nil {
			t.Fatalf("untrusted %s value was accepted", tc.name)
		}
	}
}

func TestRenderBoxIsPrivateAndDoesNotCopyAmbientEnvironment(t *testing.T) {
	skipBoxLaunchOnWindows(t)
	t.Setenv("DEFENSECLAW_GATEWAY_TOKEN", "canary")
	plan := renderFixture(t)
	eff := resolvedNetwork(t, "balanced", "codex")
	out, err := Render(eff, plan)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Name   string `toml:"name"`
		BoxDir string `toml:"box_dir"`
		Policy string `toml:"policy"`
		Agent  struct {
			Env        map[string]string `toml:"env"`
			Filesystem struct {
				Exec []string `toml:"exec"`
				Deny []string `toml:"deny"`
			} `toml:"filesystem"`
		} `toml:"agent"`
		Telemetry map[string]struct {
			Kind        string `toml:"kind"`
			Destination string `toml:"destination"`
		} `toml:"telemetry"`
	}
	if err := toml.Unmarshal([]byte(out.TOML), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Name != "bx-0123456789ab" || decoded.BoxDir != plan.Files.BoxDir ||
		decoded.Policy != filepath.Join(plan.Files.PrivateDir, "policy.dw") ||
		decoded.Telemetry["decisions"].Destination != filepath.Join(plan.Files.PrivateDir, "telemetry", "records.jsonl") ||
		decoded.Telemetry["decisions"].Kind != "file" {
		t.Fatal("Box state or telemetry escaped the private layout")
	}
	if _, copied := decoded.Agent.Env["DEFENSECLAW_GATEWAY_TOKEN"]; copied ||
		strings.Contains(out.TOML, "canary") || decoded.Agent.Env["HOME"] != plan.Files.SandboxHome ||
		pathContains(plan.Files.BoxDir, decoded.Agent.Env["HOME"]) ||
		len(decoded.Agent.Filesystem.Exec) != 1 {
		t.Fatal("agent env or native executable grants changed")
	}
	if !strings.Contains(out.Policy, `@id("guard_host_ipv4")`) ||
		!strings.Contains(out.Policy, `@id("command_spawn_0")`) ||
		!strings.Contains(out.Policy, `@id("mask_0")`) {
		t.Fatal("rendered policy lost an enforcement layer")
	}
}

func TestRenderBoxIngressBindingScoped(t *testing.T) {
	skipBoxLaunchOnWindows(t)
	plan := renderFixture(t)
	helper := filepath.Join(t.TempDir(), "defenseclaw")
	if err := os.WriteFile(helper, []byte("fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	plan.Model = &ModelRoute{ProfileID: profiles.OpenAIID, HelperExecutable: helper, MainAPIPort: 51875}
	plan.Ingress = &IngressBinding{SandboxID: "bx-0123456789ab"}
	eff := resolvedNetwork(t, "balanced", "codex")
	out, err := Render(eff, plan)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Agent struct {
			Env map[string]string `toml:"env"`
		} `toml:"agent"`
	}
	if err := toml.Unmarshal([]byte(out.TOML), &decoded); err != nil {
		t.Fatal(err)
	}
	_, tokenPresent := decoded.Agent.Env["DEFENSECLAW_SANDBOX_TOKEN"]
	if decoded.Agent.Env["DEFENSECLAW_SANDBOX_ID"] != plan.Ingress.SandboxID || tokenPresent {
		t.Fatal("the scoped ingress identity or secret placeholder changed")
	}
	for _, tc := range []struct {
		name string
		edit func(*LaunchPlan)
	}{
		{"wrong sandbox", func(p *LaunchPlan) { p.Ingress.SandboxID = "bx-000000000001" }},
		{"missing secret source", func(p *LaunchPlan) { p.Model = nil }},
		{"generic token override", func(p *LaunchPlan) { p.Env["DEFENSECLAW_SANDBOX_TOKEN"] = "untrusted" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := renderFixture(t)
			bad.Model = &ModelRoute{ProfileID: profiles.OpenAIID, HelperExecutable: helper, MainAPIPort: 51875}
			bad.Ingress = &IngressBinding{SandboxID: "bx-0123456789ab"}
			tc.edit(&bad)
			if _, err := Render(eff, bad); err == nil {
				t.Fatal("untrusted ingress binding was accepted")
			}
		})
	}
}

func TestRenderBoxRejectsUntrustedLaunchInputs(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "codex")
	for _, tc := range []struct {
		name string
		edit func(*LaunchPlan)
	}{
		{"private path moved", func(p *LaunchPlan) { p.Files.PrivateDir = filepath.Join(p.Files.Workspace, "private") }},
		{"ambient secret variable", func(p *LaunchPlan) { p.Env["DEFENSECLAW_GATEWAY_TOKEN"] = "canary" }},
		{"command argument NUL", func(p *LaunchPlan) { p.Command = append(p.Command, "bad\x00arg") }},
		{"missing command", func(p *LaunchPlan) { p.Command = nil }},
		{"ungranted command", func(p *LaunchPlan) { p.Command[0] = "/usr/bin/env" }},
		{"granted but denied command", func(p *LaunchPlan) {
			p.Files.DeniedExecutables = append(p.Files.DeniedExecutables, p.Command[0])
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := renderFixture(t)
			tc.edit(&plan)
			if _, err := Render(eff, plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
				t.Fatalf("unsafe launch plan = %v", err)
			}
		})
	}
}

func TestRenderBoxInitialHarnessCannotBeNestedExecGrant(t *testing.T) {
	skipBoxLaunchOnWindows(t)
	plan := renderFixture(t)
	program := plan.Command[0]
	plan.InitialCommandOnly = true
	plan.Files.Executables = nil
	eff := resolvedNetwork(t, "balanced", "codex")
	rendered, err := Render(eff, plan)
	if err != nil {
		t.Fatal(err)
	}
	var box tomlBox
	if err := toml.Unmarshal([]byte(rendered.TOML), &box); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(box.Agent.Filesystem.Exec, program) {
		t.Fatal("the initial harness can be launched again from inside Box")
	}
	plan.Files.Executables = []string{program}
	if _, err := Render(eff, plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
		t.Fatalf("initial harness was also nested-executable: %v", err)
	}
}

// skipBoxLaunchOnWindows skips a test of the Box launch or file policy on
// Windows. Strands Box runs only on Linux and macOS: its policy is written for
// POSIX paths, and Render requires an executable launch command, which Windows
// file modes cannot mark.
func skipBoxLaunchOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Strands Box launches only on Linux and macOS: its policy uses POSIX paths and executable file modes")
	}
}
