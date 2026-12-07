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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"
)

func fileFixture(t *testing.T) FilePlan {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	project := filepath.Join(home, "project")
	boxBase := filepath.Join(home, "state", "sandbox", "box", "bx-test")
	view := filepath.Join(boxBase, "view")
	agent := filepath.Join(boxBase, "agent")
	for _, dir := range []string{project, filepath.Join(agent, "home"), filepath.Join(agent, "hook-failures"),
		filepath.Join(boxBase, "private")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(project, "secret.env"), []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	return FilePlan{
		GOOS:         "linux",
		OperatorHome: home, DataDir: filepath.Join(home, "state"), Workspace: project, SandboxHome: filepath.Join(agent, "home"),
		HookFailures: filepath.Join(agent, "hook-failures"), BoxDir: view,
		PrivateDir: filepath.Join(boxBase, "private"),
		Masked: []workspace.MaskedPath{
			{Rel: "secret.env"}, {Rel: "future.env"},
		},
		Protected: []string{filepath.Join(project, ".claude")},
	}
}

func TestPathHasSymlinkStopsAtVolumeRoot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "missing")
	if pathHasSymlink(path) {
		t.Fatal("an ordinary path with an absent final component was called a symlink")
	}
}

func TestCompileFilesRejectsUntrustedBoxLayout(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "codex")
	for _, tc := range []struct {
		name string
		edit func(*testing.T, *FilePlan)
	}{
		{"Box trusted directory renamed", func(t *testing.T, p *FilePlan) {
			p.BoxDir = filepath.Join(filepath.Dir(p.BoxDir), "other-view")
		}},
		{"private directory moved", func(t *testing.T, p *FilePlan) {
			p.PrivateDir = filepath.Join(filepath.Dir(p.PrivateDir), "other-private")
		}},
		{"workspace reaches agent state under custom data root", func(t *testing.T, p *FilePlan) {
			p.DataDir = t.TempDir()
			p.Workspace = filepath.Join(filepath.Dir(p.BoxDir), "agent")
			p.Protected = []string{filepath.Join(p.Workspace, ".claude")}
		}},
		{"home outside agent state", func(t *testing.T, p *FilePlan) {
			p.SandboxHome = filepath.Join(p.OperatorHome, "other-home")
		}},
		{"hook failures outside agent state", func(t *testing.T, p *FilePlan) {
			p.HookFailures = filepath.Join(p.OperatorHome, "other-hooks")
		}},
		{"home contains hook failures", func(t *testing.T, p *FilePlan) {
			p.HookFailures = filepath.Join(p.SandboxHome, "hook-failures")
		}},
		{"executable in Box trusted state under custom data root", func(t *testing.T, p *FilePlan) {
			p.DataDir = t.TempDir()
			program := filepath.Join(p.BoxDir, "bin", "program")
			if err := os.MkdirAll(filepath.Dir(program), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(program, []byte("fixture"), 0o700); err != nil {
				t.Fatal(err)
			}
			p.Executables = []string{program}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := fileFixture(t)
			tc.edit(t, &plan)
			if _, err := CompileFiles(eff, plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
				t.Fatalf("unsafe Box layout = %v", err)
			}
		})
	}
	plan := fileFixture(t)
	program := filepath.Join(filepath.Dir(plan.BoxDir), "agent", "bin", "program")
	if err := os.MkdirAll(filepath.Dir(program), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, []byte("fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	plan.Executables = []string{program}
	if _, err := CompileFiles(eff, plan); err != nil {
		t.Fatalf("agent bin grant refused: %v", err)
	}
}

func TestCompileFilesEnforcesMasksAndProtectedPathsInBothLayers(t *testing.T) {
	plan := fileFixture(t)
	eff := resolvedNetwork(t, "balanced", "codex")
	out, err := CompileFiles(eff, plan)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(out.Native.Deny, filepath.Join(plan.Workspace, "secret.env")) ||
		slices.Contains(out.Native.Deny, filepath.Join(plan.Workspace, "future.env")) {
		t.Fatal("native mask did not distinguish present and absent files")
	}
	if len(out.Native.List) != 0 {
		t.Fatal("Linux Box refuses a native list grant")
	}
	if len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "future.env") {
		t.Fatalf("absent mask warning = %+v", out.Warnings)
	}
	wantProtected := []string{filepath.Join(plan.Workspace, ".claude"), filepath.Join(plan.Workspace, ".codex")}
	if !slices.Equal(out.CreateProtected, wantProtected) ||
		!slices.Equal(out.Native.DenyWrite, wantProtected) {
		t.Fatalf("absent protected directories were not prepared for native deny_write: %+v", out.Native.DenyWrite)
	}
	for _, want := range []string{
		`@id("dev_null")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource)
when { context.input.path == "/dev/null" };`,
		`@id("mask_0")
forbid (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write", Box::Action::"fs:delete", Box::Action::"fs:move"]`,
		`context.input.path == "~/project/secret.env"`,
		`context.input.path == "~/project/future.env"`,
		`@id("protect_0")
forbid (principal, action in [Box::Action::"fs:write", Box::Action::"fs:delete", Box::Action::"fs:move"]`,
		`context.input.path like "~/project/.claude/*"`,
	} {
		if !strings.Contains(out.Policy, want) {
			t.Errorf("policy lacks %q", want)
		}
	}
}

func TestCompileFilesProtectsHarnessProjectControlsWithoutCallerList(t *testing.T) {
	plan := fileFixture(t)
	plan.Protected = nil
	if err := os.Mkdir(filepath.Join(plan.Workspace, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := CompileFiles(resolvedNetwork(t, "balanced", "codex"), plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".git", ".claude", ".codex"} {
		p := filepath.Join(plan.Workspace, name)
		if !slices.Contains(out.Native.DenyWrite, p) ||
			!strings.Contains(out.Policy, `context.input.path like "~/project/`+name+`/*"`) {
			t.Fatalf("harness project control %q is writable when caller omits protected paths", name)
		}
	}
	if slices.Contains(out.CreateProtected, filepath.Join(plan.Workspace, ".git")) {
		t.Fatal("the compiler recreated a repository control directory")
	}
}

func TestCompileFilesGrantsOnlyIsolatedManagedPolicyDirectory(t *testing.T) {
	skipBoxLaunchOnWindows(t)
	plan := fileFixture(t)
	eff := resolvedNetwork(t, "balanced", "codex")
	plan.ReadOnly = []string{"/etc/codex"}
	if _, err := CompileFiles(eff, plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
		t.Fatalf("host system policy granted without a namespace claim: %v", err)
	}
	plan.ManagedPolicyDir = "/etc/codex"
	policy, err := CompileFiles(eff, plan)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(policy.Native.Read, "/etc/codex") || slices.Contains(policy.Native.Write, "/etc/codex") ||
		slices.Contains(policy.Native.Exec, "/etc/codex") {
		t.Fatal("isolated managed policy was not read-only")
	}
	plan.Executables = append(plan.Executables, "/etc/codex")
	if _, err := CompileFiles(eff, plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
		t.Fatalf("managed policy directory became executable: %v", err)
	}
}

func TestCompileFilesAddsNativeListOnlyOnMacOS(t *testing.T) {
	plan := fileFixture(t)
	plan.GOOS = "darwin"
	eff := resolvedNetwork(t, "balanced", "codex")
	out, err := CompileFiles(eff, plan)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(out.Native.List, plan.Workspace) {
		t.Fatal("macOS Box needs an explicit directory list grant")
	}
}

func TestCompileFilesRefusesUntrustedPaths(t *testing.T) {
	eff := resolvedNetwork(t, "open", "claudecode")
	for _, tc := range []struct {
		name string
		edit func(*FilePlan)
	}{
		{"mask escapes project", func(p *FilePlan) { p.Masked[0].Rel = "../elsewhere" }},
		{"mask hardlink", func(p *FilePlan) { p.Masked[0].Hardlinked = true }},
		{"mask directory mislabeled as a file", func(p *FilePlan) {
			if err := os.Mkdir(filepath.Join(p.Workspace, "folder"), 0o700); err != nil {
				t.Fatal(err)
			}
			p.Masked[0].Rel = "folder"
		}},
		{"grant reaches private", func(p *FilePlan) { p.ReadOnly = []string{p.PrivateDir} }},
		{"workspace reaches Box", func(p *FilePlan) { p.Workspace = filepath.Dir(p.BoxDir) }},
		{"workspace reaches sibling state", func(p *FilePlan) {
			p.Workspace = filepath.Join(p.DataDir, "other-project")
			p.Protected = []string{filepath.Join(p.Workspace, ".claude")}
		}},
		{"protected outside project", func(p *FilePlan) { p.Protected[0] = p.PrivateDir }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := fileFixture(t)
			tc.edit(&plan)
			if _, err := CompileFiles(eff, plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
				t.Fatalf("unsafe file plan = %v", err)
			}
		})
	}
}

func TestCompileFilesRefusesHarnessConfigurationExecutableGrants(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "codex")
	for _, dirname := range []string{".claude", ".codex"} {
		t.Run(dirname, func(t *testing.T) {
			plan := fileFixture(t)
			program := filepath.Join(plan.OperatorHome, dirname, "bin", "helper")
			if err := os.MkdirAll(filepath.Dir(program), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(program, []byte("fixture"), 0o700); err != nil {
				t.Fatal(err)
			}
			plan.Executables = []string{program}
			if _, err := CompileFiles(eff, plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
				t.Fatalf("harness configuration executable grant = %v", err)
			}
			program = filepath.Join(filepath.Dir(plan.BoxDir), "agent", "bin", "helper")
			if err := os.MkdirAll(filepath.Dir(program), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(program, []byte("fixture"), 0o700); err != nil {
				t.Fatal(err)
			}
			plan.Executables = []string{program}
			if _, err := CompileFiles(eff, plan); err != nil {
				t.Fatalf("private Box view helper was refused: %v", err)
			}
		})
	}
}

func TestCompileFilesDoesNotCreateAbsentGitDirectory(t *testing.T) {
	plan := fileFixture(t)
	plan.Protected = append(plan.Protected, filepath.Join(plan.Workspace, ".git"))
	eff := resolvedNetwork(t, "balanced", "codex")
	out, err := CompileFiles(eff, plan)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(out.CreateProtected, filepath.Join(plan.Workspace, ".git")) ||
		slices.Contains(out.Native.DenyWrite, filepath.Join(plan.Workspace, ".git")) {
		t.Fatal("compiler would create absent .git")
	}
	if !strings.Contains(out.Policy, `context.input.path == "~/project/.git"`) {
		t.Fatal("absent .git must remain forbidden by policy")
	}
}

func TestCompileFilesProtectsEnclosingDirectoryMoves(t *testing.T) {
	plan := fileFixture(t)
	plan.Masked = append(plan.Masked, workspace.MaskedPath{Rel: "nested/secret.env"})
	plan.Protected = append(plan.Protected, filepath.Join(plan.Workspace, "nested", ".codex"))
	eff := resolvedNetwork(t, "balanced", "codex")
	out, err := CompileFiles(eff, plan)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Policy,
		`forbid (principal, action == Box::Action::"fs:move", resource)`+"\n"+
			`when { context.input.path == "~/project/nested" };`) {
		t.Fatal("moving a parent could carry masked or protected paths away")
	}
	if strings.Count(out.Policy, `context.input.path == "~/project/nested" };`) != 1 {
		t.Fatal("enclosing directory move forbid should be deduplicated")
	}
}

func TestCompileFilesAppliesCommandRulesInNativeAndShellLayers(t *testing.T) {
	plan := fileFixture(t)
	toolsDir := filepath.Join(filepath.Dir(plan.BoxDir), "agent", "bin")
	if err := os.MkdirAll(toolsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(toolsDir, "blocked")
	if err := os.WriteFile(blocked, []byte("test fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	plan.Executables = []string{toolsDir}
	plan.DeniedExecutables = []string{blocked}
	plan.ShellBuiltins = []string{"cat"}
	eff := resolvedNetwork(t, "balanced", "codex")
	out, err := CompileFiles(eff, plan)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(out.Native.Exec, toolsDir) || !slices.Contains(out.Native.Deny, blocked) {
		t.Fatal("direct agent execution lacks its native grant or denial")
	}
	for _, want := range []string{
		`permit (principal, action == Box::Action::"shell:spawn", resource)` + "\n" +
			`when { context.input.program_path like "~/state/sandbox/box/bx-test/agent/bin/*" };`,
		`forbid (principal, action == Box::Action::"shell:spawn", resource)` + "\n" +
			`when { context.input.program_path == "~/state/sandbox/box/bx-test/agent/bin/blocked" };`,
		`permit (principal, action == Box::Action::"shell:exec", resource)` + "\n" +
			`when { context.input.program == "cat" };`,
	} {
		if !strings.Contains(out.Policy, want) {
			t.Errorf("shell policy lacks %s", want)
		}
	}
}

func TestCompileFilesRefusesBroadExecutableRoot(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "codex")
	for _, root := range []string{"/usr/bin", "/usr", "/usr/local", "/opt/homebrew", "/System"} {
		t.Run(root, func(t *testing.T) {
			plan := fileFixture(t)
			plan.Executables = []string{root}
			if _, err := CompileFiles(eff, plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
				t.Fatalf("broad executable tree = %v", err)
			}
		})
	}
	plan := fileFixture(t)
	narrow := filepath.Join(filepath.Dir(plan.BoxDir), "agent", "narrow-tools")
	if err := os.MkdirAll(narrow, 0o700); err != nil {
		t.Fatal(err)
	}
	plan.Executables = []string{narrow}
	if _, err := CompileFiles(eff, plan); err != nil {
		t.Fatalf("narrow executable directory = %v", err)
	}
}

func TestCompileFilesNativeGrantsMatchWorkspaceAndReadOnlyInputs(t *testing.T) {
	plan := fileFixture(t)
	readOnly := filepath.Join(filepath.Dir(plan.BoxDir), "agent", "hooks.json")
	if err := os.WriteFile(readOnly, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan.ReadOnly = []string{readOnly}
	program := filepath.Join(filepath.Dir(plan.BoxDir), "agent", "program")
	if err := os.WriteFile(program, []byte("fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	plan.Executables = []string{program}
	eff := resolvedNetwork(t, "balanced", "codex")
	out, err := CompileFiles(eff, plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{plan.Workspace, plan.SandboxHome, plan.HookFailures} {
		if !slices.Contains(out.Native.Read, root) || !slices.Contains(out.Native.Write, root) {
			t.Fatal("Box lost a required native read/write root")
		}
	}
	if !slices.Contains(out.Native.Read, readOnly) || !slices.Contains(out.Native.Exec, program) {
		t.Fatal("Box lost the read-only grant or executable grant")
	}
	for _, grant := range append(slices.Clone(out.Native.Read), out.Native.Write...) {
		if pathsOverlap(grant, plan.PrivateDir) {
			t.Fatal("Box granted its private state to the agent")
		}
	}
}

func TestCompileFilesRefusesDataAndUserConfigGrants(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "codex")
	for _, kind := range []string{"read outside agent", "exec in other data", "exec in Box trusted state", "user harness config", "workspace in data"} {
		t.Run(kind, func(t *testing.T) {
			plan := fileFixture(t)
			switch kind {
			case "read outside agent":
				p := filepath.Join(plan.OperatorHome, "instructions")
				if err := os.WriteFile(p, []byte("fixture"), 0o600); err != nil {
					t.Fatal(err)
				}
				plan.ReadOnly = []string{p}
			case "exec in other data":
				p := filepath.Join(plan.DataDir, "registrations", "program")
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("fixture"), 0o700); err != nil {
					t.Fatal(err)
				}
				plan.Executables = []string{p}
			case "exec in Box trusted state":
				p := filepath.Join(plan.BoxDir, "bin", "program")
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("fixture"), 0o700); err != nil {
					t.Fatal(err)
				}
				plan.Executables = []string{p}
			case "user harness config":
				p := filepath.Join(plan.OperatorHome, ".codex", "program")
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("fixture"), 0o700); err != nil {
					t.Fatal(err)
				}
				plan.Executables = []string{p}
			case "workspace in data":
				plan.Workspace = filepath.Join(plan.DataDir, "other-project")
			}
			if _, err := CompileFiles(eff, plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
				t.Fatalf("unsafe grant = %v", err)
			}
		})
	}
}
