// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// copilotTestEngine lays out an installed npm package under a temp dir and
// returns the path of its engine executable. An empty manifest writes none.
func copilotTestEngine(t *testing.T, pkgDir, exeRel, manifest string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "node_modules", "@github", pkgDir)
	exe := filepath.Join(root, filepath.FromSlash(exeRel))
	if err := os.MkdirAll(filepath.Dir(exe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("engine"), 0o755); err != nil {
		t.Fatal(err)
	}
	if manifest != "" {
		if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return exe
}

func copilotTestManifest(name, version string) string {
	return fmt.Sprintf(`{"name": %q, "version": %q, "bin": {"x": "copilot"}}`, name, version)
}

func withCopilotTestEngine(t *testing.T, exe *string, policy *bool) {
	t.Helper()
	oldExe, oldPolicy := hookAgentExecutable, hookCopilotCLIMachinePolicyInForce
	t.Cleanup(func() { hookAgentExecutable, hookCopilotCLIMachinePolicyInForce = oldExe, oldPolicy })
	hookAgentExecutable = func() string { return *exe }
	hookCopilotCLIMachinePolicyInForce = func() bool { return *policy }
}

// GAP-1075: the Copilot CLI ran the VS Code Local hook file next to its
// machine policy hooks, so each CLI event was evaluated twice. The Local
// file is answered without a check only for a native build that runs the
// machine policy hooks (1.0.55 and later).
func TestCopilotCLIRunsVSCodeLocalHookOnlyForTheCLIUnderMachinePolicy(t *testing.T) {
	var exe string
	policy := true
	withCopilotTestEngine(t, &exe, &policy)
	native := copilotTestEngine(t, "copilot-linux-x64", "copilot", copilotTestManifest("@github/copilot-linux-x64", "1.0.55"))
	exe = native

	if !copilotCLIRunsVSCodeLocalHook("copilot", "vscode-local", true) {
		t.Fatal("a native 1.0.55 CLI's delivery of the VS Code Local hook file must be answered without a second evaluation")
	}
	cases := []struct {
		name, connector, surface, exe string
		managed, policy               bool
	}{
		{"camelCase machine policy hook", "copilot", "", native, true, true},
		{"not managed", "copilot", "vscode-local", native, false, true},
		{"machine policy not in force", "copilot", "vscode-local", native, true, false},
		{"VS Code extension host", "copilot", "vscode-local", "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", true, true},
		{"VS Code server node", "copilot", "vscode-local", "/home/u/.vscode-server/bin/abc/node", true, true},
		{"unknown engine", "copilot", "vscode-local", "", true, true},
		{"other connector", "claudecode", "vscode-local", native, true, true},
		{"VS Code itself", "copilot", "vscode-local", `C:\Users\u\AppData\Local\Programs\Microsoft VS Code\Code.exe`, true, true},
	}
	for _, tc := range cases {
		exe, policy = tc.exe, tc.policy
		if copilotCLIRunsVSCodeLocalHook(tc.connector, tc.surface, tc.managed) {
			t.Errorf("%s: must be evaluated", tc.name)
		}
	}
}

// GAP-2587: native Copilot CLI builds before 1.0.55 do not run the machine
// policy hooks, so the per-user Local file is their only DefenseClaw hook
// and must be evaluated. So must a build whose version cannot be read.
func TestCopilotCLILocalHookSkipFollowsTheNativeBuildVersion(t *testing.T) {
	var exe string
	policy := true
	withCopilotTestEngine(t, &exe, &policy)
	linux := "@github/copilot-linux-x64"
	cases := []struct {
		name, pkgDir, exeRel, manifest string
		skip                           bool
	}{
		{"native 1.0.18", "copilot-linux-x64", "copilot", copilotTestManifest(linux, "1.0.18"), false},
		{"native 1.0.54", "copilot-linux-x64", "copilot", copilotTestManifest(linux, "1.0.54"), false},
		{"native 1.0.55 prerelease", "copilot-linux-x64", "copilot", copilotTestManifest(linux, "1.0.55-preview.0"), false},
		{"native 1.0.55", "copilot-linux-x64", "copilot", copilotTestManifest(linux, "1.0.55"), true},
		{"native 1.0.119", "copilot-darwin-arm64", "copilot", copilotTestManifest("@github/copilot-darwin-arm64", "1.0.119"), true},
		{"native copilot.exe 1.0.54", "copilot-win32-x64", "copilot.exe", copilotTestManifest("@github/copilot-win32-x64", "1.0.54"), false},
		{"native copilot.exe 1.0.55", "copilot-win32-x64", "copilot.exe", copilotTestManifest("@github/copilot-win32-x64", "1.0.55"), true},
		{"no package.json (standalone download)", "copilot-linux-x64", "copilot", "", false},
		{"unreadable package.json", "copilot-linux-x64", "copilot", "{not json", false},
		{"package.json without a version", "copilot-linux-x64", "copilot", `{"name": "@github/copilot-linux-x64"}`, false},
		{"unparsable version", "copilot-linux-x64", "copilot", copilotTestManifest(linux, "latest"), false},
		{"foreign package", "copilot-linux-x64", "copilot", copilotTestManifest("left-pad", "9.0.0"), false},
		{"oversized package.json", "copilot-linux-x64", "copilot", copilotTestManifest(linux, "1.0.55") + string(make([]byte, 70<<10)), false},
		// GAP-1779: VS Code's Copilot CLI agent host runs the SDK runtime
		// engine, which runs the machine policy hooks too.
		{"VS Code agent host copilot-runtime.exe", "copilot-sdk-win32-x64", "prebuilds/win32-x64/copilot-runtime.exe", copilotTestManifest("@github/copilot-sdk-win32-x64", "1.0.34"), true},
		{"copilot-runtime outside an SDK package", "copilot-sdk-win32-x64", "prebuilds/win32-x64/copilot-runtime.exe", copilotTestManifest("@github/copilot-win32-x64", "1.0.60"), false},
		{"copilot-runtime without a manifest", "copilot-sdk-win32-x64", "prebuilds/win32-x64/copilot-runtime.exe", "", false},
		{"copilot-runtime out of prebuilds", "copilot-sdk-win32-x64", "copilot-runtime.exe", copilotTestManifest("@github/copilot-sdk-win32-x64", "1.0.34"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exe = copilotTestEngine(t, tc.pkgDir, tc.exeRel, tc.manifest)
			if got := copilotCLIRunsVSCodeLocalHook("copilot", "vscode-local", true); got != tc.skip {
				t.Fatalf("skip = %v, want %v (false = the Local file is evaluated)", got, tc.skip)
			}
		})
	}
}

// A package.json that is a symlink is not read, so a version cannot be
// borrowed from another package.
func TestCopilotCLILocalHookSkipIgnoresASymlinkedManifest(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need a privilege on Windows")
	}
	var exe string
	policy := true
	withCopilotTestEngine(t, &exe, &policy)
	exe = copilotTestEngine(t, "copilot-linux-x64", "copilot", "")
	real := filepath.Join(t.TempDir(), "package.json")
	if err := os.WriteFile(real, []byte(copilotTestManifest("@github/copilot-linux-x64", "1.0.60")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(filepath.Dir(exe), "package.json")); err != nil {
		t.Fatal(err)
	}
	if copilotCLIRunsVSCodeLocalHook("copilot", "vscode-local", true) {
		t.Fatal("a symlinked package.json must leave the Local file evaluated")
	}
}
