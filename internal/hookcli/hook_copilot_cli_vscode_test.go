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
	"time"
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

func withCopilotTestEngine(t *testing.T, exe *string, policy *bool) *copilotTestKnobs {
	t.Helper()
	oldEngine, oldLocked, oldPolicy, oldSlack := hookCopilotRunningEngine, hookCopilotEngineFilesLocked,
		hookCopilotCLIMachinePolicyInForce, copilotEngineChangeSlack
	t.Cleanup(func() {
		hookCopilotRunningEngine, hookCopilotEngineFilesLocked = oldEngine, oldLocked
		hookCopilotCLIMachinePolicyInForce, copilotEngineChangeSlack = oldPolicy, oldSlack
	})
	// By default the agent started after the test laid out its install
	// (an hour from now), the platform does not name the running image, and
	// the install is not writable by the hook's account.
	knobs := &copilotTestKnobs{started: time.Now().Add(time.Hour), locked: true}
	hookCopilotRunningEngine = func() copilotRunningEngine {
		return copilotRunningEngine{path: *exe, started: knobs.started, runsImage: knobs.runsImage}
	}
	hookCopilotEngineFilesLocked = func(files ...string) bool {
		knobs.lockedFiles = append([]string(nil), files...)
		return knobs.locked
	}
	hookCopilotCLIMachinePolicyInForce = func() bool { return *policy }
	return knobs
}

// copilotTestKnobs are the running engine's start, image answer and the
// install's lock answer withCopilotTestEngine gives.
type copilotTestKnobs struct {
	started     time.Time
	runsImage   func(string) (same, known bool)
	locked      bool
	lockedFiles []string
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
		// The SDK manifest two levels up counts only from a prebuilds folder.
		{"copilot-runtime two levels below an SDK manifest outside prebuilds", "copilot-sdk-linux-x64", "native/linux-x64/copilot-runtime", copilotTestManifest("@github/copilot-sdk-linux-x64", "1.0.34"), false},
		// The SDK runtime has its own floor, the first published runtime.
		{"copilot-runtime SDK bootstrap placeholder 0.0.1", "copilot-sdk-linux-x64", "prebuilds/linux-x64/copilot-runtime", copilotTestManifest("@github/copilot-sdk-linux-x64", "0.0.1"), false},
		{"copilot-runtime SDK 1.0.13 prerelease", "copilot-sdk-linux-x64", "prebuilds/linux-x64/copilot-runtime", copilotTestManifest("@github/copilot-sdk-linux-x64", "1.0.13-preview.6"), false},
		{"copilot-runtime SDK 1.0.13", "copilot-sdk-linux-x64", "prebuilds/linux-x64/copilot-runtime", copilotTestManifest("@github/copilot-sdk-linux-x64", "1.0.13"), true},
		// A copilot executable is versioned by the CLI platform package, not
		// by an SDK manifest.
		{"native copilot next to an SDK manifest", "copilot-sdk-linux-x64", "copilot", copilotTestManifest("@github/copilot-sdk-linux-x64", "1.0.60"), false},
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

// The skip trusts the manifest only for the image the agent runs: an engine
// upgraded in place or a manifest rewritten while the agent runs, a start
// time that cannot be read, or a path Linux names as another image leaves
// the Local file evaluated. So does an engine path that is not absolute and
// clean (macOS records the path as given to execve).
func TestCopilotCLILocalHookSkipIsBoundToTheRunningEngine(t *testing.T) {
	var exe string
	policy := true
	knobs := withCopilotTestEngine(t, &exe, &policy)
	linux := "@github/copilot-linux-x64"
	install := func(t *testing.T) string {
		return copilotTestEngine(t, "copilot-linux-x64", "copilot", copilotTestManifest(linux, "1.0.60"))
	}
	skip := func() bool { return copilotCLIRunsVSCodeLocalHook("copilot", "vscode-local", true) }
	// startNow starts the agent after the install with no slack, so a change
	// made after it is a change during the session.
	startNow := func() {
		time.Sleep(100 * time.Millisecond)
		copilotEngineChangeSlack, knobs.started = 0, time.Now()
		time.Sleep(100 * time.Millisecond)
	}
	reset := func() {
		copilotEngineChangeSlack, knobs.started, knobs.runsImage = time.Second, time.Now().Add(time.Hour), nil
	}

	t.Run("control", func(t *testing.T) {
		reset()
		exe = install(t)
		if !skip() {
			t.Fatal("an unchanged locked 1.0.60 install must keep the skip")
		}
		startNow()
		if !skip() {
			t.Fatal("an install that last changed before the agent started must keep the skip")
		}
	})
	t.Run("Linux names another image", func(t *testing.T) {
		reset()
		exe = install(t)
		knobs.runsImage = func(string) (bool, bool) { return false, true }
		if skip() {
			t.Fatal("a path that is not the running image must be evaluated")
		}
		knobs.runsImage = func(string) (bool, bool) { return true, true }
		if !skip() {
			t.Fatal("the running image must keep the skip")
		}
	})
	t.Run("start unknown", func(t *testing.T) {
		reset()
		exe = install(t)
		knobs.started = time.Time{}
		if skip() {
			t.Fatal("an unknown agent start must be evaluated")
		}
	})
	t.Run("changed within the slack before the start", func(t *testing.T) {
		reset()
		exe = install(t)
		knobs.started = time.Now().Add(copilotEngineChangeSlack / 2)
		if skip() {
			t.Fatal("an install changed within the slack before the start must be evaluated")
		}
	})
	t.Run("engine renamed over during the session", func(t *testing.T) {
		reset()
		exe = install(t)
		startNow()
		if err := os.WriteFile(exe+".new", []byte("engine 2"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(exe+".new", exe); err != nil {
			t.Fatal(err)
		}
		if skip() {
			t.Fatal("an engine replaced after the agent started must be evaluated")
		}
	})
	t.Run("manifest rewritten during the session", func(t *testing.T) {
		reset()
		exe = install(t)
		startNow()
		if err := os.WriteFile(filepath.Join(filepath.Dir(exe), "package.json"), []byte(copilotTestManifest(linux, "1.0.61")), 0o644); err != nil {
			t.Fatal(err)
		}
		if skip() {
			t.Fatal("a manifest rewritten after the agent started must be evaluated")
		}
	})
	t.Run("package folder changed during the session", func(t *testing.T) {
		reset()
		exe = install(t)
		startNow()
		if err := os.WriteFile(filepath.Join(filepath.Dir(exe), "extra"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if skip() {
			t.Fatal("a package folder changed after the agent started must be evaluated")
		}
	})
	t.Run("path not absolute or not clean", func(t *testing.T) {
		reset()
		real := install(t)
		for _, path := range []string{"copilot", filepath.Join("node_modules", "@github", "copilot-linux-x64", "copilot"),
			filepath.Dir(real) + string(filepath.Separator) + "." + string(filepath.Separator) + "copilot"} {
			exe = path
			if skip() {
				t.Errorf("engine path %q must be evaluated", path)
			}
		}
	})
}

// Every engine file's change time counts: the executable, the manifest, the
// executable's folder and the manifest's folder (another folder for the SDK
// runtime) must each have last changed copilotEngineChangeSlack or more
// before the agent started. One of them changed later, or a change exactly
// at that limit, evaluates the call.
func TestCopilotEngineChangeTimesOfEveryEngineFile(t *testing.T) {
	future := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	for _, tc := range []struct{ name, pkgDir, exeRel, manifest string }{
		{"CLI", "copilot-linux-x64", "copilot", copilotTestManifest("@github/copilot-linux-x64", "1.0.60")},
		{"SDK runtime", "copilot-sdk-linux-x64", "prebuilds/linux-x64/copilot-runtime", copilotTestManifest("@github/copilot-sdk-linux-x64", "1.0.13")},
	} {
		install := func(t *testing.T) (exe, manifest string, files map[string]string) {
			t.Helper()
			exe = copilotTestEngine(t, tc.pkgDir, tc.exeRel, tc.manifest)
			manifest, ok := copilotEngineManifest(exe)
			if !ok {
				t.Fatalf("%s: the test install is not a skip candidate", exe)
			}
			return exe, manifest, map[string]string{
				"executable": exe, "manifest": manifest,
				"executable folder": filepath.Dir(exe), "manifest folder": filepath.Dir(manifest),
			}
		}
		touch := func(t *testing.T, path string) {
			t.Helper()
			if err := os.Chtimes(path, future, future); err != nil {
				t.Fatal(err)
			}
		}
		for _, which := range []string{"executable", "manifest", "executable folder", "manifest folder"} {
			t.Run(tc.name+" "+which+" changed after the start", func(t *testing.T) {
				exe, manifest, files := install(t)
				engine := copilotRunningEngine{path: exe, started: future.Add(-time.Minute)}
				if !copilotEngineUnchangedSinceStart(engine, exe, manifest) {
					t.Fatal("an install that predates the start must count as unchanged")
				}
				touch(t, files[which])
				if copilotEngineUnchangedSinceStart(engine, exe, manifest) {
					t.Fatalf("the %s changed after the agent started, and the skip kept it", which)
				}
			})
		}
		t.Run(tc.name+" change exactly at the slack limit", func(t *testing.T) {
			exe, manifest, files := install(t)
			for _, path := range files {
				touch(t, path)
			}
			engine := copilotRunningEngine{path: exe, started: future.Add(copilotEngineChangeSlack)}
			if copilotEngineUnchangedSinceStart(engine, exe, manifest) {
				t.Fatal("a change exactly copilotEngineChangeSlack before the start must be evaluated")
			}
			engine.started = engine.started.Add(time.Nanosecond)
			if !copilotEngineUnchangedSinceStart(engine, exe, manifest) {
				t.Fatal("a change just over copilotEngineChangeSlack before the start must keep the skip")
			}
		})
	}
}

// The skip needs an install the hook's account cannot write: the lock check
// sees the executable and its manifest, and a user-owned install (every
// test install, as Windows npm, Homebrew node and nvm installs are) is
// evaluated. The second evaluation gives the same verdict as the machine
// policy hook, and either deny stops the call.
func TestCopilotCLILocalHookSkipOnlyForALockedInstall(t *testing.T) {
	var exe string
	policy := true
	knobs := withCopilotTestEngine(t, &exe, &policy)
	exe = copilotTestEngine(t, "copilot-linux-x64", "copilot", copilotTestManifest("@github/copilot-linux-x64", "1.0.60"))
	if !copilotCLIRunsVSCodeLocalHook("copilot", "vscode-local", true) {
		t.Fatal("a locked install must keep the skip")
	}
	manifest := filepath.Join(filepath.Dir(exe), "package.json")
	if len(knobs.lockedFiles) != 2 || knobs.lockedFiles[0] != exe || knobs.lockedFiles[1] != manifest {
		t.Fatalf("lock check saw %q, want the executable and its manifest", knobs.lockedFiles)
	}
	knobs.locked = false
	if copilotCLIRunsVSCodeLocalHook("copilot", "vscode-local", true) {
		t.Fatal("an install the account can write must be evaluated")
	}
	hookCopilotEngineFilesLocked = copilotEngineFilesLocked
	if copilotEngineFilesLocked(exe, manifest) || copilotCLIRunsVSCodeLocalHook("copilot", "vscode-local", true) {
		t.Fatal("a user-owned install must not count as locked")
	}
	runtimeExe := copilotTestEngine(t, "copilot-sdk-linux-x64", "prebuilds/linux-x64/copilot-runtime",
		copilotTestManifest("@github/copilot-sdk-linux-x64", "1.0.34"))
	exe = runtimeExe
	if copilotCLIRunsVSCodeLocalHook("copilot", "vscode-local", true) {
		t.Fatal("a user-owned SDK runtime (a VS Code extension) must be evaluated")
	}
}
