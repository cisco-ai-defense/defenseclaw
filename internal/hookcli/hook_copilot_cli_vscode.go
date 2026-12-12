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
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/defenseclaw/defenseclaw/internal/agentprocess"
	"github.com/defenseclaw/defenseclaw/internal/connectorsurface"
)

// hookCopilotCLIMachinePolicyInForce is replaceable in tests.
var hookCopilotCLIMachinePolicyInForce = copilotCLIMachinePolicyInForce

// copilotCLIMachinePolicyMinVersion is the first native Copilot CLI build
// that runs the hooks of its machine policy.d. Older native builds run
// only the per-user hook files, so the Local file is their only hook.
const copilotCLIMachinePolicyMinVersion = "v1.0.55"

// copilotPackageManifestMaxBytes bounds the package.json read; the
// published manifests are well under 2 KiB.
const copilotPackageManifestMaxBytes = 64 << 10

// copilotSDKRuntimeMinVersion is the first published Copilot SDK runtime
// release (@github/copilot-sdk-<platform>; 0.0.1 is the registry's bootstrap
// placeholder, not a runtime). Every SDK runtime release came after Copilot
// CLI 1.0.55 and runs the machine policy hooks; an SDK manifest below this
// floor is not one of them and is evaluated.
const copilotSDKRuntimeMinVersion = "v1.0.13"

// copilotEngineChangeSlack is how long before the agent process started its
// engine files must have last changed. Within it the clocks of a file change
// and a process start cannot be ordered, so the Local file is evaluated.
var copilotEngineChangeSlack = time.Second

// copilotRunningEngine is the agent's executable as it runs: its path, its
// start on the wall clock, and (where the platform tells) whether a path is
// the image it runs.
type copilotRunningEngine struct {
	path      string
	started   time.Time
	runsImage func(path string) (same, known bool)
}

// hookCopilotRunningEngine and hookCopilotEngineFilesLocked are replaceable
// in tests.
var (
	hookCopilotRunningEngine = func() copilotRunningEngine {
		engine := agentprocess.AgentEngine()
		return copilotRunningEngine{path: engine.Path, started: engine.Started, runsImage: engine.RunsImage}
	}
	hookCopilotEngineFilesLocked = copilotEngineFilesLocked
)

// copilotCLIRunsVSCodeLocalHook reports whether this delivery of the VS Code
// Local hook file comes from a Copilot CLI engine that also runs DefenseClaw's
// machine policy hooks, so answering it without a check avoids evaluating
// each event twice. Any doubt about the engine or its version evaluates.
func copilotCLIRunsVSCodeLocalHook(connectorName, surface string, enterpriseManaged bool) bool {
	if !enterpriseManaged || strings.ToLower(strings.TrimSpace(connectorName)) != "copilot" ||
		strings.TrimSpace(surface) != connectorsurface.CopilotHookSurfaceVSCodeLocal {
		return false
	}
	if !copilotCLIEngineRunsMachinePolicy(hookCopilotRunningEngine()) {
		return false
	}
	return hookCopilotCLIMachinePolicyInForce()
}

// copilotCLIEngineRunsMachinePolicy reports whether the running engine is a
// build that runs the machine policy hooks. Its version comes from the npm
// package manifest it was installed with, and the manifest counts only when
// it describes the image that runs and cannot have been written by the
// account the hook runs as:
//   - the engine path is absolute and clean, and names a Copilot engine whose
//     manifest names a version at or above the floor (copilotEngineManifest);
//   - the executable, the manifest and their folders last changed before the
//     agent process started, and where the platform tells (Linux) the path
//     is the image the process runs: an engine upgraded or a manifest
//     rewritten during the session does not describe it;
//   - no element of the executable's or the manifest's path is writable by
//     the hook's account (copilotEngineFilesLocked): a user-owned install
//     (Windows npm, Homebrew node, nvm) is evaluated, which costs a second
//     evaluation with the same verdict, never a missed one.
func copilotCLIEngineRunsMachinePolicy(engine copilotRunningEngine) bool {
	exe := engine.path
	if exe == "" || !filepath.IsAbs(exe) || filepath.Clean(exe) != exe {
		return false
	}
	manifest, ok := copilotEngineManifest(exe)
	if !ok || !copilotEngineUnchangedSinceStart(engine, exe, manifest) {
		return false
	}
	return hookCopilotEngineFilesLocked(exe, manifest)
}

// copilotEngineManifest returns the package manifest that versions the
// engine at exe, and whether its name and version admit the skip. The Copilot
// CLI platform package (@github/copilot-<platform>) keeps package.json next
// to the copilot executable, with the CLI's own version (the floor is
// copilotCLIMachinePolicyMinVersion). The SDK runtime that VS Code's Copilot
// CLI agent host runs (@github/copilot-sdk-<platform>, with
// prebuilds/<platform>/copilot-runtime) is versioned on its own line (the
// floor is copilotSDKRuntimeMinVersion). An engine without such a manifest
// (a JS CLI under node, a standalone download) is evaluated.
func copilotEngineManifest(exe string) (string, bool) {
	dir := filepath.Dir(exe)
	switch strings.TrimSuffix(strings.ToLower(filepath.Base(exe)), ".exe") {
	case "copilot":
		manifest := filepath.Join(dir, "package.json")
		name, version, ok := readCopilotPackageManifest(manifest)
		if !ok || !strings.HasPrefix(name, "@github/copilot-") || strings.HasPrefix(name, "@github/copilot-sdk") {
			return "", false
		}
		return manifest, copilotVersionAtLeast(version, copilotCLIMachinePolicyMinVersion)
	case "copilot-runtime":
		if !strings.EqualFold(filepath.Base(filepath.Dir(dir)), "prebuilds") {
			return "", false
		}
		manifest := filepath.Join(filepath.Dir(filepath.Dir(dir)), "package.json")
		name, version, ok := readCopilotPackageManifest(manifest)
		if !ok || !strings.HasPrefix(name, "@github/copilot-sdk-") {
			return "", false
		}
		return manifest, copilotVersionAtLeast(version, copilotSDKRuntimeMinVersion)
	default:
		return "", false
	}
}

// copilotVersionAtLeast compares a manifest version with a floor; a
// prerelease of the floor is below it and an unparsable version is not at
// least anything.
func copilotVersionAtLeast(version, floor string) bool {
	v := "v" + strings.TrimPrefix(version, "v")
	return semver.IsValid(v) && semver.Compare(v, floor) >= 0
}

// copilotEngineUnchangedSinceStart reports whether the engine files describe
// the running image: the process start is known, Linux names the path as the
// running image, and the executable, the manifest and their folders last
// changed (the latest of their change, modification and, where kept,
// creation times) at least copilotEngineChangeSlack before the start. A
// change time a user cannot set back (Unix ctime, the NTFS change time)
// tells an upgrade or a rewrite during the session.
func copilotEngineUnchangedSinceStart(engine copilotRunningEngine, exe, manifest string) bool {
	// An unknown start (zero) is before every change time, so it evaluates.
	if engine.runsImage != nil {
		if same, known := engine.runsImage(exe); known && !same {
			return false
		}
	}
	limit := engine.started.Add(-copilotEngineChangeSlack)
	for _, path := range []string{exe, manifest, filepath.Dir(exe), filepath.Dir(manifest)} {
		changed, ok := fileChangeTime(path)
		if !ok || !changed.Before(limit) {
			return false
		}
	}
	return true
}

// readCopilotPackageManifest reads name and version from a regular,
// non-symlink package.json of bounded size.
func readCopilotPackageManifest(path string) (name, version string, ok bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > copilotPackageManifestMaxBytes {
		return "", "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", "", false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, copilotPackageManifestMaxBytes+1))
	if err != nil || len(data) > copilotPackageManifestMaxBytes {
		return "", "", false
	}
	var manifest struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &manifest) != nil {
		return "", "", false
	}
	name, version = strings.TrimSpace(manifest.Name), strings.TrimSpace(manifest.Version)
	return name, version, name != "" && version != ""
}
