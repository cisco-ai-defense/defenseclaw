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

	"golang.org/x/mod/semver"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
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

// copilotCLIRunsVSCodeLocalHook reports whether this delivery of the VS Code
// Local hook file comes from a Copilot CLI engine that also runs DefenseClaw's
// machine policy hooks, so answering it without a check avoids evaluating
// each event twice. Any doubt about the engine or its version evaluates.
func copilotCLIRunsVSCodeLocalHook(connectorName, surface string, enterpriseManaged bool) bool {
	if !enterpriseManaged || strings.ToLower(strings.TrimSpace(connectorName)) != "copilot" ||
		strings.TrimSpace(surface) != connector.CopilotHookSurfaceVSCodeLocal {
		return false
	}
	if !copilotCLIEngineRunsMachinePolicy(hookAgentExecutable()) {
		return false
	}
	return hookCopilotCLIMachinePolicyInForce()
}

// copilotCLIEngineRunsMachinePolicy reads the version of the native engine
// from the npm package it was installed from. The Copilot CLI platform
// package (@github/copilot-<platform>) keeps package.json next to the copilot
// executable, with the CLI's own version. The SDK runtime that VS Code's
// Copilot CLI agent host runs (@github/copilot-sdk-<platform>, with
// prebuilds/<platform>/copilot-runtime) is versioned on its own line; every
// published SDK runtime came after Copilot CLI 1.0.55, so a readable SDK
// manifest is enough. An engine without such a manifest (a JS CLI under node,
// a standalone download) is evaluated.
func copilotCLIEngineRunsMachinePolicy(exe string) bool {
	exe = strings.TrimSpace(exe)
	if exe == "" {
		return false
	}
	dir := filepath.Dir(exe)
	switch strings.TrimSuffix(strings.ToLower(filepath.Base(exe)), ".exe") {
	case "copilot":
		name, version, ok := readCopilotPackageManifest(filepath.Join(dir, "package.json"))
		if !ok || !strings.HasPrefix(name, "@github/copilot-") || strings.HasPrefix(name, "@github/copilot-sdk") {
			return false
		}
		v := "v" + strings.TrimPrefix(version, "v")
		return semver.IsValid(v) && semver.Compare(v, copilotCLIMachinePolicyMinVersion) >= 0
	case "copilot-runtime":
		if !strings.EqualFold(filepath.Base(filepath.Dir(dir)), "prebuilds") {
			return false
		}
		name, version, ok := readCopilotPackageManifest(filepath.Join(filepath.Dir(filepath.Dir(dir)), "package.json"))
		return ok && strings.HasPrefix(name, "@github/copilot-sdk-") && semver.IsValid("v"+strings.TrimPrefix(version, "v"))
	default:
		return false
	}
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
