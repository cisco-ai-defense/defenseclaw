// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/connectorsurface"
)

// An agent reaches DefenseClaw through one of several host surfaces: its
// terminal CLI, a desktop app, or an editor extension. Each surface embeds
// an agent engine (the component that runs the vendor hooks) inside a host
// product with its own version. Only the engine version can select a hook
// contract: a host version (the Codex extension's 26.5908.31748, an IDE
// launcher's version) says nothing about the hook payloads the engine sends,
// yet it would satisfy an open-ended contract range such as
// codex-hooks-v4 (>=0.145.0).
//
// Vendor sources for the surface model:
//   - Claude Code reads managed settings in the terminal, the VS Code and
//     JetBrains extensions, the desktop app's Code tab and the Agent SDK
//     (https://code.claude.com/docs/en/managed-settings); the VS Code
//     extension bundles its own CLI at the extension's version
//     (https://code.claude.com/docs/en/vs-code).
//   - Codex runs hooks in the CLI, the IDE extension, the desktop app and
//     app-server (https://learn.chatgpt.com/docs/hooks).
//   - Antigravity's IDE, 2.0 and CLI share one hook file
//     (https://antigravity.google/docs/hooks).

// Host surfaces.
const (
	HostSurfaceCLI       = connectorsurface.HostSurfaceCLI
	HostSurfaceDesktop   = connectorsurface.HostSurfaceDesktop
	HostSurfaceExtension = connectorsurface.HostSurfaceExtension
)

// Unverified-version policies (enterprise.enrollment.unverified_versions).
const (
	// UnverifiedVersionsReport admits a surface whose engine version
	// resolves a hook contract even when that surface has not been
	// live-verified, and reports it. The default: unknown but compatible
	// versions are supported.
	UnverifiedVersionsReport = "report"
	// UnverifiedVersionsRefuse admits only live-verified surfaces.
	UnverifiedVersionsRefuse = "refuse"
)

// AgentSurface is one install of an agent on one host surface.
type AgentSurface struct {
	Surface string `json:"surface"`
	// Host names the host product ("vscode", "cursor", "claude-desktop").
	Host string `json:"host,omitempty"`
	// EngineVersion is the embedded engine's version, or empty when no
	// static or safe source for it exists.
	EngineVersion string `json:"engine_version,omitempty"`
	// HostVersion is the host product's own version. It never selects a
	// hook contract.
	HostVersion string `json:"host_version,omitempty"`
	Path        string `json:"path,omitempty"`
	// EngineUnverified says why discovery did not take the engine version
	// of a build it found: the build lives in a folder its user can write
	// and its code signature did not verify (Claude Desktop's engine on
	// macOS and Windows). EngineVersion is then empty.
	EngineUnverified string `json:"engine_unverified,omitempty"`
}

// SurfaceResolution is how one surface maps to a hook contract.
type SurfaceResolution struct {
	HookContractResolution
	Surface string
	// Verified: DefenseClaw hooks were live-verified on this surface.
	Verified bool
}

// liveVerifiedSurfaces lists, per connector, the non-CLI surfaces whose
// hook delivery has been verified live. Cursor's hooks are the desktop
// app's own, and its contracts are ranges of the app version.
var liveVerifiedSurfaces = map[string]map[string]bool{
	"cursor": {HostSurfaceDesktop: true},
}

// SurfaceLiveVerified reports whether surface is live-verified for
// connectorName. The CLI surface always is.
func SurfaceLiveVerified(connectorName, surface string) bool {
	surface = strings.ToLower(strings.TrimSpace(surface))
	if surface == "" || surface == HostSurfaceCLI {
		return true
	}
	return liveVerifiedSurfaces[normalizeConnectorName(connectorName)][surface]
}

// ResolveSurfaceHookContract resolves the hook contract of one surface
// from its engine version. For the CLI surface it is ResolveHookContract.
// A non-CLI surface without an engine version resolves to unknown: the
// connector's default contract for an unversioned CLI is never assumed
// for an app or extension, and a host version is never consulted.
func ResolveSurfaceHookContract(connectorName, surface, engineVersion string) SurfaceResolution {
	surface = strings.ToLower(strings.TrimSpace(surface))
	if surface == "" {
		surface = HostSurfaceCLI
	}
	out := SurfaceResolution{Surface: surface, Verified: SurfaceLiveVerified(connectorName, surface)}
	if surface != HostSurfaceCLI && strings.TrimSpace(engineVersion) == "" {
		out.HookContractResolution = HookContractResolution{
			Connector: normalizeConnectorName(connectorName),
			Status:    HookCompatibilityUnknown,
			Reason:    "no engine version for this surface; a host version never selects a hook contract",
		}
		return out
	}
	out.HookContractResolution = ResolveHookContract(connectorName, engineVersion)
	return out
}

// Admitted reports whether the surface may be enrolled under policy
// (UnverifiedVersionsReport or UnverifiedVersionsRefuse), and why not.
func (r SurfaceResolution) Admitted(policy string) (bool, string) {
	switch r.Status {
	case HookCompatibilityKnown, HookCompatibilityNotGated:
	default:
		return false, r.Reason
	}
	if r.Verified || !strings.EqualFold(strings.TrimSpace(policy), UnverifiedVersionsRefuse) {
		return true, ""
	}
	return false, "hook delivery on the " + r.Surface + " surface is not live-verified, and enterprise.enrollment.unverified_versions is refuse"
}

// A hook call names the surface it comes from (hookexec.AgentSurfaceHeader)
// so the gateway can refuse an unverified app or extension of a user who is
// enrolled through the agent's CLI: every surface of a machine-policy agent
// runs the same hook command, so the command itself cannot tell them apart.
// The hook classifies its caller from two signals, in this order:
//   - the executable of the agent engine that runs the hook (the kernel's
//     record of the process): an engine an editor extension bundles lives
//     in that extension's folder, wherever the extensions folder is
//     (VSCODE_EXTENSIONS and --extensions-dir included), and a desktop
//     app's engine lives in the app's bundle or data folder;
//   - the surface variable the vendor sets in the engine's environment
//     (Claude Code's CLAUDE_CODE_ENTRYPOINT, the originator the Codex IDE
//     extension and app set for their app-server). Neither variable is
//     documented as an interface; their values are a live check.
//
// Both signals are the user's to influence: the classification enforces an
// administrator's surface policy for honest callers, it is not an identity.
// A caller neither signal names is unclassified ("") and never refused on
// its surface.

// ClaudeDesktopEngineCaseSH is the case pattern the per-user Claude Code
// shell hook matches the lower-cased executable of an ancestor against.
func (templateData) ClaudeDesktopEngineCaseSH() string {
	return connectorsurface.ClaudeDesktopEngineCaseSH()
}

// ClassifyAgentSurface delegates to connectorsurface.ClassifyAgentSurface.
func ClassifyAgentSurface(connectorName, executable string, getenv func(string) string) string {
	return connectorsurface.ClassifyAgentSurface(connectorName, executable, getenv)
}

// ValidHostSurface delegates to connectorsurface.ValidHostSurface.
func ValidHostSurface(surface string) string {
	return connectorsurface.ValidHostSurface(surface)
}

// SurfaceRefused reports whether a hook call of connectorName from surface
// is refused under policy: unverified_versions: refuse admits only
// live-verified surfaces. An unclassified or CLI call never is.
func SurfaceRefused(connectorName, surface, policy string) bool {
	surface = ValidHostSurface(surface)
	if surface == "" || surface == HostSurfaceCLI || !strings.EqualFold(strings.TrimSpace(policy), UnverifiedVersionsRefuse) {
		return false
	}
	return !SurfaceLiveVerified(connectorName, surface)
}

// CompareAgentVersions orders two agent versions by their normalized
// major.minor.patch.
func CompareAgentVersions(a, b string) int { return compareVersion(a, b) }
