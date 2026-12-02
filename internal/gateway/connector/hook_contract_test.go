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
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func TestCursorContractSeparatesAgentAndDesktopEvidence(t *testing.T) {
	contract := KnownHookContracts("cursor")[0]
	if !stringInSlice(contract.Events, "subagentStart") {
		t.Fatalf("Cursor event roster omitted subagentStart: %v", contract.Events)
	}
	if !contract.Capabilities.CanBlock || contract.Capabilities.CanAskNative || !contract.Capabilities.SupportsFailClosed {
		t.Fatalf("Cursor user-hook action contract is inconsistent: %+v", contract.Capabilities)
	}
	wantBlockEvents := []string{
		"preToolUse", "subagentStart", "beforeShellExecution", "beforeMCPExecution",
		"beforeReadFile", "beforeTabFileRead", "beforeSubmitPrompt",
	}
	if !reflect.DeepEqual(contract.Capabilities.BlockEvents, wantBlockEvents) {
		t.Fatalf("Cursor block events = %v, want %v", contract.Capabilities.BlockEvents, wantBlockEvents)
	}
	joined := strings.Join(contract.Notes, " ")
	for _, want := range []string{
		"cursor_version", "application/Desktop", "Agent CLI", "Enterprise > Team > Project > User",
		"no safe API", "failClosed=true", "does not emit Cursor's native ask",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("Cursor evidence notes missing %q: %s", want, joined)
		}
	}
}

func TestAntigravityDefaultCapabilitiesMatchResolvedContract(t *testing.T) {
	opts := SetupOpts{DataDir: t.TempDir()}
	conn := NewAntigravityConnector()
	direct := conn.HookCapabilities(opts)
	resolved := conn.HookProfile(opts).Capabilities
	if !reflect.DeepEqual(direct, resolved) {
		t.Fatalf("HookCapabilities()=%+v, default resolved contract=%+v", direct, resolved)
	}
}

func TestPlatformHookContractsPreservePR655Bands(t *testing.T) {
	type contractBand struct {
		id             string
		min            string
		max            string
		defaultVersion bool
		scriptVersion  string
		events         int
	}
	want := map[string][]contractBand{
		"codex": {
			{"codex-hooks-v1", "0.124.0", "0.129.0", false, "v6", 6},
			{"codex-hooks-v2", "0.129.0", "0.133.0", false, "v6", 8},
			{"codex-hooks-v3", "0.133.0", "0.135.0", false, "v6", 10},
			{"codex-hooks-v3-generic", "0.135.0", "0.145.0", false, "v6", 10},
			{"codex-hooks-v4", "0.145.0", "", true, "v6", 11},
		},
		"claudecode": {
			{"claudecode-hooks-v1", "2.1.154", "2.1.219", true, "v7", 28},
			{"claudecode-hooks-v2", "2.1.219", "", false, "v7", 29},
		},
		"copilot": {
			{"copilot-hooks-v1", "1.0.18", "1.0.76", false, "v7", 13},
			{"copilot-hooks-v2", "1.0.76", "", true, "v7", 14},
		},
		"hermes": {
			{"hermes-hooks-v1", "0.19.0", "0.21.0", false, "v6", 23},
			{"hermes-hooks-v2", "0.21.0", "0.23.6", true, "v6", 23},
		},
		"antigravity": {{"antigravity-hooks-v2", "1.1.8", "", true, "v8", 5}},
		"opencode":    {{"opencode-hooks-v2", "2.0.0", "2.3.0", false, "v7", 9}},
		"amp":         {{"amp-plugin-v1", "0.0.1785334225", "", true, "v2", 5}},
	}

	for _, goos := range []string{"darwin", "linux", "windows"} {
		for connectorName, wantBands := range want {
			t.Run(goos+"/"+connectorName, func(t *testing.T) {
				contracts := hookContractsForOS(connectorName, goos)
				if len(contracts) != len(wantBands) {
					t.Fatalf("contract count=%d want %d", len(contracts), len(wantBands))
				}
				for i, contract := range contracts {
					wantBand := wantBands[i]
					got := contractBand{
						id:             contract.ContractID,
						min:            contract.MinAgentVersion,
						max:            contract.MaxAgentVersion,
						defaultVersion: contract.DefaultForUnversioned,
						scriptVersion:  contract.HookScriptVersion,
						events:         len(contract.Events),
					}
					if got != wantBand {
						t.Errorf("contract[%d]=%+v want %+v", i, got, wantBand)
					}
				}
			})
		}
	}

	for _, goos := range []string{"darwin", "linux", "windows"} {
		resolution := resolveHookContractForOS("copilot", "GitHub Copilot CLI 1.0.76", goos)
		if resolution.Status != HookCompatibilityKnown || resolution.Contract.ContractID != "copilot-hooks-v2" {
			t.Fatalf("Copilot %s resolution=%+v", goos, resolution)
		}
		if resolution.Contract.NativeOTLP {
			t.Errorf("Copilot %s advertised an exporter DefenseClaw does not integrate", goos)
		}
	}

}

func sharedHookBytes(t *testing.T, hookDir string) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte, len(genericHookScripts)+len(hookHelperScripts))
	for _, name := range append(append([]string{}, genericHookScripts...), hookHelperScripts...) {
		body, err := os.ReadFile(filepath.Join(hookDir, name))
		if err != nil {
			t.Fatalf("read shared hook %s: %v", name, err)
		}
		out[name] = body
	}
	return out
}

func TestHookContractResolution(t *testing.T) {
	cases := []struct {
		name       string
		connector  string
		version    string
		wantStatus string
		wantID     string
		wantNorm   string
	}{
		{"codex_six_event_minimum", "codex", "codex 0.124.0", HookCompatibilityKnown, "codex-hooks-v1", "0.124.0"},
		{"codex_six_event_upper_boundary", "codex", "codex 0.128.99", HookCompatibilityKnown, "codex-hooks-v1", "0.128.99"},
		{"codex_eight_event_minimum", "codex", "codex 0.129.0", HookCompatibilityKnown, "codex-hooks-v2", "0.129.0"},
		{"codex_eight_event_upper_boundary", "codex", "codex 0.132.99", HookCompatibilityKnown, "codex-hooks-v2", "0.132.99"},
		{"codex_ten_event_selective_minimum", "codex", "codex 0.133.0", HookCompatibilityKnown, "codex-hooks-v3", "0.133.0"},
		{"codex_ten_event_selective_upper_boundary", "codex", "codex 0.134.99", HookCompatibilityKnown, "codex-hooks-v3", "0.134.99"},
		{"codex_generic_function_minimum", "codex", "codex 0.135.0", HookCompatibilityKnown, "codex-hooks-v3-generic", "0.135.0"},
		{"codex_generic_function_upper_boundary", "codex", "codex 0.144.99", HookCompatibilityKnown, "codex-hooks-v3-generic", "0.144.99"},
		{"codex_session_end_minimum", "codex", "codex 0.145.0", HookCompatibilityKnown, "codex-hooks-v4", "0.145.0"},
		{"codex_current", "codex", "codex 0.146.0", HookCompatibilityKnown, "codex-hooks-v4", "0.146.0"},
		{"codex_unversioned_uses_full_default", "codex", "", HookCompatibilityUnversioned, "codex-hooks-v4", ""},
		{"codex_unknown_before_stable", "codex", "codex 0.123.0", HookCompatibilityUnknown, "", "0.123.0"},
		{"claude_before_message_display", "claude-code", "Claude Code v2.1.151", HookCompatibilityUnknown, "", "2.1.151"},
		{"claude_alias_known", "claude-code", "Claude Code v2.1.154", HookCompatibilityKnown, "claudecode-hooks-v1", "2.1.154"},
		{"claude_v1_upper_boundary", "claude-code", "Claude Code v2.1.218", HookCompatibilityKnown, "claudecode-hooks-v1", "2.1.218"},
		{"claude_directory_added_minimum", "claude-code", "Claude Code v2.1.219", HookCompatibilityKnown, "claudecode-hooks-v2", "2.1.219"},
		{"claude_directory_added_current", "claude-code", "Claude Code v2.1.220", HookCompatibilityKnown, "claudecode-hooks-v2", "2.1.220"},
		{"cursor_exact_agent_preview_pin", "cursor", "2026.07.23-e383d2b", HookCompatibilityKnown, "cursor-hooks-v1", "2026.7.23"},
		{"cursor_exact_agent_preview_command_prefix", "cursor", "agent v2026.07.23-e383d2b", HookCompatibilityKnown, "cursor-hooks-v1", "2026.7.23"},
		{"cursor_other_agent_build_unknown", "cursor", "cursor-agent 2026.07.23-deadbee", HookCompatibilityUnknown, "", "2026.7.23"},
		{"cursor_later_agent_build_untested", "cursor", "2026.08.31-4057e58", HookCompatibilityKnown, "cursor-hooks-v1", "2026.8.31"},
		{"cursor_desktop_reviewed_range", "cursor", "cursor 3.13.21", HookCompatibilityKnown, "cursor-hooks-v1", "3.13.21"},
		{"cursor_desktop_current", "cursor", "3.19.13", HookCompatibilityKnown, "cursor-hooks-v1", "3.19.13"},
		{"cursor_desktop_before_floor", "cursor", "cursor 2.3.99", HookCompatibilityUnknown, "", "2.3.99"},
		{"cursor_desktop_at_ceiling_untested", "cursor", "cursor 4.0.0", HookCompatibilityKnown, "cursor-hooks-v1", "4.0.0"},
		{"opencode_reviewed_floor", "opencode", "opencode 2.0.0", HookCompatibilityKnown, "opencode-hooks-v2", "2.0.0"},
		{"opencode_v1_refused", "opencode", "opencode 1.18.33", HookCompatibilityUnknown, "", "1.18.33"},
		{"opencode_future_major_refused", "opencode", "opencode 3.0.0", HookCompatibilityUnknown, "", "3.0.0"},
		{"opencode_current_pin", "opencode", "opencode 2.1.4", HookCompatibilityKnown, "opencode-hooks-v2", "2.1.4"},
		{"opencode_next_minor_untested", "opencode", "opencode 2.3.0", HookCompatibilityKnown, "opencode-hooks-v2", "2.3.0"},
		{"opencode_unversioned_requires_override", "opencode", "", HookCompatibilityUnversioned, "opencode-hooks-v2", ""},
		{"antigravity_before_documented_floor", "antigravity", "Antigravity CLI v1.1.7", HookCompatibilityUnknown, "", "1.1.7"},
		{"antigravity_documented_minimum", "antigravity", "Antigravity CLI v1.1.8", HookCompatibilityKnown, "antigravity-hooks-v2", "1.1.8"},
		{"unversioned_uses_default", "cursor", "", HookCompatibilityUnversioned, "cursor-hooks-v1", ""},
		{"openclaw_proxy_not_gated", "openclaw", "", HookCompatibilityNotGated, "", ""},
		{"zeptoclaw_proxy_not_gated", "zeptoclaw", "zeptoclaw 0.5.0", HookCompatibilityNotGated, "", "0.5.0"},
		{"kiro_cataloged_hooks_not_gated", "kiro", "kiro-cli 2.22.0", HookCompatibilityNotGated, "", "2.22.0"},
		{"bad_version_unknown", "codex", "codex nightly", HookCompatibilityUnknown, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveHookContract(tc.connector, tc.version)
			if got.Status != tc.wantStatus {
				t.Fatalf("Status=%q want %q (%+v)", got.Status, tc.wantStatus, got)
			}
			if got.Contract.ContractID != tc.wantID {
				t.Fatalf("ContractID=%q want %q", got.Contract.ContractID, tc.wantID)
			}
			if got.NormalizedVersion != tc.wantNorm {
				t.Fatalf("NormalizedVersion=%q want %q", got.NormalizedVersion, tc.wantNorm)
			}
		})
	}
}

// TestUntestedNewerVersionPolicy pins the connector version policy: a version
// newer than every tested range is compatible with the newest contract, a
// known-broken entry and exact-range (Secure Client) mode refuse it, and an
// agent update to a compatible version is admitted instead of drifting.
// GAP-0151: Hermes versions map to a contract by release or, for a git
// install that prints only its release date, by the date tag of that
// release. A version below the hermes-hooks-v1 floor, a date before its first
// release, or a date between the two contracts has no contract; a date or
// release after the newest one is an untested newer version on the
// standalone profile (exact gating keeps it unknown).
func TestHermesHookContractResolvesReleasesAndReleaseDates(t *testing.T) {
	for _, tc := range []struct {
		version, contract string
		untested          bool
	}{
		{version: "0.18.0"},
		{version: "Hermes Agent v0.18.0 (2026.5.1)"},
		{version: "2026.5.1"},
		{version: "2026.7.7"},
		{version: "2026.8.29"},
		{version: "vunknown"},
		// GAP-0978: a warning on the host, not a refusal (1.0.4 review).
		{version: "0.19.0", contract: "hermes-hooks-v1"},
		{version: "2026.7.20", contract: "hermes-hooks-v1"},
		{version: "2026.8.27", contract: "hermes-hooks-v1"},
		{version: "2026.8.31", contract: "hermes-hooks-v2"},
		{version: "2026.9.7", contract: "hermes-hooks-v2"},
		{version: "2026.9.24", contract: "hermes-hooks-v2"},
		{version: "0.21.5+4977.g12e4d3e", contract: "hermes-hooks-v2"},
		{version: "2026.10.2", contract: "hermes-hooks-v2", untested: true},
		{version: "0.99.0", contract: "hermes-hooks-v2", untested: true},
	} {
		got := resolveHookContractForOSMode("hermes", tc.version, "linux", false)
		if tc.contract == "" {
			if got.Status != HookCompatibilityUnknown || got.Contract.ContractID != "" {
				t.Errorf("%q = %s %q (%s), want no contract", tc.version, got.Status, got.Contract.ContractID, got.Reason)
			}
			continue
		}
		if got.Status != HookCompatibilityKnown || got.Contract.ContractID != tc.contract || got.UntestedVersion != tc.untested {
			t.Errorf("%q = %s %q untested=%t (%s), want %s untested=%t", tc.version, got.Status, got.Contract.ContractID, got.UntestedVersion, got.Reason, tc.contract, tc.untested)
		}
		strict := resolveHookContractForOSMode("hermes", tc.version, "linux", true)
		if tc.untested && (strict.Status != HookCompatibilityUnknown || strict.Contract.ContractID != "") {
			t.Errorf("strict %q = %s %q, want no contract", tc.version, strict.Status, strict.Contract.ContractID)
		}
	}
}

func TestClaudeCodeHookContractDirectoryAddedIsObservationOnly(t *testing.T) {
	tests := []struct {
		version       string
		wantID        string
		wantEvents    int
		wantDirectory bool
	}{
		{"Claude Code 2.1.218", "claudecode-hooks-v1", 28, false},
		{"Claude Code 2.1.219", "claudecode-hooks-v2", 29, true},
		{"Claude Code 2.1.220", "claudecode-hooks-v2", 29, true},
	}
	for _, test := range tests {
		t.Run(test.version, func(t *testing.T) {
			contract := ResolveHookContract("claudecode", test.version).Contract
			if contract.ContractID != test.wantID || len(contract.Events) != test.wantEvents {
				t.Fatalf("contract=%s events=%d, want %s/%d", contract.ContractID, len(contract.Events), test.wantID, test.wantEvents)
			}
			hasDirectory := false
			for _, event := range contract.Events {
				hasDirectory = hasDirectory || event == "DirectoryAdded"
			}
			if hasDirectory != test.wantDirectory {
				t.Fatalf("DirectoryAdded present=%v, want %v", hasDirectory, test.wantDirectory)
			}
			for _, event := range append(append([]string{}, contract.Capabilities.BlockEvents...), contract.Capabilities.AskEvents...) {
				if event == "DirectoryAdded" {
					t.Fatal("DirectoryAdded must not have block or ask authority")
				}
			}
			groups, err := claudeCodeHookGroupsForSetup(SetupOpts{AgentVersion: test.version})
			if err != nil {
				t.Fatalf("version-selected registration groups: %v", err)
			}
			if len(groups) != test.wantEvents {
				t.Fatalf("registration groups=%d, want %d", len(groups), test.wantEvents)
			}
			for _, group := range groups {
				if group.eventType == "DirectoryAdded" && (group.matcher != "" || group.async || group.timeout != 30) {
					t.Fatalf("DirectoryAdded registration=%+v, want matcherless synchronous 30-second hook", group)
				}
			}
		})
	}
}

// Cowork audit P4-4: the claudecode contract that the measured Cowork engines
// resolve to records the Claude Desktop engine as a hook host, the Cowork
// plugin's events and the builds they were measured on.
func TestClaudeCodeContractNotesRecordTheCoworkHost(t *testing.T) {
	for _, engine := range []string{"2.1.309", "2.1.317"} {
		if got := ResolveHookContract("claudecode", engine).Contract.ContractID; got != "claudecode-hooks-v2" {
			t.Fatalf("engine %s resolves to %q, want claudecode-hooks-v2", engine, got)
		}
	}
	contract, ok := hookContractByID("claudecode", "claudecode-hooks-v2")
	if !ok {
		t.Fatal("claudecode-hooks-v2 is not registered")
	}
	note := ""
	for _, candidate := range contract.Notes {
		if strings.Contains(candidate, "Claude Cowork") {
			note = candidate
		}
	}
	for _, want := range append([]string{"Claude Desktop", "4.4212.0", "2.1.309", "4.16336.0", "2.1.317"}, CoworkPluginHookEvents...) {
		if !strings.Contains(note, want) {
			t.Fatalf("claudecode-hooks-v2 Cowork note misses %q: %q", want, note)
		}
	}
	events := map[string]bool{}
	for _, event := range contract.Events {
		events[event] = true
	}
	for _, event := range CoworkPluginHookEvents {
		if !events[event] {
			t.Fatalf("Cowork event %s is not in claudecode-hooks-v2", event)
		}
	}
}

func TestCodexHookContractVersionedEventMatrix(t *testing.T) {
	tests := []struct {
		version string
		wantID  string
		events  []string
	}{
		{
			version: "0.124.0",
			wantID:  "codex-hooks-v1",
			events: []string{
				"SessionStart", "UserPromptSubmit", "PreToolUse",
				"PermissionRequest", "PostToolUse", "Stop",
			},
		},
		{
			version: "0.129.0",
			wantID:  "codex-hooks-v2",
			events: []string{
				"SessionStart", "UserPromptSubmit", "PreToolUse",
				"PermissionRequest", "PostToolUse", "PreCompact",
				"PostCompact", "Stop",
			},
		},
		{
			version: "0.133.0",
			wantID:  "codex-hooks-v3",
			events: []string{
				"SessionStart", "UserPromptSubmit", "PreToolUse",
				"PermissionRequest", "PostToolUse", "SubagentStart",
				"SubagentStop", "PreCompact", "PostCompact", "Stop",
			},
		},
		{
			version: "0.135.0",
			wantID:  "codex-hooks-v3-generic",
			events: []string{
				"SessionStart", "UserPromptSubmit", "PreToolUse",
				"PermissionRequest", "PostToolUse", "SubagentStart",
				"SubagentStop", "PreCompact", "PostCompact", "Stop",
			},
		},
		{
			version: "0.145.0",
			wantID:  "codex-hooks-v4",
			events: []string{
				"SessionStart", "UserPromptSubmit", "PreToolUse",
				"PermissionRequest", "PostToolUse", "SubagentStart",
				"SubagentStop", "PreCompact", "PostCompact", "Stop",
				"SessionEnd",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.version, func(t *testing.T) {
			resolution := ResolveHookContract("codex", test.version)
			if resolution.Status != HookCompatibilityKnown {
				t.Fatalf("status = %q, want %q", resolution.Status, HookCompatibilityKnown)
			}
			if resolution.Contract.ContractID != test.wantID {
				t.Fatalf("contract = %q, want %q", resolution.Contract.ContractID, test.wantID)
			}
			if !reflect.DeepEqual(resolution.Contract.Events, test.events) {
				t.Fatalf("events = %#v, want %#v", resolution.Contract.Events, test.events)
			}
		})
	}
}

func TestCodexHookContractPinsLifecycleControlsToV3AndV4(t *testing.T) {
	for _, version := range []string{"0.133.0", "0.135.0", "0.144.0", "0.145.0"} {
		contract := ResolveHookContract("codex", version).Contract
		for _, event := range []string{"SessionStart", "SubagentStop", "PreCompact", "PostCompact"} {
			if !stringInSlice(contract.Capabilities.BlockEvents, event) {
				t.Errorf("%s %s does not own official %s control: %v",
					version, contract.ContractID, event, contract.Capabilities.BlockEvents)
			}
		}
		if stringInSlice(contract.Capabilities.BlockEvents, "SessionEnd") {
			t.Errorf("%s %s incorrectly treats advisory SessionEnd as control", version, contract.ContractID)
		}
		if contract.Capabilities.CanAskNative || len(contract.Capabilities.AskEvents) != 0 {
			t.Errorf("%s %s fabricated native ask: %+v", version, contract.ContractID, contract.Capabilities)
		}
	}
	for _, version := range []string{"0.124.0", "0.129.0"} {
		contract := ResolveHookContract("codex", version).Contract
		for _, event := range []string{"SessionStart", "SubagentStop", "PreCompact", "PostCompact"} {
			if stringInSlice(contract.Capabilities.BlockEvents, event) {
				t.Errorf("%s %s backfilled uncertified %s control", version, contract.ContractID, event)
			}
		}
	}
}

func TestCodexHookContractToolSurfaceBands(t *testing.T) {
	selective := []ToolSurface{
		ToolSurfaceShell, ToolSurfaceFileWrite, ToolSurfaceFileEdit, ToolSurfaceMCP,
	}
	generic := []ToolSurface{
		ToolSurfaceGeneric, ToolSurfaceShell, ToolSurfaceFileWrite, ToolSurfaceFileEdit, ToolSurfaceMCP,
	}
	for _, tc := range []struct {
		version string
		want    []ToolSurface
	}{
		{version: "0.124.0", want: selective},
		{version: "0.129.0", want: selective},
		{version: "0.133.0", want: selective},
		{version: "0.135.0", want: generic},
		{version: "0.145.0", want: generic},
	} {
		t.Run(tc.version, func(t *testing.T) {
			lifecycle := ResolveHookContract("codex", tc.version).Contract.ToolCallLifecycle
			if !reflect.DeepEqual(lifecycle.CoveredToolSurfaces, tc.want) {
				t.Fatalf("covered surfaces = %v, want %v", lifecycle.CoveredToolSurfaces, tc.want)
			}
			if lifecycle.OutcomeAuthority != ToolOutcomeSurfaceSpecific {
				t.Fatalf("outcome authority = %q, want %q", lifecycle.OutcomeAuthority, ToolOutcomeSurfaceSpecific)
			}
			if !reflect.DeepEqual(lifecycle.PreProposalEvents, []string{"PreToolUse"}) {
				t.Fatalf("pre-proposal events = %v, want only PreToolUse", lifecycle.PreProposalEvents)
			}
			if lifecycle.RouteForEvent("PermissionRequest") != ToolEventRouteStructuredAction ||
				lifecycle.IsPreProposalEvent("PermissionRequest") {
				t.Fatal("PermissionRequest must remain a direct structured-action event without proposal authority")
			}
		})
	}
}

func TestHookContractNeedsActionOverride(t *testing.T) {
	cases := []struct {
		status string
		want   bool
	}{
		{HookCompatibilityKnown, false},
		{HookCompatibilityNotGated, false},
		{HookCompatibilityUnversioned, true},
		{HookCompatibilityUnknown, true},
	}
	for _, tc := range cases {
		t.Run(tc.status, func(t *testing.T) {
			got := HookContractNeedsActionOverride(HookContractResolution{Status: tc.status})
			if got != tc.want {
				t.Fatalf("HookContractNeedsActionOverride(%q)=%v want %v", tc.status, got, tc.want)
			}
		})
	}
}

func TestBestEffortHookContractUsesDefaultUnionWithoutClaimingCompatibility(t *testing.T) {
	resolution := ResolveHookContract("codex", "codex nightly")
	if resolution.Status != HookCompatibilityUnknown {
		t.Fatalf("Status=%q want %q", resolution.Status, HookCompatibilityUnknown)
	}
	fallback := BestEffortHookContract(resolution)
	if fallback.ContractID != "codex-hooks-v4" || !fallback.DefaultForUnversioned {
		t.Fatalf("fallback=%+v, want reviewed Codex default", fallback)
	}

	events := make(map[string]struct{}, len(fallback.Events))
	for _, event := range fallback.Events {
		events[event] = struct{}{}
	}
	for _, contract := range KnownHookContracts("codex") {
		for _, event := range contract.Events {
			if _, ok := events[event]; !ok {
				t.Fatalf("best-effort contract omitted %s from %s", event, contract.ContractID)
			}
		}
	}

	profile := NewCodexConnector().HookProfile(SetupOpts{
		AgentVersion:   "codex nightly",
		HookContractID: fallback.ContractID,
	})
	if profile.CompatibilityStatus != HookCompatibilityUnknown {
		t.Fatalf("fallback profile compatibility=%q, want unknown", profile.CompatibilityStatus)
	}
	if profile.ContractID != fallback.ContractID {
		t.Fatalf("fallback profile contract=%q want %q", profile.ContractID, fallback.ContractID)
	}
}

func TestHermesHookContractV019V020ClassifiesAllValidEventsWithoutInventingBlockSurfaces(t *testing.T) {
	if got := ResolveHookContract("hermes", "0.18.99").Status; got != HookCompatibilityUnknown {
		t.Fatalf("Hermes 0.18 compatibility = %q, want unknown for the v0.19 event contract", got)
	}
	// hermes-hooks-v1 is the pinned OpenShell image's contract; on the host
	// its releases (and 0.21.0) carry the TUI warning (GAP-0978).
	resolution := ResolveSandboxHookContract("hermes", "0.19.0")
	if resolution.Status != HookCompatibilityKnown || resolution.Contract.ContractID != "hermes-hooks-v1" {
		t.Fatalf("sandbox Hermes 0.19 = %+v, want hermes-hooks-v1", resolution)
	}
	contract := resolution.Contract
	for _, version := range []string{"0.19.0", "Hermes Agent v0.20.0 (2026.8.3)", "0.21.0"} {
		if got := ResolveHookContract("hermes", version); got.Status != HookCompatibilityKnown || got.Warning == "" {
			t.Fatalf("host Hermes %s = %+v, want its contract with the TUI warning", version, got)
		}
	}
	if got := ResolveHookContract("hermes", "0.21.1"); got.Status != HookCompatibilityKnown || got.Contract.ContractID != "hermes-hooks-v2" {
		t.Fatalf("Hermes 0.21.1 = %+v, want hermes-hooks-v2", got)
	}
	if got := ResolveHookContract("hermes", "Hermes Agent v0.21.3 (2026.9.14)").Contract.ContractID; got != "hermes-hooks-v2" {
		t.Fatalf("Hermes 0.21.3 contract = %q, want hermes-hooks-v2", got)
	}
	if got := ResolveHookContractStrict("hermes", "Hermes Agent vunknown (2026.9.24)"); got.Status != HookCompatibilityKnown || got.Contract.ContractID != "hermes-hooks-v2" {
		t.Fatalf("Hermes git-install release date = %+v, want pinned hermes-hooks-v2", got)
	}
	for _, raw := range []string{"Hermes Agent vunknown (2026.9.23)", "Hermes Agent vunknown (2026.9.25)", "Other Agent vunknown (2026.9.24)"} {
		if got := ResolveHookContractStrict("hermes", raw); got.Status == HookCompatibilityKnown {
			t.Fatalf("unreviewed Hermes version %q resolved as known: %+v", raw, got)
		}
	}
	if exactAgentVersionMatch("devin", "Hermes Agent vunknown (2026.9.24)", []string{"2026.9.24"}) {
		t.Fatal("a Hermes git release must not satisfy another connector's exact pin")
	}
	// 0.22.x and 0.23.0 to 0.23.5 were source-reviewed at v0.23.5: inside
	// the range. 0.23.6, released after that review, is the first above it.
	for _, raw := range []string{"0.22.0", "0.22.6", "Hermes Agent v0.23.5", "0.23.5+12.gabcdef0"} {
		if got := ResolveHookContractStrict("hermes", raw); got.Status != HookCompatibilityKnown ||
			got.Contract.ContractID != "hermes-hooks-v2" || got.UntestedVersion {
			t.Fatalf("Hermes %q = %+v, want hermes-hooks-v2 inside the reviewed range", raw, got)
		}
	}
	if got := ResolveHookContractStrict("hermes", "0.23.6").Status; got != HookCompatibilityUnknown {
		t.Fatalf("Hermes 0.23.6 strict compatibility = %q, want unknown beyond source-reviewed ceiling", got)
	}
	if got := ResolveHookContract("hermes", "0.23.6"); !got.UntestedVersion || got.Contract.ContractID != "hermes-hooks-v2" {
		t.Fatalf("Hermes 0.23.6 = %+v, want untested newer version on hermes-hooks-v2", got)
	}
	if len(contract.Events) != 23 {
		t.Fatalf("Hermes event count = %d, want 23: %v", len(contract.Events), contract.Events)
	}
	seen := make(map[string]struct{}, len(contract.Events))
	for _, event := range contract.Events {
		if _, exists := seen[event]; exists {
			t.Fatalf("Hermes event %q appears more than once", event)
		}
		seen[event] = struct{}{}
	}
	for _, event := range []string{
		"pre_tool_call", "pre_llm_call", "pre_verify",
		"transform_terminal_output", "pre_gateway_dispatch",
		"pre_approval_request", "api_request_error", "kanban_task_blocked",
	} {
		if _, ok := seen[event]; !ok {
			t.Errorf("Hermes v0.19 contract missing classified event %q", event)
		}
	}
	if got := contract.Capabilities.BlockEvents; !reflect.DeepEqual(got, []string{"pre_tool_call"}) {
		t.Fatalf("Hermes block events = %v, want only pre_tool_call", got)
	}
	if contract.Capabilities.CanAskNative || contract.Capabilities.SupportsFailClosed {
		t.Fatalf("Hermes contract invented ask/fail-closed support: %+v", contract.Capabilities)
	}
}

// TestContentEnvelopeDeclarations pins the one connector whose hook content
// is nested: Hermes puts every hook argument but tool_name, tool_input,
// session_id, cwd and profile under extra (GAP-0898). Every other connector
// is flat, so the decoder never opens a sub-object for it.
func TestContentEnvelopeDeclarations(t *testing.T) {
	for name, contracts := range builtinHookContracts {
		for _, contract := range contracts {
			want := ContentEnvelope{}
			if name == "hermes" {
				want = hermesContentEnvelope()
			}
			if !reflect.DeepEqual(contract.ContentEnvelope.clone(), want) {
				t.Errorf("%s %s ContentEnvelope=%+v want %+v", name, contract.ContractID, contract.ContentEnvelope, want)
			}
		}
	}
	hermes := NewHermesConnector().HookProfile(SetupOpts{APIAddr: "127.0.0.1:18970"})
	if got := hermes.ContentEnvelope.Field("pre_llm_call"); hermes.ContentEnvelope.Key != "extra" || got != "user_message" {
		t.Fatalf("hermes profile envelope=%+v, pre_llm_call field %q", hermes.ContentEnvelope, got)
	}
	if got := hermes.ContentEnvelope.Field("pre_tool_call"); got != "" {
		t.Fatalf("hermes pre_tool_call envelope field=%q want none", got)
	}
	cursor := NewCursorConnector().HookProfile(SetupOpts{APIAddr: "127.0.0.1:18970"})
	if cursor.ContentEnvelope.Key != "" {
		t.Fatalf("cursor profile ContentEnvelope=%+v want zero", cursor.ContentEnvelope)
	}
}

func TestHookContractsManifestMatchesRuntime(t *testing.T) {
	type manifestAgentVersion struct {
		Exact        []string `json:"exact"`
		MinInclusive string   `json:"min_inclusive"`
		MaxExclusive string   `json:"max_exclusive"`
	}
	type manifestAgentVersionOverride struct {
		Exact        *[]string `json:"exact"`
		MinInclusive *string   `json:"min_inclusive"`
		MaxExclusive *string   `json:"max_exclusive"`
	}
	type manifestContractOverride struct {
		AgentVersion          *manifestAgentVersionOverride `json:"agent_version"`
		DefaultForUnversioned *bool                         `json:"default_for_unversioned"`
		HookScriptVersion     *string                       `json:"hook_script_version"`
		Events                *[]string                     `json:"events"`
		AIDSurfaces           *[]string                     `json:"aid_surfaces"`
		NativeOTLP            *bool                         `json:"native_otlp"`
	}
	type manifestContract struct {
		ContractID              string                              `json:"contract_id"`
		AgentVersion            manifestAgentVersion                `json:"agent_version"`
		PlatformOverrides       map[string]manifestContractOverride `json:"platform_overrides"`
		DefaultForUnversioned   bool                                `json:"default_for_unversioned"`
		HookScriptVersion       string                              `json:"hook_script_version"`
		HookConfigPathTemplates []string                            `json:"hook_config_path_templates"`
		ResponseField           string                              `json:"response_field"`
		Events                  []string                            `json:"events"`
		AIDSurfaces             []string                            `json:"aid_surfaces"`
		AIDSurfaceEvents        map[string][]string                 `json:"aid_surface_events"`
		AIDWireVersion          string                              `json:"aid_wire_version"`
		AIDToolCallShapes       []AIDToolCallShape                  `json:"aid_tool_call_shapes"`
		SupportsTraceparent     bool                                `json:"supports_traceparent"`
		NativeOTLP              bool                                `json:"native_otlp"`
		ContentEnvelope         struct {
			Key    string            `json:"key"`
			Fields map[string]string `json:"fields"`
		} `json:"content_envelope"`
		ToolCallLifecycle ToolCallLifecycleContract `json:"tool_call_lifecycle"`
		Notes             []string                  `json:"notes"`
		Capabilities      struct {
			CanBlock           bool     `json:"can_block"`
			CanAskNative       bool     `json:"can_ask_native"`
			AskEvents          []string `json:"ask_events"`
			BlockEvents        []string `json:"block_events"`
			SupportsFailClosed bool     `json:"supports_fail_closed"`
			Scope              string   `json:"scope"`
		} `json:"capabilities"`
	}
	type manifestKnownBroken struct {
		Exact        string `json:"exact"`
		MinInclusive string `json:"min_inclusive"`
		MaxExclusive string `json:"max_exclusive"`
		Reason       string `json:"reason"`
		Issue        string `json:"issue"`
		HostOnly     bool   `json:"host_only"`
		WarnOnly     bool   `json:"warn_only"`
	}
	type manifestConnector struct {
		Kind                string                `json:"kind"`
		CompatibilityGate   string                `json:"compatibility_gate"`
		CLIHookFloor        string                `json:"cli_hook_floor"`
		KnownBrokenVersions []manifestKnownBroken `json:"known_broken_versions"`
		Contracts           []manifestContract    `json:"contracts"`
	}
	type manifest struct {
		SchemaVersion int                          `json:"schema_version"`
		Connectors    map[string]manifestConnector `json:"connectors"`
	}

	path := filepath.Join("..", "..", "..", "cli", "defenseclaw", "inventory", "hook_contracts.json")
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read hook contract manifest: %v", err)
	}
	var gotManifest manifest
	if err := json.Unmarshal(payload, &gotManifest); err != nil {
		t.Fatalf("unmarshal hook contract manifest: %v", err)
	}
	if gotManifest.SchemaVersion != 3 {
		t.Fatalf("hook contract manifest schema_version=%d want 3", gotManifest.SchemaVersion)
	}

	contractForOS := func(contract manifestContract, goos string) manifestContract {
		override, ok := contract.PlatformOverrides[goos]
		if !ok {
			return contract
		}
		if override.AgentVersion != nil {
			if override.AgentVersion.Exact != nil {
				contract.AgentVersion.Exact = append([]string(nil), (*override.AgentVersion.Exact)...)
			}
			if override.AgentVersion.MinInclusive != nil {
				contract.AgentVersion.MinInclusive = *override.AgentVersion.MinInclusive
			}
			if override.AgentVersion.MaxExclusive != nil {
				contract.AgentVersion.MaxExclusive = *override.AgentVersion.MaxExclusive
			}
		}
		if override.DefaultForUnversioned != nil {
			contract.DefaultForUnversioned = *override.DefaultForUnversioned
		}
		if override.HookScriptVersion != nil {
			contract.HookScriptVersion = *override.HookScriptVersion
		}
		if override.Events != nil {
			contract.Events = append([]string(nil), (*override.Events)...)
		}
		if override.AIDSurfaces != nil {
			contract.AIDSurfaces = append([]string(nil), (*override.AIDSurfaces)...)
		}
		if override.NativeOTLP != nil {
			contract.NativeOTLP = *override.NativeOTLP
		}
		return contract
	}
	for name, spec := range gotManifest.Connectors {
		var wantBroken []manifestKnownBroken
		for _, entry := range knownBrokenAgentVersions[name] {
			wantBroken = append(wantBroken, manifestKnownBroken{entry.Exact, entry.Min, entry.Max, entry.Reason, entry.Issue, entry.HostOnly, entry.WarnOnly})
		}
		if len(spec.KnownBrokenVersions) != 0 || len(wantBroken) != 0 {
			if !reflect.DeepEqual(spec.KnownBrokenVersions, wantBroken) {
				t.Fatalf("%s known_broken_versions=%+v want %+v", name, spec.KnownBrokenVersions, wantBroken)
			}
		}
		for _, entry := range spec.KnownBrokenVersions {
			if entry.Reason == "" || entry.Issue == "" || (entry.Exact == "" && entry.MinInclusive == "" && entry.MaxExclusive == "") {
				t.Fatalf("%s known-broken entry needs a version, reason and issue: %+v", name, entry)
			}
		}
		for _, contract := range spec.Contracts {
			for platformName := range contract.PlatformOverrides {
				if platformName != "darwin" && platformName != "linux" && platformName != "windows" {
					t.Fatalf("%s/%s has unknown platform override %q", name, contract.ContractID, platformName)
				}
			}
		}
	}

	// Python setup and doctor refuse a kiro-cli below this floor; the managed
	// profiles refuse it with KiroCLIHookFloor.
	if got := gotManifest.Connectors["kiro"].CLIHookFloor; got != KiroCLIHookFloor {
		t.Fatalf("kiro cli_hook_floor=%q want %q", got, KiroCLIHookFloor)
	}
	for _, ungated := range []string{"openclaw", "zeptoclaw", "kiro"} {
		spec, ok := gotManifest.Connectors[ungated]
		if !ok {
			t.Fatalf("manifest missing not-gated connector %s", ungated)
		}
		if spec.CompatibilityGate != "not-gated" {
			t.Fatalf("%s compatibility_gate=%q want not-gated", ungated, spec.CompatibilityGate)
		}
		if len(spec.Contracts) != 0 {
			t.Fatalf("%s should not publish hook contracts in manifest", ungated)
		}
		resolution := ResolveHookContract(ungated, "")
		if resolution.Status != HookCompatibilityNotGated {
			t.Fatalf("%s runtime status=%q want %q", ungated, resolution.Status, HookCompatibilityNotGated)
		}
		if resolution.Contract.ContractID != "" {
			t.Fatalf("%s should not resolve a runtime hook contract", ungated)
		}
	}

	type runtimeCase struct {
		goos      string
		name      string
		contracts []HookContract
	}
	runtimeCases := []runtimeCase{}
	for _, goos := range []string{"darwin", "linux", "windows"} {
		for name := range builtinHookContracts {
			runtimeCases = append(runtimeCases, runtimeCase{
				goos:      goos,
				name:      name,
				contracts: hookContractsForOS(name, goos),
			})
		}
	}
	for _, runtimeCase := range runtimeCases {
		name := runtimeCase.name
		runtimeContracts := runtimeCase.contracts
		spec, ok := gotManifest.Connectors[name]
		if !ok {
			t.Fatalf("manifest missing hook connector %s", name)
		}
		if spec.Kind != "hook" || spec.CompatibilityGate != "hook-contract" {
			t.Fatalf("%s manifest kind/gate drifted: %+v", name, spec)
		}
		if len(spec.Contracts) != len(runtimeContracts) {
			t.Fatalf("%s manifest contract count=%d want %d", name, len(spec.Contracts), len(runtimeContracts))
		}
		byID := make(map[string]manifestContract, len(spec.Contracts))
		for _, contract := range spec.Contracts {
			byID[contract.ContractID] = contract
		}
		for _, runtime := range runtimeContracts {
			manifestContract, ok := byID[runtime.ContractID]
			if !ok {
				t.Fatalf("%s manifest missing contract %s", name, runtime.ContractID)
			}
			manifestContract = contractForOS(manifestContract, runtimeCase.goos)
			if manifestContract.AgentVersion.MinInclusive != runtime.MinAgentVersion {
				t.Fatalf("%s min version=%q want %q", runtime.ContractID, manifestContract.AgentVersion.MinInclusive, runtime.MinAgentVersion)
			}
			if manifestContract.AgentVersion.MaxExclusive != runtime.MaxAgentVersion {
				t.Fatalf("%s max version=%q want %q", runtime.ContractID, manifestContract.AgentVersion.MaxExclusive, runtime.MaxAgentVersion)
			}
			if !sameStrings(manifestContract.AgentVersion.Exact, runtime.ExactAgentVersions) {
				t.Fatalf("%s exact versions=%v want %v", runtime.ContractID, manifestContract.AgentVersion.Exact, runtime.ExactAgentVersions)
			}
			if manifestContract.DefaultForUnversioned != runtime.DefaultForUnversioned {
				t.Fatalf("%s default_for_unversioned=%v want %v", runtime.ContractID, manifestContract.DefaultForUnversioned, runtime.DefaultForUnversioned)
			}
			if manifestContract.HookScriptVersion != runtime.HookScriptVersion {
				t.Fatalf("%s hook script version=%q want %q", runtime.ContractID, manifestContract.HookScriptVersion, runtime.HookScriptVersion)
			}
			if !sameStrings(manifestContract.HookConfigPathTemplates, runtime.HookConfigPathTemplates) {
				t.Fatalf("%s hook config path templates=%v want %v", runtime.ContractID, manifestContract.HookConfigPathTemplates, runtime.HookConfigPathTemplates)
			}
			if manifestContract.ResponseField != runtime.ResponseFieldName {
				t.Fatalf("%s response field=%q want %q", runtime.ContractID, manifestContract.ResponseField, runtime.ResponseFieldName)
			}
			if !sameStrings(manifestContract.Events, runtime.Events) {
				t.Fatalf("%s events=%v want %v", runtime.ContractID, manifestContract.Events, runtime.Events)
			}
			if !sameStrings(manifestContract.AIDSurfaces, runtime.AIDSurfaces) {
				t.Fatalf("%s aid_surfaces=%v want %v", runtime.ContractID, manifestContract.AIDSurfaces, runtime.AIDSurfaces)
			}
			if !reflect.DeepEqual(manifestContract.AIDSurfaceEvents, runtime.AIDSurfaceEvents) {
				t.Fatalf("%s aid_surface_events=%v want %v", runtime.ContractID, manifestContract.AIDSurfaceEvents, runtime.AIDSurfaceEvents)
			}
			if manifestContract.AIDWireVersion != runtime.AIDWireVersion {
				t.Fatalf("%s aid_wire_version=%q want %q", runtime.ContractID, manifestContract.AIDWireVersion, runtime.AIDWireVersion)
			}
			if !reflect.DeepEqual(manifestContract.AIDToolCallShapes, runtime.AIDToolCallShapes) {
				t.Fatalf("%s aid_tool_call_shapes=%+v want %+v", runtime.ContractID, manifestContract.AIDToolCallShapes, runtime.AIDToolCallShapes)
			}
			if manifestContract.SupportsTraceparent != runtime.SupportsTraceparent {
				t.Fatalf("%s traceparent=%v want %v", runtime.ContractID, manifestContract.SupportsTraceparent, runtime.SupportsTraceparent)
			}
			if manifestContract.NativeOTLP != runtime.NativeOTLP {
				t.Fatalf("%s native_otlp=%v want %v", runtime.ContractID, manifestContract.NativeOTLP, runtime.NativeOTLP)
			}
			if got := (ContentEnvelope{Key: manifestContract.ContentEnvelope.Key, Fields: manifestContract.ContentEnvelope.Fields}); !reflect.DeepEqual(got.clone(), runtime.ContentEnvelope.clone()) {
				t.Fatalf("%s content_envelope=%+v want %+v", runtime.ContractID, got, runtime.ContentEnvelope)
			}
			if !reflect.DeepEqual(manifestContract.ToolCallLifecycle, runtime.ToolCallLifecycle) {
				t.Fatalf("%s tool_call_lifecycle manifest/runtime drift:\nmanifest=%+v\nruntime=%+v", runtime.ContractID, manifestContract.ToolCallLifecycle, runtime.ToolCallLifecycle)
			}
			if manifestContract.Capabilities.CanBlock != runtime.Capabilities.CanBlock {
				t.Fatalf("%s can_block=%v want %v", runtime.ContractID, manifestContract.Capabilities.CanBlock, runtime.Capabilities.CanBlock)
			}
			if manifestContract.Capabilities.CanAskNative != runtime.Capabilities.CanAskNative {
				t.Fatalf("%s can_ask_native=%v want %v", runtime.ContractID, manifestContract.Capabilities.CanAskNative, runtime.Capabilities.CanAskNative)
			}
			if !sameStrings(manifestContract.Capabilities.AskEvents, runtime.Capabilities.AskEvents) {
				t.Fatalf("%s ask_events=%v want %v", runtime.ContractID, manifestContract.Capabilities.AskEvents, runtime.Capabilities.AskEvents)
			}
			if !sameStrings(manifestContract.Capabilities.BlockEvents, runtime.Capabilities.BlockEvents) {
				t.Fatalf("%s block_events=%v want %v", runtime.ContractID, manifestContract.Capabilities.BlockEvents, runtime.Capabilities.BlockEvents)
			}
			if manifestContract.Capabilities.SupportsFailClosed != runtime.Capabilities.SupportsFailClosed {
				t.Fatalf("%s supports_fail_closed=%v want %v", runtime.ContractID, manifestContract.Capabilities.SupportsFailClosed, runtime.Capabilities.SupportsFailClosed)
			}
			if manifestContract.Capabilities.Scope != runtime.Capabilities.Scope {
				t.Fatalf("%s scope=%q want %q", runtime.ContractID, manifestContract.Capabilities.Scope, runtime.Capabilities.Scope)
			}
			if !reflect.DeepEqual(manifestContract.Notes, runtime.Notes) {
				t.Fatalf("%s notes manifest/runtime drift:\nmanifest=%q\nruntime=%q", runtime.ContractID, manifestContract.Notes, runtime.Notes)
			}
		}
	}
}

func TestUnversionedResolutionUsesDefaultMarker(t *testing.T) {
	const connectorName = "testdefault"
	previous, hadPrevious := builtinHookContracts[connectorName]
	t.Cleanup(func() {
		if hadPrevious {
			builtinHookContracts[connectorName] = previous
		} else {
			delete(builtinHookContracts, connectorName)
		}
	})
	builtinHookContracts[connectorName] = []HookContract{
		{
			Connector:         connectorName,
			ContractID:        "test-hooks-v1",
			MinAgentVersion:   "1.0.0",
			HookScriptVersion: "v1",
		},
		{
			Connector:             connectorName,
			ContractID:            "test-hooks-v2",
			MinAgentVersion:       "2.0.0",
			DefaultForUnversioned: true,
			HookScriptVersion:     "v2",
		},
	}

	got := ResolveHookContract(connectorName, "")
	if got.Status != HookCompatibilityUnversioned {
		t.Fatalf("Status=%q want %q", got.Status, HookCompatibilityUnversioned)
	}
	if got.Contract.ContractID != "test-hooks-v2" {
		t.Fatalf("ContractID=%q want test-hooks-v2", got.Contract.ContractID)
	}
}

func sameStrings(a, b []string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

func stringInSlice(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestApplyHookContractPinsProfileCapabilities(t *testing.T) {
	profile := NewClaudeCodeConnector().HookProfile(SetupOpts{
		APIAddr:      "127.0.0.1:18970",
		AgentVersion: "Claude Code v2.1.154",
	})
	if profile.ContractID != "claudecode-hooks-v1" {
		t.Fatalf("ContractID=%q", profile.ContractID)
	}
	if profile.CompatibilityStatus != HookCompatibilityKnown {
		t.Fatalf("CompatibilityStatus=%q", profile.CompatibilityStatus)
	}
	if !profile.Capabilities.CanAskNative || len(profile.Capabilities.AskEvents) != 1 || profile.Capabilities.AskEvents[0] != "PreToolUse" {
		t.Fatalf("Claude Code ask capabilities drifted: %+v", profile.Capabilities)
	}
	if !HookProfileAIDSurfaceEnabled(profile, "tool_call") {
		t.Fatalf("AID tool_call surface not enabled: %+v", profile.AIDSurfaces)
	}
	if profile.ToolCallLifecycle.Version != ToolCallLifecycleContractVersion || !profile.ToolCallLifecycle.SupportsExactInvocationJoin() {
		t.Fatalf("Claude Code lifecycle contract was not resolved: %+v", profile.ToolCallLifecycle)
	}
	profile.ToolCallLifecycle.PreProposalEvents[0] = "mutated"
	resolved := ResolveHookContract("claudecode", "2.1.154")
	if resolved.Contract.ToolCallLifecycle.PreProposalEvents[0] != "PreToolUse" {
		t.Fatal("resolved HookProfile aliases the built-in lifecycle contract")
	}
}

func TestToolCallLifecycleRuntimeHelpers(t *testing.T) {
	claude := ResolveHookContract("claudecode", "2.1.154").Contract.ToolCallLifecycle
	if got := claude.RouteForEvent("PreToolUse"); got != ToolEventRouteStructuredAction {
		t.Fatalf("Claude PreToolUse route=%q", got)
	}
	if got := claude.RouteForEvent("PostToolUseFailure"); got != ToolEventRouteResultContent {
		t.Fatalf("Claude PostToolUseFailure route=%q", got)
	}
	if got := claude.RouteForEvent("ConfigChange"); got != ToolEventRouteUnknown {
		t.Fatalf("Claude ConfigChange route=%q want unknown", got)
	}
	if got := claude.RouteForEvent("UserPromptSubmit"); got != ToolEventRouteUnknown {
		t.Fatalf("Claude prompt route=%q want unknown", got)
	}
	if claude.IsStateTransitionEvent("ConfigChange") || claude.IsPreProposalEvent("ConfigChange") {
		t.Fatal("Claude ConfigChange must not claim tool or typed-state authority")
	}
	if claude.IsAuthoritativeTerminalEvent("SubagentStop") {
		t.Fatal("session-scoped pending state treated child stop as session terminal")
	}
	if !claude.IsPreProposalEvent("PreToolUse") || !claude.ExactInvocationJoinEligible("PostToolUse") {
		t.Fatal("Claude exact proposal/result lifecycle is not join eligible")
	}
	if claude.IsPreProposalEvent("PermissionRequest") ||
		claude.RouteForEvent("PermissionRequest") != ToolEventRouteStructuredAction {
		t.Fatal("Claude PermissionRequest must remain direct-only without proposal authority")
	}
	if got := claude.ClassifyTerminalOutcome("claudecode", "PermissionDenied", nil); got != ToolLifecycleOutcomeDenied {
		t.Fatalf("Claude denial outcome=%q", got)
	}
	copilot := ResolveHookContract("copilot", "1.0.18").Contract.ToolCallLifecycle
	if copilot.IsAuthoritativeTerminalEvent("subagentStop") {
		t.Fatal("Copilot subagent stop must not clear session-wide pending state")
	}

	cases := []struct {
		name      string
		connector string
		version   string
		event     string
		payload   map[string]interface{}
		want      ToolLifecycleOutcome
	}{
		{
			name:      "hermes_success_status",
			connector: "hermes", event: "post_tool_call",
			payload: map[string]interface{}{"extra": map[string]interface{}{"status": "ok"}},
			want:    ToolLifecycleOutcomeSuccess,
		},
		{
			name:      "hermes_blocked_status",
			connector: "hermes", event: "post_tool_call",
			payload: map[string]interface{}{"extra": map[string]interface{}{"status": "blocked"}},
			want:    ToolLifecycleOutcomeDenied,
		},
		{
			name:      "antigravity_requires_step",
			connector: "antigravity", event: "PostToolUse",
			payload: map[string]interface{}{},
			want:    ToolLifecycleOutcomeUnknown,
		},
		{
			name:      "codex_shell_scalar_response_is_unknown",
			connector: "codex", version: "0.135.0", event: "PostToolUse",
			payload: map[string]interface{}{
				"tool_name":     "shell",
				"tool_input":    map[string]interface{}{"command": "exit 7"},
				"tool_response": "Chunk ID: 5d7f2a\nProcess exited with code 7\nFinal output:\n",
			},
			want: ToolLifecycleOutcomeUnknown,
		},
		{
			name:      "codex_generic_status_object_is_unknown",
			connector: "codex", version: "0.135.0", event: "PostToolUse",
			payload: map[string]interface{}{
				"tool_name":     "custom_function",
				"tool_input":    map[string]interface{}{"value": "test"},
				"tool_response": map[string]interface{}{"status": "completed", "success": true},
			},
			want: ToolLifecycleOutcomeUnknown,
		},
		{
			name:      "codex_apply_patch_scalar_response_is_success",
			connector: "codex", version: "0.135.0", event: "PostToolUse",
			payload: map[string]interface{}{
				"tool_name": "apply_patch",
				"tool_input": map[string]interface{}{
					"command": "*** Begin Patch\n*** Add File: hello.txt\n+hello\n*** End Patch",
				},
				"tool_response": "Success. Updated files.",
			},
			want: ToolLifecycleOutcomeSuccess,
		},
		{
			name:      "codex_mcp_call_tool_result_without_error_is_success",
			connector: "codex", version: "0.135.0", event: "PostToolUse",
			payload: map[string]interface{}{
				"tool_name":  "mcp__github__get_issue",
				"tool_input": map[string]interface{}{"owner": "example", "repo": "project", "issue_number": float64(1)},
				"tool_response": map[string]interface{}{
					"content": []interface{}{map[string]interface{}{"type": "text", "text": "issue"}},
				},
			},
			want: ToolLifecycleOutcomeSuccess,
		},
		{
			name:      "codex_mcp_call_tool_result_error_is_failure",
			connector: "codex", version: "0.135.0", event: "PostToolUse",
			payload: map[string]interface{}{
				"tool_name":  "mcp__github__get_issue",
				"tool_input": map[string]interface{}{"owner": "example", "repo": "project", "issue_number": float64(1)},
				"tool_response": map[string]interface{}{
					"content": []interface{}{map[string]interface{}{"type": "text", "text": "not found"}},
					"isError": true,
				},
			},
			want: ToolLifecycleOutcomeFailure,
		},
		{
			name:      "codex_mcp_call_tool_result_false_error_is_success",
			connector: "codex", version: "0.135.0", event: "PostToolUse",
			payload: map[string]interface{}{
				"tool_name":  "mcp__github__get_issue",
				"tool_input": map[string]interface{}{},
				"tool_response": map[string]interface{}{
					"content": []interface{}{},
					"isError": false,
				},
			},
			want: ToolLifecycleOutcomeSuccess,
		},
		{
			name:      "codex_mcp_response_without_input_is_unknown",
			connector: "codex", version: "0.135.0", event: "PostToolUse",
			payload: map[string]interface{}{
				"tool_name": "mcp__github__get_issue",
				"tool_response": map[string]interface{}{
					"content": []interface{}{},
				},
			},
			want: ToolLifecycleOutcomeUnknown,
		},
		{
			name:      "codex_mcp_response_without_content_is_unknown",
			connector: "codex", version: "0.135.0", event: "PostToolUse",
			payload: map[string]interface{}{
				"tool_name":     "mcp__github__get_issue",
				"tool_input":    map[string]interface{}{"owner": "example", "repo": "project", "issue_number": float64(1)},
				"tool_response": map[string]interface{}{"isError": false},
			},
			want: ToolLifecycleOutcomeUnknown,
		},
		{
			name:      "opencode_missing_result",
			connector: "opencode", event: "tool.execute.after",
			payload: map[string]interface{}{},
			want:    ToolLifecycleOutcomeUnknown,
		},
		{
			name:      "opencode_empty_result_object",
			connector: "opencode", event: "tool.execute.after",
			payload: map[string]interface{}{"tool_response": map[string]interface{}{}},
			want:    ToolLifecycleOutcomeUnknown,
		},
		{
			name:      "opencode_result_requires_native_completion_status",
			connector: "opencode", event: "tool.execute.after",
			payload: map[string]interface{}{
				"tool_response": map[string]interface{}{"output": map[string]interface{}{}},
			},
			want: ToolLifecycleOutcomeUnknown,
		},
		{
			name:      "opencode_empty_string_result_is_success",
			connector: "opencode", event: "tool.execute.after",
			payload: map[string]interface{}{
				"tool_response": map[string]interface{}{"opencode_v2_status": "completed", "output": ""},
			},
			want: ToolLifecycleOutcomeSuccess,
		},
		{
			name:      "opencode_shell_zero_exit_is_success",
			connector: "opencode", event: "tool.execute.after",
			payload: map[string]interface{}{
				"tool_name": "shell",
				"tool_response": map[string]interface{}{
					"opencode_v2_status": "completed", "output": map[string]interface{}{"output": "", "exit": float64(0)},
				},
			},
			want: ToolLifecycleOutcomeSuccess,
		},
		{
			name:      "opencode_shell_nonzero_exit_is_failure",
			connector: "opencode", event: "tool.execute.after",
			payload: map[string]interface{}{
				"tool_name": "shell",
				"tool_response": map[string]interface{}{
					"opencode_v2_status": "completed", "output": map[string]interface{}{"output": "failed", "exit": float64(7)},
				},
			},
			want: ToolLifecycleOutcomeFailure,
		},
		{
			name:      "opencode_shell_null_exit_is_unknown",
			connector: "opencode", event: "tool.execute.after",
			payload: map[string]interface{}{
				"tool_name": "shell",
				"tool_response": map[string]interface{}{
					"opencode_v2_status": "completed", "output": map[string]interface{}{"output": "unfinished", "exit": nil},
				},
			},
			want: ToolLifecycleOutcomeUnknown,
		},
		{
			name:      "opencode_shell_missing_exit_is_unknown",
			connector: "opencode", event: "tool.execute.after",
			payload: map[string]interface{}{
				"tool_name": "shell",
				"tool_response": map[string]interface{}{
					"opencode_v2_status": "completed", "output": map[string]interface{}{"output": ""},
				},
			},
			want: ToolLifecycleOutcomeUnknown,
		},
		{
			name:      "amp_done_is_success",
			connector: "amp", event: "tool.result",
			payload: map[string]interface{}{
				"status": "done",
			},
			want: ToolLifecycleOutcomeSuccess,
		},
		{
			name:      "amp_error_is_failure",
			connector: "amp", event: "tool.result",
			payload: map[string]interface{}{
				"status": "error", "error": "command failed",
			},
			want: ToolLifecycleOutcomeFailure,
		},
		{
			name:      "amp_cancelled_is_cancelled",
			connector: "amp", event: "tool.result",
			payload: map[string]interface{}{
				"status": "cancelled",
			},
			want: ToolLifecycleOutcomeCancelled,
		},
		{
			name:      "amp_done_with_error_is_unknown",
			connector: "amp", event: "tool.result",
			payload: map[string]interface{}{
				"status": "done", "error": "contradictory",
			},
			want: ToolLifecycleOutcomeUnknown,
		},
		{
			name:      "amp_missing_status_is_unknown",
			connector: "amp", event: "tool.result",
			payload: map[string]interface{}{},
			want:    ToolLifecycleOutcomeUnknown,
		},
		{
			name:      "amp_uppercase_status_is_unknown",
			connector: "amp", event: "tool.result",
			payload: map[string]interface{}{"status": "DONE"},
			want:    ToolLifecycleOutcomeUnknown,
		},
		{
			name:      "amp_padded_status_is_unknown",
			connector: "amp", event: "tool.result",
			payload: map[string]interface{}{"status": " done "},
			want:    ToolLifecycleOutcomeUnknown,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			contract := ResolveHookContract(tc.connector, tc.version).Contract.ToolCallLifecycle
			if got := contract.ClassifyTerminalOutcome(tc.connector, tc.event, tc.payload); got != tc.want {
				t.Fatalf("outcome=%q want %q", got, tc.want)
			}
		})
	}

	for _, connectorName := range []string{"copilot"} {
		contract := ResolveHookContract(connectorName, "").Contract.ToolCallLifecycle
		if contract.SupportsExactInvocationJoin() {
			t.Fatalf("%s must not claim exact invocation joins", connectorName)
		}
	}
	antigravity := ResolveHookContract("antigravity", "1.1.9").Contract
	antigravity.ToolCallLifecycle.StatefulEnforcementLevel = StatefulToolPairedOutcomes
	if err := ValidateToolCallLifecycleContract(antigravity.ToolCallLifecycle, antigravity.Events); err == nil {
		t.Fatal("paired sequence must not be promoted to exact paired-outcome enforcement")
	}
	amp := ResolveHookContract("amp", "0.0.1785334225").Contract.ToolCallLifecycle
	if !amp.SupportsExactInvocationJoin() || !amp.IsPreProposalEvent("tool.call") ||
		!amp.ExactInvocationJoinEligible("tool.result") ||
		!amp.IsAuthoritativePendingDiscardEvent("agent.end") {
		t.Fatal("Amp exact proposal/result lifecycle is incomplete")
	}
}

func TestToolCallLifecycleTerminalResetEventsAreSessionScoped(t *testing.T) {
	for _, tc := range []struct {
		connector      string
		version        string
		event          string
		terminal       bool
		discardPending bool
	}{
		{connector: "codex", version: "0.146.0", event: "Stop", discardPending: true},
		{connector: "codex", version: "0.146.0", event: "SessionEnd", terminal: true},
		{connector: "claudecode", version: "2.1.154", event: "Stop", discardPending: true},
		{connector: "claudecode", version: "2.1.154", event: "StopFailure", discardPending: true},
		{connector: "claudecode", version: "2.1.154", event: "SessionEnd", terminal: true},
		{connector: "hermes", event: "subagent_stop"},
		{connector: "hermes", event: "on_session_end", discardPending: true},
		{connector: "hermes", version: "0.21.5", event: "on_session_end", discardPending: true},
		{connector: "hermes", version: "0.21.5", event: "on_session_finalize", terminal: true},
		{connector: "hermes", event: "on_session_finalize", terminal: true},
		{connector: "hermes", event: "on_session_reset", terminal: true},
		{connector: "cursor", event: "stop", discardPending: true},
		{connector: "cursor", event: "sessionEnd", terminal: true},
		{connector: "devin", version: "3000.4.25", event: "Stop", discardPending: true},
		{connector: "devin", version: "3000.4.25", event: "SessionEnd", terminal: true},
		{connector: "copilot", event: "agentStop", discardPending: true},
		{connector: "copilot", event: "sessionEnd", terminal: true},
		{connector: "antigravity", version: "1.1.9", event: "Stop", discardPending: true},
		{connector: "opencode", event: "session.idle", discardPending: true},
		{connector: "opencode", event: "session.deleted", terminal: true},
		{connector: "amp", event: "session.start"},
		{connector: "amp", event: "agent.end", discardPending: true},
	} {
		t.Run(tc.connector+"/"+tc.event, func(t *testing.T) {
			contract := ResolveHookContract(tc.connector, tc.version).Contract
			if !containsExact(contract.Events, tc.event) {
				t.Fatalf("reviewed event %q is not declared by %s", tc.event, contract.ContractID)
			}
			if got := contract.ToolCallLifecycle.IsAuthoritativeTerminalEvent(tc.event); got != tc.terminal {
				t.Fatalf("terminal=%t want %t", got, tc.terminal)
			}
			if got := contract.ToolCallLifecycle.IsAuthoritativePendingDiscardEvent(tc.event); got != tc.discardPending {
				t.Fatalf("pending discard=%t want %t", got, tc.discardPending)
			}
		})
	}

	for _, version := range []string{"0.124.0", "0.129.0", "0.133.0", "0.135.0", "0.144.0"} {
		contract := ResolveHookContract("codex", version).Contract
		if got := contract.ToolCallLifecycle.AuthoritativeTerminalEvents; len(got) != 0 {
			t.Fatalf("Codex %s terminal reset events=%v before SessionEnd support", version, got)
		}
	}
}

func TestToolCallLifecycleStateTransitionRouteIsReservedAndEmpty(t *testing.T) {
	for connectorName, contracts := range builtinHookContracts {
		for _, contract := range contracts {
			transitions := contract.ToolCallLifecycle.Routing.StateTransitionEvents
			if len(transitions) != 0 {
				t.Fatalf("unsupported state-transition route for %s/%s: %v", connectorName, contract.ContractID, transitions)
			}
		}
	}

	synthetic := ResolveHookContract("claudecode", "2.1.154").Contract
	synthetic.ToolCallLifecycle.Routing.StateTransitionEvents = []string{"ConfigChange"}
	if got := synthetic.ToolCallLifecycle.RouteForEvent("ConfigChange"); got != ToolEventRouteStateTransition {
		t.Fatalf("reserved state-transition route=%q", got)
	}
	if !synthetic.ToolCallLifecycle.IsStateTransitionEvent("ConfigChange") || synthetic.ToolCallLifecycle.IsPreProposalEvent("ConfigChange") {
		t.Fatal("reserved state transition was treated as a tool proposal")
	}
	if err := ValidateToolCallLifecycleContract(synthetic.ToolCallLifecycle, synthetic.Events); err != nil {
		t.Fatalf("valid reserved state-transition route rejected: %v", err)
	}

	cloned := cloneToolCallLifecycleContract(synthetic.ToolCallLifecycle)
	cloned.Routing.StateTransitionEvents[0] = "mutated"
	if synthetic.ToolCallLifecycle.Routing.StateTransitionEvents[0] != "ConfigChange" {
		t.Fatal("state-transition route aliases its clone")
	}

	synthetic.ToolCallLifecycle.Routing.StructuredActionEvents = append(
		synthetic.ToolCallLifecycle.Routing.StructuredActionEvents,
		"ConfigChange",
	)
	if err := ValidateToolCallLifecycleContract(synthetic.ToolCallLifecycle, synthetic.Events); err == nil {
		t.Fatal("state-transition event shared with a tool route must be rejected")
	}
}

func TestApplyHookContractUsesPinnedContractForUnknownVersion(t *testing.T) {
	profile := NewCodexConnector().HookProfile(SetupOpts{
		APIAddr:        "127.0.0.1:18970",
		AgentVersion:   "codex nightly",
		HookContractID: "codex-hooks-v1",
	})
	if profile.ContractID != "codex-hooks-v1" {
		t.Fatalf("ContractID=%q", profile.ContractID)
	}
	if profile.CompatibilityStatus != HookCompatibilityUnknown {
		t.Fatalf("CompatibilityStatus=%q", profile.CompatibilityStatus)
	}
	if profile.ResponseFieldName != "codex_output" {
		t.Fatalf("ResponseFieldName=%q", profile.ResponseFieldName)
	}
	if !profile.Capabilities.CanBlock || len(profile.SupportedEvents) == 0 {
		t.Fatalf("pinned contract did not populate capabilities/events: %+v", profile)
	}
	if profile.ExperimentalToolLifecycleEligible() {
		t.Fatal("known version mismatch retained experimental lifecycle authority")
	}
	unversioned := NewCodexConnector().HookProfile(SetupOpts{
		APIAddr: "127.0.0.1:18970",
	})
	if !unversioned.ExperimentalToolLifecycleEligible() {
		t.Fatal("reviewed unversioned default lost experimental lifecycle authority")
	}
}

func TestHookContractLockSaveLoadAndDrift(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	conn := NewHermesConnector()
	opts := SetupOpts{
		DataDir:      dir,
		APIAddr:      "127.0.0.1:18970",
		AgentVersion: "Hermes Agent v0.21.5 (2026.9.24)",
	}
	opts = prepareHermesSetupAdmissionFixture(t, opts)
	if err := WriteHookScriptsForConnectorObjectWithOpts(filepath.Join(dir, "hooks"), opts, conn); err != nil {
		t.Fatalf("write hooks: %v", err)
	}
	entry := NewHookContractLockEntry(opts, conn, "test-build")
	if entry.ContractID != "hermes-hooks-v2" {
		t.Fatalf("ContractID=%q", entry.ContractID)
	}
	if len(entry.HookScriptDigests) == 0 {
		t.Fatalf("expected hook script digests")
	}
	if err := SaveHookContractLockEntry(dir, entry); err != nil {
		t.Fatalf("save lock: %v", err)
	}
	loaded := LoadHookContractLockEntry(dir, "hermes")
	if loaded.ContractID != entry.ContractID {
		t.Fatalf("loaded ContractID=%q want %q", loaded.ContractID, entry.ContractID)
	}
	changed := loaded
	changed.ContractID = "hermes-hooks-v0-other"
	if !HookContractLockDrifted(loaded, changed) {
		t.Fatalf("contract change should be drift")
	}
}

func TestWindowsHermesLockSealsManagedExecutableVersionEvidence(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("protected Hermes executable evidence is native-Windows-only")
	}
	dir := testenv.PrivateTempDir(t)
	opts := prepareHermesSetupAdmissionFixture(t, SetupOpts{DataDir: dir})
	executable := opts.AgentExecutable
	entry := NewHookContractLockEntry(opts, NewHermesConnector(), "test-build")
	if !validSetupSelectedAgentExecutableEvidence(entry, "hermes") ||
		entry.AgentExecutableSource != "setup-selected" ||
		entry.NormalizedAgentVersion != "0.21.5" {
		t.Fatalf("Hermes protected lock evidence = %+v", entry)
	}
	if err := SaveFreshHookContractLockEntry(dir, entry); err != nil {
		t.Fatal(err)
	}
	if got := LoadCachedAgentVersion(dir, "hermes"); got != opts.AgentVersion {
		t.Fatalf("locked Hermes version = %q, want %q", got, opts.AgentVersion)
	}
	if got := LoadCachedAgentExecutable(dir, "hermes"); !strings.EqualFold(got, executable) {
		t.Fatalf("locked Hermes executable = %q, want %q", got, executable)
	}
}

func TestSaveFreshHookContractLockEntryRefreshesIdempotentEvidence(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	entry := HookContractLockEntry{Connector: "codex", ContractID: "codex-hooks-v1"}
	if err := SaveHookContractLockEntry(dir, entry); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, hookContractLockFile)
	old := time.Unix(1, 0)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if err := SaveHookContractLockEntry(dir, entry); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(old) {
		t.Fatal("ordinary idempotent save unexpectedly rewrote the contract lock")
	}
	if err := SaveFreshHookContractLockEntry(dir, entry); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.ModTime().Equal(old) {
		t.Fatal("fresh boot save did not rewrite unchanged contract evidence")
	}
}

func TestManagedHookContractLockRecoveryReproducesProtectedBytes(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	if err := ReconcileManagedNativeHookRuntime(
		dir,
		"127.0.0.1:18970",
		"codex",
		"scoped-test-token",
		"closed",
	); err != nil {
		t.Fatal(err)
	}
	const lockUpdatedAt = "2026-08-16T12:34:56.987654321Z"
	const entryUpdatedAt = "2026-08-16T12:34:55.123456789Z"
	entry := HookContractLockEntry{
		Connector:    "codex",
		ContractID:   "codex-hooks-v1",
		HookFailMode: "closed",
	}
	if err := SaveRecoveredHookContractLockEntryForMode(
		dir,
		entry,
		lockUpdatedAt,
		entryUpdatedAt,
	); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, hookContractLockFile)
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	gotLockTime, gotEntryTime, err := ManagedHookContractTimestamps(dir, "codex")
	if err != nil {
		t.Fatal(err)
	}
	if gotLockTime != lockUpdatedAt || gotEntryTime != entryUpdatedAt {
		t.Fatalf("recovery timestamps = %q, %q", gotLockTime, gotEntryTime)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := SaveRecoveredHookContractLockEntryForMode(
		dir,
		entry,
		lockUpdatedAt,
		entryUpdatedAt,
	); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("recovered contract bytes changed\nwant: %s\n got: %s", want, got)
	}
}

func TestManagedHookContractLockRecoveryRejectsUnauthenticatedTimestampPair(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	entry := HookContractLockEntry{Connector: "codex", HookFailMode: "closed"}
	for _, test := range []struct {
		name      string
		lockTime  string
		entryTime string
	}{
		{name: "missing entry timestamp", lockTime: "2026-08-16T12:34:56Z"},
		{name: "entry after lock", lockTime: "2026-08-16T12:34:56Z", entryTime: "2026-08-16T12:34:57Z"},
		{name: "malformed", lockTime: "not-a-time", entryTime: "also-not-a-time"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := SaveRecoveredHookContractLockEntryForMode(
				dir,
				entry,
				test.lockTime,
				test.entryTime,
			); err == nil || !strings.Contains(err.Error(), "invalid protected") {
				t.Fatalf("recovery error = %v", err)
			}
		})
	}
}

func TestManagedHookContractLockRejectsOversizedSparseFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, hookContractLockFile)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(managedHookContractLockMaxBytes + 1); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadHookContractLockEntryForMode(dir, "claudecode", true); err == nil ||
		!strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("managed contract load error = %v, want bounded rejection", err)
	}
	entry := HookContractLockEntry{Connector: "claudecode"}
	if err := SaveHookContractLockEntryForMode(dir, entry, true); err == nil ||
		!strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("managed contract update error = %v, want bounded rejection", err)
	}
}

func TestManagedHookScriptDigestsRejectSparseArtifactWithoutChangingUnmanagedMode(t *testing.T) {
	dir := t.TempDir()
	hookDir := filepath.Join(dir, "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(hookDir, "_hardening.sh")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(managedHookRuntimeArtifactMaxBytes + 1); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	opts := SetupOpts{
		DataDir:      dir,
		AgentVersion: "2.1.152",
	}
	conn := NewClaudeCodeConnector()
	if _, err := NewHookContractLockEntryForMode(
		opts,
		conn,
		"test-build",
		true,
	); err == nil || !strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("managed digest error = %v, want bounded rejection", err)
	}
	unmanaged := NewHookContractLockEntry(opts, conn, "test-build")
	if unmanaged.HookScriptDigests["_hardening.sh"] == "" {
		t.Fatal("unmanaged digest behavior changed for an ordinary regular file")
	}
}

func TestSharedInspectScriptsAreConnectorIndependent(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	hookDir := filepath.Join(dir, "hooks")
	claudeOpts := SetupOpts{
		DataDir:            dir,
		APIAddr:            "127.0.0.1:18970",
		HookFailMode:       "closed",
		HookAPIToken:       "claude-scoped-fixture",
		HookAPITokenScoped: true,
		ManagedEnterprise:  true,
	}
	if err := WriteHookScriptsForConnectorObjectWithOpts(hookDir, claudeOpts, NewClaudeCodeConnector()); err != nil {
		t.Fatalf("write Claude hooks: %v", err)
	}
	before := sharedHookBytes(t, hookDir)

	codexOpts := claudeOpts
	codexOpts.HookFailMode = "open"
	codexOpts.HookAPIToken = "codex-scoped-fixture"
	if err := WriteHookScriptsForConnectorObjectWithOpts(hookDir, codexOpts, NewCodexConnector()); err != nil {
		t.Fatalf("write Codex hooks: %v", err)
	}
	after := sharedHookBytes(t, hookDir)
	for name, want := range before {
		if !bytes.Equal(after[name], want) {
			t.Fatalf("shared hook %s changed across connector/mode/token render", name)
		}
		for _, forbidden := range [][]byte{
			[]byte(".hook-claudecode.token"),
			[]byte(".hook-codex.token"),
			[]byte("X-DefenseClaw-Connector: claudecode"),
			[]byte("X-DefenseClaw-Connector: codex"),
		} {
			if bytes.Contains(after[name], forbidden) {
				t.Fatalf("shared hook %s contains connector-specific data %q", name, forbidden)
			}
		}
	}
}

func TestHookContractLockStoresSharedScriptsOnce(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	hookDir := filepath.Join(dir, "hooks")
	connectors := []struct {
		conn Connector
		mode string
	}{
		{NewClaudeCodeConnector(), "closed"},
		{NewCodexConnector(), "open"},
	}
	for _, tc := range connectors {
		opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", HookFailMode: tc.mode}
		if err := WriteHookScriptsForConnectorObjectWithOpts(hookDir, opts, tc.conn); err != nil {
			t.Fatalf("write %s hooks: %v", tc.conn.Name(), err)
		}
		if err := SaveHookContractLockEntry(dir, NewHookContractLockEntry(opts, tc.conn, "test-build")); err != nil {
			t.Fatalf("save %s lock: %v", tc.conn.Name(), err)
		}
	}
	lock := loadHookContractLock(dir)
	if lock.Version != hookContractLockVersion {
		t.Fatalf("lock version=%d want %d", lock.Version, hookContractLockVersion)
	}
	if len(lock.SharedHookScriptDigests) != len(genericHookScripts)+len(hookHelperScripts) {
		t.Fatalf("shared digests=%v", lock.SharedHookScriptDigests)
	}
	for _, tc := range connectors {
		entry := lock.Connectors[tc.conn.Name()]
		for name := range entry.HookScriptDigests {
			if sharedHookScriptName(name) {
				t.Fatalf("%s entry retained shared digest %s", tc.conn.Name(), name)
			}
		}
		owned := "codex-hook.sh"
		if tc.conn.Name() == "claudecode" {
			owned = "claude-code-hook.sh"
		}
		if entry.HookScriptDigests[owned] == "" {
			t.Fatalf("%s owned digest missing: %v", tc.conn.Name(), entry.HookScriptDigests)
		}
	}
}

func TestVerifyManagedSharedHookScriptDigestsRejectsManagedTamperAndIgnoresUserHook(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows owner/DACL enforcement is covered by the native enterprise-hooks fixture")
	}
	dir := testenv.PrivateTempDir(t)
	hookDir := filepath.Join(dir, "hooks")
	opts := SetupOpts{
		DataDir:           dir,
		APIAddr:           "127.0.0.1:18970",
		HookFailMode:      "closed",
		ManagedEnterprise: true,
	}
	conn := NewClaudeCodeConnector()
	if err := WriteHookScriptsForConnectorObjectWithOpts(hookDir, opts, conn); err != nil {
		t.Fatalf("write canonical hooks: %v", err)
	}
	if err := SaveHookContractLockEntry(
		dir,
		NewHookContractLockEntry(opts, conn, "test-build"),
	); err != nil {
		t.Fatalf("save canonical contract: %v", err)
	}
	if err := VerifyManagedSharedHookScriptDigests(dir, ""); err != nil {
		t.Fatalf("verify canonical shared hooks: %v", err)
	}

	// User-owned hooks are outside the exact five-name contract and must not
	// become part of Guardian's repair authority.
	if err := os.WriteFile(
		filepath.Join(hookDir, "my-user-hook.sh"),
		[]byte("#!/bin/sh\nexit 0\n"),
		0o700,
	); err != nil {
		t.Fatalf("write user hook: %v", err)
	}
	if err := VerifyManagedSharedHookScriptDigests(dir, ""); err != nil {
		t.Fatalf("user hook affected managed verification: %v", err)
	}

	lockPath := filepath.Join(dir, hookContractLockFile)
	lockBefore, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read contract before tamper: %v", err)
	}
	managedPath := filepath.Join(hookDir, "inspect-request.sh")
	if err := os.WriteFile(managedPath, []byte("tampered\n"), 0o700); err != nil {
		t.Fatalf("tamper managed hook: %v", err)
	}
	if err := VerifyManagedSharedHookScriptDigests(dir, ""); err == nil ||
		!strings.Contains(err.Error(), "shared hook script digest mismatch") {
		t.Fatalf("managed tamper verification = %v, want digest mismatch", err)
	}
	lockAfter, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read contract after tamper: %v", err)
	}
	if !bytes.Equal(lockAfter, lockBefore) {
		t.Fatal("verification blessed modified bytes by changing the contract lock")
	}
}

func TestHookContractLockMigratesDivergentLegacySharedDigests(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	hookDir := filepath.Join(dir, "hooks")
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", HookFailMode: "closed"}
	conn := NewClaudeCodeConnector()
	if err := WriteHookScriptsForConnectorObjectWithOpts(hookDir, opts, conn); err != nil {
		t.Fatalf("write canonical hooks: %v", err)
	}
	selected := NewHookContractLockEntry(opts, conn, "test-build")
	peerOwned := "sha256:peer-owned"
	legacy := hookContractLock{
		Version: 1,
		Connectors: map[string]HookContractLockEntry{
			"claudecode": {
				Connector:         "claudecode",
				ContractID:        "claudecode-hooks-v1",
				HookFailMode:      "open",
				HookScriptDigests: map[string]string{"claude-code-hook.sh": "sha256:old-claude"},
			},
			"codex": {
				Connector:         "codex",
				ContractID:        "codex-hooks-v1",
				HookFailMode:      "open",
				HookScriptDigests: map[string]string{"codex-hook.sh": peerOwned},
			},
		},
	}
	for _, name := range append(append([]string{}, genericHookScripts...), hookHelperScripts...) {
		legacy.Connectors["claudecode"].HookScriptDigests[name] = "sha256:legacy-claude"
		legacy.Connectors["codex"].HookScriptDigests[name] = "sha256:legacy-codex"
	}
	body, err := json.MarshalIndent(legacy, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, hookContractLockFile), append(body, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := SaveHookContractLockEntry(dir, selected); err != nil {
		t.Fatalf("migrate lock: %v", err)
	}
	migratedPath := filepath.Join(dir, hookContractLockFile)
	migrated, err := os.ReadFile(migratedPath)
	if err != nil {
		t.Fatal(err)
	}
	lock := loadHookContractLock(dir)
	if lock.Version != hookContractLockVersion {
		t.Fatalf("migrated version=%d", lock.Version)
	}
	if lock.Connectors["codex"].HookFailMode != "open" || lock.Connectors["codex"].HookScriptDigests["codex-hook.sh"] != peerOwned {
		t.Fatalf("peer metadata changed during migration: %+v", lock.Connectors["codex"])
	}
	for name, digest := range lock.SharedHookScriptDigests {
		actual := HookScriptDigests(opts, conn)[name]
		if digest != actual {
			t.Fatalf("shared digest %s=%q want current %q", name, digest, actual)
		}
		for connectorName, entry := range lock.Connectors {
			if _, exists := entry.HookScriptDigests[name]; exists {
				t.Fatalf("legacy shared digest %s remains under %s", name, connectorName)
			}
		}
	}
	if err := SaveHookContractLockEntry(dir, NewHookContractLockEntry(opts, conn, "test-build")); err != nil {
		t.Fatalf("repeat save: %v", err)
	}
	repeated, err := os.ReadFile(migratedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(repeated, migrated) {
		t.Fatal("repeated reconciliation rewrote an already-current contract lock")
	}
}

func TestHookContractLockRejectsMalformedOrFutureExistingLock(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "malformed", body: `{not-json`},
		{name: "future", body: `{"version":99,"future_field":"preserve","connectors":{"codex":{"connector":"codex"}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testenv.PrivateTempDir(t)
			path := filepath.Join(dir, hookContractLockFile)
			before := []byte(tc.body)
			if err := os.WriteFile(path, before, 0o600); err != nil {
				t.Fatal(err)
			}
			err := SaveHookContractLockEntry(dir, HookContractLockEntry{Connector: "claudecode", ContractID: "claudecode-hooks-v1"})
			if err == nil {
				t.Fatal("save accepted an unreadable or unsupported existing lock")
			}
			after, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if !bytes.Equal(after, before) {
				t.Fatal("failed save rewrote existing contract evidence")
			}
		})
	}
}

func TestHookContractLockRejectsPartialSharedDigestSet(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	entry := HookContractLockEntry{
		Connector:         "claudecode",
		HookScriptDigests: map[string]string{"inspect-tool.sh": "sha256:partial", "claude-code-hook.sh": "sha256:owned"},
	}
	if err := SaveHookContractLockEntry(dir, entry); err == nil {
		t.Fatal("partial shared digest set was accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, hookContractLockFile)); !os.IsNotExist(err) {
		t.Fatalf("partial save created a lock: %v", err)
	}
}

func TestHookContractLockKeepsLauncherEvidenceConnectorScoped(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	const oldTimestamp = "2026-08-24T10:00:00Z"
	existing := hookContractLock{
		Version:   hookContractLockVersion,
		UpdatedAt: oldTimestamp,
		Connectors: map[string]HookContractLockEntry{
			"claudecode": {
				Connector:         "claudecode",
				HookScriptDigests: map[string]string{windowsHookBinaryName: "sha256:old-claude"},
				UpdatedAt:         oldTimestamp,
			},
			"codex": {
				Connector:         "codex",
				HookScriptDigests: map[string]string{windowsHookBinaryName: "sha256:old-codex"},
				UpdatedAt:         oldTimestamp,
			},
			"cursor": {
				Connector: "cursor",
				UpdatedAt: oldTimestamp,
			},
			"amp": {
				Connector:         "amp",
				HookScriptDigests: map[string]string{"defenseclaw.ts": "sha256:amp-plugin"},
				UpdatedAt:         oldTimestamp,
			},
		},
	}
	body, err := json.Marshal(existing)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, hookContractLockFile), body, 0o600); err != nil {
		t.Fatal(err)
	}
	selected := HookContractLockEntry{
		Connector: "claudecode",
		HookScriptDigests: map[string]string{
			windowsHookBinaryName: "sha256:current-launcher",
		},
	}
	if err := SaveHookContractLockEntry(dir, selected); err != nil {
		t.Fatal(err)
	}
	claude := LoadHookContractLockEntry(dir, "claudecode")
	if got := claude.HookScriptDigests[windowsHookBinaryName]; got != "sha256:current-launcher" {
		t.Fatalf("Claude launcher digest=%q", got)
	}
	if claude.UpdatedAt == oldTimestamp {
		t.Fatal("Claude launcher change did not advance its connector timestamp")
	}
	codex := LoadHookContractLockEntry(dir, "codex")
	if got := codex.HookScriptDigests[windowsHookBinaryName]; got != "sha256:old-codex" {
		t.Fatalf("Claude save rewrote Codex-owned launcher evidence: %q", got)
	}
	if codex.UpdatedAt != oldTimestamp {
		t.Fatalf("Claude save advanced Codex timestamp to %q", codex.UpdatedAt)
	}
	cursor := LoadHookContractLockEntry(dir, "cursor")
	if len(cursor.HookScriptDigests) != 0 {
		t.Fatalf("Claude save populated sparse Cursor digests: %v", cursor.HookScriptDigests)
	}
	if cursor.UpdatedAt != oldTimestamp {
		t.Fatalf("Claude save advanced Cursor timestamp to %q", cursor.UpdatedAt)
	}

	if err := SaveHookContractLockEntry(
		dir,
		HookContractLockEntry{Connector: "claudecode"},
	); err != nil {
		t.Fatal(err)
	}
	claude = LoadHookContractLockEntry(dir, "claudecode")
	if len(claude.HookScriptDigests) != 0 {
		t.Fatalf("Claude launcher removal retained stale evidence: %v", claude.HookScriptDigests)
	}
	codex = LoadHookContractLockEntry(dir, "codex")
	if got := codex.HookScriptDigests[windowsHookBinaryName]; got != "sha256:old-codex" {
		t.Fatalf("Claude launcher removal rewrote Codex-owned evidence: %q", got)
	}
	if codex.UpdatedAt != oldTimestamp {
		t.Fatalf("Claude launcher removal advanced Codex timestamp to %q", codex.UpdatedAt)
	}
}

func TestHookContractLockChangedEntryTimestampIsStrictlyMonotonic(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	existing := hookContractLock{
		Version:   hookContractLockVersion,
		UpdatedAt: future,
		Connectors: map[string]HookContractLockEntry{
			"cursor": {
				Connector:    "cursor",
				ContractID:   "cursor-hooks-v1",
				HookFailMode: "open",
				UpdatedAt:    future,
			},
		},
	}
	body, err := json.Marshal(existing)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, hookContractLockFile), body, 0o600); err != nil {
		t.Fatal(err)
	}
	changed := existing.Connectors["cursor"]
	changed.HookFailMode = "closed"
	if err := SaveHookContractLockEntry(dir, changed); err != nil {
		t.Fatal(err)
	}
	stored := loadHookContractLock(dir)
	got := stored.Connectors["cursor"].UpdatedAt
	oldTime, err := time.Parse(time.RFC3339Nano, future)
	if err != nil {
		t.Fatal(err)
	}
	gotTime, err := time.Parse(time.RFC3339Nano, got)
	if err != nil {
		t.Fatalf("changed entry timestamp %q is invalid: %v", got, err)
	}
	if !gotTime.After(oldTime) {
		t.Fatalf("changed entry timestamp %q is not newer than %q", got, future)
	}
	lockTime, err := time.Parse(time.RFC3339Nano, stored.UpdatedAt)
	if err != nil || lockTime.Before(gotTime) {
		t.Fatalf("lock timestamp %q does not cover entry timestamp %q", stored.UpdatedAt, got)
	}
}

func TestHookContractLockClearKeepsGlobalTimestampAfterSurvivingPeer(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	existing := hookContractLock{
		Version:   hookContractLockVersion,
		UpdatedAt: future,
		Connectors: map[string]HookContractLockEntry{
			"claudecode": {
				Connector: "claudecode",
				UpdatedAt: future,
			},
			"cursor": {
				Connector: "cursor",
				UpdatedAt: future,
			},
		},
	}
	body, err := json.Marshal(existing)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, hookContractLockFile), body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ClearHookContractLockEntry(dir, "claudecode"); err != nil {
		t.Fatal(err)
	}
	stored := loadHookContractLock(dir)
	if _, exists := stored.Connectors["claudecode"]; exists {
		t.Fatal("cleared connector remains in contract lock")
	}
	peer, exists := stored.Connectors["cursor"]
	if !exists || peer.UpdatedAt != future {
		t.Fatalf("surviving peer changed during clear: %+v", peer)
	}
	lockTime, err := time.Parse(time.RFC3339Nano, stored.UpdatedAt)
	if err != nil {
		t.Fatal(err)
	}
	peerTime, err := time.Parse(time.RFC3339Nano, peer.UpdatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if !lockTime.After(peerTime) {
		t.Fatalf("clear timestamp %q is not after surviving peer %q", stored.UpdatedAt, peer.UpdatedAt)
	}
	if _, _, err := ManagedHookContractTimestamps(dir, "cursor"); err != nil {
		t.Fatalf("surviving managed timestamp pair is invalid after clear: %v", err)
	}
	amp := LoadHookContractLockEntry(dir, "amp")
	if got := amp.HookScriptDigests[windowsHookBinaryName]; got != "" {
		t.Fatalf("amp inherited unrelated launcher digest %q", got)
	}
}

func TestHookContractClearRollsBackWhenRuntimeStateCannotBeUpdated(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	hookDir := filepath.Join(dir, "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lock := hookContractLock{
		Version: hookContractLockVersion,
		SharedHookScriptDigests: map[string]string{
			"inspect-tool.sh": "sha256:shared",
		},
		Connectors: map[string]HookContractLockEntry{
			"claudecode": {Connector: "claudecode"},
			"codex":      {Connector: "codex"},
		},
	}
	body, err := json.MarshalIndent(lock, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, '\n')
	lockPath := filepath.Join(dir, hookContractLockFile)
	if err := os.WriteFile(lockPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hookDir, hookConfigSidecarName), []byte(`{"malformed":`), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := ClearHookContractLockEntry(dir, "claudecode"); err == nil {
		t.Fatal("clear succeeded despite malformed runtime state")
	}
	after, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, body) {
		t.Fatal("failed runtime clear did not restore the contract lock")
	}
}

func TestHookContractClearCannotBeUndoneByStaleReconcileSave(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	hookDir := filepath.Join(dir, "hooks")
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", HookFailMode: "closed"}
	conn := NewClaudeCodeConnector()
	if err := WriteHookScriptsForConnectorObjectWithOpts(hookDir, opts, conn); err != nil {
		t.Fatal(err)
	}
	entry := NewHookContractLockEntry(opts, conn, "test-build")
	if err := SaveHookContractLockEntry(dir, entry); err != nil {
		t.Fatal(err)
	}
	if err := ClearHookContractLockEntry(dir, conn.Name()); err != nil {
		t.Fatal(err)
	}
	if err := SaveHookContractLockEntry(dir, entry); err == nil {
		t.Fatal("stale reconcile save resurrected a contract after runtime teardown")
	}
	if got := LoadHookContractLockEntry(dir, conn.Name()); got.Connector != "" {
		t.Fatalf("stale reconcile save restored cleared contract: %+v", got)
	}
	if err := WriteHookScriptsForConnectorObjectWithOpts(hookDir, opts, conn); err != nil {
		t.Fatal(err)
	}
	if err := SaveHookContractLockEntry(dir, NewHookContractLockEntry(opts, conn, "test-build")); err != nil {
		t.Fatalf("fresh reconcile could not restore runtime and contract together: %v", err)
	}
}

func TestHookContractLockConcurrentUpdatesPreserveConnectorPeers(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	entries := []HookContractLockEntry{
		{Connector: "claudecode", ContractID: "claudecode-hooks-v1", HookFailMode: "closed"},
		{Connector: "codex", ContractID: "codex-hooks-v1", HookFailMode: "open"},
	}
	var wg sync.WaitGroup
	errors := make(chan error, len(entries))
	for _, entry := range entries {
		entry := entry
		wg.Add(1)
		go func() {
			defer wg.Done()
			errors <- SaveHookContractLockEntry(dir, entry)
		}()
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range entries {
		loaded := LoadHookContractLockEntry(dir, entry.Connector)
		if loaded.ContractID != entry.ContractID || loaded.HookFailMode != entry.HookFailMode {
			t.Fatalf("connector %s lock entry lost during concurrent update: %+v", entry.Connector, loaded)
		}
	}
}

func TestHookContractDriftExcludesGeneratedArtifactChanges(t *testing.T) {
	previous := HookContractLockEntry{
		Connector:              "codex",
		RawAgentVersion:        "codex-cli 0.142.4",
		NormalizedAgentVersion: "0.142.4",
		ContractID:             "codex-hooks-v1",
		HookScriptDigests:      map[string]string{"codex-hook.sh": "sha256:old"},
	}
	current := previous
	current.HookScriptDigests = map[string]string{"codex-hook.sh": "sha256:new"}

	if HookContractLockDrifted(previous, current) {
		t.Fatal("generated artifact drift must remain repairable")
	}
	if HookContractCompatibilityDrifted(previous, current) {
		t.Fatal("generated artifact drift must not be treated as upstream contract drift")
	}

	current = previous
	current.ContractID = "codex-hooks-v2"
	if !HookContractCompatibilityDrifted(previous, current) {
		t.Fatal("contract identity changes must remain compatibility drift")
	}
	if !HookContractLockDrifted(previous, current) {
		t.Fatal("contract identity changes must remain lock drift")
	}

	current = previous
	current.NormalizedAgentVersion = "0.150.0"
	if !HookContractCompatibilityDrifted(previous, current) {
		t.Fatal("agent version changes must remain compatibility drift")
	}

	t.Run("Cursor desktop and agent CLI share cursor-hooks-v1", func(t *testing.T) {
		previous := HookContractLockEntry{
			Connector:              "cursor",
			RawAgentVersion:        "2026.08.11-e8db854",
			NormalizedAgentVersion: "2026.8.11",
			ContractID:             "cursor-hooks-v1",
		}
		current := HookContractLockEntry{
			Connector:              "cursor",
			RawAgentVersion:        "3.19.13",
			NormalizedAgentVersion: "3.19.13",
			ContractID:             "cursor-hooks-v1",
		}
		if HookContractCompatibilityDrifted(previous, current) {
			t.Fatal("Cursor Desktop vs Agent CLI must not count as contract drift when the contract id is unchanged")
		}
		if HookContractLockDrifted(previous, current) {
			t.Fatal("Cursor Desktop vs Agent CLI must not count as lock drift when the contract id is unchanged")
		}
		current.ContractID = "cursor-hooks-v2"
		if !HookContractCompatibilityDrifted(previous, current) {
			t.Fatal("a real Cursor contract identity change must remain drift")
		}
	})
	if !HookContractLockDrifted(previous, current) {
		t.Fatal("agent version changes must remain lock drift")
	}

	t.Run("an OpenClaw upgrade or downgrade is no drift (GAP-0225)", func(t *testing.T) {
		older := HookContractLockEntry{Connector: "openclaw", RawAgentVersion: "OpenClaw 2026.6.8 (844f405)", NormalizedAgentVersion: "2026.6.8"}
		newer := HookContractLockEntry{Connector: "openclaw", RawAgentVersion: "OpenClaw 2026.9.8 (fc23bc8)", NormalizedAgentVersion: "2026.9.8"}
		if HookContractCompatibilityDrifted(older, newer) || HookContractCompatibilityDrifted(newer, older) {
			t.Fatal("a proxy connector has no hook contract to drift from")
		}
	})

	t.Run("Amp relative release age is presentation-only", func(t *testing.T) {
		previous := HookContractLockEntry{
			Connector:              "amp",
			RawAgentVersion:        "0.0.1785342457-g1011d5 (released 2026-07-29T16:27:37.000Z, 2h ago)",
			NormalizedAgentVersion: "0.0.1785342457",
			ContractID:             "amp-plugin-v1",
		}
		current := previous
		current.RawAgentVersion = "0.0.1785342457-g1011d5 (released 2026-07-29T16:27:37.000Z, 3h ago)"
		if HookContractCompatibilityDrifted(previous, current) {
			t.Fatal("Amp's changing relative release-age annotation must not cause contract drift")
		}

		current.RawAgentVersion = "0.0.1785342457-gdifferent (released 2026-07-29T16:27:37.000Z, 3h ago)"
		if !HookContractCompatibilityDrifted(previous, current) {
			t.Fatal("Amp's stable version+commit identity change must remain contract drift")
		}
	})

	t.Run("other raw prerelease identities remain significant", func(t *testing.T) {
		previous := HookContractLockEntry{
			Connector:              "codex",
			RawAgentVersion:        "codex-cli 0.144.0-alpha.4",
			NormalizedAgentVersion: "0.144.0",
			ContractID:             "codex-hooks-v1",
		}
		current := previous
		current.RawAgentVersion = "codex-cli 0.144.0-alpha.5"
		if !HookContractCompatibilityDrifted(previous, current) {
			t.Fatal("non-Amp raw prerelease identity changes must remain contract drift")
		}
	})
}

func TestHookContractChangedByDefenseClawReleaseOnlyForContractIDChanges(t *testing.T) {
	previous := HookContractLockEntry{
		Connector:              "codex",
		RawAgentVersion:        "codex-cli 0.142.4",
		NormalizedAgentVersion: "0.142.4",
		ContractID:             "codex-hooks-v1",
		DefenseClawVersion:     "0.8.10",
	}
	current := previous
	current.ContractID = "codex-hooks-v2"
	current.DefenseClawVersion = "1.0.0"
	current.HookScriptDigests = map[string]string{"codex-hook.sh": "sha256:new"}

	for _, test := range []struct {
		name   string
		mutate func(previous, current *HookContractLockEntry)
		want   bool
	}{
		{name: "new release changed only the contract", want: true},
		{
			name:   "legacy lock without a writer version",
			mutate: func(previous, _ *HookContractLockEntry) { previous.DefenseClawVersion = "" },
			want:   true,
		},
		{
			// GAP-1467: a source build of the next release still reports the
			// checked-in version of the last one.
			name: "source build with the previous release's version string",
			mutate: func(previous, current *HookContractLockEntry) {
				current.DefenseClawVersion = previous.DefenseClawVersion
			},
			want: true,
		},
		{
			name: "raw agent version changed",
			mutate: func(_, current *HookContractLockEntry) {
				current.RawAgentVersion = "codex-cli 0.150.0"
			},
		},
		{
			name: "normalized agent version changed",
			mutate: func(_, current *HookContractLockEntry) {
				current.NormalizedAgentVersion = "0.150.0"
			},
		},
		{
			name: "no recorded agent version",
			mutate: func(previous, current *HookContractLockEntry) {
				previous.RawAgentVersion, current.RawAgentVersion = "", ""
			},
		},
		{
			name:   "contract unchanged",
			mutate: func(previous, current *HookContractLockEntry) { current.ContractID = previous.ContractID },
		},
		{
			name:   "current contract unresolved",
			mutate: func(_, current *HookContractLockEntry) { current.ContractID = "" },
		},
		{
			name:   "no previous lock",
			mutate: func(previous, _ *HookContractLockEntry) { previous.Connector = "" },
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			previous, current := previous, current
			if test.mutate != nil {
				test.mutate(&previous, &current)
			}
			if got := HookContractChangedByDefenseClawRelease(previous, current); got != test.want {
				t.Fatalf("HookContractChangedByDefenseClawRelease = %v, want %v", got, test.want)
			}
			if test.want && !HookContractCompatibilityDrifted(previous, current) {
				t.Fatal("a release-driven contract change must still register as compatibility drift")
			}
		})
	}

	t.Run("Amp relative release age is not an agent change", func(t *testing.T) {
		previous := HookContractLockEntry{
			Connector:              "amp",
			RawAgentVersion:        "0.0.1785342457-g1011d5 (released 2026-07-29T16:27:37.000Z, 2h ago)",
			NormalizedAgentVersion: "0.0.1785342457",
			ContractID:             "amp-plugin-v1",
		}
		current := previous
		current.RawAgentVersion = "0.0.1785342457-g1011d5 (released 2026-07-29T16:27:37.000Z, 3d ago)"
		current.ContractID = "amp-plugin-v2"
		current.DefenseClawVersion = "1.0.0"
		if !HookContractChangedByDefenseClawRelease(previous, current) {
			t.Fatal("Amp presentation-only version text blocked a release-driven contract refresh")
		}
	})

	t.Run("Cursor desktop and agent CLI flip is still drift", func(t *testing.T) {
		previous := HookContractLockEntry{
			Connector:              "cursor",
			RawAgentVersion:        "2026.08.11-e8db854",
			NormalizedAgentVersion: "2026.8.11",
			ContractID:             "cursor-hooks-v1",
		}
		current := HookContractLockEntry{
			Connector:              "cursor",
			RawAgentVersion:        "3.19.13",
			NormalizedAgentVersion: "3.19.13",
			ContractID:             "cursor-hooks-v2",
			DefenseClawVersion:     "1.0.0",
		}
		if HookContractChangedByDefenseClawRelease(previous, current) {
			t.Fatal("a different Cursor binary with a new contract was treated as a release-only change")
		}
	})
}

func TestHookContractLockEntryUsesPinnedContractMetadata(t *testing.T) {
	dir := t.TempDir()
	conn := NewCodexConnector()
	opts := SetupOpts{
		DataDir:        dir,
		APIAddr:        "127.0.0.1:18970",
		AgentVersion:   "codex nightly",
		HookContractID: "codex-hooks-v1",
	}
	if err := WriteHookScriptsForConnectorObjectWithOpts(filepath.Join(dir, "hooks"), opts, conn); err != nil {
		t.Fatalf("write hooks: %v", err)
	}
	entry := NewHookContractLockEntry(opts, conn, "test-build")
	if entry.ContractID != "codex-hooks-v1" {
		t.Fatalf("ContractID=%q", entry.ContractID)
	}
	if entry.HookScriptVersion != "v6" {
		t.Fatalf("HookScriptVersion=%q", entry.HookScriptVersion)
	}
	if entry.CompatibilityStatus != HookCompatibilityUnknown {
		t.Fatalf("CompatibilityStatus=%q", entry.CompatibilityStatus)
	}
}

func TestCodexGenericDiscoveryCacheAuthorityIsWindowsScoped(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	payload := map[string]interface{}{
		"version": 3,
		"agents": map[string]interface{}{
			"codex": map[string]interface{}{
				"installed":   true,
				"version":     "codex 0.31.0",
				"binary_path": `C:\Program Files\Codex\codex.exe`,
				"error":       "",
			},
		},
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := atomicWriteFile(filepath.Join(dir, "agent_discovery.json"), b, 0o600); err != nil {
		t.Fatalf("write discovery: %v", err)
	}
	version := LoadCachedAgentVersion(dir, "codex")
	executable := LoadCachedAgentExecutable(dir, "codex")
	if runtime.GOOS == "windows" {
		if version != "" || executable != "" {
			t.Fatalf("Windows trusted generic cache: version=%q executable=%q", version, executable)
		}
		return
	}
	if version != "codex 0.31.0" || executable != `C:\Program Files\Codex\codex.exe` {
		t.Fatalf("non-Windows discovery parity: version=%q executable=%q", version, executable)
	}
}

func TestCodexSetupSelectionReceiptIsBoundAndSealed(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("protected Codex setup selections are native-Windows authority")
	}
	dir := testenv.PrivateTempDir(t)
	executable := filepath.Join(dir, "codex.exe")
	if err := atomicWriteFile(executable, []byte("fixture-codex-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, digest, ok := setupSelectedAgentExecutableEvidence(executable)
	if !ok {
		t.Fatal("could not hash fixture executable")
	}
	now := time.Now().UTC().Truncate(time.Second)
	receipt := agentSelectionReceipt{
		SchemaVersion: agentSelectionSchemaVersion,
		UpdatedAt:     now.Format(time.RFC3339),
		Selections: map[string]agentSelectionEvidence{
			"codex": {
				Connector:         "codex",
				Source:            "setup-selected",
				Executable:        executable,
				RawVersion:        "codex 0.144.3",
				NormalizedVersion: "0.144.3",
				SHA256:            digest,
				SelectedAt:        now.Format(time.RFC3339),
				ExpiresAt:         now.Add(agentSelectionMaxLifetime).Format(time.RFC3339),
			},
		},
	}
	body, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(filepath.Join(dir, agentSelectionFile), body, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LoadCachedAgentVersion(dir, "codex"); got != "codex 0.144.3" {
		t.Fatalf("receipt version = %q", got)
	}
	if got := LoadCachedAgentExecutable(dir, "codex"); !sameCodexExecutablePath(got, executable) {
		t.Fatalf("receipt executable = %q, want %q", got, executable)
	}

	entry := NewHookContractLockEntry(
		SetupOpts{DataDir: dir, AgentVersion: "codex 0.144.3", AgentExecutable: executable},
		NewCodexConnector(),
		"test-build",
	)
	if entry.AgentExecutableSource != "setup-selected" ||
		!sameCodexExecutablePath(entry.AgentExecutable, executable) ||
		entry.AgentExecutableSHA256 != digest {
		t.Fatalf("sealed executable evidence = %+v", entry)
	}
}

func TestSetupSelectionReceiptCarriesProtectedAgentsForGatewayConsumption(t *testing.T) {
	dir := testenv.PrivateTempDir(t)
	now := time.Now().UTC().Truncate(time.Second)
	receipt := agentSelectionReceipt{
		SchemaVersion: agentSelectionSchemaVersion,
		UpdatedAt:     now.Format(time.RFC3339),
		Selections: map[string]agentSelectionEvidence{
			"codex": {
				Connector:         "codex",
				Source:            "setup-selected",
				Executable:        filepath.Join(dir, "codex.exe"),
				RawVersion:        "codex 0.144.3",
				NormalizedVersion: "0.144.3",
				SHA256:            strings.Repeat("a", 64),
				SelectedAt:        now.Format(time.RFC3339),
				ExpiresAt:         now.Add(agentSelectionMaxLifetime).Format(time.RFC3339),
			},
			"hermes": {
				Connector:         "hermes",
				Source:            "setup-selected",
				Executable:        filepath.Join(dir, "hermes.exe"),
				RawVersion:        "Hermes Agent v0.21.5",
				NormalizedVersion: "0.21.5",
				SHA256:            strings.Repeat("b", 64),
				SelectedAt:        now.Format(time.RFC3339),
				ExpiresAt:         now.Add(agentSelectionMaxLifetime).Format(time.RFC3339),
			},
			"opencode": {
				Connector:         "opencode",
				Source:            "setup-selected",
				Executable:        filepath.Join(dir, "opencode.exe"),
				RawVersion:        "opencode 2.1.4",
				NormalizedVersion: "2.1.4",
				SHA256:            strings.Repeat("c", 64),
				SelectedAt:        now.Format(time.RFC3339),
				ExpiresAt:         now.Add(agentSelectionMaxLifetime).Format(time.RFC3339),
			},
			"amp": {
				Connector:         "amp",
				Source:            "setup-selected",
				Executable:        filepath.Join(dir, "amp.exe"),
				RawVersion:        "0.0.1785875347-gbc402f",
				NormalizedVersion: "0.0.1785875347",
				SHA256:            strings.Repeat("d", 64),
				SelectedAt:        now.Format(time.RFC3339),
				ExpiresAt:         now.Add(agentSelectionMaxLifetime).Format(time.RFC3339),
			},
		},
	}
	body, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(filepath.Join(dir, agentSelectionFile), body, 0o600); err != nil {
		t.Fatal(err)
	}

	codexSelection, ok := loadSetupAgentSelection(dir, "codex")
	if !ok || codexSelection.Executable != filepath.Join(dir, "codex.exe") {
		t.Fatalf("Codex selection = %+v, %t", codexSelection, ok)
	}
	hermesSelection, ok := loadSetupAgentSelection(dir, "hermes")
	if !ok || hermesSelection.Executable != filepath.Join(dir, "hermes.exe") {
		t.Fatalf("Hermes selection = %+v, %t", hermesSelection, ok)
	}
	opencodeSelection, ok := loadSetupAgentSelection(dir, "opencode")
	if !ok || opencodeSelection.Executable != filepath.Join(dir, "opencode.exe") {
		t.Fatalf("OpenCode selection = %+v, %t", opencodeSelection, ok)
	}
	if got := LoadCachedAgentVersion(dir, "opencode"); got != "opencode 2.1.4" {
		t.Fatalf("OpenCode selected version = %q", got)
	}
	if got := LoadCachedAgentExecutable(dir, "opencode"); got != filepath.Join(dir, "opencode.exe") {
		t.Fatalf("OpenCode selected executable = %q", got)
	}
	ampSelection, ok := loadSetupAgentSelection(dir, "amp")
	if !ok || ampSelection.Executable != filepath.Join(dir, "amp.exe") {
		t.Fatalf("Amp selection = %+v, %t", ampSelection, ok)
	}
	if got := LoadCachedAgentVersion(dir, "amp"); got != "0.0.1785875347-gbc402f" {
		t.Fatalf("Amp selected version = %q", got)
	}
	if got := LoadCachedAgentExecutable(dir, "amp"); got != filepath.Join(dir, "amp.exe") {
		t.Fatalf("Amp selected executable = %q", got)
	}
}

func writeAmpSetupSelectionForTest(
	t *testing.T,
	dir string,
	executable string,
	rawVersion string,
	normalizedVersion string,
	selectedAt time.Time,
	expiresAt time.Time,
) agentSelectionEvidence {
	t.Helper()
	_, digest, ok := setupSelectedAgentExecutableEvidence(executable)
	if !ok {
		t.Fatal("could not hash fixture Amp executable")
	}
	selection := agentSelectionEvidence{
		Connector:         "amp",
		Source:            "setup-selected",
		Executable:        executable,
		RawVersion:        rawVersion,
		NormalizedVersion: normalizedVersion,
		SHA256:            digest,
		SelectedAt:        selectedAt.Format(time.RFC3339),
		ExpiresAt:         expiresAt.Format(time.RFC3339),
	}
	receipt := agentSelectionReceipt{
		SchemaVersion: agentSelectionSchemaVersion,
		UpdatedAt:     selectedAt.Format(time.RFC3339),
		Selections:    map[string]agentSelectionEvidence{"amp": selection},
	}
	body, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(filepath.Join(dir, agentSelectionFile), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return selection
}

func writeAmpContractLockForTest(t *testing.T, dir string, entry HookContractLockEntry, updatedAt time.Time) {
	t.Helper()
	entry.UpdatedAt = updatedAt.Format(time.RFC3339)
	lock := hookContractLock{
		Version:    hookContractLockVersion,
		UpdatedAt:  updatedAt.Format(time.RFC3339),
		Connectors: map[string]HookContractLockEntry{"amp": entry},
	}
	body, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(filepath.Join(dir, hookContractLockFile), body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAmpSetupSelectionRejectsUnsupportedOrForeignEvidence(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("protected Amp setup selections are native-Windows authority")
	}
	for _, test := range []struct {
		name       string
		raw        string
		normalized string
	}{
		{name: "fake", raw: "not-an-amp-version", normalized: "0.0.1785875347"},
		{name: "unsupported", raw: "amp 0.0.1", normalized: "0.0.1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := testenv.PrivateTempDir(t)
			executable := filepath.Join(dir, "amp.exe")
			if err := atomicWriteFile(executable, []byte("fixture Amp"), 0o700); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			writeAmpSetupSelectionForTest(
				t, dir, executable, test.raw, test.normalized, now, now.Add(agentSelectionMaxLifetime),
			)
			if resolution := ResolveHookContract("amp", test.raw); resolution.Status == HookCompatibilityKnown {
				t.Fatalf("test version unexpectedly resolved known: %+v", resolution)
			}
			if selection, ok := loadSetupAgentSelection(dir, "amp"); ok {
				t.Fatalf("unsupported Amp evidence loaded: %+v", selection)
			}
		})
	}
}

func TestAmpExpiredOrOlderMatchingReceiptCannotSupersedeSealedLock(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("protected Amp setup selections are native-Windows authority")
	}
	for _, test := range []struct {
		name       string
		selectedAt func(time.Time) time.Time
		expiresAt  func(time.Time) time.Time
	}{
		{
			name:       "expired",
			selectedAt: func(now time.Time) time.Time { return now.Add(-20 * time.Minute) },
			expiresAt:  func(now time.Time) time.Time { return now.Add(-5 * time.Minute) },
		},
		{
			name:       "older-matching",
			selectedAt: func(now time.Time) time.Time { return now.Add(-2 * time.Minute) },
			expiresAt:  func(now time.Time) time.Time { return now.Add(5 * time.Minute) },
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := testenv.PrivateTempDir(t)
			executable := filepath.Join(dir, "amp.exe")
			if err := atomicWriteFile(executable, []byte("sealed Amp"), 0o700); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			locked := NewHookContractLockEntry(
				SetupOpts{DataDir: dir, AgentVersion: "0.0.1785875347-gbc402f", AgentExecutable: executable},
				NewAMPConnector(),
				"test-build",
			)
			if !validSetupSelectedAgentExecutableEvidence(locked, "amp") {
				t.Fatalf("Amp lock lacks sealed executable evidence: %+v", locked)
			}
			writeAmpContractLockForTest(t, dir, locked, now.Add(-time.Minute))
			writeAmpSetupSelectionForTest(
				t,
				dir,
				executable,
				locked.RawAgentVersion,
				locked.NormalizedAgentVersion,
				test.selectedAt(now),
				test.expiresAt(now),
			)

			if selection, supersedes := supersedingProtectedSetupSelection(dir, "amp", locked); supersedes {
				t.Fatalf("%s Amp receipt superseded sealed lock: %+v", test.name, selection)
			}
			if got := LoadHookContractLockEntry(dir, "amp"); !validSetupSelectedAgentExecutableEvidence(got, "amp") {
				t.Fatalf("%s Amp receipt hid sealed lock: %+v", test.name, got)
			}
		})
	}
}

func TestNewerDifferentAmpReceiptSupersedesThenFreshSealRegainsAuthority(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("protected Amp setup selections are native-Windows authority")
	}
	dir := testenv.PrivateTempDir(t)
	now := time.Now().UTC().Truncate(time.Second)
	oldExecutable := filepath.Join(dir, "old", "amp.exe")
	if err := os.MkdirAll(filepath.Dir(oldExecutable), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(oldExecutable, []byte("old Amp"), 0o700); err != nil {
		t.Fatal(err)
	}
	oldEntry := NewHookContractLockEntry(
		SetupOpts{DataDir: dir, AgentVersion: "0.0.1785875347-gbc402f", AgentExecutable: oldExecutable},
		NewAMPConnector(),
		"old-build",
	)
	writeAmpContractLockForTest(t, dir, oldEntry, now.Add(-2*time.Minute))

	newExecutable := filepath.Join(dir, "current", "amp.exe")
	if err := os.MkdirAll(filepath.Dir(newExecutable), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(newExecutable, []byte("current Amp"), 0o700); err != nil {
		t.Fatal(err)
	}
	selection := writeAmpSetupSelectionForTest(
		t,
		dir,
		newExecutable,
		"0.0.1785875347-gbc402f",
		"0.0.1785875347",
		now,
		now.Add(agentSelectionMaxLifetime),
	)
	if previous := LoadHookContractLockEntry(dir, "amp"); previous.Connector != "" {
		t.Fatalf("newer different Amp receipt did not supersede old lock: %+v", previous)
	}
	if got := LoadCachedAgentExecutable(dir, "amp"); !strings.EqualFold(got, newExecutable) {
		t.Fatalf("Amp repair executable = %q, want %q", got, newExecutable)
	}

	newEntry := NewHookContractLockEntry(
		SetupOpts{DataDir: dir, AgentVersion: selection.RawVersion, AgentExecutable: newExecutable},
		NewAMPConnector(),
		"new-build",
	)
	if err := SaveFreshHookContractLockEntry(dir, newEntry); err != nil {
		t.Fatalf("persist repaired Amp lock: %v", err)
	}
	sealed := LoadHookContractLockEntry(dir, "amp")
	if !validSetupSelectedAgentExecutableEvidence(sealed, "amp") ||
		!protectedSelectionMatchesLock(selection, sealed) {
		t.Fatalf("fresh Amp seal did not regain authority: %+v", sealed)
	}
	if receipt, supersedes := supersedingProtectedSetupSelection(dir, "amp", sealed); supersedes {
		t.Fatalf("matching receipt displaced fresh Amp seal: %+v", receipt)
	}
}

func TestDifferentAmpReceiptInSameSerializedSecondSupersedesLock(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("protected Amp setup selections are native-Windows authority")
	}
	dir := testenv.PrivateTempDir(t)
	now := time.Now().UTC().Truncate(time.Second)
	oldExecutable := filepath.Join(dir, "old", "amp.exe")
	if err := os.MkdirAll(filepath.Dir(oldExecutable), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(oldExecutable, []byte("same-tick old Amp"), 0o700); err != nil {
		t.Fatal(err)
	}
	oldEntry := NewHookContractLockEntry(
		SetupOpts{DataDir: dir, AgentVersion: "0.0.1785875347-gbc402f", AgentExecutable: oldExecutable},
		NewAMPConnector(),
		"old-build",
	)
	// Locks retain nanoseconds while receipts are serialized at whole-second
	// precision. Different evidence in that same serialized tick is an explicit
	// repair and must not be misclassified as older passive evidence.
	writeAmpContractLockForTest(t, dir, oldEntry, now.Add(750*time.Millisecond))

	newExecutable := filepath.Join(dir, "current", "amp.exe")
	if err := os.MkdirAll(filepath.Dir(newExecutable), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(newExecutable, []byte("same-tick current Amp"), 0o700); err != nil {
		t.Fatal(err)
	}
	selection := writeAmpSetupSelectionForTest(
		t,
		dir,
		newExecutable,
		"0.0.1785875347-gbc402f",
		"0.0.1785875347",
		now,
		now.Add(agentSelectionMaxLifetime),
	)

	if previous := LoadHookContractLockEntry(dir, "amp"); previous.Connector != "" {
		t.Fatalf("same-tick explicit Amp selection did not supersede old lock: %+v", previous)
	}
	if got := LoadCachedAgentVersion(dir, "amp"); got != selection.RawVersion {
		t.Fatalf("same-tick selected version = %q, want %q", got, selection.RawVersion)
	}
	if got := LoadCachedAgentExecutable(dir, "amp"); !sameCodexExecutablePath(got, newExecutable) {
		t.Fatalf("same-tick selected executable = %q, want %q", got, newExecutable)
	}
}

func TestAmpAuthorityNeverFallsBackToAnotherConnectorCacheOrReceipt(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("protected Amp setup selections are native-Windows authority")
	}
	dir := testenv.PrivateTempDir(t)
	now := time.Now().UTC().Truncate(time.Second)
	foreignExecutable := filepath.Join(dir, "opencode.exe")
	if err := atomicWriteFile(foreignExecutable, []byte("foreign connector"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, digest, ok := setupSelectedAgentExecutableEvidence(foreignExecutable)
	if !ok {
		t.Fatal("could not hash foreign connector fixture")
	}
	receipt := agentSelectionReceipt{
		SchemaVersion: agentSelectionSchemaVersion,
		UpdatedAt:     now.Format(time.RFC3339),
		Selections: map[string]agentSelectionEvidence{
			"opencode": {
				Connector: "opencode", Source: "setup-selected", Executable: foreignExecutable,
				RawVersion: "opencode 2.1.4", NormalizedVersion: "2.1.4", SHA256: digest,
				SelectedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(agentSelectionMaxLifetime).Format(time.RFC3339),
			},
		},
	}
	receiptBody, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(filepath.Join(dir, agentSelectionFile), receiptBody, 0o600); err != nil {
		t.Fatal(err)
	}
	cacheBody := []byte(`{"agents":{"copilot":{"version":"1.0.78","binary_path":"C:\\stale\\copilot.exe"}}}`)
	if err := atomicWriteFile(filepath.Join(dir, "agent_discovery.json"), cacheBody, 0o600); err != nil {
		t.Fatal(err)
	}

	if got := LoadCachedAgentVersion(dir, "amp"); got != "" {
		t.Fatalf("Amp consumed foreign cached version %q", got)
	}
	if got := LoadCachedAgentExecutable(dir, "amp"); got != "" {
		t.Fatalf("Amp consumed foreign cached executable %q", got)
	}
}

func writeCodexSetupSelectionForTest(
	t *testing.T,
	dir string,
	executable string,
	rawVersion string,
	normalizedVersion string,
	selectedAt time.Time,
	expiresAt time.Time,
) agentSelectionEvidence {
	t.Helper()
	_, digest, ok := setupSelectedAgentExecutableEvidence(executable)
	if !ok {
		t.Fatal("could not hash fixture Codex executable")
	}
	selection := agentSelectionEvidence{
		Connector:         "codex",
		Source:            "setup-selected",
		Executable:        executable,
		RawVersion:        rawVersion,
		NormalizedVersion: normalizedVersion,
		SHA256:            digest,
		SelectedAt:        selectedAt.Format(time.RFC3339),
		ExpiresAt:         expiresAt.Format(time.RFC3339),
	}
	receipt := agentSelectionReceipt{
		SchemaVersion: agentSelectionSchemaVersion,
		UpdatedAt:     selectedAt.Format(time.RFC3339),
		Selections:    map[string]agentSelectionEvidence{"codex": selection},
	}
	body, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(filepath.Join(dir, agentSelectionFile), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return selection
}

func writeCodexContractLockForTest(
	t *testing.T,
	dir string,
	entry HookContractLockEntry,
	updatedAt time.Time,
) {
	t.Helper()
	entry.UpdatedAt = updatedAt.Format(time.RFC3339)
	lock := hookContractLock{
		Version:    hookContractLockVersion,
		UpdatedAt:  updatedAt.Format(time.RFC3339),
		Connectors: map[string]HookContractLockEntry{"codex": entry},
	}
	body, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(filepath.Join(dir, hookContractLockFile), body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFreshCodexSetupSelectionRepairsLegacyLockAndBecomesAuthoritative(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("protected Codex setup selections are native-Windows authority")
	}
	dir := testenv.PrivateTempDir(t)
	executable := filepath.Join(dir, "codex.exe")
	if err := atomicWriteFile(executable, []byte("replacement-codex-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	writeCodexContractLockForTest(t, dir, HookContractLockEntry{
		Connector:              "codex",
		RawAgentVersion:        "codex-cli 0.144.0-alpha.4",
		NormalizedAgentVersion: "0.144.0",
		ContractID:             "codex-hooks-v3-generic",
		CompatibilityStatus:    HookCompatibilityKnown,
	}, now.Add(-time.Minute))
	selection := writeCodexSetupSelectionForTest(
		t, dir, executable, "codex-cli 0.144.3", "0.144.3", now, now.Add(agentSelectionMaxLifetime),
	)

	if previous := LoadHookContractLockEntry(dir, "codex"); previous.Connector != "" {
		t.Fatalf("fresh explicit repair exposed stale lock to drift gate: %+v", previous)
	}
	if got := LoadCachedAgentVersion(dir, "codex"); got != selection.RawVersion {
		t.Fatalf("repair version = %q, want %q", got, selection.RawVersion)
	}
	if got := LoadCachedAgentExecutable(dir, "codex"); !sameCodexExecutablePath(got, executable) {
		t.Fatalf("repair executable = %q, want %q", got, executable)
	}
	opts := SetupOpts{DataDir: dir, AgentVersion: selection.RawVersion, AgentExecutable: executable}
	if _, err := validateCodexPolicyExecutable(opts); err != nil {
		t.Fatalf("fresh explicit repair evidence failed policy validation: %v", err)
	}

	entry := NewHookContractLockEntry(opts, NewCodexConnector(), "test-build")
	if err := SaveFreshHookContractLockEntry(dir, entry); err != nil {
		t.Fatalf("persist repaired Codex lock: %v", err)
	}
	sealed := LoadHookContractLockEntry(dir, "codex")
	if !validCodexAgentExecutableEvidence(sealed) ||
		sealed.RawAgentVersion != selection.RawVersion ||
		!sameCodexExecutablePath(sealed.AgentExecutable, executable) ||
		sealed.AgentExecutableSHA256 != selection.SHA256 {
		t.Fatalf("repaired lock did not regain authority: %+v", sealed)
	}
}

func TestNewerCodexSetupSelectionSupersedesOlderValidLock(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("protected Codex setup selections are native-Windows authority")
	}
	dir := testenv.PrivateTempDir(t)
	now := time.Now().UTC().Truncate(time.Second)

	lockedExecutable := filepath.Join(dir, "old", "codex.exe")
	if err := os.MkdirAll(filepath.Dir(lockedExecutable), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(lockedExecutable, []byte("old-locked-codex-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	locked := NewHookContractLockEntry(
		SetupOpts{
			DataDir:         dir,
			AgentVersion:    "codex-cli 0.144.0-alpha.4",
			AgentExecutable: lockedExecutable,
		},
		NewCodexConnector(),
		"old-build",
	)
	writeCodexContractLockForTest(t, dir, locked, now.Add(-2*time.Minute))

	selectedExecutable := filepath.Join(dir, "current", "codex.exe")
	if err := os.MkdirAll(filepath.Dir(selectedExecutable), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(selectedExecutable, []byte("current-selected-codex-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	selection := writeCodexSetupSelectionForTest(
		t,
		dir,
		selectedExecutable,
		"codex-cli 0.144.3",
		"0.144.3",
		now,
		now.Add(agentSelectionMaxLifetime),
	)

	if previous := LoadHookContractLockEntry(dir, "codex"); previous.Connector != "" {
		t.Fatalf("newer explicit selection did not supersede older valid lock: %+v", previous)
	}
	if got := LoadCachedAgentVersion(dir, "codex"); got != selection.RawVersion {
		t.Fatalf("selected version = %q, want %q", got, selection.RawVersion)
	}
	if got := LoadCachedAgentExecutable(dir, "codex"); !sameCodexExecutablePath(got, selectedExecutable) {
		t.Fatalf("selected executable = %q, want %q", got, selectedExecutable)
	}
	if _, err := validateCodexPolicyExecutable(SetupOpts{
		DataDir:         dir,
		AgentVersion:    selection.RawVersion,
		AgentExecutable: selectedExecutable,
	}); err != nil {
		t.Fatalf("newer explicit selection failed policy validation: %v", err)
	}
}

func TestNewerCodexLockRejectsStaleSetupSelection(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("protected Codex setup selections are native-Windows authority")
	}
	dir := testenv.PrivateTempDir(t)
	lockedExecutable := filepath.Join(dir, "codex.exe")
	if err := atomicWriteFile(lockedExecutable, []byte("authoritative-codex-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	locked := NewHookContractLockEntry(
		SetupOpts{DataDir: dir, AgentVersion: "codex-cli 0.144.3", AgentExecutable: lockedExecutable},
		NewCodexConnector(),
		"test-build",
	)
	writeCodexContractLockForTest(t, dir, locked, now.Add(-time.Minute))

	staleExecutable := filepath.Join(dir, "stale", "codex.exe")
	if err := os.MkdirAll(filepath.Dir(staleExecutable), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(staleExecutable, []byte("stale-codex-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeCodexSetupSelectionForTest(
		t,
		dir,
		staleExecutable,
		"codex-cli 0.144.0-alpha.4",
		"0.144.0",
		now.Add(-2*time.Minute),
		now.Add(5*time.Minute),
	)

	if got := LoadCachedAgentVersion(dir, "codex"); got != locked.RawAgentVersion {
		t.Fatalf("stale receipt replaced newer lock version: %q", got)
	}
	if got := LoadCachedAgentExecutable(dir, "codex"); !sameCodexExecutablePath(got, lockedExecutable) {
		t.Fatalf("stale receipt replaced newer lock executable: %q", got)
	}
	if got := LoadHookContractLockEntry(dir, "codex"); !validCodexAgentExecutableEvidence(got) {
		t.Fatalf("stale receipt hid authoritative lock: %+v", got)
	}
}

func TestInvalidCodexSetupSelectionsDoNotRepairLegacyLock(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("protected Codex setup selections are native-Windows authority")
	}
	for _, test := range []struct {
		name  string
		write func(*testing.T, string, string, time.Time)
	}{
		{
			name: "expired",
			write: func(t *testing.T, dir, executable string, now time.Time) {
				writeCodexSetupSelectionForTest(
					t, dir, executable, "codex-cli 0.144.3", "0.144.3",
					now.Add(-20*time.Minute), now.Add(-5*time.Minute),
				)
			},
		},
		{
			name: "malformed",
			write: func(t *testing.T, dir, _ string, _ time.Time) {
				if err := atomicWriteFile(filepath.Join(dir, agentSelectionFile), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := testenv.PrivateTempDir(t)
			executable := filepath.Join(dir, "codex.exe")
			if err := atomicWriteFile(executable, []byte("fixture-codex-binary"), 0o700); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			writeCodexContractLockForTest(t, dir, HookContractLockEntry{
				Connector:              "codex",
				RawAgentVersion:        "codex-cli 0.144.0-alpha.4",
				NormalizedAgentVersion: "0.144.0",
				ContractID:             "codex-hooks-v3-generic",
				CompatibilityStatus:    HookCompatibilityKnown,
			}, now.Add(-time.Minute))
			test.write(t, dir, executable, now)

			if got := LoadCachedAgentVersion(dir, "codex"); got != "" {
				t.Fatalf("invalid receipt repaired legacy version: %q", got)
			}
			if got := LoadCachedAgentExecutable(dir, "codex"); got != "" {
				t.Fatalf("invalid receipt repaired legacy executable: %q", got)
			}
			if got := LoadHookContractLockEntry(dir, "codex"); got.Connector != "codex" {
				t.Fatalf("invalid receipt hid fail-closed legacy lock: %+v", got)
			}
		})
	}
}

func TestExistingCodexLockWithoutExecutableEvidenceFailsClosed(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("protected Codex lock authority is native-Windows-only")
	}
	dir := testenv.PrivateTempDir(t)
	now := time.Now().UTC().Format(time.RFC3339)
	lock := hookContractLock{
		Version:   hookContractLockVersion,
		UpdatedAt: now,
		Connectors: map[string]HookContractLockEntry{
			"codex": {
				Connector:              "codex",
				RawAgentVersion:        "codex 0.144.3",
				NormalizedAgentVersion: "0.144.3",
				ContractID:             "codex-hooks-v3-generic",
				CompatibilityStatus:    HookCompatibilityKnown,
				UpdatedAt:              now,
			},
		},
	}
	body, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(filepath.Join(dir, hookContractLockFile), body, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LoadCachedAgentVersion(dir, "codex"); got != "" {
		t.Fatalf("legacy lock returned version %q", got)
	}
	if got := LoadCachedAgentExecutable(dir, "codex"); got != "" {
		t.Fatalf("legacy lock returned executable %q", got)
	}
}

func TestProtectedCodexLockIsRuntimeExecutableAuthority(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("protected Codex lock authority is native-Windows-only")
	}
	dir := testenv.PrivateTempDir(t)
	executable := filepath.Join(dir, "codex.exe")
	if err := atomicWriteFile(executable, []byte("locked-codex-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	entry := NewHookContractLockEntry(
		SetupOpts{DataDir: dir, AgentVersion: "codex 0.144.3", AgentExecutable: executable},
		NewCodexConnector(),
		"test-build",
	)
	lock := hookContractLock{
		Version:    hookContractLockVersion,
		UpdatedAt:  time.Now().UTC().Format(time.RFC3339),
		Connectors: map[string]HookContractLockEntry{"codex": entry},
	}
	body, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(filepath.Join(dir, hookContractLockFile), body, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LoadCachedAgentVersion(dir, "codex"); got != "codex 0.144.3" {
		t.Fatalf("locked version = %q", got)
	}
	if got := LoadCachedAgentExecutable(dir, "codex"); !sameCodexExecutablePath(got, executable) {
		t.Fatalf("locked executable = %q, want %q", got, executable)
	}
}

func TestAgentUnchangedSinceLock(t *testing.T) {
	admitted := HookContractLockEntry{Connector: "claudecode", RawAgentVersion: "Claude Code v0.0.1"}
	if AgentUnchangedSinceLock(HookContractLockEntry{}, "Claude Code v0.0.1") {
		t.Fatal("a missing lock must not claim an unchanged agent")
	}
	if !AgentUnchangedSinceLock(admitted, "Claude Code v0.0.1") {
		t.Fatal("the same raw agent version must count as unchanged")
	}
	if AgentUnchangedSinceLock(admitted, "Claude Code v0.0.2") {
		t.Fatal("a different agent version must count as changed")
	}
	amp := HookContractLockEntry{Connector: "amp", RawAgentVersion: "0.0.1760000000-g1234567 (released 2026-01-01T00:00:00.000Z, 2h ago)"}
	if !AgentUnchangedSinceLock(amp, "0.0.1760000000-g1234567 (released 2026-01-01T00:00:00.000Z, 3d ago)") {
		t.Fatal("Amp's release-age annotation must not count as an agent change")
	}
}

// Devin 3000.11.3 is pinned on Linux only; Windows and macOS keep
// the build their lanes were reviewed against.
func TestDevinContractPinsArePerOS(t *testing.T) {
	// 3000.11.3 is tested on Linux only; macOS and Windows accept it as an
	// untested newer version, and exact-range (Secure Client) mode refuses it.
	for goos, wantUntested := range map[string]bool{"linux": false, "darwin": true, "windows": true} {
		got := resolveHookContractForOS("devin", "3000.11.3", goos)
		if got.Status != HookCompatibilityKnown || got.UntestedVersion != wantUntested || got.Contract.ContractID != "devin-hooks-v1" {
			t.Fatalf("devin 3000.11.3 on %s: %+v, want known untested=%v", goos, got, wantUntested)
		}
		strict := resolveHookContractForOSMode("devin", "3000.11.3", goos, true).Status
		if want := map[bool]string{false: HookCompatibilityKnown, true: HookCompatibilityUnknown}[wantUntested]; strict != want {
			t.Fatalf("devin 3000.11.3 on %s strict: status %s, want %s", goos, strict, want)
		}
		if got := resolveHookContractForOS("devin", "3000.4.25", goos).Status; got != HookCompatibilityKnown {
			t.Fatalf("devin 3000.4.25 on %s: status %s", goos, got)
		}
		// 3000.10.48 (Devin Desktop 3.10's bundled CLI) is untested on every
		// OS, between the Linux pins; below the 3000.4.25 floor stays unknown.
		if got := resolveHookContractForOS("devin", "3000.10.48", goos); got.Status != HookCompatibilityKnown || !got.UntestedVersion || got.Contract.ContractID != "devin-hooks-v1" {
			t.Fatalf("devin 3000.10.48 on %s: %+v, want known untested", goos, got)
		}
		if got := resolveHookContractForOSMode("devin", "3000.10.48", goos, true).Status; got != HookCompatibilityUnknown {
			t.Fatalf("devin 3000.10.48 on %s strict: status %s", goos, got)
		}
		if got := resolveHookContractForOS("devin", "3000.4.24", goos).Status; got != HookCompatibilityUnknown {
			t.Fatalf("devin 3000.4.24 on %s: status %s", goos, got)
		}
	}
}

// GAP-1726: a Hermes git build is an untested newer build of the newest
// contract; the commit hash is never read as a version (it gave 5.0.0).
func TestHookContractGitBuildVersion(t *testing.T) {
	got := ResolveHookContract("hermes", "Hermes Agent vgit.5bba024 (2026.9.24) \u00b7 upstream 5bba024d")
	if got.Status != HookCompatibilityKnown || !got.UntestedVersion || got.Contract.ContractID != "hermes-hooks-v2" ||
		got.NormalizedVersion != "" || strings.Contains(got.Reason, "5.0.0") || !strings.Contains(got.Reason, "git build") {
		t.Fatalf("hermes git build = %+v", got)
	}
	if strict := ResolveHookContractStrict("hermes", "Hermes Agent vgit.5bba024 (2026.9.24)"); strict.Status != HookCompatibilityUnknown {
		t.Fatalf("strict hermes git build = %+v", strict)
	}
	if got := ResolveHookContract("hermes", "Hermes Agent v0.21.5+4977"); got.UntestedVersion || got.NormalizedVersion != "0.21.5" {
		t.Fatalf("hermes release = %+v", got)
	}
}

// The best-effort union keeps the default's ContractID, so it must not pull in
// events of a contract gated above the default's range: an unversioned Claude
// Code setup renders exactly the v1 matrix a pin of claudecode-hooks-v1
// verifies (no v2-only DirectoryAdded).
func TestBestEffortHookContractExcludesNewerGatedContracts(t *testing.T) {
	fallback := BestEffortHookContract(ResolveHookContract("claudecode", ""))
	pinned, ok := hookContractByID("claudecode", fallback.ContractID)
	if !ok || fallback.ContractID != "claudecode-hooks-v1" {
		t.Fatalf("fallback=%s registered=%t, want claudecode-hooks-v1", fallback.ContractID, ok)
	}
	if strings.Join(fallback.Events, ",") != strings.Join(pinned.Events, ",") {
		t.Fatalf("unversioned events=%v, want the pinned v1 events %v", fallback.Events, pinned.Events)
	}
	for _, event := range fallback.Events {
		if event == "DirectoryAdded" {
			t.Fatal("unversioned Claude Code contract includes v2-only DirectoryAdded")
		}
	}
	groups, err := claudeCodeHookGroupsForSetup(SetupOpts{})
	if err != nil || len(groups) != len(hookGroups) {
		t.Fatalf("unversioned setup groups=%d err=%v, want %d", len(groups), err, len(hookGroups))
	}
}

func TestUntestedNewerVersionPolicy(t *testing.T) {
	got := ResolveHookContract("hermes", "Hermes Agent v0.30.1")
	if got.Status != HookCompatibilityKnown || !got.UntestedVersion || got.Contract.ContractID != "hermes-hooks-v2" ||
		got.NewestTestedVersion != "<0.23.6" || !strings.HasPrefix(got.Reason, UntestedNewerVersionReasonPrefix) {
		t.Fatalf("hermes 0.30.1 = %+v", got)
	}
	if strict := ResolveHookContractStrict("hermes", "Hermes Agent v0.30.1"); strict.Status != HookCompatibilityUnknown || strict.Contract.ContractID != "" {
		t.Fatalf("strict hermes 0.30.1 = %+v", strict)
	}

	saved := knownBrokenAgentVersions
	t.Cleanup(func() { knownBrokenAgentVersions = saved })
	knownBrokenAgentVersions = map[string][]KnownBrokenAgentVersion{
		"hermes": {{Min: "0.30.0", Max: "0.31.0", Reason: "pre_tool_call payload renamed", Issue: "https://example.invalid/1"}},
	}
	broken := ResolveHookContract("hermes", "Hermes Agent v0.30.1")
	if broken.Status != HookCompatibilityUnknown || !strings.Contains(broken.Reason, "known broken") {
		t.Fatalf("known-broken hermes 0.30.1 = %+v", broken)
	}
	knownBrokenAgentVersions = saved

	previous := HookContractLockEntry{Connector: "hermes", RawAgentVersion: "Hermes Agent v0.21.0", NormalizedAgentVersion: "0.21.0", ContractID: "hermes-hooks-v2", CompatibilityStatus: HookCompatibilityKnown}
	current := HookContractLockEntry{Connector: "hermes", RawAgentVersion: "Hermes Agent v0.30.1", NormalizedAgentVersion: "0.30.1", ContractID: "hermes-hooks-v2", CompatibilityStatus: got.Status}
	if !HookContractCompatibilityDrifted(previous, current) || !HookContractAgentUpdateAdmitted(previous, current) {
		t.Fatal("a compatible agent update must drift and be admitted")
	}
	sameAgent := previous
	sameAgent.ContractID = "hermes-hooks-retired"
	if HookContractAgentUpdateAdmitted(sameAgent, HookContractLockEntry{Connector: "hermes", RawAgentVersion: previous.RawAgentVersion, NormalizedAgentVersion: previous.NormalizedAgentVersion, ContractID: "hermes-hooks-v2", CompatibilityStatus: HookCompatibilityKnown}) {
		t.Fatal("a contract change without an agent update must not be admitted as one")
	}
	current.CompatibilityStatus, current.ContractID = HookCompatibilityUnknown, ""
	if HookContractAgentUpdateAdmitted(previous, current) {
		t.Fatal("an update to an unknown version must not be admitted")
	}
	SetStrictHookContractResolution(true)
	t.Cleanup(func() { SetStrictHookContractResolution(false) })
	current.CompatibilityStatus, current.ContractID = HookCompatibilityKnown, "hermes-hooks-v2"
	if HookContractAgentUpdateAdmitted(previous, current) {
		t.Fatal("strict mode must refuse agent updates as before")
	}
	if strict := ResolveHookContract("hermes", "Hermes Agent v0.30.1"); strict.Status != HookCompatibilityUnknown {
		t.Fatalf("strict-mode hermes 0.30.1 = %+v", strict)
	}
}

// TestHookProfileResolvesForSetupOptsGOOS pins SetupOpts.GOOS: a profile for
// an agent that runs on another OS (an OpenShell sandbox is always linux)
// takes that OS's contract adjustments, whatever this host runs. Devin is
// pinned to its reviewed 3000.4.25 build on Windows and macOS only; strict
// resolution keeps a version outside that pin unknown there instead of
// admitting it as an untested newer one.
func TestHookProfileResolvesForSetupOptsGOOS(t *testing.T) {
	SetStrictHookContractResolution(true)
	t.Cleanup(func() { SetStrictHookContractResolution(false) })
	conn := NewDevinConnector()
	for _, tc := range []struct {
		goos       string
		version    string
		wantStatus string
	}{
		{"linux", "3000.11.3", HookCompatibilityKnown},
		{"darwin", "3000.11.3", HookCompatibilityUnknown},
		{"windows", "3000.11.3", HookCompatibilityUnknown},
		{"windows", "3000.4.25", HookCompatibilityKnown},
		{"Linux", "3000.11.3", HookCompatibilityKnown},
	} {
		opts := SetupOpts{APIAddr: "127.0.0.1:18970", AgentVersion: tc.version, GOOS: tc.goos}
		profile := conn.HookProfile(opts)
		if profile.CompatibilityStatus != tc.wantStatus {
			t.Errorf("%s %s: status = %q, want %q", tc.goos, tc.version, profile.CompatibilityStatus, tc.wantStatus)
		}
		if spec := correlationSpecForOptions("devin", opts); tc.wantStatus == HookCompatibilityKnown &&
			spec.CompatibilityStatus == HookCompatibilityUnknown {
			t.Errorf("%s %s: correlation spec fell back: %+v", tc.goos, tc.version, spec)
		}
	}
	// A pinned contract is looked up for the target OS too.
	pinned := conn.HookProfile(SetupOpts{AgentVersion: "3000.11.3", HookContractID: "devin-hooks-v1", GOOS: "windows"})
	if pinned.ContractID != "devin-hooks-v1" || pinned.CompatibilityStatus != HookCompatibilityUnknown {
		t.Fatalf("pinned windows profile = %q/%q", pinned.ContractID, pinned.CompatibilityStatus)
	}
	// Empty GOOS keeps the host behaviour.
	host := conn.HookProfile(SetupOpts{APIAddr: "127.0.0.1:18970", AgentVersion: "3000.11.3"})
	if want := runtime.GOOS != "windows" && runtime.GOOS != "darwin"; (host.CompatibilityStatus == HookCompatibilityKnown) != want {
		t.Fatalf("host profile status = %q on %s", host.CompatibilityStatus, runtime.GOOS)
	}
}

func TestHookContractsCoverHookEndpoints(t *testing.T) {
	reg := NewDefaultRegistry()
	for _, name := range []string{"codex", "claudecode", "hermes", "cursor", "devin", "copilot", "antigravity", "opencode", "amp"} {
		conn, ok := reg.Get(name)
		if !ok {
			t.Fatalf("registry missing %s", name)
		}
		if _, ok := conn.(HookEndpoint); !ok {
			t.Fatalf("%s must expose HookEndpoint", name)
		}
		contracts := KnownHookContracts(name)
		if len(contracts) == 0 {
			t.Fatalf("%s has no hook contracts", name)
		}
		for _, contract := range contracts {
			if contract.ContractID == "" {
				t.Fatalf("%s contract missing id", name)
			}
			if len(contract.Events) == 0 {
				t.Fatalf("%s contract %s missing events", name, contract.ContractID)
			}
			if len(contract.AIDSurfaces) == 0 {
				t.Fatalf("%s contract %s missing AID surfaces", name, contract.ContractID)
			}
			directResponse := name == "amp"
			if contract.ResponseFieldName == "" && !directResponse {
				t.Fatalf("%s contract %s missing response field", name, contract.ContractID)
			}
			if directResponse && contract.ResponseFieldName != "" {
				t.Fatalf("%s contract %s must return its policy verdict directly, not through %q", name, contract.ContractID, contract.ResponseFieldName)
			}
			if err := ValidateToolCallLifecycleContract(contract.ToolCallLifecycle, contract.Events); err != nil {
				t.Fatalf("%s contract %s has invalid tool-call lifecycle: %v", name, contract.ContractID, err)
			}
		}
	}
}

// The lock entry records the locations the connector resolved for this
// setup: its hook config, its hook script and each surface's paths.
func TestHookContractLockEntryIncludesResolvedLocations(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	testenv.SetHome(t, home)
	conn := NewCursorConnector()
	opts := SetupOpts{
		DataDir: filepath.Join(dir, "dc"),
		APIAddr: "127.0.0.1:18970",
	}

	entry := NewHookContractLockEntry(opts, conn, "test-build")
	caps := conn.Capabilities(opts)
	if want := conn.HookCapabilities(opts).ConfigPath; want == "" || !stringInSlice(entry.Locations.HookConfigPaths, want) {
		t.Fatalf("HookConfigPaths=%v want %q", entry.Locations.HookConfigPaths, want)
	}
	if !stringInSlice(entry.Locations.HookScriptPaths, filepath.Join(opts.DataDir, "hooks", "cursor-hook.sh")) {
		t.Fatalf("HookScriptPaths=%v", entry.Locations.HookScriptPaths)
	}
	if got := entry.Locations.Surfaces["mcp"].ConfigPaths; len(got) == 0 || !sameStrings(got, uniqueNonEmptyStrings(caps.MCP.ConfigPaths)) {
		t.Fatalf("mcp config paths=%v want %v", got, caps.MCP.ConfigPaths)
	}
	if got := entry.Locations.Surfaces["skills"].ReadPaths; len(got) == 0 || !sameStrings(got, uniqueNonEmptyStrings(caps.Skills.ReadPaths)) {
		t.Fatalf("skill read paths=%v want %v", got, caps.Skills.ReadPaths)
	}
	for _, path := range entry.Locations.Surfaces["mcp"].ConfigPaths {
		if !strings.HasPrefix(path, home) {
			t.Fatalf("mcp path %q is not under the bound home %q", path, home)
		}
	}
	if entry.Locations.Surfaces["plugins"].Supported != caps.Plugins.Supported {
		t.Fatalf("plugins surface = %+v, capability %+v", entry.Locations.Surfaces["plugins"], caps.Plugins)
	}
}
