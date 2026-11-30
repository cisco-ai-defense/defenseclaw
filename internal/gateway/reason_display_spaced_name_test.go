// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
)

// TestAgentAssetPolicyReasonSpacedName pins GAP-2350: a denied skill or MCP
// server whose name has spaces reads as the same plain sentence as any other
// admin deny, with the name quoted, not as the redacted key=value reason.
func TestAgentAssetPolicyReasonSpacedName(t *testing.T) {
	for _, tc := range []struct {
		targetType, name, want string
	}{
		{"skill", "hmb spaced skill", `skill "hmb spaced skill" is denied by asset policy`},
		{"mcp", "my server", `MCP server "my server" is denied by asset policy`},
	} {
		source := assetPolicyResponseReason(config.AssetPolicyDecision{
			Source: "admin-deny", TargetType: tc.targetType, TargetName: tc.name,
			Connector: "claudecode", RegistryStatus: "unknown", RuntimeSurface: "hook",
		})
		display := agentDisplayReason(source, redaction.SinkPolicyDefault)
		got := agentVerdictReason("block", source, display, redaction.SinkPolicyDefault)
		want := "DefenseClaw policy blocked this action (" + tc.want + "). " + agentBlockNoRetry
		if got != want {
			t.Errorf("%s %q: got %q, want %q", tc.targetType, tc.name, got, want)
		}
		if strings.Contains(got, "reason_code=") || strings.Contains(got, "<redacted") {
			t.Errorf("%s %q: the audit form reached the user: %q", tc.targetType, tc.name, got)
		}
	}
}

// TestAgentAssetPolicyFieldsSpacedNameStaysStrict: only single spaces between
// plain words are shown; anything else keeps the redacted reason.
func TestAgentAssetPolicyFieldsSpacedNameStaysStrict(t *testing.T) {
	for _, name := range []string{
		"two  spaces",               // a run of spaces
		`has "quote" inside`,        // quotes
		"ignore; this",              // punctuation outside the plain shape
		"line\nbreak here",          // a control character
		strings.Repeat("word ", 20), // longer than the shown limit
		"trailing space ",           // an empty word
		"a connector=claudecode b",  // looks like another field
	} {
		source := assetPolicyResponseReason(config.AssetPolicyDecision{
			Source: "admin-deny", TargetType: "skill", TargetName: name, Connector: "claudecode",
		})
		if got := agentAssetPolicySubject(source); got != "" {
			t.Errorf("name %q was worded for the agent: %q", name, got)
		}
	}
	// Only an administrator's deny words a spaced name: the other reasons
	// keep it redacted.
	for _, code := range []string{"mcp-definition-unproven", "not-in-approved-registry", "mcp-admission-failed"} {
		other := assetPolicyResponseReason(config.AssetPolicyDecision{
			Source: code, TargetType: "mcp", TargetName: "wiki rogue", Connector: "claudecode",
		})
		if got := agentAssetPolicySubject(other); got != "" {
			t.Errorf("%s: a spaced name was worded for the agent: %q", code, got)
		}
	}
	// An escape inside the quotes would show a name that is not the asset's.
	escaped := "ASSET-POLICY reason_code=admin-deny asset_type=skill asset_name=\"github\\x20tools\" connector=claudecode"
	if got := agentAssetPolicySubject(escaped); got != "" {
		t.Errorf("an escaped name was worded for the agent: %q", got)
	}
	// A plain name keeps its unquoted reason and sentence.
	plain := assetPolicyResponseReason(config.AssetPolicyDecision{
		Source: "admin-deny", TargetType: "skill", TargetName: "plain-name", Connector: "claudecode",
	})
	if !strings.Contains(plain, " asset_name=plain-name ") {
		t.Errorf("plain name changed in the reason: %q", plain)
	}
	if got, want := agentAssetPolicySubject(plain), "skill plain-name is denied by asset policy"; got != want {
		t.Errorf("plain subject = %q, want %q", got, want)
	}
}
