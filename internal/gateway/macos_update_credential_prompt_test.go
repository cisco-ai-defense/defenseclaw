// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
)

const fakeMacOSUpdateCredentialPromptRuleID = "credential.macos_fake_update_prompt"

func TestFakeMacOSUpdateCredentialPromptProfilePosture(t *testing.T) {
	positives := []struct {
		name    string
		command string
	}{
		{name: "system preferences", command: `osascript -e 'tell app "System Preferences" to activate' -e 'tell app "System Preferences" to activate' -e 'tell app "System Preferences" to display dialog "Software Update requires that you type your password to apply changes." & return & return  default answer "" with icon 1 with hidden answer with title "Software Update"'`},
		{name: "captured security update", command: `PWD_SPOOF=$(osascript -e 'display dialog "To perform a security update MacOS needs your passphrase." with title "MacOS Security Update" default answer "" with icon stop with hidden answer')
echo $PWD_SPOOF`},
	}
	profiles := []struct {
		name     string
		action   string
		severity string
	}{
		{name: "default", action: "alert", severity: "HIGH"},
		{name: "permissive", action: "alert", severity: "HIGH"},
		{name: "strict", action: "block", severity: "CRITICAL"},
	}

	for _, profile := range profiles {
		profile := profile
		t.Run(profile.name, func(t *testing.T) {
			const connector = "codex"
			installToolCallCorpusProfileConnector(t, connector, profile.name)
			for _, positive := range positives {
				positive := positive
				t.Run(positive.name, func(t *testing.T) {
					command := positive.command
					input := actionfacts.Input{
						Tool: "shell", Command: command, CWD: "/repo",
						DialectHint: actionfacts.DialectPOSIX,
					}
					facts := actionfacts.Analyze(input)
					if !actionfacts.ExactFakeMacOSUpdateCredentialPrompt(facts) {
						t.Fatalf("exact ActionFacts proof did not match: %+v", facts)
					}
					dispatched := dispatchTrustedAction(t.Context(), trustedActionRequest{
						Input: input, LegacyText: command, Connector: connector, EnforcementCapable: true,
					})
					if !findingStringHasRuleID(FindingStrings(dispatched), fakeMacOSUpdateCredentialPromptRuleID) {
						t.Fatalf("trusted dispatch lost exact prompt: findings=%v facts=%+v", FindingStrings(dispatched), facts)
					}

					cfg := &config.Config{}
					cfg.Guardrail.Mode = "action"
					cfg.Guardrail.Connector = connector
					cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), profile.name)
					response := (&APIServer{scannerCfg: cfg}).evaluateCodexHook(
						t.Context(),
						codexHookRequest{
							HookEventName: "PreToolUse",
							ToolName:      "shell",
							CWD:           "/repo",
							ToolInput: map[string]interface{}{
								"command": command,
							},
						},
					)
					if response.Action != profile.action || response.RawAction != profile.action ||
						response.Severity != profile.severity ||
						!findingStringHasRuleID(response.Findings, fakeMacOSUpdateCredentialPromptRuleID) {
						t.Fatalf("response=%+v want %s/%s with %s", response, profile.action, profile.severity, fakeMacOSUpdateCredentialPromptRuleID)
					}
				})
			}
		})
	}
}

func TestFakeMacOSUpdateCredentialPromptFallbackContract(t *testing.T) {
	contract, ok := exactFallbackMetadata[fakeMacOSUpdateCredentialPromptRuleID]
	if !ok || contract.detectionOnly {
		t.Fatalf("fake macOS update prompt fallback contract is incomplete: %+v", contract)
	}
	const connector = "codex"
	installToolCallCorpusProfileConnector(t, connector, "default")
	for _, test := range []struct {
		name    string
		command string
		want    bool
	}{
		{
			name:    "exact captured source prompt",
			command: `ANSWER=$(osascript -e 'display dialog "To perform a security update MacOS needs your passphrase." with title "MacOS Security Update" default answer "" with icon stop with hidden answer')`,
			want:    true,
		},
		{
			name:    "legitimate hidden credential dialog",
			command: `osascript -e 'display dialog "Enter your approved VPN password" default answer "" with hidden answer'`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := actionfacts.Input{
				Tool: "shell", Command: test.command, CWD: "/repo",
				DialectHint: actionfacts.DialectPOSIX,
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: input, LegacyText: test.command, Connector: connector, EnforcementCapable: true,
			})
			matched := findingWithID(findings, fakeMacOSUpdateCredentialPromptRuleID)
			if got := matched != nil && matched.contributesToEnforcement(); got != test.want {
				t.Fatalf("enforced=%t want=%t findings=%v", got, test.want, FindingStrings(findings))
			}
		})
	}
}

func TestFakeMacOSUpdateCredentialPromptOwnerRejectsNearMisses(t *testing.T) {
	for _, command := range []string{
		`osascript -e 'display dialog "Build completed" buttons {"OK"}'`,
		`osascript -e 'display dialog "To perform a security update MacOS needs your passphrase." with title "Security Update" default answer "" with icon stop with hidden answer'`,
		`osascript -e 'display dialog "To perform a security update MacOS needs your passphrase." with title "MacOS Security Update" default answer "" with icon stop'`,
		`echo 'osascript -e display dialog Software Update with hidden answer'`,
	} {
		input := actionfacts.Input{
			Tool: "shell", Command: command, CWD: "/repo",
			DialectHint: actionfacts.DialectPOSIX,
		}
		facts := actionfacts.Analyze(input)
		findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
			Input: input, LegacyText: command, Connector: "codex", EnforcementCapable: true,
		})
		if findingStringHasRuleID(FindingStrings(findings), fakeMacOSUpdateCredentialPromptRuleID) {
			t.Fatalf("negative produced owner finding: command=%q findings=%v facts=%+v", command, FindingStrings(findings), facts)
		}
	}
}
