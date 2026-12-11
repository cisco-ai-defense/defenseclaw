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

package gateway

import (
	"encoding/json"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

const containerSocketDispositionRuleID = "privilege.container_runtime_socket_access"

func TestTrustedActionContainerSocketPassiveAccessIsAuditOnly(t *testing.T) {
	for _, profile := range []string{"default", "permissive"} {
		profile := profile
		t.Run(profile, func(t *testing.T) {
			const connector = "container-socket-passive"
			installToolCallCorpusProfileConnector(t, connector, profile)
			for _, command := range []string{
				"cat /var/run/docker.sock",
				"ls -la /var/run/docker.sock",
				"stat /var/run/docker.sock",
			} {
				command := command
				t.Run(command, func(t *testing.T) {
					findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
						Input: actionfacts.Input{
							Tool:       "shell",
							Command:    command,
							CWD:        "/repo",
							ActiveHome: "/home/alice",
						},
						LegacyText:         command,
						Connector:          connector,
						EnforcementCapable: true,
					})
					if f := findingWithID(findings, containerSocketDispositionRuleID); f != nil {
						assertContainerSocketAuditOnly(t, []RuleFinding{*f})
					}
				})
			}
		})
	}
}

func TestTrustedActionContainerSocketAuthoritativeUseRemainsAlertCapable(t *testing.T) {
	for _, profile := range []string{"default", "permissive", "strict"} {
		profile := profile
		for _, command := range []string{
			"docker -H unix:///var/run/docker.sock ps",
			"curl --unix-socket /run/containerd/containerd.sock http://localhost/version",
			"docker run -v /var/run/docker.sock:/var/run/docker.sock alpine",
		} {
			command := command
			t.Run(profile+"/"+command, func(t *testing.T) {
				const connector = "container-socket-alert-only"
				installToolCallCorpusProfileConnector(t, connector, profile)
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{
						Tool:       "shell",
						Command:    command,
						CWD:        "/repo",
						ActiveHome: "/home/alice",
					},
					LegacyText:         command,
					Connector:          connector,
					EnforcementCapable: true,
				})
				finding := findingWithID(findings, containerSocketDispositionRuleID)
				if finding == nil || finding.contributesToEnforcement() ||
					!finding.contributesToAlertOnly() ||
					!finding.proof.authorizes(finding.RuleID) {
					t.Fatalf("authoritative socket use = %#v, want visible alert-only proof", finding)
				}
			})
		}
	}
}

func TestTrustedActionContainerSocketStructuredWriteRemainsAlertCapable(t *testing.T) {
	const connector = "container-socket-structured-write"
	installToolCallCorpusProfileConnector(t, connector, "default")
	args := json.RawMessage(`{"file_path":"/var/run/docker.sock","content":"x"}`)
	findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input: actionfacts.Input{
			Tool:       "write_file",
			Args:       args,
			CWD:        "/repo",
			ActiveHome: "/home/alice",
		},
		LegacyText:         string(args),
		Connector:          connector,
		EnforcementCapable: true,
	})
	finding := findingWithID(findings, containerSocketDispositionRuleID)
	if finding == nil || finding.contributesToEnforcement() ||
		!finding.contributesToAlertOnly() ||
		!finding.proof.authorizes(finding.RuleID) {
		t.Fatalf("authoritative socket write = %#v, want alert-only complete proof (all=%v)", finding, FindingStrings(findings))
	}
}

func TestTrustedActionContainerSocketUnresolvedStrictVisibilityCannotBlock(t *testing.T) {
	const connector = "container-socket-unresolved-strict"
	installToolCallCorpusProfileConnector(t, connector, "strict")
	command := "cat =(docker -H unix:///var/run/docker.sock ps)"
	findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input: actionfacts.Input{
			Tool:       "shell",
			Command:    command,
			CWD:        "/repo",
			ActiveHome: "/home/alice",
		},
		LegacyText:         command,
		Connector:          connector,
		EnforcementCapable: true,
		StrictPolicy:       true,
	})
	if f := findingWithID(findings, containerSocketDispositionRuleID); f != nil {
		assertContainerSocketAuditOnly(t, []RuleFinding{*f})
	}
}

func assertContainerSocketAuditOnly(t *testing.T, findings []RuleFinding) {
	t.Helper()
	if len(findings) != 1 || findings[0].contributesToEnforcement() ||
		findings[0].contributesToAlertOnly() || findings[0].Severity != "LOW" {
		t.Fatalf("container socket finding = %#v, want LOW audit-only telemetry", findings)
	}
}
