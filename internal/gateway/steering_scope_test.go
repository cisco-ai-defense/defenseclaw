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
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

const steeringDeleteCall = `{"hook_event_name":"PreToolUse","session_id":"steer-scope","cwd":"/repo","tool_name":"Bash","tool_input":{"command":"rm -rf ~/"}}`

// An operator's steering for one connector, one profile, or one connector of a
// profile reaches the blocks of that scope alone: every other connector and
// person reads the approved path of their own scope, never someone else's.
func TestScopedSteeringReachesOnlyItsScope(t *testing.T) {
	steeringTestHome(t)
	stubProfileSources(t)
	resetConnectorRuleCategories(t)
	const (
		codexPath         = "Move the folder to the Codex team's trash directory."
		contractorPath    = "Ask the contractor desk to remove the folder."
		contractorOnCodex = "Ask the Codex contractor desk to remove the folder."
	)
	raw := []byte(`config_version: 9
guardrail:
  enabled: true
  mode: action
  rules: {steering_enabled: true}
  connectors:
    codex: {rules: {steering: [{id: OPS-CODEX, finding_pattern: CMD-RM-RF, instead: "` + codexPath + `"}]}}
    claudecode: {mode: action}
  profiles:
    contractors:
      mode: action
      rules: {steering: [{id: OPS-CONTRACTORS, finding_pattern: CMD-RM-RF, instead: "` + contractorPath + `"}]}
      connectors:
        codex: {rules: {steering: [{id: OPS-CONTRACTORS-CODEX, finding_pattern: CMD-RM-RF, instead: "` + contractorOnCodex + `"}]}}
    staff: {mode: action}
  profile_assignments:
    - {profile: contractors, match: {users: [alice]}}
    - {profile: staff, match: {users: [bob]}}
`)
	cfg, err := config.LoadRuntimeV8FromBytes("config.yaml", raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Guardrail.RulePackDir = ""
	generation := identityGeneration(t, cfg)
	generation.N = 1
	builtin := builtinSteeringEntry(t, "STEER-RECURSIVE-DELETE").Instead
	for _, tc := range []struct{ user, connector, want string }{
		{"", "codex", codexPath},
		{"", "claudecode", builtin},
		{"alice", "codex", contractorOnCodex},
		{"alice", "claudecode", contractorPath},
		{"bob", "codex", codexPath},
		{"bob", "claudecode", builtin},
	} {
		t.Run(fmt.Sprintf("%q on %s", tc.user, tc.connector), func(t *testing.T) {
			api := &APIServer{scannerCfg: cfg}
			api.SetGenerationSource(func() *Generation { return generation })
			ctx := t.Context()
			if tc.user != "" {
				ctx = context.WithValue(ctx, testVerifiedSubjectKey{}, profileSubject{UserID: "70001", UserName: tc.user})
			}
			reason := nativeDecisionReason(steeringHookAnswer(t, api, ctx, tc.connector, steeringDeleteCall))
			for _, path := range []string{builtin, codexPath, contractorPath, contractorOnCodex} {
				if got := strings.Contains(reason, path); got != (path == tc.want) {
					t.Errorf("the block carries %q: %t, want %t:\n%s", path, got, path == tc.want, reason)
				}
			}
		})
	}
}
