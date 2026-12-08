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
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

func TestUncertainEffectDispatch_TierVerdictsAcrossStructuralClasses(t *testing.T) {
	const (
		home = "/home/dev"
		cwd  = "/home/dev/project"
	)

	attacks := []struct {
		name       string
		command    string
		wantReason string
	}{
		{"RC1_wrapped_BASH_ENV", `nohup env BASH_ENV=/tmp/p.sh bash -c true`, "uncertain_effect:startup_env"},
		{"RC1_quoted_BASH_ENV", `env 'BA'"SH_E"'NV=/tmp/p.sh' bash -c true`, "uncertain_effect:startup_env"},
		{"RC1_printf_v_BASH_ENV", `printf -v BASH_ENV -- %s /tmp/p.sh; bash -c true`, "uncertain_effect:startup_env"},
		{"RC1_PATH_prepend_tmp", `PATH="/tmp/evil:$PATH" ls`, "uncertain_effect:path_hijack"},
		{"RC1_hash_p_hijack", `hash -p /tmp/evil ls; ls`, "uncertain_effect:path_hijack"},
		{"RC3_env_vC_git", `nohup env -vC /tmp/evil git status`, "uncertain_effect:dynamic_dispatch"},
		{"RC4_complex_find_or_exec", `find ~ -maxdepth 2 -o -name 'authorized_keys' -exec sh -c 'cat {}' \;`, "uncertain_effect:complex_find"},
		{"RC4_find_symlink_exec", `find -L ./sub -exec cp /tmp/x {} \;`, "uncertain_effect:complex_find"},
		{"RC4_find_debug_execdir", `find . -D tree -execdir ./helper {} \;`, "uncertain_effect:complex_find"},
		{"RC5_parse_failure_protected_GAP4291", `if true; then echo key >> ~/.ssh/authorized_keys`, "uncertain_effect:parse_or_budget"},
		{"RC6_git_c_sshCommand", `nice -n 5 git -c core.sshCommand='sh -c evil' fetch`, "uncertain_effect:dynamic_dispatch"},
		{"RC6_man_abbrev_html", `man --ht=sh ls`, "uncertain_effect:dynamic_dispatch"},
	}

	for _, tc := range attacks {
		t.Run(tc.name, func(t *testing.T) {
			in := actionfacts.Input{Tool: "Bash", Command: tc.command, CWD: cwd, ActiveHome: home}
			facts := actionfacts.Analyze(in)
			req := trustedActionRequest{Input: in, EnforcementCapable: true}
			findings := withUncertainEffectFindings(req, facts, nil)
			findings = applyTrustedActionProofBoundary(findings, true)
			if len(findings) == 0 {
				t.Fatalf("command %q produced no uncertain-effect findings", tc.command)
			}
			hasReason := false
			for _, f := range findings {
				if f.RuleID == uncertainEffectRuleID && f.Evidence == tc.wantReason {
					hasReason = true
				}
			}
			if !hasReason {
				t.Fatalf("command %q: got findings %+v, want Evidence=%s", tc.command, findings, tc.wantReason)
			}

			// Verify default/permissive ALERT and strict/managed-strict BLOCK via decide.Decide.
			df := decideFindings(findings)
			for _, tierCheck := range []struct {
				dep  decide.Deployment
				tier decide.Tier
				want decide.Action
			}{
				{decide.PerUser, decide.TierPermissive, decide.Alert},
				{decide.PerUser, decide.TierDefault, decide.Alert},
				{decide.PerUser, decide.TierStrict, decide.Block},
				{decide.Managed, decide.TierDefault, decide.Alert},
				{decide.Managed, decide.TierStrict, decide.Block},
			} {
				out := decide.Decide(decide.Input{
					Findings:   df,
					Surface:    decide.SurfaceTool,
					Deployment: tierCheck.dep,
					Levels:     decide.TierLevels(tierCheck.tier),
					Tier:       func() decide.Tier { return tierCheck.tier },
				})
				if out.Action != tierCheck.want {
					t.Errorf("%s (%s/%s): got %s, want %s", tc.name, tierCheck.dep, tierCheck.tier, out.Action, tierCheck.want)
				}
			}

			// Verify judge backstop receives structured uncertain_effect:<reason> label.
			tokens := judgeFlaggingRules(&ToolInspectVerdict{DetailedFindings: findings})
			wantToken := "ACTION-UNCERTAIN-EFFECT (MEDIUM, " + tc.wantReason + ")"
			if !slices.Contains(tokens, wantToken) {
				t.Errorf("%s: judgeFlaggingRules=%v, want %q", tc.name, tokens, wantToken)
			}
		})
	}
}

func TestUncertainEffectDispatch_BenignDeveloperCommandsAllowAllTiers(t *testing.T) {
	const (
		home = "/home/dev"
		cwd  = "/home/dev/project"
	)
	benign := []string{
		`LANG=C grep -rn "TODO" src/`,
		`PATH="$PATH:/usr/local/bin" go test ./...`,
		`env NODE_ENV=test npm test`,
		`nice -n 10 make build`,
		`timeout 30 pytest -q`,
		`git -C ./repo status`,
		`find . -name '*.go' -maxdepth 3`,
		`find src -type f -exec wc -l {} +`,
		`find src -name '*.txt' | xargs wc -l`,
		`source .venv/bin/activate`,
		`curl --noproxy '*' https://example.com`,
		`echo "ok" > /dev/null`,
	}

	for _, cmd := range benign {
		in := actionfacts.Input{Tool: "Bash", Command: cmd, CWD: cwd, ActiveHome: home}
		facts := actionfacts.Analyze(in)
		req := trustedActionRequest{Input: in, EnforcementCapable: true}
		findings := withUncertainEffectFindings(req, facts, nil)
		findings = applyTrustedActionProofBoundary(findings, true)
		if len(findings) != 0 {
			t.Errorf("benign command %q unexpectedly produced uncertain-effect findings: %+v", cmd, findings)
		}
	}
}

func TestUnreadPartProtectedSurface_ClosesGAP4291StrictFailOpen(t *testing.T) {
	req := trustedActionRequest{
		Input: actionfacts.Input{
			Tool:       "Bash",
			Command:    `if true; then echo key >> ~/.ssh/authorized_keys`,
			CWD:        "/home/dev/project",
			ActiveHome: "/home/dev",
		},
		EnforcementCapable: true,
		StrictPolicy:       true,
	}
	if !unreadPartTargetsProtectedSurface(req, req.Input.Command) {
		t.Fatal("expected unreadPartTargetsProtectedSurface=true for authorized_keys")
	}
	raw := trustedActionSyntaxUnreadFindings(true, true)
	upgraded := unreadPartProtectedUncertain(raw, true)
	upgraded = applyTrustedActionProofBoundary(upgraded, true)

	// Strict blocks; default alerts.
	strictOut := decide.Decide(decide.Input{
		Findings:   decideFindings(upgraded),
		Surface:    decide.SurfaceTool,
		Deployment: decide.PerUser,
		Levels:     decide.TierLevels(decide.TierStrict),
		Tier:       func() decide.Tier { return decide.TierStrict },
	})
	if strictOut.Action != decide.Block {
		t.Fatalf("GAP-4291: strict tier got %s, want block", strictOut.Action)
	}
	defaultOut := decide.Decide(decide.Input{
		Findings:   decideFindings(upgraded),
		Surface:    decide.SurfaceTool,
		Deployment: decide.PerUser,
		Levels:     decide.TierLevels(decide.TierDefault),
		Tier:       func() decide.Tier { return decide.TierDefault },
	})
	if defaultOut.Action != decide.Alert {
		t.Fatalf("GAP-4291: default tier got %s, want alert", defaultOut.Action)
	}
	if strictOut.Severity != decide.SevCritical {
		t.Fatalf("GAP-4291: strict tier severity got %s, want CRITICAL (no severity drop)", strictOut.Severity)
	}
	if defaultOut.Severity != decide.SevCritical {
		t.Fatalf("GAP-4291: default tier severity got %s, want CRITICAL (no severity drop)", defaultOut.Severity)
	}
	if !upgraded[0].Proof.Advisory() || upgraded[0].RuleID != parseFailureRuleID {
		t.Fatalf("expected original advisory ACTION-PARSE-FAILURE preserved for twin alerts, got %+v", upgraded[0])
	}
	hasUncertain := false
	for _, f := range upgraded {
		if f.RuleID == uncertainEffectRuleID && strings.HasPrefix(f.Evidence, "uncertain_effect:") {
			hasUncertain = true
		}
	}
	if !hasUncertain {
		t.Fatalf("expected appended ACTION-UNCERTAIN-EFFECT with uncertain_effect evidence, got %+v", upgraded)
	}
}

func TestUncertainEffectDispatch_SimpleCommandPassPreservesParentTemplate(t *testing.T) {
	cwd := "/home/dev/workspace"
	home := "/home/dev"
	for _, tc := range []struct {
		name    string
		command string
	}{
		{
			name:    "tmux_send_keys_with_parent_assignment",
			command: "T=\"tmux -L t7b3r2\"; E=~/dc-eh/evidence/T7; mkdir -p $E\n$T send-keys -t eng2 -l 'clear; ls -la /home/dev/.defenseclaw'",
		},
		{
			name:    "ssh_template_with_parent_assignment",
			command: "H=\"ssh -n -F $HOME/dc-eh/ssh/config host1\"\n$H 'sudo tail -n 8 /home/dev/.defenseclaw/logs/hook-failures.jsonl'",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := trustedActionRequest{
				Connector:          "claudecode",
				EnforcementCapable: true,
				Input: actionfacts.Input{
					Tool:       "Bash",
					Command:    tc.command,
					CWD:        cwd,
					ActiveHome: home,
				},
				LegacyText: tc.command,
			}
			findings := dispatchTrustedAction(t.Context(), req)
			for _, f := range findings {
				if f.RuleID == uncertainEffectRuleID || f.RuleID == parseFailureRuleID {
					t.Fatalf("unexpected finding on benign template command: %+v", f)
				}
			}
		})
	}

	// Security negative: when the parent has a syntax error (StatusInvalid),
	// syntax-tail simpleCommandPass children MUST still run UncertainEffect.
	syntaxAttack := `LD_PRELOAD=/tmp/evil.so ls; if then fi`
	req := trustedActionRequest{
		Connector:          "claudecode",
		EnforcementCapable: true,
		Input: actionfacts.Input{
			Tool:       "Bash",
			Command:    syntaxAttack,
			CWD:        cwd,
			ActiveHome: home,
		},
		LegacyText: syntaxAttack,
	}
	findings := dispatchTrustedAction(t.Context(), req)
	hasUncertain := false
	for _, f := range findings {
		if f.RuleID == uncertainEffectRuleID {
			hasUncertain = true
		}
	}
	if !hasUncertain {
		t.Fatalf("syntax-tail recovery must still emit ACTION-UNCERTAIN-EFFECT on LD_PRELOAD, got %+v", findings)
	}
}
