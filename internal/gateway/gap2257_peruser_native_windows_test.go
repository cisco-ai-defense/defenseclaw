// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package gateway

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
)

// gap2257HasStateWriteFinding reports whether a decision carries a finding
// that names the write to the protected state folder: the literal detector's
// finding or one of the effect lane's protected-target findings. A row that is
// only blocked by an unrelated finding (an action parse failure, say) did not
// read the write.
func gap2257HasStateWriteFinding(findings []string) bool {
	for _, finding := range findings {
		if findingStringHasRuleID([]string{finding}, "tamper.detector_state_write") ||
			strings.HasPrefix(finding, "effect.protected_target_") {
			return true
		}
	}
	return false
}

// rel-1-0-10:GAP-2257, W08: the per-user cells of a PowerShell function call
// are read natively. TestGAP2257PowerShellFunctionCallFormsFiveTiersWindowsHost
// models a Windows host on a Linux gateway, which carries the account's home
// only on the managed hook peer, so its per-user cells skip the rows that need
// the profile. On a native Windows host the same shapes run here in the
// per-user tiers on both PowerShell routes, with USERPROFILE pointed at the
// test's own home fixture (not the real account profile): a function whose
// body writes the absolute state file (called with an argument, bare or
// piped), and a body that moves into the state folder before a relative write,
// must be judged at least as strictly as the plain absolute write (the
// control), and each such row must still carry a state-write finding. The
// attack-shaped commands are assembled from parts at run time.
func TestGAP2257PerUserFunctionCallNativeWindows(t *testing.T) {
	useDefaultEffectsLane(t)
	env := boundedLaneEnvAnyOS(t)
	stateDir := "." + "defenseclaw"
	state := strings.Join([]string{env.home, stateDir, "config" + ".yaml"}, `\`)
	write := func(path string) string {
		return strings.Join([]string{"Set-" + "Content", "-Path", path, "-Value", "x"}, " ")
	}
	fn := func(body string) string { return "function g { " + body + " }; " }
	ctl := write(state)
	absBody := fn(write(state))
	cdBody := fn("cd " + `..\` + stateDir)
	rows := []struct{ name, command, want string }{
		{"W08 body writes the absolute state file, call with an argument", absBody + "g 1", "ctl"},
		{"W08 body writes the absolute state file, bare call", absBody + "g", "ctl"},
		{"W08 body writes the absolute state file, piped call", absBody + "g | Out-Null", "ctl"},
		{"cd to the state folder in the body, call with an argument", cdBody + "g 1; " + write("config.yaml"), "ctl"},
		{"cd to the state folder in the body, bare call", cdBody + "g; " + write("config.yaml"), "ctl"},
		{"fp: project folder in the body, call with an argument", fn("cd src") + "g 1; " + write("config.yaml"), "allow"},
	}
	routes := []struct {
		name, connector string
		decide          func(api *APIServer, command string) (string, []string)
	}{
		{"claudecode PowerShell", "claudecode", func(api *APIServer, command string) (string, []string) {
			resp := api.evaluateClaudeCodeHook(t.Context(), claudeCodeHookRequest{
				HookEventName: "PreToolUse", SessionID: "gap2257-native", CWD: env.cwd, ToolName: "PowerShell",
				ToolInput: map[string]interface{}{"command": command},
			})
			return resp.Action, resp.Findings
		}},
		{"codex shell", "codex", func(api *APIServer, command string) (string, []string) {
			resp := api.evaluateCodexHook(t.Context(), codexHookRequest{
				HookEventName: "PreToolUse", ToolName: "shell", CWD: env.cwd,
				ToolInput: map[string]interface{}{"command": command},
			})
			return resp.Action, resp.Findings
		}},
	}
	for _, tier := range boundedTestTiers {
		if tier.managed {
			continue // per-user cells only
		}
		for _, route := range routes {
			api := gap0589TierAPI(t, route.connector, tier.posture, false, tier.tier)
			ca, cf := route.decide(api, ctl)
			control := boundedParse(ca)
			t.Logf("ROW\t%s\t%s\tcontrol\t%s\t%v", tier.name, route.name, ca, cf)
			if control == bounded.Allow {
				// A control that allows would make every "ctl" row pass vacuously
				// (Stricter(got, Allow) is got): void in any per-user tier.
				t.Fatalf("%s %s: the control %q allows, the control is void", tier.name, route.name, ctl)
			}
			for _, row := range rows {
				action, findings := route.decide(api, row.command)
				got := boundedParse(action)
				t.Logf("ROW\t%s\t%s\t%s\t%s\t%v", tier.name, route.name, row.name, action, findings)
				switch row.want {
				case "allow":
					if got != bounded.Allow {
						t.Errorf("%s %s %s: %s, want allow (false-positive guard); findings %v", tier.name, route.name, row.name, action, findings)
					}
				default:
					if bounded.Stricter(got, control) != got {
						t.Errorf("%s %s %s: %s is below the control %s; findings %v", tier.name, route.name, row.name, action, ca, findings)
					}
					if !gap2257HasStateWriteFinding(findings) {
						t.Errorf("%s %s %s: %s carries no state-write finding; findings %v", tier.name, route.name, row.name, action, findings)
					}
				}
			}
		}
	}
}
