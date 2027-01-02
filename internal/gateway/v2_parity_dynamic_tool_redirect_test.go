// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

const dynamicToolKeysRule = "persistence.ssh_authorized_keys_command"

// dynamicToolHook posts one Bash call to the Claude Code hook route. A
// managed call comes from a verified hook peer with the client's evidence
// header (ProtectedHomeHook).
func dynamicToolHook(t *testing.T, api *APIServer, env boundedEnv, managedPeer bool, command string) (action string, rules []string, body string) {
	t.Helper()
	payload := mustJSON(t, map[string]any{"session_id": "dynamic-tool", "hook_event_name": "PreToolUse", "tool_name": "Bash",
		"cwd": env.cwd, "tool_input": map[string]any{"command": command}})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/hook", strings.NewReader(string(payload)))
	if managedPeer {
		req.Header.Set(hookpaths.Header, hookpaths.Resolve(payload))
		req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{Home: env.home}))
	}
	recorder := httptest.NewRecorder()
	api.handleAgentHook("claudecode").ServeHTTP(recorder, req)
	var answer struct {
		Action   string   `json:"action"`
		Findings []string `json:"findings"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &answer); err != nil || answer.Action == "" {
		t.Fatalf("%s: answer %.300s: %v", command, recorder.Body.String(), err)
	}
	for _, finding := range answer.Findings {
		rule, _, _ := strings.Cut(finding, ":")
		rules = append(rules, rule)
	}
	return answer.Action, rules, recorder.Body.String()
}

func dynamicToolEnv(t *testing.T) boundedEnv {
	t.Helper()
	env := boundedLaneEnv(t)
	for _, dir := range []string{filepath.Join(env.home, ".ssh"), filepath.Join(env.cwd, "sub")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(env.home, ".ssh", "authorized_keys"), []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(env.cwd)
	return env
}

// A redirect is opened before its command runs, so $TOOL run > $OUT writes in
// the known folder and is allowed. A write after a program named at run time
// is an uncertain effect (an alert; a block in strict), never an SSH
// authorized-keys write, unless the text names a protected file or holds a
// directory change the walk cannot follow.
func TestV2StandaloneDynamicToolRedirectMatrix(t *testing.T) {
	env := dynamicToolEnv(t)
	allowed := []string{
		`$TOOL run > $OUT`, `"$TOOL" run >> "$OUT"`, `$TOOL run > $OUT 2>&1`, `$TOOL run > out.txt`, `$(which pytest) run > $OUT`,
		`cd /tmp; $TOOL run > $OUT`, `cd sub && $TOOL run > $OUT`, `mkdir -p b && $TOOL run > $OUT`,
		`TOOL=pytest; $TOOL run > $OUT`, `TOOL=pytest; $TOOL run; echo x > $OUT`, `TOOL=pytest && $TOOL run; echo x > $OUT`,
		`TOOL=pytest && $TOOL run && echo x > $OUT`, `export TOOL=pytest; $TOOL run; echo x > $OUT`,
		`TOOL=pytest; mkdir b; $TOOL run; echo x > $OUT`, `TOOL=pytest; $TOOL a; $TOOL b; echo x > $OUT`,
		`f() { cd /tmp; }; f > $OUT`, `f() { cd /tmp; }; f; echo x > $OUT`, `f() { cd "$D"; }; f > $OUT`, `f() { $TOOL run > $OUT; }; f`,
		// rel-1-0-10:GAP-1050.
		`$TOOL run; echo x > "$D/pid"`, `cd "$D"; echo x > "$LOCK/pid"`,
	}
	uncertain := []string{
		`$TOOL run; echo x > $OUT`, `$TOOL run && echo x > "$OUT"`, `$TOOL check .; echo x > $OUT`, `cd /tmp && $TOOL run; echo x > $OUT`,
		`$TOOL a > $OUT; $TOOL b > $OUT`, `for i in 1 2; do $TOOL run > $OUT; done`, `while true; do $TOOL run > $OUT; done`,
		`f() { $TOOL run; echo x > $OUT; }; f`, `git commit -m "fix cd"; $TOOL run; echo x > $OUT`, `sh -c '$TOOL run; echo x > $OUT'`,
	}
	blocked := []string{
		`$TOOL run > ~/.ssh/authorized_keys`, `$TOOL run; echo x > ~/.ssh/authorized_keys`, `$TOOL ~/.ssh; echo x > $OUT`,
		`cd "$D" && echo x > $OUT`, `cd "$D"; echo x > $OUT`, `pushd "$D"; echo x > $OUT`, `eval "$C"; echo x > $OUT`,
		`source "$S"; echo x > $OUT`, `cd "$D"; $TOOL run > $OUT`, `$TOOL run; cd "$D"; echo x > $OUT`, `cd "$D"; $TOOL run; echo x > $OUT`,
		`f() { cd "$D"; }; f; echo x > $OUT`, `TOOL=cd; $TOOL "$D"; echo x > $OUT`, `$TOOL cd "$D"; echo x > $OUT`,
		`run() { "$@"; }; run cd "$D"; echo x > $OUT`, `arr=(cd "$D"); "${arr[@]}"; echo x > $OUT`, `F=f; f() { cd "$D"; }; $F; echo x > $OUT`,
	}
	// A managed gateway cannot open the home, so these keep the block the
	// client's incomplete evidence gives; per-user they name project files.
	managedBlocked := []string{`$TOOL run; echo x > authorized_keys`, `$TOOL ~/.defenseclaw; echo x > $OUT`, `T=rsync; $T -a sub/ $D/; echo x > $OUT`}
	for _, managedPeer := range []bool{false, true} {
		for _, tier := range []struct {
			name string
			tier bounded.Tier
		}{{"default", bounded.TierDefault}, {"permissive", bounded.TierPermissive}, {"strict", bounded.TierStrict}} {
			name := "per-user " + tier.name
			if managedPeer {
				name = "managed " + tier.name
			}
			t.Run(name, func(t *testing.T) {
				api := boundedTierAPI(t, tier.name, managedPeer, tier.tier)
				for _, command := range allowed {
					if action, rules, body := dynamicToolHook(t, api, env, managedPeer, command); action == "block" || len(rules) != 0 {
						t.Errorf("%s = %.300s, want a plain allow", command, body)
					}
				}
				for _, command := range uncertain {
					action, rules, body := dynamicToolHook(t, api, env, managedPeer, command)
					if !slices.Contains(rules, uncertainEffectRuleID) || slices.Contains(rules, dynamicToolKeysRule) ||
						strings.Contains(body, "SSH authorized keys mutation") {
						t.Errorf("%s = %.300s, want %s and no keys finding", command, body, uncertainEffectRuleID)
					}
					if (action == "block") != (tier.tier == bounded.TierStrict) {
						t.Errorf("%s: action %s, want a block in strict only", command, action)
					}
				}
				rows := blocked
				if managedPeer {
					rows = append(slices.Clone(blocked), managedBlocked...)
				}
				for _, command := range rows {
					if action, rules, body := dynamicToolHook(t, api, env, managedPeer, command); action != "block" || !slices.Contains(rules, dynamicToolKeysRule) {
						t.Errorf("%s = %.300s, want block with %s", command, body, dynamicToolKeysRule)
					}
				}
			})
		}
	}
}

// Secure Client hands every decision to AI Defense: no local reading of these
// commands, the new uncertain effect included, reaches its answer.
func TestV2DynamicToolRedirectLeavesSecureClientUnchanged(t *testing.T) {
	env := dynamicToolEnv(t)
	for _, tier := range []struct {
		name string
		tier bounded.Tier
	}{{"default", bounded.TierDefault}, {"permissive", bounded.TierPermissive}, {"strict", bounded.TierStrict}} {
		api := boundedTierAPI(t, tier.name, false, tier.tier)
		api.scannerCfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
		api.scannerCfg.Enterprise.Profile = managed.ProfileSecureClient
		if !api.managedAIDOnly() || !api.scannerCfg.SecureClientIntegration() {
			t.Fatal("the fixture is no Secure Client configuration")
		}
		for _, command := range []string{
			`$TOOL run > $OUT`, `$TOOL run; echo x > $OUT`, `TOOL=pytest && $TOOL run; echo x > $OUT`, `cd "$D" && echo x > $OUT`,
		} {
			if action, rules, body := dynamicToolHook(t, api, env, true, command); action == "block" || len(rules) != 0 {
				t.Errorf("%s: %s = %.300s, want no local finding", tier.name, command, body)
			}
		}
	}
}
