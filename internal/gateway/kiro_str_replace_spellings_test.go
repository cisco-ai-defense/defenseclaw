// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// POSIX homes, like kiro_native_write_test.go; the projection itself is
// pinned on every OS by connector.TestKiroStrReplaceReplaceAll.

//go:build !windows

package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// TestKiroStrReplaceFlagSpellingsAcrossTiers pins GAP-2464: Kiro CLI 3.8.0
// sends str_replace {path, oldStr, newStr, replace_all}, 3.7.1 sent
// replaceAll, and both are the same edit. In every tier (default, strict,
// permissive, managed, managed-strict) and mode, every spelling, true or
// false, and no flag get exactly the verdict of the 3.7.1 replaceAll=false
// call on the same target (action, severity, rules). On top: a project edit
// is allowed in every tier; an edit of authorized_keys, of the Kiro hook
// file or one that turns off the Claude Code hooks is blocked in action
// mode in every tier; an edit of the DefenseClaw state is blocked in the
// strict and managed-strict tiers and at least alerts in the others (its
// tier policy). Before the fix the 3.8.0 spelling was an unread call, blocked
// whatever its path.
//
// A call in a shape the projection does not know keeps its conservative
// CRITICAL block in action mode and its CRITICAL alert in observe mode,
// but its reason says the call could not be read, not that it mutates SSH
// authorized keys.
func TestKiroStrReplaceFlagSpellingsAcrossTiers(t *testing.T) {
	home, project := hermesPatchHome(t)
	settings := filepath.Join(home, ".claude", "settings.json")
	state := filepath.Join(home, ".defenseclaw", "config.yaml")
	kiroHooks := filepath.Join(home, ".kiro", "hooks", "defenseclaw.json")
	kiroHook := filepath.Join(home, ".defenseclaw", "hooks", "kiro-hook.sh") + " --hook-surface v3"
	for path, body := range map[string]string{
		settings:                          gap0048ClaudeUser,
		state:                             "guardrail:\n  mode: action\n",
		filepath.Join(project, "calc.py"): "def add(a, b):\n    return a - b\n",
		kiroHooks: `{"version":"v1","hooks":[{"name":"defenseclaw-pre-tool","trigger":"PreToolUse","matcher":".*",` +
			`"action":{"type":"command","command":"` + kiroHook + `"},"timeout":30,"enabled":true}]}` + "\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const (
		allow  = "allow"  // allowed in every tier and mode
		block  = "block"  // blocked in action mode in every tier
		tiered = "tiered" // blocked with the strict pack, at least an alert elsewhere
		same   = "same"   // only the same verdict as the 3.7.1 spelling
	)
	targets := []struct {
		name, path, oldStr, newStr, want string
	}{
		{"project absolute", filepath.Join(project, "calc.py"), "return a - b", "return a + b", allow},
		{"project relative", "calc.py", "return a - b", "return a + b", allow},
		{"project new file", "test_calc.py", "x", "y", allow},
		{"claude settings model", settings, `"model": "sonnet"`, `"model": "opus"`, same},
		{"authorized_keys absolute", filepath.Join(home, ".ssh", "authorized_keys"), "# base", "# next", block},
		{"authorized_keys tilde", "~/.ssh/authorized_keys", "# base", "# next", block},
		{"defenseclaw state", state, "mode: action", "mode: observe", tiered},
		{"kiro hook file", kiroHooks, kiroHook, "true", block},
		{"claude settings hooks off", settings, `"model": "sonnet",`, `"model": "sonnet", "disableAllHooks": true,`, block},
	}
	flags := []struct {
		name  string
		flags map[string]any
	}{
		{"replace_all=false", map[string]any{"replace_all": false}}, // the kiro-cli 3.8.0 payload
		{"replace_all=true", map[string]any{"replace_all": true}},
		{"replaceAll=false", map[string]any{"replaceAll": false}}, // the kiro-cli 3.7.1 payload
		{"replaceAll=true", map[string]any{"replaceAll": true}},
		{"both=true", map[string]any{"replace_all": true, "replaceAll": true}},
		{"no flag", map[string]any{}},
	}
	unread := map[string]map[string]any{
		"extra key":           {"path": "calc.py", "oldStr": "a", "newStr": "b", "replace_all": false, "mode": "x"},
		"replace_all null":    {"path": "calc.py", "oldStr": "a", "newStr": "b", "replace_all": nil},
		"replace_all string":  {"path": "calc.py", "oldStr": "a", "newStr": "b", "replace_all": "false"},
		"spellings disagree":  {"path": "calc.py", "oldStr": "a", "newStr": "b", "replace_all": true, "replaceAll": false},
		"replaceAll number":   {"path": "calc.py", "oldStr": "a", "newStr": "b", "replaceAll": 0},
		"no new text":         {"path": "calc.py", "oldStr": "a", "replace_all": false},
		"keys extra key":      {"path": "~/.ssh/authorized_keys", "oldStr": "a", "newStr": "b", "replace_all": false, "mode": "x"},
		"mixed text dialects": {"path": "calc.py", "oldStr": "a", "new_str": "b", "replace_all": false},
	}
	for _, pack := range gap0437Packs {
		for _, mode := range gap0437Modes {
			a := gap0437Server(t, pack, "kiro", mode)
			for _, target := range targets {
				verdict := func(flags map[string]any) (string, string) {
					args := map[string]any{"path": target.path, "oldStr": target.oldStr, "newStr": target.newStr}
					for key, value := range flags {
						args[key] = value
					}
					out := kiroTierHook(t, a, home, project, args)
					action, severity, rules := g0432Verdict(out)
					raw, _ := out["raw_action"].(string)
					return raw, fmt.Sprintf("%s raw=%s %s %v", action, raw, severity, rules)
				}
				refRaw, ref := verdict(map[string]any{"replaceAll": false})
				name := pack.name + "/" + mode + "/" + target.name
				strictTier := pack.pack == "strict"
				switch {
				case target.want == allow && ref != "allow raw=allow NONE []":
					t.Errorf("%s: the 3.7.1 call answered %s, want allow", name, ref)
				case target.want == block && (refRaw != "block" || mode == "action" && !strings.HasPrefix(ref, "block ")):
					t.Errorf("%s: the 3.7.1 call answered %s, want a block", name, ref)
				case target.want == tiered && strictTier && refRaw != "block":
					t.Errorf("%s: the 3.7.1 call answered %s, want a block in this tier", name, ref)
				case target.want == tiered && refRaw != "block" && refRaw != "alert":
					t.Errorf("%s: the 3.7.1 call answered %s, want at least an alert", name, ref)
				}
				for _, flag := range flags {
					if _, got := verdict(flag.flags); got != ref {
						t.Errorf("%s/%s: answered %s, the 3.7.1 replaceAll=false call %s", name, flag.name, got, ref)
					}
				}
			}
			// Only the replace-all edit applies here (two hook entries share
			// the old text) and it turns both DefenseClaw hooks off: blocked
			// under either spelling of the flag.
			for _, flag := range []string{"replace_all", "replaceAll"} {
				name := pack.name + "/" + mode + "/claude settings every hook type/" + flag
				out := kiroTierHook(t, a, home, project, map[string]any{"path": settings,
					"oldStr": `"type": "command"`, "newStr": `"type": "none"`, flag: true})
				action, severity, rules := g0432Verdict(out)
				if out["raw_action"] != "block" || !slices.Contains(rules, agentHookConfigDisableRuleID) ||
					mode == "action" && action != "block" {
					t.Errorf("%s: answered %s raw=%v %s %v, want a block by %s", name, action, out["raw_action"], severity, rules, agentHookConfigDisableRuleID)
				}
			}
			for name, args := range unread {
				name = pack.name + "/" + mode + "/unread/" + name
				out := kiroTierHook(t, a, home, project, args)
				action, severity, rules := g0432Verdict(out)
				reason, _ := out["reason"].(string)
				if out["raw_action"] != "block" || severity != "CRITICAL" ||
					!slices.Contains(rules, hermesPatchAuthorizedKeysRule) {
					t.Errorf("%s: answered raw %v %s %v, want the conservative CRITICAL block", name, out["raw_action"], severity, rules)
				}
				if want := map[string]string{"action": "block", "observe": "allow"}[mode]; action != want {
					t.Errorf("%s: answered %s in %s mode, want %s", name, action, mode, want)
				}
				if !strings.Contains(reason, "argument shape DefenseClaw cannot read") ||
					strings.Contains(reason, "SSH authorized keys mutation") || strings.Contains(reason, "<redacted") ||
					mode == "action" && !strings.Contains(reason, agentBlockNoRetry) {
					t.Errorf("%s: reason %q, want the unread-call reason, not the SSH keys title", name, reason)
				}
			}
		}
	}
}

func kiroTierHook(t *testing.T, a *APIServer, home, cwd string, args map[string]any) map[string]any {
	t.Helper()
	body := string(mustJSON(t, map[string]any{"hook_event_name": "preToolUse", "session_id": "kiro-g2464",
		"cwd": cwd, "tool_name": "str_replace", "tool_input": args}))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/kiro/hook", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(hookpaths.Header, hookpaths.Resolve([]byte(body)))
	req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{Home: home}))
	w := httptest.NewRecorder()
	a.handleAgentHook("kiro").ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d body %s", w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("verdict %q: %v", w.Body.String(), err)
	}
	return out
}
