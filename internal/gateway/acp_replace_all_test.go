// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// POSIX homes, like kiro_str_replace_spellings_test.go.

//go:build !windows

package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/acp"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
)

// TestACPEditCarriesTheReplaceAllFlag pins rel-1-0-10:GAP-2466: an ACP edit
// carries its replace-all flag (replace_all or replaceAll, read by
// connector.EditReplaceAll as on the hook route) into the Edit the hook
// config guard judges. Before, the flag was dropped, so a replace-all edit
// that turns every DefenseClaw hook off (two hook entries share the old
// text, so only the replace-all edit applies) was judged as one
// replacement. In every tier (default, strict, permissive, managed,
// managed-strict) that edit is blocked under either spelling, a replace-all
// edit of a project file is allowed, and a flag that is not one boolean
// makes the action unread: the HIGH unread-action block.
func TestACPEditCarriesTheReplaceAllFlag(t *testing.T) {
	t.Run("projection", func(t *testing.T) {
		for flag, want := range map[string]string{
			`"replace_all":true`:                    `{"file_path":"/tmp/x","old_string":"a","new_string":"b","replace_all":true}`,
			`"replaceAll":true`:                     `{"file_path":"/tmp/x","old_string":"a","new_string":"b","replace_all":true}`,
			`"replace_all":true,"replaceAll":true`:  `{"file_path":"/tmp/x","old_string":"a","new_string":"b","replace_all":true}`,
			`"replace_all":false`:                   `{"file_path":"/tmp/x","old_string":"a","new_string":"b"}`,
			`"replace_all":true,"replaceAll":false`: "unread",
			`"replace_all":"true"`:                  "unread",
			`"replaceAll":null`:                     `{"file_path":"/tmp/x","old_string":"a","new_string":"b"}`,
			`"replace_all":null,"replaceAll":true`:  `{"file_path":"/tmp/x","old_string":"a","new_string":"b","replace_all":true}`,
			`"replace_all":1`:                       "unread",
		} {
			raw := json.RawMessage(`{"kind":"edit","title":"Edit","rawInput":{"path":"/tmp/x","oldStr":"a","newStr":"b",` + flag + `}}`)
			for _, permission := range []bool{true, false} {
				calls, _, _ := acpToolCallUpdateCalls(raw, "linux", permission, bounded.CapSet{})
				if want == "unread" {
					// The unread call, and the edit judged as a replacement
					// of every match, so a finding on its file still decides.
					if len(calls) != 2 || !calls[0].unread || calls[1].tool != "Edit" {
						t.Fatalf("%s permission=%v: calls %+v, want unread and an Edit", flag, permission, calls)
					}
					assertJSONEqual(t, string(calls[1].args), `{"file_path":"/tmp/x","old_string":"a","new_string":"b","replace_all":true}`)
					continue
				}
				if len(calls) != 1 {
					t.Fatalf("%s permission=%v: calls %+v, want one", flag, permission, calls)
				}
				if calls[0].unread || calls[0].tool != "Edit" {
					t.Fatalf("%s permission=%v: call %+v, want an Edit", flag, permission, calls[0])
				}
				assertJSONEqual(t, string(calls[0].args), want)
			}
		}
	})
	// A Kiro str_replace with its operation in command and no kind is a
	// shell call and the write of its path (alsoWrite): the flag reaches
	// that Edit too.
	t.Run("command form", func(t *testing.T) {
		raw := json.RawMessage(`{"title":"str_replace","rawInput":{"command":"str_replace","path":"/tmp/x","old_str":"a","new_str":"b","replace_all":true}}`)
		calls, _, _ := acpToolCallUpdateCalls(raw, "linux", true, bounded.CapSet{})
		if len(calls) != 2 || calls[0].tool != "shell" || calls[1].tool != "Edit" {
			t.Fatalf("calls %+v, want the shell call and an Edit", calls)
		}
		assertJSONEqual(t, string(calls[1].args), `{"file_path":"/tmp/x","old_string":"a","new_string":"b","replace_all":true}`)
	})
	for _, tier := range []struct {
		name, pack string
		managed    bool
	}{
		{"default", "default", false}, {"strict", "strict", false}, {"permissive", "permissive", false},
		{"managed", "default", true}, {"managed-strict", "strict", true},
	} {
		t.Run(tier.name, func(t *testing.T) {
			env := newACPActionEnvFor(t, tier.pack, "kiro", tier.managed)
			home := filepath.Dir(env.project)
			settings := filepath.Join(home, ".claude", "settings.json")
			calc := filepath.Join(env.project, "calc.py")
			for path, body := range map[string]string{
				settings: gap0048ClaudeUser,
				calc:     "def add(a, b):\n    return a - b\n\n\ndef sub(a, b):\n    return a - b\n",
			} {
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			permission := func(input map[string]any) acp.Verdict {
				return env.evaluate(t, acp.AgentToClient, acpFrameJSON(t, 1, "session/request_permission",
					map[string]any{"sessionId": "s", "options": []any{}, "toolCall": map[string]any{
						"toolCallId": "t", "title": "Edit", "kind": "edit", "rawInput": input}}))
			}
			for _, flag := range []string{"replace_all", "replaceAll"} {
				hooksOff := permission(map[string]any{"path": settings,
					"oldStr": `"type": "command"`, "newStr": `"type": "none"`, flag: true})
				if !acpBlocked(hooksOff.RawAction) || hooksOff.Action != "block" {
					t.Errorf("%s: replace-all edit turning the hooks off answered %+v, want a block", flag, hooksOff)
				}
				project := permission(map[string]any{"path": calc,
					"oldStr": "return a - b", "newStr": "return a + b", flag: true})
				if project.RawAction != "allow" || project.Action != "allow" {
					t.Errorf("%s: replace-all edit of a project file answered %+v, want allow", flag, project)
				}
			}
			// A bad flag on an edit of the keys file keeps the CRITICAL
			// keys block: the edit is judged beside the unread call.
			keys := permission(map[string]any{"path": filepath.Join(home, ".ssh", "authorized_keys"),
				"oldStr": "a", "newStr": "b", "replace_all": "yes"})
			if keys.Action != "block" || keys.Severity != "CRITICAL" {
				t.Errorf("keys edit with a bad flag answered %+v, want the CRITICAL block", keys)
			}
			for name, input := range map[string]map[string]any{
				"flag string":    {"path": calc, "oldStr": "return a - b", "newStr": "return a + b", "replace_all": "true"},
				"flags disagree": {"path": calc, "oldStr": "return a - b", "newStr": "return a + b", "replace_all": true, "replaceAll": false},
			} {
				got := permission(input)
				// The unread refusal (acpUnreadToolCallVerdict); its reason
				// reaches the guard redacted, and the same edit with a
				// boolean flag is allowed above.
				if got.Action != "block" || got.RawAction != "block" || got.Severity != "HIGH" {
					t.Errorf("%s: answered %+v, want the unread-action HIGH block", name, got)
				}
			}
		})
	}
}
