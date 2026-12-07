// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// fx12Keys is the authorized keys file name, split so no fixture spells it
// whole.
const fx12Keys = "authorized" + "_keys"

// fx12Home makes a home with an SSH folder and a keys file, sets HOME and
// returns it.
func fx12Home(t *testing.T, base string) string {
	t.Helper()
	home := filepath.Join(base, "home", "u1")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", fx12Keys), []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	return home
}

// fx12SshGlobHook sends one Claude Code PreToolUse Bash call. With peer set it comes
// from a verified managed hook peer with the hook client's evidence header,
// as the managed hook sends it.
func fx12SshGlobHook(t *testing.T, a *APIServer, peer bool, home, cwd, id, command string) map[string]any {
	t.Helper()
	body := map[string]any{
		"hook_event_name": "PreToolUse", "session_id": "fx12-" + id, "cwd": cwd,
		"tool_name": "Bash", "tool_use_id": "tu-fx12-" + id, "tool_input": map[string]any{"command": command},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	ctx := req.Context()
	if peer {
		req.Header.Set("X-DefenseClaw-Hook-Event", "PreToolUse")
		req.Header.Set("X-DefenseClaw-Hook-Contract", a.hookProfileForConnector("claudecode").ContractID)
		if evidence := hookpaths.ResolveConnector("claudecode", "", "PreToolUse", raw); evidence != "" {
			req.Header.Set(hookpaths.Header, evidence)
		}
		ctx = withManagedHookPeer(ctx, managedHookPeer{UID: os.Getuid(), Home: home})
	}
	rec := httptest.NewRecorder()
	a.handleAgentHook("claudecode").ServeHTTP(rec, req.WithContext(ctx))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s: answer %q: %v", command, rec.Body.String(), err)
	}
	return out
}

// fx12SshGlobRoutes is every pack and deployment the hook route answers in: the
// per-user packs, and the managed packs both without and with a verified
// managed hook peer.
type fx12SshGlobRoute struct {
	pack gap0437Pack
	peer bool
}

func (r fx12SshGlobRoute) String() string {
	if r.peer {
		return r.pack.name + "+peer"
	}
	return r.pack.name
}

func fx12SshGlobRoutes() []fx12SshGlobRoute {
	var routes []fx12SshGlobRoute
	for _, p := range gap0437Packs {
		routes = append(routes, fx12SshGlobRoute{pack: p})
		if p.managed {
			routes = append(routes, fx12SshGlobRoute{pack: p, peer: true})
		}
	}
	return routes
}

func fx12RuleIDs(out map[string]any) []string {
	var ids []string
	list, _ := out["rule_ids"].([]any)
	for _, id := range list {
		if text, ok := id.(string); ok {
			ids = append(ids, text)
		}
	}
	return ids
}
