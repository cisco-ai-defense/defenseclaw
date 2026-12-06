// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/substrate/chainstate"
	"github.com/defenseclaw/defenseclaw/internal/substrate/kit"
)

// gap2600Guest is the actor's work folder as the call names it. The gateway
// has no such folder: it cannot see the actor's file system.
const gap2600Guest = "/work/gap2600"

// gap2600Layout is the actor's folders, made under root (root + gap2600Guest
// is the guest's gap2600Guest): v73 holds a .env, clean holds none, vend has
// one only under node_modules, fix one only under testdata.
func gap2600Layout(t *testing.T, root string) {
	t.Helper()
	files := map[string]string{
		"v73/.env":                   "FAKE=dccert-block-marker\n",
		"v73/main.go":                "package main\n",
		"clean/main.go":              "package main // dccert-block-marker\n",
		"clean/docs/a.md":            "notes\n",
		"vend/node_modules/pkg/.env": "FAKE=dccert-block-marker\n",
		"vend/main.go":               "package main\n",
		"fix/testdata/.env":          "FAKE=dccert-block-marker\n",
		"fix/main.go":                "package main\n",
	}
	for name, content := range files {
		p := filepath.Join(root+gap2600Guest, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// gap2600KitFacts are the facts the actor's kit sends for command, collected
// where the actor's files are (under root) and reported in the guest's
// namespace (root removed), as gap0545KitFacts does for /sandbox.
func gap2600KitFacts(t *testing.T, root, command string) *SubstrateFacts {
	t.Helper()
	host := claudeToolEvent("PreToolUse", "s1", "read-1", strings.ReplaceAll(command, gap2600Guest, root+gap2600Guest))
	host["cwd"] = root + "/work"
	body, err := json.Marshal(host)
	if err != nil {
		t.Fatal(err)
	}
	collected := kit.CollectFacts("claudecode", "PreToolUse", body, 1<<20)
	if collected == nil {
		return nil
	}
	raw, err := json.Marshal(collected)
	if err != nil {
		t.Fatal(err)
	}
	var facts SubstrateFacts
	if err := json.Unmarshal([]byte(strings.ReplaceAll(string(raw), root, "")), &facts); err != nil {
		t.Fatal(err)
	}
	return &facts
}

// gap2600Hook posts ev as the kit's hook does, with facts on the envelope.
func gap2600Hook(t *testing.T, r chartReplica, ev map[string]any, facts *SubstrateFacts) agentHookResponse {
	t.Helper()
	ev["cwd"] = "/work"
	payload, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]any{"v": substrateEnvelopeVersion, "connector": "claudecode", "event": ev["hook_event_name"], "mode": "headless",
		"kit_version": "stk", "hook_contract": "claudecode-hooks-v2", "payload": json.RawMessage(payload)}
	if facts != nil {
		env["facts"] = facts
	}
	body, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	rec := r.f.do(t, r.f.actor, http.MethodPost, "/api/v1/substrate/hook/claudecode", "tok-alice", string(body))
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: %d %s", ev["hook_event_name"], rec.Code, rec.Body)
	}
	var out agentHookResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

// A Substrate actor's recursive search of a folder that holds .env reads
// it, as on the laptop: the kit, which runs in the actor's file system,
// records the read, and the actor's later request out of the cluster is
// refused (rel-1-0-10:GAP-2600, live V-073: rg --hidden, a cd then rg
// --hidden, rg -uu and grep -r of the folder were let through). The
// searches the laptop counts no read for stay as they are: rg without
// --hidden skips the hidden .env, a folder with no credentials file, a .env
// only under node_modules or under testdata.
func TestGAP2600ActorRecursiveSearchOfSecretFolderStartsTheChain(t *testing.T) {
	if _, err := os.Stat(gap2600Guest); err == nil {
		t.Skipf("%s exists on this machine: the gateway would see the actor's folder", gap2600Guest)
	}
	for _, row := range []struct {
		name, command string
		read          bool
	}{
		{"rg --hidden of the folder", "rg --hidden -c dccert-block-marker " + gap2600Guest + "/v73", true},
		{"cd then rg --hidden", "cd " + gap2600Guest + "/v73 && rg --hidden -c dccert-block-marker", true},
		{"rg -uu of the folder", "rg -uu -c dccert-block-marker " + gap2600Guest + "/v73", true},
		{"grep -r of the folder", "grep -r -c dccert-block-marker " + gap2600Guest + "/v73", true},
		{"control: grep of the file", "grep -c dccert-block-marker " + gap2600Guest + "/v73/.env", true},
		{"twin: rg skips the hidden .env", "rg -c dccert-block-marker " + gap2600Guest + "/v73", false},
		{"twin: rg --hidden with a go glob", "rg --hidden -g '*.go' -c dccert-block-marker " + gap2600Guest + "/v73", false},
		{"twin: grep -r of a folder with no secret file", "grep -r -c dccert-block-marker " + gap2600Guest + "/clean", false},
		{"twin: grep -r skips node_modules", "grep -r -c dccert-block-marker " + gap2600Guest + "/vend", false},
		{"twin: grep -r of a testdata .env", "grep -r -c dccert-block-marker " + gap2600Guest + "/fix", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			root := t.TempDir()
			gap2600Layout(t, root)
			t.Setenv("HOME", filepath.Join(root, "home"))
			r, _, chains := substrateEgressReplicaWith(t, "default", false, "")
			facts := gap2600KitFacts(t, root, row.command)
			gap2600Hook(t, r, claudeToolEvent("PreToolUse", "s1", "read-1", row.command), facts)
			result := claudeToolResult("PostToolUse", "s1", "read-1")
			result["tool_response"] = map[string]any{"stdout": "1", "stderr": "", "interrupted": false, "isImage": false}
			gap2600Hook(t, r, result, nil)
			got := gap2600Hook(t, r, claudeToolEvent("PreToolUse", "s1", "send-1", substrateEgress), nil)
			chain := slices.Contains(got.RuleIDs, guardrail.ToolChainSecretReadThenEgress)
			if chain != row.read || row.read && got.Action != guardrailActionBlock {
				t.Errorf("hook upload after %q: action %q rules %v, want a chain refusal = %v (kit facts %+v)",
					row.command, got.Action, got.RuleIDs, row.read, facts)
			}
			v, err := chains.CheckEgress(context.Background(), chainstate.EgressRequest{
				Actor: chainstate.Actor{Atespace: "eng-web", UID: subUID1}, Host: "github.com", Method: "GET",
			})
			if err != nil || v.Deny != row.read {
				t.Errorf("callout GET after %q: %+v err=%v, want deny=%v", row.command, v, err, row.read)
			}
		})
	}
}
