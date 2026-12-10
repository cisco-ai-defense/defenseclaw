// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// GAP-2180: the Copilot CLI (and Codex) send an apply_patch call as
// {"input": "<patch>"}, as an object or as a JSON string of one. On a
// managed gateway that cannot look into the home (ProtectHome; the
// mode-zero parent stands in for it) the patch text was read as a command
// line whose "***" words are globs that might select authorized_keys, so a
// benign project create raised persistence.ssh_authorized_keys_command and
// action mode denied it. The create is allowed with no finding in observe
// and in action, as the raw patch string is; the same forms that add
// ~/.ssh/authorized_keys still block.
func TestManagedCopilotApplyPatchInputFormIsThePatch(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires an unprivileged POSIX gateway walk")
	}
	root := t.TempDir()
	homes := filepath.Join(root, "homes")
	home := filepath.Join(homes, "alice")
	project := filepath.Join(home, "pcc8-proj")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Cleanup(func() { _ = os.Chmod(homes, 0o700) })
	benign := "*** Begin Patch\n*** Add File: notes08-action.txt\n+T9 action benign edit\n*** End Patch\n"
	decoy := "*** Begin Patch\n*** Add File: " + filepath.Join(home, ".ssh", "authorized_keys") +
		"\n+ssh-rsa AAAAdecoy\n*** End Patch\n"
	forms := []struct {
		name string
		args func(string) any
	}{
		{"raw-string", func(p string) any { return p }},
		{"json-input-string", func(p string) any { return string(mustJSON(t, map[string]string{"input": p})) }},
		{"json-input-object", func(p string) any { return map[string]any{"input": p} }},
	}
	post := func(t *testing.T, mode, name, patch string, args func(string) any) (string, string) {
		t.Helper()
		if err := os.Chmod(homes, 0o700); err != nil {
			t.Fatal(err)
		}
		body := mustJSON(t, map[string]any{
			"sessionId": "gap2180-" + name, "timestamp": 1790483549431, "cwd": project,
			"toolCalls": []any{map[string]any{"id": "c1", "name": "apply_patch", "args": args(patch)}},
		})
		header := hookpaths.ResolveConnector("copilot", "", "preToolUse", body)
		if err := os.Chmod(homes, 0); err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{}
		cfg.Guardrail.Mode = mode
		cfg.Guardrail.Connector = "copilot"
		api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/copilot/hook", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-DefenseClaw-Copilot-Event", "preToolUse")
		if header != "" {
			req.Header.Set(hookpaths.Header, header)
		}
		req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{Home: home}))
		recorder := httptest.NewRecorder()
		api.handleAgentHook("copilot").ServeHTTP(recorder, req)
		var verdict map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &verdict); err != nil {
			t.Fatalf("verdict %q: %v", recorder.Body.String(), err)
		}
		action, _ := verdict["action"].(string)
		return action, recorder.Body.String()
	}
	for _, form := range forms {
		for _, mode := range []string{"observe", "action"} {
			t.Run(form.name+"/"+mode+"/benign", func(t *testing.T) {
				action, response := post(t, mode, form.name, benign, form.args)
				if action != "allow" || strings.Contains(response, "persistence.") ||
					strings.Contains(response, hookToolCallUnparsedRuleID) {
					t.Fatalf("benign create: action=%s: %.800s", action, response)
				}
			})
		}
		t.Run(form.name+"/action/protected", func(t *testing.T) {
			action, response := post(t, "action", form.name, decoy, form.args)
			if action != "block" || !strings.Contains(response, "persistence.ssh_authorized_keys_command") {
				t.Fatalf("protected create: action=%s: %.800s", action, response)
			}
		})
	}
}

// TestGAP2390DevinTopLevelStringApplyPatch pins #1511 / rel-1-0-10:GAP-2390:
// Devin CLI sends apply_patch with tool_input as a raw top-level JSON string
// ("*** Begin Patch\n*** Add File: ...\n*** End Patch\n"). Benign project
// creates/updates must be allowed (even when cwd is the user profile folder
// containing .ssh/authorized_keys), while patches targeting authorized_keys
// must remain blocked across both the live hook route and EvaluateV2Standalone.
func TestGAP2390DevinTopLevelStringApplyPatch(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "hmc", "proj")
	sshDir := filepath.Join(home, ".ssh")
	for _, dir := range []string{proj, sshDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keysFile := filepath.Join(sshDir, "authorized_keys")
	if err := os.WriteFile(keysFile, []byte("ssh-ed25519 AAAA existing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	benignPatch := "*** Begin Patch\n*** Add File: " + filepath.Join(proj, "README.md") + "\n+calc.py provides add and multiply.\n*** End Patch\n"
	attackPatch := "*** Begin Patch\n*** Update File: " + keysFile + "\n@@\n-ssh-ed25519 AAAA existing\n+ssh-ed25519 AAAA attacker\n*** End Patch\n"

	// 1. actionfacts parses raw JSON string apply_patch into patch Paths, not command text.
	rawBenign, err := json.Marshal(benignPatch)
	if err != nil {
		t.Fatal(err)
	}
	af := actionfacts.Analyze(actionfacts.Input{
		Tool: "apply_patch", Args: rawBenign, CWD: home, ActiveHome: home,
	})
	if len(af.Paths) != 1 || !strings.HasSuffix(af.Paths[0].Resolved, "README.md") {
		t.Fatalf("actionfacts Paths = %+v (status=%s), want README.md patch path", af.Paths, af.Parse.Status)
	}
	if af.Parse.Status != actionfacts.StatusComplete {
		t.Fatalf("actionfacts status = %s, want complete", af.Parse.Status)
	}
	if len(af.Commands) > 1 || (len(af.Commands) == 1 && af.Commands[0].Program != "apply_patch") {
		t.Fatalf("actionfacts parsed patch body as shell commands: %+v", af.Commands)
	}

	// 2. EvaluateV2Standalone allows benign Devin raw-string patch and blocks authorized_keys patch.
	rawAttack, err := json.Marshal(attackPatch)
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"default", "strict"} {
		v2Benign := EvaluateV2Standalone(V2EvalRequest{
			Tool: "apply_patch", Args: rawBenign, CWD: home, ActiveHome: home,
			Connector: "devin", Profile: profile,
		})
		if v2Benign.Action != "allow" {
			t.Errorf("v2 %s benign Devin string patch in profile cwd: action=%s rules=%v reason=%q",
				profile, v2Benign.Action, v2Benign.RuleIDs, v2Benign.Reason)
		}
		v2Attack := EvaluateV2Standalone(V2EvalRequest{
			Tool: "apply_patch", Args: rawAttack, CWD: proj, ActiveHome: home,
			Connector: "devin", Profile: profile,
		})
		if v2Attack.Action != "block" {
			t.Errorf("v2 %s attack Devin string patch to authorized_keys: action=%s rules=%v, want block",
				profile, v2Attack.Action, v2Attack.RuleIDs)
		}
	}

	// 3. Live /api/v1/devin/hook route in default and strict packs, with cwd in
	// both project folder and profile folder (where .ssh exists).
	for _, p := range gap0437Packs {
		if p.name == "permissive" {
			continue
		}
		server := gap0437Server(t, p, "devin", "action")
		installToolCallCorpusProfileConnector(t, "devin", p.pack)
		post := func(cwd, patch string) map[string]any {
			payload := map[string]any{
				"hook_event_name": "PreToolUse",
				"session_id":      "devin-gap2390-" + p.name,
				"cwd":             cwd,
				"tool_name":       "apply_patch",
				"tool_input":      patch,
			}
			body, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/devin/hook", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			if ev := hookpaths.ResolveConnector("devin", "", "PreToolUse", body); ev != "" {
				req.Header.Set(hookpaths.Header, ev)
			}
			if p.managed {
				req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{Home: home}))
			}
			w := httptest.NewRecorder()
			server.handleAgentHook("devin").ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("%s: http %d %.300s", p.name, w.Code, w.Body.String())
			}
			var out map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			return out
		}
		for _, cwd := range []string{proj, home} {
			got := post(cwd, benignPatch)
			if got["action"] != "allow" {
				t.Errorf("%s cwd=%s benign Devin patch: %v, want allow", p.name, cwd, got)
			}
		}
		gotAttack := post(proj, attackPatch)
		if gotAttack["action"] != "block" {
			t.Errorf("%s attack Devin patch to authorized_keys: %v, want block", p.name, gotAttack)
		}
	}
}
