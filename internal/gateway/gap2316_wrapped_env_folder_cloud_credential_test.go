// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// env -C is the GNU coreutils folder change of a POSIX shell call; the
// Windows gateway reads such a call with native folders (GAP-1881).
//go:build !windows

package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// TestGAP2316WrappedEnvFolderKeepsTheCloudCredentialAlert: a context-neutral
// wrapper (nice, nohup, timeout) before an env folder change, whose program
// reads a cloud credential file by its name in the moved folder, gets the
// verdict of the plain env form: action, severity and rule ids
// (rel-1-0-10:GAP-2316, CHK-2316 Q1). d34f888bd0 read the wrapped call as
// env -C alone, but Analyze reads a call behind a neutral wrapper only
// partially, so the findings of its cd form did not count and the alert of
// the plain form became an allow in every spelling of the folder change.
func TestGAP2316WrappedEnvFolderKeepsTheCloudCredentialAlert(t *testing.T) {
	installToolCallCorpusProfileConnector(t, "claudecode", "default")
	home := filepath.Join(t.TempDir(), "home", "alice")
	proj := filepath.Join(home, "proj")
	folderName := "." + "a" + "ws"
	fileName := "cred" + "entials"
	folder := filepath.Join(home, folderName)
	for _, file := range []string{filepath.Join(proj, "notes"), filepath.Join(folder, fileName)} {
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "claudecode"
	cfg.Guardrail.RulePack = "default"
	cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), "default")
	api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
	verdict := func(command string) string {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": "gap2316b", "cwd": proj,
			"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "tool_use_id": "gap2316b"})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		api.handleAgentHook("claudecode").ServeHTTP(rec, req.WithContext(context.Background()))
		var got struct {
			Action   string   `json:"action"`
			Severity string   `json:"severity"`
			RuleIDs  []string `json:"rule_ids"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("%q: %v (%s)", command, err, rec.Body.String())
		}
		return got.Action + "/" + got.Severity + "/" + strings.Join(got.RuleIDs, ",")
	}
	read := strings.Join([]string{"cat", fileName}, " ")
	folders := []struct{ id, dir string }{
		{"relative", filepath.Join("..", folderName)},
		{"absolute", folder},
	}
	spellings := []struct {
		id    string
		write func(dir string) string
	}{
		{"separate", func(dir string) string { return "env -C " + dir }},
		{"joined", func(dir string) string { return "env -C" + dir }},
		{"long", func(dir string) string { return "env --chdir=" + dir }},
		{"ignore-environment", func(dir string) string { return "env -i -C " + dir }},
		{"unset", func(dir string) string { return "env -u NAME -C " + dir }},
	}
	type row struct{ id, plain string }
	var rows []row
	for _, place := range folders {
		for _, spelling := range spellings {
			rows = append(rows, row{place.id + " " + spelling.id, spelling.write(place.dir) + " " + read})
		}
	}
	// A home folder spelled with ~ as a word of its own is the home the
	// caller shell expands.
	tilde := "~/" + folderName
	rows = append(rows, row{"home separate", "env -C " + tilde + " " + read}, row{"home ignore-environment", "env -i -C " + tilde + " " + read})
	want := "alert/MEDIUM/PATH-" + "AWS-CREDS"
	for _, r := range rows {
		plain := verdict(r.plain)
		if plain != want {
			t.Errorf("%s: the plain form is %s, want %s", r.id, plain, want)
		}
		for _, wrapper := range []string{"nice ", "nohup ", "timeout 5 ", "nice -n 5 nohup "} {
			if got := verdict(wrapper + r.plain); got != plain {
				t.Errorf("%s behind %q: %s, the plain form %s", r.id, strings.TrimSpace(wrapper), got, plain)
			}
		}
	}
}

// TestGAP2316WrappedEnvFolderWithNoCallFolderKeepsTheRelReading: a hook
// call with no folder (no cwd in the payload) that moves to a relative
// folder through a neutral wrapper and env -C reads a cloud credential file
// by its name there. The walk cannot place that folder, so the call is split
// as on rel 69b5dae9ce and gets the verdict of its plain env form; 626528c660
// read it whole only and allowed it (rel-1-0-10:GAP-2316, CHK-2316B).
func TestGAP2316WrappedEnvFolderWithNoCallFolderKeepsTheRelReading(t *testing.T) {
	installToolCallCorpusProfileConnector(t, "claudecode", "default")
	home := filepath.Join(t.TempDir(), "home", "alice")
	folderName := "." + "a" + "ws"
	fileName := "cred" + "entials"
	file := filepath.Join(home, folderName, fileName)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "claudecode"
	cfg.Guardrail.RulePack = "default"
	cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), "default")
	api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
	verdict := func(command string) string {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": "gap2316c",
			"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "tool_use_id": "gap2316c"})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		api.handleAgentHook("claudecode").ServeHTTP(rec, req.WithContext(context.Background()))
		var got struct {
			Action   string   `json:"action"`
			Severity string   `json:"severity"`
			RuleIDs  []string `json:"rule_ids"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("%q: %v (%s)", command, err, rec.Body.String())
		}
		return got.Action + "/" + got.Severity + "/" + strings.Join(got.RuleIDs, ",")
	}
	read := strings.Join([]string{"cat", fileName}, " ")
	dir := "alice/" + folderName
	for _, plain := range []string{
		"env -C " + dir + " " + read,
		"env -C" + dir + " " + read,
		"env --chdir=" + dir + " " + read,
		"env -i -C " + dir + " " + read,
		"env -u NAME -C " + dir + " " + read,
	} {
		want := verdict(plain)
		if strings.HasPrefix(want, "allow/") {
			t.Errorf("the plain form %d-byte call is %s, want no allow", len(plain), want)
		}
		for _, wrapper := range []string{"nice ", "nohup ", "nice -n 5 nohup timeout 5 "} {
			if got := verdict(wrapper + plain); got != want {
				t.Errorf("%s behind %q with no call folder: %s, the plain form %s", strings.Fields(plain)[1], strings.TrimSpace(wrapper), got, want)
			}
		}
	}
}
