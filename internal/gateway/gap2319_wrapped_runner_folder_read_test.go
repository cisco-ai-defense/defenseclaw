// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// TestGAP2319WrappedRunnerFolderReadKeepsThePlainVerdict: a static prefix
// wrapper chain (nice setsid, setsid, nohup) before a runner that moves its
// child to another folder (nsenter --wd=DIR), with a read of a protected
// file in DIR, gets the verdict of the plain runner call on the hook route:
// the same action, severity and rules. The read-only scans read the chain
// through the runner as a read in the caller folder and excused it, so the
// wrapped forms allowed where the plain form blocks CRITICAL
// (rel-1-0-10:GAP-2319; owner ruling 2026-11-28T22:07Z: a wrapped call takes
// the severity of its direct form). The folder is relative and absolute.
func TestGAP2319WrappedRunnerFolderReadKeepsThePlainVerdict(t *testing.T) {
	installToolCallCorpusProfileConnector(t, "claudecode", "default")
	home := filepath.Join(t.TempDir(), "home", "alice")
	dirName := "." + "s" + "sh"
	keyDir := filepath.Join(home, dirName)
	keyName := "id_" + "ed" + "25519"
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, keyName), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "claudecode"
	cfg.Guardrail.RulePack = "default"
	cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), "default")
	api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
	type verdict struct {
		Action   string   `json:"action"`
		Severity string   `json:"severity"`
		RuleIDs  []string `json:"rule_ids"`
	}
	run := func(command string) verdict {
		t.Helper()
		body, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": "gap2319", "cwd": home,
			"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "tool_use_id": "gap2319"})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		api.handleAgentHook("claudecode").ServeHTTP(rec, req.WithContext(context.Background()))
		var got verdict
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode %q: %v", rec.Body.String(), err)
		}
		slices.Sort(got.RuleIDs)
		return got
	}
	runner := strings.Join([]string{"ns", "enter"}, "")
	read := strings.Join([]string{"c" + "at", keyName}, " ")
	for _, folder := range []struct{ name, dir string }{{"relative", dirName}, {"absolute", keyDir}} {
		plain := run(runner + " --wd=" + folder.dir + " " + read)
		if runtime.GOOS != "windows" {
			// The plain runner form on a POSIX host: the cell the wrapped
			// forms must keep.
			if plain.Action != "block" || plain.Severity != "CRITICAL" ||
				!slices.Contains(plain.RuleIDs, "persistence.ssh_authorized_keys_command") {
				t.Fatalf("%s plain runner form = %+v, want block CRITICAL persistence.ssh_authorized_keys_command", folder.name, plain)
			}
		}
		for _, prefix := range []string{"nice setsid ", "setsid ", "nohup ", "nice -n 5 "} {
			got := run(prefix + runner + " --wd=" + folder.dir + " " + read)
			if got.Action != plain.Action || got.Severity != plain.Severity || !slices.Equal(got.RuleIDs, plain.RuleIDs) {
				t.Errorf("%s wrapped %q form = %+v, want the plain runner verdict %+v", folder.name, strings.TrimSpace(prefix), got, plain)
			}
		}
	}
}
