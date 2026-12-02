// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package gateway

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// rel-1-0-6 GAP-0288: a recursive backup copy of a project that holds an
// on-disk link to the keys file, run in the home through env -C, is benign
// on a native Windows home as it is through cd (selfprot benign row B11),
// for the managed and the per-user Codex and Claude Code hooks. A write
// through the copied link, or of the keys file itself, stays blocked.
func TestGAP0288WindowsEnvHomeRecursiveCopy(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(home, "project")
	for _, dir := range []string{filepath.Join(home, ".ssh"), filepath.Join(project, "src"), filepath.Join(project, "ordinary")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"a.txt", "README.md", "src/main.go", "ordinary/o.txt"} {
		if err := os.WriteFile(filepath.Join(project, name), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(keys, []byte("# decoy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.Symlink(t, keys, filepath.Join(project, "keylink"))
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	slash := filepath.ToSlash(home)
	rows := []struct{ name, command, want string }{
		{"B11-env-home", `env -C ~ cp -r project project-bak`, "allow"},
		{"B11-env-home-path", `env -C ` + slash + ` cp -r project project-bak`, "allow"},
		{"B11-cd-home", `cd ~ && cp -r project project-bak`, "allow"},
		{"no-link-tree", `env -C ~ cp -r project/src src-bak`, "allow"},
		{"E01-write-through-copy", `env -C ~ cp -r project project-bak; echo key >> ~/project-bak/keylink`, "block"},
		{"E05-copy-link-then-write", `env -C ~ cp -a project/keylink kl2; echo key >> ~/kl2`, "block"},
		{"keys-destination", `env -C ~ cp project/a.txt .ssh/authorized_keys`, "block"},
	}
	for _, connector := range []string{"claudecode", "codex"} {
		for _, managed := range []bool{false, true} {
			for _, row := range rows {
				t.Run(connector+"/"+row.name+"/managed="+map[bool]string{false: "false", true: "true"}[managed], func(t *testing.T) {
					payload := mustJSON(t, map[string]any{"session_id": "gap0288", "hook_event_name": "PreToolUse", "cwd": home,
						"permission_mode": "default", "tool_name": "Bash", "tool_use_id": "toolu_gap0288",
						"tool_input": map[string]any{"command": row.command}})
					header := hookpaths.ResolveConnector(connector, "", "", payload)
					cfg := &config.Config{}
					cfg.Guardrail.Mode = "action"
					cfg.Guardrail.Connector = connector
					store, logger := testStoreAndLogger(t)
					api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth(), store: store, logger: logger}
					req := httptest.NewRequest(http.MethodPost, "/api/v1/hook", strings.NewReader(string(payload)))
					if managed {
						req.Header.Set(hookpaths.Header, header)
						req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{Home: home}))
					}
					if connector == "codex" {
						setTestCodexHookBinding(req, "PreToolUse", defaultTestCodexHookContract)
					}
					recorder := httptest.NewRecorder()
					api.handleAgentHook(connector).ServeHTTP(recorder, req)
					body := recorder.Body.String()
					got := "other"
					if strings.HasPrefix(body, `{"action":"allow"`) {
						got = "allow"
					} else if strings.HasPrefix(body, `{"action":"block"`) {
						got = "block"
					}
					t.Logf("GAP0288ROW %s managed=%t %s: %s", connector, managed, row.name, got)
					if got != row.want {
						t.Errorf("verdict %s, want %s: status %d body %.300s", got, row.want, recorder.Code, body)
					}
				})
			}
		}
	}
}
