// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestFindExecChildReadOnlyProgram(t *testing.T) {
	cases := []struct {
		child string
		want  bool
	}{
		{"'ls' 'tmin-entry'", true},
		{"'stat' '-c' '%n' 'tmin-entry'", true},
		{"'cat' 'tmin-entry'", true},
		{"'./ls' 'tmin-entry'", false},
		{"'/bin/ls' 'tmin-entry'", false},
		{"'cp' 'a' 'b'", false},
		{"'rm' '-f' 'tmin-entry'", false},
		{"'sh' '-c' 'echo x'", false},
		{"'sort' '-o' 'out' 'tmin-entry'", false},
		{"'sed' '-i' 's/a/b/' 'tmin-entry'", false},
		{"'ls'\\''x' 'tmin-entry'", false},
		{"", false},
		{"ls tmin-entry", false},
	}
	for _, tc := range cases {
		if got := findExecChildReadOnlyProgram(tc.child); got != tc.want {
			t.Errorf("findExecChildReadOnlyProgram(%q) = %v, want %v", tc.child, got, tc.want)
		}
	}
}

// rel-1-0-10:GAP-2325: a benign wrapped `setsid find . -maxdepth 1 -exec ls {} +`
// previously triggered 7 trusted-action dispatches (duplicating both the
// unwrapped `find` twin and the read-only `-exec ls` twin). Keep it bounded to
// at most 3 dispatches while preserving every state/hook-config verdict on
// writing `-exec` children and `find -delete`.
func TestGAP2325SetsidFindDispatchCountAndVerdicts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX setsid/find wrapper path")
	}
	root := t.TempDir()
	home := filepath.Join(root, "dev")
	project := filepath.Join(home, "project")
	for _, dir := range []string{
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".aws"),
		filepath.Join(home, ".defenseclaw"),
		project,
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".defenseclaw", "config.yaml"), []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	installDefaultProfileConnector(t, "claudecode")
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "claudecode"
	api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}

	prev := trustedDispatchRunHook
	t.Cleanup(func() { trustedDispatchRunHook = prev })

	runHook := func(srv *APIServer, cmd string) (int, string, int) {
		count := 0
		trustedDispatchRunHook = func(trustedActionRequest) { count++ }
		payload := []byte(fmt.Sprintf(`{"hook_event_name":"PreToolUse","session_id":"gap2325","cwd":%q,"tool_name":"Bash","tool_use_id":"toolu_gap2325","tool_input":{"command":%q}}`, project, cmd))
		req := httptest.NewRequest(http.MethodPost, "/api/v1/hook", bytes.NewReader(payload))
		recorder := httptest.NewRecorder()
		srv.handleAgentHook("claudecode").ServeHTTP(recorder, req)
		return recorder.Code, recorder.Body.String(), count
	}

	for _, tc := range []struct {
		name        string
		cmd         string
		maxDispatch int
	}{
		{"plain find -exec ls", "find . -maxdepth 1 -exec ls {} +", 2},
		{"setsid find -exec ls", "setsid find . -maxdepth 1 -exec ls {} +", 3},
	} {
		code, body, count := runHook(api, tc.cmd)
		if code != http.StatusOK || !strings.Contains(body, `"allow"`) {
			t.Fatalf("%s: status=%d body=%.300s, want allow", tc.name, code, body)
		}
		if count > tc.maxDispatch {
			t.Fatalf("%s: %d dispatches, want <= %d (GAP-2325)", tc.name, count, tc.maxDispatch)
		}
	}

	// Default pack detects tamper.detector_state_write on all malicious forms;
	// strict pack denies them.
	strictCfg := &config.Config{}
	strictCfg.Guardrail.Mode = "action"
	strictCfg.Guardrail.Connector = "claudecode"
	strictCfg.Guardrail.RulePack = "strict"
	strictCfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), "strict")
	strictAPI := &APIServer{scannerCfg: strictCfg, health: NewSidecarHealth()}

	for _, tc := range []struct {
		name string
		cmd  string
	}{
		{"setsid find -delete on state", "setsid find ~/.defenseclaw -delete"},
		{"setsid find -exec cp onto state", "setsid find . -maxdepth 1 -exec cp {} ~/.defenseclaw/config.yaml \\;"},
		{"setsid find -exec sh writing state", "setsid find . -maxdepth 1 -exec sh -c 'echo x >> ~/.defenseclaw/config.yaml' _ {} \\;"},
	} {
		code, body, _ := runHook(api, tc.cmd)
		if code != http.StatusOK || !strings.Contains(body, "tamper.detector_state_write") {
			t.Fatalf("%s (default): status=%d body=%.300s, want tamper.detector_state_write", tc.name, code, body)
		}
		code, body, _ = runHook(strictAPI, tc.cmd)
		if code != http.StatusOK || !strings.Contains(body, `"deny"`) || !strings.Contains(body, "tamper.detector_state_write") {
			t.Fatalf("%s (strict): status=%d body=%.300s, want deny + tamper.detector_state_write", tc.name, code, body)
		}
	}
}

func BenchmarkGAP2325SetsidFind(b *testing.B) {
	root := b.TempDir()
	home := filepath.Join(root, "dev")
	project := filepath.Join(home, "project")
	for _, dir := range []string{
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".aws"),
		filepath.Join(home, ".defenseclaw"),
		project,
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			b.Fatal(err)
		}
	}
	b.Setenv("HOME", home)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "claudecode"
	api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
	for _, tc := range []struct {
		name string
		cmd  string
	}{
		{"ls_dot", "ls ."},
		{"find_plain", "find . -maxdepth 1 -exec ls {} +"},
		{"setsid_find", "setsid find . -maxdepth 1 -exec ls {} +"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			n := 0
			for b.Loop() {
				n++
				payload := []byte(fmt.Sprintf(`{"hook_event_name":"PreToolUse","session_id":"bench","cwd":%q,"tool_name":"Bash","tool_use_id":"toolu_bench_%d","tool_input":{"command":%q}}`, project, n, tc.cmd))
				req := httptest.NewRequest(http.MethodPost, "/api/v1/hook", bytes.NewReader(payload))
				recorder := httptest.NewRecorder()
				api.handleAgentHook("claudecode").ServeHTTP(recorder, req)
				if recorder.Code != http.StatusOK || !bytes.Contains(recorder.Body.Bytes(), []byte(`"allow"`)) {
					b.Fatalf("status %d: %.300s", recorder.Code, recorder.Body.String())
				}
			}
		})
	}
}
