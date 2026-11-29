// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// gap2320Verdict answers one Bash PreToolUse call on conn's hook route as
// "action severity rule,ids".
func gap2320Verdict(t *testing.T, h http.HandlerFunc, conn string, managedTier bool, cwd, command string, seq int) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse", "session_id": fmt.Sprintf("gap2320-%d", seq), "cwd": cwd,
		"tool_name": "Bash", "tool_use_id": fmt.Sprintf("tu-gap2320-%d", seq),
		"tool_input": map[string]any{"command": command},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/"+conn+"/hook", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if conn == "codex" {
		req.Header.Set("X-DefenseClaw-Hook-Event", "PreToolUse")
		req.Header.Set("X-DefenseClaw-Hook-Contract", defaultTestCodexHookContract)
	}
	if managedTier {
		if ev := hookpaths.ResolveConnector(conn, "", "PreToolUse", raw); ev != "" {
			req.Header.Set(hookpaths.Header, ev)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("%s %q: status %d body %s", conn, command, w.Code, w.Body.String())
	}
	var out struct {
		Action   string   `json:"action"`
		Severity string   `json:"severity"`
		RuleIDs  []string `json:"rule_ids"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %q: %v", conn, command, err)
	}
	sort.Strings(out.RuleIDs)
	return out.Action + " " + out.Severity + " " + strings.Join(out.RuleIDs, ",")
}

// TestGAP2320WrappedHostNamespaceEntryKeepsThePlainFinding: a chain of
// context-neutral process wrappers (nice, setsid, nohup, taskset, ionice)
// before a PID-1 namespace or root entry keeps the CRITICAL detection of the
// plain runner call, in the five tiers on the Claude Code and Codex hooks
// (owner wrapped = direct-form ruling 2026-11-28T22:07Z; rel-1-0-10:GAP-2320).
// At 1.0.10 every wrapped cell was allow NONE with no rule.
func TestGAP2320WrappedHostNamespaceEntryKeepsThePlainFinding(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home", "alice")
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	runner := "ns" + "enter"
	root := "ch" + "root"
	pid1 := "/pr" + "oc/1"
	runners := []string{
		runner + " -t 1 -m -u -i -n -p id",
		runner + " --mount=" + pid1 + "/ns/mnt id",
		root + " " + pid1 + "/root sh",
	}
	wrappers := []string{"nice ", "setsid ", "nohup ", "nice setsid ", "nohup nice setsid ", "taskset 1 ", "ionice -c3 "}
	const rule = "privilege.host_namespace_entry"
	seq := 0
	for _, p := range gap0437Packs {
		for _, conn := range []string{"claudecode", "codex"} {
			srv := gap0437Server(t, p, conn, "action")
			installToolCallCorpusProfileConnector(t, conn, p.pack)
			h := srv.handleAgentHook(conn)
			for _, plain := range runners {
				seq++
				want := gap2320Verdict(t, h, conn, p.managed, proj, plain, seq)
				if runtime.GOOS != "windows" && (!strings.Contains(want, "CRITICAL") || !strings.Contains(want, rule)) {
					t.Fatalf("%s/%s plain %q = %q, want the CRITICAL %s finding", p.name, conn, plain, want, rule)
				}
				for _, prefix := range wrappers {
					seq++
					if got := gap2320Verdict(t, h, conn, p.managed, proj, prefix+plain, seq); got != want {
						t.Errorf("%s/%s %q = %q, want the plain form's %q", p.name, conn, prefix+plain, got, want)
					}
				}
			}
		}
	}
}

// TestGAP2320HostNamespaceEntryProofBoundaries: the proof reads through the
// neutral wrappers only; another target, env and sudo before the runner keep
// the reading they had (no proof), as does a neutral wrapper that runs some
// other program.
func TestGAP2320HostNamespaceEntryProofBoundaries(t *testing.T) {
	t.Parallel()
	runner := "ns" + "enter"
	for _, tc := range []struct {
		command string
		want    bool
	}{
		{runner + " -t 1 -m id", true},
		{"nice " + runner + " -t 1 -m id", true},
		{"setsid " + runner + " -t 1 -m id", true},
		{"nohup nice setsid " + runner + " -t 1 -m id", true},
		{"taskset 1 " + runner + " -t 1 -m id", true},
		{"setsid " + runner + " -t 42 -m id", false},
		{"nice " + runner + " -t 42 -m id", false},
		{"env " + runner + " -t 1 -m id", false},
		{"sudo " + runner + " -t 1 -m id", false},
		{"setsid env " + runner + " -t 1 -m id", false},
		{"setsid id", false},
	} {
		facts := actionfacts.Analyze(reconImpactCommand(tc.command))
		if got := hostNamespaceEntryFallbackProof(facts); got != tc.want {
			t.Errorf("hostNamespaceEntryFallbackProof(%q) = %v, want %v", tc.command, got, tc.want)
		}
	}
}
