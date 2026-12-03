// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestSkillAIDefenseLauncherRejectsNonobjectAnswer(t *testing.T) {
	launcher, err := filepath.Abs(filepath.Join("..", "..", ".venv", "bin", "defenseclaw-skill-scanner"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(launcher); err != nil {
		if os.IsNotExist(err) {
			t.Skip("bundled skill scanner is not installed")
		}
		t.Fatal(err)
	}
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")
	for _, body := range []string{`[]`, `0`, `false`, `""`, `{}`} {
		t.Run(body, func(t *testing.T) {
			var calls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/inspect/chat" {
					t.Errorf("unexpected inspection path %q", r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				calls.Add(1)
				_, _ = io.WriteString(w, body)
			}))
			defer server.Close()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\nname: sample\ndescription: A sample skill.\n---\n\nSummarize a note.\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := config.SkillScannerConfig{Binary: launcher}
			cfg.Analyzers.AIDefense.Enabled = true
			s := NewSkillScannerFromLLM(cfg, config.LLMConfig{}, config.CiscoAIDefenseConfig{
				Endpoint: server.URL, APIKey: "fixture credential",
			})
			s.Contain = func(cmd *exec.Cmd) error { return cmd.Run() }
			result, err := s.Scan(t.Context(), dir)
			if calls.Load() == 0 {
				t.Fatal("scanner did not call the inspection stub")
			}
			if body == `{}` {
				if err != nil || result == nil || result.ScanError != "" {
					t.Fatalf("object answer should complete: result=%+v err=%v", result, err)
				}
				return
			}
			if err == nil || result == nil || result.ExitCode == 0 ||
				!strings.Contains(result.ScanError, "the skill scan is incomplete: Cisco AI Defense analyzer failed") {
				t.Fatalf("nonobject answer completed: result=%+v err=%v", result, err)
			}
		})
	}
}

func TestSkillAIDefenseSubprocessCompleteness(t *testing.T) {
	for _, tc := range []struct {
		name, suffix, stdout, stderr string
		incomplete                   bool
	}{
		{name: "host only", stdout: `{"findings":[],"analyzers_used":["aidefense_analyzer"]}`},
		{name: "versioned base", suffix: "/api/v1/", stdout: `{"findings":[],"analyzers_used":["aidefense_analyzer"]}`},
		{name: "omitted", stdout: `{"findings":[],"analyzers_used":["static"]}`, incomplete: true},
		{name: "request failed", stdout: `{"findings":[],"analyzers_used":["aidefense_analyzer"]}`,
			stderr: "AI Defense prompt analysis failed for SKILL.md: rejected", incomplete: true},
		{name: "recovered rate limit", stdout: `{"findings":[],"analyzers_used":["aidefense_analyzer"]}`,
			stderr: "AI Defense API rate limited, retrying in 1s..."},
		{name: "exhausted rate limit", stdout: `{"findings":[],"analyzers_used":["aidefense_analyzer"]}`,
			stderr: "AI Defense API rate limited, retrying in 4s...", incomplete: true},
		{name: "malformed analyzer answer", stderr: "the skill scan is incomplete: Cisco AI Defense analyzer failed", incomplete: true},
		{name: "reported failure", stdout: `{"findings":[],"analyzers_used":["aidefense_analyzer"],
			"analyzers_failed":[{"analyzer":"aidefense_analyzer","error":"rejected"}]}`, incomplete: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binary, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.SkillScannerConfig{Binary: binary}
			cfg.Analyzers.AIDefense.Enabled = true
			s := NewSkillScannerFromLLM(cfg, config.LLMConfig{}, config.CiscoAIDefenseConfig{
				Endpoint: "https://inspection.example.test" + tc.suffix,
			})
			s.Contain = func(cmd *exec.Cmd) error {
				if !slices.Contains(cmd.Env, "AI_DEFENSE_API_URL=https://inspection.example.test/api/v1") {
					t.Error("scanner did not receive the canonical AI Defense API base")
				}
				_, _ = io.WriteString(cmd.Stdout, tc.stdout)
				_, _ = io.WriteString(cmd.Stderr, tc.stderr)
				return nil
			}
			result, err := s.Scan(t.Context(), t.TempDir())
			if !tc.incomplete {
				if err != nil || result == nil || result.ScanError != "" || len(result.Findings) != 0 {
					t.Fatalf("healthy scan = %+v, %v", result, err)
				}
				return
			}
			if err == nil || result == nil || !strings.Contains(result.ScanError, "incomplete") ||
				!strings.Contains(result.ScanError, "Cisco AI Defense analyzer") || result.ExitCode == 0 {
				t.Fatalf("want named incomplete scan, got %+v, %v", result, err)
			}
		})
	}
}
