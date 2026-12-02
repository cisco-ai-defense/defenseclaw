// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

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
