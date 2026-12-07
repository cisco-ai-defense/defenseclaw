// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// rel-1-0-10:GAP-2099: a per-user gateway with Claude Code configured starts
// the nested skill walk of its account's home folder; a gateway without
// Claude Code, or a managed (standalone enterprise) gateway, whose callers'
// homes are not the service account's, starts none.
func TestPrewarmClaudeCodeHomeSkillWalkOnlyForAPerUserClaudeCodeGateway(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	want, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(want) {
		t.Skipf("no absolute home folder: %q %v", want, err)
	}
	var walked []string
	previous := prewarmHookProjectSkillDirs
	prewarmHookProjectSkillDirs = func(dir string) { walked = append(walked, dir) }
	t.Cleanup(func() { prewarmHookProjectSkillDirs = previous })
	for _, tc := range []struct {
		name      string
		connector string
		managed   bool
		want      bool
	}{
		{"per-user claudecode", "claudecode", false, true},
		{"per-user codex only", "codex", false, false},
		{"managed claudecode", "claudecode", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			walked = nil
			cfg := &config.Config{}
			cfg.Guardrail.Connector = tc.connector
			if tc.managed {
				cfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
				cfg.Enterprise.Profile = managed.ProfileStandalone
			}
			(&Sidecar{cfg: cfg}).prewarmClaudeCodeHomeSkillWalk()
			switch {
			case tc.want && (len(walked) != 1 || walked[0] != want):
				t.Fatalf("walks = %v, want one of the home folder %s", walked, want)
			case !tc.want && len(walked) != 0:
				t.Fatalf("walks = %v, want none", walked)
			}
		})
	}
}
