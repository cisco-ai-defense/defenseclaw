// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// stageRefusalCodexAuthority gives the multi-connector start tests the Codex
// authority a Windows per-user setup has: agent_discovery.json is not
// executable authority there, so the protected hook-contract lock entry
// names the Codex executable (the test image copied as codex.exe, which
// answers as the bounded app-server helper), the data folder trusts it, and
// the profile holds the native hook launcher (rel-1-0-10:GAP-1527). It is the
// fixture the Windows Codex lifecycle tests use
// (codex_registration_recovery_windows_test.go). It returns the staged
// executable evidence.
func stageRefusalCodexAuthority(t *testing.T, dataDir, codexHome string) connector.SetupOpts {
	t.Helper()
	runtimeHome := testenv.PrivateTempDir(t)
	launcherDir := filepath.Join(runtimeHome, ".local", "bin")
	if err := os.MkdirAll(launcherDir, 0o700); err != nil {
		t.Fatal(err)
	}
	testenv.SetHome(t, runtimeHome)
	t.Setenv("CODEX_HOME", codexHome)
	trust, err := json.Marshal(map[string]interface{}{
		"ai_discovery": map[string]interface{}{
			"require_trusted_binary_paths": true,
			"trusted_binary_prefixes":      []string{dataDir},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "config.yaml"), append(trust, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	var opts connector.SetupOpts
	prepareCodexSetupPolicyFixture(t, dataDir, &opts)
	if err := os.Link(opts.AgentExecutable, filepath.Join(launcherDir, "defenseclaw-hook.exe")); err != nil {
		t.Fatalf("link the native hook launcher fixture: %v", err)
	}
	return opts
}

// republishRefusalCodexAuthority publishes the fresh setup-selected receipt
// a CLI re-add of Codex writes, for a start after the lock entry was removed.
func republishRefusalCodexAuthority(t *testing.T, dataDir string, opts connector.SetupOpts) {
	t.Helper()
	publishCodexSetupSelectionFixture(t, dataDir, opts)
}

// ownHookMarker is a text every DefenseClaw hook command the per-user setup
// writes contains: on Windows the native hook launcher.
func ownHookMarker(string) string { return "defenseclaw-hook.exe" }
