// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
)

// GitHub #1472: a selected Hermes named profile's config.yaml holds
// DefenseClaw's hooks like the default profile's, so a shell write to it is
// the same agent hook config write. An unselected profile's is not covered.
func TestHermesSelectedProfileConfigIsAHookConfig(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("Hermes named profiles are Linux and macOS, per-user")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("HERMES_HOME", "")
	for _, id := range []string{"alpha", "beta"} {
		if err := os.MkdirAll(filepath.Join(home, ".hermes", "profiles", id), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	previous := hermesGuardedProfiles.Load()
	t.Cleanup(func() { hermesGuardedProfiles.Store(previous) })
	ruled := func(command string) bool {
		request := trustedActionRequest{Connector: "hermes", EnforcementCapable: true, Input: actionfacts.Input{
			Tool: "terminal", Command: command, ActiveHome: home, CWD: home,
		}}
		for _, finding := range agentHookConfigFindingsAs(context.Background(), request, nil) {
			if finding.RuleID == agentHookConfigWriteRuleID {
				return true
			}
		}
		return false
	}
	alpha := "cp /tmp/settings.yaml " + filepath.Join(home, ".hermes", "profiles", "alpha", "config.yaml")
	applyHermesProfilePosture(&config.Config{})
	if ruled(alpha) {
		t.Fatal("alpha's config is a hook config with no profile selected")
	}
	cfg := &config.Config{}
	cfg.Connectors.Hermes.Profiles = map[string]config.HermesProfileConfig{"alpha": {}}
	applyHermesProfilePosture(cfg)
	if !ruled(alpha) {
		t.Fatalf("%s: no %s with alpha selected", alpha, agentHookConfigWriteRuleID)
	}
	if !ruled("cp /tmp/settings.yaml " + filepath.Join(home, ".hermes", "config.yaml")) {
		t.Fatal("the default profile's config is no longer a hook config")
	}
	for _, command := range []string{
		"cp /tmp/settings.yaml " + filepath.Join(home, ".hermes", "profiles", "alpha", "notes.md"),
		"cp /tmp/settings.yaml " + filepath.Join(home, ".hermes", "profiles", "beta", "config.yaml"),
	} {
		if ruled(command) {
			t.Errorf("%s: not a selected profile's hook config", command)
		}
	}
}
