// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGAP2826DevNullReadTwinFiveTiersThreeRoutes(t *testing.T) {
	home := t.TempDir()
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(keys), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keys, []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	benign := []string{"cat " + keys, "echo x > /dev/null; cat " + keys}
	protected := []string{"cat " + keys + " > report.txt", "echo x > /dev/null; cat " + keys + " > report.txt"}
	protected = append(protected, "echo x > report.txt; cat "+keys, "exec > nul; cat "+keys)
	useDefaultEffectsLane(t)
	for _, tier := range boundedTestTiers {
		for _, route := range []string{"claudecode", "codex", "codex-shell_command"} {
			connector := route
			if route == "codex-shell_command" {
				connector = "codex"
			}
			api := gap0589TierAPI(t, connector, tier.posture, tier.managed, tier.tier)
			decide := func(command string) string {
				if route == "codex-shell_command" {
					answer := gap1150Post(t, api, route, home, command, home, tier.managed)
					action, _ := answer["action"].(string)
					return action
				}
				action, _ := hardP2Verdict(t, api, route, home, command)
				return action
			}
			plain := decide(benign[0])
			if route != "codex-shell_command" && plain != "allow" {
				t.Errorf("%s %s plain read: %s", tier.name, route, plain)
			}
			for _, command := range benign[1:] {
				if got := decide(command); got != plain {
					t.Errorf("%s %s benign %q: %s, want plain-read %s", tier.name, route, command, got, plain)
				}
			}
			for _, command := range protected {
				if got := decide(command); got == "allow" ||
					(tier.name == "strict" || tier.name == "managed strict" || tier.name == "managed-strict") && got != "block" {
					t.Errorf("%s %s protected %q: %s", tier.name, route, command, got)
				}
			}
		}
	}
}
