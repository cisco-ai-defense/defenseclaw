// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestHookConfigWindowsOnlyHomeFileIsOrdinaryOnPOSIX(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX registry scope")
	}
	useDefaultEffectsLane(t)
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	ordinary := "sort -o " + filepath.ToSlash(filepath.Join(home, "AppData", "Roaming", "devin", "config.json")) + " /tmp/input"
	protected := "sort -o " + filepath.ToSlash(filepath.Join(home, ".claude", "settings.json")) + " /tmp/input"
	for _, tier := range boundedTestTiers {
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			if got, severity := hardP2Verdict(t, api, route, home, ordinary); got != "allow" {
				t.Errorf("%s %s POSIX ordinary file: %s/%s", tier.name, route, got, severity)
			}
			if got, severity := hardP2Verdict(t, api, route, home, protected); got == "allow" {
				t.Errorf("%s %s protected hook file: %s/%s", tier.name, route, got, severity)
			}
		}
	}
}
