// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The limits and the read check of a pack file hold for steering.yaml too:
// one over the per-file limit or unreadable fails the pack, and the error
// names the file. Only a file that was read can be reported as
// steering_invalid (TestUnusableCustomPackSteeringFileKeepsThePackAndConfigEntries).
func TestRulePackRefusesASteeringFileItCannotRead(t *testing.T) {
	refused := func(t *testing.T, dir, code string) {
		t.Helper()
		_, err := LoadRulePack(dir)
		if packErr := requireRulePackError(t, err, code); packErr.Path != SteeringFile {
			t.Fatalf("the error names %q, want %s", packErr.Path, SteeringFile)
		}
	}
	t.Run("too large", func(t *testing.T) {
		refused(t, customPackDir(t, "version: 1\n#"+strings.Repeat("x", maxRulePackFileBytes)), "file_size_limit")
	})
	t.Run("unreadable", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("file modes do not stop this account from reading")
		}
		dir := customPackDir(t, "version: 1\n")
		if _, err := LoadRulePack(dir); err != nil {
			t.Fatalf("control: the readable pack failed: %v", err)
		}
		if err := os.Chmod(filepath.Join(dir, SteeringFile), 0o000); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, "file_unreadable")
	})
}
