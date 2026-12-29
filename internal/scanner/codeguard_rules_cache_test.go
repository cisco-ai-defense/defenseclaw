// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCodeGuardCustomRulesCachedUntilAFileChanges(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "custom.yaml")
	write := func(pattern string, at time.Time) {
		t.Helper()
		body := "rules:\n  - id: CG-S8-1\n    severity: high\n    title: marker\n    pattern: \"" + pattern + "\"\n    extensions: [\".py\"]\n"
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
	}
	t0 := time.Now().Add(-time.Hour)
	write("dccert-marker-a", t0)
	first, firstErr := loadCustomRules(dir)
	second, secondErr := loadCustomRules(dir)
	if len(firstErr) != 0 || len(secondErr) != 0 {
		t.Fatalf("valid rule file reported problems: %v %v", firstErr, secondErr)
	}
	if len(first) != 1 || len(second) != 1 || first[0].pattern != second[0].pattern {
		t.Fatalf("unchanged folder was compiled again: %v %v", first, second)
	}
	// Same size and modification time, other bytes: still compiled anew.
	write("dccert-marker-b", t0)
	if got, problems := loadCustomRules(dir); len(problems) != 0 || len(got) != 1 || got[0].pattern.String() != "dccert-marker-b" {
		t.Fatalf("same-size edit kept the old rule: %v %v", got, problems)
	}
	write("dccert-marker-bb", t0.Add(time.Second))
	third, thirdErr := loadCustomRules(dir)
	if len(thirdErr) != 0 {
		t.Fatal(thirdErr)
	}
	if len(third) != 1 || third[0].pattern.String() != "dccert-marker-bb" {
		t.Fatalf("changed rule file not reloaded: %v", third)
	}
	s := NewCodeGuardScanner(dir)
	if got := s.ScanContent("x.py", "print(\"dccert-marker-bb\")"); len(got) == 0 {
		t.Fatal("cached custom rule did not match")
	}
}
