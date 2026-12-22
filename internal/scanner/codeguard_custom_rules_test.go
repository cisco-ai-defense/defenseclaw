// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCustomRuleFile(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeMarkerSource(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "app.py")
	if err := os.WriteFile(path, []byte("print('dccert-marker-ok')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const validCustomRule = "" +
	"rules:\n" +
	"  - id: CG-OK\n" +
	"    severity: high\n" +
	"    title: marker\n" +
	"    pattern: \"dccert-marker-ok\"\n" +
	"    extensions: [\".py\"]\n"

// A custom rule the operator asked for must not disappear. `scan code`
// reports a clean result only after every rule file was loaded.
func TestScanCodeDoesNotTreatABrokenCustomRuleAsClean(t *testing.T) {
	target := writeMarkerSource(t, t.TempDir())

	t.Run("invalid pattern", func(t *testing.T) {
		rules := t.TempDir()
		writeCustomRuleFile(t, rules, "custom.yaml", validCustomRule+
			"  - id: CG-BAD\n    severity: high\n    title: broken\n    pattern: \"[\"\n    extensions: [\".py\"]\n")
		result, err := ScanCode(t.Context(), target, rules)
		if err == nil || result != nil {
			t.Fatalf("ScanCode = %+v, %v; want an error and no clean result", result, err)
		}
		msg := err.Error()
		if !strings.Contains(msg, "custom.yaml") || !strings.Contains(msg, "CG-BAD") {
			t.Fatalf("error = %v; want the rule file and CG-BAD", err)
		}
	})

	t.Run("broken yaml", func(t *testing.T) {
		rules := t.TempDir()
		writeCustomRuleFile(t, rules, "broken.yaml", "rules: [\n")
		result, err := ScanCode(t.Context(), target, rules)
		if err == nil || result != nil {
			t.Fatalf("ScanCode = %+v, %v; want an error and no clean result", result, err)
		}
		if !strings.Contains(err.Error(), "broken.yaml") {
			t.Fatalf("error = %v; want broken.yaml", err)
		}
	})

	t.Run("fixed file is loaded", func(t *testing.T) {
		rules := t.TempDir()
		writeCustomRuleFile(t, rules, "custom.yaml", "rules: [\n")
		if _, err := ScanCode(t.Context(), target, rules); err == nil {
			t.Fatal("broken YAML was treated as a complete scan")
		}
		writeCustomRuleFile(t, rules, "custom.yaml", validCustomRule)
		result, err := ScanCode(t.Context(), target, rules)
		if err != nil {
			t.Fatalf("ScanCode after the file was fixed: %v", err)
		}
		var found bool
		for _, f := range result.Findings {
			if f.ID == "CG-OK" {
				found = true
			}
		}
		if !found {
			t.Fatalf("findings = %+v; want CG-OK", result.Findings)
		}
	})
}

// Hook-time scans stay best-effort: a bad pattern is reported, and the
// rules that did compile still run. `scan code` is the strict path.
func TestCodeGuardBestEffortKeepsValidCustomRulesWhenAnotherPatternIsInvalid(t *testing.T) {
	target := writeMarkerSource(t, t.TempDir())
	rules := t.TempDir()
	writeCustomRuleFile(t, rules, "custom.yaml", validCustomRule+
		"  - id: CG-BAD\n    severity: high\n    title: broken\n    pattern: \"[\"\n    extensions: [\".py\"]\n")
	var reported []string
	prev := reportCustomRuleProblem
	reportCustomRuleProblem = func(problem error) {
		reported = append(reported, problem.Error())
		prev(problem)
	}
	t.Cleanup(func() { reportCustomRuleProblem = prev })
	result, err := NewCodeGuardScanner(rules).Scan(context.Background(), target)
	if err != nil {
		t.Fatalf("best-effort scan: %v", err)
	}
	var found bool
	for _, f := range result.Findings {
		if f.ID == "CG-OK" {
			found = true
		}
		if f.ID == "CG-BAD" {
			t.Fatalf("invalid rule produced a finding: %+v", f)
		}
	}
	if !found {
		t.Fatalf("findings = %+v; want CG-OK", result.Findings)
	}
	joined := strings.Join(reported, "\n")
	if !strings.Contains(joined, "custom.yaml") || !strings.Contains(joined, "CG-BAD") {
		t.Fatalf("skipped rule was not reported: %q", joined)
	}
}
