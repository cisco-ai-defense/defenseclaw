// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

	t.Run("empty pattern", func(t *testing.T) {
		rules := t.TempDir()
		writeCustomRuleFile(t, rules, "custom.yaml", validCustomRule+
			"  - id: CG-EMPTY\n    severity: high\n    title: no pattern\n    extensions: [\".py\"]\n")
		result, err := ScanCode(t.Context(), target, rules)
		if err == nil || result != nil {
			t.Fatalf("ScanCode = %+v, %v; want an error and no clean result", result, err)
		}
		msg := err.Error()
		if !strings.Contains(msg, "custom.yaml") || !strings.Contains(msg, "CG-EMPTY") {
			t.Fatalf("error = %v; want the rule file and CG-EMPTY", err)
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

	for name, rest := range map[string]string{
		"broken second document": "---\nrules: [\n",
		"valid second document":  "---\n" + strings.ReplaceAll(validCustomRule, "CG-OK", "CG-SECOND"),
	} {
		t.Run(name, func(t *testing.T) {
			rules := t.TempDir()
			writeCustomRuleFile(t, rules, "stream.yaml", validCustomRule+rest)
			result, err := ScanCode(t.Context(), target, rules)
			if err == nil || result != nil {
				t.Fatalf("ScanCode = %+v, %v; want an error and no clean result", result, err)
			}
			if !strings.Contains(err.Error(), "stream.yaml") {
				t.Fatalf("error = %v; want stream.yaml", err)
			}
			// A best-effort scan keeps the rules of the first document.
			best, err := NewCodeGuardScanner(rules).Scan(t.Context(), target)
			if err != nil {
				t.Fatalf("best-effort scan: %v", err)
			}
			if len(best.Findings) != 1 || best.Findings[0].ID != "CG-OK" {
				t.Fatalf("best-effort findings = %+v; want only CG-OK", best.Findings)
			}
		})
	}

	t.Run("file with no YAML in it", func(t *testing.T) {
		rules := t.TempDir()
		writeCustomRuleFile(t, rules, "empty.yaml", "")
		writeCustomRuleFile(t, rules, "comments.yaml", "# no rules yet\n")
		if _, err := ScanCode(t.Context(), target, rules); err != nil {
			t.Fatalf("ScanCode = %v; want no custom rules and no error", err)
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

func skipWhenMode000DoesNotHideTheFile(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("mode 000 does not hide a file from root, or on Windows")
	}
}

func hidePath(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o700) })
}

// A custom rule the operator asked for must not disappear when its file or
// the rules directory cannot be read. A directory that is not there is still
// no custom rules: that is the default before anyone adds one.
func TestScanCodeDoesNotTreatAnUnreadableCustomRuleAsClean(t *testing.T) {
	skipWhenMode000DoesNotHideTheFile(t)
	target := writeMarkerSource(t, t.TempDir())

	t.Run("unreadable file", func(t *testing.T) {
		rules := t.TempDir()
		writeCustomRuleFile(t, rules, "custom.yaml", validCustomRule)
		hidePath(t, filepath.Join(rules, "custom.yaml"))
		result, err := ScanCode(t.Context(), target, rules)
		if err == nil || result != nil {
			n := 0
			if result != nil {
				n = len(result.Findings)
			}
			t.Fatalf("unreadable FILE: clean result, findings=%d err=%v", n, err)
		}
		if !strings.Contains(err.Error(), "custom.yaml") {
			t.Fatalf("error = %v; want custom.yaml", err)
		}
	})

	t.Run("unreadable directory", func(t *testing.T) {
		rules := t.TempDir()
		writeCustomRuleFile(t, rules, "custom.yaml", validCustomRule)
		hidePath(t, rules)
		result, err := ScanCode(t.Context(), target, rules)
		if err == nil || result != nil {
			n := 0
			if result != nil {
				n = len(result.Findings)
			}
			t.Fatalf("unreadable DIR: clean result, findings=%d err=%v", n, err)
		}
		if !strings.Contains(err.Error(), rules) {
			t.Fatalf("error = %v; want the rules directory", err)
		}
	})

	t.Run("readable again", func(t *testing.T) {
		rules := t.TempDir()
		path := filepath.Join(rules, "custom.yaml")
		writeCustomRuleFile(t, rules, "custom.yaml", validCustomRule)
		hidePath(t, path)
		if _, err := ScanCode(t.Context(), target, rules); err == nil {
			t.Fatal("unreadable file was treated as a complete scan")
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		result, err := ScanCode(t.Context(), target, rules)
		if err != nil {
			t.Fatalf("ScanCode after the file could be read: %v", err)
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

func TestScanCodeTreatsAMissingCustomRulesDirectoryAsNoCustomRules(t *testing.T) {
	target := writeMarkerSource(t, t.TempDir())
	rules := filepath.Join(t.TempDir(), "absent")
	result, err := ScanCode(t.Context(), target, rules)
	if err != nil {
		t.Fatalf("missing rules directory = %+v, %v; want a normal scan", result, err)
	}
}

// Hook-time scans stay best-effort and say so once. A later hook for the same
// rules-directory content must not write the line again.
func TestCodeGuardBestEffortWarnsOnceWhenACustomRuleCannotBeRead(t *testing.T) {
	skipWhenMode000DoesNotHideTheFile(t)
	target := writeMarkerSource(t, t.TempDir())

	scanTwice := func(t *testing.T, rules string) (reported []string, sawOK bool) {
		t.Helper()
		prev := reportCustomRuleProblem
		reportCustomRuleProblem = func(problem error) {
			reported = append(reported, problem.Error())
			prev(problem)
		}
		t.Cleanup(func() { reportCustomRuleProblem = prev })
		for i := 0; i < 2; i++ {
			result, err := NewCodeGuardScanner(rules).Scan(context.Background(), target)
			if err != nil || result == nil {
				t.Fatalf("best-effort scan: result=%+v err=%v", result, err)
			}
			for _, f := range result.Findings {
				if f.ID == "CG-OK" {
					sawOK = true
				}
			}
		}
		return reported, sawOK
	}

	t.Run("unreadable file", func(t *testing.T) {
		rules := t.TempDir()
		writeCustomRuleFile(t, rules, "ok.yaml", validCustomRule)
		writeCustomRuleFile(t, rules, "custom.yaml", validCustomRule)
		hidePath(t, filepath.Join(rules, "custom.yaml"))
		reported, sawOK := scanTwice(t, rules)
		if len(reported) != 1 || !strings.Contains(reported[0], "custom.yaml") {
			t.Fatalf("warnings = %q; want one line naming custom.yaml", reported)
		}
		if !sawOK {
			t.Fatal("best-effort scan dropped the readable custom rule")
		}
	})

	t.Run("unreadable directory", func(t *testing.T) {
		rules := t.TempDir()
		writeCustomRuleFile(t, rules, "custom.yaml", validCustomRule)
		hidePath(t, rules)
		reported, sawOK := scanTwice(t, rules)
		if len(reported) != 1 || !strings.Contains(reported[0], rules) {
			t.Fatalf("warnings = %q; want one line naming the rules directory", reported)
		}
		if sawOK {
			t.Fatal("an unreadable rules directory still applied a custom rule")
		}
	})
}

func TestCustomRuleWarningIsPrintedOnceForConcurrentLoads(t *testing.T) {
	rules := t.TempDir()
	writeCustomRuleFile(t, rules, "broken.yaml", "rules: [\n")

	var reported atomic.Int32
	prev := reportCustomRuleProblem
	reportCustomRuleProblem = func(error) {
		reported.Add(1)
		// Hold the first report open so the other loads reach the cache check.
		time.Sleep(100 * time.Millisecond)
	}
	t.Cleanup(func() { reportCustomRuleProblem = prev })

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			loadCustomRules(rules)
		}()
	}
	wg.Wait()

	if got := reported.Load(); got != 1 {
		t.Fatalf("warnings = %d; want 1", got)
	}
}

func TestCustomRuleWarningIsNotRepeatedForADelayedEarlierLoad(t *testing.T) {
	var reported []string
	prev := reportCustomRuleProblem
	reportCustomRuleProblem = func(err error) { reported = append(reported, err.Error()) }
	t.Cleanup(func() { reportCustomRuleProblem = prev })

	dir := t.TempDir()
	load := func(content string) {
		cacheCustomRules(dir, sha256.Sum256([]byte(content)), nil, []error{errors.New(content)})
	}
	// A load of "x" that started before an edit can finish after the load of "y".
	load("x")
	load("y")
	load("x")
	load("y")

	if got := strings.Join(reported, ","); got != "x,y" {
		t.Fatalf("warnings = %q; want %q", got, "x,y")
	}
}

func TestCustomRuleContentsWithoutProblemsAreNotRecorded(t *testing.T) {
	dir := t.TempDir()
	cacheCustomRules(dir, [32]byte{1}, nil, nil)

	customRulesReportMu.Lock()
	defer customRulesReportMu.Unlock()
	if customRulesReported[customRulesReport{dir, [32]byte{1}}] {
		t.Fatal("contents with no problems were recorded as reported")
	}
}
