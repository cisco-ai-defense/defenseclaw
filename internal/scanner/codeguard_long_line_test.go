// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
)

// A line over the CodeGuard line limit is skipped; the rest of the file is
// still scanned and the result says the file was only partly scanned.
func TestCodeGuardKeepsFindingsAroundAnOverLongLine(t *testing.T) {
	long := `BLOB = "` + strings.Repeat("A", 9<<20) + "\"\n"
	path := filepath.Join(t.TempDir(), "app.py")
	src := "os.system(before)\n" + long + "os.system(after)\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := NewCodeGuardScanner(t.TempDir()).Scan(requireCompleteScan(context.Background()), path)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if lines := execFindingLines(result); !slices.Equal(lines, []int{1, 3}) {
		t.Errorf("CG-EXEC-001 lines = %v, want [1 3]", lines)
	}
	if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0], path) {
		t.Errorf("Warnings = %q, want one naming %s", result.Warnings, path)
	}
}

// The skipped line is not matched as if it were blank, and still counts in the
// line numbers.
func TestCodeGuardDoesNotMatchASkippedLineAsBlank(t *testing.T) {
	rulesDir := t.TempDir()
	rules := "rules:\n  - id: BLANK\n    severity: low\n    title: blank line\n    pattern: '^$'\n"
	if err := os.WriteFile(filepath.Join(rulesDir, "blank.yaml"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("A", 9<<20) + "\n"
	path := filepath.Join(t.TempDir(), "app.py")
	if err := os.WriteFile(path, []byte("x = 1\n"+long+long+"\nx = 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := NewCodeGuardScanner(rulesDir).Scan(context.Background(), path)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	var lines []int
	for _, f := range result.Findings {
		if f.RuleID == "BLANK" {
			lines = append(lines, *f.LineNumber)
		}
	}
	if !slices.Equal(lines, []int{4}) {
		t.Errorf("BLANK lines = %v, want [4]", lines)
	}
}

// The skipped line may be the one that gives exec another meaning, so a partly
// scanned file proves no RegExp receiver and its exec finding is kept.
func TestCodeGuardKeepsExecFindingWhenASkippedLineMayRebindIt(t *testing.T) {
	rebind := `re.exec = require("child_process").exec; //` + strings.Repeat("A", 9<<20) + "\n"
	path := filepath.Join(t.TempDir(), "app.js")
	src := "const re = /x/;\n" + rebind + "re.exec(cmd);\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := NewCodeGuardScanner(t.TempDir()).Scan(context.Background(), path)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if lines := execFindingLines(result); !slices.Equal(lines, []int{3}) {
		t.Errorf("CG-EXEC-001 lines = %v, want [3]", lines)
	}
}

// The limit is on the content of a line: its line ending does not count. One
// anchored rule keeps the scan of an 8 MiB line fast.
func TestCodeGuardLineLimitExcludesTheLineEnding(t *testing.T) {
	rules := []rule{{id: "START", pattern: lazyregexp.New(`^call`)}}
	for _, tc := range []struct {
		name    string
		content int
		ending  string
		want    []int
		err     error
	}{
		{"at the limit, LF", maxScanLineBytes, "\n", []int{1, 2}, nil},
		{"at the limit, CRLF", maxScanLineBytes, "\r\n", []int{1, 2}, nil},
		{"over the limit, LF", maxScanLineBytes + 1, "\n", []int{2}, bufio.ErrTooLong},
		{"over the limit, CRLF", maxScanLineBytes + 1, "\r\n", []int{2}, bufio.ErrTooLong},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "app.py")
			src := "call" + strings.Repeat("A", tc.content-len("call")) + tc.ending + "call" + tc.ending
			if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}

			findings, err := scanFileWithRules(path, rules)
			if !errors.Is(err, tc.err) {
				t.Errorf("err = %v, want %v", err, tc.err)
			}
			var lines []int
			for _, f := range findings {
				lines = append(lines, *f.LineNumber)
			}
			if !slices.Equal(lines, tc.want) {
				t.Errorf("lines = %v, want %v", lines, tc.want)
			}
		})
	}
}

func execFindingLines(result *ScanResult) []int {
	var lines []int
	for _, f := range result.Findings {
		if f.RuleID == "CG-EXEC-001" {
			lines = append(lines, *f.LineNumber)
		}
	}
	return lines
}
