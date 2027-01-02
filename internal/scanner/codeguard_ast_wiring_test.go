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

package scanner_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/codeast"
	"github.com/defenseclaw/defenseclaw/internal/scanner"
)

func codeGuardASTAdapter(ext, content string) scanner.CodeGuardASTResult {
	res := codeast.AnalyzeCodeGuard(ext, content)
	if !res.Handled {
		return scanner.CodeGuardASTResult{}
	}
	findings := make([]scanner.CodeGuardASTFinding, len(res.Findings))
	for i, f := range res.Findings {
		findings[i] = scanner.CodeGuardASTFinding{
			RuleID:      f.RuleID,
			Line:        f.Line,
			Description: f.Description,
		}
	}
	return scanner.CodeGuardASTResult{
		Handled:        true,
		ASTBackedRules: res.ASTBackedRules,
		Findings:       findings,
	}
}

func init() {
	scanner.RegisterCodeGuardASTAnalyzer(codeGuardASTAdapter)
}

func TestCodeGuardASTWiringIntegrationAndProvenance(t *testing.T) {
	rulesDir := t.TempDir()
	custom := `version: 1
rules:
  - id: CG-EXEC-001
    severity: critical
    title: Custom collision rule
    pattern: CUSTOM_MARKER
    extensions: [.py]
`
	if err := os.WriteFile(filepath.Join(rulesDir, "custom.yaml"), []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	s := scanner.NewCodeGuardScanner(rulesDir)

	// Comment immunity + aliased/multiline detection + regex-only CG-NET-001 + custom rule.
	pySrc := strings.Join([]string{
		`# os.system("not executed")`,
		`import os as o`,
		`o.`,
		`  system(cmd)`,
		`requests.get(url)`,
		`x = "CUSTOM_MARKER"`,
	}, "\n")
	scan := s.ScanContentWithProvenance("app.PY", pySrc)
	if !scan.Complete() {
		t.Fatal("expected complete scan")
	}
	findings := scan.Findings()

	var gotExecBuiltin, gotExecCustom, gotNet bool
	for _, f := range findings {
		switch {
		case f.RuleID == "CG-EXEC-001" && f.CodeGuardBuiltinMatch("CG-EXEC-001"):
			if f.Location != "app.PY:3" {
				t.Errorf("builtin CG-EXEC-001 at %s, want app.PY:3", f.Location)
			}
			gotExecBuiltin = true
		case f.RuleID == "CG-EXEC-001" && !f.CodeGuardBuiltinMatch("CG-EXEC-001"):
			if f.Location != "app.PY:6" {
				t.Errorf("custom CG-EXEC-001 at %s, want app.PY:6", f.Location)
			}
			gotExecCustom = true
		case f.RuleID == "CG-NET-001" && f.CodeGuardBuiltinMatch("CG-NET-001"):
			gotNet = true
		default:
			t.Errorf("unexpected finding: %+v", f)
		}
	}
	if !gotExecBuiltin || !gotExecCustom || !gotNet {
		t.Fatalf("missing expected findings: execBuiltin=%v execCustom=%v net=%v (all=%+v)",
			gotExecBuiltin, gotExecCustom, gotNet, findings)
	}
}

func TestCodeGuardASTFailClosedOnSyntaxErrorAndLargeFile(t *testing.T) {
	s := &scanner.CodeGuardScanner{}

	// Broken syntax must fail closed to regex so os.system(cmd) is still caught.
	broken := "def broken(:\n    os.system(cmd)\n"
	findings := s.ScanContent("broken.py", broken)
	found := false
	for _, f := range findings {
		if f.RuleID == "CG-EXEC-001" && f.Location == "broken.py:2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("syntax-corrupted file did not fail closed to regex: %+v", findings)
	}

	// File > 1 MiB streams via regex fallback cleanly.
	dir := t.TempDir()
	bigPath := filepath.Join(dir, "big.py")
	pad := strings.Repeat("# "+strings.Repeat("x", 600)+"\n", 2_000) // ~1.2 MiB
	if err := os.WriteFile(bigPath, []byte(pad+"os.system(cmd)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := s.Scan(context.Background(), bigPath)
	if err != nil {
		t.Fatal(err)
	}
	bigHit := false
	for _, f := range res.Findings {
		if f.RuleID == "CG-EXEC-001" {
			bigHit = true
		}
	}
	if !bigHit {
		t.Fatalf("over-1MiB file did not detect os.system via streaming fallback: %+v", res.Findings)
	}
}

func TestCodeGuardASTUnregisteredFallsBackToRegex(t *testing.T) {
	// Not parallel: temporarily clears global analyzer pointer.
	scanner.RegisterCodeGuardASTAnalyzer(nil)
	t.Cleanup(func() { scanner.RegisterCodeGuardASTAnalyzer(codeGuardASTAdapter) })

	s := &scanner.CodeGuardScanner{}
	findings := s.ScanContent("app.py", "os.system(cmd)\n")
	if len(findings) != 1 || findings[0].RuleID != "CG-EXEC-001" {
		t.Fatalf("unregistered fallback findings = %+v, want CG-EXEC-001", findings)
	}
}

func TestCodeGuardASTRubyDeserAndPerlCryptoExtensions(t *testing.T) {
	s := &scanner.CodeGuardScanner{}

	rbFindings := s.ScanContent("load.rb", "Marshal.load(raw)\nYAML.unsafe_load(raw)\nYAML.safe_load(raw)\n")
	var rbDeserLines []string
	for _, f := range rbFindings {
		if f.RuleID == "CG-DESER-001" && f.CodeGuardBuiltinMatch("CG-DESER-001") {
			rbDeserLines = append(rbDeserLines, f.Location)
		}
	}
	if len(rbDeserLines) != 2 || rbDeserLines[0] != "load.rb:1" || rbDeserLines[1] != "load.rb:2" {
		t.Fatalf("ruby CG-DESER-001 locations = %v, want [load.rb:1 load.rb:2] (all=%+v)", rbDeserLines, rbFindings)
	}

	plFindings := s.ScanContent("hash.pl", "use Digest::MD5 qw(md5_hex);\nmy $h = md5_hex($pw);\nmy $s = Digest::SHA::sha1_hex($pw);\n")
	var plCryptoLines []string
	for _, f := range plFindings {
		if f.RuleID == "CG-CRYPTO-001" && f.CodeGuardBuiltinMatch("CG-CRYPTO-001") {
			plCryptoLines = append(plCryptoLines, f.Location)
		}
	}
	if len(plCryptoLines) != 2 || plCryptoLines[0] != "hash.pl:2" || plCryptoLines[1] != "hash.pl:3" {
		t.Fatalf("perl CG-CRYPTO-001 locations = %v, want [hash.pl:2 hash.pl:3] (all=%+v)", plCryptoLines, plFindings)
	}
}

func TestCodeGuardASTSupportsMTSAndCTS(t *testing.T) {
	s := &scanner.CodeGuardScanner{}
	for _, ext := range []string{".mts", ".cts"} {
		if !scanner.IsCodeFile(ext) {
			t.Fatalf("IsCodeFile(%q) = false, want true", ext)
		}
		file := "mod" + ext
		clean := "const re: RegExp = /^ok$/;\nexport const m = re.exec(input);\n"
		if findings := s.ScanContent(file, clean); len(findings) != 0 {
			t.Errorf("%s clean RegExp.exec fired: %+v", file, findings)
		}
		unsafe := "import crypto from 'node:crypto';\neval(code);\ncrypto.createHash('md5');\ndb.query(`SELECT * FROM t WHERE id = ${id}`);\nfetch((url));\n"
		found := map[string]bool{}
		for _, f := range s.ScanContent(file, unsafe) {
			found[f.RuleID] = true
		}
		for _, rule := range []string{"CG-EXEC-001", "CG-CRYPTO-001", "CG-SQL-001", "CG-NET-001"} {
			if !found[rule] {
				t.Errorf("%s missing %s (found=%v)", file, rule, found)
			}
		}
	}
}
