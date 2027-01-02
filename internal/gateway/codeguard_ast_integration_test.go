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

package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/scanner"
)

func inspectCodeGuardWriteTool(t *testing.T, tier, filePath, content string) *ToolInspectVerdict {
	t.Helper()
	cfg := codeASTCase{tier: tier}.config(t)
	args, err := json.Marshal(map[string]string{"file_path": filePath, "content": content})
	if err != nil {
		t.Fatal(err)
	}
	action := trustedActionRequest{
		EnforcementCapable: true,
		Connector:          "claudecode",
		LegacyText:         string(args),
		Input:              actionfacts.Input{Tool: "Write", Args: args},
	}
	api := &APIServer{scannerCfg: cfg}
	return api.inspectTrustedToolPolicyCtx(
		t.Context(),
		&ToolInspectRequest{Tool: "Write", Args: args, Connector: "claudecode"},
		action,
	)
}

func inspectCodeGuardShellCall(
	t *testing.T, tier, mode, tool, command string, dialect actionfacts.Dialect, secure bool,
) *ToolInspectVerdict {
	t.Helper()
	cfg := codeASTCase{tier: tier, mode: mode, secure: secure}.config(t)
	cwd := t.TempDir()
	args, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	action := trustedActionRequest{
		EnforcementCapable: true,
		Connector:          "claudecode",
		LegacyText:         string(args),
		Input:              actionfacts.Input{Tool: tool, Args: args, CWD: cwd, ActiveHome: cwd, DialectHint: dialect},
	}
	api := &APIServer{scannerCfg: cfg}
	return api.inspectTrustedToolPolicyCtx(
		t.Context(),
		&ToolInspectRequest{Tool: tool, Args: args, Connector: "claudecode"},
		action,
	)
}

func verdictCodeGuardRules(v *ToolInspectVerdict) []string {
	var ids []string
	for _, s := range v.Findings {
		if rest, ok := strings.CutPrefix(s, "codeguard:"); ok {
			id, _, _ := strings.Cut(rest, ":")
			ids = append(ids, id)
		}
	}
	return ids
}

func TestCodeGuardASTWriteToolIntegration(t *testing.T) {
	cases := []struct {
		name       string
		file       string
		content    string
		wantAction string
		wantRule   string
	}{
		{
			name:       "python comment-only os.system is clean",
			file:       "app.py",
			content:    "# os.system(cmd)\nprint('ok')\n",
			wantAction: guardrailActionAllow,
		},
		{
			name:       "python multi-line aliased os.system triggers CG-EXEC-001",
			file:       "app.py",
			content:    "import os as o\no.\n  system(cmd)\n",
			wantAction: guardrailActionBlock,
			wantRule:   "CG-EXEC-001",
		},
		{
			name:       "python yaml.load with SafeLoader is clean",
			file:       "cfg.py",
			content:    "import yaml\ndata = yaml.load(raw, Loader=yaml.SafeLoader)\n",
			wantAction: guardrailActionAllow,
		},
		{
			name:       "python unsafe yaml.load triggers CG-DESER-001",
			file:       "cfg.py",
			content:    "import yaml\ndata = yaml.load(raw)\n",
			wantAction: guardrailActionBlock,
			wantRule:   "CG-DESER-001",
		},
		{
			name:       "python parameterized SQL execute is clean",
			file:       "db.py",
			content:    `cursor.execute("SELECT * FROM t WHERE id = %s", (uid,))` + "\n",
			wantAction: guardrailActionAllow,
		},
		{
			name:       "python f-string SQL execute triggers CG-SQL-001",
			file:       "db.py",
			content:    `cursor.execute(f"SELECT * FROM t WHERE id = {uid}")` + "\n",
			wantAction: guardrailActionBlock,
			wantRule:   "CG-SQL-001",
		},
		{
			name:       "js regex literal exec is clean",
			file:       "match.js",
			content:    "const m1 = /foo/.exec(s);\nconst re = /foo/;\nconst m2 = re.exec(s);\n",
			wantAction: guardrailActionAllow,
		},
		{
			name:       "js aliased child_process exec triggers CG-EXEC-001",
			file:       "run.js",
			content:    "import { exec as run } from 'child_process';\nrun(cmd);\n",
			wantAction: guardrailActionBlock,
			wantRule:   "CG-EXEC-001",
		},
		{
			name:       "syntax-corrupted python fails closed to regex CG-EXEC-001",
			file:       "broken.py",
			content:    "def broken(:\n    os.system(cmd)\n",
			wantAction: guardrailActionBlock,
			wantRule:   "CG-EXEC-001",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := inspectCodeGuardWriteTool(t, "strict", tc.file, tc.content)
			gotRules := verdictCodeGuardRules(v)
			if v.Action != tc.wantAction {
				t.Errorf("action = %q, want %q (findings=%v)", v.Action, tc.wantAction, v.Findings)
			}
			if tc.wantRule == "" {
				if len(gotRules) != 0 {
					t.Errorf("got CodeGuard rules %v, want none", gotRules)
				}
			} else if !slices.Contains(gotRules, tc.wantRule) {
				t.Errorf("got CodeGuard rules %v, want %q (all findings=%v)", gotRules, tc.wantRule, v.Findings)
			}
		})
	}
}

func TestCodeGuardASTPowerShellHereStringIntegration(t *testing.T) {
	malicious := "@'\nimport os\nos.system(cmd)\n'@ | Set-Content app.py"
	expanded := "@\"\nimport os\nos.system($cmd)\n\"@ | Set-Content app.py"
	benignComment := "@'\n# os.system(cmd)\n'@ | Set-Content app.py"

	// PowerShell tool with DialectPowerShell in strict blocks on CG-EXEC-001.
	v := inspectCodeGuardShellCall(t, "strict", config.CascadeLaneOff, "PowerShell", malicious, actionfacts.DialectPowerShell, false)
	if v.Action != guardrailActionBlock || !slices.Contains(verdictCodeGuardRules(v), "CG-EXEC-001") {
		t.Fatalf("PowerShell literal here-string strict: action=%s findings=%v, want block + CG-EXEC-001", v.Action, v.Findings)
	}

	// Unspecified dialect on Bash tool with PowerShell write indicator also catches CG-EXEC-001.
	v = inspectCodeGuardShellCall(t, "strict", config.CascadeLaneOff, "Bash", malicious, "", false)
	if v.Action != guardrailActionBlock || !slices.Contains(verdictCodeGuardRules(v), "CG-EXEC-001") {
		t.Fatalf("Bash unspecified-dialect PowerShell here-string: action=%s findings=%v, want block + CG-EXEC-001", v.Action, v.Findings)
	}

	// Default tier alerts on HIGH CG-EXEC-001.
	v = inspectCodeGuardShellCall(t, "default", config.CascadeLaneOff, "PowerShell", malicious, actionfacts.DialectPowerShell, false)
	if v.Action != guardrailActionAlert || !slices.Contains(verdictCodeGuardRules(v), "CG-EXEC-001") {
		t.Fatalf("PowerShell literal here-string default: action=%s findings=%v, want alert + CG-EXEC-001", v.Action, v.Findings)
	}

	// Expandable here-string with $var stays shown-only (partial view: visible, not enforced).
	v = inspectCodeGuardShellCall(t, "strict", config.CascadeLaneOff, "PowerShell", expanded, actionfacts.DialectPowerShell, false)
	if v.Action != guardrailActionAllow || !slices.Contains(verdictCodeGuardRules(v), "CG-EXEC-001") {
		t.Fatalf("PowerShell expanded here-string strict: action=%s findings=%v, want allow (shown-only) + CG-EXEC-001", v.Action, v.Findings)
	}

	// Comment-only PowerShell here-string benefits from AST-backed CodeGuard -> allow, 0 findings.
	v = inspectCodeGuardShellCall(t, "strict", config.CascadeLaneOff, "PowerShell", benignComment, actionfacts.DialectPowerShell, false)
	if v.Action != guardrailActionAllow || len(verdictCodeGuardRules(v)) != 0 {
		t.Fatalf("PowerShell benign comment here-string: action=%s findings=%v, want allow + 0 findings", v.Action, v.Findings)
	}
}

func TestCodeGuardASTCodeASTLiteralWriteIntegration(t *testing.T) {
	pyWrite := `python3 -c 'open("app.py","w").write("import os\nos.system(cmd)\n")'`
	pyCondWrite := "python3 -c 'if cond:\n    open(\"app.py\",\"w\").write(\"import os\\nos.system(cmd)\\n\")'"
	pyBenignComment := `python3 -c 'open("app.py","w").write("# os.system(cmd)\n")'`
	pyCriticalSecret := `python3 -c 'open("cfg.py","w").write("AWS_KEY = \"AKIAIOSFODNN7EXAMPLE\"\n")'`

	cases := []struct {
		name       string
		tier, mode string
		command    string
		secure     bool
		wantAction string
		wantRule   string
	}{
		{
			name:       "default tier alert mode alerts on CG-EXEC-001",
			tier:       "default",
			mode:       config.CascadeLaneAlert,
			command:    pyWrite,
			wantAction: guardrailActionAlert,
			wantRule:   "CG-EXEC-001",
		},
		{
			name:       "permissive tier alert mode alerts on CG-EXEC-001",
			tier:       "permissive",
			mode:       config.CascadeLaneAlert,
			command:    pyWrite,
			wantAction: guardrailActionAlert,
			wantRule:   "CG-EXEC-001",
		},
		{
			name:       "default tier alert mode caps CRITICAL secret at alert (M-POL-12)",
			tier:       "default",
			mode:       config.CascadeLaneAlert,
			command:    pyCriticalSecret,
			wantAction: guardrailActionAlert,
			wantRule:   "CG-CRED-002",
		},
		{
			name:       "node fs.writeFileSync aliased exec triggers CG-EXEC-001",
			tier:       "strict",
			mode:       config.CascadeLaneAlert,
			command:    `node -e 'const fs = require("fs"); fs.writeFileSync("run.js", "import { exec as run } from \"child_process\"; run(cmd);")'`,
			wantAction: guardrailActionBlock,
			wantRule:   "CG-EXEC-001",
		},
		{
			name:       "strict tier alert mode blocks on CG-EXEC-001",
			tier:       "strict",
			mode:       config.CascadeLaneAlert,
			command:    pyWrite,
			wantAction: guardrailActionBlock,
			wantRule:   "CG-EXEC-001",
		},
		{
			name:       "default tier block mode blocks on CG-EXEC-001",
			tier:       "default",
			mode:       config.CascadeLaneBlock,
			command:    pyWrite,
			wantAction: guardrailActionBlock,
			wantRule:   "CG-EXEC-001",
		},
		{
			name:       "conditional write stays advisory alert in strict",
			tier:       "strict",
			mode:       config.CascadeLaneAlert,
			command:    pyCondWrite,
			wantAction: guardrailActionAlert,
			wantRule:   "CG-EXEC-001",
		},
		{
			name:       "conditional write stays advisory alert in block mode",
			tier:       "default",
			mode:       config.CascadeLaneBlock,
			command:    pyCondWrite,
			wantAction: guardrailActionAlert,
			wantRule:   "CG-EXEC-001",
		},
		{
			name:       "benign comment write via code_ast scans clean",
			tier:       "strict",
			mode:       config.CascadeLaneBlock,
			command:    pyBenignComment,
			wantAction: guardrailActionAllow,
		},
		{
			name:       "code_ast off is silent",
			tier:       "strict",
			mode:       config.CascadeLaneOff,
			command:    pyWrite,
			wantAction: guardrailActionAllow,
		},
		{
			name:       "code_ast shadow is silent",
			tier:       "strict",
			mode:       config.CascadeLaneShadow,
			command:    pyWrite,
			wantAction: guardrailActionAllow,
		},
		{
			name:       "Secure Client managedAIDOnly skips code_ast and CodeGuard",
			tier:       "strict",
			mode:       config.CascadeLaneBlock,
			command:    pyWrite,
			secure:     true,
			wantAction: guardrailActionAllow,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := inspectCodeGuardShellCall(t, tc.tier, tc.mode, "Bash", tc.command, "", tc.secure)
			gotRules := verdictCodeGuardRules(v)
			if v.Action != tc.wantAction {
				t.Errorf("action = %q, want %q (findings=%v)", v.Action, tc.wantAction, v.Findings)
			}
			if tc.wantRule == "" {
				if len(gotRules) != 0 {
					t.Errorf("got CodeGuard rules %v, want none", gotRules)
				}
			} else if !slices.Contains(gotRules, tc.wantRule) {
				t.Errorf("got CodeGuard rules %v, want %q (all findings=%v)", gotRules, tc.wantRule, v.Findings)
			}
		})
	}
}

func TestCodeGuardASTScanCodeAPIIntegration(t *testing.T) {
	dir := t.TempDir()
	cleanPath := filepath.Join(dir, "clean.py")
	if err := os.WriteFile(cleanPath, []byte("# os.system(cmd)\nprint('hello')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	aliasedPath := filepath.Join(dir, "aliased.py")
	if err := os.WriteFile(aliasedPath, []byte("import os as o\no.\n  system(cmd)\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	api := &APIServer{scannerCfg: &config.Config{}}
	postScan := func(target string) scanner.ScanResult {
		t.Helper()
		body, _ := json.Marshal(codeScanRequest{Path: target})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/scan/code", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		api.handleCodeScan(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("handleCodeScan(%s): status=%d body=%s", target, rec.Code, rec.Body.String())
		}
		var res scanner.ScanResult
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("decode ScanResult: %v (body=%s)", err, rec.Body.String())
		}
		return res
	}

	if res := postScan(cleanPath); len(res.Findings) != 0 {
		t.Fatalf("clean comment-only file produced findings: %+v", res.Findings)
	}
	res := postScan(aliasedPath)
	found := slices.ContainsFunc(res.Findings, func(f scanner.Finding) bool {
		return f.RuleID == "CG-EXEC-001" || f.ID == "CG-EXEC-001"
	})
	if !found {
		t.Fatalf("aliased os.system file missing CG-EXEC-001: %+v", res.Findings)
	}
}
