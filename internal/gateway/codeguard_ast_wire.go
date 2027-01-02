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
	"context"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/codeast"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/scanner"
)

const (
	// codeASTMaxCodeGuardWrites and codeASTMaxCodeGuardBytes bound literal
	// code-file payloads collected during Pass 2 for CodeGuard inspection.
	codeASTMaxCodeGuardWrites = 4
	codeASTMaxCodeGuardBytes  = 128 << 10
)

var registerCodeGuardASTOnce sync.Once

// ensureCodeGuardASTRegistered lazily installs the Tree-sitter AST analyzer
// for CodeGuard on first scan, keeping package init allocation-free and
// lightweight hook binaries decoupled from codeast.
func ensureCodeGuardASTRegistered() {
	registerCodeGuardASTOnce.Do(func() {
		scanner.RegisterCodeGuardASTAnalyzer(analyzeCodeGuardAST)
	})
}

func analyzeCodeGuardAST(ext, content string) scanner.CodeGuardASTResult {
	res := codeast.AnalyzeCodeGuard(ext, content)
	if !res.Handled {
		return scanner.CodeGuardASTResult{}
	}
	var findings []scanner.CodeGuardASTFinding
	if len(res.Findings) > 0 {
		findings = make([]scanner.CodeGuardASTFinding, len(res.Findings))
		for i, f := range res.Findings {
			findings[i] = scanner.CodeGuardASTFinding{RuleID: f.RuleID, Line: f.Line, Description: f.Description}
		}
	}
	return scanner.CodeGuardASTResult{Handled: true, ASTBackedRules: res.ASTBackedRules, Findings: findings}
}

// codeGuardPowerShellCommand returns the shell command text of input when it
// should be inspected for PowerShell literal file writes.
func codeGuardPowerShellCommand(input actionfacts.Input) string {
	if input.DialectHint == actionfacts.DialectCMD ||
		(!trustedBashExecutionTool(input.Tool) && !trustedPowerShellExecutionTool(input.Tool)) {
		return ""
	}
	command, ok := trustedBashCommandInput(input)
	if !ok {
		return ""
	}
	if input.DialectHint == actionfacts.DialectPowerShell ||
		trustedPowerShellExecutionTool(input.Tool) ||
		codeGuardActiveShellIsPowerShell(input.ActiveShell) ||
		codeGuardHasPowerShellWriteIndicator(command) {
		return command
	}
	return ""
}

func codeGuardActiveShellIsPowerShell(shell string) bool {
	switch strings.ToLower(strings.TrimSpace(filepath.Base(strings.ReplaceAll(shell, "\\", "/")))) {
	case "pwsh", "pwsh.exe", "powershell", "powershell.exe":
		return true
	}
	return false
}

func codeGuardHasPowerShellWriteIndicator(command string) bool {
	if strings.Contains(command, "@'") || strings.Contains(command, `@"`) {
		return true
	}
	lower := strings.ToLower(command)
	for _, tok := range []string{
		"set-content", "add-content", "out-file",
		"writealltext", "appendalltext", "writealllines", "appendalllines",
	} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

// codeGuardShellDocumentWrites returns deduplicated POSIX and PowerShell file
// writes extracted from a shell tool call.
func codeGuardShellDocumentWrites(input actionfacts.Input) []actionfacts.ShellFileWrite {
	posixWrites := actionfacts.ShellDocumentFileWrites(codeGuardShellCommand(input))
	pwshWrites := actionfacts.PowerShellDocumentFileWrites(codeGuardPowerShellCommand(input))
	if len(pwshWrites) == 0 {
		return posixWrites
	}
	if len(posixWrites) == 0 {
		return pwshWrites
	}
	type writeKey struct {
		path, text string
		expanded   bool
	}
	seen := make(map[writeKey]bool, len(posixWrites)+len(pwshWrites))
	out := make([]actionfacts.ShellFileWrite, 0, len(posixWrites)+len(pwshWrites))
	for _, list := range [][]actionfacts.ShellFileWrite{posixWrites, pwshWrites} {
		for _, w := range list {
			key := writeKey{path: w.Path, text: strings.TrimRight(w.Text, "\r\n"), expanded: w.Expanded}
			if !seen[key] {
				seen[key] = true
				out = append(out, w)
			}
		}
	}
	return out
}

type codeASTWrittenFile struct {
	path, data string
	cond       bool
}

type codeASTWriteCollector struct {
	enabled bool
	bytes   int
	files   []codeASTWrittenFile
}

func (c *codeASTWriteCollector) collect(src effects.CodeSource, reading effects.CodeReading) {
	if !c.enabled || src.Foreign || !reading.Complete || len(c.files) >= codeASTMaxCodeGuardWrites {
		return
	}
	for _, op := range reading.Ops {
		if (op.Kind != effects.CodeOpFileWrite && op.Kind != effects.CodeOpFileAppend) ||
			op.Path == "" || op.Data == "" || !scanner.IsCodeFile(filepath.Ext(op.Path)) {
			continue
		}
		if idx := slices.IndexFunc(c.files, func(f codeASTWrittenFile) bool {
			return f.path == op.Path && f.data == op.Data
		}); idx >= 0 {
			if !op.Cond {
				c.files[idx].cond = false
			}
			continue
		}
		if len(c.files) >= codeASTMaxCodeGuardWrites || c.bytes+len(op.Data) > codeASTMaxCodeGuardBytes {
			continue
		}
		c.bytes += len(op.Data)
		c.files = append(c.files, codeASTWrittenFile{path: op.Path, data: op.Data, cond: op.Cond})
	}
}

// scanCodeASTWrittenFiles runs CodeGuard over literal code files proved by
// Pass 2, grading findings through the code_ast tier-table rows.
func (a *APIServer) scanCodeASTWrittenFiles(
	ctx context.Context, lane *codeASTLane, enforcementCapable bool, prior []RuleFinding,
) []RuleFinding {
	if a == nil || a.managedAIDOnly() || lane == nil ||
		lane.mode == "" || lane.mode == config.CascadeLaneOff || lane.mode == config.CascadeLaneShadow ||
		len(lane.writtenFiles) == 0 {
		return nil
	}
	rulesDir := ""
	if cfg := a.decisionConfig(ctx); cfg != nil {
		rulesDir = cfg.Scanners.CodeGuard
	}
	ensureCodeGuardASTRegistered()
	cg := scanner.NewCodeGuardScanner(rulesDir)

	seen := make(map[string]bool, len(prior))
	for _, f := range prior {
		seen[f.RuleID] = true
	}
	var out []RuleFinding
	// Scan unconditional writes before conditional ones so an unconditional
	// finding is never shadowed by a conditional write of the same rule ID.
	for _, condPass := range []bool{false, true} {
		for _, w := range lane.writtenFiles {
			if w.cond != condPass {
				continue
			}
			scan := cg.ScanContentWithProvenance(w.path, w.data)
			converted := codeGuardRuleFindings(codeGuardArgsScan{findings: scan.Findings(), complete: scan.Complete()}, true, enforcementCapable)
			for _, f := range converted {
				if seen[f.RuleID] {
					continue
				}
				seen[f.RuleID] = true
				out = append(out, gradeCodeASTCodeGuardFinding(lane, f, w.cond))
			}
		}
	}
	return out
}

func gradeCodeASTCodeGuardFinding(lane *codeASTLane, f RuleFinding, cond bool) RuleFinding {
	f.Tags = append(slices.Clone(f.Tags), "code-ast", "cascade-lane")
	f.Proof.Source = decide.SourceCodeAST
	if f.Proof.Recorded() || !f.contributesToEnforcement() {
		return f
	}
	if cond {
		f.Proof = f.Proof.Advise()
		return f
	}
	if lane.mode == config.CascadeLaneBlock && severityRank[f.Severity] >= severityRank["HIGH"] {
		f.Proof.Source = decide.SourceCodeASTBlock
	}
	return f
}

// applyCodeGuardDecisions folds direct and Pass-2 code_ast CodeGuard findings
// into the tool-call verdict action.
func (a *APIServer) applyCodeGuardDecisions(
	ctx context.Context, connector string, directCG, codeASTCG []RuleFinding,
	runtimeAction string, floorConfirm bool, rawRuntimeAction string,
) (string, bool, string) {
	if _, codeGuardSeverity := aggregateCodeGuardSeverity(directCG, "NONE", "NONE"); codeGuardSeverity != "NONE" {
		codeGuardAction, _, rawCodeGuardAction := profileMeetDecisionWithRawForFindings(
			ctx, a.decisionConfig(ctx), connector, []RuleFinding{{Severity: codeGuardSeverity}}, true, false,
		)
		runtimeAction = strongerGuardrailAction(runtimeAction, codeGuardAction)
		rawRuntimeAction = strongerGuardrailAction(rawRuntimeAction, rawCodeGuardAction)
		// A CodeGuard confirm or block is the levels' own.
		floorConfirm = floorConfirm && codeGuardAction != guardrailActionConfirm && runtimeAction == guardrailActionConfirm
	}
	if len(codeASTCG) > 0 {
		astAction, _, rawASTAction := profileMeetDecisionWithRawForFindings(
			ctx, a.decisionConfig(ctx), connector, codeASTCG, true, false,
		)
		runtimeAction = strongerGuardrailAction(runtimeAction, astAction)
		rawRuntimeAction = strongerGuardrailAction(rawRuntimeAction, rawASTAction)
		floorConfirm = floorConfirm && astAction != guardrailActionConfirm && runtimeAction == guardrailActionConfirm
	}
	return runtimeAction, floorConfirm, rawRuntimeAction
}
