// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"strings"
)

// CascadeLaneCodeAST is the code syntax-tree lane: inline code an agent runs
// or writes (python -c, node -e, a script body) is parsed, and what the code
// does becomes a finding.
//
//	off     the lane does not run
//	shadow  the lane runs and records its findings in the audit only
//	alert   its findings alert (the shipped default)
//	block   its findings block
//
// The lane is process-wide (Global): only guardrail.cascade.lanes may set
// it. guardrail.code_ast.languages picks the languages it reads, and on a
// standalone managed device enterprise.inspection.code_ast: off switches it
// off whatever the lane says. Read it through EffectiveCodeASTMode, never
// through the lane value alone: that also keeps it off under Secure Client.
const CascadeLaneCodeAST = "code_ast"

func init() {
	RegisterCascadeLane(CascadeLane{
		Name:    CascadeLaneCodeAST,
		Default: CascadeLaneAlert,
		Values:  []string{CascadeLaneOff, CascadeLaneShadow, CascadeLaneAlert, CascadeLaneBlock},
		Global:  true,
		Description: "code syntax-tree lane: inline code and scripts (Python, JavaScript and TypeScript, Perl, Ruby, PowerShell) are parsed " +
			"and what the code does is judged (off, shadow, alert or block; alert is the default); guardrail.code_ast.languages picks the languages",
	})
}

// EffectiveCodeASTMode is the mode the code syntax-tree lane runs with for
// connector: off, shadow, alert or block. It is off without a configuration,
// under the Secure Client integration, and where the administrator of a
// standalone managed device set enterprise.inspection.code_ast to off.
func (c *Config) EffectiveCodeASTMode(connector string) string {
	if c == nil || c.SecureClientIntegration() {
		return CascadeLaneOff
	}
	if strings.EqualFold(strings.TrimSpace(c.Enterprise.Inspection.CodeAST), EnterpriseInspectionCodeASTOff) {
		return CascadeLaneOff
	}
	mode := c.ResolveCascade(connector).LaneMode(CascadeLaneCodeAST)
	if lane, ok := cascadeLane(CascadeLaneCodeAST); !ok || !lane.accepts(mode) {
		// As CascadeLaneValues.mode: a value the loader refuses reads as
		// shadow in a config that skipped the loader.
		return CascadeLaneShadow
	}
	return mode
}

// CodeASTLanguageEnabled reports whether the code syntax-tree lane reads
// lang (python, javascript, typescript, tsx, perl, ruby or powershell;
// javascript covers TypeScript and TSX). An unset language is on; a language
// the lane does not read is off, and so is every language under Secure Client.
func (c *Config) CodeASTLanguageEnabled(lang string) bool {
	if c != nil && c.SecureClientIntegration() {
		return false
	}
	var languages CodeASTLanguagesConfig
	if c != nil {
		languages = c.Guardrail.CodeAST.Languages
	}
	var set *bool
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "python":
		set = languages.Python
	case "javascript", "typescript", "tsx":
		set = languages.JavaScript
	case "perl":
		set = languages.Perl
	case "ruby":
		set = languages.Ruby
	case "powershell":
		set = languages.PowerShell
	default:
		return false
	}
	return set == nil || *set
}

// ValidateCodeAST refuses guardrail.code_ast under the Secure Client
// integration, where the lane never runs.
func (c *Config) ValidateCodeAST() error {
	if c != nil && c.SecureClientIntegration() && !c.Guardrail.CodeAST.IsZero() {
		return errors.New("guardrail.code_ast is not available under the Secure Client integration; remove it")
	}
	return nil
}

// IsZero reports an unset guardrail.code_ast block.
func (a CodeASTConfig) IsZero() bool { return a == CodeASTConfig{} }

// policyDigestView is a for the guardrail policy digest: a language set to
// true is the default, so it digests like the unset key. nil when nothing
// but the defaults is left.
func (a CodeASTConfig) policyDigestView() *CodeASTConfig {
	l := &a.Languages
	for _, set := range []**bool{&l.Python, &l.JavaScript, &l.Perl, &l.Ruby, &l.PowerShell} {
		if *set != nil && **set {
			*set = nil
		}
	}
	if a.IsZero() {
		return nil
	}
	return &a
}
