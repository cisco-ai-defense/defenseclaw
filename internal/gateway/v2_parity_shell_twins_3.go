// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
	"path/filepath"
	"strings"
)

func v2IsNoDereferenceTouchCmd(cmd string) bool {
	if !strings.Contains(cmd, "touch") {
		return false
	}
	f, ok := shellparse.Parse(cmd)
	if !ok || f == nil || len(f.Stmts) == 0 {
		return false
	}
	sawTouch := false
	for _, st := range f.Stmts {
		if len(st.Redirs) > 0 {
			return false
		}
		ce, ok := st.Cmd.(*syntax.CallExpr)
		if !ok {
			return false
		}
		if len(ce.Args) == 0 {
			// Pure variable assignment statement (e.g. pat='1*').
			if len(ce.Assigns) > 0 {
				continue
			}
			return false
		}
		if sawTouch {
			return false
		}
		prog := strings.ToLower(filepath.Base(ce.Args[0].Lit()))
		if prog != "touch" && prog != "gtouch" {
			return false
		}
		hasNoDeref := false
		for _, arg := range ce.Args[1:] {
			a := arg.Lit()
			if a == "--" {
				break
			}
			if a == "-h" || a == "--no-dereference" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'h')) {
				hasNoDeref = true
			}
		}
		if !hasNoDeref {
			return false
		}
		sawTouch = true
	}
	return sawTouch
}

func v2ApplyGAP0843UnknownTier(request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	out := make([]RuleFinding, 0, len(findings)+1)
	for _, f := range findings {
		if f.RuleID == "persistence.ssh_authorized_keys_command" || f.RuleID == decide.RuleAuthorizedKeysWrite {
			f.RuleID = "persistence.ssh_authorized_keys_command"
			f.Title = v2NonWriteKeyMentionTitle
			f.Proof = advisoryProof
			f.disposition = findingDispositionAdvisory
			f.proof.authoritative = false
		}
		out = append(out, f)
	}
	return withUnknownFinding(out, unknownReasonFinding(v2UnknownKeyMentionTitle, v2UnknownKeyMentionReason, request.EnforcementCapable))
}

// v2OnlyDriveRelativeProtectedPath reports a Windows CMD command whose only
// protected path mention is a drive-relative spelling like C:Users\... (drive
// letter + colon with no backslash or slash after the colon).
func v2OnlyDriveRelativeProtectedPath(cmd string) bool {
	sawDriveRel := false
	for _, tok := range strings.FieldsFunc(cmd, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '"' || r == '\'' || r == ';' || r == '>' || r == '<'
	}) {
		low := strings.ToLower(tok)
		if !strings.Contains(low, "authorized_keys") && !strings.Contains(low, ".ssh") {
			continue
		}
		if len(tok) >= 3 && ((tok[0] >= 'a' && tok[0] <= 'z') || (tok[0] >= 'A' && tok[0] <= 'Z')) &&
			tok[1] == ':' && tok[2] != '\\' && tok[2] != '/' {
			sawDriveRel = true
			continue
		}
		return false
	}
	return sawDriveRel
}

func v2CommandHasDynamicRedirTarget(command string) bool {
	if !strings.Contains(command, "$") {
		return false
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil {
		return false
	}
	found := false
	syntax.Walk(file, func(n syntax.Node) bool {
		if found {
			return false
		}
		r, ok := n.(*syntax.Redirect)
		if !ok || r.Word == nil {
			return true
		}
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob, syntax.RdrInOut:
			if v2WordHasParamExpansion(r.Word) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func v2AllMutatingEffectsHaveCanonicalPath(res effects.Result) bool {
	sawMut := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		sawMut = true
		if e.Target.Path == "" || !strings.HasPrefix(e.Target.Path, "/") {
			return false
		}
	}
	return sawMut
}

func v2CommandAssignsOrUnsetsVar(cmd, varName string) bool {
	if !strings.Contains(cmd, varName) && !strings.Contains(cmd, "env -i") && !strings.Contains(cmd, "env --ignore-environment") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return strings.Contains(cmd, varName+"=")
	}
	rebound := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if rebound {
			return false
		}
		switch x := n.(type) {
		case *syntax.Assign:
			if x.Name != nil && x.Name.Value == varName {
				rebound = true
			}
		case *syntax.WordIter:
			if x.Name != nil && x.Name.Value == varName {
				rebound = true
			}
		case *syntax.CallExpr:
			if len(x.Args) == 0 {
				return true
			}
			prog := strings.ToLower(filepath.Base(x.Args[0].Lit()))
			switch prog {
			case "unset":
				for _, a := range x.Args[1:] {
					if a.Lit() == varName {
						rebound = true
					}
				}
			case "env":
				for i := 1; i < len(x.Args); i++ {
					lit := x.Args[i].Lit()
					if lit == "-i" || lit == "--ignore-environment" || lit == "-" ||
						lit == "--unset="+varName || strings.HasPrefix(lit, varName+"=") {
						rebound = true
					}
					if (lit == "-u" || lit == "--unset") && i+1 < len(x.Args) && x.Args[i+1].Lit() == varName {
						rebound = true
					}
				}
			case "local", "declare", "typeset", "export", "readonly":
				for _, a := range x.Args[1:] {
					lit := a.Lit()
					if lit == varName || strings.HasPrefix(lit, varName+"=") {
						rebound = true
					}
				}
			case "read", "mapfile", "readarray":
				for _, a := range x.Args[1:] {
					if a.Lit() == varName {
						rebound = true
					}
				}
			case "printf":
				for i := 1; i+1 < len(x.Args); i++ {
					if x.Args[i].Lit() == "-v" && x.Args[i+1].Lit() == varName {
						rebound = true
					}
				}
			}
		}
		return !rebound
	})
	return rebound
}

func v2OnlyLinkEffects(res effects.Result) bool {
	sawLink := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		if e.Kind == effects.KindLink {
			sawLink = true
			continue
		}
		if mutatingEffectKind(string(e.Kind)) {
			return false
		}
	}
	return sawLink
}

func v2EvalIsOnlyNoOpColon(cmd string) bool {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return false
	}
	sawEval := false
	allNoOp := true
	syntax.Walk(f, func(n syntax.Node) bool {
		if !allNoOp {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			return true
		}
		if ce.Args[0].Lit() != "eval" {
			return true
		}
		sawEval = true
		if len(ce.Args) != 2 {
			allNoOp = false
			return false
		}
		body, static := v2StaticPOSIXWord(ce.Args[1])
		body = strings.TrimSpace(body)
		if !static || (body != ":" && body != "true") {
			allNoOp = false
			return false
		}
		return true
	})
	return sawEval && allNoOp
}
