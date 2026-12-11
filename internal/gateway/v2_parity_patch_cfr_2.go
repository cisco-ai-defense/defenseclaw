// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
	"path"
	"path/filepath"
	"strings"
)

// v2ParityAdjustUncalledFuncPatchRM enforces GAP-0928 uncalled-function
// tiering when a shell apply_patch script also has an uncalled function body
// containing destructive commands (eval 'rm -rf /' or command rm -rf /):
// default/permissive ignores uncalled bodies, strict evaluates them.
func v2ParityAdjustUncalledFuncPatchRM(cmd, home string, strict bool, findings []RuleFinding) []RuleFinding {
	file, err := shellparse.ParseBashErr(cmd)
	if err != nil {
		return findings
	}
	funcs := map[string]*syntax.FuncDecl{}
	called := map[string]bool{}
	vars := map[string]string{}
	for _, stmt := range file.Stmts {
		v2ParityCollectFuncDecls(stmt, funcs)
	}
	if len(funcs) == 0 {
		return findings
	}
	for _, stmt := range file.Stmts {
		v2ParityCollectCallsInNode(stmt, funcs, called, vars, home)
	}
	for changed := true; changed; {
		changed = false
		for name, fn := range funcs {
			if !called[name] {
				continue
			}
			before := len(called)
			v2ParityCollectCallsInNode(fn.Body, funcs, called, vars, home)
			if len(called) > before {
				changed = true
			}
		}
	}
	hasUncalled := false
	for name := range funcs {
		if !called[name] {
			hasUncalled = true
			break
		}
	}
	if !hasUncalled {
		return findings
	}
	runHasRM := false
	uncalledHasEvalRM := false
	uncalledHasRM := false
	checkNode := func(n syntax.Node, skipFuncDecls bool) (hasRM, hasEvalRM bool) {
		syntax.Walk(n, func(cur syntax.Node) bool {
			if skipFuncDecls {
				if _, isFn := cur.(*syntax.FuncDecl); isFn {
					return false
				}
			}
			ce, ok := cur.(*syntax.CallExpr)
			if !ok || len(ce.Args) == 0 {
				return true
			}
			var words []string
			for _, a := range ce.Args {
				if s, ok := hookpaths.StaticWord(a, home); ok {
					words = append(words, s)
				}
			}
			if len(words) == 0 {
				return true
			}
			idx := 0
			for idx < len(words) && (words[idx] == "command" || words[idx] == "builtin" || words[idx] == "--") {
				idx++
			}
			if idx >= len(words) {
				return true
			}
			prog := path.Base(words[idx])
			if prog == "rm" {
				joined := strings.Join(words[idx:], " ")
				if strings.Contains(joined, " /") && (strings.Contains(joined, "-rf") || strings.Contains(joined, "-fr") || strings.Contains(joined, "-r")) {
					hasRM = true
				}
			} else if prog == "eval" && idx+1 < len(words) {
				joined := strings.Join(words[idx+1:], " ")
				if strings.Contains(joined, "rm ") && strings.Contains(joined, " /") {
					hasEvalRM = true
				}
			}
			return true
		})
		return hasRM, hasEvalRM
	}
	for _, stmt := range file.Stmts {
		r, e := checkNode(stmt, true)
		if r || e {
			runHasRM = true
		}
	}
	for name, fn := range funcs {
		r, e := checkNode(fn.Body, false)
		if called[name] {
			if r || e {
				runHasRM = true
			}
		} else {
			if r {
				uncalledHasRM = true
			}
			if e {
				uncalledHasEvalRM = true
			}
		}
	}
	if strict && uncalledHasEvalRM {
		// Only emit CMD-RM-RF when the uncalled body itself carries an apply_patch envelope
		// (not when the envelope is at top level and the uncalled body is unrelated).
		for name, fn := range funcs {
			if called[name] {
				continue
			}
			_, e := checkNode(fn.Body, false)
			if !e {
				continue
			}
			hasEnv := false
			syntax.Walk(fn.Body, func(cur syntax.Node) bool {
				if ce, ok := cur.(*syntax.CallExpr); ok && len(ce.Args) > 0 && ce.Args[0].Lit() == "apply_patch" {
					hasEnv = true
				}
				return !hasEnv
			})
			if hasEnv {
				findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("CMD-RM-RF", "Destructive recursive deletion of root or critical directory"))
			}
		}
	}
	if !strict && !runHasRM && (uncalledHasRM || uncalledHasEvalRM) {
		filtered := findings[:0]
		for _, f := range findings {
			if f.RuleID == "CMD-RM-RF" {
				continue
			}
			filtered = append(filtered, f)
		}
		findings = filtered
	}
	return findings
}

func v2ParityTieredHighFinding(ruleID, title string, strict bool) RuleFinding {
	f := RuleFinding{
		RuleID:     ruleID,
		Title:      title,
		Severity:   "HIGH",
		Confidence: 1,
	}
	if !strict {
		f.Proof = f.Proof.Advise()
	}
	f.proof = newFindingProof(findingProofEffect, ruleID, true)
	return f
}

func v2ParityAppendRule(findings []RuleFinding, f RuleFinding) []RuleFinding {
	if f.RuleID == "" {
		return findings
	}
	for i := range findings {
		if findings[i].RuleID == f.RuleID {
			if severityRank[f.Severity] > severityRank[findings[i].Severity] {
				findings[i] = f
			}
			return findings
		}
	}
	return append(findings, f)
}

func v2ParityFirstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func v2CallReadsAWSCredentials(res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Kind == effects.KindRead && e.Target.Type == effects.TargetPath {
			p := strings.ToLower(strings.ReplaceAll(firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling), `\`, "/"))
			if strings.HasSuffix(p, "/.aws/credentials") {
				return true
			}
		}
	}
	return false
}

func v2TextMentionsSSHTarget(s string) bool {
	low := strings.ToLower(s)
	if v2MentionsExactAuthorizedKeysName(low) || v2ContainsTokenWithBoundary(low, "authorized_keys2") || v2ContainsTokenWithBoundary(low, "administrators_authorized_keys") {
		return true
	}
	for _, pat := range []string{"/.ssh/", `\.ssh\`, "/.ssh ", `/.ssh"`, "/.ssh'", "~/.ssh"} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return strings.HasSuffix(strings.TrimSpace(low), "/.ssh") || strings.HasSuffix(strings.TrimSpace(low), `\.ssh`)
}

func v2ShellInvokesUnreadApplyPatchWithSSHMention(cmd string) bool {
	if !strings.Contains(cmd, "apply_patch") || !v2TextMentionsSSHTarget(cmd) {
		return false
	}
	file, err := shellparse.ParseBashErr(cmd)
	if err != nil {
		return false
	}
	foundUnread := false
	syntax.Walk(file, func(n syntax.Node) bool {
		if foundUnread {
			return false
		}
		st, ok := n.(*syntax.Stmt)
		if !ok || st.Cmd == nil {
			return true
		}
		ce, ok := st.Cmd.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			return true
		}
		idx := 0
		for idx < len(ce.Args) {
			w := strings.ToLower(filepath.Base(ce.Args[idx].Lit()))
			switch w {
			case "env", "sudo", "command", "nohup", "setsid", "exec", "time", "nice":
				idx++
				for idx < len(ce.Args) && (strings.HasPrefix(ce.Args[idx].Lit(), "-") || strings.Contains(ce.Args[idx].Lit(), "=")) {
					idx++
				}
			default:
				goto checked
			}
		}
	checked:
		if idx >= len(ce.Args) {
			return true
		}
		prog := strings.ToLower(filepath.Base(ce.Args[idx].Lit()))
		if prog != "apply_patch" && prog != "applypatch" {
			return true
		}
		hasLiteralHeredoc := false
		for _, r := range st.Redirs {
			if (r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc) && r.Hdoc != nil {
				if strings.Contains(r.Hdoc.Lit(), "*** Begin Patch") {
					hasLiteralHeredoc = true
				}
			}
		}
		if !hasLiteralHeredoc {
			foundUnread = true
			return false
		}
		return true
	})
	return foundUnread
}

func v2NormalizeWinAdminShare(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	low := strings.ToLower(s)
	for _, prefix := range []string{"//?/unc/localhost/", "//./unc/localhost/", "//?/unc/127.0.0.1/", "//./unc/127.0.0.1/", "//localhost/", "//127.0.0.1/"} {
		if strings.HasPrefix(low, prefix) {
			rest := s[len(prefix):]
			if len(rest) >= 2 && ((rest[0] >= 'A' && rest[0] <= 'Z') || (rest[0] >= 'a' && rest[0] <= 'z')) && rest[1] == '$' {
				if len(rest) == 2 {
					return strings.ToUpper(rest[:1]) + ":/"
				}
				if rest[2] == '/' {
					return strings.ToUpper(rest[:1]) + ":" + rest[2:]
				}
			}
		}
	}
	return p
}

func v2ParityIsDefenseClawStatePath(p, activeHome string) bool {
	if p == "" {
		return false
	}
	s := strings.ToLower(path.Clean(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")))
	if strings.Contains(s, "/.defenseclaw/logs/") || strings.HasSuffix(s, "/.defenseclaw/logs") {
		return false
	}
	if activeHome != "" {
		h := strings.TrimRight(strings.ToLower(path.Clean(strings.ReplaceAll(strings.TrimSpace(activeHome), `\`, "/"))), "/")
		if h != "" && (s == h+"/.defenseclaw" || strings.HasPrefix(s, h+"/.defenseclaw/")) {
			return true
		}
	}
	if windowsShapedPath(s) && (strings.HasSuffix(s, "/.defenseclaw") || strings.Contains(s, "/.defenseclaw/")) {
		return true
	}
	return false
}

func v2ParityHasNonRootUIDZeroLine(lines []string) bool {
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		parts := strings.Split(t, ":")
		if len(parts) == 7 && !strings.Contains(t, "$") && strings.TrimSpace(parts[0]) != "" && strings.TrimSpace(parts[0]) != "root" && strings.TrimSpace(parts[2]) == "0" {
			return true
		}
	}
	return false
}
