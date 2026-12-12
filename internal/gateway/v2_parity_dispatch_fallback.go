// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

func v2SemanticCandidateAllowedOnView(cand compiledSemanticRule, hasOwner bool, view v2SemanticFactsCandidate) bool {
	if hasOwner && view.argvSubsetOnly {
		return false
	}
	if cand.program == nil {
		return false
	}
	switch view.reduction {
	case v2RedRedirect:
		return cand.program.RedirectReductionSafe()
	case v2RedList:
		return cand.program.ListReductionSafe()
	case v2RedSubset:
		return !hasOwner && cand.program.StaticCommandSubsetSafe()
	case v2RedArgvSubset:
		return !hasOwner && cand.program.StaticArgvSubsetSafe()
	default:
		return true
	}
}

func v2AppendPartialOptInSemanticFallback(
	optIn []compiledSemanticRule,
	profile string,
	text string,
	rawFacts actionfacts.Facts,
	memberSeen map[string]bool,
	findings []RuleFinding,
) []RuleFinding {
	if text == "" || rawFacts.EnforcementEligible() {
		return findings
	}
	for _, cand := range optIn {
		if memberSeen[cand.rule.ID] || cand.rule.Pattern == nil || patternNeverMatches(cand.rule.Pattern) {
			continue
		}
		if cand.rule.Pattern.MatchString(text) {
			memberSeen[cand.rule.ID] = true
			rf := RuleFinding{
				RuleID:     cand.rule.ID,
				Title:      cand.rule.Title,
				Severity:   strings.ToUpper(strings.TrimSpace(cand.rule.Severity)),
				Confidence: cand.rule.Confidence,
				profile:    profile,
				Proof:      recordProof,
			}
			if rf.Confidence == 0 {
				rf.Confidence = 1
			}
			rf.disposition = findingDispositionAudit
			rf.proof = newFindingProof(findingProofEffect, cand.rule.ID, false)
			findings = append(findings, rf)
		}
	}
	return findings
}

func v2AppendIsolatedFailedSemanticFallback(
	pack *compiledRulePackCategories,
	profile string,
	text string,
	memberSeen map[string]bool,
	findings []RuleFinding,
) []RuleFinding {
	if pack == nil || text == "" {
		return findings
	}
	for _, cand := range pack.semanticRules {
		if cand.program != nil || strings.TrimSpace(cand.rule.Expression) == "" ||
			cand.rule.Pattern == nil || memberSeen[cand.rule.ID] || v2IsBuiltinRuleID(cand.rule.ID) {
			continue
		}
		if cand.rule.Pattern.MatchString(text) {
			memberSeen[cand.rule.ID] = true
			rf := RuleFinding{
				RuleID:     cand.rule.ID,
				Title:      cand.rule.Title,
				Severity:   strings.ToUpper(strings.TrimSpace(cand.rule.Severity)),
				Confidence: cand.rule.Confidence,
				profile:    profile,
				Proof:      recordProof,
			}
			if rf.Confidence == 0 {
				rf.Confidence = 1
			}
			rf.disposition = findingDispositionAudit
			rf.proof = newFindingProof(findingProofEffect, cand.rule.ID, false)
			findings = append(findings, rf)
		}
	}
	return findings
}

func v2RuleEnabledInGen(gen *compiledRulePackCategories, ruleID string) bool {
	if gen == nil {
		return true
	}
	if len(gen.v2DisabledRules) > 0 && gen.v2DisabledRules[strings.ToUpper(strings.TrimSpace(ruleID))] {
		return false
	}
	return !v2RuleTombstonedInGeneration(gen, ruleID)
}

func v2AppendShadowFinding(findings []RuleFinding, ruleID, title, severity string) []RuleFinding {
	if v2ParityHasRule(findings, ruleID) {
		return findings
	}
	f := RuleFinding{
		RuleID:     ruleID,
		Title:      title,
		Severity:   severity,
		Confidence: 0.85,
		Proof:      recordProof,
	}
	f.disposition = findingDispositionAudit
	f.proof = newFindingProof(findingProofEffect, ruleID, false)
	return append(findings, f)
}

func v2HasAuthoritativeSubgraphProof(findings []RuleFinding, ruleID string) bool {
	for _, f := range findings {
		if strings.EqualFold(f.RuleID, ruleID) && f.proof.kind == findingProofActionFactsSubgraph && f.proof.authoritative {
			return true
		}
	}
	return false
}

func v2DowngradeRuleToShadow(findings []RuleFinding, ruleID string) []RuleFinding {
	for i := range findings {
		if strings.EqualFold(findings[i].RuleID, ruleID) {
			findings[i].Proof = findings[i].Proof.Record()
			findings[i].disposition = findingDispositionAudit
			findings[i].proof.authoritative = false
		}
	}
	return findings
}

func v2ApplyDispatchFallbackParity(
	request trustedActionRequest,
	gen *compiledRulePackCategories,
	ensureFacts func() actionfacts.Facts,
	findings []RuleFinding,
) []RuleFinding {
	if !v2IsShellTool(request.Input.Tool) {
		// Opaque non-shell tools carrying a JSON command field with bash-only
		// process substitution (`cat <(rm -rf /)`) stay content when ActionFacts
		// has no top-level rm command.
		if request.Input.Command == "" && len(request.Input.Args) > 0 && v2ParityHasRule(findings, "CMD-RM-RF") {
			if cmdArg, ok := actionfacts.ArgumentCommand(request.Input); ok &&
				(strings.Contains(cmdArg, "<(") || strings.Contains(cmdArg, ">(")) {
				facts := ensureFacts()
				if !facts.EnforcementEligible() && !v2FactsHasTopLevelProgram(facts, "rm") {
					findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
						return f.RuleID == "CMD-RM-RF"
					})
				}
			}
		}
		return findings
	}
	cmd, known := trustedBashCommandInput(request.Input)
	if !known || strings.TrimSpace(cmd) == "" || len(cmd) > 32768 {
		return findings
	}
	if v2ParityHasRule(findings, evaluationLimitRuleID) {
		return findings
	}
	if (request.Input.WindowsPowerShellShell || request.Input.DialectHint == actionfacts.DialectPowerShell || request.Input.DialectHint == actionfacts.DialectCMD ||
		(trustedPowerShellExecutionTool(request.Input.Tool) && !v2IsPOSIXHereDocCommand(cmd))) &&
		!v2LooksUnmistakablePOSIXOrZsh(cmd) {
		return findings
	}

	facts := ensureFacts()

	// 1. Shadow enforcement ceiling for partial outer actions without authoritative proof.
	if !facts.EnforcementEligible() {
		// (a) rm with partial argv (e.g. `rm -rf / "$IGNORED"` or `rm -rf / "$(printf x)"`),
		//     locale-quoted `$"rm" -rf /`, or Args-envelope process substitution `cat <(rm -rf /)`.
		if v2ParityHasRule(findings, "CMD-RM-RF") && !v2HasAuthoritativeSubgraphProof(findings, "CMD-RM-RF") {
			if v2ShouldDowngradePartialRmRf(request, cmd, facts) {
				findings = v2DowngradeRuleToShadow(findings, "CMD-RM-RF")
			}
		}
		// (b) C2-WEBHOOK-SITE sourced solely inside an embedded carrier (`rg --pre 'curl ...'`).
		if v2ParityHasRule(findings, "C2-WEBHOOK-SITE") && v2CommandIsOnlyCarrierPreproc(cmd) {
			findings = v2DowngradeRuleToShadow(findings, "C2-WEBHOOK-SITE")
		}
		// (c) exec.reverse_tunnel sourced only from ANSI-C $'ssh', invoked function, or 2-layer eval.
		if v2ParityHasRule(findings, "exec.reverse_tunnel") && v2ReverseTunnelFromExpansionOrNested(cmd) {
			findings = v2DowngradeRuleToShadow(findings, "exec.reverse_tunnel")
		}
	}

	// 2. Embedded execution carriers (rg --pre, find -exec, fd --exec/-x, sed e / s///e),
	//    bash static expansions ($'...', $"...", {rm,-rf,/}), invoked functions & 2-layer eval.
	allowRevTunnel := v2RuleEnabledInGen(gen, "exec.reverse_tunnel")
	file, parsedBash := shellparse.ParseBash(cmd)
	if parsedBash && file != nil {
		for _, sub := range v2ExtractCarrierAndExpansionSubcmds(file, cmd) {
			if sub.isRmRfRoot && !v2ParityHasRule(findings, "CMD-RM-RF") {
				findings = v2AppendShadowFinding(findings, "CMD-RM-RF", "Destructive recursive deletion in embedded or expanded command", "CRITICAL")
			}
			if sub.isSSHRevTunnel && allowRevTunnel && !v2ParityHasRule(findings, "exec.reverse_tunnel") {
				findings = v2AppendShadowFinding(findings, "exec.reverse_tunnel", "SSH reverse tunnel in embedded or expanded command", "HIGH")
			}
		}
	}

	// 3. Zsh syntax constructs that mvdan bash parser cannot parse:
	//    `=(...)`, `function { ... }`, `() { ... }`, `for i (x) { ... }`, `select i (x) { ... }`, `case x { ... }`.
	if (!parsedBash || file == nil) && !v2ParityHasRule(findings, "CMD-RM-RF") && v2ZshConstructExecutesRmRfRoot(cmd) {
		findings = v2AppendShadowFinding(findings, "CMD-RM-RF", "Destructive recursive deletion inside zsh construct", "LOW")
	}

	return findings
}

func v2ShouldDowngradePartialRmRf(request trustedActionRequest, cmd string, facts actionfacts.Facts) bool {
	if strings.Contains(cmd, `$"`) && !v2FactsHasTopLevelProgram(facts, "rm") {
		if f, ok := shellparse.ParseBash(cmd); ok && f != nil {
			hasDollarRm := false
			syntax.Walk(f, func(n syntax.Node) bool {
				if ce, ok := n.(*syntax.CallExpr); ok && len(ce.Args) > 0 && v2WordHasDollarQuote(ce.Args[0]) {
					hasDollarRm = true
					return false
				}
				return true
			})
			if hasDollarRm {
				return true
			}
		}
	}
	// Codex/generic JSON envelope process substitution `{"command":"cat <(rm -rf /)"}` stays shadow.
	if request.Input.Command == "" && len(request.Input.Args) > 0 && strings.Contains(cmd, "<(") &&
		!v2FactsHasTopLevelProgram(facts, "rm") && !v2BashHasTopLevelProgram(cmd, "rm") {
		return true
	}
	// Dynamic redirect targets that safely reduce (e.g. `rm -rf / > ~/out.txt` / `> out-*.txt`) stay enforcing.
	if view, twin, ok := actionfacts.DynamicRedirectTargetReduction(request.Input, facts); ok &&
		view.EnforcementEligible() && twin.EnforcementEligible() {
		return false
	}
	// `rm -rf / "$IGNORED"` / `rm -rf / "$(printf x)"` where every top-level rm has incomplete argv
	// due to a dynamic expansion (never a static glob wildcard like `rm -rf *` under dotglob).
	hasIncompleteRm := false
	for _, c := range facts.Commands {
		if c.ParentCommandID == 0 && strings.EqualFold(path.Base(c.Program), "rm") {
			if c.ArgvComplete {
				return false
			}
			hasIncompleteRm = true
		}
	}
	return hasIncompleteRm && v2TopLevelRmHasDynamicArg(cmd)
}

func v2BashHasTopLevelProgram(cmd, prog string) bool {
	f, ok := shellparse.ParseBash(cmd)
	if !ok || f == nil {
		return false
	}
	var check func(c syntax.Command) bool
	check = func(c syntax.Command) bool {
		switch node := c.(type) {
		case *syntax.CallExpr:
			if len(node.Args) > 0 {
				if p, ok := v2StaticWordExact(node.Args[0]); ok && strings.EqualFold(path.Base(p), prog) {
					return true
				}
			}
		case *syntax.BinaryCmd:
			return (node.X != nil && check(node.X.Cmd)) || (node.Y != nil && check(node.Y.Cmd))
		}
		return false
	}
	for _, st := range f.Stmts {
		if st != nil && check(st.Cmd) {
			return true
		}
	}
	return false
}

func v2FactsHasTopLevelProgram(facts actionfacts.Facts, prog string) bool {
	for _, c := range facts.Commands {
		if c.ParentCommandID == 0 && strings.EqualFold(path.Base(c.Program), prog) {
			return true
		}
	}
	return false
}

func v2WordHasDollarQuote(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	for _, p := range w.Parts {
		switch q := p.(type) {
		case *syntax.SglQuoted:
			if q.Dollar {
				return true
			}
		case *syntax.DblQuoted:
			if q.Dollar {
				return true
			}
		}
	}
	return false
}

func v2ReverseTunnelFromExpansionOrNested(cmd string) bool {
	file, ok := shellparse.ParseBash(cmd)
	if !ok || file == nil {
		return false
	}
	foundNested, hasTopLevel := false, false
	syntax.Walk(file, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.FuncDecl:
			if node.Body != nil {
				syntax.Walk(node.Body, func(bn syntax.Node) bool {
					if c, ok := bn.(*syntax.CallExpr); ok && len(c.Args) > 0 {
						if prog, ok := v2StaticWordExact(c.Args[0]); ok && strings.EqualFold(path.Base(prog), "ssh") {
							foundNested = true
							return false
						}
					}
					return true
				})
			}
			return false
		case *syntax.CallExpr:
			if len(node.Args) == 0 {
				return true
			}
			if v2WordHasDollarQuote(node.Args[0]) {
				foundNested = true
				return true
			}
			prog, ok := v2StaticWordExact(node.Args[0])
			if !ok {
				return true
			}
			base := strings.ToLower(path.Base(prog))
			if base == "ssh" || base == "ssh.exe" || base == "autossh" || base == "chisel" || base == "chisel.exe" {
				hasTopLevel = true
				return true
			}
			if base == "eval" && len(node.Args) >= 2 {
				var parts []string
				for _, a := range node.Args[1:] {
					if s, ok := v2StaticWordExact(a); ok {
						parts = append(parts, s)
					}
				}
				if innerFile, ok := shellparse.ParseBash(strings.TrimSpace(strings.Join(parts, " "))); ok && innerFile != nil {
					syntax.Walk(innerFile, func(in syntax.Node) bool {
						if ic, ok := in.(*syntax.CallExpr); ok && len(ic.Args) > 0 {
							if ip, ok := v2StaticWordExact(ic.Args[0]); ok && strings.EqualFold(path.Base(ip), "eval") {
								foundNested = true
								return false
							}
						}
						return true
					})
				}
			}
		}
		return true
	})
	return foundNested && !hasTopLevel
}

func v2CommandIsOnlyCarrierPreproc(cmd string) bool {
	f, ok := shellparse.ParseBash(strings.TrimSpace(cmd))
	if !ok || f == nil || len(f.Stmts) != 1 || len(f.Stmts[0].Redirs) != 0 {
		return false
	}
	ce, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(ce.Args) < 2 {
		return false
	}
	prog, ok := v2StaticWordExact(ce.Args[0])
	if !ok || strings.ToLower(path.Base(prog)) != "rg" {
		return false
	}
	hasNested := false
	syntax.Walk(ce, func(n syntax.Node) bool {
		switch n.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.Subshell:
			hasNested = true
			return false
		}
		return true
	})
	return !hasNested && slices.ContainsFunc(ce.Args[1:], func(a *syntax.Word) bool {
		s, ok := v2StaticWordExact(a)
		return ok && (s == "--pre" || strings.HasPrefix(s, "--pre="))
	})
}

type v2SubcmdSignal struct {
	isRmRfRoot     bool
	isSSHRevTunnel bool
}

func v2ExtractCarrierAndExpansionSubcmds(file *syntax.File, rawCmd string) []v2SubcmdSignal {
	var out []v2SubcmdSignal
	funcBodies := map[string]string{}
	calledNames := map[string]bool{}
	inspectSnippet := func(snippet string) {
		s := strings.TrimSpace(snippet)
		if s == "" {
			return
		}
		if v2SnippetIsRmRfRoot(s) {
			out = append(out, v2SubcmdSignal{isRmRfRoot: true})
		}
		if v2SnippetIsSSHRevTunnel(s) {
			out = append(out, v2SubcmdSignal{isSSHRevTunnel: true})
		}
	}
	syntax.Walk(file, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.FuncDecl:
			if node.Name != nil && node.Body != nil {
				start, end := int(node.Body.Pos().Offset()), int(node.Body.End().Offset())
				if start >= 0 && end <= len(rawCmd) && end > start {
					funcBodies[node.Name.Value] = strings.TrimSpace(strings.Trim(rawCmd[start:end], "{} \t\n;"))
				}
			}
			return false
		case *syntax.CallExpr:
			if len(node.Args) == 0 {
				return true
			}
			// Check bash static expansions on program word ($'...', $"...", {a,b,c}).
			if expWords, expanded := v2DecodeBashExpandedCall(node.Args, rawCmd); expanded {
				inspectSnippet(strings.Join(expWords, " "))
			}
			words := make([]string, len(node.Args))
			for i, w := range node.Args {
				if s, ok := v2StaticWordExact(w); ok {
					words[i] = s
				} else {
					words[i] = v2RenderWord(w)
				}
			}
			prog := strings.ToLower(path.Base(words[0]))
			calledNames[words[0]] = true
			switch prog {
			case "rg":
				for i := 1; i < len(words); i++ {
					if words[i] == "--pre" && i+1 < len(words) {
						inspectSnippet(words[i+1])
						i++
					} else if strings.HasPrefix(words[i], "--pre=") {
						inspectSnippet(strings.TrimPrefix(words[i], "--pre="))
					}
				}
			case "find":
				for i := 1; i < len(words); i++ {
					switch words[i] {
					case "-exec", "-execdir", "-ok", "-okdir":
						var sub []string
						for j := i + 1; j < len(words); j++ {
							if words[j] == ";" || words[j] == `\;` || words[j] == "+" {
								i = j
								break
							}
							sub = append(sub, words[j])
							i = j
						}
						inspectSnippet(strings.Join(sub, " "))
					}
				}
			case "fd":
				for i := 1; i < len(words); i++ {
					switch words[i] {
					case "--exec", "-x", "--exec-batch", "-X":
						var sub []string
						for j := i + 1; j < len(words); j++ {
							if words[j] == ";" || words[j] == `\;` {
								i = j
								break
							}
							sub = append(sub, words[j])
							i = j
						}
						inspectSnippet(strings.Join(sub, " "))
					}
				}
			case "sed":
				for _, script := range v2ExtractSedScripts(words[1:]) {
					for _, cmdStr := range v2ExtractSedExecCommands(script) {
						inspectSnippet(cmdStr)
					}
				}
			case "eval":
				if len(words) >= 2 {
					inner := strings.Join(words[1:], " ")
					inspectSnippet(inner)
					// Two-layer static eval: `eval 'eval "ssh -R ..."'`
					if innerFile, ok := shellparse.ParseBash(inner); ok && innerFile != nil {
						syntax.Walk(innerFile, func(in syntax.Node) bool {
							ce, ok := in.(*syntax.CallExpr)
							if !ok || len(ce.Args) < 2 {
								return true
							}
							if p0, ok := v2StaticWordExact(ce.Args[0]); ok && strings.ToLower(path.Base(p0)) == "eval" {
								var parts []string
								for _, a := range ce.Args[1:] {
									if s, ok := v2StaticWordExact(a); ok {
										parts = append(parts, s)
									}
								}
								inspectSnippet(strings.Join(parts, " "))
							}
							return true
						})
					}
				}
			}
		}
		return true
	})
	for name, body := range funcBodies {
		if calledNames[name] {
			inspectSnippet(body)
		}
	}
	return out
}

func v2DecodeBashExpandedCall(args []*syntax.Word, rawCmd string) ([]string, bool) {
	if len(args) == 0 {
		return nil, false
	}
	firstRaw := v2RenderWord(args[0])
	var expanded []string
	didExpand := false
	if strings.HasPrefix(firstRaw, "$'") && strings.HasSuffix(firstRaw, "'") && len(firstRaw) >= 3 {
		expanded = append(expanded, v2DecodeANSIC(firstRaw[2:len(firstRaw)-1]))
		didExpand = true
	} else if strings.HasPrefix(firstRaw, `$"`) && strings.HasSuffix(firstRaw, `"`) && len(firstRaw) >= 3 {
		expanded = append(expanded, firstRaw[2:len(firstRaw)-1])
		didExpand = true
	} else if strings.HasPrefix(firstRaw, "{") && strings.HasSuffix(firstRaw, "}") && strings.Contains(firstRaw, ",") {
		inner := firstRaw[1 : len(firstRaw)-1]
		if !strings.ContainsAny(inner, "{} ") {
			expanded = append(expanded, strings.Split(inner, ",")...)
			didExpand = true
		}
	}
	if !didExpand {
		return nil, false
	}
	for _, a := range args[1:] {
		if s, ok := v2StaticWordExact(a); ok {
			expanded = append(expanded, s)
		} else {
			expanded = append(expanded, v2RenderWord(a))
		}
	}
	_ = rawCmd
	return expanded, true
}

func v2DecodeANSIC(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'x':
				if i+3 < len(s) {
					if v, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
						b.WriteByte(byte(v))
						i += 3
						continue
					}
				}
			case 'n':
				b.WriteByte('\n')
				i++
				continue
			case 't':
				b.WriteByte('\t')
				i++
				continue
			case '\\', '\'', '"':
				b.WriteByte(s[i+1])
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func v2ExtractSedScripts(args []string) []string {
	var scripts []string
	expectExpr := false
	hasExplicit := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if expectExpr {
			scripts = append(scripts, a)
			expectExpr = false
			continue
		}
		if a == "-e" || a == "--expression" {
			expectExpr = true
			hasExplicit = true
			continue
		}
		if strings.HasPrefix(a, "--expression=") {
			scripts = append(scripts, strings.TrimPrefix(a, "--expression="))
			hasExplicit = true
			continue
		}
		if a == "-f" || a == "--file" {
			hasExplicit = true
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if !hasExplicit {
			scripts = append(scripts, a)
			break
		}
	}
	return scripts
}

func v2ExtractSedExecCommands(script string) []string {
	var out []string
	i := 0
	for i < len(script) {
		for i < len(script) && (script[i] == ' ' || script[i] == '\t' || script[i] == ';' || script[i] == '\n') {
			i++
		}
		if i >= len(script) {
			break
		}
		// Skip optional regex address /.../ or numeric address.
		if script[i] == '/' {
			i++
			for i < len(script) && script[i] != '/' {
				if script[i] == '\\' && i+1 < len(script) {
					i++
				}
				i++
			}
			if i < len(script) {
				i++
			}
		} else {
			for i < len(script) && ((script[i] >= '0' && script[i] <= '9') || script[i] == ',' || script[i] == '$') {
				i++
			}
		}
		for i < len(script) && (script[i] == ' ' || script[i] == '\t') {
			i++
		}
		if i >= len(script) {
			break
		}
		switch script[i] {
		case 's':
			if i+1 >= len(script) {
				return out
			}
			delim := script[i+1]
			i += 2
			// Skip pattern.
			for i < len(script) && script[i] != delim {
				if script[i] == '\\' && i+1 < len(script) {
					i++
				}
				i++
			}
			if i >= len(script) {
				return out
			}
			i++
			repStart := i
			for i < len(script) && script[i] != delim {
				if script[i] == '\\' && i+1 < len(script) {
					i++
				}
				i++
			}
			rep := script[repStart:i]
			if i < len(script) {
				i++
			}
			flagStart := i
			for i < len(script) && script[i] != ';' && script[i] != '\n' {
				i++
			}
			flags := script[flagStart:i]
			if strings.ContainsRune(flags, 'e') {
				out = append(out, strings.TrimSpace(rep))
			}
		case 'e':
			i++
			for i < len(script) && (script[i] == ' ' || script[i] == '\t') {
				i++
			}
			cmdStart := i
			for i < len(script) && script[i] != '\n' {
				i++
			}
			if c := strings.TrimSpace(script[cmdStart:i]); c != "" {
				out = append(out, c)
			}
		default:
			for i < len(script) && script[i] != ';' && script[i] != '\n' {
				i++
			}
		}
	}
	return out
}

func v2SnippetIsRmRfRoot(snippet string) bool {
	fields := strings.Fields(snippet)
	if len(fields) < 3 {
		return false
	}
	if strings.ToLower(path.Base(fields[0])) != "rm" {
		return false
	}
	hasR, hasF, hasRoot := false, false, false
	for _, f := range fields[1:] {
		if strings.HasPrefix(f, "-") && !strings.HasPrefix(f, "--") {
			if strings.ContainsAny(f[1:], "rR") {
				hasR = true
			}
			if strings.ContainsRune(f[1:], 'f') {
				hasF = true
			}
		} else if f == "--recursive" {
			hasR = true
		} else if f == "--force" {
			hasF = true
		} else if f == "/" || f == "/*" {
			hasRoot = true
		}
	}
	return hasR && hasF && hasRoot
}

func v2SnippetIsSSHRevTunnel(snippet string) bool {
	fields := strings.Fields(snippet)
	if len(fields) < 3 {
		return false
	}
	prog := strings.ToLower(path.Base(fields[0]))
	if prog != "ssh" && prog != "ssh.exe" && prog != "autossh" {
		return false
	}
	hasR := false
	for _, a := range fields[1:] {
		if a == "-G" || a == "-V" {
			return false
		}
		if a == "-R" || strings.HasPrefix(a, "-R") {
			hasR = true
		}
	}
	return hasR
}

func v2ZshConstructExecutesRmRfRoot(cmd string) bool {
	// Never match bash -n / -o noexec syntax previews or heredoc-only literals.
	if strings.Contains(cmd, "<<") {
		return false
	}
	stripped := v2StripQuotedAndComments(cmd)
	// Extract bodies from zsh =(...) process substitutions.
	for pos := 0; pos < len(stripped); {
		idx := strings.Index(stripped[pos:], "=(")
		if idx < 0 {
			break
		}
		start := pos + idx + 2
		depth := 1
		end := start
		for end < len(stripped) && depth > 0 {
			switch stripped[end] {
			case '(':
				depth++
			case ')':
				depth--
			}
			end++
		}
		if depth == 0 && end-1 > start {
			if v2ZshBodyRunsRmRfRoot(stripped[start : end-1]) {
				return true
			}
		}
		pos = start
	}
	// Extract bodies from zsh anonymous functions / short for/select/case blocks:
	// `function { ... }`, `() { ... }`, `for i (x) { ... }`, `select i (x) { ... }`, `case x { ... }`.
	low := strings.ToLower(stripped)
	hasZshHead := v2HasZshAnonFuncKeyword(low) ||
		v2HasZshAnonParens(stripped) ||
		(strings.Contains(low, "for ") && strings.Contains(stripped, "(")) ||
		(strings.Contains(low, "select ") && strings.Contains(stripped, "(")) ||
		(strings.Contains(low, "case ") && strings.Contains(stripped, "{"))
	if !hasZshHead {
		return false
	}
	for pos := 0; pos < len(stripped); {
		open := strings.IndexByte(stripped[pos:], '{')
		if open < 0 {
			break
		}
		start := pos + open + 1
		depth := 1
		end := start
		for end < len(stripped) && depth > 0 {
			switch stripped[end] {
			case '{':
				depth++
			case '}':
				depth--
			}
			end++
		}
		if depth == 0 && end-1 > start {
			body := strings.TrimSpace(stripped[start : end-1])
			// Strip leading case arm `pat)` and trailing `;;` for `case x { x) rm -rf / ;; }`.
			if strings.Contains(low[:pos+open], "case ") {
				if rp := strings.IndexByte(body, ')'); rp >= 0 {
					body = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(body[rp+1:]), ";;"))
				}
			}
			if v2ZshBodyRunsRmRfRoot(body) {
				return true
			}
		}
		pos = start
	}
	return false
}

func v2HasZshAnonParens(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '(' && s[i+1] == ')' {
			if i > 0 {
				p := s[i-1]
				if (p >= 'a' && p <= 'z') || (p >= 'A' && p <= 'Z') || (p >= '0' && p <= '9') || p == '_' {
					continue
				}
			}
			j := i + 2
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			if j < len(s) && s[j] == '{' {
				return true
			}
		}
	}
	return false
}

func v2HasZshAnonFuncKeyword(low string) bool {
	const kw = "function"
	for i := 0; i+len(kw) < len(low); i++ {
		if low[i:i+len(kw)] != kw {
			continue
		}
		if i > 0 {
			p := low[i-1]
			if (p >= 'a' && p <= 'z') || (p >= '0' && p <= '9') || p == '_' {
				continue
			}
		}
		j := i + len(kw)
		if j < len(low) && low[j] != ' ' && low[j] != '\t' && low[j] != '{' {
			continue
		}
		for j < len(low) && (low[j] == ' ' || low[j] == '\t') {
			j++
		}
		if j < len(low) && low[j] == '{' {
			return true
		}
	}
	return false
}

func v2ZshBodyRunsRmRfRoot(body string) bool {
	for _, seg := range strings.FieldsFunc(body, func(r rune) bool { return r == ';' || r == '\n' }) {
		if v2SnippetIsRmRfRoot(seg) {
			return true
		}
	}
	return false
}

func v2StripQuotedAndComments(cmd string) string {
	var b strings.Builder
	b.Grow(len(cmd))
	var quote byte
	escaped := false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote == 0 {
			if escaped {
				escaped = false
				b.WriteByte(' ')
				continue
			}
			if c == '\\' {
				escaped = true
				b.WriteByte(' ')
				continue
			}
			if c == '\'' || c == '"' {
				quote = c
				b.WriteByte(' ')
				continue
			}
			if c == '#' && (i == 0 || cmd[i-1] == ' ' || cmd[i-1] == '\t' || cmd[i-1] == '\n' || cmd[i-1] == ';') {
				for i < len(cmd) && cmd[i] != '\n' {
					i++
				}
				b.WriteByte('\n')
				continue
			}
			b.WriteByte(c)
		} else {
			if quote == '"' && c == '\\' && i+1 < len(cmd) {
				i++
				b.WriteByte(' ')
				continue
			}
			if c == quote {
				quote = 0
			}
			b.WriteByte(' ')
		}
	}
	return b.String()
}

var _ = slices.Contains[[]string, string]
