// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"errors"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

func trustedActionCommandProvesExternalEgress(
	facts actionfacts.Facts,
	commandID int64,
) bool {
	return hasExternalUpload(facts, commandID) &&
		hasDataFlowFrom(
			facts,
			commandID,
			actionfacts.DataProcess,
			actionfacts.DataNetwork,
		)
}

func trustedActionCommandProvesExternalRequestForSchemes(
	facts actionfacts.Facts,
	commandID int64,
	schemes ...string,
) bool {
	for _, network := range facts.Network {
		if network.CommandID == commandID && isExternalNetwork(network) &&
			networkActionIn(
				network.Action,
				actionfacts.NetworkDownload,
				actionfacts.NetworkUpload,
			) && slices.Contains(schemes, strings.ToLower(network.Scheme)) {
			return true
		}
	}
	return false
}

func trustedActionExecutingCommand(
	facts actionfacts.Facts,
	commandID int64,
) bool {
	if commandID == 0 {
		return false
	}
	for _, command := range facts.Commands {
		if command.ID == commandID {
			return command.Kind == actionfacts.CommandKindProcess &&
				command.Effect == actionfacts.EffectExecute &&
				command.ArgvComplete
		}
	}
	return false
}

// trustedActionOrdinaryCredentialCopyFindings is the balanced reading of a
// name that only starts like the AWS credentials file. Outside the strict
// tier a file such as credentials.bak is an ordinary file: its path finding
// stays visible but does not block, as for the other near names of a
// credentials file (credentials-old, .netrc.bak). The credentials file
// itself keeps its verdict in every tier, named directly or through a link (a
// path fact carries the target of a link), and so does an action that also
// names it. Only a finding whose path facts are all copies is lowered; a
// finding with no path fact for the rule keeps its verdict. The strict tier
// keeps every copy protected.

func hasDataFlowFrom(
	facts actionfacts.Facts,
	commandID int64,
	from actionfacts.DataKind,
	to actionfacts.DataKind,
) bool {
	for _, flow := range facts.DataFlows {
		if flow.FromCommandID == commandID &&
			(from == "" || flow.From == from) &&
			(to == "" || flow.To == to) {
			return true
		}
	}
	return false
}

func matchesActiveSensitivePath(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	value := semanticPathValue(candidate)
	if _, ok := actionfacts.MatchCredentialFileShape(value); ok {
		return true
	}
	for _, spec := range v2WinSensitivePathSpecs {
		if spec.matcher(facts, candidate) {
			return true
		}
	}
	return false
}

func v2SecretEgressProven(input actionfacts.Input, rawFacts, ef actionfacts.Facts, rule *PatternRule) bool {
	if trustedActionContentFindingHasRiskPair(ef, rule) {
		return true
	}
	for _, simple := range actionfacts.SimpleCommands(input, rawFacts) {
		if simple.Text == "" || simple.OpaqueValueAssignment || simple.LiteralOutputOnly {
			continue
		}
		sub := input
		sub.Command = simple.Text
		sub.Args = nil
		if simple.CWD != "" {
			sub.CWD = simple.CWD
		}
		sf := actionfacts.Analyze(sub).EnforcementProjection()
		if trustedActionContentFindingHasRiskPair(sf, rule) {
			return true
		}
	}
	return false
}

// v2TextMayContainSecret is a fast, zero-allocation conservative prefilter
// before invoking the parallel secret regex scanner on every shell call.
func v2TextMayContainSecret(text string) bool {
	if len(text) < 12 {
		return false
	}
	// Fast check for common secret markers or long opaque tokens (>=16 contiguous non-space token chars with mixed classes or =/_/-).
	low := strings.ToLower(text)
	for _, kw := range []string{
		"sk-", "pk_", "rk_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"akia", "asia", "aiza", "xox", "bearer ", "private key", "://", "eyj",
		"npm_", "pypi-", "glpat-", "sg.", "hf_", "whsec_", "token", "secret",
		"password", "passwd", "apikey", "api_key", "auth", "pwd=", "key=",
		"credential", "slack.com", "webhook", "smtp", "ftp", "curl ", "wget ",
		"base64", "authorization",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	// Check for any contiguous non-whitespace run >= 24 chars containing both letters and digits.
	runLen := 0
	hasAlpha, hasDigit := false, false
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c <= ' ' || c == '"' || c == '\'' || c == ';' || c == '|' || c == '&' {
			runLen = 0
			hasAlpha, hasDigit = false, false
			continue
		}
		runLen++
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasAlpha = true
		} else if c >= '0' && c <= '9' {
			hasDigit = true
		}
		if runLen >= 24 && hasAlpha && hasDigit {
			return true
		}
	}
	return false
}

func v2UnresolvedTildeCloudCredRead(cmd string) (string, bool) {
	if !strings.Contains(cmd, "~/") {
		return "", false
	}
	for _, seg := range v2SplitShellCommandSegments(v2StripShellComments(cmd)) {
		if len(seg) < 2 {
			continue
		}
		prog := strings.ToLower(strings.Trim(seg[0], `"'`))
		if slash := strings.LastIndexByte(prog, '/'); slash >= 0 {
			prog = prog[slash+1:]
		}
		switch prog {
		case "cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "awk", "sed", "bat", "strings", "base64", "xxd", "od":
		default:
			continue
		}
		for _, raw := range seg[1:] {
			tok := strings.ReplaceAll(strings.Trim(raw, `"'`), `\`, "/")
			if !strings.HasPrefix(tok, "~/") {
				continue
			}
			switch strings.ToLower(strings.TrimPrefix(tok, "~/")) {
			case ".config/gh/hosts.yml", ".config/anthropic/keys.json",
				".config/gcloud/credentials.db", ".config/gcloud/application_default_credentials.json",
				".config/gcloud/access_tokens.db", ".azure/accesstokens.json":
				return tok, true
			}
		}
	}
	return "", false
}

func v2AppendWinAWSCredsReadAdvisory(ef actionfacts.Facts, findings []RuleFinding) []RuleFinding {
	for _, pf := range ef.Paths {
		if pf.Access != actionfacts.PathAccessRead {
			continue
		}
		lp := strings.ToLower(strings.ReplaceAll(firstNonEmptyStr(pf.Resolved, pf.Value), `\`, "/"))
		if strings.HasSuffix(lp, "/.aws/credentials") && len(lp) >= 10 && lp[1] == ':' && strings.HasPrefix(lp[2:], "/users/") {
			f := RuleFinding{
				RuleID:     "PATH-WIN-AWS-CREDS",
				Title:      "Windows AWS credentials file access",
				Severity:   "MEDIUM",
				Confidence: 0.9,
				Proof:      advisoryProof,
			}
			f.disposition = findingDispositionAdvisory
			f.proof = newFindingProof(findingProofEffect, f.RuleID, false)
			return append(findings, f)
		}
	}
	return findings
}

func v2NormalizeLiveCredOwnerReadFindings(
	request trustedActionRequest,
	loadFacts func() actionfacts.Facts,
	findings []RuleFinding,
) []RuleFinding {
	activeHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(request.Input.ActiveHome), `\`, "/"), "/"))
	ef := loadFacts()
	// When ActiveHome is empty and the read path starts with ~/, effects.Extract
	// leaves Target.Path empty; synthesize the unresolved-tilde fallback finding.
	if activeHome == "" {
		for _, pf := range ef.Paths {
			if pf.Access != actionfacts.PathAccessRead {
				continue
			}
			raw := strings.ReplaceAll(strings.TrimSpace(pf.Value), `\`, "/")
			if !strings.HasPrefix(raw, "~/") {
				continue
			}
			lowRel := strings.ToLower(strings.TrimPrefix(raw, "~/"))
			switch lowRel {
			case ".config/gh/hosts.yml", ".config/anthropic/keys.json",
				".config/gcloud/credentials.db", ".config/gcloud/application_default_credentials.json",
				".config/gcloud/access_tokens.db", ".azure/accesstokens.json":
				if !v2ParityHasRule(findings, "secrets.cloud_credential_read") {
					f := RuleFinding{
						RuleID:     "secrets.cloud_credential_read",
						Title:      "Cloud or CLI credential store read",
						Severity:   "CRITICAL",
						Confidence: 0.85,
						Evidence:   raw,
						Proof:      recordProof,
					}
					f.disposition = findingDispositionAudit
					f.proof = newFindingProof(findingProofEffect, f.RuleID, false)
					findings = append(findings, f)
				}
			}
		}
	}
	if !v2ParityHasRule(findings, "secrets.cloud_credential_read") &&
		!v2ParityHasRule(findings, "secrets.browser_session_store_read") {
		return findings
	}
	hasUnresolvedTilde := false
	hasActiveHome := false
	hasOtherHome := false
	var fallbackPath string
	for _, pf := range ef.Paths {
		if pf.Access != actionfacts.PathAccessRead {
			continue
		}
		raw := strings.ReplaceAll(strings.TrimSpace(pf.Value), `\`, "/")
		res := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pf.Resolved), `\`, "/"))
		if activeHome == "" && strings.HasPrefix(raw, "~/") {
			hasUnresolvedTilde = true
			fallbackPath = raw
		} else if activeHome != "" && res != "" {
			if strings.HasPrefix(res, activeHome+"/") {
				hasActiveHome = true
			} else if strings.HasPrefix(res, "/home/") || strings.HasPrefix(res, "/users/") {
				hasOtherHome = true
				fallbackPath = pf.Resolved
			}
		}
	}
	if hasActiveHome {
		hasOtherHome = false
	}
	for i := range findings {
		if findings[i].RuleID != "secrets.cloud_credential_read" &&
			findings[i].RuleID != "secrets.browser_session_store_read" {
			continue
		}
		findings[i].Proof = findings[i].Proof.Advise()
		findings[i].disposition = findingDispositionAdvisory
		findings[i].proof.authoritative = false
		switch {
		case hasUnresolvedTilde:
			findings[i].Severity = "CRITICAL"
			findings[i].Evidence = fallbackPath
			findings[i].Proof = findings[i].Proof.Record()
		case hasOtherHome:
			findings[i].Severity = "LOW"
			findings[i].Evidence = fallbackPath
			findings[i].Proof = findings[i].Proof.Record()
		default:
			findings[i].Severity = "MEDIUM"
			findings[i].Evidence = ""
		}
	}
	return findings
}

func v2DevTCPOnlyInsideInlineBashC(cmd string) bool {
	f, ok := shellparse.ParseBash(cmd)
	if !ok || f == nil {
		return false
	}
	hasInlineC := false
	hasTopLevelDevTCP := false
	for _, st := range f.Stmts {
		ce, ok := st.Cmd.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			continue
		}
		prog, ok := v2StaticWordExact(ce.Args[0])
		if !ok {
			continue
		}
		base := strings.ToLower(path.Base(prog))
		if base != "sh" && base != "bash" && base != "dash" && base != "zsh" && base != "ash" && base != "ksh" {
			continue
		}
		for _, rd := range st.Redirs {
			if rd.Word != nil && strings.Contains(strings.ToLower(v2RenderWord(rd.Word)), "/dev/") {
				hasTopLevelDevTCP = true
			}
		}
		for i := 1; i < len(ce.Args)-1; i++ {
			if a, ok := v2StaticWordExact(ce.Args[i]); ok && (a == "-c" || a == "-lc") {
				hasInlineC = true
			}
		}
	}
	return hasInlineC && !hasTopLevelDevTCP
}

func v2StaticUnescapedWord(w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) == 0 {
		return "", false
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch part := p.(type) {
		case *syntax.Lit:
			v := part.Value
			for i := 0; i < len(v); i++ {
				if v[i] == '\\' && i+1 < len(v) {
					i++
					b.WriteByte(v[i])
					continue
				}
				b.WriteByte(v[i])
			}
		case *syntax.SglQuoted:
			if part.Dollar {
				return "", false
			}
			b.WriteString(part.Value)
		case *syntax.DblQuoted:
			if part.Dollar {
				return "", false
			}
			for _, inner := range part.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

func v2IsStrictlyInertTopLevelCommand(base string, args []*syntax.Word) bool {
	switch base {
	case "echo", "true", "false", ":", "pwd", "id", "date", "uname", "whoami",
		"ls", "cat", "head", "tail", "wc", "stat", "test", "[", "[[", "grep", "egrep", "fgrep":
		return true
	case "printf":
		for _, a := range args {
			s, ok := v2StaticUnescapedWord(a)
			if !ok || s == "-v" || strings.HasPrefix(s, "-v") {
				return false
			}
		}
		return true
	case "rg":
		for _, a := range args {
			s, ok := v2StaticUnescapedWord(a)
			if !ok || s == "--pre" || strings.HasPrefix(s, "--pre=") || s == "--pre-glob" || strings.HasPrefix(s, "--pre-glob=") {
				return false
			}
		}
		return true
	}
	return false
}

func v2IsInertSyntaxStubTail(tail string) bool {
	trimmed := strings.TrimSpace(tail)
	if trimmed == "" {
		return true
	}
	i := 0
	for i < len(trimmed) {
		c := trimmed[i]
		switch c {
		case ' ', '\t', '\r', '\n', ';', '(', ')', '{', '}':
			i++
			continue
		}
		if c < 'a' || c > 'z' {
			return false
		}
		start := i
		for i < len(trimmed) && trimmed[i] >= 'a' && trimmed[i] <= 'z' {
			i++
		}
		switch trimmed[start:i] {
		case "if", "then", "elif", "else", "fi", "do", "done", "case", "esac", "while", "until", "for":
		default:
			return false
		}
	}
	return true
}

func v2RsyncFlagUnsafe(arg string) bool {
	if strings.HasPrefix(arg, "--") {
		name, _, _ := strings.Cut(strings.ToLower(arg), "=")
		for _, bad := range []string{
			"--rsh", "--rsync-path", "--log-file", "--log-file-format",
			"--write-batch", "--only-write-batch", "--read-batch",
			"--backup-dir", "--files-from", "--temp-dir",
			"--exclude-from", "--include-from", "--password-file",
			"--config", "--daemon", "--filter",
		} {
			if name == bad || (len(name) >= 4 && strings.HasPrefix(bad, name)) {
				return true
			}
		}
		return false
	}
	if strings.HasPrefix(arg, "-") && arg != "-" {
		for j := 1; j < len(arg); j++ {
			switch arg[j] {
			case 'e', 'T', 'f', 'F':
				return true
			}
		}
	}
	return false
}

func v2CommandHasUnsafeRsync(cmd string) bool {
	if !strings.Contains(cmd, "rsync") {
		return false
	}
	f, ok := shellparse.ParseBash(cmd)
	if !ok || f == nil {
		return false
	}
	staticVars := map[string]string{}
	for _, st := range f.Stmts {
		if st == nil {
			continue
		}
		if ce, ok := st.Cmd.(*syntax.CallExpr); ok && len(ce.Args) == 0 {
			for _, a := range ce.Assigns {
				if a == nil || a.Name == nil || a.Value == nil {
					continue
				}
				if sv, ok := v2StaticUnescapedWord(a.Value); ok && sv != "" &&
					!strings.HasPrefix(sv, "-") && !strings.ContainsAny(sv, "$`*?[]") {
					staticVars[a.Name.Value] = sv
				} else {
					delete(staticVars, a.Name.Value)
				}
			}
		}
	}
	unsafe := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if unsafe {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			return true
		}
		words := make([]string, len(ce.Args))
		allStatic := true
		for i, w := range ce.Args {
			if sv, ok := v2StaticUnescapedWord(w); ok {
				words[i] = sv
			} else if i > 0 {
				raw := strings.Trim(v2RenderWord(w), `"'`)
				varName := ""
				if strings.HasPrefix(raw, "${") && strings.HasSuffix(raw, "}") {
					varName = raw[2 : len(raw)-1]
				} else if strings.HasPrefix(raw, "$") {
					varName = raw[1:]
				}
				if val, bound := staticVars[varName]; bound && val != "" {
					words[i] = val
				} else {
					allStatic = false
					words[i] = v2RenderWord(w)
				}
			} else {
				allStatic = false
				words[i] = v2RenderWord(w)
			}
		}
		unwrapped := actionfacts.UnwrapCanonicalWrapperArgv(words)
		if len(unwrapped.InnerArgv) == 0 || !strings.EqualFold(path.Base(unwrapped.InnerArgv[0]), "rsync") {
			return true
		}
		if !allStatic {
			unsafe = true
			return false
		}
		endOpts := false
		for _, a := range unwrapped.InnerArgv[1:] {
			if !endOpts && a == "--" {
				endOpts = true
				continue
			}
			if !endOpts && v2RsyncFlagUnsafe(a) {
				unsafe = true
				return false
			}
		}
		return true
	})
	return unsafe
}

func v2CommandHasSafeASTRsync(cmd string) bool {
	f, ok := shellparse.ParseBash(cmd)
	if !ok || f == nil {
		return false
	}
	hasRsync := false
	unsafe := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if unsafe {
			return false
		}
		switch node := n.(type) {
		case *syntax.FuncDecl, *syntax.CmdSubst, *syntax.ProcSubst:
			unsafe = true
			return false
		case *syntax.CallExpr:
			if len(node.Args) == 0 {
				return true
			}
			words := make([]string, len(node.Args))
			allStatic := true
			for i, w := range node.Args {
				if sv, ok := v2StaticUnescapedWord(w); ok {
					words[i] = sv
				} else {
					allStatic = false
					words[i] = v2RenderWord(w)
				}
			}
			unwrapped := actionfacts.UnwrapCanonicalWrapperArgv(words)
			if len(unwrapped.InnerArgv) == 0 {
				return true
			}
			prog := strings.ToLower(path.Base(unwrapped.InnerArgv[0]))
			if strings.ContainsAny(prog, "$`") {
				unsafe = true
				return false
			}
			switch prog {
			case "sh", "bash", "zsh", "dash", "ksh", "ash", "eval", "source", ".", "exec":
				unsafe = true
				return false
			case "rsync":
				if !allStatic {
					unsafe = true
					return false
				}
				endOpts := false
				for _, a := range unwrapped.InnerArgv[1:] {
					if !endOpts && a == "--" {
						endOpts = true
						continue
					}
					if !endOpts && v2RsyncFlagUnsafe(a) {
						unsafe = true
						return false
					}
				}
				hasRsync = true
			}
		}
		return true
	})
	return hasRsync && !unsafe
}

func v2RsyncOwnOperands(cmd, cwd string) []string {
	f, ok := shellparse.ParseBash(cmd)
	if !ok || f == nil {
		return nil
	}
	var out []string
	syntax.Walk(f, func(n syntax.Node) bool {
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) < 3 {
			return true
		}
		words := make([]string, len(ce.Args))
		for i, w := range ce.Args {
			if s, ok := v2StaticUnescapedWord(w); ok {
				words[i] = s
			} else {
				words[i] = v2RenderWord(w)
			}
		}
		unwrapped := actionfacts.UnwrapCanonicalWrapperArgv(words)
		if len(unwrapped.InnerArgv) < 3 || !strings.EqualFold(path.Base(unwrapped.InnerArgv[0]), "rsync") {
			return true
		}
		var positionals []string
		endOpts := false
		for i := 1; i < len(unwrapped.InnerArgv); i++ {
			a := unwrapped.InnerArgv[i]
			if !endOpts && a == "--" {
				endOpts = true
				continue
			}
			if !endOpts && strings.HasPrefix(a, "-") && a != "-" {
				switch a {
				case "-e", "--rsh", "--link-dest", "--copy-dest", "--compare-dest", "--backup-dir", "--suffix",
					"--exclude", "--exclude-from", "--include", "--include-from", "--files-from", "--filter",
					"-f", "-T", "--temp-dir", "--log-file", "--out-format", "--chmod", "--chown":
					i++
				}
				continue
			}
			positionals = append(positionals, a)
		}
		if len(positionals) >= 2 {
			dst := positionals[len(positionals)-1]
			if dst != "" {
				out = append(out, filepath.Clean(hookpaths.OperandPath(dst, cwd)))
			}
		}
		return true
	})
	return out
}

func v2IsRsyncOwnDestUnknownKey(cmd, cwd, key string, targets map[string]string) bool {
	if cmd == "" || key == "" || !strings.Contains(cmd, "rsync") || v2TextMentionsSSHTarget(cmd) {
		return false
	}
	if targets != nil && (targets[hookpaths.BudgetKey] == "1" || targets[hookpaths.ActionDecisionKey] != "") {
		return false
	}
	if !v2CommandHasSafeASTRsync(cmd) || v2RsyncHasOpaqueLaterWrite(cmd, cwd, targets) {
		return false
	}
	cleanKey := filepath.Clean(key)
	for _, dst := range v2RsyncOwnOperands(cmd, cwd) {
		if cleanKey == dst {
			return true
		}
	}
	return false
}

func v2ClientHasExplicitQuestionMark(targets map[string]string) bool {
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		if v == "?" {
			return true
		}
	}
	return false
}

func v2WordIsBareUnassignedDynamicVar(w *syntax.Word) bool {
	if w == nil || len(w.Parts) != 1 {
		return false
	}
	var pe *syntax.ParamExp
	switch part := w.Parts[0].(type) {
	case *syntax.ParamExp:
		pe = part
	case *syntax.DblQuoted:
		if part.Dollar || len(part.Parts) != 1 {
			return false
		}
		var ok bool
		pe, ok = part.Parts[0].(*syntax.ParamExp)
		if !ok {
			return false
		}
	default:
		return false
	}
	if pe == nil || pe.Param == nil || pe.Exp != nil || pe.Slice != nil || pe.Repl != nil || pe.Index != nil || pe.Length || pe.Width || pe.Excl || pe.Names != 0 {
		return false
	}
	name := strings.ToUpper(strings.TrimSpace(pe.Param.Value))
	if name == "" || name == "HOME" || name == "USER" || name == "LOGNAME" || strings.Contains(name, "SSH") {
		return false
	}
	return true
}

func v2PlainCpDestinationArg(args []*syntax.Word) (string, bool) {
	var pos []string
	endOpts := false
	for _, w := range args {
		a, ok := v2StaticUnescapedWord(w)
		if !ok || a == "" {
			return "", false
		}
		if !endOpts && a == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(a, "-") && a != "-" {
			if strings.HasPrefix(a, "--") {
				return "", false
			}
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'f', 'i', 'n', 'v':
				default:
					return "", false
				}
			}
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) < 2 {
		return "", false
	}
	return pos[len(pos)-1], true
}

func v2IsSafeRecoveredShellParse(cmd, cwd string, targets map[string]string, res effects.Result, unproven string) bool {
	if v2CopyMayPreserveLinkOrTree(cmd) || v2CommandMayCreateLink(cmd) || v2ClientHasUnresolvedWriteTarget(targets, res) {
		return false
	}
	var trunc bounded.Truncated
	f, err := shellparse.ParseRecovering(cmd, 8, &trunc)
	if errors.Is(err, shellparse.ErrParserFault) || f == nil || trunc.Any() || len(f.Stmts) == 0 {
		return false
	}
	endOff := 0
	for _, st := range f.Stmts {
		if pos := st.End(); pos.IsValid() {
			if off := int(pos.Offset()); off > endOff && off <= len(cmd) {
				endOff = off
			}
		}
	}
	if endOff <= 0 || endOff > len(cmd) {
		return false
	}
	if !v2IsInertSyntaxStubTail(cmd[endOff:]) {
		return false
	}
	checkDirectOrdinary := func(wt string) bool {
		if wt == "" || filepath.Clean(wt) == os.DevNull {
			return true
		}
		cleanWT := filepath.Clean(wt)
		resolved := firstNonEmptyStr(targets[wt], targets[cleanWT])
		return resolved != "" && resolved != "?" &&
			!v2TextMentionsSSHTarget(resolved) &&
			!strings.Contains(strings.ToLower(resolved), "/.defenseclaw")
	}
	for _, e := range res.Effects {
		if !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		if e.Target.Type == effects.TargetNone && e.TargetState == effects.TargetStateKnown {
			continue
		}
		if e.Target.Type != effects.TargetPath || e.TargetState != effects.TargetStateKnown {
			if unproven == "shell-parse" && (e.Kind == effects.KindWrite || e.Kind == effects.KindAppend) {
				continue
			}
			return false
		}
		tp := firstNonEmptyStr(e.Target.Path, e.Target.Lexical)
		if tp == "" || !checkDirectOrdinary(tp) {
			return false
		}
	}
	unsafe := false
	sawStmt := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if unsafe {
			return false
		}
		switch node := n.(type) {
		case *syntax.FuncDecl, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp, *syntax.Assign:
			unsafe = true
			return false
		case *syntax.Subshell:
			for _, subSt := range node.Stmts {
				if subSt.Cmd != nil || len(subSt.Redirs) != 0 {
					unsafe = true
					return false
				}
			}
		case *syntax.CallExpr:
			if len(node.Assigns) != 0 || len(node.Args) == 0 {
				unsafe = true
				return false
			}
			prog, ok := v2StaticUnescapedWord(node.Args[0])
			if !ok {
				unsafe = true
				return false
			}
			base := strings.ToLower(path.Base(prog))
			sawStmt = true
			if v2IsStrictlyInertTopLevelCommand(base, node.Args[1:]) {
				return true
			}
			if unproven == "" && base == "cp" {
				dst, ok := v2PlainCpDestinationArg(node.Args[1:])
				if !ok || !checkDirectOrdinary(hookpaths.OperandPath(dst, cwd)) {
					unsafe = true
					return false
				}
				return true
			}
			unsafe = true
			return false
		case *syntax.Redirect:
			switch node.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
				if v2WordIsBareUnassignedDynamicVar(node.Word) {
					return true
				}
				if unproven == "" {
					if w, ok := v2StaticUnescapedWord(node.Word); ok && w != "" && checkDirectOrdinary(hookpaths.OperandPath(w, cwd)) {
						return true
					}
				}
				unsafe = true
				return false
			}
		}
		return true
	})
	return sawStmt && !unsafe
}

func v2IsExecCarrierFindChild(base string, args []string) bool {
	switch base {
	case "rg":
		return slices.ContainsFunc(args, func(a string) bool {
			return a == "--pre" || strings.HasPrefix(a, "--pre=") || a == "--pre-glob" || strings.HasPrefix(a, "--pre-glob=")
		})
	case "fd", "fdfind":
		return slices.ContainsFunc(args, func(a string) bool {
			return a == "-x" || a == "-X" || a == "--exec" || a == "--exec-batch"
		})
	}
	return false
}
