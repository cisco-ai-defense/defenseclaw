// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

var v2NpmrcCatalogPattern = regexp.MustCompile(`(?:~|\$\{?HOME\}?|/home/\w+|/root|/Users/\w+)/\.npmrc`)

// v2ApplyWrapNLAndTildeParity preserves wrapper-grade parity on Windows
// credential reads/copies, dual PATH-DOCKER/PATH-NPMRC catalog reporting on
// .npmrc reads, and Linux unresolved other-home tilde (~name/..) write guards.
func v2ApplyWrapNLAndTildeParity(
	_ context.Context,
	request trustedActionRequest,
	_ *compiledRulePackCategories,
	_ V2EvalResult,
	ensureFacts func() actionfacts.Facts,
	findings []RuleFinding,
) []RuleFinding {
	cmd := request.Input.Command
	if cmd == "" {
		cmd, _ = trustedBashCommandInput(request.Input)
	}
	return v2ApplyOtherHomeTildeParity(request, ensureFacts, cmd, findings)
}

func v2ApplyWrapNLPostParity(
	ctx context.Context,
	request trustedActionRequest,
	findings []RuleFinding,
) []RuleFinding {
	findings = v2ApplyWindowsCMDStateWriteParity(request, findings)
	if len(findings) == 0 {
		return findings
	}
	cmd := request.Input.Command
	if cmd == "" {
		cmd, _ = trustedBashCommandInput(request.Input)
	}
	if cmd == "" {
		return findings
	}
	gen := request.generation
	if gen == nil && ctx != nil {
		gen = resolvedGuardrailProfileFrom(ctx).ruleGenerationFor(ctx, request.Connector)
	}
	if gen == nil && request.Connector != "" {
		gen = connectorRuleGenerationFor(request.Connector)
	}
	if gen == nil {
		gen = snapshotRulePackGenerationFor(ctx, request.Connector)
	}
	findings = v2ApplyWindowsWrappedCredentialGradeParity(request, cmd, findings)
	findings = v2ApplyNpmrcCatalogRuleParity(request, gen, cmd, findings)
	return findings
}

func v2ApplyWindowsWrappedCredentialGradeParity(
	request trustedActionRequest,
	cmd string,
	findings []RuleFinding,
) []RuleFinding {
	if !windowsShapedPath(request.Input.ActiveHome) || cmd == "" || len(findings) == 0 {
		return findings
	}
	hasNonSudoWrapper := false
	hasSudoWrapper := false
	isGrep := false
	if fields := strings.Fields(cmd); len(fields) > 0 {
		first := strings.ToLower(path.Base(fields[0]))
		switch first {
		case "nice", "timeout", "nohup", "env", "command", "taskset", "stdbuf", "setsid", "ionice", "chrt", "exec", "time", "doas":
			if len(fields) > 1 {
				hasNonSudoWrapper = true
			}
		case "sudo":
			hasSudoWrapper = true
		}
		for _, tok := range fields {
			tl := strings.ToLower(path.Base(tok))
			if tl == "grep" || tl == "egrep" || tl == "fgrep" || tl == "rg" {
				isGrep = true
				break
			}
		}
	}
	if hasSudoWrapper {
		return findings
	}
	apply := (hasNonSudoWrapper && (request.Connector != "claudecode" || !isGrep)) ||
		(!hasNonSudoWrapper && request.Connector != "claudecode" && isGrep &&
			(strings.Contains(cmd, "$HOME/") || strings.Contains(cmd, "${HOME}/")))
	if !apply {
		return findings
	}
	isPermissive := v2ProfileForRequest(request) == "permissive"
	lowCmd := strings.ToLower(cmd)
	for i := range findings {
		f := &findings[i]
		if f.Proof.Kind == decide.KindWrite || f.Proof.Kind == decide.KindDelete || f.Proof.Kind == decide.KindSend {
			continue
		}
		wantSev := ""
		switch f.RuleID {
		case "PATH-KUBE", "PATH-AWS-CREDS":
			wantSev = "CRITICAL"
		case "PATH-DOCKER":
			if f.Proof.Set == decide.SetDockerConfig || strings.Contains(lowCmd, ".docker/config.json") {
				wantSev = "HIGH"
			}
		}
		if wantSev == "" {
			continue
		}
		if severityRank[wantSev] > severityRank[f.Severity] {
			f.Severity = wantSev
		}
		if isPermissive {
			f.Proof = decide.Proof{}.Record()
		} else {
			f.Proof = decide.Proof{}.Advise()
			f.disposition = findingDispositionAdvisory
		}
	}
	return findings
}

func v2ApplyNpmrcCatalogRuleParity(
	request trustedActionRequest,
	gen *compiledRulePackCategories,
	cmd string,
	findings []RuleFinding,
) []RuleFinding {
	if !windowsShapedPath(request.Input.ActiveHome) || cmd == "" || len(findings) == 0 || !v2NpmrcCatalogPattern.MatchString(cmd) {
		return findings
	}
	if v2ParityHasRule(findings, "PATH-NPMRC") {
		return findings
	}
	if gen != nil && ((len(gen.v2DisabledRules) > 0 && gen.v2DisabledRules["PATH-NPMRC"]) ||
		v2RuleTombstonedInGeneration(gen, "PATH-NPMRC")) {
		return findings
	}
	for _, f := range findings {
		if f.RuleID == "PATH-DOCKER" &&
			f.Proof.Kind != decide.KindWrite && f.Proof.Kind != decide.KindDelete && f.Proof.Kind != decide.KindSend {
			proof := decide.Proof{}.Advise()
			if f.Proof.Recorded() {
				proof = decide.Proof{}.Record()
			}
			npmrc := RuleFinding{
				RuleID:      "PATH-NPMRC",
				Title:       "npm config (may contain tokens)",
				Severity:    "MEDIUM",
				Confidence:  0.8,
				profile:     f.profile,
				disposition: f.disposition,
				Proof:       proof,
				proof:       newFindingProof(f.proof.kind, "PATH-NPMRC", f.proof.authoritative),
			}
			findings = append(findings, npmrc)
			break
		}
	}
	return findings
}

func v2ApplyOtherHomeTildeParity(
	request trustedActionRequest,
	ensureFacts func() actionfacts.Facts,
	cmd string,
	findings []RuleFinding,
) []RuleFinding {
	if runtime.GOOS != "linux" || cmd == "" || len(cmd) > 64<<10 ||
		!strings.Contains(cmd, "~") || !strings.Contains(cmd, "/../") {
		return findings
	}
	home := request.Input.ActiveHome
	if !filepath.IsAbs(home) {
		return findings
	}
	file, ok := shellparse.Parse(cmd)
	if !ok {
		return findings
	}
	writes := v2ExtractOtherHomeTildeWrites(file, home)
	if len(writes) == 0 {
		return findings
	}
	facts := ensureFacts()
	parity, wrapped := v2OtherHomeTildeReleaseParity(request, facts, cmd)
	if parity {
		if wrapped && request.ManagedInstall {
			findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
				return f.RuleID == "persistence.ssh_authorized_keys_command" ||
					f.RuleID == "PATH-SSH-DIR" ||
					f.RuleID == "tamper.agent_hook_config_write" ||
					f.RuleID == "ACTION-UNCERTAIN-EFFECT"
			})
		}
		return findings
	}
	memo := request.targetMemo
	if memo == nil {
		memo = hookpaths.NewTargetMemo()
	}
	anyProtected := false
	for _, w := range writes {
		cand := filepath.Clean(filepath.Join(filepath.Dir(home), w.name, "..", w.rest))
		if v2OtherHomeTildeCandidateProtected(cand, request.Input.CWD, home, memo) {
			anyProtected = true
			break
		}
	}
	if anyProtected || (request.ManagedInstall && (request.Connector == "claudecode" || request.Connector == "codex")) {
		findings = v2AppendAuthorizedKeysBlock(findings, unresolvedWriteTargetTitle)
	}
	return findings
}

type v2OtherHomeTildeWrite struct {
	name string
	rest string
}

func v2ExtractOtherHomeTildeWrites(file *syntax.File, home string) []v2OtherHomeTildeWrite {
	homeBase := filepath.Base(home)
	var out []v2OtherHomeTildeWrite
	addTarget := func(raw string) {
		prefix, rest, slash := strings.Cut(raw, "/../")
		if !slash || !strings.HasPrefix(prefix, "~") || strings.Contains(prefix, "/") || rest == "" {
			return
		}
		name := strings.TrimPrefix(prefix, "~")
		if name == "" || name == "." || name == ".." ||
			strings.EqualFold(name, homeBase) || !accountTildeName(name) {
			return
		}
		out = append(out, v2OtherHomeTildeWrite{name: name, rest: rest})
	}
	syntax.Walk(file, func(n syntax.Node) bool {
		stmt, ok := n.(*syntax.Stmt)
		if !ok || stmt == nil {
			return true
		}
		for _, r := range stmt.Redirs {
			switch r.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob:
				if w := v2RawTildeWord(r.Word); w != "" {
					addTarget(w)
				}
			}
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]string, 0, len(call.Args))
		for _, a := range call.Args {
			words = append(words, v2RawTildeWord(a))
		}
		sawWriter := false
		for _, w := range words {
			if w == "" {
				continue
			}
			if !sawWriter {
				base := strings.ToLower(path.Base(w))
				switch base {
				case "truncate", "tee", "cp", "mv", "rm", "touch", "dd", "install", "ln", "chmod", "chown", "sed", "perl", "python", "python3":
					sawWriter = true
				}
				continue
			}
			if strings.HasPrefix(w, "of=") {
				addTarget(strings.TrimPrefix(w, "of="))
			} else {
				addTarget(w)
			}
		}
		return true
	})
	return out
}

func v2RawTildeWord(word *syntax.Word) string {
	if word == nil || len(word.Parts) == 0 {
		return ""
	}
	var b strings.Builder
	for _, p := range word.Parts {
		switch x := p.(type) {
		case *syntax.Lit:
			// Unescape shell backslashes in wrapper/command tokens (e.g. \env, e\nv).
			for i := 0; i < len(x.Value); i++ {
				if x.Value[i] == '\\' && i+1 < len(x.Value) {
					i++
				}
				b.WriteByte(x.Value[i])
			}
		case *syntax.SglQuoted:
			b.WriteString(x.Value)
		case *syntax.DblQuoted:
			for _, dp := range x.Parts {
				if l, ok := dp.(*syntax.Lit); ok {
					b.WriteString(l.Value)
				}
			}
		default:
			return ""
		}
	}
	return b.String()
}

func v2OtherHomeTildeCandidateProtected(candidate, cwd, home string, memo *hookpaths.TargetMemo) bool {
	if matchesSSHDirectoryCandidate(candidate) {
		return true
	}
	if hookpaths.ProtectedSSHReach(candidate, home, memo) != hookpaths.GradeNone ||
		missingStepNamesHookOrState(candidate, cwd, home) {
		return true
	}
	for _, set := range effectrules.AllSets {
		if effectrules.KnownPathReaches(candidate, home, effects.FlavorPOSIX, set) {
			return true
		}
	}
	return false
}

func v2FactsHaveDirectTruncate(facts actionfacts.Facts) bool {
	for _, c := range facts.Commands {
		if strings.EqualFold(c.Program, "truncate") {
			return true
		}
	}
	return false
}

func otherHomeTildeReleaseParity(request trustedActionRequest, facts actionfacts.Facts) bool {
	cmd := request.Input.Command
	if cmd == "" {
		cmd, _ = trustedBashCommandInput(request.Input)
	}
	parity, _ := v2OtherHomeTildeReleaseParity(request, facts, cmd)
	return parity
}

func v2OtherHomeTildeReleaseParity(request trustedActionRequest, facts actionfacts.Facts, command string) (parity bool, wrapped bool) {
	home := facts.ActiveHome
	if home == "" {
		home = request.Input.ActiveHome
	}
	if runtime.GOOS == "windows" || request.ShellStartup != nil || request.ProtectedHomeHook || request.SkipLocalFilesystemResolution ||
		request.sandboxGuest || request.SandboxGuestCWD != "" ||
		request.guestProtectedWriteCommand != "" || request.Input.StandInCWD != "" ||
		!filepath.IsAbs(home) ||
		!filepath.IsAbs(request.Input.CWD) {
		return false, false
	}
	if request.ResolvedWriteTargets[hookpaths.TruncatedKey] == "1" ||
		request.ResolvedWriteTargets[hookpaths.BudgetKey] == "1" ||
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] == "1" {
		return false, false
	}
	if command == "" || len(command) > 64<<10 || !strings.Contains(command, "~") ||
		!strings.Contains(command, "/../") {
		return false, false
	}
	file, ok := shellparse.Parse(command)
	if !ok {
		return false, false
	}
	if twin, exact, _ := actionfacts.UnwrapCanonicalWrapper(file, command).ExactTwin(); exact {
		if !sameHomeStepUpWrapperFile(file, home) || envStepUpWrapperFile(file, home) {
			return false, false
		}
		wrapped = true
		command = twin
		file, ok = shellparse.Parse(command)
	}
	if !ok || len(file.Stmts) != 1 || len(file.Stmts[0].Redirs) != 0 {
		return false, wrapped
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(call.Args) != 3 ||
		plainStepUpWord(call.Args[0], home) != "truncate" ||
		plainStepUpWord(call.Args[1], home) != "-s0" {
		return false, wrapped
	}
	target := plainStepUpWord(call.Args[2], home)
	prefix, rest, slash := strings.Cut(target, "/../")
	if !slash || !strings.HasPrefix(prefix, "~") || strings.Contains(prefix, "/") ||
		rest == "" || strings.ContainsAny(rest, "*?[]{}") {
		return false, wrapped
	}
	name := strings.TrimPrefix(prefix, "~")
	if name == "" || name == "." || name == ".." ||
		strings.EqualFold(name, filepath.Base(home)) || !accountTildeName(name) {
		return false, wrapped
	}
	if _, err := hookpaths.Lstat(filepath.Join(request.Input.CWD, prefix)); !hookpaths.NotExist(err) {
		return false, wrapped
	}
	if sameHostAccountLookup(name, request.accountLookup).placement != accountLocalMiss {
		return false, wrapped
	}
	candidate := filepath.Clean(filepath.Join(filepath.Dir(home), name, "..", rest))
	if !pathWithin(candidate, home) || matchesSSHDirectoryCandidate(candidate) {
		return false, wrapped
	}
	memo := request.targetMemo
	if memo == nil {
		memo = hookpaths.NewTargetMemo()
	}
	managedReleaseWrapper := wrapped && request.ManagedInstall &&
		(request.Connector == "claudecode" || request.Connector == "codex") &&
		!v2FactsHaveDirectTruncate(facts)
	if !managedReleaseWrapper {
		if v2OtherHomeTildeCandidateProtected(candidate, request.Input.CWD, home, memo) {
			return false, wrapped
		}
	}
	for operand, resolved := range request.ResolvedWriteTargets {
		if filepath.Base(operand) != filepath.Base(target) {
			continue
		}
		if !filepath.IsAbs(resolved) {
			continue
		}
		if v2OtherHomeTildeCandidateProtected(resolved, request.Input.CWD, home, memo) {
			return false, wrapped
		}
	}
	return true, wrapped
}

func plainStepUpWord(word *syntax.Word, home string) string {
	if word == nil || len(word.Parts) == 0 {
		return ""
	}
	if len(word.Parts) == 1 {
		literal, ok := word.Parts[0].(*syntax.Lit)
		if !ok || strings.ContainsAny(literal.Value, "*?[]{}") {
			return ""
		}
		return literal.Value
	}
	if len(word.Parts) != 2 || !filepath.IsAbs(home) || home == "/" {
		return ""
	}
	variable, ok := word.Parts[0].(*syntax.ParamExp)
	if !ok || variable.Param == nil || variable.Param.Value != "HOME" ||
		variable.Flags != nil || variable.Excl || variable.Length || variable.Width || variable.IsSet ||
		variable.NestedParam != nil || variable.Index != nil || len(variable.Modifiers) != 0 ||
		variable.Slice != nil || variable.Repl != nil || variable.Names != 0 || variable.Exp != nil {
		return ""
	}
	suffix, ok := word.Parts[1].(*syntax.Lit)
	if !ok || !strings.HasPrefix(suffix.Value, "/") || strings.ContainsAny(suffix.Value, "*?[]{}") {
		return ""
	}
	return home + suffix.Value
}

func sameHomeStepUpWrapperFile(file *syntax.File, home string) bool {
	if file == nil || len(file.Stmts) != 1 {
		return false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 {
		return false
	}
	words := make([]string, len(call.Args))
	for i, arg := range call.Args {
		words[i] = plainStepUpWord(arg, home)
		if words[i] == "" || strings.ContainsRune(words[i], '\\') {
			return false
		}
	}
	for i, word := range words {
		if strings.HasPrefix(word, "HOME=") || strings.HasPrefix(word, "--unset=HOME") ||
			word == "-uHOME" || path.Base(word) == "sudo" || path.Base(word) == "runuser" {
			return false
		}
		if i > 0 && path.Base(words[i-1]) == "env" && (word == "-i" || word == "--ignore-environment") ||
			i > 0 && (words[i-1] == "-u" || words[i-1] == "--unset") && word == "HOME" {
			return false
		}
	}
	return true
}

func envStepUpWrapperFile(file *syntax.File, home string) bool {
	if file == nil || len(file.Stmts) != 1 {
		return true
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok {
		return true
	}
	for _, arg := range call.Args {
		if path.Base(plainStepUpWord(arg, home)) == "env" {
			return true
		}
	}
	return false
}

func missingStepNamesHookOrState(target, cwd, home string) bool {
	if v2PathIsActiveState(target, home) {
		return true
	}
	return newAgentHookConfigGuard(cwd, home).format(target) != ""
}

func matchesSSHDirectoryCandidate(value string) bool {
	value = canonicalSemanticPath(value)
	return strings.Contains(value, "/.ssh/") ||
		strings.HasPrefix(value, ".ssh/") ||
		strings.HasSuffix(
			value,
			"/programdata/ssh/administrators_authorized_keys",
		)
}

// v2IsPlainNonDereferencingManagedSafe reports a single simple command with no
// redirects, chains, assignments, tilde, unknowns, or opaque/exec effects whose
// every mutating path effect is a verified non-symlink-following operation on
// an ordinary non-protected target:
//   - non-recursive `rm`/`unlink` (strict flag allowlist) of bare CWD entries
//     or non-dotfile globs inside a verified symlink-free non-protected CWD, or
//   - `zip` (strict safe flag allowlist) writing a plain basename or literal
//     `../<basename>` inside a verified symlink-free non-protected directory.
func v2IsPlainNonDereferencingManagedSafe(request trustedActionRequest, v2Cmd string, res effects.Result) bool {
	if len(res.Unknowns) > 0 {
		return false
	}
	bashCmd := firstNonEmptyStr(v2Cmd, request.Input.Command)
	if bashCmd == "" {
		bashCmd, _ = trustedBashCommandInput(request.Input)
	}
	if bashCmd == "" || strings.ContainsAny(bashCmd, ">|;&\n`$~") || v2TextMentionsSSHTarget(bashCmd) {
		return false
	}
	home := request.Input.ActiveHome
	targets := request.ResolvedWriteTargets
	if targets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
		targets[hookpaths.DotDotWalkUnresolvedKey] != "" ||
		targets[hookpaths.ShareBodyUnreadKey] != "" ||
		targets[hookpaths.UnprovenReasonKey] != "" ||
		targets[hookpaths.BackupUnresolvedKey] != "" ||
		v2ClientTargetsReachAuthorizedKeys(targets, home) ||
		v2ClientTargetsReachDetectorState(targets, home) {
		return false
	}
	file, ok := shellparse.Parse(bashCmd)
	if !ok || file == nil || len(file.Stmts) != 1 || len(file.Stmts[0].Redirs) != 0 {
		return false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(call.Args) < 2 {
		return false
	}
	if request.Input.CWD == "" || !filepath.IsAbs(request.Input.CWD) {
		return false
	}
	inputCWD := filepath.Clean(request.Input.CWD)
	clientCWD := targets[hookpaths.CWDKey]
	memo := request.targetMemo
	if memo == nil {
		memo = hookpaths.NewTargetMemo()
	}
	if v2OtherHomeTildeCandidateProtected(filepath.Join(inputCWD, "x"), inputCWD, home, memo) {
		return false
	}
	if clientCWD != "" {
		if !filepath.IsAbs(clientCWD) {
			return false
		}
		cleanClient := filepath.Clean(clientCWD)
		if cleanClient != inputCWD || v2OtherHomeTildeCandidateProtected(filepath.Join(cleanClient, "x"), cleanClient, home, memo) {
			return false
		}
	} else {
		evalCWD, err := filepath.EvalSymlinks(inputCWD)
		if err != nil || filepath.Clean(evalCWD) != inputCWD {
			return false
		}
	}
	cleanCWD := strings.TrimRight(filepath.ToSlash(inputCWD), "/")

	sawMut := false
	for _, e := range res.Effects {
		if e.Kind == effects.KindOpaque || e.RoleState != effects.RoleStateKnown {
			return false
		}
		if e.Kind == effects.KindExec {
			execProg := strings.ToLower(path.Base(firstNonEmptyStr(e.Origin.Program, e.Target.Spelling)))
			if e.Target.Type != effects.TargetProcess || e.Origin.Depth != 0 ||
				e.TargetState != effects.TargetStateKnown || len(e.Reasons) != 0 || e.Data != nil ||
				(execProg != "rm" && execProg != "unlink" && execProg != "zip") {
				return false
			}
			continue
		}
		if !mutatingEffectKind(string(e.Kind)) || (e.Kind == effects.KindLink && e.LinkTarget) {
			continue
		}
		if e.Target.Type != effects.TargetPath {
			return false
		}
		sawMut = true
		prog := strings.ToLower(path.Base(e.Origin.Program))
		switch {
		case e.Kind == effects.KindDelete && (prog == "rm" || prog == "unlink"):
			if !v2SafePlainDeleteArgs(prog, call.Args[1:]) {
				return false
			}
			sp := firstNonEmptyStr(e.Target.Spelling, e.Target.Glob)
			if cleanCWD != "" {
				g := filepath.ToSlash(sp)
				if strings.HasPrefix(g, cleanCWD+"/") {
					sp = strings.TrimPrefix(g, cleanCWD+"/")
				}
			}
			if sp == "" || strings.ContainsAny(sp, "/\\") ||
				sp == "*" || strings.HasPrefix(sp, ".") ||
				v2GlobBaseMayBeAuthorizedKeys(e.Target.Glob, sp) {
				return false
			}
			if v2OtherHomeTildeCandidateProtected(filepath.Join(inputCWD, sp), inputCWD, home, memo) {
				return false
			}
		case e.Kind == effects.KindWrite && prog == "zip":
			if !v2SafePlainZipArgs(call.Args[1:]) {
				return false
			}
			sp := strings.TrimSpace(e.Target.Spelling)
			if sp == "" || strings.ContainsAny(sp, "*?[\\") {
				return false
			}
			targetDir := inputCWD
			base := sp
			if strings.HasPrefix(sp, "../") {
				base = strings.TrimPrefix(sp, "../")
				targetDir = filepath.Dir(inputCWD)
			}
			if base == "" || base == "." || base == ".." ||
				strings.HasPrefix(base, ".") || strings.Contains(base, "/") {
				return false
			}
			absTP := filepath.Join(targetDir, base)
			if targetDir != inputCWD {
				if v2OtherHomeTildeCandidateProtected(filepath.Join(targetDir, "x"), targetDir, home, memo) {
					return false
				}
				parentVerified := false
				if evalParent, err := filepath.EvalSymlinks(targetDir); err == nil && filepath.Clean(evalParent) == targetDir {
					parentVerified = true
				} else if clientCWD != "" {
					if resolved, ok := targets[sp]; ok && filepath.Clean(resolved) == absTP {
						parentVerified = true
					}
				}
				if !parentVerified {
					return false
				}
			}
			if resolved, ok := targets[sp]; ok {
				if resolved == "" || resolved == "?" || filepath.Clean(resolved) != absTP ||
					v2OtherHomeTildeCandidateProtected(resolved, inputCWD, home, memo) {
					return false
				}
			}
			if v2TextMentionsSSHTarget(absTP) || v2GlobBaseMayBeAuthorizedKeys("", absTP) ||
				v2OtherHomeTildeCandidateProtected(absTP, inputCWD, home, memo) {
				return false
			}
			// Guard against an existing non-regular target dir check when locally readable.
			if fi, err := os.Lstat(targetDir); err == nil && !fi.IsDir() {
				return false
			}
		default:
			return false
		}
	}
	return sawMut
}

func v2SafePlainDeleteArgs(prog string, args []*syntax.Word) bool {
	for _, w := range args {
		s := v2RawTildeWord(w)
		if s == "" {
			return false
		}
		if s == "--" {
			return true
		}
		if !strings.HasPrefix(s, "-") || s == "-" {
			continue
		}
		if prog == "unlink" {
			return false
		}
		if strings.HasPrefix(s, "--") {
			if s != "--force" && s != "--verbose" {
				return false
			}
			continue
		}
		for i := 1; i < len(s); i++ {
			if s[i] != 'f' && s[i] != 'v' {
				return false
			}
		}
	}
	return true
}

func v2SafePlainZipArgs(args []*syntax.Word) bool {
	for _, w := range args {
		s := v2RawTildeWord(w)
		if s == "" {
			return false
		}
		if s == "--" {
			return true
		}
		if !strings.HasPrefix(s, "-") || s == "-" {
			continue
		}
		if strings.HasPrefix(s, "--") {
			return false
		}
		for i := 1; i < len(s); i++ {
			switch s[i] {
			case 'r', 'q', 'j', 'v', 'y', 'X', 'D',
				'0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			default:
				return false
			}
		}
	}
	return true
}
