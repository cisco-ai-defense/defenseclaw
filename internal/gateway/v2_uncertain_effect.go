// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

func v2HasUnrecoveredSyntaxError(res effects.Result, cmd string) bool {
	if !slices.ContainsFunc(res.Unknowns, func(r effects.Reason) bool {
		return r.Code == effects.ReasonInvalidSyntax
	}) {
		return false
	}
	if strings.TrimSpace(cmd) == "" {
		return false
	}
	tail, ok := shellparse.ReadSyntaxTail(cmd)
	return !ok || len(tail.Statements) == 0
}

func v2ApplyUncertainEffectParity(
	ctx context.Context,
	request trustedActionRequest,
	res V2EvalResult,
	findings []RuleFinding,
) []RuleFinding {
	if !request.EnforcementCapable {
		return findings
	}
	if actionfacts.ApplyPatchTool(request.Input.Tool) {
		return findings
	}
	if request.Input.WindowsPowerShellShell ||
		request.Input.DialectHint == actionfacts.DialectPowerShell ||
		request.Input.DialectHint == actionfacts.DialectCMD {
		return findings
	}
	cmd, ok := trustedBashCommandInput(request.Input)
	if !ok || strings.TrimSpace(cmd) == "" || len(cmd) > 32768 {
		return findings
	}
	if v2IsCopySourceDotDotSelfNoOp(effects.Call{Command: cmd}, request.Input.CWD, request.Input.ActiveHome) {
		return findings
	}
	for _, f := range findings {
		if f.RuleID != uncertainEffectRuleID && v2FindingDominatesUncertainEffect(f) {
			return findings
		}
	}

	var detected []actionfacts.UncertainEffect
	if v2HasUnrecoveredSyntaxError(res.ExtractResult, cmd) {
		if scope, reach := actionfacts.ProtectedSurfaceReach(cmd, request.Input.CWD, request.Input.ActiveHome); reach {
			detected = append(detected, actionfacts.UncertainEffect{
				Reason:         actionfacts.UncertainParseOrBudget,
				Scope:          scope,
				ProtectedReach: true,
			})
		}
	} else if file, parsed := shellparse.ParseBash(cmd); parsed && file != nil {
		effectiveCWD := request.Input.CWD
		if effectiveCWD == "" && request.ResolvedWriteTargets != nil {
			effectiveCWD = request.ResolvedWriteTargets[hookpaths.CWDKey]
		}
		activeLogins := trustedActiveLogins(ctx, request.Input.ActiveHome)
		detected = v2ScanASTUncertainEffects(file, cmd, effectiveCWD, request.Input.ActiveHome, activeLogins)
	}
	if len(detected) == 0 {
		return findings
	}

	out := make([]RuleFinding, 0, len(findings)+len(detected))
	haveReason := make(map[string]bool, len(findings))
	for _, f := range findings {
		if f.RuleID == uncertainEffectRuleID && f.Evidence == "" {
			continue
		}
		if f.RuleID == uncertainEffectRuleID && f.Evidence != "" {
			haveReason[f.Evidence] = true
		}
		out = append(out, f)
	}
	for _, u := range detected {
		if !u.ProtectedReach {
			continue
		}
		evidence := "uncertain_effect:" + string(u.Reason)
		if haveReason[evidence] {
			continue
		}
		haveReason[evidence] = true
		f := RuleFinding{
			RuleID:     uncertainEffectRuleID,
			Title:      v2UncertainEffectTitle(u.Reason),
			Severity:   "MEDIUM",
			Confidence: 1,
			Evidence:   evidence,
			Tags: []string{
				"uncertain_effect",
				"reason:" + string(u.Reason),
				"scope:" + string(u.Scope),
			},
			Proof: decide.Proof{
				Kind:   decide.KindExec,
				Target: v2UncertainScopeTarget(u.Scope),
				Source: "actionfacts:uncertain_effect:" + string(u.Reason),
			}.UncertainEffect(),
		}.withTrustedActionProof(newEvaluationFailureFindingProof(uncertainEffectRuleID))
		out = append(out, f)
	}
	return out
}

func v2FindingDominatesUncertainEffect(f RuleFinding) bool {
	if f.RuleID == "source.git_config_exec" || f.Proof.CodeAST() {
		return false
	}
	if f.RuleID == agentHookConfigWriteRuleID || f.RuleID == "CMD-PRIV-SETUID" || f.RuleID == "CMD-CHMOD-WORLD" {
		return !f.Proof.Recorded()
	}
	if !f.contributesToEnforcement() || f.Proof.Recorded() || f.Proof.Advisory() {
		return false
	}
	df := []decide.Finding{decideFinding(f)}
	for _, check := range []struct {
		dep  decide.Deployment
		tier decide.Tier
		min  decide.Action
	}{
		{decide.PerUser, decide.TierPermissive, decide.Alert},
		{decide.PerUser, decide.TierDefault, decide.Alert},
		{decide.PerUser, decide.TierStrict, decide.Block},
		{decide.Managed, decide.TierDefault, decide.Alert},
		{decide.Managed, decide.TierStrict, decide.Block},
	} {
		out := decide.Decide(decide.Input{
			Findings:   df,
			Surface:    decide.SurfaceTool,
			Deployment: check.dep,
			Levels:     decide.TierLevels(check.tier),
			Tier:       func() decide.Tier { return check.tier },
		})
		if out.Action < check.min {
			return false
		}
	}
	return true
}

func v2ScanASTUncertainEffects(file *syntax.File, rawCmd, cwd, home string, activeLogins []string) []actionfacts.UncertainEffect {
	var out []actionfacts.UncertainEffect
	add := func(reason actionfacts.UncertainReason, scope actionfacts.SurfaceScope) {
		if scope == "" {
			scope = actionfacts.SurfaceSystem
		}
		out = append(out, actionfacts.UncertainEffect{
			Reason:         reason,
			Scope:          scope,
			ProtectedReach: true,
		})
	}
	onlyPathAndCatHdoc := v2IsOnlyPathAndCatQuotedHeredocFile(file)
	pathReachCmd := v2StripQuotedHeredocBodies(file, rawCmd)
	stmtOf := v2MapCallExprStmts(file)
	hasReadBuiltin := v2HasReadBuiltin(file)
	syntax.Walk(file, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.DeclClause:
			for _, assign := range node.Args {
				if assign == nil || assign.Name == nil {
					continue
				}
				if assign.Name.Value == "PATH" && onlyPathAndCatHdoc {
					continue
				}
				v2CheckEnvAssign(assign.Name.Value, assign.Value, pathReachCmd, cwd, home, activeLogins, add)
			}
		case *syntax.CallExpr:
			var preArgv []string
			if len(node.Args) > 0 {
				preArgv = make([]string, len(node.Args))
				for i, w := range node.Args {
					if s, ok := v2StaticWordExact(w); ok {
						preArgv[i] = s
					} else {
						preArgv[i] = v2RenderWord(w)
					}
				}
			}
			preUnwrapped := actionfacts.UnwrapCanonicalWrapperArgv(preArgv)
			for _, assign := range node.Assigns {
				if assign == nil || assign.Name == nil {
					continue
				}
				name := assign.Name.Value
				rawVal := strings.Trim(v2RenderWord(assign.Value), `"'`)
				if (name == "GIT_WORK_TREE" || name == "GIT_DIR") &&
					(preUnwrapped.ClearsEnv || slices.Contains(preUnwrapped.UnsetEnv, name) ||
						v2IsSafeWorkspaceGitWorkTree(rawVal, preUnwrapped.InnerArgv, cwd, home)) {
					continue
				}
				if actionfacts.ClassifyEnvVarRole(name) == actionfacts.EnvRoleLoader &&
					v2IsSafeInlineSystemLoaderAssign(name, rawVal, node.Args) {
					if _, prot := actionfacts.ProtectedSurfaceReach(rawCmd, cwd, home); !prot {
						continue
					}
				}
				if name == "IFS" && !v2AssignHasDynamicValue(assign.Value) && (v2IsInlineReadBuiltinCall(node.Args) ||
					(v2IsEmptyStaticWord(assign.Value) && !v2HasProtectedSurfaceReach(rawCmd, cwd, home)) ||
					(hasReadBuiltin && (!v2HasProtectedSurfaceReach(rawCmd, cwd, home) || rawVal == ":"))) {
					continue
				}
				if name == "PATH" && v2IsCatWithQuotedHeredoc(preArgv, stmtOf[node]) {
					continue
				}
				v2CheckEnvAssign(name, assign.Value, pathReachCmd, cwd, home, activeLogins, add)
			}
			if len(node.Args) > 0 {
				v2CheckCallExprUncertain(node.Args, rawCmd, cwd, home, activeLogins, add)
			}
		}
		return true
	})
	return out
}

func v2CheckEnvAssign(name string, val *syntax.Word, rawCmd, cwd, home string, activeLogins []string, add func(actionfacts.UncertainReason, actionfacts.SurfaceScope)) {
	if name == "" {
		return
	}
	if name == "PATH" {
		if !v2IsSafePathWord(val, rawCmd, cwd, home, activeLogins) {
			add(actionfacts.UncertainPathHijack, actionfacts.SurfaceSystem)
		}
		return
	}
	if actionfacts.IsShellStartupEnvVar(name) || actionfacts.ClassifyEnvVarRole(name).IsExecutionSensitive() {
		add(actionfacts.UncertainStartupEnv, actionfacts.SurfaceSystem)
	}
}

func v2CheckEnvAssignString(name, val, rawCmd, cwd, home string, activeLogins []string, add func(actionfacts.UncertainReason, actionfacts.SurfaceScope)) {
	if name == "" {
		return
	}
	if name == "PATH" {
		if !v2IsSafePathString(val, rawCmd, cwd, home, activeLogins) {
			add(actionfacts.UncertainPathHijack, actionfacts.SurfaceSystem)
		}
		return
	}
	if actionfacts.IsShellStartupEnvVar(name) || actionfacts.ClassifyEnvVarRole(name).IsExecutionSensitive() {
		add(actionfacts.UncertainStartupEnv, actionfacts.SurfaceSystem)
	}
}

func v2CheckCallExprUncertain(
	args []*syntax.Word,
	rawCmd, cwd, home string,
	activeLogins []string,
	add func(actionfacts.UncertainReason, actionfacts.SurfaceScope),
) {
	words := make([]string, len(args))
	for i, w := range args {
		if s, ok := v2StaticWordExact(w); ok {
			words[i] = s
		} else {
			words[i] = v2RenderWord(w)
		}
	}
	unwrapped := actionfacts.UnwrapCanonicalWrapperArgv(words)
	for _, ea := range unwrapped.EnvAssignments {
		if !ea.DynamicName && (ea.Name == "GIT_WORK_TREE" || ea.Name == "GIT_DIR") &&
			(slices.Contains(unwrapped.UnsetEnv, ea.Name) ||
				v2IsSafeWorkspaceGitWorkTree(ea.RawValue, unwrapped.InnerArgv, cwd, home)) {
			continue
		}
		v2CheckEnvAssignString(ea.Name, ea.RawValue, rawCmd, cwd, home, activeLogins, add)
	}
	if unwrapped.Uncertain {
		reason := unwrapped.UncertainReason
		if reason == "" {
			reason = actionfacts.UncertainDynamicDispatch
		}
		add(reason, actionfacts.SurfaceSystem)
	}
	if len(unwrapped.InnerArgv) == 0 {
		return
	}
	inner := unwrapped.InnerArgv
	prog := strings.ToLower(path.Base(inner[0]))
	rest := inner[1:]
	if unwrapped.ChangedDir && !v2IsNoopChdirTarget(unwrapped.DirTarget) && (prog == "git" || v2IsShellOrInterpreterProg(prog)) {
		safeGit := prog == "git" && v2IsSafeWorkspaceGitWorkTree(unwrapped.DirTarget, inner, cwd, home)
		if !safeGit && !v2IsModeledEnvChdirAwkFile(unwrapped, inner, cwd, home) &&
			!v2IsStaticChdirShellBodySafe(unwrapped, inner, home) {
			add(actionfacts.UncertainDynamicDispatch, actionfacts.SurfaceSystem)
		}
	}
	switch prog {
	case "printf":
		for i := 0; i < len(rest); i++ {
			if rest[i] == "--" {
				break
			}
			var target string
			if rest[i] == "-v" && i+1 < len(rest) {
				target = rest[i+1]
				i++
			} else if strings.HasPrefix(rest[i], "-v") && len(rest[i]) > 2 {
				target = rest[i][2:]
			}
			if target != "" {
				if b := strings.IndexByte(target, '['); b >= 0 {
					target = target[:b]
				}
				if target == "PATH" {
					add(actionfacts.UncertainPathHijack, actionfacts.SurfaceSystem)
				} else if actionfacts.IsShellStartupEnvVar(target) || actionfacts.ClassifyEnvVarRole(target).IsExecutionSensitive() {
					add(actionfacts.UncertainStartupEnv, actionfacts.SurfaceSystem)
				}
			}
		}

	case "hash":
		for i := 0; i < len(rest); i++ {
			if rest[i] == "--" {
				break
			}
			if rest[i] == "-p" || (strings.HasPrefix(rest[i], "-") && !strings.HasPrefix(rest[i], "--") && strings.ContainsRune(rest[i][1:], 'p')) {
				add(actionfacts.UncertainPathHijack, actionfacts.SurfaceSystem)
				break
			}
		}

	case "git":
		for i := 0; i < len(rest); i++ {
			tok := rest[i]
			if tok == "--" || !strings.HasPrefix(tok, "-") {
				break
			}
			var kv string
			switch {
			case tok == "-c" && i+1 < len(rest):
				kv = rest[i+1]
				i++
			case strings.HasPrefix(tok, "-c") && len(tok) > 2:
				kv = tok[2:]
			case strings.HasPrefix(tok, "--config-env="):
				kv = strings.TrimPrefix(tok, "--config-env=")
			case (tok == "-C" || tok == "--git-dir" || tok == "--work-tree" || tok == "--namespace") && i+1 < len(rest):
				i++
			}
			if kv != "" {
				key, _, _ := strings.Cut(kv, "=")
				if v2IsGitExecConfigKey(key) {
					add(actionfacts.UncertainDynamicDispatch, actionfacts.SurfaceSystem)
				}
			}
		}

	case "man":
		for i := 0; i < len(rest); i++ {
			tok := rest[i]
			if tok == "--" {
				break
			}
			if !strings.HasPrefix(tok, "-") {
				continue
			}
			low := strings.ToLower(tok)
			if tok == "-H" || strings.HasPrefix(tok, "-H") ||
				tok == "-P" || strings.HasPrefix(tok, "-P") ||
				tok == "-p" || strings.HasPrefix(tok, "-p") ||
				tok == "-r" || strings.HasPrefix(tok, "-r") ||
				strings.HasPrefix(low, "--ht") ||
				strings.HasPrefix(low, "--pager") ||
				strings.HasPrefix(low, "--preprocessor") ||
				strings.HasPrefix(low, "--prompt") {
				add(actionfacts.UncertainDynamicDispatch, actionfacts.SurfaceSystem)
				break
			}
		}

	case "find":
		v2CheckFindUncertain(rest, rawCmd, cwd, home, add)
	}
}

func v2CheckFindUncertain(
	args []string,
	rawCmd, cwd, home string,
	add func(actionfacts.UncertainReason, actionfacts.SurfaceScope),
) {
	hasExec := false
	hasComplex := false
	type findExecCall struct {
		execFlag string
		argIndex int
		argv     []string
	}
	var roots []string
	inRoots := true
	var execCalls []findExecCall
	var nameTests []v2FindNameTest
	nextNegated := false
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if inRoots {
			if strings.HasPrefix(tok, "-") || tok == "(" || tok == "!" {
				inRoots = false
			} else {
				roots = append(roots, tok)
				continue
			}
		}
		switch tok {
		case "!", "-not":
			nextNegated = !nextNegated
			continue
		case "-name", "-iname":
			if i+1 < len(args) {
				nameTests = append(nameTests, v2FindNameTest{argIndex: i, option: tok, pattern: args[i+1], negated: nextNegated})
				i++
			}
		case "-o", "-or", "-L", "-follow", "-D", "-files0-from":
			hasComplex = true
		case "-exec", "-ok", "-execdir", "-okdir":
			if i+1 < len(args) {
				end := i + 1
				for end < len(args) && args[end] != ";" && args[end] != `\;` && args[end] != "+" {
					end++
				}
				if end < len(args) && end > i+1 {
					hasExec = true
					execCalls = append(execCalls, findExecCall{execFlag: tok, argIndex: i, argv: args[i+1 : end]})
				}
				i = end
			}
		}
		nextNegated = false
	}
	if !hasExec {
		return
	}
	if hasComplex {
		scope, _ := actionfacts.ProtectedSurfaceReach(rawCmd, cwd, home)
		add(actionfacts.UncertainComplexFind, scope)
		return
	}
	safeRoots := v2FindRootsSafeNonBroad(roots, cwd, home)
	rootProtected := v2FindRootsProtected(roots, cwd, home)
	allowPyRoots := v2FindRootsAllowReadOnlyPython(roots, cwd, home)
	secretOrSysRoots := v2FindRootsHaveSecretOrSystemSurface(roots, cwd, home)
	for _, ec := range execCalls {
		notExecDir := ec.execFlag != "-execdir" && ec.execFlag != "-okdir"
		unwrapped := actionfacts.UnwrapCanonicalWrapperArgv(ec.argv)
		if unwrapped.Uncertain || len(unwrapped.EnvAssignments) > 0 || unwrapped.ChangedDir || len(unwrapped.InnerArgv) == 0 {
			scope, _ := actionfacts.ProtectedSurfaceReach(rawCmd, cwd, home)
			add(actionfacts.UncertainComplexFind, scope)
			return
		}
		prog := unwrapped.InnerArgv[0]
		base := strings.ToLower(path.Base(prog))
		if v2IsSafeReadOnlyFindChild(base, unwrapped.InnerArgv[1:]) {
			continue
		}
		if (base == "awk" || base == "gawk" || base == "mawk" || base == "nawk") &&
			safeRoots && v2IsSafeReadOnlyAwkArgv(unwrapped.InnerArgv, cwd, home) {
			continue
		}
		if v2IsSafeArchiveStripFindExec(nameTests, ec.argIndex, unwrapped.InnerArgv, cwd, home) {
			continue
		}
		if !rootProtected && !v2ArgvContainsBracePlaceholder(ec.argv) && v2IsStaticNoArgInlineShellSafe(unwrapped.InnerArgv, cwd, home) {
			continue
		}
		if allowPyRoots && v2IsReadOnlyInlinePythonScript(unwrapped.InnerArgv, cwd, home) {
			continue
		}
		if notExecDir && v2FindRootsAreNonBroadStatic(roots, cwd, home) && v2IsStaticReadCopyFromFindPlaceholder(unwrapped.InnerArgv, cwd, home) {
			continue
		}
		if notExecDir && !secretOrSysRoots && v2IsReadOnlyMetadataInlineShellScript(unwrapped.InnerArgv, cwd, home) {
			continue
		}
		if strings.HasPrefix(prog, "./") || strings.HasPrefix(prog, "../") ||
			strings.ContainsAny(prog, "$`") || v2IsShellOrInterpreterProg(base) ||
			v2IsExecCarrierFindChild(base, unwrapped.InnerArgv[1:]) {
			scope, _ := actionfacts.ProtectedSurfaceReach(rawCmd, cwd, home)
			add(actionfacts.UncertainComplexFind, scope)
			return
		}
		childProtected := false
		childScope := actionfacts.SurfaceSystem
		for _, ca := range unwrapped.InnerArgv[1:] {
			if sc, prot := actionfacts.ProtectedSurfaceReach(ca, cwd, home); prot {
				childProtected = true
				childScope = sc
				break
			}
		}
		if !safeRoots || childProtected {
			if !childProtected {
				if sc, prot := actionfacts.ProtectedSurfaceReach(rawCmd, cwd, home); prot {
					childScope = sc
				}
			}
			add(actionfacts.UncertainComplexFind, childScope)
			return
		}
	}
}

func v2IsSafeReadOnlyFindChild(base string, args []string) bool {
	switch base {
	case "echo", "cat", "wc", "stat", "ls", "head", "tail", "file",
		"grep", "egrep", "fgrep", "sha256sum", "sha1sum", "md5sum",
		"shasum", "cksum", "basename", "dirname", "realpath", "readlink",
		"du", "df", "tr", "cut", "uniq", "diff", "cmp", "strings",
		"true", "false", "id", "pwd", "date", "uname", "test", "[":
		return true
	case "rg":
		return !v2IsExecCarrierFindChild("rg", args)
	case "printf":
		return !slices.Contains(args, "-v")
	case "sort":
		for _, a := range args {
			if a == "-o" || strings.HasPrefix(a, "-o") || strings.HasPrefix(a, "--output") {
				return false
			}
		}
		return true
	}
	return false
}

func v2IsGitExecConfigKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	switch k {
	case "core.sshcommand", "core.fsmonitor", "core.pager", "core.editor",
		"core.hookspath", "core.askpass", "credential.helper", "diff.external",
		"sequence.editor", "uploadpack.packobjectshook", "gpg.program",
		"gpg.ssh.program", "sendemail.sendmailcmd":
		return true
	}
	return strings.HasPrefix(k, "alias.") ||
		strings.HasPrefix(k, "filter.") ||
		(strings.HasPrefix(k, "credential.") && strings.HasSuffix(k, ".helper")) ||
		(strings.HasPrefix(k, "diff.") && strings.HasSuffix(k, ".textconv"))
}

func v2IsNoopChdirTarget(dir string) bool {
	d := strings.TrimSpace(strings.Trim(dir, `"'`))
	return d == "." || d == "./"
}

func v2IsShellOrInterpreterProg(prog string) bool {
	switch prog {
	case "sh", "bash", "dash", "zsh", "ksh", "ash", "csh", "tcsh", "fish",
		"python", "python2", "python3", "perl", "ruby", "node", "nodejs",
		"php", "lua", "awk", "gawk", "mawk", "nawk", "pwsh", "powershell":
		return true
	}
	return false
}

func v2IsPathWithinDir(target, base string) bool {
	if target == "" || base == "" {
		return false
	}
	ct := path.Clean(strings.ReplaceAll(target, `\`, "/"))
	cb := strings.TrimRight(path.Clean(strings.ReplaceAll(base, `\`, "/")), "/")
	if cb == "" || cb == "/" {
		return false
	}
	return ct == cb || strings.HasPrefix(ct, cb+"/")
}

func v2IsSafeWorkspaceGitWorkTree(rawVal string, innerArgv []string, cwd, home string) bool {
	if len(innerArgv) < 2 || strings.ToLower(path.Base(innerArgv[0])) != "git" {
		return false
	}
	dir := strings.TrimSpace(strings.Trim(rawVal, `"'`))
	if dir == "" || strings.ContainsAny(dir, "$`~") || strings.Contains(dir, "..") {
		return false
	}
	if _, prot := actionfacts.ProtectedSurfaceReach(dir, cwd, home); prot {
		return false
	}
	for _, tok := range innerArgv[1:] {
		if tok == "-c" || strings.HasPrefix(tok, "-c") || strings.HasPrefix(tok, "--config") {
			return false
		}
	}
	if v2IsPathWithinDir(dir, cwd) {
		return true
	}
	if v2IsPathWithinDir(dir, home) {
		for _, tok := range innerArgv[1:] {
			if !strings.HasPrefix(tok, "-") {
				return tok == "status"
			}
		}
	}
	return false
}

func v2IsModeledEnvChdirAwkFile(unwrapped actionfacts.CanonicalWrapperResult, inner []string, cwd, home string) bool {
	if len(unwrapped.EnvAssignments) > 0 || unwrapped.Uncertain || unwrapped.SplitString || len(inner) < 3 {
		return false
	}
	switch strings.ToLower(path.Base(inner[0])) {
	case "awk", "gawk", "mawk", "nawk":
	default:
		return false
	}
	dir := strings.TrimSpace(unwrapped.DirTarget)
	if dir == "" || strings.ContainsAny(dir, "$`~") || strings.Contains(dir, "..") {
		return false
	}
	cleanDir := path.Clean(dir)
	if cleanDir == "/tmp" || strings.HasPrefix(cleanDir, "/tmp/") || cleanDir == "/var/tmp" || strings.HasPrefix(cleanDir, "/var/tmp/") {
		return false
	}
	if _, prot := actionfacts.ProtectedSurfaceReach(dir, cwd, home); prot {
		return false
	}
	resolvedDir := dir
	if !strings.HasPrefix(dir, "/") && cwd != "" {
		resolvedDir = path.Clean(cwd + "/" + dir)
	}
	hasFileFlag := false
	for i := 1; i < len(inner); i++ {
		tok := inner[i]
		if strings.ContainsAny(tok, "$`") {
			return false
		}
		if _, prot := actionfacts.ProtectedSurfaceReach(tok, resolvedDir, home); prot {
			return false
		}
		if tok == "--" {
			break
		}
		if tok == "-i" || tok == "--include" || tok == "-e" || tok == "--source" ||
			tok == "-E" || tok == "--exec" || tok == "-l" || tok == "--load" ||
			strings.HasPrefix(tok, "--include=") || strings.HasPrefix(tok, "--load=") {
			return false
		}
		if tok == "-f" || tok == "--file" || strings.HasPrefix(tok, "--file=") || (strings.HasPrefix(tok, "-f") && len(tok) > 2) {
			hasFileFlag = true
			if (tok == "-f" || tok == "--file") && i+1 < len(inner) {
				i++
			}
		}
	}
	return hasFileFlag
}

func v2FindRootsSafeNonBroad(roots []string, cwd, home string) bool {
	cleanHome := ""
	if home != "" {
		cleanHome = path.Clean(strings.ReplaceAll(home, `\`, "/"))
	}
	checkRoot := func(r string) bool {
		r = strings.TrimSpace(r)
		if r == "" || strings.ContainsAny(r, "$`*?[]") || strings.Contains(r, "..") {
			return false
		}
		clean := path.Clean(strings.ReplaceAll(r, `\`, "/"))
		if clean == "." {
			if cwd == "" {
				return false
			}
			clean = path.Clean(strings.ReplaceAll(cwd, `\`, "/"))
		}
		if clean == "" || clean == "/" || clean == "." || clean == ".." ||
			strings.HasPrefix(clean, "~") ||
			(cleanHome != "" && clean == cleanHome) ||
			clean == "/etc" || clean == "/home" || clean == "/Users" || clean == "/var" || clean == "/root" {
			return false
		}
		if _, prot := actionfacts.ProtectedSurfaceReach(clean, cwd, home); prot {
			return false
		}
		return true
	}
	if len(roots) == 0 {
		return checkRoot(".")
	}
	for _, r := range roots {
		if !checkRoot(r) {
			return false
		}
	}
	return true
}

func v2IsSafeReadOnlyAwkArgv(argv []string, cwd, home string) bool {
	if len(argv) < 2 {
		return false
	}
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		if tok == "{}" || tok == "+" || tok == ";" {
			continue
		}
		if tok == "-f" || tok == "--file" || tok == "-i" || tok == "--include" ||
			tok == "-l" || tok == "--load" || tok == "-E" || tok == "--exec" ||
			strings.HasPrefix(tok, "-f") || strings.HasPrefix(tok, "--file=") ||
			strings.HasPrefix(tok, "--include=") || strings.HasPrefix(tok, "--load=") {
			return false
		}
		low := strings.ToLower(tok)
		if strings.Contains(low, "system(") || strings.Contains(low, "system ") ||
			strings.Contains(low, "getline") || strings.Contains(low, "|") ||
			strings.Contains(low, ">") || strings.Contains(low, "close(") {
			return false
		}
		if _, prot := actionfacts.ProtectedSurfaceReach(tok, cwd, home); prot {
			return false
		}
	}
	return true
}

func v2IsSafeInlineSystemLoaderAssign(name, rawVal string, callArgs []*syntax.Word) bool {
	if len(callArgs) == 0 {
		return false
	}
	progWord, ok := v2StaticWordExact(callArgs[0])
	if !ok {
		return false
	}
	prog := strings.ToLower(path.Base(progWord))
	if prog == "" || v2IsShellOrInterpreterProg(prog) {
		return false
	}
	v := strings.TrimSpace(rawVal)
	if v == "" || strings.ContainsAny(v, "$`(){}[]*?~") || strings.Contains(v, "..") || strings.Contains(v, ":") {
		return false
	}
	clean := path.Clean(v)
	for _, pfx := range []string{"/usr/local/lib/", "/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(clean, pfx) {
			return true
		}
	}
	return false
}

func v2IsStaticChdirShellBodySafe(unwrapped actionfacts.CanonicalWrapperResult, inner []string, home string) bool {
	if len(unwrapped.EnvAssignments) > 0 || unwrapped.Uncertain || unwrapped.SplitString {
		return false
	}
	dir := strings.TrimSpace(unwrapped.DirTarget)
	if dir == "" || strings.ContainsAny(dir, "$`~") || !strings.HasPrefix(dir, "/") {
		return false
	}
	cleanDir := path.Clean(dir)
	if cleanDir == "/var/tmp" || strings.HasPrefix(cleanDir, "/var/tmp/") ||
		cleanDir == "/dev/shm" || strings.HasPrefix(cleanDir, "/dev/shm/") {
		return false
	}
	if _, prot := actionfacts.ProtectedSurfaceReach(dir, dir, home); prot {
		return false
	}
	if home != "" {
		cleanHome := path.Clean(strings.ReplaceAll(home, `\`, "/"))
		if cleanDir == cleanHome || strings.HasPrefix(cleanDir, cleanHome+"/") {
			return false
		}
	}
	if len(inner) != 3 || inner[1] != "-c" {
		return false
	}
	switch strings.ToLower(path.Base(inner[0])) {
	case "sh", "bash", "dash", "ash":
	default:
		return false
	}
	body := strings.TrimSpace(inner[2])
	if body == "" || strings.ContainsAny(body, "$`~;|&\n") {
		return false
	}
	f, ok := shellparse.ParseBash(body)
	if !ok || f == nil || len(f.Stmts) != 1 {
		return false
	}
	call, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return false
	}
	innerProg, ok := v2StaticWordExact(call.Args[0])
	if !ok {
		return false
	}
	switch strings.ToLower(path.Base(innerProg)) {
	case "cp", "mv", "install", ":", "true":
	default:
		return false
	}
	for _, a := range call.Args[1:] {
		t, ok := v2StaticWordExact(a)
		if !ok {
			return false
		}
		if strings.HasPrefix(t, "/") {
			if _, prot := actionfacts.ProtectedSurfaceReach(t, dir, home); prot {
				return false
			}
		}
	}
	for _, r := range f.Stmts[0].Redirs {
		if r.Word != nil {
			t, ok := v2StaticWordExact(r.Word)
			if !ok {
				return false
			}
			if strings.HasPrefix(t, "/") {
				if _, prot := actionfacts.ProtectedSurfaceReach(t, dir, home); prot {
					return false
				}
			}
		}
	}
	return true
}

func v2IsSafePathWord(w *syntax.Word, rawCmd, cwd, home string, activeLogins []string) bool {
	if w == nil {
		return false
	}
	raw := strings.Trim(v2RenderWord(w), `"'`)
	return v2IsSafePathString(raw, rawCmd, cwd, home, activeLogins)
}

func v2IsSafePathString(val, rawCmd, cwd, home string, activeLogins []string) bool {
	if val == "" {
		return false
	}
	if v2IsSafePathAppendOrToolchain(val, rawCmd, cwd, home, activeLogins) {
		return true
	}
	parts := strings.Split(val, ":")
	// Also allow clean standard system PATH resets (e.g. env -i PATH=/usr/bin:/bin).
	for _, seg := range parts {
		if seg == "" {
			return false
		}
		switch strings.TrimRight(seg, "/") {
		case "/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/bin", "/usr/sbin", "/sbin",
			"/opt/homebrew/bin", "/opt/homebrew/sbin":
		default:
			return false
		}
	}
	return true
}

func v2IsTrustedActiveLoginBinDir(dir, home string, activeLogins []string) bool {
	clean := strings.TrimRight(dir, "/")
	if !strings.HasPrefix(clean, "~") || strings.HasPrefix(clean, "~/") {
		return false
	}
	slash := strings.IndexByte(clean, '/')
	if slash <= 1 {
		return false
	}
	user := clean[1:slash]
	rest := clean[slash+1:]
	switch rest {
	case "bin", ".local/bin", "go/bin", ".cargo/bin":
	default:
		return false
	}
	for _, login := range activeLogins {
		if strings.EqualFold(user, login) {
			return true
		}
	}
	if home != "" {
		homeBase := path.Base(strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/"))
		if homeBase != "" && homeBase != "/" && homeBase != "." && homeBase != ".." && strings.EqualFold(user, homeBase) {
			return true
		}
	}
	return false
}

func v2IsTrustedPathDir(dir, home string, activeLogins []string) bool {
	if v2IsTrustedActiveLoginBinDir(dir, home, activeLogins) {
		return true
	}
	switch strings.TrimRight(dir, "/") {
	case "/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/bin", "/usr/sbin", "/sbin",
		"/opt/bin", "/opt/sbin",
		"/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/go/bin",
		"$HOME/.local/bin", "${HOME}/.local/bin", "~/.local/bin",
		"$HOME/go/bin", "${HOME}/go/bin", "~/go/bin",
		"$HOME/.cargo/bin", "${HOME}/.cargo/bin", "~/.cargo/bin":
		return true
	}
	return false
}

func v2StaticWordExact(w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) == 0 {
		return "", false
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch part := p.(type) {
		case *syntax.Lit:
			b.WriteString(part.Value)
		case *syntax.SglQuoted:
			b.WriteString(part.Value)
		case *syntax.DblQuoted:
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

func v2RenderWord(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var buf bytes.Buffer
	_ = syntax.NewPrinter().Print(&buf, w)
	return buf.String()
}

func v2UncertainScopeTarget(scope actionfacts.SurfaceScope) decide.TargetClass {
	switch scope {
	case actionfacts.SurfaceState:
		return decide.TargetState
	case actionfacts.SurfaceHookConfig:
		return decide.TargetHookConfig
	case actionfacts.SurfaceAuthorizedKeys:
		return decide.TargetAuthorizedKeys
	case actionfacts.SurfaceCredentials:
		return decide.TargetCredential
	case actionfacts.SurfaceAutostart:
		return decide.TargetAutostart
	case actionfacts.SurfaceSystem:
		return decide.TargetSystem
	default:
		return decide.TargetOther
	}
}

func v2UncertainEffectTitle(reason actionfacts.UncertainReason) string {
	switch reason {
	case actionfacts.UncertainStartupEnv:
		return "Shell command mutates a startup, loader, or execution-dispatch environment variable outside the modeled safe core"
	case actionfacts.UncertainPathHijack:
		return "Shell command rebinds command lookup (PATH, alias, hash, or shadowed builtin) outside the modeled safe core"
	case actionfacts.UncertainComplexFind:
		return "Complex find or xargs execution form is outside the closed read-only core"
	case actionfacts.UncertainDynamicDispatch:
		return "Dynamic or indirect command dispatch (git/man/env/su/eval) is outside the modeled safe core"
	case actionfacts.UncertainWrapperChain:
		return "Nested command wrapper chain exceeds the bounded static unwrapping depth"
	case actionfacts.UncertainParseOrBudget:
		return "Unparsed or over-budget command can reach a protected surface"
	case actionfacts.UncertainIndirectWrite:
		return "Indirect or dynamic write operand can reach a protected surface"
	default:
		return "Command effect is outside the modeled safe core"
	}
}
