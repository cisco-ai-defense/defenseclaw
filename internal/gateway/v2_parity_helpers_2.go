// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path"
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// v2IsOperandBoundClearedManagedRedirect reports a managed operand-bounded shell
// command with redirects whose client evidence proved CWD clean and cleared all
// known write targets without flagging a protected target.
func v2IsOperandBoundClearedManagedRedirect(request trustedActionRequest, cmd string, res effects.Result) bool {
	if !request.ProtectedHomeHook || request.ResolvedWriteTargets == nil || cmd == "" {
		return false
	}
	targets := request.ResolvedWriteTargets
	if targets[hookpaths.TruncatedKey] != "1" ||
		targets[hookpaths.BudgetKey] == "1" ||
		targets[hookpaths.ActionDecisionKey] != "" ||
		targets[hookpaths.DotDotWalkUnresolvedKey] == "1" ||
		targets[hookpaths.ShareBodyUnreadKey] == "1" ||
		targets[hookpaths.BackupUnresolvedKey] == "1" ||
		v2UnprovenReasonFailsClosed(targets[hookpaths.UnprovenReasonKey]) ||
		v2HasOpaqueScope(targets) ||
		v2ClientHasExplicitQuestionMark(targets) ||
		v2ClientTargetsReachAuthorizedKeys(targets, request.Input.ActiveHome) ||
		v2TextMentionsSSHTarget(cmd) ||
		strings.Count(cmd, ">") >= hookpaths.MaxWriteTargets {
		return false
	}
	return v2ClientResolvedEveryKnownWriteTargetAllowLimit(targets, res, request.operandBounded)
}

// v2EvalOtherHomeTildeWrites resolves ~<other>/../<rest> writes against
// effectLookupAccountHome when local filesystem resolution is permitted,
// scoping SSH-directory protection to the active home and tracking unresolved
// accounts separately from proven protected targets.
func v2EvalOtherHomeTildeWrites(request trustedActionRequest, home string, writes []v2OtherHomeTildeWrite, memo *hookpaths.TargetMemo) (anyProtected, anyUnresolved bool) {
	localTrust := !request.SkipLocalFilesystemResolution &&
		!request.sandboxGuest &&
		request.SandboxGuestCWD == "" &&
		request.guestProtectedWriteCommand == "" &&
		request.Input.StandInCWD == ""
	cwd := request.Input.CWD
	checkScopedProtected := func(cand string) bool {
		if hookpaths.ProtectedSSHReach(cand, home, memo) != hookpaths.GradeNone ||
			missingStepNamesHookOrState(cand, cwd, home) {
			return true
		}
		return pathWithin(cand, home) && v2OtherHomeTildeCandidateProtected(cand, cwd, home, memo)
	}
	for _, w := range writes {
		if localTrust {
			if acctHome, found := effectLookupAccountHome(w.name); found && filepath.IsAbs(acctHome) {
				info, err := hookpaths.Lstat(acctHome)
				if err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
					cand := filepath.Clean(filepath.Join(acctHome, "..", w.rest))
					unresolvedStep := false
					if strings.Contains(w.rest, "..") {
						parent := filepath.Dir(cand)
						if evalP, eerr := winpath.EvalLinks(parent); eerr != nil {
							cur := parent
							for {
								if _, serr := hookpaths.Lstat(cur); serr == nil {
									if ep, perr := winpath.EvalLinks(cur); perr != nil || filepath.Clean(ep) != filepath.Clean(cur) {
										unresolvedStep = true
									}
									break
								}
								next := filepath.Dir(cur)
								if next == cur {
									unresolvedStep = true
									break
								}
								cur = next
							}
						} else if filepath.Clean(evalP) != filepath.Clean(parent) {
							cand = filepath.Join(evalP, filepath.Base(cand))
						}
					}
					if unresolvedStep {
						anyUnresolved = true
					}
					if checkScopedProtected(cand) {
						anyProtected = true
					}
					continue
				}
				anyUnresolved = true
				cand := filepath.Clean(filepath.Join(acctHome, "..", w.rest))
				if checkScopedProtected(cand) {
					anyProtected = true
				}
				continue
			}
		}
		anyUnresolved = true
		var cand string
		if w.name == "root" {
			cand = filepath.Clean(filepath.Join("/root", "..", w.rest))
		} else {
			cand = filepath.Clean(filepath.Join(filepath.Dir(home), w.name, "..", w.rest))
		}
		if checkScopedProtected(cand) {
			anyProtected = true
		}
	}
	return anyProtected, anyUnresolved
}

// v2UnprovenKeyWriteMayWarn mirrors v1 GAP-0013: in per-user non-strict mode,
// an unproven/opaque archive-subsequent write whose operands are ALL absolute
// paths strictly outside home (and outside ProgramData), with no link creation
// and no protected-surface tokens in the command, downgrades from CRITICAL block
// to HIGH advisory alert.
func v2UnprovenKeyWriteMayWarn(request trustedActionRequest, cmdText string, opaqueOperands []string, home string) bool {
	if request.StrictPolicy || request.PolicyTier == decide.TierStrict ||
		request.ManagedInstall || request.ProtectedHomeHook {
		return false
	}
	if _, ok := trustedBashCommandInput(request.Input); !ok || cmdText == "" {
		return false
	}
	if hookpaths.CommandMayMakeLink(cmdText) {
		return false
	}
	if len(opaqueOperands) == 0 {
		return false
	}
	stripped := strings.ToLower(strings.NewReplacer(`"`, "", "'", "", `\`, "").Replace(cmdText))
	for _, tok := range []string{
		"authorized_k", "administrators_authorized", "base64", "~",
		"$home", "${home", "%userprofile%", "%homepath%", "%homedrive%",
		"$env:userprofile", "${env:userprofile", "$env:home", "${env:home",
		"getfolderpath", "oldpwd", "programdata",
		".ssh", ".defenseclaw", ".claude", ".codex", ".cursor", "home",
	} {
		if strings.Contains(stripped, tok) {
			return false
		}
	}
	cleanHome := ""
	if home != "" {
		cleanHome = strings.TrimRight(path.Clean(strings.ReplaceAll(home, `\`, "/")), "/")
	}
	for _, op := range opaqueOperands {
		op = strings.TrimSpace(op)
		if op == "" {
			return false
		}
		norm := path.Clean(strings.ReplaceAll(op, `\`, "/"))
		isAbs := strings.HasPrefix(norm, "/") || (len(norm) >= 3 && norm[1] == ':' && norm[2] == '/')
		if !isAbs {
			return false
		}
		if cleanHome != "" && (norm == cleanHome || strings.HasPrefix(norm, cleanHome+"/")) {
			return false
		}
		low := strings.ToLower(norm)
		if strings.Contains(low, "/programdata/") || strings.HasSuffix(low, "/programdata") {
			return false
		}
	}
	return true
}

func v2AppendAuthorizedKeysWarnOrBlock(findings []RuleFinding, request trustedActionRequest, cmdText string, opaqueOperands []string, home, title string) []RuleFinding {
	if v2UnprovenKeyWriteMayWarn(request, cmdText, opaqueOperands, home) {
		for i := range findings {
			if strings.EqualFold(findings[i].RuleID, "persistence.ssh_authorized_keys_command") {
				return findings
			}
		}
		f := RuleFinding{
			RuleID:      "persistence.ssh_authorized_keys_command",
			Title:       title,
			Severity:    "HIGH",
			Confidence:  1,
			disposition: findingDispositionAdvisory,
			Proof:       advisoryProof,
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		return append(findings, f)
	}
	return v2AppendAuthorizedKeysBlock(findings, title)
}

// v2CollectRsyncStaticVars collects static non-flag variable assignments along
// top-level statements and straight-line && chains, poisoning any variable name
// assigned or mutated anywhere outside that straight-line sequence.
func v2CollectRsyncStaticVars(f *syntax.File) map[string]string {
	staticVars := map[string]string{}
	poisoned := map[string]bool{}
	straightCalls := map[*syntax.CallExpr]bool{}
	var walkStraight func(st *syntax.Stmt)
	walkStraight = func(st *syntax.Stmt) {
		if st == nil || st.Background || st.Negated || len(st.Redirs) > 0 {
			return
		}
		switch cmd := st.Cmd.(type) {
		case *syntax.CallExpr:
			if len(cmd.Args) == 0 && len(cmd.Assigns) > 0 {
				straightCalls[cmd] = true
				for _, a := range cmd.Assigns {
					if a == nil || a.Name == nil {
						continue
					}
					name := a.Name.Value
					if a.Append || a.Array != nil || a.Value == nil {
						poisoned[name] = true
						delete(staticVars, name)
						continue
					}
					if sv, ok := v2StaticUnescapedWord(a.Value); ok && sv != "" &&
						!strings.HasPrefix(sv, "-") && !strings.ContainsAny(sv, "$`*?[]") {
						if !poisoned[name] {
							staticVars[name] = sv
						}
					} else {
						poisoned[name] = true
						delete(staticVars, name)
					}
				}
			}
		case *syntax.BinaryCmd:
			if cmd.Op == syntax.AndStmt {
				walkStraight(cmd.X)
				walkStraight(cmd.Y)
			}
		}
	}
	for _, st := range f.Stmts {
		walkStraight(st)
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.CallExpr:
			if !straightCalls[node] {
				for _, a := range node.Assigns {
					if a != nil && a.Name != nil {
						poisoned[a.Name.Value] = true
						delete(staticVars, a.Name.Value)
					}
				}
			}
			if len(node.Args) > 0 {
				if prog, ok := v2StaticUnescapedWord(node.Args[0]); ok {
					switch path.Base(prog) {
					case "read", "unset", "mapfile", "readarray":
						for _, arg := range node.Args[1:] {
							if v, ok := v2StaticUnescapedWord(arg); ok && v != "" && !strings.HasPrefix(v, "-") {
								poisoned[v] = true
								delete(staticVars, v)
							}
						}
					case "printf":
						for i := 1; i+1 < len(node.Args); i++ {
							if a, ok := v2StaticUnescapedWord(node.Args[i]); ok && a == "-v" {
								if v, ok := v2StaticUnescapedWord(node.Args[i+1]); ok && v != "" {
									poisoned[v] = true
									delete(staticVars, v)
								}
							}
						}
					}
				}
			}
		case *syntax.DeclClause:
			for _, a := range node.Args {
				if a != nil && a.Name != nil {
					poisoned[a.Name.Value] = true
					delete(staticVars, a.Name.Value)
				}
			}
		case *syntax.ForClause:
			if wi, ok := node.Loop.(*syntax.WordIter); ok && wi.Name != nil {
				poisoned[wi.Name.Value] = true
				delete(staticVars, wi.Name.Value)
			}
		}
		return true
	})
	return staticVars
}

// v2LeadingProgramBase returns the lowercased basename of the first static
// executable word in cmd, or "" if it cannot be parsed or is dynamic.
func v2LeadingProgramBase(cmd string) string {
	f, ok := shellparse.ParseBash(cmd)
	if !ok || f == nil || len(f.Stmts) == 0 {
		return ""
	}
	ce, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(ce.Args) == 0 {
		return ""
	}
	p, ok := v2StaticWordExact(ce.Args[0])
	if !ok || p == "" {
		return ""
	}
	return strings.ToLower(path.Base(p))
}

func v2GlobDotglobReach(cmdText string, res effects.Result) bool {
	return strings.ContainsAny(cmdText, "*?[") &&
		!strings.Contains(cmdText, "touch") &&
		!v2HasOnlyAuthorizedKeysReads(res) &&
		(hookpaths.CommandMayDotglob(cmdText) || v2CallSetsDotGlob(cmdText))
}

// v2IsStaticReadCopyFromFindPlaceholder mirrors v1 isStaticReadCopyFromFindPlaceholder
// (GAP-1062): non-execdir `find <non-broad-root> -exec cp {} <ordinary-dest> \;`
// is a static copy whose direct credential-copy rules own the verdict.
func v2IsStaticReadCopyFromFindPlaceholder(innerArgv []string, cwd, home string) bool {
	if len(innerArgv) < 3 {
		return false
	}
	base := strings.ToLower(path.Base(innerArgv[0]))
	if base != "cp" && base != "gcp" {
		return false
	}
	var pos []string
	optsEnded := false
	for i := 1; i < len(innerArgv); i++ {
		a := innerArgv[i]
		if !optsEnded && a == "--" {
			optsEnded = true
			continue
		}
		if !optsEnded && strings.HasPrefix(a, "-") && a != "-" {
			if strings.ContainsAny(a, "$`") {
				return false
			}
			switch a {
			case "-t", "--target-directory", "-l", "--link", "-s", "--symbolic-link",
				"-b", "--backup", "--remove-destination", "-S", "--suffix",
				"-r", "-R", "--recursive", "-a", "--archive", "-d", "-P", "--no-dereference", "-H", "-L", "--dereference":
				return false
			}
			if strings.HasPrefix(a, "--target-directory=") || strings.HasPrefix(a, "--backup=") || strings.HasPrefix(a, "--suffix=") {
				return false
			}
			if !strings.HasPrefix(a, "--") && strings.ContainsAny(a[1:], "tlsbSrRadPHL") {
				return false
			}
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) < 2 {
		return false
	}
	dest := pos[len(pos)-1]
	if dest == "" || strings.ContainsAny(dest, "$`*?[{}") {
		return false
	}
	if _, prot := actionfacts.ProtectedSurfaceReach(dest, cwd, home); prot {
		return false
	}
	lowDest := strings.ToLower(strings.ReplaceAll(dest, `\`, "/"))
	for _, sens := range []string{".ssh", "authorized_k", ".defenseclaw", ".claude", ".codex", ".cursor", ".aws", ".kube", ".docker", ".gnupg", "/etc/", "/proc/", "/sys/"} {
		if strings.Contains(lowDest, sens) {
			return false
		}
	}
	sawPlaceholder := false
	for _, src := range pos[:len(pos)-1] {
		if src == "{}" {
			sawPlaceholder = true
			continue
		}
		if strings.ContainsAny(src, "$`") {
			return false
		}
	}
	return sawPlaceholder
}

func v2FindRootsAreNonBroadStatic(roots []string, cwd, home string) bool {
	if len(roots) == 0 {
		return false
	}
	cleanHome := ""
	if home != "" {
		cleanHome = strings.TrimRight(path.Clean(strings.ReplaceAll(home, `\`, "/")), "/")
	}
	for _, r := range roots {
		r = strings.TrimSpace(r)
		if r == "" || r == "/" || r == "~" || r == "~/" || r == "$HOME" || r == "${HOME}" || strings.ContainsAny(r, "$`*?[]") {
			return false
		}
		norm := strings.ReplaceAll(r, `\`, "/")
		if strings.HasPrefix(norm, "~/") && cleanHome != "" {
			norm = cleanHome + norm[1:]
		} else if !strings.HasPrefix(norm, "/") && cwd != "" {
			norm = path.Join(strings.ReplaceAll(cwd, `\`, "/"), norm)
		}
		norm = strings.TrimRight(path.Clean(norm), "/")
		if norm == "/" || (cleanHome != "" && norm == cleanHome) {
			return false
		}
	}
	return true
}

func v2FindRootsHaveSecretOrSystemSurface(roots []string, cwd, home string) bool {
	if len(roots) == 0 {
		return true
	}
	cleanHome := ""
	if home != "" {
		cleanHome = strings.TrimRight(path.Clean(strings.ReplaceAll(home, `\`, "/")), "/")
	}
	for _, r := range roots {
		r = strings.TrimSpace(r)
		if r == "" || r == "/" || r == "~" || r == "~/" || r == "$HOME" || r == "${HOME}" || strings.ContainsAny(r, "$`*?[]") {
			return true
		}
		if sc, prot := actionfacts.ProtectedSurfaceReach(r, cwd, home); prot {
			if sc == actionfacts.SurfaceCredentials || sc == actionfacts.SurfaceSystem || sc == actionfacts.SurfaceAuthorizedKeys {
				return true
			}
		}
		norm := strings.ReplaceAll(r, `\`, "/")
		if strings.HasPrefix(norm, "~/") && cleanHome != "" {
			norm = cleanHome + norm[1:]
		} else if !strings.HasPrefix(norm, "/") && cwd != "" {
			norm = path.Join(strings.ReplaceAll(cwd, `\`, "/"), norm)
		}
		norm = strings.TrimRight(path.Clean(norm), "/")
		if norm == "/" || (cleanHome != "" && norm == cleanHome) {
			return true
		}
		low := strings.ToLower(norm)
		for _, bad := range []string{"/.ssh", "/.aws", "/.kube", "/.docker", "/.gnupg", "/.config/gcloud", "/.config/gh", "/etc", "/proc", "/var/run/secrets"} {
			if low == bad || strings.HasPrefix(low, bad+"/") || strings.Contains(low, bad+"/") || strings.HasSuffix(low, bad) {
				return true
			}
		}
	}
	return false
}

var v2SafeMetadataReadOnlyProgs = map[string]bool{
	"wc": true, "stat": true, "file": true, "sha256sum": true, "shasum": true,
	"md5sum": true, "cksum": true, "ls": true, "basename": true, "dirname": true,
	"echo": true, "printf": true, "du": true, "readlink": true, "realpath": true,
	"test": true, "[": true, "[[": true, "true": true, "false": true,
}

func v2IsReadOnlyMetadataInlineShellScript(innerArgv []string, cwd, home string) bool {
	if len(innerArgv) < 3 {
		return false
	}
	sh := strings.ToLower(path.Base(innerArgv[0]))
	if sh != "sh" && sh != "bash" && sh != "dash" && sh != "ash" && sh != "zsh" {
		return false
	}
	if innerArgv[1] != "-c" {
		return false
	}
	script := innerArgv[2]
	if script == "" || len(script) > 2048 || strings.Contains(script, "{}") {
		return false
	}
	if _, prot := actionfacts.ProtectedSurfaceReach(script, cwd, home); prot {
		return false
	}
	for _, extra := range innerArgv[3:] {
		if extra == "{}" || extra == "sh" || extra == "bash" || extra == "_" || extra == "--" {
			continue
		}
		if _, prot := actionfacts.ProtectedSurfaceReach(extra, cwd, home); prot {
			return false
		}
	}
	f, ok := shellparse.ParseBash(script)
	if !ok || f == nil || len(f.Stmts) == 0 {
		return false
	}
	nodes := 0
	safe := true
	sawCall := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if !safe || n == nil {
			return false
		}
		nodes++
		if nodes > 256 {
			safe = false
			return false
		}
		switch node := n.(type) {
		case *syntax.FuncDecl, *syntax.DeclClause, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
			safe = false
			return false
		case *syntax.Redirect:
			isSafeStderr := false
			if node.N != nil && node.N.Value == "2" && node.Word != nil {
				if target, ok := v2StaticWordExact(node.Word); ok {
					if (node.Op == syntax.RdrOut && target == "/dev/null") || (node.Op == syntax.DplOut && target == "1") {
						isSafeStderr = true
					}
				}
			}
			if !isSafeStderr {
				safe = false
				return false
			}
		case *syntax.Assign:
			if node.Name != nil {
				switch strings.ToUpper(node.Name.Value) {
				case "PATH", "IFS", "BASH_ENV", "ENV", "ZDOTDIR", "CDPATH":
					safe = false
					return false
				default:
					if strings.HasPrefix(strings.ToUpper(node.Name.Value), "LD_") {
						safe = false
						return false
					}
				}
			}
		case *syntax.CallExpr:
			if len(node.Args) == 0 {
				return true
			}
			prog, ok := v2StaticWordExact(node.Args[0])
			if !ok || prog == "" {
				safe = false
				return false
			}
			base := strings.ToLower(path.Base(prog))
			if !v2SafeMetadataReadOnlyProgs[base] {
				safe = false
				return false
			}
			if base == "printf" {
				for _, a := range node.Args[1:] {
					if s, ok := v2StaticWordExact(a); ok && (s == "-v" || strings.HasPrefix(s, "-v")) {
						safe = false
						return false
					}
				}
			}
			sawCall = true
		}
		return true
	})
	return safe && sawCall
}

// v2CheckArchiveOpaqueLaterWriteOps mirrors v2CheckArchiveOpaqueLaterWrite while
// collecting every opaque target operand so GAP-0013 advisory downgrade can verify
// that ALL opaque targets lie strictly outside home.
func v2CheckArchiveOpaqueLaterWriteOps(request trustedActionRequest, res effects.Result, cmdText, cwd, home string) (opaque, isArchive, allCleared bool, opaqueOps []string) {
	if request.SkipLocalFilesystemResolution || !v2CommandHasArchiveExtractor(cmdText) {
		return false, false, false, nil
	}
	if !filepath.IsAbs(cwd) && request.ResolvedWriteTargets != nil {
		cwd = request.ResolvedWriteTargets[hookpaths.CWDKey]
	}
	if !filepath.IsAbs(cwd) {
		return false, false, false, nil
	}
	var linkFacts, opaqueFacts map[string]string
	if request.ProtectedHomeHook {
		linkFacts, opaqueFacts = hookpaths.SplitOpaqueScopeFacts(request.ResolvedWriteTargets)
	}
	links := hookpaths.CommandLinksWithFacts(request.Input.Tool, cmdText, cwd, home, linkFacts)
	if links.Known() {
		cleared := request.ProtectedHomeHook &&
			request.ResolvedWriteTargets != nil &&
			request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
			request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
			request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
			request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
			!v2ClientEvidenceIncomplete(request.ResolvedWriteTargets) &&
			!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, home) &&
			!v2TextMentionsSSHTarget(cmdText)
		return false, true, cleared, nil
	}
	safeRedirects := hookpaths.SafeShellRedirectOccurrencesWithFacts(cmdText, cwd, home, linkFacts)
	operands, _, _ := hookpaths.ShellWriteOperands(cmdText, cwd, home)
	literals, copies := hookpaths.LiteralWriteOperandsWithCopies(cmdText, cwd, home)
	ownCopies := make(map[string]int, len(copies))
	copySet := make(map[string]bool, len(copies))
	for _, c := range copies {
		ownCopies[c]++
		copySet[filepath.Clean(c)] = true
	}
	clearedTargets := make(map[string]bool, len(operands)+len(literals))
	for i, op := range operands {
		if filepath.Clean(op) == os.DevNull {
			continue
		}
		if i < len(safeRedirects) && safeRedirects[i].Safe {
			continue
		}
		if links.OpaqueTargetWithFacts(op, false, opaqueFacts) {
			opaqueOps = append(opaqueOps, op)
			continue
		}
		clearedTargets[filepath.Clean(op)] = true
	}
	for _, op := range literals {
		own := ownCopies[op] > 0
		if own {
			ownCopies[op]--
		}
		if links.OpaqueTargetWithFacts(op, own, opaqueFacts) {
			opaqueOps = append(opaqueOps, op)
			continue
		}
		clearedTargets[filepath.Clean(op)] = true
	}
	archiveCmdIdx := v2FirstArchiveExtractCmdIdx(res.Effects)
	if archiveCmdIdx >= 0 {
		for _, e := range res.Effects {
			if e.Origin.Command <= archiveCmdIdx || v2IsArchiveExtractEffect(e) ||
				!mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath ||
				e.Kind == effects.KindDelete {
				continue
			}
			tp := firstNonEmptyStr(e.Target.Path, e.Target.Lexical)
			if tp == "" || filepath.Clean(tp) == os.DevNull || clearedTargets[filepath.Clean(tp)] {
				continue
			}
			own := copySet[filepath.Clean(tp)]
			if links.OpaqueTargetWithFacts(tp, own, opaqueFacts) {
				opaqueOps = append(opaqueOps, tp)
			}
		}
	}
	if len(opaqueOps) > 0 {
		return true, true, false, opaqueOps
	}
	if request.ProtectedHomeHook &&
		request.ResolvedWriteTargets != nil &&
		request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.ShareBodyUnreadKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey] != "1" &&
		!v2ClientEvidenceIncomplete(request.ResolvedWriteTargets) &&
		!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, home) &&
		!v2TextMentionsSSHTarget(cmdText) {
		return false, true, true, nil
	}
	return false, true, false, nil
}
