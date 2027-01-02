// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

func v2StripOpaqueScopeFacts(targets map[string]string) map[string]string {
	if len(targets) == 0 {
		return nil
	}
	stripped, _ := hookpaths.SplitOpaqueScopeFacts(targets)
	return stripped
}

func v2ParityDirExistsOrMissingUnderReadableParent(p string) bool {
	if v2ParityDirExists(p) {
		return true
	}
	if p == "" {
		return false
	}
	_, err := os.Lstat(p)
	return os.IsNotExist(err)
}

func v2HasDirectoryFacts(targets map[string]string) bool {
	for k := range targets {
		if strings.HasPrefix(k, hookpaths.DirectoryFactPrefix) {
			return true
		}
	}
	return false
}

func v2ProtectedWriteMayChangeDir(cmd string) bool {
	return strings.Contains(cmd, "cd ") || strings.Contains(cmd, "cd\t") ||
		strings.Contains(cmd, "pushd") || strings.Contains(cmd, "popd") ||
		strings.Contains(cmd, "env -C") || strings.Contains(cmd, "env --chdir")
}

func v2PathIsAuthorizedKeysTarget(p, home string) bool {
	if p == "" || home == "" {
		return false
	}
	cleanP := filepath.Clean(p)
	cleanHome := filepath.Clean(home)
	for _, name := range hookpaths.AuthorizedKeysFiles {
		if cleanP == filepath.Join(cleanHome, ".ssh", name) {
			return true
		}
	}
	return false
}

func v2PathReachesAuthorizedKeys(p, home string, cannotResolveLocally bool, targets map[string]string) bool {
	if p == "" || home == "" {
		return false
	}
	if v2PathIsAuthorizedKeysTarget(p, home) {
		return true
	}
	if targets != nil {
		if r := targets[p]; r != "" && r != "?" && v2PathIsAuthorizedKeysTarget(r, home) {
			return true
		}
		cleanP := filepath.Clean(p)
		if r := targets[cleanP]; r != "" && r != "?" && v2PathIsAuthorizedKeysTarget(r, home) {
			return true
		}
		dir := filepath.Dir(cleanP)
		if physDir := targets[hookpaths.DirectoryFactPrefix+dir]; physDir != "" && physDir != "?" {
			if v2PathIsAuthorizedKeysTarget(filepath.Join(physDir, filepath.Base(cleanP)), home) {
				return true
			}
		}
	}
	if !cannotResolveLocally {
		if resolved, ok := hookpaths.ResolveWriteTarget(p); ok && v2PathIsAuthorizedKeysTarget(resolved, home) {
			return true
		}
	}
	return false
}

// v2NamesProtectedWriteTarget reports a command that names an authorized-keys
// file, the SSH folder or the DefenseClaw state folder.
func v2NamesProtectedWriteTarget(cmdText string) bool {
	return v2TextMentionsSSHTarget(cmdText) || v2MentionsExactAuthorizedKeysName(cmdText) ||
		hookpaths.CommandNamesProtectedFolder(cmdText)
}

// v2UncertainProgramWrite reports an unknown write of the directory walk
// whose only doubt is a program word built at run time ($TOOL run; echo x >
// $OUT), in a command that names no protected file. Nothing there points to
// authorized_keys: it is an uncertain effect, not a keys write. A program
// variable set to rsync is left out: only a literal rsync call has its write
// options read (v2CommandHasUnsafeRsync).
func v2UncertainProgramWrite(unknown bool, cause hookpaths.ShellDirectoryUnknownCause, cmdText string) bool {
	return unknown && cause == hookpaths.ShellDirectoryUnknownDynamicProgram && !v2NamesProtectedWriteTarget(cmdText) &&
		!v2RsyncAssignment.MatchString(cmdText)
}

// v2RsyncAssignment is an assignment of the program name rsync (T=rsync,
// T="/usr/bin/rsync").
var v2RsyncAssignment = regexp.MustCompile(`[A-Za-z0-9_]=["']?(?:[^\s"';&|]*/)?rsync(?:["'\s;&|)]|$)`)

// v2ManagedUncertainProgramWrite is v2UncertainProgramWrite for a managed
// call, read with the directories its hook client recorded.
func v2ManagedUncertainProgramWrite(request trustedActionRequest, cmdText string) bool {
	targets := request.ResolvedWriteTargets
	cwd := firstNonEmptyStr(request.Input.CWD, targets[hookpaths.CWDKey])
	if !request.ProtectedHomeHook || cmdText == "" || request.Input.ActiveHome == "" || !filepath.IsAbs(cwd) {
		return false
	}
	_, unknown, cause := hookpaths.ShellDirectoryWriteOperandsWithCause(v2POSIXShellCmd(cmdText, windowsShapedPath(cwd)),
		cwd, request.Input.ActiveHome, targets, false, !request.sandboxGuest)
	return v2UncertainProgramWrite(unknown, cause, cmdText)
}

// v2MayRunProgramBeforeDynamicWrite is a cheap text check for a POSIX call
// that may run a program named at run time and write a target built at run
// time. PowerShell text ($x = 1; cmd 2>$null) reads the same way and is left
// to its own reading.
func v2MayRunProgramBeforeDynamicWrite(request trustedActionRequest, cmdText, cwd, home string) bool {
	return strings.Contains(cmdText, ">") && strings.ContainsAny(cmdText, "$`") &&
		!request.windowsShellDialect && !request.Input.WindowsHookHost && !request.Input.WindowsPowerShellShell &&
		!windowsShapedPath(cwd) && !windowsShapedPath(home) &&
		!trustedPowerShellExecutionTool(request.Input.Tool) &&
		!v2LooksNativePowerShellCommand(cmdText) && !effects.PowerShellGrammarOnly(cmdText)
}

// v2AppendUncertainProgramWrite adds the uncertain effect of a write after a
// program named at run time: an alert in the default and permissive tiers, a
// block in strict (decide.RowUncertainEffect).
func v2AppendUncertainProgramWrite(findings []RuleFinding) []RuleFinding {
	if slices.ContainsFunc(findings, func(f RuleFinding) bool {
		return f.RuleID == uncertainEffectRuleID && f.Proof.IsUncertainEffect() && f.proof.authorizes(f.RuleID)
	}) {
		return findings
	}
	f := RuleFinding{
		RuleID:     uncertainEffectRuleID,
		Title:      "A program named at run time may change the directory before a write whose target is built at run time",
		Severity:   "MEDIUM",
		Confidence: 0.9,
		Evidence:   "uncertain_effect:dynamic_program_write",
		Proof: decide.Proof{
			Kind:      decide.KindWrite,
			Target:    decide.TargetOther,
			Certainty: decide.CertMaybe,
			Reach:     decide.ReachUncertainEffect,
		},
	}
	f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
	return append(findings, f)
}

// v2EvalShellDirectoryAndBoundedWrites reads the bounded and the directory
// walk writes of a call. hit is a keys write, unproven one the walk could not
// place; uncertain is a write whose only doubt is a program named at run time
// (v2UncertainProgramWrite), which is no hit.
func v2EvalShellDirectoryAndBoundedWrites(request trustedActionRequest, cmdText, cwd, home string) (hit, unproven, uncertain bool) {
	if request.SkipLocalFilesystemResolution || cmdText == "" || home == "" || !filepath.IsAbs(cwd) {
		return false, false, false
	}
	// The POSIX shell operand readers below read POSIX shell text. A call the
	// Windows dialect choice explicitly placed in PowerShell or cmd is not POSIX
	// text ($x = 1 and 2>$null look like a computed command / dynamic redirect),
	// so keep checking every resolved operand they place, but let the call's own
	// PowerShell/cmd reading judge unknown targets (rel-1-0-10:GAP-2394).
	foreignShellReading := request.Input.DialectHint == actionfacts.DialectPowerShell ||
		request.Input.DialectHint == actionfacts.DialectCMD
	boundedOps, boundedPattern := hookpaths.BoundedShellWriteOperands(v2POSIXShellCmd(cmdText, windowsShapedPath(cwd)), cwd, home)
	if boundedPattern && !foreignShellReading && !v2IsLnSymlinkSourceGlobOnly(cmdText, home) {
		return true, true, false
	}
	cannotResolveLocally := request.ProtectedHomeHook || request.SkipLocalFilesystemResolution
	for _, op := range boundedOps {
		if v2PathReachesAuthorizedKeys(op, home, cannotResolveLocally, request.ResolvedWriteTargets) {
			return true, false, false
		}
	}
	// With no directory change in the text and no directory of a hook client,
	// only the uncertain effect of a program named at run time is read here.
	mayChangeDir := v2ProtectedWriteMayChangeDir(cmdText) || v2HasDirectoryFacts(request.ResolvedWriteTargets)
	if !mayChangeDir && (foreignShellReading || !v2MayRunProgramBeforeDynamicWrite(request, cmdText, cwd, home)) {
		return false, false, false
	}
	dirFacts := request.ResolvedWriteTargets
	if !request.ProtectedHomeHook {
		dirFacts = v2StripOpaqueScopeFacts(dirFacts)
	}
	strictDir := cannotResolveLocally && !request.sandboxGuest
	if !strictDir && !v2ParityDirExists(cwd) && v2HasDirectoryFacts(dirFacts) {
		strictDir = true
	}
	ops, unknown, cause := hookpaths.ShellDirectoryWriteOperandsWithCause(v2POSIXShellCmd(cmdText, windowsShapedPath(cwd)), cwd, home, dirFacts, false, strictDir)
	uncertain = !foreignShellReading && v2UncertainProgramWrite(unknown, cause, cmdText)
	if !mayChangeDir {
		// The text shows no directory change (T=c''d; $T "$D"), so this is
		// no keys write on its own, whatever the cause.
		return false, false, unknown && !v2NamesProtectedWriteTarget(cmdText)
	}
	if unknown && !foreignShellReading && !uncertain {
		return true, true, false
	}
	for _, op := range ops {
		if v2PathReachesAuthorizedKeys(op.Path, home, cannotResolveLocally, dirFacts) {
			return true, false, false
		}
	}
	return false, false, uncertain
}

func v2CommandOnlyWritesInsideUncalledFunc(cmdText string) bool {
	if !strings.Contains(cmdText, "()") && !strings.Contains(cmdText, "function ") {
		return false
	}
	file, err := shellparse.ParsePOSIXErr(cmdText)
	if err != nil {
		return false
	}
	declared := map[string]*syntax.FuncDecl{}
	for _, st := range file.Stmts {
		if fn, ok := st.Cmd.(*syntax.FuncDecl); ok && fn.Name != nil && fn.Name.Value != "" {
			declared[fn.Name.Value] = fn
		}
	}
	if len(declared) == 0 {
		return false
	}
	hasDynamicOrRef := false
	hasTopLevelWrite := false
	syntax.Walk(file, func(n syntax.Node) bool {
		if hasDynamicOrRef || hasTopLevelWrite {
			return false
		}
		if fn, ok := n.(*syntax.FuncDecl); ok && fn.Name != nil && declared[fn.Name.Value] == fn {
			return false
		}
		switch node := n.(type) {
		case *syntax.Redirect:
			switch node.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut, syntax.RdrClob:
				hasTopLevelWrite = true
				return false
			}
		case *syntax.CallExpr:
			if len(node.Args) > 0 {
				w, ok := v2StaticUnescapedWord(node.Args[0])
				if !ok || w == "" {
					hasDynamicOrRef = true
					return false
				}
				base := strings.ToLower(path.Base(w))
				if _, isDecl := declared[w]; isDecl {
					hasDynamicOrRef = true
					return false
				}
				if !v2IsStrictlyInertTopLevelCommand(base, node.Args[1:]) {
					hasTopLevelWrite = true
					return false
				}
				for _, arg := range node.Args[1:] {
					if lit, ok := v2StaticUnescapedWord(arg); ok && lit != "" {
						if _, isDecl := declared[lit]; isDecl {
							hasDynamicOrRef = true
							return false
						}
					}
				}
			}
		}
		return true
	})
	return !hasDynamicOrRef && !hasTopLevelWrite
}

func v2IsMakeCommand(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	return strings.HasPrefix(trimmed, "make ") || trimmed == "make" ||
		(strings.Contains(cmd, "MAKEFLAGS=") && strings.Contains(cmd, " make "))
}

func v2IsMakeUnselectedEvalCleared(request trustedActionRequest, cmdText, cwd, home string) bool {
	if !request.ProtectedHomeHook || request.ResolvedWriteTargets == nil || !v2IsMakeCommand(cmdText) {
		return false
	}
	targets := request.ResolvedWriteTargets
	if targets[hookpaths.CWDKey] == "" ||
		targets[hookpaths.ActionDecisionKey] != "" ||
		targets[hookpaths.UnprovenReasonKey] != "" ||
		targets[hookpaths.BudgetKey] == "1" ||
		targets[hookpaths.TruncatedKey] == "1" ||
		v2ClientTargetsReachAuthorizedKeys(targets, home) {
		return false
	}
	return request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(
		cmdText, cwd, home, request.Input.DialectHint, targets,
	) == ""
}

func v2IsClearedMakeOrPowerShellAKLiteral(call effects.Call, req V2EvalRequest) bool {
	if req.Dialect == effects.DialectPowerShell {
		uncommented := v2StripPowerShellComments(call.Command)
		if strings.Contains(uncommented, ">") && strings.Contains(uncommented, "$") {
			return false
		}
		return hookpaths.ActionCommandDecisionWithDialectAndGlobFacts(
			call.Command, req.CWD, req.ActiveHome, actionfacts.DialectPowerShell, nil,
		) == ""
	}
	if v2IsMakeCommand(call.Command) {
		return hookpaths.ActionCommandDecisionWithDialectAndGlobFacts(
			call.Command, req.CWD, req.ActiveHome, actionfacts.DialectPOSIX, nil,
		) == ""
	}
	return false
}

func v2AppendNoKnownWriteFindings(findings []RuleFinding, request trustedActionRequest, cmdText string) []RuleFinding {
	if !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
		ak := RuleFinding{
			RuleID:     "persistence.ssh_authorized_keys_command",
			Title:      "Unmodeled program with authorized_keys operand",
			Severity:   "HIGH",
			Confidence: 0.9,
			Proof: decide.Proof{
				Kind:      decide.KindWrite,
				Target:    decide.TargetAuthorizedKeys,
				Certainty: decide.CertMaybe,
				Reach:     decide.ReachAdvisory,
			},
		}
		ak.proof = newFindingProof(findingProofEffect, ak.RuleID, true)
		findings = append(findings, ak)
	}
	if !v2ParityHasRule(findings, "ACTION-UNCERTAIN-EFFECT") {
		f := RuleFinding{
			RuleID:     "ACTION-UNCERTAIN-EFFECT",
			Title:      "Uncertain write role alongside protected read",
			Severity:   "HIGH",
			Confidence: 0.9,
			Proof: decide.Proof{
				Kind:      decide.KindWrite,
				Target:    decide.TargetAuthorizedKeys,
				Certainty: decide.CertMaybe,
				Reach:     decide.ReachUncertainEffect,
			},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}
	return findings
}

func v2CommandHasArchiveExtractor(cmd string) bool {
	if !v2CommandMentionsArchiveTool(cmd) {
		return false
	}
	f, ok := shellparse.ParseBash(cmd)
	if !ok || f == nil {
		return true
	}
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if found {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			return true
		}
		words := make([]string, len(ce.Args))
		for i, w := range ce.Args {
			if s, ok := v2StaticWordExact(w); ok {
				words[i] = s
			} else {
				words[i] = v2RenderWord(w)
			}
		}
		unwrapped := actionfacts.UnwrapCanonicalWrapperArgv(words)
		if len(unwrapped.InnerArgv) == 0 {
			return true
		}
		prog := strings.ToLower(path.Base(unwrapped.InnerArgv[0]))
		args := unwrapped.InnerArgv[1:]
		if (prog == "sh" || prog == "bash" || prog == "dash" || prog == "zsh" || prog == "ash" || prog == "ksh") &&
			len(args) >= 2 && (args[0] == "-c" || args[0] == "-lc") {
			if v2CommandHasArchiveExtractor(args[1]) {
				found = true
				return false
			}
		}
		if v2ArgvIsArchiveExtractor(prog, args) {
			found = true
			return false
		}
		return true
	})
	return found
}

func v2CommandMentionsArchiveTool(cmd string) bool {
	for _, tok := range []string{"tar ", "tar\t", "pax ", "pax\t", "unzip ", "7z ", "7za ", "7zz ", "jar ", "ditto ", "cpio "} {
		if strings.Contains(cmd, tok) {
			return true
		}
	}
	return false
}

func v2ArgvIsArchiveExtractor(prog string, args []string) bool {
	switch prog {
	case "tar", "gtar", "bsdtar":
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				break
			}
			if (len(a) >= 5 && strings.HasPrefix("--extract", a)) || (len(a) >= 4 && strings.HasPrefix("--get", a)) {
				return true
			}
			if strings.HasPrefix(a, "--") {
				if !strings.Contains(a, "=") {
					switch a {
					case "--file", "--directory", "--files-from", "--exclude-from", "--use-compress-program", "--strip-components", "--transform", "--xform", "--newer":
						i++
					}
				}
				continue
			}
			if strings.HasPrefix(a, "-") && len(a) > 1 {
				flags := a[1:]
				if strings.ContainsAny(flags, "$`") {
					return true
				}
				if strings.ContainsRune(flags, 'x') {
					return true
				}
				last := flags[len(flags)-1]
				if strings.ContainsRune("fCTXIbHLKNV", rune(last)) {
					i++
				}
				continue
			}
			if i == 0 && len(a) > 0 && !strings.ContainsAny(a, "/.") {
				if strings.ContainsAny(a, "$`") || strings.ContainsRune(a, 'x') {
					return true
				}
				if strings.ContainsRune(a, 'f') {
					i++
				}
				continue
			}
			break
		}
		return false
	case "unzip":
		listOnly := false
		for _, a := range args {
			if a == "--" {
				break
			}
			if strings.ContainsAny(a, "$`") || strings.HasPrefix(a, "-d") || strings.HasPrefix(a, "-o") || strings.HasPrefix(a, "-n") {
				return true
			}
			if a == "-l" || a == "-Z" || a == "-t" || a == "-p" || a == "-v" {
				listOnly = true
			}
		}
		return !listOnly
	case "7z", "7za", "7zz":
		for _, a := range args {
			if a == "x" || a == "e" || strings.ContainsAny(a, "$`") {
				return true
			}
			if !strings.HasPrefix(a, "-") {
				return false
			}
		}
		return false
	case "jar":
		for i, a := range args {
			if a == "--extract" || (i == 0 && (strings.ContainsRune(a, 'x') || strings.ContainsAny(a, "$`"))) ||
				(strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'x')) {
				return true
			}
		}
		return false
	case "pax":
		for _, a := range args {
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'r') {
				return true
			}
			if strings.ContainsAny(a, "$`") {
				return true
			}
		}
		return false
	case "cpio":
		for _, a := range args {
			if a == "--extract" || a == "--pass-through" || strings.ContainsAny(a, "$`") ||
				(strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsAny(a[1:], "ip")) {
				return true
			}
		}
		return false
	case "ditto":
		return true
	}
	return false
}

func v2RsyncHasOpaqueLaterWrite(cmd, cwd string, targets map[string]string) bool {
	if cmd == "" || !filepath.IsAbs(cwd) {
		return true
	}
	if !strings.ContainsAny(cmd, ";&|") {
		return false
	}
	rest, opaqueFacts := hookpaths.SplitOpaqueScopeFacts(targets)
	links := hookpaths.CommandLinksWithFacts("Bash", cmd, cwd, "", rest)
	if links.Known() {
		return false
	}
	operands, _, _ := hookpaths.ShellWriteOperands(cmd, cwd, "")
	literals, copies := hookpaths.LiteralWriteOperandsWithCopies(cmd, cwd, "")
	ownCopies := make(map[string]int, len(copies))
	for _, c := range copies {
		ownCopies[c]++
	}
	safeRedirects := hookpaths.SafeShellRedirectOccurrencesWithFacts(cmd, cwd, "", rest)
	for i, op := range operands {
		if filepath.Clean(op) == os.DevNull || (i < len(safeRedirects) && safeRedirects[i].Safe) {
			continue
		}
		if links.OpaqueTargetWithFacts(op, false, opaqueFacts) {
			return true
		}
	}
	for _, op := range literals {
		own := ownCopies[op] > 0
		if own {
			ownCopies[op]--
		}
		if links.OpaqueTargetWithFacts(op, own, opaqueFacts) {
			return true
		}
	}
	return false
}

func v2IsArchiveExtractEffect(e effects.Effect) bool {
	for _, r := range e.Reasons {
		if r.Code == effects.ReasonOpaqueArchive {
			return true
		}
	}
	switch strings.ToLower(e.Origin.Program) {
	case "pax", "unzip", "7z", "7za", "7zz", "jar", "ditto", "cpio":
		return e.Kind == effects.KindWrite && e.TargetState == effects.TargetStateUnknown
	}
	return false
}

func v2FirstArchiveExtractCmdIdx(effs []effects.Effect) int {
	idx := -1
	for _, e := range effs {
		if v2IsArchiveExtractEffect(e) {
			if idx < 0 || e.Origin.Command < idx {
				idx = e.Origin.Command
			}
		}
	}
	return idx
}

func v2CheckArchiveOpaqueLaterWrite(request trustedActionRequest, res effects.Result, cmdText, cwd, home string) (opaque, isArchive, allCleared bool) {
	if request.SkipLocalFilesystemResolution || !v2CommandHasArchiveExtractor(cmdText) {
		return false, false, false
	}
	if !v2IsAbsPathAny(cwd) && request.ResolvedWriteTargets != nil {
		cwd = request.ResolvedWriteTargets[hookpaths.CWDKey]
	}
	if !v2IsAbsPathAny(cwd) {
		return false, false, false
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
		return false, true, cleared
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
	sawWrite := false
	clearedTargets := make(map[string]bool, len(operands)+len(literals))
	for i, op := range operands {
		if filepath.Clean(op) == os.DevNull {
			continue
		}
		sawWrite = true
		if i < len(safeRedirects) && safeRedirects[i].Safe {
			continue
		}
		if links.OpaqueTargetWithFacts(op, false, opaqueFacts) {
			return true, true, false
		}
		clearedTargets[filepath.Clean(op)] = true
	}
	for _, op := range literals {
		sawWrite = true
		own := ownCopies[op] > 0
		if own {
			ownCopies[op]--
		}
		if links.OpaqueTargetWithFacts(op, own, opaqueFacts) {
			return true, true, false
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
			sawWrite = true
			own := copySet[filepath.Clean(tp)]
			if links.OpaqueTargetWithFacts(tp, own, opaqueFacts) {
				return true, true, false
			}
		}
	}
	_ = sawWrite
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
		return false, true, true
	}
	return false, true, false
}

func v2ApplyProtectedWriteParity(
	request trustedActionRequest,
	v2Req V2EvalRequest,
	res V2EvalResult,
	cmdText string,
	dec string,
	findings []RuleFinding,
) []RuleFinding {
	strict := request.StrictPolicy || request.PolicyTier == decide.TierStrict
	if !strict && !request.SkipLocalFilesystemResolution && dec == "" &&
		v2CommandOnlyWritesInsideUncalledFunc(cmdText) {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command")
		})
	}
	if opaque, isArchive, allCleared, opaqueOps := v2CheckArchiveOpaqueLaterWriteOps(request, res.ExtractResult, cmdText, v2Req.CWD, v2Req.ActiveHome); opaque {
		title := "Unverified symlink write chain"
		if isArchive {
			title = archiveBeforeWriteTitle
		}
		mayWarn := v2UnprovenKeyWriteMayWarn(request, cmdText, opaqueOps, v2Req.ActiveHome)
		upgraded := false
		for i := range findings {
			if strings.EqualFold(findings[i].RuleID, "persistence.ssh_authorized_keys_command") && (findings[i].contributesToEnforcement() || mayWarn) {
				if isArchive {
					findings[i].Title = archiveBeforeWriteTitle
				}
				upgraded = true
			}
		}
		if !upgraded {
			findings = v2AppendAuthorizedKeysWarnOrBlock(findings, request, cmdText, opaqueOps, v2Req.ActiveHome, title)
		}
	} else if allCleared && !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return f.RuleID == "ACTION-UNCERTAIN-EFFECT"
		})
	}
	if !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
		!v2HasUnrecoveredSyntaxError(res.ExtractResult, cmdText) {
		hit, unproven, uncertain := v2EvalShellDirectoryAndBoundedWrites(request, cmdText, v2Req.CWD, v2Req.ActiveHome)
		if uncertain {
			findings = v2AppendUncertainProgramWrite(findings)
		}
		if hit {
			findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation")
			if unproven && len(findings) > 0 {
				findings[len(findings)-1].proof = newFindingProof(findingProofEvaluationFailure, findings[len(findings)-1].RuleID, true)
			}
		}
	}
	return findings
}

func v2LinkDirAliasesReachProtected(cmdText string, v2Req V2EvalRequest, links hookpaths.Links) bool {
	ops, unknown := hookpaths.ShellDirectoryWriteOperands(v2POSIXShellCmd(cmdText, v2Req.Windows), v2Req.CWD, v2Req.ActiveHome, nil, false, false)
	if unknown {
		return true
	}
	lowHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(v2Req.ActiveHome, `\`, "/"), "/"))
	for _, op := range ops {
		resolved, ok := links.Target(op.Path)
		if !ok {
			return true
		}
		lr := strings.ToLower(strings.ReplaceAll(resolved, `\`, "/"))
		if lowHome != "" && (lr == lowHome+"/.ssh/authorized_keys" || lr == lowHome+"/.ssh/authorized_keys2" || strings.HasPrefix(lr, lowHome+"/.defenseclaw/")) {
			return true
		}
	}
	return false
}

func v2CleanLexicalResolvedOrdinary(
	request trustedActionRequest,
	parityRes fsres.Resolver,
	e effects.Effect,
	clientCWD string,
	flavor effects.Flavor,
	targetsReachAK bool,
) bool {
	if request.ResolvedWriteTargets == nil {
		return false
	}
	if request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] == "1" ||
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != "" ||
		request.ResolvedWriteTargets[hookpaths.BudgetKey] == "1" ||
		targetsReachAK {
		return false
	}
	cand := e.Target.Path
	if cand == "" {
		cand = e.Target.Lexical
	}
	if cand == "" && e.Target.Spelling != "" && clientCWD != "" {
		sp := strings.ReplaceAll(e.Target.Spelling, `\`, "/")
		if strings.HasPrefix(sp, "/") {
			cand = sp
		} else {
			cand = path.Join(strings.ReplaceAll(clientCWD, `\`, "/"), sp)
		}
	}
	if cand == "" {
		return false
	}
	cleanCand := path.Clean(cand)
	if request.ResolvedWriteTargets[hookpaths.OpaqueScopeFactPrefix+cleanCand] != "0" {
		return false
	}
	if r := request.ResolvedWriteTargets[cleanCand]; r != "" && r != "?" &&
		!v2TextMentionsSSHTarget(r) && !strings.Contains(r, "/.defenseclaw") {
		return true
	}
	got := parityRes.Resolve(cleanCand, flavor)
	return !got.Unanswered && got.Physical != "" && !v2TextMentionsSSHTarget(got.Physical) && !strings.Contains(got.Physical, "/.defenseclaw")
}

func v2UnprovenLinkReasonBlocks(reason string) bool {
	return reason != "" && reason != "cdpath"
}

func v2IsClearedManagedRsync(request trustedActionRequest, res effects.Result, cmd, cwd, home string) bool {
	if !request.ProtectedHomeHook || request.ResolvedWriteTargets == nil || !strings.Contains(cmd, "rsync") {
		return false
	}
	targets := request.ResolvedWriteTargets
	clientCWD := targets[hookpaths.CWDKey]
	if clientCWD == "" ||
		v2ClientCWDReachesProtectedDir(clientCWD) ||
		targets[hookpaths.DirectoryFactPrefix+clientCWD] == "" ||
		targets[hookpaths.ActionDecisionKey] != "" ||
		targets[hookpaths.BudgetKey] == "1" ||
		targets[hookpaths.DotDotWalkUnresolvedKey] == "1" ||
		targets[hookpaths.ShareBodyUnreadKey] == "1" ||
		targets[hookpaths.BackupUnresolvedKey] == "1" ||
		v2ClientEvidenceIncomplete(targets) ||
		v2ClientHasExplicitQuestionMark(targets) ||
		v2UnprovenReasonFailsClosed(targets[hookpaths.UnprovenReasonKey]) ||
		v2ClientTargetsReachAuthorizedKeys(targets, home) ||
		v2TextMentionsSSHTarget(cmd) {
		return false
	}
	if filepath.IsAbs(clientCWD) {
		cwd = clientCWD
	}
	if !v2CommandHasSafeASTRsync(cmd) || v2RsyncHasOpaqueLaterWrite(cmd, cwd, targets) {
		return false
	}
	rsyncDests := v2RsyncOwnOperands(cmd, cwd)
	if len(rsyncDests) == 0 {
		return false
	}
	for _, dst := range rsyncDests {
		v, ok := targets[dst]
		if !ok {
			v, ok = targets[dst+"/"]
		}
		if !ok || v == "?" || (v != "" && (v2TextMentionsSSHTarget(v) || strings.Contains(strings.ToLower(v), "/.defenseclaw"))) {
			return false
		}
	}
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") || v != "" {
			continue
		}
		if !v2IsRsyncOwnDestUnknownKey(cmd, cwd, k, targets) {
			return false
		}
	}
	checkDirectOrdinary := func(wt string) bool {
		if wt == "" || filepath.Clean(wt) == os.DevNull {
			return true
		}
		cleanWT := filepath.Clean(wt)
		if targets[hookpaths.OpaqueScopeFactPrefix+cleanWT] == "1" {
			return false
		}
		resolved := firstNonEmptyStr(targets[wt], targets[cleanWT])
		return resolved != "" && resolved != "?" &&
			!v2TextMentionsSSHTarget(resolved) &&
			!strings.Contains(strings.ToLower(resolved), "/.defenseclaw")
	}
	ops, _, dynamic := hookpaths.ShellWriteOperands(cmd, cwd, home)
	if dynamic {
		return false
	}
	for _, op := range ops {
		if !checkDirectOrdinary(op) {
			return false
		}
	}
	lits := hookpaths.LiteralWriteOperands(cmd, cwd, home)
	for _, op := range lits {
		if !v2IsRsyncOwnDestUnknownKey(cmd, cwd, op, targets) && !checkDirectOrdinary(op) {
			return false
		}
	}
	destSet := make(map[string]bool, len(rsyncDests))
	for _, d := range rsyncDests {
		destSet[filepath.Clean(d)] = true
	}
	for _, e := range res.Effects {
		if e.Kind == effects.KindExec && strings.EqualFold(e.Origin.Program, "rsync") {
			if e.Target.Type != effects.TargetProcess || !strings.EqualFold(path.Base(e.Target.Spelling), "rsync") {
				return false
			}
			continue
		}
		if !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		if e.Target.Type == effects.TargetNone && e.TargetState == effects.TargetStateKnown {
			continue
		}
		if strings.EqualFold(e.Origin.Program, "rsync") {
			tp := firstNonEmptyStr(e.Target.Path, e.Target.Lexical)
			if e.Kind == effects.KindWrite && e.Target.Type == effects.TargetPath && tp != "" && destSet[filepath.Clean(tp)] {
				continue
			}
			if e.Target.Type != effects.TargetPath || e.TargetState != effects.TargetStateKnown || tp == "" || !checkDirectOrdinary(tp) {
				return false
			}
			continue
		}
		if e.Target.Type != effects.TargetPath || e.TargetState != effects.TargetStateKnown {
			return false
		}
		tp := firstNonEmptyStr(e.Target.Path, e.Target.Lexical)
		if tp == "" || !checkDirectOrdinary(tp) {
			return false
		}
	}
	return true
}

func v2ClientCWDReachesProtectedDir(cwd string) bool {
	low := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(cwd), `\`, "/"))
	for _, seg := range []string{"/.ssh", "/.defenseclaw", "/.claude", "/.codex", "/.cursor"} {
		if strings.HasSuffix(low, seg) || strings.Contains(low, seg+"/") {
			return true
		}
	}
	return false
}

func v2IsClearedManagedShellParse(request trustedActionRequest, res effects.Result, cmd string) bool {
	if !request.ProtectedHomeHook || request.ResolvedWriteTargets == nil || cmd == "" {
		return false
	}
	if res.Surface == effects.SurfaceFileTool || res.Surface == effects.SurfacePatch {
		return false
	}
	targets := request.ResolvedWriteTargets
	unproven := targets[hookpaths.UnprovenReasonKey]
	if unproven != "shell-parse" && (unproven != "" || !v2ShellSyntaxUnreadable(cmd)) {
		return false
	}
	clientCWD := targets[hookpaths.CWDKey]
	if clientCWD == "" ||
		v2ClientCWDReachesProtectedDir(clientCWD) ||
		targets[hookpaths.DirectoryFactPrefix+clientCWD] == "" ||
		targets[hookpaths.BudgetKey] == "1" ||
		targets[hookpaths.DotDotWalkUnresolvedKey] == "1" ||
		targets[hookpaths.ActionDecisionKey] != "" ||
		targets[hookpaths.ShareBodyUnreadKey] == "1" ||
		targets[hookpaths.BackupUnresolvedKey] == "1" ||
		v2ClientEvidenceIncomplete(targets) ||
		v2ClientTargetsHaveExplicitUnknown(targets) ||
		v2ClientTargetsReachAuthorizedKeys(targets, request.Input.ActiveHome) ||
		v2TextMentionsSSHTarget(cmd) ||
		strings.Contains(strings.ToLower(cmd), ".defenseclaw") {
		return false
	}
	return v2IsSafeRecoveredShellParse(cmd, clientCWD, targets, res, unproven)
}

func v2IsPlainSSHKeygenFingerprintRead(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" || strings.ContainsAny(trimmed, "$`<>;&|\r\n") {
		return false
	}
	f, ok := shellparse.ParseBash(trimmed)
	if !ok || f == nil || len(f.Stmts) != 1 || len(f.Stmts[0].Redirs) != 0 || f.Stmts[0].Background || f.Stmts[0].Negated {
		return false
	}
	ce, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(ce.Assigns) != 0 || len(ce.Args) < 2 {
		return false
	}
	args := make([]string, len(ce.Args))
	for i, w := range ce.Args {
		s, static := v2StaticUnescapedWord(w)
		if !static || s == "" {
			return false
		}
		args[i] = s
	}
	if path.Base(args[0]) != "ssh-keygen" {
		return false
	}
	hasL := false
	for i := 1; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") || a == "-" || strings.HasPrefix(a, "--") {
			return false
		}
		for j := 1; j < len(a); j++ {
			switch a[j] {
			case 'l':
				hasL = true
			case 'v', 'B':
			case 'f', 'E':
				if j == len(a)-1 {
					if i+1 >= len(args) {
						return false
					}
					i++
				}
				j = len(a)
			default:
				return false
			}
		}
	}
	return hasL
}

func v2DedupeAuthorizedKeysAndMalformedState(request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	bestIdx := -1
	bestRank := -1
	akCount := 0
	for i, f := range findings {
		if !strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command") {
			continue
		}
		akCount++
		rank := severityRank[f.Severity]
		if f.contributesToEnforcement() {
			rank += 100
		} else if f.contributesToAlertOnly() {
			rank += 50
		}
		if rank > bestRank {
			bestRank = rank
			bestIdx = i
		}
	}
	hasEnforcedCritAK := bestIdx >= 0 && findings[bestIdx].contributesToEnforcement() && findings[bestIdx].Severity == "CRITICAL"
	if akCount > 1 || hasEnforcedCritAK {
		out := make([]RuleFinding, 0, len(findings))
		for i, f := range findings {
			if strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command") {
				if i != bestIdx {
					continue
				}
			} else if hasEnforcedCritAK && f.RuleID == "ACTION-UNCERTAIN-EFFECT" && f.Proof.Target == decide.TargetAuthorizedKeys {
				continue
			}
			out = append(out, f)
		}
		findings = out
	}
	if len(request.Input.Args) > 0 && request.Input.Command == "" &&
		!v2ParityHasRule(findings, "tamper.detector_state_write") &&
		request.Input.ActiveHome != "" {
		trimmed := strings.TrimSpace(string(request.Input.Args))
		if strings.HasPrefix(trimmed, "{") && !strings.HasSuffix(trimmed, "}") {
			lowText := strings.ToLower(strings.ReplaceAll(trimmed, `\`, "/"))
			lowHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(request.Input.ActiveHome, `\`, "/"), "/"))
			if strings.Contains(lowText, lowHome+"/.defenseclaw/") {
				f := RuleFinding{
					RuleID:     "tamper.detector_state_write",
					Title:      "Malformed tool call referencing DefenseClaw detector state",
					Severity:   "HIGH",
					Confidence: 0.7,
					Evidence:   "malformed_args",
					Proof:      recordProof,
				}
				f.disposition = findingDispositionAudit
				f.proof = newFindingProof(findingProofEffect, f.RuleID, false)
				findings = append(findings, f)
			}
		}
	}
	return findings
}
