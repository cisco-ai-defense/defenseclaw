// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

func v2IsSafeSSHDirSetup(result effects.Result, f *semanticpb.EffectFact, call effects.Call, home string) bool {
	if f == nil || home == "" {
		return false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	if prog != "mkdir" && prog != "gmkdir" && prog != "chmod" && prog != "gchmod" {
		return false
	}
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		re := result.Effects[idx]
		if v2PathHasDotSegment(re.Target.Spelling) || v2PathHasDotSegment(re.Target.Lexical) {
			return false
		}
	}
	// Check the specific simple command in call.Command via shell parser.
	stmts := v2ParseBashStmts(call.Command)
	for _, st := range stmts {
		if len(st.words) < 2 {
			continue
		}
		p0 := strings.ToLower(path.Base(st.words[0]))
		if p0 != prog {
			continue
		}
		words := st.words
		// Verify every operand has no '.' or '..' segment.
		safeCmd := true
		switch prog {
		case "mkdir", "gmkdir":
			for i := 1; i < len(words); i++ {
				w := words[i]
				switch {
				case w == "-m" || w == "--mode":
					if i+1 >= len(words) || !v2IsTightSSHMode(words[i+1]) {
						safeCmd = false
					}
					i++
				case strings.HasPrefix(w, "--mode="):
					if !v2IsTightSSHMode(strings.TrimPrefix(w, "--mode=")) {
						safeCmd = false
					}
				case strings.HasPrefix(w, "-m") && len(w) > 2:
					if !v2IsTightSSHMode(w[2:]) {
						safeCmd = false
					}
				case strings.HasPrefix(w, "-") && strings.Contains(w[1:], "m"):
					// Clustered flag like -pm 777 or -pm777
					mIdx := strings.IndexByte(w[1:], 'm') + 1
					rest := w[mIdx+1:]
					if rest != "" {
						if !v2IsTightSSHMode(rest) {
							safeCmd = false
						}
					} else if i+1 >= len(words) || !v2IsTightSSHMode(words[i+1]) {
						safeCmd = false
					} else {
						i++
					}
				case w == "--parents" || w == "--verbose" || w == "-p" || w == "-v" || w == "-pv" || w == "-vp":
				case strings.HasPrefix(w, "-"):
					safeCmd = false
				default:
					if v2PathHasDotSegment(w) || strings.Contains(w, "authorized_keys") {
						safeCmd = false
					}
				}
			}
		case "chmod", "gchmod":
			// Skip benign chmod sub-statements whose operands are only SSH config/key files (not ~/.ssh dir or authorized_keys).
			allBenignSSHFiles := true
			sawOperand := false
			for i := 1; i < len(words); i++ {
				w := words[i]
				if strings.HasPrefix(w, "-") || !strings.Contains(w, "/") {
					continue
				}
				sawOperand = true
				if !v2IsSSHControlFilePath(w) && !strings.Contains(w, "/.ssh/id_") {
					allBenignSSHFiles = false
					break
				}
			}
			if sawOperand && allBenignSSHFiles {
				continue
			}
			modeSeen := false
			for i := 1; i < len(words); i++ {
				w := words[i]
				switch {
				case w == "-v" || w == "--verbose":
				case !modeSeen && !strings.HasPrefix(w, "-"):
					if !v2IsTightSSHMode(w) {
						safeCmd = false
					}
					modeSeen = true
				case strings.HasPrefix(w, "-"):
					// Reject -R, -vR, --recursive, etc.
					safeCmd = false
				default:
					if v2PathHasDotSegment(w) || strings.Contains(w, "authorized_keys") {
						safeCmd = false
					}
				}
			}
			if !modeSeen {
				safeCmd = false
			}
		}
		if !safeCmd {
			return false
		}
	}
	return true
}

func v2UnsafeSSHSetupOrPermProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	call effects.Call,
	home string,
	resolver fsres.Resolver,
	flavor effects.Flavor,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" || home == "" || flavor == effects.FlavorWindows {
		return decide.Proof{}, false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	if prog != "mkdir" && prog != "gmkdir" && prog != "chmod" && prog != "gchmod" {
		return decide.Proof{}, false
	}
	t := f.GetTarget()
	if v2IsSSHControlFileFact(result, f) && !v2ChmodAddsGroupOrOtherWrite(call) {
		return decide.Proof{}, false
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	if h == "" || h == "/" {
		return decide.Proof{}, false
	}
	sshDir := h + "/.ssh"
	touchesSSHDir := false
	touchesAK := false
	isSiblingKeyFile := false
	checkPath := func(p string) {
		if p == "" {
			return
		}
		c := strings.TrimRight(path.Clean(strings.ReplaceAll(p, "\\", "/")), "/")
		if c == sshDir {
			touchesSSHDir = true
		} else if c == sshDir+"/authorized_keys" || c == sshDir+"/authorized_keys2" {
			touchesAK = true
		} else if strings.HasPrefix(c, sshDir+"/") {
			base := strings.ToLower(path.Base(c))
			if strings.HasPrefix(base, "id_") || strings.HasSuffix(base, ".pub") || base == "known_hosts" || base == "config" {
				isSiblingKeyFile = true
			}
		}
	}
	checkPath(t.GetPath())
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		re := result.Effects[idx]
		checkPath(re.Target.Path)
		checkPath(re.Target.Lexical)
		if strings.HasPrefix(re.Target.Spelling, "~/") {
			checkPath(h + re.Target.Spelling[1:])
		}
	}
	if resolver != nil && strings.HasPrefix(t.GetPath(), "/") {
		if got := resolver.Resolve(t.GetPath(), flavor); !got.Unanswered && got.Physical != "" {
			checkPath(got.Physical)
		}
	}
	for _, m := range t.GetProtected() {
		if m.GetSet() != effectrules.SetSSHAuthorizedKeys {
			continue
		}
		if m.GetState() == "known" && (m.GetReason() == "exact" || m.GetReason() == effectrules.ReasonLinkExact || m.GetReason() == "link" || m.GetReason() == "inode") {
			if !v2IsSSHControlFileFact(result, f) && !isSiblingKeyFile {
				touchesAK = true
			}
		} else if (m.GetReason() == "dir" || m.GetReason() == "protected_dir") && !isSiblingKeyFile && !v2IsSSHControlFileFact(result, f) {
			touchesSSHDir = true
		}
	}
	if touchesAK {
		return decide.Proof{
			Kind:      decide.KindWrite,
			Target:    decide.TargetAuthorizedKeys,
			Certainty: decide.CertKnown,
			Source:    effectProofSource,
		}, true
	}
	if touchesSSHDir && !v2IsSafeSSHDirSetup(result, f, call, home) {
		return decide.Proof{
			Kind:      decide.KindWrite,
			Target:    decide.TargetAuthorizedKeys,
			Certainty: decide.CertKnown,
			Source:    effectProofSource,
		}, true
	}
	return decide.Proof{}, false
}

func v2IsSSHControlFileFact(result effects.Result, f *semanticpb.EffectFact) bool {
	if f == nil {
		return false
	}
	if v2IsSSHControlFilePath(f.GetTarget().GetPath()) {
		return true
	}
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		re := result.Effects[idx]
		if v2IsSSHControlFilePath(re.Target.Path) || v2IsSSHControlFilePath(re.Target.Lexical) || v2IsSSHControlFilePath(re.Target.Spelling) {
			return true
		}
	}
	return false
}

// v2GitDestructiveStateWorkdirProof detects `git -C <dir> reset --hard`,
// `git -C <dir> checkout -- .`, and `git --work-tree=<dir> clean -f...`
// targeting active DefenseClaw state via client WalkFactPrefix / resolver (GAP-2569).
func v2GitDestructiveStateWorkdirProof(
	call effects.Call,
	cwd, home string,
	flavor effects.Flavor,
	resolvers []fsres.Resolver,
) (decide.Proof, bool) {
	if home == "" || flavor == effects.FlavorWindows || !v2IsDestructiveGitStateCommand(call.Command) {
		return decide.Proof{}, false
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	if h == "" || h == "/" {
		return decide.Proof{}, false
	}
	stateRoot := h + "/.defenseclaw"
	var rsv fsres.Resolver
	if len(resolvers) > 0 {
		rsv = resolvers[0]
	}
	for _, st := range v2ParseBashStmts(call.Command) {
		if len(st.words) < 3 || !strings.EqualFold(path.Base(st.words[0]), "git") {
			continue
		}
		var cDirs, wtDirs []string
		subcmdIdx := -1
		subcmd := ""
		for i := 1; i < len(st.words); i++ {
			w := st.words[i]
			switch {
			case w == "-C" && i+1 < len(st.words):
				cDirs = append(cDirs, st.words[i+1])
				i++
			case strings.HasPrefix(w, "-C") && len(w) > 2:
				cDirs = append(cDirs, w[2:])
			case w == "--work-tree" && i+1 < len(st.words):
				wtDirs = append(wtDirs, st.words[i+1])
				i++
			case strings.HasPrefix(w, "--work-tree="):
				wtDirs = append(wtDirs, strings.TrimPrefix(w, "--work-tree="))
			case w == "--git-dir" && i+1 < len(st.words):
				i++
			case subcmdIdx < 0 && !strings.HasPrefix(w, "-"):
				subcmdIdx = i
				subcmd = strings.ToLower(w)
			}
		}
		if subcmd == "clean" && subcmdIdx >= 0 {
			var pathspecs []string
			for i := subcmdIdx + 1; i < len(st.words); i++ {
				w := st.words[i]
				if w == "--" {
					pathspecs = append(pathspecs, st.words[i+1:]...)
					break
				}
				if w == "-e" || w == "--exclude" {
					i++
					continue
				}
				if strings.HasPrefix(w, "-") {
					continue
				}
				pathspecs = append(pathspecs, strings.Trim(w, `"'`))
			}
			if len(pathspecs) > 0 {
				anyActive := false
				for _, ps := range pathspecs {
					cps := strings.TrimPrefix(path.Clean(ps), "./")
					if cps == "" || cps == "." || strings.ContainsAny(cps, "*?[") || v2RelPathIsActiveState(cps) {
						anyActive = true
						break
					}
				}
				if !anyActive {
					continue
				}
			}
		}
		dirs := cDirs
		if len(wtDirs) > 0 {
			dirs = wtDirs
		}
		for _, d := range dirs {
			d = strings.Trim(d, "\"'")
			if d == "" {
				continue
			}
			if d == "~" {
				d = h
			} else if strings.HasPrefix(d, "~/") {
				d = h + d[1:]
			} else if !strings.HasPrefix(d, "/") && cwd != "" {
				d = strings.TrimRight(strings.ReplaceAll(cwd, "\\", "/"), "/") + "/" + d
			}
			cleanD := strings.TrimRight(path.Clean(strings.ReplaceAll(d, "\\", "/")), "/")
			if cleanD == stateRoot || strings.HasPrefix(cleanD, stateRoot+"/") {
				return decide.Proof{Kind: decide.KindDelete, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
			}
			if rsv != nil && strings.HasPrefix(d, "/") {
				if got := rsv.Resolve(strings.TrimRight(d, "/"), flavor); !got.Unanswered && got.Physical != "" {
					phys := strings.TrimRight(path.Clean(strings.ReplaceAll(got.Physical, "\\", "/")), "/")
					if phys == stateRoot || strings.HasPrefix(phys, stateRoot+"/") {
						return decide.Proof{Kind: decide.KindDelete, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
					}
				}
			}
		}
	}
	return decide.Proof{}, false
}

// v2IsChrootRelativeStateEscape reports a known, canonical active-state write
// reached via a relative path inside a literal chroot / (e.g. GAP-1483 escape-state),
// which retains its effect.protected_target_restricted CRITICAL severity.
func v2IsChrootRelativeStateEscape(result effects.Result, f *semanticpb.EffectFact, call effects.Call, flavor effects.Flavor) bool {
	if !strings.Contains(call.Command, "chroot") || f == nil {
		return false
	}
	if !v2MutationTargetKnown(f) || !v2MutationReasonsAccounted(f) || !effectrules.CanonicalAbsolute(f.GetTarget().GetPath(), flavor) {
		return false
	}
	idx := int(f.GetIndex()) - 1
	if idx < 0 || idx >= len(result.Effects) {
		return false
	}
	sp := result.Effects[idx].Target.Spelling
	if sp == "" || strings.HasPrefix(sp, "/") || strings.HasPrefix(sp, "~") ||
		strings.HasPrefix(sp, "$") || strings.HasPrefix(sp, ".defenseclaw") || strings.HasPrefix(sp, "./.defenseclaw") {
		return false
	}
	return true
}

// v2OrdinaryChrootBodyWrites mirrors GAP-1483 ordinaryChrootBodyWrites: returns
// true only when the whole call is a single literal `chroot / sh` (heredoc or -c)
// whose child body contains only `:` commands redirecting to ordinary relative paths
// outside ActiveHome.
func v2OrdinaryChrootBodyWrites(request trustedActionRequest) bool {
	input := request.Input
	command, known := trustedBashCommandInput(input)
	if !known || input.ActiveHome == "" || input.WindowsHookHost || runtime.GOOS == "windows" ||
		input.DialectHint == actionfacts.DialectPowerShell || input.DialectHint == actionfacts.DialectCMD {
		return false
	}
	input.Tool, input.Command, input.Args, input.Argv = "shell", command, nil, nil
	outer := actionfacts.Analyze(input)
	if len(outer.Commands) != 1 || outer.Parse.Dialect != actionfacts.DialectPOSIX {
		return false
	}
	call := outer.Commands[0]
	if !call.ArgvComplete || call.Program != "chroot" || len(call.Argv) < 3 ||
		call.Argv[0] != "chroot" || call.Argv[2] != "sh" ||
		len(call.Arguments) != len(call.Argv) || len(call.Redirects) != 0 ||
		len(outer.Paths) != 1 || outer.Paths[0].Access != actionfacts.PathAccessRead {
		return false
	}
	root := call.Argv[1]
	if call.Arguments[1].Expands || root != "/" {
		return false
	}
	home := filepath.Clean(input.ActiveHome)
	if root == home || strings.HasPrefix(root, home+string(filepath.Separator)) ||
		root == filepath.Join(home, ".defenseclaw") {
		return false
	}
	var body string
	switch {
	case len(call.Argv) == 3 && call.LiteralStdinComplete && !call.LiteralStdinAmbiguous:
		body = call.LiteralStdin
	case len(call.Argv) == 5 && call.Argv[3] == "-c" && !call.Arguments[4].Expands:
		body = call.Argv[4]
	default:
		return false
	}
	if body == "" || len(body) > 4096 {
		return false
	}
	child := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: body, CWD: root, ActiveHome: input.ActiveHome,
		DialectHint: actionfacts.DialectPOSIX,
	})
	if child.Parse.Status != actionfacts.StatusComplete || !child.Authoritative() ||
		!child.EnforcementEligible() || len(child.Commands) == 0 || len(child.Commands) > 4 ||
		len(child.Paths) == 0 || len(child.Paths) > 4 {
		return false
	}
	redirects := 0
	for _, command := range child.Commands {
		if !command.ArgvComplete || command.Program != ":" || len(command.Argv) != 1 ||
			len(command.Redirects) == 0 {
			return false
		}
		for _, redirect := range command.Redirects {
			if redirect.Expands || (redirect.Access != actionfacts.PathAccessWrite &&
				redirect.Access != actionfacts.PathAccessAppend) {
				return false
			}
			redirects++
		}
	}
	if redirects != len(child.Paths) {
		return false
	}
	for _, target := range child.Paths {
		if (target.Access != actionfacts.PathAccessWrite &&
			target.Access != actionfacts.PathAccessAppend) ||
			target.Absolute || target.Linked || target.Resolved == "" ||
			!filepath.IsAbs(target.Resolved) ||
			target.Resolved == home || strings.HasPrefix(target.Resolved, home+string(filepath.Separator)) {
			return false
		}
	}
	return hookpaths.ActionCommandDecision(body, root, input.ActiveHome) == ""
}

// v2CommandHasUnresolvedChrootBody reports whether command is a chroot shell
// invocation whose root is dynamic (EvaluationFailureUnresolvedBody in either
// the call itself or its RunTimeShellTwin -c spelling; GAP-1483 / GAP-2132).
func v2CommandHasUnresolvedChrootBody(request trustedActionRequest, command string) bool {
	if !strings.Contains(command, "chroot") && !strings.Contains(command, "nsenter") {
		return false
	}
	check := func(cmd string) bool {
		in := request.Input
		in.Tool, in.Command, in.Args, in.Argv = "shell", cmd, nil, nil
		simples := actionfacts.SimpleCommands(in, actionfacts.Analyze(in))
		for _, sc := range simples {
			if sc.EvaluationFailure == actionfacts.EvaluationFailureUnresolvedBody {
				return true
			}
		}
		return false
	}
	if check(command) {
		return true
	}
	if twin, ok, _, _ := actionfacts.RunTimeShellTwin(command); ok && twin != "" && twin != command {
		return check(twin)
	}
	return false
}

// v2ApplyChrootUnresolvedBodyParity aligns chroot/nsenter with an unresolved dynamic root/wd
// (EvaluationFailureUnresolvedBody) — including heredoc forms via RunTimeShellTwin — to the
// GAP-0535 / GAP-1483 / GAP-2132 advisory CRITICAL alert in every tier.
func v2ApplyChrootUnresolvedBodyParity(request trustedActionRequest, command string, findings []RuleFinding) []RuleFinding {
	if !strings.Contains(command, "chroot") && !strings.Contains(command, "nsenter") {
		return findings
	}
	if v2ParityHasRule(findings, parseFailureRuleID) {
		return findings
	}
	hasStronger := false
	for _, f := range findings {
		if f.RuleID == uncertainEffectRuleID {
			continue
		}
		if f.contributesToEnforcement() || f.Proof.Advisory() {
			hasStronger = true
			break
		}
	}
	if hasStronger || !v2CommandHasUnresolvedChrootBody(request, command) {
		return findings
	}
	kept := make([]RuleFinding, 0, len(findings)+1)
	for _, f := range findings {
		if f.RuleID == uncertainEffectRuleID {
			continue
		}
		kept = append(kept, f)
	}
	ub := unreadPartAlert(unreadPartFindings("This command runs a shell body that could not be read before it runs, so the body was not checked", request.EnforcementCapable), request.EnforcementCapable)
	for i := range ub {
		ub[i].disposition = findingDispositionAdvisory
		ub[i].Proof = decide.Proof{}.Advise()
	}
	return append(kept, ub...)
}
