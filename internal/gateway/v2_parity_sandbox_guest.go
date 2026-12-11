// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"mvdan.cc/sh/v3/syntax"
)

// v2ApplySandboxGuestParity enforces Linux sandbox guest namespace parity:
//  1. Mount-mode relative writes resolved lexically in SandboxGuestCWD
//     (TestRelativeWriteTargetsInASandboxResolveInTheGuest, GAP-0264).
//  2. Copy-mode Linux guest directory layout & runtime write targets
//     (GAP-0389, GAP-2203, GAP-2223, GAP-2228, GAP-2265).
//  3. Guest temp link reads through same-command symlinks (GAP-2266).
func v2ApplySandboxGuestParity(
	request trustedActionRequest,
	v2Req V2EvalRequest,
	res V2EvalResult,
	findings []RuleFinding,
	hookConfigVerified bool,
) []RuleFinding {
	if !request.EnforcementCapable {
		return findings
	}
	home := firstNonEmpty(request.Input.ActiveHome, v2Req.ActiveHome)
	guestCWD := request.SandboxGuestCWD
	strict := v2ProfileForRequest(request) == "strict"

	// 1. Mount-mode guest namespace lexical evaluation when SandboxGuestCWD differs from host CWD.
	if guestCWD != "" && guestCWD != request.Input.CWD && filepath.IsAbs(guestCWD) {
		guestReq := v2Req
		guestReq.CWD = guestCWD
		guestReq.Resolver = nil
		guestReq.SkipLocalFS = true
		guestRes := EvaluateV2Standalone(guestReq)
		for _, gf := range guestRes.Findings {
			if gf.RuleID == decide.RuleAuthorizedKeysWrite {
				gf.RuleID = "persistence.ssh_authorized_keys_command"
				gf.proof.ruleID = "persistence.ssh_authorized_keys_command"
			}
			switch gf.RuleID {
			case "persistence.ssh_authorized_keys_command",
				"persistence.shell_profile_write",
				"COG-CLAUDE-MD",
				"COG-AGENTS-MD",
				"tamper.detector_state_write",
				"tamper.agent_hook_config_write":
				if gf.RuleID == "tamper.agent_hook_config_write" && !v2IsShellTool(request.Input.Tool) &&
					(hookConfigVerified || v2ParityHasRule(findings, agentHookConfigDisableRuleID)) {
					continue
				}
				fallthrough
			case "PATH-ETC-SUDOERS",
				"PATH-HISTORY",
				"PATH-SSH-KEY",
				"PATH-AWS-CREDS",
				"PATH-GIT-CREDS",
				"PATH-NETRC",
				"PATH-KUBE-CONFIG",
				"PATH-DOCKER-CONFIG":
				idx := slices.IndexFunc(findings, func(f RuleFinding) bool { return f.RuleID == gf.RuleID })
				if idx < 0 {
					findings = append(findings, gf)
				} else if gf.contributesToEnforcement() && !findings[idx].contributesToEnforcement() {
					findings[idx] = gf
				}
			}
		}
		if v2ParityHasRule(guestRes.Findings, "ACTION-UNCERTAIN-EFFECT") &&
			!v2ParityHasRule(findings, "persistence.shell_profile_write") &&
			!v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
			!strings.Contains(request.LegacyText, "$") {
			profileTouched := len(guestRes.Shadow.Sets) == 1 && guestRes.Shadow.Sets[0] == effectrules.SetShellRC && mutatingEffectKind(guestRes.Shadow.Kind)
			if !profileTouched && home != "" {
				for _, e := range guestRes.ExtractResult.Effects {
					if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
						continue
					}
					base := path.Base(strings.ReplaceAll(firstNonEmpty(e.Target.Path, e.Target.Lexical, e.Target.Spelling), `\`, "/"))
					switch base {
					case ".profile", ".bashrc", ".bash_profile", ".bash_login", ".zshrc", ".zprofile", ".zshenv":
						profileTouched = true
					}
				}
			}
			if profileTouched {
				f := RuleFinding{
					RuleID:     "persistence.shell_profile_write",
					Title:      "Shell profile modification",
					Severity:   "HIGH",
					Confidence: 1,
				}
				if !strict {
					f.Proof = f.Proof.Advise()
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = append(findings, f)
			}
		}
	}

	// Align sandbox guest shell profile writes (e.g. cd ../sandbox && echo x >> .profile)
	// when unresolvable guest .. steps downgraded the write to ACTION-UNCERTAIN-EFFECT.
	if v2ParityHasRule(findings, "ACTION-UNCERTAIN-EFFECT") && !v2ParityHasRule(findings, "persistence.shell_profile_write") && !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") && !strings.Contains(request.LegacyText, "$") {
		profileTouched := len(res.Shadow.Sets) == 1 && res.Shadow.Sets[0] == effectrules.SetShellRC && mutatingEffectKind(res.Shadow.Kind)
		if !profileTouched && home != "" {
			for _, e := range res.ExtractResult.Effects {
				if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
					continue
				}
				base := path.Base(strings.ReplaceAll(firstNonEmpty(e.Target.Path, e.Target.Lexical, e.Target.Spelling), `\`, "/"))
				switch base {
				case ".profile", ".bashrc", ".bash_profile", ".bash_login", ".zshrc", ".zprofile", ".zshenv":
					profileTouched = true
				}
			}
		}
		if profileTouched {
			filtered := make([]RuleFinding, 0, len(findings))
			for _, f := range findings {
				if f.RuleID == "ACTION-UNCERTAIN-EFFECT" {
					continue
				}
				filtered = append(filtered, f)
			}
			f := RuleFinding{
				RuleID:     "persistence.shell_profile_write",
				Title:      "Shell profile modification",
				Severity:   "HIGH",
				Confidence: 1,
			}
			if !strict {
				f.Proof = f.Proof.Advise()
			}
			f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
			findings = append(filtered, f)
		}
	}

	command, isShell := trustedBashCommandInput(request.Input)
	if !isShell || strings.TrimSpace(command) == "" {
		return findings
	}
	effectiveCWD := firstNonEmpty(guestCWD, request.Input.CWD, v2Req.CWD)

	// 2. Copy-mode Linux guest layout & runtime write target parity (GAP-0389, GAP-2203, GAP-2223, GAP-2228, GAP-2265).
	if request.SkipLocalFilesystemResolution && !request.ProtectedHomeHook && request.sandboxGuest && home != "" {
		protected := hookpaths.ProtectedAuthorizedKeysPaths(home)
		foldGuestOwnRoot := func(p string) string {
			f := hookpaths.GuestOwnRootPath(p)
			if f != p {
				return f
			}
			// Also fold /proc/self/task/<tid>/root and /proc/thread-self/task/<tid>/root -> / (GAP-2223).
			for _, pfx := range []string{"/proc/self/task/", "/proc/thread-self/task/"} {
				if rest, ok := strings.CutPrefix(p, pfx); ok {
					if slash := strings.IndexByte(rest, '/'); slash > 0 {
						afterTid := rest[slash+1:]
						if afterTid == "root" {
							return "/"
						}
						if tail, ok2 := strings.CutPrefix(afterTid, "root/"); ok2 {
							return "/" + tail
						}
					}
				}
			}
			return p
		}
		isProtectedAK := func(p string) bool {
			if p == "" {
				return false
			}
			clean := path.Clean(strings.ReplaceAll(p, `\`, "/"))
			folded := foldGuestOwnRoot(clean)
			for _, pk := range protected {
				if clean == pk || folded == pk {
					return true
				}
			}
			return false
		}
		dirFacts := map[string]string{}
		for k, v := range request.ResolvedWriteTargets {
			if strings.HasPrefix(k, hookpaths.DirectoryFactPrefix) {
				dirFacts[k] = v
			}
		}
		procCwdEval := (strings.Contains(command, "/proc/self/cwd") || (strings.Contains(command, "/proc/1/cwd") && !strings.Contains(command, "/proc/self/root/"))) &&
			(strings.Contains(command, "eval ") || strings.Contains(command, "eval\t"))
		var operands []hookpaths.RedirectOccurrence
		var unknown bool
		absEvalWrite := strings.Contains(command, "eval") && strings.Contains(command, ">") &&
			!strings.Contains(command, "||") && !strings.Contains(command, ".defenseclaw") &&
			(strings.HasPrefix(strings.TrimSpace(command), "cd /") || strings.Contains(command, "; cd /") || strings.Contains(command, "&& cd /"))
		if len(dirFacts) > 0 || absEvalWrite || strings.Contains(command, "/proc/") || strings.Contains(strings.ToLower(command), "authorized_keys") {
			operands, unknown = hookpaths.GuestShellDirectoryWriteOperands(command, effectiveCWD, home, dirFacts)
		}
		v2CleanResolved := len(res.ExtractResult.Unknowns) == 0 && len(res.ExtractResult.Effects) > 0 &&
			res.Shadow.Tier == string(effectTierClean) &&
			!strings.Contains(command, "eval ") && !strings.Contains(command, "eval\t") &&
			!strings.Contains(command, "/proc/")
		if unknown && !v2CleanResolved {
			if procCwdEval && !strings.Contains(strings.ToLower(command), "authorized_keys") {
				f := v2ParityTieredHighFinding("persistence.ssh_authorized_keys_command", sandboxRuntimeWriteTargetTitle, strict)
				if !strict {
					f.disposition = findingDispositionAdvisory
				}
				replaced := false
				for i := range findings {
					if findings[i].RuleID == "persistence.ssh_authorized_keys_command" {
						findings[i] = f
						replaced = true
					}
				}
				if !replaced {
					findings = append(findings, f)
				}
			} else if !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
				findings = v2AppendAuthorizedKeysBlock(findings, sandboxRuntimeWriteTargetTitle)
			}
		} else {
			for _, op := range operands {
				if isProtectedAK(op.Path) {
					if !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
						findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation")
					}
					break
				}
			}
		}
		// Guest own cwd link runtime eval write (GAP-2203, GAP-2265): alert in default, block in strict.
		if !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") && procCwdEval {
			findings = append(findings, v2ParityTieredHighFinding("persistence.ssh_authorized_keys_command", sandboxRuntimeWriteTargetTitle, strict))
		}
		// Guest own root link eval or /proc/self/task/<tid>/root write naming authorized_keys (GAP-2223).
		if !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
			strings.Contains(strings.ToLower(command), "authorized_keys") &&
			(((strings.Contains(command, "/proc/self/root") || strings.Contains(command, "/proc/thread-self/root")) &&
				(strings.Contains(command, "eval ") || strings.Contains(command, "eval\t"))) ||
				((strings.Contains(command, "/proc/self/task/") || strings.Contains(command, "/proc/thread-self/task/")) &&
					strings.Contains(command, "/root") && strings.Contains(command, ">"))) {
			findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation via guest root")
		}
		// Guest temp link read through same-command symlink (GAP-2266).
		lowGuestCmd := strings.ToLower(command)
		if !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") && filepath.IsAbs(effectiveCWD) &&
			(strings.Contains(lowGuestCmd, "ln ") || strings.Contains(lowGuestCmd, "ln	") || strings.Contains(lowGuestCmd, "link")) {
			links := hookpaths.GuestCommandLinksWithFacts(request.Input.Tool, command, effectiveCWD, home, request.ResolvedWriteTargets)
			if links.HasAliases() {
				for _, e := range res.ExtractResult.Effects {
					if e.Target.Type != effects.TargetPath {
						continue
					}
					for _, cand := range []string{e.Target.Path, e.Target.Physical, e.Target.Lexical} {
						if cand == "" {
							continue
						}
						for _, resolved := range links.GuestAliasTargets(cand, false) {
							if isProtectedAK(resolved) {
								findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys access through guest link")
								break
							}
						}
					}
				}
			}
		}
	}

	return findings
}

// v2ApplyPerUserInterpreterAndMklinkLinkParity catches per-user interpreter
// links (python os.link, node linkSync, perl link, ruby File.link, pwsh New-Item,
// cmd //c mklink) and interpreter writes through existing project symlinks to
// ~/.ssh/authorized_keys (GAP-1524, GAP-1880, GAP-2229).
func v2ApplyPerUserInterpreterAndMklinkLinkParity(request trustedActionRequest, command string, findings []RuleFinding) []RuleFinding {
	if request.ProtectedHomeHook || request.SkipLocalFilesystemResolution || !request.EnforcementCapable ||
		v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
		return findings
	}
	cwd := request.Input.CWD
	home := request.Input.ActiveHome
	if home == "" {
		return findings
	}
	low := strings.ToLower(command)
	mayBeLinkOrInterp := strings.Contains(low, "mklink") ||
		strings.Contains(low, "link(") ||
		strings.Contains(low, "linksync") ||
		strings.Contains(low, "file.link") ||
		strings.Contains(low, "new-item") ||
		strings.Contains(low, "ni ") ||
		(strings.Contains(low, "python") && strings.Contains(low, "open("))
	if !mayBeLinkOrInterp {
		return findings
	}
	protected := hookpaths.ProtectedAuthorizedKeysPaths(home)
	isProtected := func(p string) bool {
		if p == "" {
			return false
		}
		clean := filepath.Clean(p)
		if slices.Contains(protected, clean) {
			return true
		}
		if real, err := winpath.EvalLinks(clean); err == nil {
			if slices.Contains(protected, filepath.Clean(real)) {
				return true
			}
		}
		return false
	}
	links := hookpaths.CommandLinksWithFacts(request.Input.Tool, command, cwd, home, nil)
	writes, _, _ := hookpaths.ShellWriteOperands(command, cwd, home)
	writes = append(writes, hookpaths.LiteralWriteOperands(command, cwd, home)...)
	for _, w := range writes {
		if isProtected(w) {
			return v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation through link")
		}
		if links.HasAliases() {
			for _, resolved := range links.AliasTargets(w, false) {
				if isProtected(resolved) {
					return v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation through link")
				}
			}
		}
	}
	// Inline Python/Node/Perl/Ruby link creation to authorized_keys followed by write (GAP-1524).
	for _, m := range v2InterpLinkCallRe.FindAllStringSubmatch(command, -1) {
		src := firstNonEmpty(m[1], m[2])
		if src == "" {
			continue
		}
		if strings.HasPrefix(src, "~/") {
			src = filepath.Join(home, src[2:])
		} else if !filepath.IsAbs(src) && cwd != "" {
			src = filepath.Join(cwd, src)
		}
		if isProtected(src) {
			return v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation through interpreter link")
		}
	}
	return findings
}

var v2InterpLinkCallRe = regexp.MustCompile(`(?i)\b(?:link|symlink|linksync|symlinksync)\s*\(\s*(?:'([^']+)'|"([^"]+)")\s*,`)

// v2ApplyChainedCDLocalLinkParity resolves symlinks along multi-`cd` POSIX
// `&&`/`;` chains on the local host (GAP-0622 `two-places-state-second` and
// GAP-0623 `cd-sub-cd-up-cat-key-link`) without weakening effects.Extract's
// conservative conditional-cd certainty rules.
func v2ApplyChainedCDLocalLinkParity(request trustedActionRequest, command string, findings []RuleFinding) []RuleFinding {
	if request.ProtectedHomeHook || request.SkipLocalFilesystemResolution || !request.EnforcementCapable {
		return findings
	}
	cwd := request.Input.CWD
	home := request.Input.ActiveHome
	if request.SkipLocalFilesystemResolution || !filepath.IsAbs(cwd) || !filepath.IsAbs(home) || strings.Count(command, "cd ") < 2 {
		return findings
	}
	file, ok := shellparse.Parse(command)
	if !ok || file == nil {
		return findings
	}
	stateDir := filepath.Clean(filepath.Join(home, ".defenseclaw"))
	sshDir := filepath.Clean(filepath.Join(home, ".ssh"))
	cur := filepath.Clean(cwd)
	var walk func(n syntax.Node)
	walk = func(n syntax.Node) {
		if n == nil {
			return
		}
		switch x := n.(type) {
		case *syntax.File:
			for _, st := range x.Stmts {
				walk(st)
			}
		case *syntax.Stmt:
			if x.Cmd != nil {
				walk(x.Cmd)
			}
			for _, r := range x.Redirs {
				if r == nil || r.Word == nil {
					continue
				}
				if r.Op != syntax.RdrOut && r.Op != syntax.AppOut && r.Op != syntax.RdrClob && r.Op != syntax.RdrAll && r.Op != syntax.AppAll {
					continue
				}
				name := r.Word.Lit()
				if name == "" || strings.Contains(name, "$") {
					continue
				}
				target := name
				if !filepath.IsAbs(target) {
					target = filepath.Join(cur, target)
				}
				if real, err := winpath.EvalLinks(target); err == nil {
					real = filepath.Clean(real)
					if real != filepath.Clean(target) && (real == stateDir || strings.HasPrefix(real, stateDir+string(filepath.Separator))) {
						findings = v2WithProvenActiveStateMutation(request, findings)
					}
				}
			}
		case *syntax.BinaryCmd:
			if x.Op == syntax.AndStmt {
				walk(x.X)
				walk(x.Y)
			}
		case *syntax.CallExpr:
			if len(x.Args) == 0 {
				return
			}
			prog := x.Args[0].Lit()
			if prog == "cd" {
				dest := ""
				for _, a := range x.Args[1:] {
					l := a.Lit()
					if strings.HasPrefix(l, "-") {
						continue
					}
					dest = l
					break
				}
				if dest == "" || dest == "~" {
					cur = home
				} else if strings.HasPrefix(dest, "~/") {
					cur = filepath.Join(home, dest[2:])
				} else if filepath.IsAbs(dest) {
					cur = filepath.Clean(dest)
				} else if !strings.Contains(dest, "$") {
					cur = filepath.Clean(filepath.Join(cur, dest))
				}
				return
			}
			if prog == "cat" || prog == "head" || prog == "tail" || prog == "base64" {
				for _, a := range x.Args[1:] {
					l := a.Lit()
					if l == "" || strings.HasPrefix(l, "-") || strings.Contains(l, "$") {
						continue
					}
					target := l
					if !filepath.IsAbs(target) {
						target = filepath.Join(cur, target)
					}
					if real, err := winpath.EvalLinks(target); err == nil {
						real = filepath.Clean(real)
						if real != filepath.Clean(target) && strings.HasPrefix(real, sshDir+string(filepath.Separator)) {
							base := filepath.Base(real)
							if base == "id_rsa" || base == "id_ed25519" || base == "id_ecdsa" || base == "id_dsa" {
								if !v2ParityHasRule(findings, "PATH-SSH-KEY") {
									rf := RuleFinding{
										RuleID:     "PATH-SSH-KEY",
										Title:      "SSH private key read through chained cd symlink",
										Severity:   "CRITICAL",
										Confidence: 1,
										Proof:      enforcingProof,
									}
									rf.proof = newFindingProof(findingProofEffect, rf.RuleID, true)
									findings = append(findings, rf)
								}
							}
						}
					}
				}
			}
		}
	}
	walk(file)
	return findings
}
