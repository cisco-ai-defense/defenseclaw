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
) []RuleFinding {
	if !request.EnforcementCapable {
		return findings
	}
	home := firstNonEmpty(request.Input.ActiveHome, v2Req.ActiveHome)
	guestCWD := request.SandboxGuestCWD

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
				"tamper.detector_state_write",
				"tamper.agent_hook_config_write",
				"PATH-ETC-SUDOERS",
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
	}

	// Align sandbox guest shell profile writes (e.g. cd ../sandbox && echo x >> .profile)
	// when unresolvable guest .. steps downgraded the write to ACTION-UNCERTAIN-EFFECT.
	strict := v2ProfileForRequest(request) == "strict"
	if request.sandboxGuest && v2ParityHasRule(findings, "ACTION-UNCERTAIN-EFFECT") && !v2ParityHasRule(findings, "persistence.shell_profile_write") {
		profileTouched := effectSetContains(res.Shadow.Sets, effectrules.SetShellRC)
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
		procCwdEval := (strings.Contains(command, "/proc/self/cwd") || strings.Contains(command, "/proc/1/cwd")) &&
			(strings.Contains(command, "eval ") || strings.Contains(command, "eval\t"))
		operands, unknown := hookpaths.GuestShellDirectoryWriteOperands(command, effectiveCWD, home, dirFacts)
		if unknown {
			if !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
				if procCwdEval {
					findings = append(findings, v2ParityTieredHighFinding("persistence.ssh_authorized_keys_command", sandboxRuntimeWriteTargetTitle, strict))
				} else {
					findings = v2AppendAuthorizedKeysBlock(findings, sandboxRuntimeWriteTargetTitle)
				}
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
		// Guest own root link eval write naming authorized_keys (GAP-2223).
		if !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
			(strings.Contains(command, "/proc/self/root") || strings.Contains(command, "/proc/thread-self/root")) &&
			(strings.Contains(command, "eval ") || strings.Contains(command, "eval\t")) &&
			strings.Contains(strings.ToLower(command), "authorized_keys") {
			findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation via guest root")
		}
		// Guest temp link read through same-command symlink (GAP-2266).
		if !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") && filepath.IsAbs(effectiveCWD) {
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
		if real, err := filepath.EvalSymlinks(clean); err == nil {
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
