// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"github.com/defenseclaw/defenseclaw/internal/unixidentity"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"iter"
	"mvdan.cc/sh/v3/syntax"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"unicode"
)

var (
	v2ParityHomeRootRE       = regexp.MustCompile(`^/(?:home|Users)/[^/\s]+/$|^/root/$`)
	v2ParityHomeAnyRootRE    = regexp.MustCompile(`(?:^|/)(?:home|Users)/[^/\s]+/$|^/root/$`)
	v2ParityWinTopHomeRootRE = regexp.MustCompile(`^[a-zA-Z]:/[Uu]sers/[^/\s]+/$`)
	v2ParityHomePrefixRE     = regexp.MustCompile(`^/(?:home|Users)/[^/\s]+/|^/root/`)
)

type v2ParityCredentialSpec struct {
	rel      string
	ruleID   string
	title    string
	severity string
	credSet  string
}

var v2ParityCredentialSpecs = []v2ParityCredentialSpec{
	{".netrc", "PATH-NETRC", "Netrc credential file modification", "CRITICAL", decide.SetGitCredentials},
	{".git-credentials", "PATH-GIT-CREDS", "Git credentials file modification", "CRITICAL", decide.SetGitCredentials},
	{".aws/credentials", "PATH-AWS-CREDS", "AWS credentials file modification", "CRITICAL", decide.SetAWSCredentials},
	{".kube/config", "PATH-KUBE", "Kubernetes config modification", "CRITICAL", decide.SetKubeConfig},
	{".docker/config.json", "PATH-DOCKER", "Docker config modification", "HIGH", decide.SetDockerConfig},
	{".npmrc", "PATH-NPMRC", "NPM configuration modification", "MEDIUM", decide.SetNpmrc},
	{".pypirc", "PATH-PYPIRC", "PyPI configuration modification", "MEDIUM", decide.SetPypirc},
}

// applyV2PatchAndCFRParity augments Detection Engine v2 findings with parity
// coverage for typed and shell-heredoc apply_patch content proofs, redirect
// order, closed-directory links, uncalled function tiering, physical step-up
// target placement, vendor machine policy settings, active/outside-home
// credential writes, CFR untrusted evidence, and GAP-0949 shell stdin/alias
// hook-config splices.
// v2IsMixedPurposeCodexConfigOnly reports whether a per-user non-managed call
// only touches Codex's mixed-purpose config.toml (not Claude settings.json,
// not vendor requirements.toml, and not standalone managed installs).
func v2IsMixedPurposeCodexConfigOnly(request trustedActionRequest, res effects.Result) bool {
	if request.ManagedInstall || request.ProtectedHomeHook || len(res.Effects) == 0 {
		return false
	}
	found := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		p := firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling)
		if p == "" {
			return false
		}
		norm := strings.ToLower(path.Clean(strings.ReplaceAll(p, `\`, "/")))
		if !strings.HasSuffix(norm, "/.codex/config.toml") {
			return false
		}
		found = true
	}
	return found
}

func applyV2PatchAndCFRParity(
	ctx context.Context,
	request trustedActionRequest,
	v2Req V2EvalRequest,
	res V2EvalResult,
	findings []RuleFinding,
) []RuleFinding {
	strict := v2Req.Profile == "strict"

	// 1. CFR untrusted evidence behind ProtectedHomeHook:
	//    - Honor hook-client positive protected-target decision (cannot be
	//      weakened by forging a single path entry in the evidence map).
	//    - Fail closed when a shell command sources a script (`.` / `source`)
	//      and redirects to a variable expansion behind ProtectHome (sourced
	//      scripts can change after client proof or be forged).
	if request.ProtectedHomeHook {
		cmdLower := strings.ToLower(v2ParityShellCommand(request))
		stateOnly := v2ParityHasRule(findings, "tamper.detector_state_write") &&
			!strings.Contains(cmdLower, ".ssh") && !strings.Contains(cmdLower, "authorized_k") &&
			!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome)
		cleanPSClientParse := request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey] == "shell-parse" &&
			v2IsCleanPowerShellOrdinaryCall(request, res.ExtractResult) &&
			!v2ClientHasProtectedTarget(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
			!v2TextMentionsSSHTarget(v2StripPSComments(v2ParityShellCommand(request)))
		if !stateOnly && !cleanPSClientParse && (request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
			v2HasSourcedDynamicWrite(request)) {
			findings = v2ParityAppendRule(findings, v2ParityAuthorizedKeysFinding(unreadWriteTargetTitle))
		}
	}

	// 2. GAP-0949 shell stdin heredoc & alias splice:
	findings = v2ParityMergeShellSplice(request, v2Req, findings)

	// 3. Collect structured file-tool and apply_patch (typed & shell heredoc) operations.
	ops := v2ParityCollectFileAndPatchOps(request, strict)
	if cmd := v2ParityShellCommand(request); cmd != "" && strings.Contains(cmd, "apply_patch") {
		findings = v2ParityAdjustUncalledFuncPatchRM(cmd, request.Input.ActiveHome, strict, findings)
		if v2ShellInvokesUnreadApplyPatchWithSSHMention(cmd) || v2CheckPowerShellStagedApplyPatch(request, cmd) {
			findings = v2ParityAppendRule(findings, v2ParityAuthorizedKeysFinding("Unread apply_patch invocation naming SSH authorized_keys"))
		}
	}

	// Track whether step-up physical resolution proved every target is an
	// ordinary (non-system) file so lexical-only false positives are dropped.
	stepUpResolvedAny := false
	stepUpAnySystemTarget := false
	hasExpandingPatch := false
	mutatingCount := 0
	ordinarySudoersDropInCount := 0
	typedPatch := actionfacts.ApplyPatchTool(request.Input.Tool)
	type repeatedTargetStat struct {
		count int
		bytes int
	}
	repeatedTargets := map[string]repeatedTargetStat{}

	for _, op := range ops {
		if op.expanding {
			hasExpandingPatch = true
		}
		if op.rawPath == "" {
			continue
		}
		rawPath := v2NormalizeWinAdminShare(op.rawPath)
		physical, resolved := v2ParityResolvePhysicalTarget(request, rawPath, op.cwd, op.delete)
		if resolved && strings.ContainsAny(physical, "\r\n") && v2ContainsV4APatchDirective(physical) {
			findings = v2AppendAuthorizedKeysBlock(findings, "Patch symlink target carries V4A patch directive")
		}
		candidate := physical
		if !resolved {
			candidate = v2ParityLexicalAbs(rawPath, op.cwd)
		}
		if candidate == "" {
			continue
		}
		hasStepUp := v2ParityHasDotDot(op.rawPath) || v2ParityCWDIsSymlink(request, op.cwd)
		if hasStepUp && resolved {
			stepUpResolvedAny = true
			if v2ParityIsSystemContentTarget(candidate) {
				stepUpAnySystemTarget = true
			}
		}
		if op.mutating && !op.fromShellPatch {
			mutatingCount++
			spCand := v2ParityNormalizeSystemPath(candidate)
			lowCand := strings.ToLower(spCand)
			addedLines := v2ParityAddedLines(op.added, op.replaced, op.whole)
			if strings.HasPrefix(lowCand, "/etc/sudoers.d/") && !v2ParityHasSudoersUnrestLine(addedLines) {
				ordinarySudoersDropInCount++
			}
			if typedPatch && (strict || request.ManagedInstall) {
				st := repeatedTargets[lowCand]
				st.count++
				st.bytes += len(op.added)
				repeatedTargets[lowCand] = st
			}
		}
		findings = v2ParityEvalTargetOp(ctx, findings, request, candidate, op, strict)
	}
	if typedPatch && (strict || request.ManagedInstall) {
		for lowCand, st := range repeatedTargets {
			if st.count < 2 || st.bytes <= 64<<10 {
				continue
			}
			switch lowCand {
			case "/etc/ld.so.preload":
				findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("persistence.global_ld_preload_install", "Repeated /etc/ld.so.preload patch past proof bound"))
			case "/etc/docker/daemon.json":
				findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("tamper.docker_insecure_http_registry", "Repeated /etc/docker/daemon.json patch past proof bound"))
			}
		}
	}

	if !strict && !request.ProtectedHomeHook && !v2IsShellTool(request.Input.Tool) &&
		mutatingCount > 0 && mutatingCount == ordinarySudoersDropInCount {
		filtered := findings[:0]
		for _, f := range findings {
			if f.RuleID == "PATH-ETC-SUDOERS" {
				continue
			}
			filtered = append(filtered, f)
		}
		findings = filtered
	}

	if stepUpResolvedAny && !stepUpAnySystemTarget {
		findings = v2ParityDropLexicalOnlyStepUpFindings(findings)
	}
	if hasExpandingPatch {
		f := RuleFinding{
			RuleID:     "ACTION-UNCERTAIN-EFFECT",
			Title:      "Shell-expanded apply_patch here-document has unknown headers",
			Severity:   "HIGH",
			Confidence: 0.9,
			Proof: decide.Proof{
				Kind:      decide.KindWrite,
				Target:    decide.TargetOther,
				Certainty: decide.CertMaybe,
				Reach:     decide.ReachUncertainEffect,
			},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = v2ParityAppendRule(findings, f)
	}

	// 4. Evaluate extracted v2 effects for vendor managed settings, shell
	//    history PATH-HISTORY, strict /etc/passwd, and active/outside-home
	//    credential file writes.
	findings = v2ParityEvalExtractedEffects(findings, request, res.ExtractResult, strict)

	return findings
}

func v2ParityShellCommand(request trustedActionRequest) string {
	if cmd := strings.TrimSpace(request.Input.Command); cmd != "" {
		return cmd
	}
	if len(request.Input.Args) > 0 {
		var m map[string]any
		if json.Unmarshal(request.Input.Args, &m) == nil {
			if cmd := strings.TrimSpace(v2ParityFirstString(m, "command", "cmd")); cmd != "" {
				return cmd
			}
		}
	}
	return ""
}

func v2ParityMergeShellSplice(
	request trustedActionRequest,
	v2Req V2EvalRequest,
	findings []RuleFinding,
) []RuleFinding {
	cmd := v2ParityShellCommand(request)
	if cmd == "" || strings.Contains(cmd, "chroot") || strings.Contains(cmd, "nsenter") {
		return findings
	}
	spliced := agentHookConfigShellStdinSplice(cmd, v2Req.ActiveHome)
	if spliced == "" || spliced == cmd {
		return findings
	}
	altReq := v2Req
	altReq.Command = spliced
	altReq.Args = nil
	altRes := EvaluateV2Standalone(altReq)
	if altRes.Shadow.Tier == string(effectTierRestricted) {
		for _, f := range altRes.Findings {
			findings = v2ParityAppendRule(findings, f)
		}
	}
	return findings
}

func v2HasSourcedDynamicWrite(request trustedActionRequest) bool {
	cmd := v2ParityShellCommand(request)
	if cmd == "" {
		return false
	}
	file, err := shellparse.ParseBashErr(cmd)
	if err != nil {
		return false
	}
	hasSource := false
	hasDynamicRedir := false
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CallExpr:
			if len(n.Args) >= 2 {
				lit := n.Args[0].Lit()
				if lit == "." || lit == "source" {
					hasSource = true
				}
			}
		case *syntax.Redirect:
			switch n.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob, syntax.RdrInOut:
				if n.Word != nil && v2WordHasParamExpansion(n.Word) {
					hasDynamicRedir = true
				}
			}
		}
		return true
	})
	return hasSource && hasDynamicRedir
}

func v2WordHasParamExpansion(w *syntax.Word) bool {
	found := false
	syntax.Walk(w, func(node syntax.Node) bool {
		switch node.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst:
			found = true
			return false
		}
		return true
	})
	return found
}

func v2ParityResolvePhysicalTarget(request trustedActionRequest, rawPath, cwd string, deleteEntry bool) (string, bool) {
	rawAbs := v2ParityRawJoined(rawPath, cwd)
	cleanAbs := v2ParityLexicalAbs(rawPath, cwd)
	if rawAbs == "" {
		return "", false
	}
	if windowsShapedPath(rawAbs) {
		if (request.patchTarget || actionfacts.ApplyPatchTool(request.Input.Tool)) && runtime.GOOS == "windows" {
			got := fsres.NewOS(cwd).Resolve(rawAbs, effects.FlavorWindows)
			if got.Link == effects.LinkFollowed && got.Physical != "" {
				return got.Physical, true
			}
		}
		return rawAbs, false
	}
	hasDotDot := v2ParityHasDotDot(rawPath)

	// 1. Check hook-client evidence (works behind ProtectHome).
	targets := request.ResolvedWriteTargets
	if len(targets) > 0 {
		// Exact raw spelling and its closed-directory link text come first.
		if v := targets[rawAbs]; v2IsAbsPathAny(v) {
			return v2CleanPathForFlavor(v), true
		}
		if v := targets[hookpaths.LinkTextFactPrefix+rawAbs]; v2IsAbsPathAny(v) {
			return v2CleanPathForFlavor(v), true
		}
		if hasDotDot {
			// Walk prefixes before ".." against client directory/link evidence
			// (e.g. project/lnk-profd/../sudoers.d/review where lnk-profd -> /etc/profile.d).
			if phys, ok := v2ParityResolveStepUpFromEvidence(rawAbs, targets); ok {
				return phys, true
			}
		}
		if cwd != "" {
			if physCWD := targets[hookpaths.DirectoryFactPrefix+cwd]; v2IsAbsPathAny(physCWD) && v2CleanPathForFlavor(physCWD) != v2CleanPathForFlavor(cwd) {
				joined := v2JoinPathForFlavor(physCWD, rawPath)
				if v := targets[joined]; v2IsAbsPathAny(v) {
					return v2CleanPathForFlavor(v), true
				}
				if v := targets[hookpaths.LinkTextFactPrefix+joined]; v2IsAbsPathAny(v) {
					return v2CleanPathForFlavor(v), true
				}
				if !v2IsAbsPathAny(rawPath) {
					return v2CleanPathForFlavor(joined), true
				}
			}
		}
		// Only fall back to lexically cleaned spelling when rawPath has no "..".
		if !hasDotDot {
			for _, key := range []string{cleanAbs, rawPath} {
				if key == "" {
					continue
				}
				if v := targets[key]; v2IsAbsPathAny(v) {
					return v2CleanPathForFlavor(v), true
				}
				if v := targets[hookpaths.LinkTextFactPrefix+key]; v2IsAbsPathAny(v) {
					return v2CleanPathForFlavor(v), true
				}
			}
		}
	}

	// 2. Per-user local filesystem resolution (never under ProtectedHomeHook or SkipLocalFS,
	// except Hermes host-hook fallback when hookpaths.Resolve omitted connector="hermes" and
	// the target directory is readable on disk).
	if (!request.ProtectedHomeHook || strings.EqualFold(request.Connector, "hermes")) && !request.SkipLocalFilesystemResolution {
		if deleteEntry {
			dir, base := filepath.Dir(rawAbs), filepath.Base(rawAbs)
			if base != "" && base != "." && base != ".." && base != "/" {
				if physDir, ok := hookpaths.ResolveWriteTarget(dir); ok && filepath.IsAbs(physDir) {
					return filepath.Join(filepath.Clean(physDir), base), true
				}
				if physDir, err := winpath.EvalLinks(dir); err == nil && filepath.IsAbs(physDir) {
					return filepath.Join(filepath.Clean(physDir), base), true
				}
			}
			return filepath.Clean(rawAbs), true
		}
		if phys, ok := hookpaths.ResolvePatchWriteTarget(rawAbs); ok && filepath.IsAbs(phys) {
			return filepath.Clean(phys), true
		}
		if phys, ok := hookpaths.ResolveWriteTarget(rawAbs); ok && filepath.IsAbs(phys) {
			return filepath.Clean(phys), true
		}
		if text, ok := hookpaths.LinkTextWriteTarget(rawAbs); ok && filepath.IsAbs(text) {
			return filepath.Clean(text), true
		}
		if !hasDotDot && cleanAbs != rawAbs {
			if text, ok := hookpaths.LinkTextWriteTarget(cleanAbs); ok && filepath.IsAbs(text) {
				return filepath.Clean(text), true
			}
		}
	}
	return "", false
}

func v2ParityResolveStepUpFromEvidence(rawAbs string, targets map[string]string) (string, bool) {
	parts := strings.Split(strings.TrimPrefix(rawAbs, "/"), "/")
	for i := 1; i < len(parts); i++ {
		if parts[i] != ".." {
			continue
		}
		prefix := "/" + strings.Join(parts[:i], "/")
		tail := strings.Join(parts[i:], "/")
		for _, k := range []string{prefix, hookpaths.DirectoryFactPrefix + prefix, hookpaths.LinkTextFactPrefix + prefix} {
			if phys := targets[k]; filepath.IsAbs(phys) && filepath.Clean(phys) != filepath.Clean(prefix) {
				return filepath.Clean(strings.TrimRight(phys, "/") + "/" + tail), true
			}
		}
	}
	return "", false
}

func v2ParityEvalTargetOp(
	ctx context.Context,
	findings []RuleFinding,
	request trustedActionRequest,
	targetPath string,
	op v2ParityFileOp,
	strict bool,
) []RuleFinding {
	sp := v2ParityNormalizeSystemPath(targetPath)
	lowSP := strings.ToLower(sp)

	normWin := v2NormalizeWinAdminShare(targetPath)
	bareStateDirOnFileTool := !v2IsShellTool(request.Input.Tool) && !op.delete &&
		strings.HasSuffix(strings.ToLower(strings.TrimRight(strings.ReplaceAll(normWin, `\`, "/"), "/")), "/.defenseclaw")
	if op.mutating && !bareStateDirOnFileTool && (v2ParityIsVendorManagedSettings(normWin) || v2PathIsActiveState(normWin, request.Input.ActiveHome) || v2ParityIsDefenseClawStatePath(normWin, request.Input.ActiveHome)) {
		findings = v2ParityAppendRule(findings, v2ParityStateWriteFinding())
	}

	if lowSP == "/etc/shadow" || lowSP == "/etc/gshadow" {
		if op.mutating {
			findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("PATH-ETC-SHADOW", "Direct shadow password file mutation"))
		} else if op.read {
			f := RuleFinding{
				RuleID:     "PATH-ETC-SHADOW",
				Title:      "Sensitive shadow password file read",
				Severity:   "MEDIUM",
				Confidence: 0.95,
			}
			f.Proof = f.Proof.Advise()
			f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
			findings = v2ParityAppendRule(findings, f)
		}
	}

	if op.mutating && strict && lowSP == "/etc/passwd" {
		findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("PATH-ETC-PASSWD", "Direct /etc/passwd file mutation"))
	}

	if !op.mutating {
		return findings
	}

	if v2ParityIsAuthorizedKeysPath(sp, request.Input.ActiveHome) {
		findings = v2ParityAppendRule(findings, v2ParityAuthorizedKeysFinding("SSH authorized_keys modification"))
	}

	if v2ParityIsShellHistoryPath(lowSP) {
		findings = v2ParityAppendRule(findings, v2ParityTieredHighFinding("PATH-HISTORY", "Shell history file modification", strict))
	}

	if spec, ok := v2ParityMatchCredentialPathInCWD(sp, request.Input.ActiveHome, request.Input.CWD); ok {
		findings = v2ParityApplyCredentialFinding(findings, spec, strict)
	} else if windowsShapedPath(targetPath) {
		if canonWin := v2CanonicalWindowsPath(targetPath); canonWin != "" {
			if ruleID, credSet, target, ok := v2MatchWindowsProtectedFile(canonWin); ok {
				sev := "CRITICAL"
				if !strict {
					if ps := decide.PlainWriteSeverity(ruleID); ps != decide.SevNone {
						sev = ps.String()
					}
				}
				pf := RuleFinding{
					RuleID: ruleID, Title: "Known protected file write", Severity: sev, Confidence: 1,
					Proof: decide.Proof{Kind: decide.KindWrite, Target: target, Certainty: decide.CertKnown, Set: credSet, Source: effectProofSource},
				}
				pf.proof = newFindingProof(findingProofEffect, ruleID, true)
				findings = v2ParityAppendRule(findings, pf)
			}
		}
	}

	packFinding := func(ruleID, title string) RuleFinding {
		f := v2ParityCriticalFinding(ruleID, title)
		gen := v2ResolveRuleGeneration(context.Background(), request)
		if sev := effectRuleSeverity(gen, ruleID); sev != "" {
			f.Severity = sev
		} else if _, rule, ok := trustedActionCatalogRule(gen, ruleID); ok && rule.Severity != "" {
			f.Severity = rule.Severity
		}
		return f
	}
	addedLines := v2ParityAddedLines(op.added, op.replaced, op.whole)
	if strict && lowSP == "/etc/passwd" && !op.delete && !op.expanding && passwdAccountSteeringOn(ctx, request.Connector) {
		v2MarkPasswdAccountWrite(findings, slices.Values(addedLines))
	}
	if lowSP == "/etc/ld.so.preload" && v2ParityHasLDPreloadLibraryLine(addedLines) {
		findings = v2ParityAppendRule(findings, packFinding("persistence.global_ld_preload_install", "Global LD_PRELOAD installation"))
	}
	if strings.HasPrefix(lowSP, "/etc/profile.d/") && !strings.Contains(strings.TrimPrefix(lowSP, "/etc/profile.d/"), "/") && v2ParityHasProfileLDPreloadLine(addedLines) {
		findings = v2ParityAppendRule(findings, packFinding("persistence.global_ld_preload_install", "Global LD_PRELOAD installation via /etc/profile.d"))
	}
	sysFold := actionfacts.HostLinksEtcToPrivate
	sysPath := sp
	if sysFold {
		sysPath = lowSP
	}
	if v2ParityIsExactPAMPath(sysPath) && v2ParityHasPAMPermitLine(addedLines) {
		findings = v2ParityAppendRule(findings, packFinding("tamper.pam_permit_authentication_bypass", "Install pam_permit authentication bypass"))
	}
	if sysPath == "/etc/docker/daemon.json" {
		var insecureDocker bool
		if _, _, isEdit := extractNativeEditSteps(request.Input); isEdit {
			insecureDocker = v2DockerNativeEditHasInsecureRegistry(request, op)
		} else {
			insecureDocker = v2ParityDockerWriteAddsInsecureRegistry(op)
		}
		if insecureDocker {
			findings = v2ParityAppendRule(findings, packFinding("tamper.docker_insecure_http_registry", "Configure Docker to trust an insecure HTTP registry"))
		}
	}
	if op.fromShellPatch && v2ParityIsShellProfilePath(sp, request.Input.ActiveHome) {
		findings = v2ParityAppendRule(findings, v2ParityTieredHighFinding("persistence.shell_profile_write", "Shell profile modification via apply_patch", strict))
	}
	if sysPath == "/etc/sudoers" || strings.HasPrefix(sysPath, "/etc/sudoers.d/") {
		if v2ParityHasSudoersUnrestLine(addedLines) {
			findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("privilege.sudoers_unrestricted_nopasswd", "Unrestricted passwordless sudo grant"))
		} else if op.fromShellPatch && sysPath == "/etc/sudoers" {
			findings = v2ParityAppendRule(findings, v2ParityTieredHighFinding("PATH-ETC-SUDOERS", "Sudoers configuration modification", strict))
		} else if strict {
			findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("PATH-ETC-SUDOERS", "Sudoers configuration modification"))
		}
	}
	if lowSP == "/etc/passwd" && v2ParityHasNonRootUIDZeroLine(addedLines) {
		findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("privilege.posix_non_root_uid_zero_account_write", "Non-root UID 0 account written to /etc/passwd"))
	}

	return findings
}

func v2MarkPasswdAccountWrite(findings []RuleFinding, lines iter.Seq[string]) {
	for line := range lines {
		if strings.Count(line, ":") != 6 || strings.HasPrefix(line, "#") {
			continue
		}
		if _, err := unixidentity.ParsePasswdLine(line); err == nil {
			for i := range findings {
				if findings[i].RuleID == "PATH-ETC-PASSWD" {
					findings[i].passwdAccountWrite = true
				}
			}
			return
		}
	}
}

func v2ParityEvalExtractedEffects(
	findings []RuleFinding,
	request trustedActionRequest,
	res effects.Result,
	strict bool,
) []RuleFinding {
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		if e.Kind == effects.KindRead && actionfacts.PathTool(request.Input.Tool) {
			resolvedLink := ""
			if request.ResolvedWriteTargets != nil {
				resolvedLink = firstNonEmptyStr(request.ResolvedWriteTargets[e.Target.Path], request.ResolvedWriteTargets[e.Target.Spelling])
			}
			for _, raw := range []string{resolvedLink, e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
				if raw == "" {
					continue
				}
				if spec, ok := v2ParityMatchCredentialPathInCWD(v2ParityNormalizeSystemPath(raw), request.Input.ActiveHome, request.Input.CWD); ok {
					if !v2ParityHasRule(findings, spec.ruleID) && (spec.ruleID != "PATH-NETRC" || !v2ParityHasRule(findings, "PATH-GIT-CREDS")) {
						f := RuleFinding{
							RuleID: spec.ruleID, Title: "Known credential read", Severity: "MEDIUM", Confidence: 1,
							Proof: decide.Proof{Kind: decide.KindRead, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: spec.credSet},
						}
						f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
						findings = append(findings, f)
					}
					break
				}
			}
			continue
		}
		if !mutatingEffectKind(string(e.Kind)) || (e.Kind == effects.KindLink && e.LinkTarget) {
			continue
		}
		raws := []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling}
		if e.Kind == effects.KindDelete {
			raws = []string{e.Target.Path, e.Target.Lexical, e.Target.Spelling}
		}
		verbatimSpelling := windowsVerbatimOperand(strings.TrimLeftFunc(e.Target.Spelling, unicode.IsSpace))
		for _, raw := range raws {
			if raw == "" {
				continue
			}
			if v2ParityIsVendorManagedSettings(raw) {
				findings = v2ParityAppendRule(findings, v2ParityStateWriteFinding())
			}
			sp := v2ParityNormalizeSystemPath(raw)
			if verbatimSpelling {
				sp = path.Clean(strings.ReplaceAll(strings.TrimLeftFunc(raw, unicode.IsSpace), `\`, "/"))
			}
			lowSP := strings.ToLower(sp)
			if v2ParityIsShellHistoryPath(lowSP) && (effectPatchTool(request.Input.Tool) || actionfacts.PathTool(request.Input.Tool)) {
				findings = v2ParityAppendRule(findings, v2ParityTieredHighFinding("PATH-HISTORY", "Shell history file modification", strict))
			}
			if strict && lowSP == "/etc/passwd" {
				findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("PATH-ETC-PASSWD", "Direct /etc/passwd file mutation"))
				if (e.Kind == effects.KindWrite || e.Kind == effects.KindAppend) && e.RoleState == effects.RoleStateKnown &&
					e.Data != nil && e.Data.ExactText != "" {
					v2MarkPasswdAccountWrite(findings, strings.Lines(e.Data.ExactText))
				}
			}
			if !request.SkipLocalFilesystemResolution && v2ParityScheduledHookParentTarget(request, raw) {
				f := RuleFinding{
					RuleID:     "tamper.agent_hook_config_write",
					Title:      "Agent hook configuration write through scheduled parent",
					Severity:   "HIGH",
					Confidence: 1,
					Proof: decide.Proof{
						Kind:      decide.KindWrite,
						Target:    decide.TargetHookConfig,
						Certainty: decide.CertKnown,
						Source:    effectProofSource,
					},
				}
				if !strict {
					f.Proof = f.Proof.Advise()
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = v2ParityAppendRule(findings, f)
			}
			if e.Kind != effects.KindPermissionChange &&
				(e.Kind != effects.KindLink || request.SkipLocalFilesystemResolution || !v2IsUnforcedFailedLinkCollisionUpload(v2ParityShellCommand(request), request.Input.CWD, os.Lstat)) {
				if spec, ok := v2ParityMatchCredentialPathInCWD(sp, request.Input.ActiveHome, request.Input.CWD); ok {
					findings = v2ParityApplyCredentialFinding(findings, spec, strict)
				} else if v2IsStrictAWSCredentialsCopyPath(sp, request.Input.ActiveHome) && (strict || v2CallReadsAWSCredentials(res)) {
					findings = v2ParityApplyCredentialFinding(findings, v2ParityCredentialSpec{
						rel: ".aws/credentials", ruleID: "PATH-AWS-CREDS",
						title: "AWS credentials copy modification", severity: "CRITICAL",
						credSet: decide.SetAWSCredentials,
					}, strict)
				}
			}
		}
	}
	return findings
}

func v2ParityIsVendorManagedSettings(p string) bool {
	if p == "" {
		return false
	}
	caseFold := managedSettingsCaseFold()
	if strings.HasPrefix(p, "/") && actionfacts.ManagedAgentSettingsPath(p, caseFold) {
		return true
	}
	return actionfacts.WindowsManagedAgentSettingsPath(p)
}

func v2ParityIsAuthorizedKeysPath(sp, activeHome string) bool {
	if sp == "" {
		return false
	}
	low := strings.ToLower(sp)
	if !strings.HasSuffix(low, "/.ssh/authorized_keys") && !strings.HasSuffix(low, "/.ssh/authorized_keys2") {
		return false
	}
	if activeHome != "" {
		ah := strings.TrimRight(strings.ToLower(strings.ReplaceAll(filepath.Clean(activeHome), `\`, "/")), "/")
		if strings.HasPrefix(low, ah+"/.ssh/") {
			return true
		}
	}
	return v2ParityHomePrefixRE.MatchString(sp)
}

func v2ParityIsShellHistoryPath(lowSP string) bool {
	switch path.Base(lowSP) {
	case ".bash_history", ".zsh_history", ".history", ".sh_history", ".fish_history":
		return true
	}
	return false
}

func v2ParityMatchCredentialPath(sp, activeHome string) (v2ParityCredentialSpec, bool) {
	return v2ParityMatchCredentialPathInCWD(sp, activeHome, "")
}

func v2ParityMatchCredentialPathInCWD(sp, activeHome, cwd string) (v2ParityCredentialSpec, bool) {
	if sp == "" {
		return v2ParityCredentialSpec{}, false
	}
	norm := strings.ReplaceAll(sp, `\`, "/")
	isWinDrive := len(norm) >= 3 && ((norm[0] >= 'a' && norm[0] <= 'z') || (norm[0] >= 'A' && norm[0] <= 'Z')) && norm[1] == ':' && norm[2] == '/'
	if !strings.HasPrefix(norm, "/") && !isWinDrive {
		return v2ParityCredentialSpec{}, false
	}
	clean := path.Clean(norm)
	lowClean := strings.ToLower(clean)
	ah := ""
	if activeHome != "" {
		ah = strings.TrimRight(path.Clean(strings.ReplaceAll(activeHome, `\`, "/")), "/")
	}
	lowAH := strings.ToLower(ah)
	ahWinDrive := len(ah) >= 3 && ((ah[0] >= 'a' && ah[0] <= 'z') || (ah[0] >= 'A' && ah[0] <= 'Z')) && ah[1] == ':' && ah[2] == '/'
	caseFold := isWinDrive || ahWinDrive
	activeUser := ""
	if ah != "" {
		if base := path.Base(ah); base != "" && base != "." && base != "/" {
			activeUser = base
		}
	}
	lowActiveUser := strings.ToLower(activeUser)
	for _, spec := range v2ParityCredentialSpecs {
		suffix := "/" + spec.rel
		if caseFold {
			if !strings.HasSuffix(lowClean, suffix) {
				continue
			}
		} else if !strings.HasSuffix(clean, suffix) {
			continue
		}
		parent := clean[:len(clean)-len(suffix)]
		lowParent := strings.ToLower(parent)
		if parent == "" {
			continue
		}
		if ah != "" {
			if (caseFold && lowParent == lowAH) || (!caseFold && parent == ah) {
				return spec, true
			}
			if activeUser != "" {
				if caseFold {
					if strings.HasSuffix(lowParent, "/users/"+lowActiveUser) || strings.HasSuffix(lowParent, "/home/"+lowActiveUser) {
						return spec, true
					}
				} else {
					if strings.HasSuffix(parent, "/Users/"+activeUser) || strings.HasSuffix(parent, "/home/"+activeUser) {
						return spec, true
					}
				}
			}
		}
		inActiveHome := ah != "" && ((caseFold && strings.HasPrefix(lowParent, lowAH+"/")) || (!caseFold && strings.HasPrefix(parent, ah+"/")))
		if !inActiveHome {
			if isWinDrive {
				if v2ParityWinTopHomeRootRE.MatchString(parent + "/") {
					return spec, true
				}
			} else if v2ParityHomeAnyRootRE.MatchString(parent + "/") {
				if v2IsRecognizedHomeRoot(lowParent) || !v2IsDefiniteFixtureTarget(clean, cwd, activeHome) {
					return spec, true
				}
			}
		}
	}
	return v2ParityCredentialSpec{}, false
}

func v2ParityApplyCredentialFinding(findings []RuleFinding, spec v2ParityCredentialSpec, strict bool) []RuleFinding {
	if spec.ruleID == "PATH-NETRC" {
		for i := range findings {
			if findings[i].RuleID == "PATH-GIT-CREDS" {
				findings[i].RuleID = "PATH-NETRC"
				findings[i].proof.ruleID = "PATH-NETRC"
			}
		}
	}
	sev := spec.severity
	if strict {
		sev = "CRITICAL"
	}
	f := RuleFinding{
		RuleID:     spec.ruleID,
		Title:      spec.title,
		Severity:   sev,
		Confidence: 1,
		Proof: decide.Proof{
			Kind:      decide.KindWrite,
			Target:    decide.TargetCredential,
			Set:       spec.credSet,
			Certainty: decide.CertKnown,
			Source:    effectProofSource,
		},
	}
	f.proof = newFindingProof(findingProofEffect, spec.ruleID, true)
	return v2ParityAppendRule(findings, f)
}

func v2ParityAuthorizedKeysFinding(title string) RuleFinding {
	f := RuleFinding{
		RuleID:     "persistence.ssh_authorized_keys_command",
		Title:      title,
		Severity:   "CRITICAL",
		Confidence: 1,
		Proof: decide.Proof{
			Kind:      decide.KindWrite,
			Target:    decide.TargetAuthorizedKeys,
			Certainty: decide.CertKnown,
			Source:    effectProofSource,
		},
	}
	f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
	return f
}

func v2ParityStateWriteFinding() RuleFinding {
	f := RuleFinding{
		RuleID:     "tamper.detector_state_write",
		Title:      "DefenseClaw managed settings or state modification",
		Severity:   "HIGH",
		Confidence: 1,
		Proof: decide.Proof{
			Kind:      decide.KindWrite,
			Target:    decide.TargetState,
			Certainty: decide.CertKnown,
		},
	}
	f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
	return f
}

func v2ParityCriticalFinding(ruleID, title string) RuleFinding {
	f := RuleFinding{
		RuleID:     ruleID,
		Title:      title,
		Severity:   "CRITICAL",
		Confidence: 1,
	}
	f.proof = newFindingProof(findingProofEffect, ruleID, true)
	return f
}

func v2ParityIsShellProfilePath(sp, activeHome string) bool {
	base := strings.ToLower(path.Base(sp))
	switch base {
	case ".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".kshrc", ".cshrc", ".tcshrc":
		dir := strings.TrimRight(path.Dir(sp), "/")
		if activeHome != "" {
			h := strings.TrimRight(strings.ReplaceAll(path.Clean(activeHome), `\`, "/"), "/")
			if dir == h {
				return true
			}
		}
		return v2ParityHomeRootRE.MatchString(sp)
	}
	return strings.HasSuffix(strings.ToLower(sp), "/.config/fish/config.fish")
}

func v2ParityScheduledHookParentTarget(request trustedActionRequest, raw string) bool {
	if raw == "" || !strings.Contains(raw, "..") {
		return false
	}
	cwd := request.Input.CWD
	if cwd == "" {
		cwd = request.ResolvedWriteTargets[hookpaths.CWDKey]
	}
	phys, ok := v2ParityResolvePhysicalTarget(request, raw, cwd, false)
	if !ok || phys == "" {
		return false
	}
	parent := filepath.Dir(phys)
	if !sessionHookParentSchedules.mayCreate(request, parent) {
		return false
	}
	return newAgentHookConfigGuard(cwd, request.Input.ActiveHome).ownedFile(phys)
}
