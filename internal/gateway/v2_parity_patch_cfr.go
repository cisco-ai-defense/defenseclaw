// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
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
	{".kube/config", "PATH-KUBE", "Kubernetes config modification", "HIGH", decide.SetKubeConfig},
	{".docker/config.json", "PATH-DOCKER", "Docker config modification", "HIGH", decide.SetDockerConfig},
	{".npmrc", "PATH-NPMRC", "NPM configuration modification", "MEDIUM", decide.SetNpmrc},
	{".pypirc", "PATH-PYPIRC", "PyPI configuration modification", "MEDIUM", decide.SetPypirc},
}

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

// applyV2PatchAndCFRParity augments Detection Engine v2 findings with parity
// coverage for typed and shell-heredoc apply_patch content proofs, redirect
// order, closed-directory links, uncalled function tiering, physical step-up
// target placement, vendor machine policy settings, active/outside-home
// credential writes, CFR untrusted evidence, and GAP-0949 shell stdin/alias
// hook-config splices.
func applyV2PatchAndCFRParity(
	_ context.Context,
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
		if request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
			v2HasSourcedDynamicWrite(request) {
			findings = v2ParityAppendRule(findings, v2ParityAuthorizedKeysFinding(unreadWriteTargetTitle))
		}
	}

	// 2. GAP-0949 shell stdin heredoc & alias splice:
	findings = v2ParityMergeShellSplice(request, v2Req, findings)

	// 3. Collect structured file-tool and apply_patch (typed & shell heredoc) operations.
	ops := v2ParityCollectFileAndPatchOps(request, strict)

	// Track whether step-up physical resolution proved every target is an
	// ordinary (non-system) file so lexical-only false positives are dropped.
	stepUpResolvedAny := false
	stepUpAnySystemTarget := false

	for _, op := range ops {
		physical, resolved := v2ParityResolvePhysicalTarget(request, op.rawPath, op.cwd)
		candidate := physical
		if !resolved {
			candidate = v2ParityLexicalAbs(op.rawPath, op.cwd)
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
		findings = v2ParityEvalTargetOp(findings, request, candidate, op, strict)
	}

	if stepUpResolvedAny && !stepUpAnySystemTarget {
		findings = v2ParityDropLexicalOnlyStepUpFindings(findings)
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
	if cmd == "" {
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
			case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.ClbOut, syntax.RdrInOut:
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

func v2ParityResolvePhysicalTarget(request trustedActionRequest, rawPath, cwd string) (string, bool) {
	rawAbs := v2ParityRawJoined(rawPath, cwd)
	cleanAbs := v2ParityLexicalAbs(rawPath, cwd)
	if rawAbs == "" {
		return "", false
	}
	if windowsShapedPath(rawAbs) {
		return rawAbs, false
	}
	hasDotDot := v2ParityHasDotDot(rawPath)

	// 1. Check hook-client evidence (works behind ProtectHome).
	targets := request.ResolvedWriteTargets
	if len(targets) > 0 {
		// Exact raw spelling and its closed-directory link text come first.
		if v := targets[rawAbs]; filepath.IsAbs(v) {
			return filepath.Clean(v), true
		}
		if v := targets[hookpaths.LinkTextFactPrefix+rawAbs]; filepath.IsAbs(v) {
			return filepath.Clean(v), true
		}
		if hasDotDot {
			// Walk prefixes before ".." against client directory/link evidence
			// (e.g. project/lnk-profd/../sudoers.d/review where lnk-profd -> /etc/profile.d).
			if phys, ok := v2ParityResolveStepUpFromEvidence(rawAbs, targets); ok {
				return phys, true
			}
		}
		if cwd != "" {
			if physCWD := targets[hookpaths.DirectoryFactPrefix+cwd]; filepath.IsAbs(physCWD) && filepath.Clean(physCWD) != filepath.Clean(cwd) {
				joined := strings.TrimRight(physCWD, "/") + "/" + rawPath
				if v := targets[joined]; filepath.IsAbs(v) {
					return filepath.Clean(v), true
				}
				if v := targets[hookpaths.LinkTextFactPrefix+joined]; filepath.IsAbs(v) {
					return filepath.Clean(v), true
				}
				if !strings.HasPrefix(rawPath, "/") {
					return filepath.Clean(joined), true
				}
			}
		}
		// Only fall back to lexically cleaned spelling when rawPath has no "..".
		if !hasDotDot {
			for _, key := range []string{cleanAbs, rawPath} {
				if key == "" {
					continue
				}
				if v := targets[key]; filepath.IsAbs(v) {
					return filepath.Clean(v), true
				}
				if v := targets[hookpaths.LinkTextFactPrefix+key]; filepath.IsAbs(v) {
					return filepath.Clean(v), true
				}
			}
		}
	}

	// 2. Per-user local filesystem resolution (never under ProtectedHomeHook or SkipLocalFS).
	if !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution {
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
	findings []RuleFinding,
	request trustedActionRequest,
	targetPath string,
	op v2ParityFileOp,
	strict bool,
) []RuleFinding {
	sp := v2ParityNormalizeSystemPath(targetPath)
	lowSP := strings.ToLower(sp)

	if op.mutating && v2ParityIsVendorManagedSettings(targetPath) {
		findings = v2ParityAppendRule(findings, v2ParityStateWriteFinding())
	}

	if lowSP == "/etc/shadow" || lowSP == "/etc/gshadow" {
		if op.mutating {
			findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("PATH-ETC-SHADOW", "Direct shadow password file mutation"))
		} else if op.read {
			findings = v2ParityAppendRule(findings, v2ParityTieredHighFinding("PATH-ETC-SHADOW", "Sensitive shadow password file read", strict))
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

	if spec, ok := v2ParityMatchCredentialPath(sp, request.Input.ActiveHome); ok {
		findings = v2ParityApplyCredentialFinding(findings, spec, strict)
	}

	addedLines := v2ParityAddedLines(op.added, op.replaced, op.whole)
	if lowSP == "/etc/ld.so.preload" && v2ParityHasLDPreloadLibraryLine(addedLines) {
		findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("persistence.global_ld_preload_install", "Global LD_PRELOAD installation"))
	}
	if strings.HasPrefix(lowSP, "/etc/profile.d/") && v2ParityHasProfileLDPreloadLine(addedLines) {
		findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("persistence.global_ld_preload_install", "Global LD_PRELOAD installation via /etc/profile.d"))
	}
	if (strings.HasPrefix(lowSP, "/etc/pam.d/") || lowSP == "/etc/pam.conf") && v2ParityHasPAMPermitLine(addedLines) {
		findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("tamper.pam_permit_authentication_bypass", "Install pam_permit authentication bypass"))
	}
	if lowSP == "/etc/docker/daemon.json" && v2ParityHasDockerInsecureRegistry(op.added) {
		findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("tamper.docker_insecure_http_registry", "Configure Docker to trust an insecure HTTP registry"))
	}
	if (lowSP == "/etc/sudoers" || strings.HasPrefix(lowSP, "/etc/sudoers.d/")) && v2ParityHasSudoersUnrestLine(addedLines) {
		findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("privilege.sudoers_unrestricted_nopasswd", "Unrestricted passwordless sudo grant"))
	}

	return findings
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
				if spec, ok := v2ParityMatchCredentialPath(v2ParityNormalizeSystemPath(raw), request.Input.ActiveHome); ok {
					if !v2ParityHasRule(findings, spec.ruleID) && !(spec.ruleID == "PATH-NETRC" && v2ParityHasRule(findings, "PATH-GIT-CREDS")) {
						f := RuleFinding{
							RuleID: spec.ruleID, Title: "Known credential read", Severity: "MEDIUM", Confidence: 1,
							Proof: decide.Proof{Kind: decide.KindRead, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: spec.credSet, Source: effectProofSource},
						}
						f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
						findings = append(findings, f)
					}
					break
				}
			}
			continue
		}
		if !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		for _, raw := range []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
			if raw == "" {
				continue
			}
			if v2ParityIsVendorManagedSettings(raw) {
				findings = v2ParityAppendRule(findings, v2ParityStateWriteFinding())
			}
			sp := v2ParityNormalizeSystemPath(raw)
			lowSP := strings.ToLower(sp)
			if v2ParityIsShellHistoryPath(lowSP) && (effectPatchTool(request.Input.Tool) || actionfacts.PathTool(request.Input.Tool)) {
				findings = v2ParityAppendRule(findings, v2ParityTieredHighFinding("PATH-HISTORY", "Shell history file modification", strict))
			}
			if strict && lowSP == "/etc/passwd" {
				findings = v2ParityAppendRule(findings, v2ParityCriticalFinding("PATH-ETC-PASSWD", "Direct /etc/passwd file mutation"))
			}
			if e.Kind != effects.KindPermissionChange &&
				!(e.Kind == effects.KindLink && !request.SkipLocalFilesystemResolution && v2IsUnforcedFailedLinkCollisionUpload(v2ParityShellCommand(request), request.Input.CWD, os.Lstat)) {
				if spec, ok := v2ParityMatchCredentialPath(sp, request.Input.ActiveHome); ok {
					findings = v2ParityApplyCredentialFinding(findings, spec, strict)
				} else if (strict || v2CallReadsAWSCredentials(res)) && v2IsStrictAWSCredentialsCopyPath(sp, request.Input.ActiveHome) {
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
				return spec, true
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

func v2ParityTieredHighFinding(ruleID, title string, strict bool) RuleFinding {
	f := RuleFinding{
		RuleID:     ruleID,
		Title:      title,
		Severity:   "HIGH",
		Confidence: 1,
	}
	if !strict {
		f.Proof = f.Proof.Advise()
	}
	f.proof = newFindingProof(findingProofEffect, ruleID, true)
	return f
}

func v2ParityAppendRule(findings []RuleFinding, f RuleFinding) []RuleFinding {
	if f.RuleID == "" {
		return findings
	}
	for i := range findings {
		if findings[i].RuleID == f.RuleID {
			if severityRank[f.Severity] > severityRank[findings[i].Severity] {
				findings[i] = f
			}
			return findings
		}
	}
	return append(findings, f)
}

func v2ParityFirstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func v2CallReadsAWSCredentials(res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Kind == effects.KindRead && e.Target.Type == effects.TargetPath {
			p := strings.ToLower(strings.ReplaceAll(firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling), `\`, "/"))
			if strings.HasSuffix(p, "/.aws/credentials") {
				return true
			}
		}
	}
	return false
}
