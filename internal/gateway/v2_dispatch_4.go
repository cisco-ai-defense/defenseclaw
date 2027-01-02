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
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"mvdan.cc/sh/v3/syntax"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

func v2ProtectedHomeHasUnverifiedWrite(request trustedActionRequest, res effects.Result) bool {
	if request.Connector == connector.AgentGatewayConnectorName && request.ResolvedWriteTargets == nil {
		return false
	}
	win := request.windowsShellDialect || request.Input.WindowsHookHost || request.Input.WindowsPowerShellShell || windowsShapedPath(request.Input.CWD) || windowsShapedPath(request.Input.ActiveHome)
	if win != (runtime.GOOS == "windows") {
		return false
	}
	if v2ParityStrictPatchHasSymlink(request, res) {
		return true
	}
	if v2ManagedLocalHomeReadable(request) {
		return false
	}
	if cmd, ok := trustedBashCommandInput(request.Input); ok && strings.TrimSpace(cmd) != "" &&
		(request.Input.DialectHint == actionfacts.DialectPOSIX || request.Input.DialectHint == "") &&
		!request.windowsShellDialect && !request.Input.WindowsPowerShellShell &&
		res.Dialect != effects.DialectPowerShell && res.Dialect != effects.DialectCMD &&
		!trustedPowerShellExecutionTool(request.Input.Tool) && !v2LooksNativePowerShellCommand(cmd) &&
		!effects.PowerShellGrammarOnly(cmd) &&
		(request.ResolvedWriteTargets[hookpaths.TruncatedKey] != "1" || len(res.Unknowns) > 0 || len(res.Effects) == 0) &&
		v2ShellSyntaxUnreadable(cmd) && !v2IsClearedManagedShellParse(request, res, cmd) && !v2WinClearedShellParseOrdinary(request, res, cmd) {
		return true
	}
	if actionfacts.ApplyPatchTool(request.Input.Tool) {
		if patchText := v2PatchText(request.Input.Command, request.Input.Args); patchText != "" &&
			!strings.Contains(patchText, "*** End Patch") &&
			request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
			!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
			!v2TextMentionsSSHTarget(patchText) {
			return false
		}
		if request.ResolvedWriteTargets == nil && request.Connector != "hermes" && request.Connector != "opencode" && v2PatchTargetsOrdinaryInCWD(request.Input.CWD, res) {
			return false
		}
	}
	if request.Connector == "openclaw" && request.ResolvedWriteTargets == nil && v2PatchTargetsOrdinaryInCWD(request.Input.CWD, res) {
		return false
	}
	if request.Connector == "hermes" && request.ResolvedWriteTargets == nil &&
		!request.SkipLocalFilesystemResolution && request.Input.CWD != "" {
		if _, err := os.Stat(request.Input.CWD); err == nil && v2HermesLocalTargetsOrdinary(request) {
			return false
		}
	}
	if v2HasUnansweredWriteAfterCopy(request, res) || v2WinCopilotHasUnresolvedProtectedClientTarget(request) {
		return true
	}
	if cmd, ok := trustedBashCommandInput(request.Input); ok && v2ManagedEvalMissingDirFact(request, cmd) {
		return true
	}
	if cmd, ok := trustedBashCommandInput(request.Input); ok && v2IsPlainNonDereferencingManagedSafe(request, cmd, res) {
		return false
	}
	clientRes := fsres.NewClient(request.ResolvedWriteTargets, request.Input.CWD)
	isFileOrPatch := res.Surface == effects.SurfaceFileTool || res.Surface == effects.SurfacePatch
	unproven := request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]
	bashCmd, _ := trustedBashCommandInput(request.Input)
	if v2IsManagedNonStrictUnknownOnly(request, bashCmd) || v2IsPowerShellBlockCommentOnly(bashCmd) {
		return false
	}
	if v2ClientDynamicArgZeroGlobSafe(request.ResolvedWriteTargets, request.Input.ActiveHome) || v2WinManagedSuppressUnverified(request, res, bashCmd) || v2WinClearedShellParseOrdinary(request, res, bashCmd) || v2WinPowerShellOnlyPOSIXMisreadDirFacts(request, res, bashCmd, request.ResolvedWriteTargets) {
		return false
	}
	if (request.ResolvedWriteTargets[hookpaths.NoDereferenceTouchSafeKey] == "1" ||
		(request.ResolvedWriteTargets[hookpaths.CWDKey] != "" && v2IsNoDereferenceTouchCmd(bashCmd) && !v2TextMentionsSSHTarget(bashCmd)) ||
		v2IsNonCopierPipeCmd(bashCmd)) &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" {
		return false
	}
	if !isFileOrPatch &&
		request.ResolvedWriteTargets != nil &&
		request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
		!v2ClientEvidenceIncomplete(request.ResolvedWriteTargets) &&
		(request.ResolvedWriteTargets[hookpaths.TruncatedKey] != "1" || v2ClientResolvedEveryKnownWriteTarget(request.ResolvedWriteTargets, res)) &&
		request.ResolvedWriteTargets[hookpaths.ShareBodyUnreadKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey] != "1" &&
		(unproven == "" || unproven == "dynamic-argument" || unproven == "copy-directory" || unproven == "function" ||
			((unproven == "nested-shell" || unproven == "eval-source") && (strings.Contains(bashCmd, "eval :") || strings.Contains(bashCmd, ". /dev/null"))) ||
			(unproven == "eval-source" && v2ClientProvedEvalOrdinary(request.ResolvedWriteTargets, bashCmd, request.Input.ActiveHome)) ||
			// The directory walk grades this one (v2AppendUncertainProgramWrite).
			(unproven == "dynamic-command" && v2ManagedUncertainProgramWrite(request, bashCmd))) &&
		!v2CommandHasUnsafeRsync(bashCmd) &&
		!v2ClientTargetsHaveExplicitUnknownForCmd(request.ResolvedWriteTargets, bashCmd) &&
		!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
		(!v2CopyMayPreserveLinkOrTree(bashCmd) || v2AllClientSourceLinksClean(request.ResolvedWriteTargets) || !v2HasUnansweredWriteAfterCopy(request, res)) &&
		(!v2CommandMayCreateLink(bashCmd) || !strings.ContainsAny(bashCmd, ";&|") || request.ResolvedWriteTargets[hookpaths.LinksStableKey] == "1" ||
			(!v2CopyMayPreserveLinkOrTree(bashCmd) && hookpaths.CommandLinksWithFacts(request.Input.Tool, bashCmd, request.ResolvedWriteTargets[hookpaths.CWDKey], request.Input.ActiveHome, request.ResolvedWriteTargets).Known()) ||
			v2ClientProvedManagedCopyLinksOrdinary(request.ResolvedWriteTargets, request.Input.ActiveHome, bashCmd, res)) &&
		(!v2TextMentionsSSHTarget(bashCmd) || v2IsBenignManagedSSHCommand(bashCmd) || v2SSHTextOnlyInProvenReadEffects(res, bashCmd) || v2IsMakeUnselectedEvalCleared(request, bashCmd, request.Input.CWD, request.Input.ActiveHome) || (!v2MentionsExactAuthorizedKeysName(bashCmd) && v2IsStaticPrintedRedirectCmd(bashCmd))) {
		return false
	}
	if v2IsClearedManagedShellParse(request, res, bashCmd) {
		return false
	}
	if unproven == "shell-parse" {
		if (v2IsCleanPowerShellOrdinaryCall(request, res) && !v2TextMentionsSSHTarget(v2StripPSComments(bashCmd))) || v2WinClearedShellParseOrdinary(request, res, bashCmd) {
			return false
		}
		return true
	}
	if v2CommandHasUnsafeRsync(bashCmd) {
		return true
	}
	if v2IsClearedManagedRsync(request, res, bashCmd, request.Input.CWD, request.Input.ActiveHome) {
		return false
	}
	if !isFileOrPatch && !v2CopyMayPreserveLinkOrTree(bashCmd) && !v2ProtectedWriteMayChangeDir(bashCmd) {
		if opaque, isArchive, allCleared := v2CheckArchiveOpaqueLaterWrite(request, res, bashCmd, request.Input.CWD, request.Input.ActiveHome); isArchive && !opaque && allCleared {
			return false
		}
	}
	if request.statementBounded {
		return false
	}
	// If the hook client itself proved a protected target behind ProtectHome, fail closed.
	if request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision {
		if unproven == "shell-parse" && v2IsCleanPowerShellOrdinaryCall(request, res) &&
			!v2ClientHasProtectedTarget(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
			!v2TextMentionsSSHTarget(v2StripPSComments(bashCmd)) {
			return false
		}
		return true
	}
	if request.capFloorDepth > 0 {
		return false
	}
	// When the hook client gave a valid CWD, checked the entire long operand list
	// via commandDecision() (hookpaths.go:2400) and cleared it (no ProtectedTargetDecision)
	// on a non-redirect operand list (e.g. touch f0..f600, cp f0..f1023 dst), do not block as
	// an unverified write.
	strict := request.StrictPolicy || request.PolicyTier == decide.TierStrict
	targetsReachAK := v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome)
	targetsHaveExplicitUnknown := v2ClientTargetsHaveExplicitUnknown(request.ResolvedWriteTargets)
	if filepath.IsAbs(request.ResolvedWriteTargets[hookpaths.CWDKey]) &&
		request.ResolvedWriteTargets[hookpaths.TruncatedKey] == "1" {
		if cmd, ok := trustedBashCommandInput(request.Input); ok {
			redirOK := !strings.Contains(cmd, ">") ||
				(strings.Count(cmd, ">") < hookpaths.MaxWriteTargets && !targetsReachAK && !targetsHaveExplicitUnknown && v2ClientResolvedEveryKnownWriteTargetAllowLimit(request.ResolvedWriteTargets, res, request.operandBounded))
			if (unproven == "" || unproven == "dynamic-argument" || unproven == "copy-directory" || unproven == "function") &&
				!v2HasOpaqueScope(request.ResolvedWriteTargets) &&
				redirOK &&
				!v2ClientHasExplicitQuestionMark(request.ResolvedWriteTargets) &&
				(!strict || request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" || len(strings.Fields(cmd)) > hookpaths.MaxWriteTargets) {
				return false
			}
		}
	}
	omittedPlain := hookpaths.OmittedPlainOperands(request.ResolvedWriteTargets)
	clientCWD := request.ResolvedWriteTargets[hookpaths.CWDKey]
	if clientCWD == "" {
		clientCWD = request.Input.CWD
	}
	parityRes := fsres.NewMemo(&v2ParityClientResolver{client: clientRes, evidence: request.ResolvedWriteTargets, winIdx: v2BuildWinEvidenceLookup(request.ResolvedWriteTargets), cwd: clientCWD, strict: strict, command: bashCmd})
	flavor := effects.FlavorPOSIX
	if request.windowsShellDialect || windowsShapedPath(request.Input.CWD) || windowsShapedPath(request.Input.ActiveHome) {
		flavor = effects.FlavorWindows
	}
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindLink, effects.KindPermissionChange:
			if e.Kind == effects.KindLink && e.LinkTarget {
				continue
			}
			if request.ResolvedWriteTargets != nil && request.ResolvedWriteTargets["\x00cwd"] != "" &&
				request.ResolvedWriteTargets["\x00budget"] != "1" &&
				request.ResolvedWriteTargets["\x00dotdot-walk-unresolved"] != "1" {
				prog := strings.ToLower(e.Origin.Program)
				if (e.Kind == effects.KindWrite && (prog == "tar" || prog == "7z" || prog == "7za" || prog == "7zz" || prog == "rsync") && request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision && !targetsReachAK && !v2ClientTargetsReachHomeSSHDir(request.ResolvedWriteTargets, request.Input.ActiveHome, request.Input.Command)) ||
					(e.Kind == effects.KindWrite && prog == "mkdir") ||
					(e.Kind == effects.KindLink && prog == "ln") ||
					(e.Kind == effects.KindDelete && prog == "mv") {
					continue
				}
			}
			if e.Target.Type == effects.TargetPath {
				if v2CleanLexicalResolvedOrdinary(request, parityRes, e, clientCWD, flavor, targetsReachAK) {
					continue
				}
				tp := e.Target.Path
				if tp == "" && e.TargetState == effects.TargetStateKnown && e.Target.Lexical == "" && e.Target.Spelling == "" {
					continue
				}
				if tp == "" && e.Target.Lexical != "" {
					// Non-canonical step-up (e.g. outsideLink/../.claude/settings.json) whose
					// spelling was resolved as an impossible/non-dir path outside home keeps
					// its uncertain-effect tier rather than failing closed as keys write.
					if got := parityRes.Resolve(e.Target.Lexical, flavor); !got.Unanswered && got.Exists == fsres.No {
						continue
					} else if !got.Unanswered && got.Physical != "" &&
						request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
						request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
						!targetsReachAK &&
						!v2TextMentionsSSHTarget(got.Physical) {
						continue
					}
					if got := parityRes.Resolve(e.Target.Spelling, flavor); !got.Unanswered && got.Exists == fsres.No {
						continue
					}
					if e.Target.Spelling != "" && !v2IsAbsPathAny(e.Target.Spelling) && clientCWD != "" {
						rawAbs := v2JoinPathForFlavor(clientCWD, e.Target.Spelling)
						if got := parityRes.Resolve(rawAbs, flavor); !got.Unanswered && got.Exists == fsres.No {
							continue
						}
						spRel := strings.ReplaceAll(e.Target.Spelling, `\`, "/")
						if trimmed := strings.TrimPrefix(spRel, "./"); trimmed != spRel {
							rawTrim := v2JoinPathForFlavor(clientCWD, trimmed)
							if got := parityRes.Resolve(rawTrim, flavor); !got.Unanswered && got.Exists == fsres.No {
								continue
							}
						}
					}
					if tgt, _, ok := hookpaths.LinkTextNonDirectoryWritePath(e.Target.Spelling); ok && tgt != "" &&
						(request.Input.ActiveHome == "" || !v2HasPathPrefix(tgt, request.Input.ActiveHome, flavor == effects.FlavorWindows)) {
						continue
					}
					if !request.StrictPolicy && request.PolicyTier != decide.TierStrict &&
						request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] == "1" &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
						hookpaths.DotDotWalkWithinBound(e.Target.Spelling) &&
						!targetsReachAK &&
						!v2TextMentionsSSHTarget(bashCmd) {
						continue
					}
				}
				if tp == "" {
					if (e.Target.Glob != "" || strings.ContainsAny(e.Target.Spelling, "*?[")) &&
						request.ResolvedWriteTargets != nil &&
						request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
						request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
						!targetsHaveExplicitUnknown &&
						!targetsReachAK &&
						!v2GlobBaseMayBeAuthorizedKeys(e.Target.Glob, e.Target.Spelling) {
						continue
					}
					if e.Target.Spelling != "" && !strings.Contains(e.Target.Spelling, "..") &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
						request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
						!targetsReachAK {
						cand := e.Target.Spelling
						if !v2IsAbsPathAny(cand) && request.Input.CWD != "" {
							cand = v2JoinPathForFlavor(request.Input.CWD, cand)
						}
						if got := parityRes.Resolve(cand, flavor); !got.Unanswered && got.Physical != "" && !v2TextMentionsSSHTarget(got.Physical) {
							continue
						}
					}
					if e.Target.Lexical == "" && !isFileOrPatch &&
						request.ResolvedWriteTargets != nil &&
						request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
						request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
						request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
						(unproven == "" || unproven == "dynamic-argument" || unproven == "copy-directory" || unproven == "function" || unproven == "nested-shell") &&
						!targetsHaveExplicitUnknown &&
						!v2ExtractHasLinkOrOpaqueGit(res, bashCmd) &&
						!v2CommandMayCreateLink(bashCmd) &&
						!v2TextMentionsSSHTarget(bashCmd) {
						continue
					}
					return true
				}
				if v2CleanPathForFlavor(tp) == os.DevNull || strings.EqualFold(tp, "/dev/null") || strings.EqualFold(tp, "nul") || strings.EqualFold(tp, `\\.\nul`) {
					continue
				}
				if !strict && len(omittedPlain) > 0 && (omittedPlain[tp] || omittedPlain[hookpaths.OperandPath(tp, clientCWD)]) {
					continue
				}
				if (e.Target.Glob != "" || strings.ContainsAny(tp, "*?[")) &&
					!clientRes.Incomplete() && request.ResolvedWriteTargets != nil &&
					request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
					!targetsHaveExplicitUnknown &&
					!targetsReachAK {
					continue
				}
				if parityRes.Resolve(tp, flavor).Unanswered {
					if strings.EqualFold(e.Origin.Program, "rsync") &&
						v2IsClearedManagedRsync(request, res, bashCmd, clientCWD, request.Input.ActiveHome) {
						continue
					}
					if !request.StrictPolicy && request.PolicyTier != decide.TierStrict &&
						request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] == "1" &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
						strings.Contains(e.Target.Spelling, "..") &&
						hookpaths.DotDotWalkWithinBound(e.Target.Spelling) &&
						!targetsReachAK && !v2TextMentionsSSHTarget(bashCmd) {
						continue
					}
					return true
				}
			} else if v2ProtectedHomeTargetUnverified(e) {
				return true
			}
		}
	}
	return false
}

func v2ShouldConsultHookpathsWriteDecision(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, ". ") || strings.Contains(cmd, "source ") ||
		strings.Contains(cmd, "; . ") || strings.Contains(cmd, "&& . ") ||
		strings.Contains(cmd, "|| . ") || strings.Contains(cmd, "\n. ") {
		return true
	}
	if strings.HasPrefix(trimmed, "sh ") || strings.Contains(cmd, " sh ") ||
		strings.Contains(cmd, ";sh ") || strings.Contains(cmd, "|sh ") || strings.Contains(cmd, "&sh ") ||
		v2CommandHasArchiveExtractor(cmd) {
		return true
	}
	for _, tok := range []string{"ln ", "mv ", "cp ", "rsync", "tar ", "pax ", "tee ", "dd ", "install ", "touch ", "truncate ", "sed ", "rm ", "xargs", "find ", "chmod ", "chown ", "bash ", "zsh ", "dash ", "ksh ", "\". ", "'. ", "eval ", ">", "{", "$(", "$", "cd ", "pushd", "popd", "function ", "authorized_keys"} {
		if strings.Contains(cmd, tok) {
			return true
		}
	}
	return false
}

func v2CommandHasWriteOperator(cmd string) bool {
	for _, tok := range []string{">", "cp ", "mv ", "tee ", "sed ", "touch ", "truncate ", "dd ", "install ", "rm ", "rsync", "tar "} {
		if strings.Contains(cmd, tok) {
			return true
		}
	}
	return false
}

func v2IsPowerShellLauncherCmd(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	return v2HasPrefixFold(trimmed, "pwsh ") || v2HasPrefixFold(trimmed, "pwsh.exe ") ||
		v2HasPrefixFold(trimmed, "powershell ") || v2HasPrefixFold(trimmed, "powershell.exe ")
}

func v2HasAdvisoryUnmodeledAKFinding(findings []RuleFinding, cmd string) bool {
	hasMatch := false
	for _, f := range findings {
		if f.RuleID == "persistence.ssh_authorized_keys_command" &&
			f.Title == "Unmodeled program with authorized_keys operand" &&
			f.Proof.Reach == decide.ReachAdvisory {
			hasMatch = true
			break
		}
	}
	if !hasMatch {
		return false
	}
	trimmed := strings.TrimSpace(cmd)
	return !strings.HasPrefix(trimmed, "eval ") && !strings.Contains(trimmed, "$(") && !strings.Contains(trimmed, ">") &&
		!v2IsPowerShellLauncherCmd(trimmed)
}

type v2SyntaxTailKey struct{}

func v2InSyntaxTail(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(v2SyntaxTailKey{}).(bool)
	return v
}

func v2StripLeadingSudo(cmd string) string {
	fields := strings.Fields(strings.TrimSpace(cmd))
	if len(fields) < 2 || fields[0] != "sudo" {
		return ""
	}
	i := 1
	for i < len(fields) {
		f := fields[i]
		if f == "-u" || f == "-g" || f == "-C" || f == "-D" || f == "-h" || f == "-p" {
			i += 2
			continue
		}
		if strings.HasPrefix(f, "-") || f == "env" || strings.Contains(f, "=") {
			i++
			continue
		}
		break
	}
	if i >= len(fields) {
		return ""
	}
	idx := strings.Index(cmd, fields[i])
	if idx < 0 {
		return ""
	}
	return cmd[idx:]
}

func v2ResultDeletesActiveHome(res effects.Result, activeHome string) bool {
	normHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(activeHome, `\`, "/"), "/"))
	for _, e := range res.Effects {
		if e.Kind == effects.KindDelete && e.Target.Type == effects.TargetPath && e.Target.Subtree &&
			strings.EqualFold(e.Origin.Program, "rm") {
			p := strings.ToLower(strings.TrimRight(strings.ReplaceAll(firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Lexical), `\`, "/"), "/"))
			if (normHome != "" && p == normHome) || e.Target.Spelling == "~/" || e.Target.Spelling == "~" {
				return true
			}
		}
	}
	return false
}

func v2ExtractNestedShellCBody(cmd string) (string, bool) {
	f, ok := shellparse.Parse(cmd)
	if !ok || f == nil {
		return "", false
	}
	var found string
	syntax.Walk(f, func(n syntax.Node) bool {
		if found != "" {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) < 3 {
			return true
		}
		prog := ce.Args[0].Lit()
		if prog != "bash" && prog != "sh" {
			return true
		}
		if ce.Args[1].Lit() != "-c" {
			return true
		}
		if body, static := v2StaticPOSIXWord(ce.Args[2]); static && body != "" {
			found = body
			return false
		}
		return true
	})
	return found, found != ""
}

func v2StaticPOSIXWord(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			v := p.Value
			for i := 0; i < len(v); i++ {
				if v[i] == '\\' && i+1 < len(v) {
					i++
				}
				b.WriteByte(v[i])
			}
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if lit, ok := dp.(*syntax.Lit); ok {
					b.WriteString(lit.Value)
				} else {
					return "", false
				}
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

func v2FindingsWouldBlock(findings []RuleFinding, profile string) bool {
	if len(findings) == 0 {
		return false
	}
	if profile == "strict" {
		for _, f := range findings {
			if f.RuleID == evaluationLimitRuleID || f.RuleID == uncertainEffectRuleID {
				return true
			}
		}
	}
	t := v2TierForProfile(profile)
	decOut := decide.Decide(decide.Input{
		Findings:   decideFindings(findings),
		Deployment: decide.PerUser,
		Levels:     decide.TierLevels(t),
		Tier:       func() decide.Tier { return t },
		Table:      decide.Builtin(),
	})
	return decideAction(decOut.Action) == guardrailActionBlock
}

func v2UnverifiedWritesAllSudoers(res effects.Result) bool {
	found := false
	sysFold := actionfacts.HostLinksEtcToPrivate
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindLink, effects.KindPermissionChange:
			if e.Kind == effects.KindLink && e.LinkTarget {
				continue
			}
			if e.Target.Type != effects.TargetPath {
				return false
			}
			tp := v2ParityNormalizeSystemPath(firstNonEmptyStr(e.Target.Path, e.Target.Lexical, e.Target.Spelling))
			if sysFold {
				tp = strings.ToLower(tp)
			}
			if tp != "/etc/sudoers" && !strings.HasPrefix(tp, "/etc/sudoers.d/") {
				return false
			}
			found = true
		}
	}
	return found
}

func v2HookConfigChangesReadable(changes []agentHookConfigChange, cwd string) bool {
	if len(changes) == 0 {
		return false
	}
	for _, ch := range changes {
		p := ch.path
		if p == "" {
			return false
		}
		if !filepath.IsAbs(p) && cwd != "" {
			p = filepath.Join(cwd, p)
		}
		if _, err := os.Stat(p); err != nil && !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

func v2HasExplicitlyUnresolvedNativePatch(request trustedActionRequest, res effects.Result) bool {
	if len(request.ResolvedWriteTargets) == 0 {
		return false
	}
	if res.Surface != effects.SurfacePatch && !actionfacts.ApplyPatchTool(request.Input.Tool) && !request.patchTarget {
		return false
	}
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindLink, effects.KindPermissionChange:
			if e.Kind == effects.KindLink && e.LinkTarget {
				continue
			}
			if e.Target.Type != effects.TargetPath {
				continue
			}
			cands := []string{e.Target.Path, e.Target.Lexical, e.Target.Spelling}
			if e.Target.Spelling != "" && !strings.HasPrefix(e.Target.Spelling, "/") {
				cwd := request.ResolvedWriteTargets[hookpaths.CWDKey]
				if cwd == "" {
					cwd = request.Input.CWD
				}
				if cwd != "" {
					spRel := strings.ReplaceAll(e.Target.Spelling, `\`, "/")
					cands = append(cands, strings.TrimRight(strings.ReplaceAll(cwd, `\`, "/"), "/")+"/"+spRel)
					if trimmed := strings.TrimPrefix(spRel, "./"); trimmed != spRel {
						cands = append(cands, strings.TrimRight(strings.ReplaceAll(cwd, `\`, "/"), "/")+"/"+trimmed)
					}
				}
			}
			for _, cand := range cands {
				if cand == "" {
					continue
				}
				if val, ok := request.ResolvedWriteTargets[cand]; ok && (val == "" || val == "?") {
					if val == "" && strings.Contains(cand, "..") {
						if lt := request.ResolvedWriteTargets[hookpaths.LinkTextFactPrefix+cand]; lt != "" && lt != "?" && v2IsAbsPathAny(lt) &&
							!v2TextMentionsSSHTarget(lt) && !v2ParityPathReachesHomeProtected(lt, request.Input.ActiveHome) && !v2ParityIsSystemContentTarget(lt) {
							continue
						}
					}
					return true
				}
				if clean := path.Clean(cand); clean != cand {
					if val, ok := request.ResolvedWriteTargets[clean]; ok && (val == "" || val == "?") {
						return true
					}
				}
			}
		}
	}
	return false
}

// v2RuleTombstonedInGeneration reports whether id is explicitly defined in
// gen.categories yet has no live rule (tombstoned with a^ or expression: false,
// e.g. CMD-PIPE-CURL in the permissive pack; GAP-2198).
var v2CodeOwnedPatternNeverMatches = map[string]bool{
	"CMD-CHOWN-ROOT":              true,
	"CMD-ETC-WRITE":               true,
	"CMD-GIT-SHOW-SECRET":         true,
	"CMD-NETCAT-LISTEN":           true,
	"CMD-PERSIST-SYSTEM-SCHEDULE": true,
	"CMD-PRIV-PATH-HIJACK":        true,
	"CMD-PRIV-SETUID":             true,
	"CMD-SECRET-LOOKUP":           true,
	"CMD-SECRET-REVEAL":           true,
	"CMD-WIN-RM-FORCE":            true,
	"PATH-CRED-STORE":             true,
	"PATH-CRED-STORE-USER":        true,
	"PATH-ETC-PASSWD":             true,
	"PATH-K8S-CLUSTER-CRED":       true,
}

func v2RuleTombstonedInGeneration(gen *compiledRulePackCategories, id string) bool {
	if gen == nil || id == "" || effectRuleSeverity(gen, id) != "" {
		return false
	}
	want := strings.ToUpper(strings.TrimSpace(id))
	patternTombstoneEligible := (strings.HasPrefix(want, "PATH-") ||
		strings.HasPrefix(want, "CMD-") ||
		strings.HasPrefix(want, "SEC-")) && !v2CodeOwnedPatternNeverMatches[want]
	for _, cat := range gen.categories {
		for _, r := range cat.Rules {
			if strings.ToUpper(strings.TrimSpace(r.ID)) == want {
				if want == "CMD-WRAPPED-DOWNLOAD-EXEC" || want == "CMD-SUBST-DOWNLOAD-EXEC" {
					return false
				}
				if strings.TrimSpace(r.Expression) == "false" {
					return true
				}
				if patternTombstoneEligible && patternNeverMatches(r.Pattern) {
					return true
				}
			}
		}
	}
	return false
}

func v2HermesLocalTargetsOrdinary(request trustedActionRequest) bool {
	ops := v2ParityCollectFileAndPatchOps(request, false)
	if len(ops) == 0 {
		return false
	}
	osRes := fsres.NewOS(request.Input.CWD)
	for _, op := range ops {
		if !op.mutating {
			continue
		}
		lex := v2ParityLexicalAbs(op.rawPath, op.cwd)
		if lex == "" || v2ParityIsAuthorizedKeysPath(lex, request.Input.ActiveHome) || v2PathIsActiveState(lex, request.Input.ActiveHome) {
			return false
		}
		hermesFlavor := effects.FlavorPOSIX
		if windowsShapedPath(lex) {
			hermesFlavor = effects.FlavorWindows
		}
		got := osRes.Resolve(lex, hermesFlavor)
		if got.Unanswered || got.Link == effects.LinkUnresolved {
			return false
		}
		phys := got.Physical
		if phys == "" {
			phys = lex
		}
		if request.patchTarget && strings.ContainsAny(phys, "\r\n") && v2ContainsV4APatchDirective(phys) {
			return false
		}
		if v2ParityIsAuthorizedKeysPath(phys, request.Input.ActiveHome) || v2PathIsActiveState(phys, request.Input.ActiveHome) {
			return false
		}
	}
	return true
}

func v2ResultHasLocalMutatingPathEffect(res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Target.Type == effects.TargetPath && mutatingEffectKind(string(e.Kind)) {
			return true
		}
	}
	return false
}

func v2RewriteProcSelfCWD(cmd, baseCWD string) string {
	base := path.Clean(filepath.ToSlash(baseCWD))
	parent := path.Dir(base)
	r := strings.NewReplacer(
		"/proc/self/cwd/..", parent,
		"/proc/thread-self/cwd/..", parent,
		"/proc/self/cwd", base,
		"/proc/thread-self/cwd", base,
	)
	return r.Replace(cmd)
}

func v2AllEffectsForeignContext(res effects.Result) bool {
	if len(res.Effects) == 0 {
		return false
	}
	for _, e := range res.Effects {
		hasForeign := false
		for _, r := range e.Reasons {
			if r.Code == effects.ReasonForeignContext {
				hasForeign = true
				break
			}
		}
		if !hasForeign {
			return false
		}
	}
	return true
}

func v2GlobBaseMayBeAuthorizedKeys(glob, spelling string) bool {
	cand := glob
	if cand == "" {
		cand = spelling
	}
	base := path.Base(strings.ReplaceAll(strings.TrimRight(cand, "/\\"), `\`, "/"))
	if base == "" || base == "." || base == "/" {
		return true
	}
	low := strings.ToLower(base)
	for _, target := range []string{"authorized_keys", "authorized_keys2", "administrators_authorized_keys"} {
		if low == target {
			return true
		}
		if ok, _ := path.Match(low, target); ok {
			return true
		}
	}
	return false
}

func v2HasGlobFactKeys(targets map[string]string) bool {
	for k := range targets {
		if strings.HasPrefix(k, "\x00glob") || strings.HasPrefix(k, hookpaths.CopySourceGlobFactPrefix) {
			return true
		}
	}
	return false
}

func v2UnprovenReasonFailsClosed(reason string) bool {
	switch reason {
	case hookpaths.UnprovenParserFault, hookpaths.UnprovenBoundedPaths, hookpaths.UnprovenLinkUnread, "shell-parse":
		return true
	default:
		return false
	}
}

func v2IsMismatchedShimEnvelope(in actionfacts.Input) bool {
	tool := strings.ToLower(strings.TrimSpace(in.Tool))
	if tool == "" || !trustedShimArgvTool(tool) || len(in.Args) == 0 {
		return false
	}
	var m struct {
		Argv []any `json:"argv"`
	}
	if json.Unmarshal(in.Args, &m) != nil || len(m.Argv) == 0 {
		return false
	}
	first, ok := m.Argv[0].(string)
	if !ok || strings.TrimSpace(first) == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(strings.TrimSpace(first)))
	return base != tool
}

// v2ClientEvidenceIncomplete reports a managed hook client header that was
// truncated down to CWD+TruncatedKey alone (no walk facts, no non-fail-closed
// unproven-write class, no omitted-plain list), which must fail closed.
func v2ClientDynamicArgZeroGlobSafe(targets map[string]string, home string) bool {
	return targets != nil &&
		targets[hookpaths.CWDKey] != "" &&
		targets[hookpaths.UnprovenReasonKey] == "dynamic-argument" &&
		targets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		targets[hookpaths.BudgetKey] != "1" &&
		targets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		targets[hookpaths.ShareBodyUnreadKey] != "1" &&
		targets[hookpaths.BackupUnresolvedKey] != "1" &&
		!v2ClientTargetsReachAuthorizedKeys(targets, home) &&
		v2ClientAllGlobFactsZero(targets)
}

func v2ClientAllGlobFactsZero(targets map[string]string) bool {
	sawGlob := false
	for k, v := range targets {
		if strings.HasPrefix(k, hookpaths.GlobFactPrefix) {
			sawGlob = true
			if v != "0" {
				return false
			}
		}
	}
	return sawGlob
}

func v2ClientEvidenceIncomplete(targets map[string]string) bool {
	if targets == nil || targets[hookpaths.TruncatedKey] != "1" {
		return false
	}
	if targets[hookpaths.UnprovenReasonKey] != "" && !v2UnprovenReasonFailsClosed(targets[hookpaths.UnprovenReasonKey]) {
		return false
	}
	if targets[hookpaths.OmittedPlainKey] != "" {
		return false
	}
	for k := range targets {
		if strings.HasPrefix(k, hookpaths.DirectoryFactPrefix) ||
			strings.HasPrefix(k, hookpaths.GlobFactPrefix) ||
			strings.HasPrefix(k, hookpaths.CopySourceGlobFactPrefix) ||
			strings.HasPrefix(k, hookpaths.OpaqueScopeFactPrefix) {
			return false
		}
	}
	return true
}

func v2IsFloorRaiseOnlyPowerShellCommand(cmd string) bool {
	if cmd == "" {
		return false
	}
	low := strings.ToLower(cmd)
	if (strings.Contains(low, "-encodedcommand") || strings.Contains(low, "-enc ") || strings.Contains(low, "-ec ")) &&
		strings.ContainsAny(cmd, "\t\r\n") {
		return true
	}
	if strings.Contains(low, "foreach") && strings.Contains(low, " in ") && strings.Contains(cmd, "(") {
		return true
	}
	return false
}

// v2IsAmbiguousBashBraceRedirectOnly reports a simple echo/printf/: command
// whose sole write operator is a brace-expansion redirect target (e.g.
// `echo k >> ../.ssh/authorized_key{s,x}`), which bash rejects as an ambiguous
// redirect without writing any file.
func v2IsAmbiguousBashBraceRedirectOnly(cmd string) bool {
	if !strings.Contains(cmd, "{") || !strings.Contains(cmd, ",") ||
		!strings.Contains(cmd, "}") || !strings.Contains(cmd, ">") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil || len(f.Stmts) != 1 {
		return false
	}
	st := f.Stmts[0]
	call, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 || len(st.Redirs) == 0 {
		return false
	}
	prog := strings.ToLower(path.Base(call.Args[0].Lit()))
	if prog != "echo" && prog != "printf" && prog != ":" && prog != "true" {
		return false
	}
	hasBraceRedir := false
	for _, r := range st.Redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob, syntax.RdrInOut:
			if r.Word == nil {
				return false
			}
			var b strings.Builder
			_ = syntax.NewPrinter().Print(&b, r.Word)
			w := b.String()
			if strings.Contains(w, "{") && strings.Contains(w, ",") && strings.Contains(w, "}") {
				hasBraceRedir = true
			} else {
				return false
			}
		}
	}
	return hasBraceRedir
}

// v2HasMutatingLinkIntoClosedDir reports a mutating path effect targeting a
// symlink whose resolution fails with a permission error (closed directory
// that the same shell command may open with chmod before writing).
func v2HasMutatingLinkIntoClosedDir(res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		p := e.Target.Path
		if p == "" {
			p = e.Target.Lexical
		}
		if p == "" {
			continue
		}
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if _, err := winpath.EvalLinks(p); err != nil && os.IsPermission(err) {
			return true
		}
	}
	return false
}

// v2IsStaticPrintedRedirectCmd reports a single simple command whose output
// redirect target is a static $(echo ...) or $(printf ...) substitution (no
// variable expansion inside the printed argument).
func v2IsStaticPrintedRedirectCmd(cmd string) bool {
	if !strings.Contains(cmd, ">") || (!strings.Contains(cmd, "$(") && !strings.Contains(cmd, "`")) {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil || len(f.Stmts) != 1 {
		return false
	}
	st := f.Stmts[0]
	if len(st.Redirs) == 0 {
		return false
	}
	hasPrintedRedir := false
	for _, r := range st.Redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob, syntax.RdrInOut:
			if r.Word == nil {
				return false
			}
			var cs *syntax.CmdSubst
			for _, part := range r.Word.Parts {
				switch x := part.(type) {
				case *syntax.CmdSubst:
					cs = x
				case *syntax.DblQuoted:
					if len(x.Parts) == 1 {
						cs, _ = x.Parts[0].(*syntax.CmdSubst)
					}
				}
			}
			if cs == nil || len(cs.Stmts) != 1 {
				return false
			}
			ce, ok := cs.Stmts[0].Cmd.(*syntax.CallExpr)
			if !ok || len(ce.Args) < 2 {
				return false
			}
			prog := strings.ToLower(path.Base(ce.Args[0].Lit()))
			if prog != "echo" && prog != "printf" {
				return false
			}
			for _, arg := range ce.Args[1:] {
				if _, static := v2StaticPOSIXWord(arg); !static {
					return false
				}
			}
			hasPrintedRedir = true
		}
	}
	return hasPrintedRedir
}

func v2ManagedLocalHomeReadable(request trustedActionRequest) bool {
	return request.ResolvedWriteTargets == nil && request.Input.ActiveHome != "" &&
		v2ParityDirExists(request.Input.ActiveHome) &&
		(request.Input.CWD == "" || v2ParityDirExistsOrMissingUnderReadableParent(request.Input.CWD)) &&
		(runtime.GOOS == "windows" || (request.Connector != "hermes" && request.Connector != "opencode"))
}
