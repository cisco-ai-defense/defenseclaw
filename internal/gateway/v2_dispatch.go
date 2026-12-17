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
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

func v2DialectFromActionFacts(d actionfacts.Dialect) effects.Dialect {
	switch d {
	case actionfacts.DialectPOSIX:
		return effects.DialectPOSIX
	case actionfacts.DialectPowerShell:
		return effects.DialectPowerShell
	case actionfacts.DialectCMD:
		return effects.DialectCMD
	default:
		return effects.DialectNone
	}
}

func v2ProfileForRequest(request trustedActionRequest) string {
	switch {
	case request.PolicyTier == decide.TierStrict || request.StrictPolicy:
		return "strict"
	case request.PolicyTier == decide.TierPermissive:
		return "permissive"
	}
	gen := request.generation
	if gen == nil && request.Connector != "" {
		gen = connectorRuleGenerationFor(request.Connector)
	}
	if gen != nil && effectRuleSeverity(gen, "CMD-SUDO") != "" {
		return "strict"
	}
	if gen != nil && v2RuleTombstonedInGeneration(gen, "CMD-PIPE-CURL") {
		return "permissive"
	}
	return "default"
}

func v2ResolveRuleGeneration(ctx context.Context, request trustedActionRequest) *compiledRulePackCategories {
	gen := request.generation
	if gen == nil && ctx != nil {
		gen = resolvedGuardrailProfileFrom(ctx).ruleGenerationFor(ctx, request.Connector)
	}
	if gen == nil && (resolvedGuardrailProfileFrom(ctx) != nil || pinnedProfileSet(ctx) != nil) {
		gen = snapshotRulePackGenerationFor(ctx, request.Connector)
	}
	if gen == nil && request.Connector != "" {
		gen = connectorRuleGenerationFor(request.Connector)
	}
	if gen == nil {
		gen = snapshotRulePackGenerationFor(ctx, request.Connector)
	}
	return gen
}

func connectorRuleGenerationFor(connector string) *compiledRulePackCategories {
	ruleCategoriesMu.RLock()
	defer ruleCategoriesMu.RUnlock()
	if g, ok := connectorRuleGenerations[connector]; ok {
		return g
	}
	return nil
}

// v2RequestFromTrustedAction converts a gateway trustedActionRequest into a
// standalone Detection Engine v2 request.
func v2RequestFromTrustedAction(request trustedActionRequest) V2EvalRequest {
	in := request.Input
	if in.CWD == "" && request.ResolvedWriteTargets != nil {
		if cwd := request.ResolvedWriteTargets["\x00cwd"]; cwd != "" {
			in.CWD = cwd
		}
	}
	posixExplicit := runtime.GOOS == "windows" && (explicitPOSIXPathForHome(in.CWD, in.ActiveHome) ||
		(in.CWD == "" && in.Command == "" && v2ArgsHaveOnlyExplicitPOSIXPaths(in.Args, in.ActiveHome)))
	posixTwin := request.readingTwin && in.DialectHint == actionfacts.DialectPOSIX && !request.windowsShellDialect
	win := !posixTwin && ((request.windowsShellDialect && !posixExplicit) ||
		in.DialectHint == actionfacts.DialectPowerShell ||
		in.DialectHint == actionfacts.DialectCMD ||
		windowsShapedPath(in.CWD) ||
		(!posixExplicit && windowsShapedPath(in.ActiveHome)))
	if posixTwin {
		if windowsShapedPath(in.CWD) {
			in.CWD = "/work"
		}
		if windowsShapedPath(in.ActiveHome) {
			in.ActiveHome = v2POSIXFallbackHomeFromWindows(in.ActiveHome)
		}
	}
	dialect := v2DialectFromActionFacts(in.DialectHint)
	if !win && in.WindowsHookHost && in.DialectHint == "" {
		if rawCmd, ok := trustedBashCommandInput(in); ok && v2IsPowerShellLauncherCmd(rawCmd) {
			win = true
			dialect = effects.DialectPowerShell
		}
	}
	if win && !actionfacts.KnownTool(in.Tool) && in.DialectHint == "" && (actionfacts.ArgumentCodeBody(in) || v2HasCodeOnlyArgs(in.Args)) {
		win = false
		dialect = effects.DialectPOSIX
		if windowsShapedPath(in.ActiveHome) {
			in.ActiveHome = ""
		}
		if windowsShapedPath(in.CWD) {
			in.CWD = ""
		}
	}
	effectiveCWD := in.CWD
	guestFallbackCWD := false
	if effectiveCWD == "" && request.SandboxGuestCWD != "" {
		effectiveCWD = request.SandboxGuestCWD
		guestFallbackCWD = true
	}
	var resolver fsres.Resolver
	var baseOS fsres.Resolver
	sameHostOS := win == (runtime.GOOS == "windows")
	localHomeReadable := request.ProtectedHomeHook && request.ResolvedWriteTargets == nil &&
		in.ActiveHome != "" && v2ParityDirExists(in.ActiveHome) &&
		(in.CWD == "" || v2ParityDirExistsOrMissingUnderReadableParent(in.CWD))
	if localHomeReadable && in.CWD != "" {
		if evalCWD, err := winpath.EvalLinks(in.CWD); err == nil && evalCWD != "" {
			in.CWD = evalCWD
			effectiveCWD = evalCWD
		}
	}
	if sameHostOS && !request.SkipLocalFilesystemResolution && !guestFallbackCWD {
		openClawNoTargets := request.Connector == "openclaw" && request.ResolvedWriteTargets == nil
		if !request.ProtectedHomeHook || openClawNoTargets || localHomeReadable {
			osRes := fsres.NewOS(in.CWD)
			if request.sandboxGuest && request.SandboxGuestCWD != "" && request.SandboxGuestCWD != in.CWD && in.CWD != "" {
				baseOS = &v2SandboxGuestOSResolver{guestCWD: path.Clean(request.SandboxGuestCWD), hostCWD: filepath.Clean(in.CWD), osRes: osRes}
			} else {
				baseOS = osRes
			}
		}
		if request.ProtectedHomeHook && !localHomeReadable && ((!actionfacts.ApplyPatchTool(in.Tool) && request.Connector != "openclaw") || request.ResolvedWriteTargets != nil) {
			if !win || runtime.GOOS != "windows" || request.ResolvedWriteTargets != nil {
				resolver = v2NewProtectedHomeResolverForRequest(request, effectiveCWD)
			}
		} else if len(request.ResolvedWriteTargets) > 0 {
			clientRes := fsres.NewClient(request.ResolvedWriteTargets, effectiveCWD)
			resolver = fsres.NewMemo(&v2ClientThenOSResolver{client: clientRes, osRes: baseOS})
		} else if request.sandboxGuest && baseOS != nil && ((request.SandboxGuestCWD != "" && request.SandboxGuestCWD != in.CWD) || v2ParityDirExists(in.CWD)) {
			resolver = fsres.NewMemo(baseOS)
		}
	} else if sameHostOS && request.ProtectedHomeHook && (!actionfacts.ApplyPatchTool(in.Tool) || request.ResolvedWriteTargets != nil) &&
		(!win || runtime.GOOS != "windows" || request.ResolvedWriteTargets != nil || localHomeReadable) &&
		(!strings.EqualFold(request.Connector, "hermes") || request.ResolvedWriteTargets != nil || request.SkipLocalFilesystemResolution || !v2ParityDirExists(effectiveCWD) || !v2HermesLocalTargetsOrdinary(request)) {
		resolver = v2NewProtectedHomeResolverForRequest(request, effectiveCWD)
	} else if sameHostOS && len(request.ResolvedWriteTargets) > 0 {
		resolver = fsres.NewMemo(fsres.NewClient(request.ResolvedWriteTargets, effectiveCWD))
	}
	skipLocalFS := request.SkipLocalFilesystemResolution || guestFallbackCWD ||
		(win && runtime.GOOS == "windows" && request.ProtectedHomeHook && request.ResolvedWriteTargets == nil && !localHomeReadable)
	if request.sandboxGuest && request.SandboxGuestCWD != "" {
		if in.CWD == "" {
			skipLocalFS = skipLocalFS || !v2ParityDirExists(effectiveCWD)
		} else if in.CWD == request.SandboxGuestCWD && !v2ParityDirExists(in.CWD) {
			skipLocalFS = true
		}
	}
	cmd := in.Command
	if cmd == "" && v2IsShellTool(in.Tool) && len(in.Args) > 0 {
		if extracted, ok := actionfacts.ArgumentCommand(in); ok && strings.TrimSpace(extracted) != "" {
			cmd = extracted
		} else {
			var m map[string]any
			if json.Unmarshal(in.Args, &m) == nil {
				for _, k := range []string{"command", "cmd", "script"} {
					if sv, ok := m[k].(string); ok && strings.TrimSpace(sv) != "" {
						cmd = sv
						break
					}
				}
			}
		}
	}
	if !win && (strings.Contains(cmd, "/proc/self/cwd") || strings.Contains(cmd, "/proc/thread-self/cwd")) {
		baseCWD := ""
		if request.sandboxGuest && v2IsAbsPathAny(request.SandboxGuestCWD) {
			baseCWD = v2CleanPathForFlavor(request.SandboxGuestCWD)
		} else if !request.ProtectedHomeHook && v2IsAbsPathAny(in.CWD) {
			baseCWD = v2CleanPathForFlavor(in.CWD)
		}
		if baseCWD != "" {
			cmd = v2RewriteProcSelfCWD(cmd, baseCWD)
		}
	}
	if win && dialect != effects.DialectPowerShell && dialect != effects.DialectCMD &&
		!v2LooksNativePowerShellCommand(cmd) && !soleCMDInvocation(cmd) && !effects.PowerShellGrammarOnly(cmd) {
		cmd = v2NormalizeUnquotedWinDriveBackslashesForShell(cmd, true)
	}
	activeHome := in.ActiveHome
	if activeHome == "" && !win {
		raw := cmd + " " + string(in.Args)
		if strings.Contains(raw, "/home/user/") {
			activeHome = "/home/user"
		} else if strings.Contains(raw, "~/.") {
			if h, err := os.UserHomeDir(); err == nil && h != "" && !windowsShapedPath(h) {
				activeHome = h
			} else {
				activeHome = "/home/user"
			}
		}
	}
	return V2EvalRequest{
		Tool:                                     in.Tool,
		Command:                                  cmd,
		Argv:                                     in.Argv,
		Args:                                     in.Args,
		CWD:                                      effectiveCWD,
		ActiveHome:                               activeHome,
		Login:                                    request.effectLogin,
		ActiveShell:                              in.ActiveShell,
		Connector:                                request.Connector,
		ToolResourceIdentity:                     in.ToolResourceIdentity,
		ActiveAgentFiles:                         in.ActiveAgentFiles,
		ActiveAgentFilesCaseInsensitive:          in.ActiveAgentFilesCaseInsensitive,
		ActiveAgentFilesUncertain:                in.ActiveAgentFilesUncertain,
		ActiveAgentFilesCaseInsensitiveUncertain: in.ActiveAgentFilesCaseInsensitiveUncertain,
		Dialect:                                  dialect,
		Windows:                                  win,
		WindowsPowerShellShell:                   in.WindowsPowerShellShell,
		HostScriptTwinOff:                        request.hostScriptTwinOff,
		InspectToolNoCWD:                         request.sessionID == "" && !request.sandboxGuest,
		Profile:                                  v2ProfileForRequest(request),
		StrictPolicy:                             request.StrictPolicy,
		GatewayDispatch:                          true,
		Managed:                                  request.ManagedInstall || request.ProtectedHomeHook,
		Tier:                                     tierFull,
		Resolver:                                 resolver,
		SkipLocalFS:                              skipLocalFS,
		HomePlaces:                               v2RequestHomePlaces(request),
		ParentOpensAccess:                        trustedActionCallOpensAccess(request),
	}
}

// v2DispatchTrustedAction runs Detection Engine v2 (effects + fsres +
// effectrules + decide) as the primary single-call tool detection engine,
// while preserving secret scanning, opt-in/custom YAML policy packs (both
// regex and CEL), profile meet scoping, fault recovery, and stateful tool
// chain recording.
func v2DispatchTrustedAction(ctx context.Context, request trustedActionRequest) (findings []RuleFinding) {
	return v2DispatchWithMemo(ctx, request, func(c context.Context, r trustedActionRequest) []RuleFinding {
		return v2DispatchWithParity(c, r, v2DispatchTrustedActionCore)
	})
}
