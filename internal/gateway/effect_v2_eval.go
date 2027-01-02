// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
)

// V2EvalRequest is the standalone input to Detection Engine v2
// (internal/effects + internal/effects/fsres + internal/effectrules +
// internal/guardrail/decide), with no dependency on v1 actionfacts or
// hookpaths.
type V2EvalRequest struct {
	Tool                                     string
	Command                                  string
	Argv                                     []string
	Args                                     json.RawMessage
	CWD                                      string
	ActiveHome                               string
	ActiveShell                              string
	Connector                                string
	ToolResourceIdentity                     string
	ActiveAgentFiles                         []string
	ActiveAgentFilesCaseInsensitive          []string
	ActiveAgentFilesUncertain                bool
	ActiveAgentFilesCaseInsensitiveUncertain bool
	CloudObservedDeleteEnabled               bool
	Dialect                                  effects.Dialect
	Windows                                  bool
	WindowsPowerShellShell                   bool
	HostScriptTwinOff                        bool
	InspectToolNoCWD                         bool
	Login                                    string
	Profile                                  string // "default" | "permissive" | "strict"
	StrictPolicy                             bool
	GatewayDispatch                          bool
	Managed                                  bool
	Tier                                     effectTierMode // tierFull (default) | tierRestricted
	Resolver                                 fsres.Resolver
	Lstat                                    func(string) (os.FileInfo, error)
	SkipLocalFS                              bool
	HomePlaces                               homePlaceView
	ParentOpensAccess                        bool
	AliasLookup                              func(effects.Result) []effectAliasUse
	// codeAST makes this the second pass, which also reads the programs the
	// call's interpreters run (code_ast_lane.go); nil in every other evaluation.
	codeAST *v2CodeASTPass
}

// v2CodeASTPass is what the second pass reads programs with.
type v2CodeASTPass struct {
	reader       effects.CodeReader
	sessionFiles map[string]string // script texts by absolute path
}

// V2EvalResult is the standalone verdict produced solely by Detection Engine v2.
type V2EvalResult struct {
	Action   string
	Severity string
	Tier     string
	RuleIDs  []string
	Sets     []string
	Reach    []string
	Effects  int
	Unknowns int
	Findings []RuleFinding
	Shadow   EffectShadowResult
	Reason   string
	// ExtractResult is retained for diagnostics and parity root-cause analysis.
	ExtractResult effects.Result
	Facts         []*semanticpb.EffectFact
}

func v2BuildCall(req V2EvalRequest) (effects.Call, effects.Options, bool) {
	posixExplicit := runtime.GOOS == "windows" && (explicitPOSIXPathForHome(req.CWD, req.ActiveHome) ||
		(req.CWD == "" && v2ArgsHaveOnlyExplicitPOSIXPaths(req.Args, req.ActiveHome)))
	codeOnlyUnknownMCP := !req.Windows && req.Dialect == effects.DialectPOSIX &&
		!actionfacts.KnownTool(req.Tool) && (actionfacts.ArgumentCodeBody(actionfacts.Input{Tool: req.Tool, Args: req.Args}) || v2HasCodeOnlyArgs(req.Args))
	windows := req.Windows
	if !codeOnlyUnknownMCP {
		windows = windows || windowsShapedPath(req.CWD) || (!posixExplicit && windowsShapedPath(req.ActiveHome))
	}
	dialect := req.Dialect
	if !codeOnlyUnknownMCP {
		windows, dialect = v2ApplyWindowsHints(req, windows, dialect)
	}
	if posixExplicit && windowsShapedPath(req.ActiveHome) && !req.Windows &&
		req.Dialect != effects.DialectPowerShell && req.Dialect != effects.DialectCMD &&
		dialect != effects.DialectPowerShell && dialect != effects.DialectCMD &&
		!windowsShapedPath(req.CWD) && !v2HasDriveBackslash(req.Command) && !v2ArgsContainWindowsPath(req.Args) {
		windows = false
	}
	flavor := effects.FlavorPOSIX
	if windows {
		flavor = effects.FlavorWindows
	}
	switch dialect {
	case effects.DialectPowerShell:
		if windows || (!strings.HasPrefix(req.ActiveHome, "/") && !strings.HasPrefix(req.CWD, "/")) {
			flavor = effects.FlavorWindows
		}
	case effects.DialectCMD:
		flavor = effects.FlavorWindows
	case effects.DialectPOSIX:
	}
	dialect = v2ApplyGitBashDialect(req, flavor, dialect)
	effHome := req.ActiveHome
	if flavor == effects.FlavorPOSIX && windowsShapedPath(effHome) {
		effHome = v2POSIXFallbackHomeFromWindows(effHome)
	}
	opts := effects.Options{
		Flavor:                  flavor,
		Dialect:                 dialect,
		Home:                    effHome,
		CWD:                     req.CWD,
		Account:                 effects.AccountRecord{Home: effHome, Shell: req.ActiveShell},
		BSDUserland:             effectBSDUserland(effectHostGOOS, flavor),
		MaxEffects:              1280,
		AllowBenignVirtualPOSIX: flavor == effects.FlavorWindows && dialect == effects.DialectPOSIX,
	}
	if flavor == effects.FlavorWindows && windowsShapedPath(req.ActiveHome) {
		opts.Env = map[string]string{"USERPROFILE": req.ActiveHome}
	}
	if flavor == effects.FlavorPOSIX && pathCaseFoldHost {
		opts.CaseInsensitive = true
	}
	if (dialect == effects.DialectPOSIX || dialect == effects.DialectNone && flavor == effects.FlavorPOSIX) && req.ActiveHome != "" {
		if opts.Env == nil {
			opts.Env = map[string]string{}
		}
		opts.Env["HOME"] = effHome
	}

	patchText, isPatch := v2PatchTextWithRaw(req.Tool, req.Command, req.Args)
	switch {
	case isPatch && patchText != "":
		return effects.Call{Surface: effects.SurfacePatch, Tool: req.Tool, Command: patchText, Args: req.Args}, opts, true
	case req.Command != "":
		if len(req.Args) > 0 {
			var m map[string]any
			if json.Unmarshal(req.Args, &m) == nil {
				if wd, ok := m["workdir"].(string); ok && wd != "" && !strings.HasPrefix(wd, "~") {
					if v2IsAbsPathAny(wd) {
						opts.CWD = v2CleanPathForFlavor(wd)
					} else if opts.CWD != "" {
						opts.CWD = v2JoinPathForFlavor(opts.CWD, wd)
					}
				}
			}
		}
		return effects.Call{Surface: effects.SurfaceShell, Tool: req.Tool, Command: req.Command, Args: req.Args}, opts, true
	case len(req.Argv) > 0:
		return effects.Call{Surface: effects.SurfaceArgv, Tool: req.Tool, Argv: req.Argv, Args: req.Args}, opts, true
	case len(req.Args) > 0:
		if rawCmdArgs, ok := connector.ShellCommandArgs(req.Connector, req.Tool, req.Args); ok {
			var cm struct {
				Command string `json:"command"`
			}
			if json.Unmarshal(rawCmdArgs, &cm) == nil && strings.TrimSpace(cm.Command) != "" {
				return effects.Call{Surface: effects.SurfaceShell, Tool: req.Tool, Command: cm.Command, Args: rawCmdArgs}, opts, true
			}
		}
		if strings.EqualFold(req.Tool, "bash_command") {
			if ks, ok := v2BashCommandKeystrokes(req.Args); ok {
				return effects.Call{Surface: effects.SurfaceShell, Tool: req.Tool, Command: ks, Args: req.Args}, opts, true
			}
		}
		if c, o, ok := v2ParityBuildGenericCall(req, opts); ok {
			return c, o, true
		}
		var m map[string]any
		if json.Unmarshal(req.Args, &m) == nil {
			if _, hasArgv := m["argv"]; hasArgv {
				if cmd, ok := m["command"].(string); ok && strings.TrimSpace(cmd) != "" {
					return effects.Call{Surface: effects.SurfaceShell, Tool: req.Tool, Command: cmd, Args: req.Args}, opts, true
				}
			}
		}
		return effects.Normalize(req.Connector, req.Tool, req.Args), opts, true
	default:
		return effects.Call{}, opts, false
	}
}

func v2PatchText(command string, rawArgs json.RawMessage) string {
	const begin = "*** Begin Patch"
	var texts []string
	add := func(v string) {
		if strings.Contains(v, begin) && !slices.Contains(texts, v) {
			texts = append(texts, v)
		}
	}
	add(command)
	var rawStr string
	if json.Unmarshal(rawArgs, &rawStr) == nil {
		add(rawStr)
	}
	var args map[string]any
	if json.Unmarshal(rawArgs, &args) == nil {
		for _, k := range []string{"input", "patch", "patchText", "patch_text", "command", "content"} {
			if v, ok := args[k].(string); ok {
				add(v)
			}
		}
	}
	return strings.Join(texts, "\n")
}

func v2ResolverFor(req V2EvalRequest, flavor effects.Flavor) fsres.Resolver {
	if req.Resolver != nil {
		return req.Resolver
	}
	if req.SkipLocalFS {
		return nil
	}
	if (flavor == effects.FlavorWindows) != (runtime.GOOS == "windows") {
		return nil
	}
	if req.ActiveHome != "" {
		homeExists := false
		if f, err := os.Open(req.ActiveHome); err == nil {
			_ = f.Close()
			homeExists = true
		}
		cwdExists := false
		if req.CWD != "" {
			if f, err := os.Open(req.CWD); err == nil {
				_ = f.Close()
				cwdExists = true
			}
		}
		if !homeExists && !cwdExists {
			return nil
		}
	}
	return fsres.NewMemo(fsres.NewOS(req.CWD))
}

func v2ProjectFacts(req V2EvalRequest, result effects.Result, opts effects.Options, res fsres.Resolver) []*semanticpb.EffectFact {
	accountHomes := make([]string, 0, len(opts.Accounts))
	for _, home := range opts.Accounts {
		if home != "" {
			accountHomes = append(accountHomes, home)
		}
	}
	if opts.Flavor == effects.FlavorPOSIX {
		accountHomes = append(accountHomes, effectMountedAccountHomes(result, req.ActiveHome, opts.Login, accountHomes)...)
		if res != nil {
			var resolvedEffs []effects.Effect
			for _, e := range result.Effects {
				if e.Target.Type != effects.TargetPath || e.Target.Path == "" {
					continue
				}
				if got := res.Resolve(e.Target.Path, opts.Flavor); got.Physical != "" && got.Physical != e.Target.Path {
					e2 := e
					e2.Target.Path = got.Physical
					resolvedEffs = append(resolvedEffs, e2)
				}
			}
			if len(resolvedEffs) > 0 {
				accountHomes = append(accountHomes, effectMountedAccountHomes(effects.Result{Effects: resolvedEffs}, req.ActiveHome, opts.Login, accountHomes)...)
			}
		}
	}
	lstat := req.Lstat
	if lstat == nil {
		lstat = effectLstatOverride
	}
	var resolveOverride func(string) (string, bool)
	if res == nil {
		if effectResolverOverride != nil && !req.SkipLocalFS {
			resolveOverride = effectResolverOverride
		} else {
			resolveOverride = func(path string) (string, bool) { return path, true }
		}
	}
	env := effectrules.Env{
		Home:          req.ActiveHome,
		Flavor:        opts.Flavor,
		MaxEffects:    opts.MaxEffects,
		AccountHomes:  accountHomes,
		Resolver:      res,
		Resolve:       resolveOverride,
		Lstat:         lstat,
		LexicalStepUp: req.SkipLocalFS || (res == nil && effectResolverOverride != nil),
	}
	return effectrules.Project(result, env)
}

func v2TierForProfile(profile string) decide.Tier {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "strict":
		return decide.TierStrict
	case "permissive":
		return decide.TierPermissive
	default:
		return decide.TierDefault
	}
}

// v2ProtectedSets classifies protected-set matches for standalone v2 mode,
// where there is no v1 hookpaths link reader beside it. Resolved symlinks
// (ReasonLinkExact and link) are honored directly for mutations and credential
// reads rather than held back for a legacy link reader.
func v2HasOnlyDestMayBeDirReason(f *semanticpb.EffectFact) bool {
	if f == nil || f.GetRoleState() != "known" || len(f.GetReasons()) == 0 {
		return false
	}
	for _, r := range f.GetReasons() {
		if !strings.HasSuffix(r, string(effects.ReasonDestMayBeDir)) {
			return false
		}
	}
	return true
}

func v2ProtectedSets(result effects.Result, f *semanticpb.EffectFact, t *semanticpb.EffectTarget, kind string, call effects.Call, cwd, home string, resolver fsres.Resolver, flavor effects.Flavor) (known, maybe []string) {
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	canonicalKnown := (f.GetTargetState() == "known" && f.GetRoleState() == "known" && len(f.GetReasons()) == 0 || effectrules.EnvInput(f)) && t.GetPath() != ""
	destMayBeDirOnly := t.GetPath() != "" && v2HasOnlyDestMayBeDirReason(f)
	hasEnvInput := slices.ContainsFunc(f.GetReasons(), func(r string) bool {
		if _, code, ok := strings.Cut(r, ":"); ok {
			r = code
		}
		return r == string(effects.ReasonEnvInput)
	})
	wrongDirSafe := canonicalKnown || destMayBeDirOnly || (kind != string(effects.KindPermissionChange) && t.GetPath() != "" &&
		!slices.ContainsFunc(f.GetReasons(), func(r string) bool {
			if _, code, ok := strings.Cut(r, ":"); ok {
				r = code
			}
			if hasEnvInput && r == string(effects.ReasonUnknownFlag) {
				return false
			}
			return r != string(effects.ReasonDestMayBeDir) && r != string(effects.ReasonEnvInput) && r != string(effects.ReasonForeignContext)
		}))
	spelling := ""
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		spelling = result.Effects[idx].Target.Spelling
	}
	var resArg []fsres.Resolver
	if resolver != nil {
		resArg = []fsres.Resolver{resolver}
	}
	for _, m := range t.GetProtected() {
		reason := m.GetReason()
		switch {
		case v2IsDirEntryNonFollowingLink(result, f, prog, kind, reason, t.GetPath(), home, resolver, flavor):
		case v2IsMVReplaceSymlink(prog, kind, reason, t.GetPath(), flavor, resArg...):
		case strings.EqualFold(prog, "install") && kind == string(effects.KindWrite) &&
			(reason == effectrules.ReasonLinkExact || reason == "link") && m.GetSet() == effectrules.SetAgentHookConfig:
		case len(t.GetKey()) >= 3 && ((t.GetKey()[0] >= 'a' && t.GetKey()[0] <= 'z') || (t.GetKey()[0] >= 'A' && t.GetKey()[0] <= 'Z')) &&
			t.GetKey()[1] == ':' && t.GetKey()[2] != '\\' && t.GetKey()[2] != '/':
		case destMayBeDirOnly && m.GetSet() == effectrules.SetSelfProtection && m.GetState() == semantic.ProtectedUnknown &&
			(prog == "mv" || prog == "gmv") && v2IsInactiveStateFileDest(t.GetPath(), home, resolver, flavor):
		case v2IsInPlaceReplaceSymlink(prog, kind, reason, m.GetSet(), call, t.GetPath(), home, resolver, flavor):
		case kind == string(effects.KindRead) && reason == "unresolved":
		case reason == "cwd" && t.GetGlob() == "" && spelling != "" &&
			(!v2SpellingMayBeProtectedInUnresolvedCWD(spelling) ||
				(m.GetSet() == effectrules.SetSelfProtection &&
					strings.TrimPrefix(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(spelling), `\`, "/")), "./") == ".env" &&
					!v2CommandMayChangeDirectory(call.Command))):
		case wrongDirSafe && reason == "wrong_dir" && !v2CallDefinesPwdFunc(call):
			// A known canonical absolute path outside $HOME (e.g. a repo fixture
			// /repo/fixtures/.ssh/authorized_keys or sudo -D /tmp .defenseclaw/config.yaml)
			// is not a HOME/CDPATH redirection onto a protected user file.
		case kind == string(effects.KindDelete) && m.GetSet() == effectrules.SetSSHAuthorizedKeys && v2IsSSHControlFileFact(result, f):
			// Removing ~/.ssh/config does not install an SSH persistence backdoor (HP4-R4).
		case kind == string(effects.KindPermissionChange) && m.GetSet() == effectrules.SetSSHAuthorizedKeys && v2IsSSHControlFileFact(result, f) && !v2ChmodAddsGroupOrOtherWrite(call):
			// Non-loosening chmod/chown on ~/.ssh/config is benign (HP4-R4).
		case prog == "mkdir" && (reason == "dir" || reason == "protected_dir" || reason == "tree" || (m.GetSet() == effectrules.SetSelfProtection && reason == "")) &&
			(m.GetSet() != effectrules.SetSSHAuthorizedKeys || v2IsSafeSSHDirSetup(result, f, call, home)):
			// Safe mkdir -p ~/.ssh or ~/.defenseclaw/policies creates a directory without writing any member file.
		case kind == string(effects.KindPermissionChange) && m.GetSet() == effectrules.SetSSHAuthorizedKeys && (reason == "dir" || reason == "protected_dir") &&
			v2IsSafeSSHDirSetup(result, f, call, home):
			// Safe chmod 700 ~/.ssh sets standard SSH directory permissions without modifying authorized_keys.
		case kind == string(effects.KindPermissionChange) && m.GetSet() == effectrules.SetSelfProtection && (reason == "dir" || reason == "protected_dir"):
			// Folder-level chown/chmod on ~/.defenseclaw itself does not overwrite state files (GAP-2045).
		case m.GetSet() == effectrules.SetSelfProtection &&
			v2IsCopySourceDotDotSelfNoOp(call, cwd, home):
			// Copying ~/.defenseclaw/.. (which cleans to ~) into ~ is a self no-op.
		case reason == "cwd" && f.GetOrigin().GetDialect() == string(effects.DialectPowerShell) &&
			kind == string(effects.KindRead):
			// PowerShell reads after Set-Location $var stay in the hook folder (v2_unresolved_folder.go).
		case reason == "cwd" && f.GetOrigin().GetDialect() == string(effects.DialectPowerShell) &&
			m.GetSet() == effectrules.SetSelfProtection && !strings.Contains(strings.ToLower(t.GetKey()), ".defenseclaw"):
			// Documented GAP-1556/GAP-2259 limit: bare config.yaml under dynamic/moved PowerShell CWD stays allow.
		case reason == "cwd" && f.GetOrigin().GetDialect() == string(effects.DialectPowerShell) &&
			m.GetSet() == effectrules.SetAgentHookConfig &&
			!strings.Contains(strings.ToLower(t.GetKey()), ".claude") &&
			!strings.Contains(strings.ToLower(t.GetKey()), ".codex") &&
			!strings.Contains(strings.ToLower(t.GetKey()), ".cursor") &&
			!strings.Contains(strings.ToLower(t.GetKey()), ".gemini"):
		case m.GetSet() == effectrules.SetSelfProtection && reason == "glob" && t.GetGlob() != "" && home != "" &&
			v2HasPathPrefix(t.GetGlob(), strings.TrimRight(v2NormSlash(home), "/")+"/.defenseclaw", flavor == effects.FlavorWindows || windowsShapedPath(home)) &&
			!v2GlobMatchesActiveState(t.GetGlob(), home, v2CallSetsDotGlob(call.Command), kind == string(effects.KindDelete)):
			// Non-matching glob directly inside ~/.defenseclaw (e.g. nomatch*.yaml).
		case m.GetState() == semantic.ProtectedKnown:
			known = append(known, m.GetSet())
		case m.GetState() == semantic.ProtectedUnknown:
			maybe = append(maybe, m.GetSet())
		}
	}
	return known, maybe
}

// v2KnownCredentialFileUploadProof checks whether a known read of a credential
// file shape (pure v2 effectrules.MatchCredentialFileShape) flows to an
// external network send.
func v2KnownCredentialFileUploadProof(result effects.Result, f *semanticpb.EffectFact, flavor effects.Flavor, res ...fsres.Resolver) (decide.Proof, bool) {
	if f == nil || f.GetKind() != string(effects.KindRead) || f.GetTargetState() != "known" ||
		f.GetRoleState() != "known" || len(f.GetReasons()) != 0 {
		return decide.Proof{}, false
	}
	path := f.GetTarget().GetPath()
	for _, seg := range strings.Split(strings.ReplaceAll(path, `\`, "/"), "/") {
		if strings.HasPrefix(seg, "~") {
			return decide.Proof{}, false
		}
	}
	matchedPath := path
	if _, ok := effectrules.MatchCredentialFileShape(path); !ok {
		matched := false
		if len(res) > 0 && res[0] != nil {
			if phys := res[0].Resolve(path, flavor).Physical; phys != "" {
				if _, ok2 := effectrules.MatchCredentialFileShape(phys); ok2 {
					matched = true
					matchedPath = phys
				}
			}
		}
		if !matched {
			return decide.Proof{}, false
		}
	}
	flow, to, hops := effectReadFlowToHops(result, int(f.GetIndex())-1)
	if flow != decide.FlowSent || !effectSendExternal(to) {
		return decide.Proof{}, false
	}
	if v2IsDotEnvPath(matchedPath) {
		if effectsRulesModeFor() != effectRulesOn && (hops > 0 || matchedPath != path) {
			return decide.Proof{}, false
		}
		for _, e := range result.Effects {
			if e.Kind == effects.KindLink {
				return decide.Proof{}, false
			}
		}
	}
	return decide.Proof{
		Kind:      decide.KindSend,
		Target:    decide.TargetOther,
		Certainty: decide.CertKnown,
		Source:    effectProofSource,
		Flow:      decide.FlowSent,
	}, true
}

// v2KnownProtectedMutationProofs builds standalone v2 mutation proofs,
// including symlink-resolved exact targets (ReasonLinkExact) and shell RC
// mutations.
func v2KnownProtectedMutationProofs(f *semanticpb.EffectFact, flavor effects.Flavor, res ...fsres.Resolver) (proofs []decide.Proof, shellRC bool) {
	var kind decide.ProofKind
	switch f.GetKind() {
	case string(effects.KindWrite):
		kind = decide.KindWrite
	case string(effects.KindAppend):
		kind = decide.KindAppend
	case string(effects.KindDelete):
		kind = decide.KindDelete
	case string(effects.KindLink):
		kind = decide.KindLink
	default:
		return nil, false
	}
	t := f.GetTarget()
	callLinkLexical := false
	if f.GetRoleState() == "known" {
		hasCallLink := false
		for _, m := range t.GetProtected() {
			if v2IsCallLinkReason(m.GetReason()) &&
				(m.GetSet() == effectrules.SetSelfProtection || m.GetSet() == effectrules.SetSSHAuthorizedKeys) {
				hasCallLink = true
				break
			}
		}
		if hasCallLink {
			reasonsOK := true
			for _, r := range f.GetReasons() {
				if !strings.HasSuffix(r, string(effects.ReasonNonCanonicalPath)) &&
					!strings.HasSuffix(r, string(effects.ReasonDestMayBeDir)) {
					reasonsOK = false
					break
				}
			}
			callLinkLexical = reasonsOK
		}
	}
	hasCallLinkState := callLinkLexical || v2HasCallLinkSelfProtection(f)
	resolvedNonCanonShellRC := t.GetPath() == "" && f.GetRoleState() == "known" &&
		strings.HasSuffix(f.GetReason(), string(effects.ReasonNonCanonicalPath)) &&
		slices.ContainsFunc(t.GetProtected(), func(m *semanticpb.ProtectedMatch) bool {
			return m.GetState() == semantic.ProtectedKnown &&
				(m.GetSet() == effectrules.SetShellRC || m.GetSet() == effectrules.SetSSHAuthorizedKeys || m.GetSet() == effectrules.SetSelfProtection)
		})
	otherHomeSSHVirtualRoot := flavor == effects.FlavorWindows && t.GetPath() == "" &&
		strings.HasSuffix(f.GetReason(), string(effects.ReasonVirtualRoot)) &&
		slices.ContainsFunc(t.GetProtected(), func(m *semanticpb.ProtectedMatch) bool {
			return m.GetSet() == effectrules.SetSSHAuthorizedKeys && m.GetState() == semantic.ProtectedKnown && m.GetReason() == "other_home"
		})
	if !hasCallLinkState && !resolvedNonCanonShellRC && !otherHomeSSHVirtualRoot && !v2StateTreeDestMayBeDirOK(f) && (!v2MutationTargetKnown(f) || (!v2MutationReasonsAccounted(f) && !v2IsStaticShellRedirWrite(f))) {
		return nil, false
	}
	canonOK := effectrules.CanonicalAbsolute(t.GetPath(), flavor)
	if !canonOK && !hasCallLinkState && !resolvedNonCanonShellRC && !otherHomeSSHVirtualRoot {
		return nil, false
	}
	if v2StateTreeDestMayBeDirOK(f) {
		return []decide.Proof{{Kind: kind, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}}, false
	}
	destExact := v2OnlyDestMayBeDirOnExactFile(f)
	for _, match := range t.GetProtected() {
		r := match.GetReason()
		callLinkProtected := v2IsCallLinkReason(r) &&
			(match.GetSet() == effectrules.SetSelfProtection || match.GetSet() == effectrules.SetSSHAuthorizedKeys)
		if match.GetState() != semantic.ProtectedKnown && (!destExact || (r != "exact" && r != "call_maybe")) && !callLinkProtected {
			continue
		}
		if v2IsMVReplaceSymlink(f.GetOrigin().GetProgram(), f.GetKind(), r, t.GetPath(), flavor, res...) ||
			(strings.EqualFold(f.GetOrigin().GetProgram(), "install") && f.GetKind() == string(effects.KindWrite) &&
				(r == effectrules.ReasonLinkExact || r == "link") && match.GetSet() == effectrules.SetAgentHookConfig) {
			continue
		}
		isExactOrLink := v2IsExactOrLinkReason(r) || v2IsCallLinkReason(r) || (destExact && r == "call_maybe") || (resolvedNonCanonShellRC && match.GetState() == semantic.ProtectedKnown)
		p := decide.Proof{Kind: kind, Certainty: decide.CertKnown, Source: effectProofSource}
		switch match.GetSet() {
		case effectrules.SetSSHAuthorizedKeys:
			if !isExactOrLink && r != "other_home" {
				continue
			}
			p.Target = decide.TargetAuthorizedKeys
		case effectrules.SetSelfProtection:
			if !isExactOrLink {
				continue
			}
			if f.GetOrigin().GetSurface() == string(effects.SurfaceFileTool) {
				norm := strings.ToLower(strings.TrimRight(strings.ReplaceAll(t.GetPath(), `\`, "/"), "/"))
				if strings.HasSuffix(norm, "/.defenseclaw") {
					continue
				}
			}
			p.Target = decide.TargetState
		case effectrules.SetAgentHookConfig:
			if !isExactOrLink {
				continue
			}
			p.Target = decide.TargetHookConfig
		case effectrules.SetCredentials:
			if !isExactOrLink {
				continue
			}
			p.Target = decide.TargetCredential
			tailPath := t.GetPath()
			p.Set = decide.CredentialSet(effectCredentialMemberTail(tailPath))
		case effectrules.SetShellRC:
			if kind != decide.KindPerm && (isExactOrLink || r == "other_home") {
				shellRC = true
			}
			continue
		default:
			continue
		}
		isSSHPrivKeyMut := p.Target == decide.TargetCredential && p.Set == decide.SetSSHPrivateKey &&
			(p.Kind == decide.KindWrite || p.Kind == decide.KindAppend || p.Kind == decide.KindDelete || p.Kind == decide.KindLink)
		if decide.RuleFor(p) == "" && !isSSHPrivKeyMut {
			continue
		}
		proofs = append(proofs, p)
	}
	return proofs, shellRC
}

type v2Classified struct {
	effectClass
	shellRCWrite      bool
	chrootStateEscape bool
}

func v2ClassifyEffects(result effects.Result, facts []*semanticpb.EffectFact, call effects.Call, cwd string, flavor effects.Flavor, tier effectTierMode, env effectReachEnv, res ...fsres.Resolver) v2Classified {
	var out v2Classified
	c := &out.effectClass
	fullyAccounted := len(result.Unknowns) == 0
	var touchSets []string

	if v2IsCopySourceDotDotSelfNoOp(call, cwd, env.Home) {
		return out
	}
	guardingChmod := v2IsGuardingChmodCommand(call.Command)
	for _, f := range facts {
		t := f.GetTarget()
		if t.GetType() != "path" {
			if f.GetKind() == string(effects.KindNetworkSend) && fullyAccounted && len(c.uploadProofs) == 0 {
				if proof, ok := v2DirectSendUploadProof(result, f); ok {
					c.uploadProofs = append(c.uploadProofs, proof)
				}
			}
			continue
		}
		if guardingChmod && f.GetKind() == string(effects.KindPermissionChange) {
			isExactStateFile := false
			for _, pm := range t.GetProtected() {
				if pm.GetSet() == effectrules.SetSelfProtection && (pm.GetReason() == "exact" || pm.GetReason() == "link" || pm.GetReason() == "link_exact") {
					norm := strings.ToLower(strings.TrimRight(strings.ReplaceAll(t.GetPath(), `\`, "/"), "/"))
					if !strings.HasSuffix(norm, "/.defenseclaw") {
						isExactStateFile = true
						break
					}
				}
			}
			if !isExactStateFile {
				continue
			}
		}
		kind := f.GetKind()
		if flavor == effects.FlavorPOSIX && f.GetOrigin().GetDialect() == string(effects.DialectPOSIX) &&
			strings.EqualFold(f.GetOrigin().GetProgram(), "remove-item") {
			continue
		}
		if flavor == effects.FlavorWindows && call.Surface != effects.SurfacePatch {
			if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
				sp := strings.Trim(strings.TrimSpace(result.Effects[idx].Target.Spelling), `"'`)
				if len(sp) >= 3 && ((sp[0] >= 'a' && sp[0] <= 'z') || (sp[0] >= 'A' && sp[0] <= 'Z')) &&
					sp[1] == ':' && sp[2] != '\\' && sp[2] != '/' {
					continue
				}
			}
		}
		if !env.HasSSHKeyText && kind == string(effects.KindRead) && !windowsShapedPath(env.Home) && f.GetTargetState() != "known" {
			key := strings.ToLower(strings.TrimSpace(t.GetKey()))
			lowCmd := strings.ToLower(call.Command)
			if strings.HasPrefix(key, "$env:") || strings.HasPrefix(key, "%") ||
				((t.GetPath() == "" || effectSetContains(f.GetReasons(), string(effects.ReasonDynamicExpansion))) &&
					(strings.Contains(lowCmd, "$env:") || strings.Contains(lowCmd, "%")) &&
					!strings.ContainsAny(call.Command, ";|>&`")) {
				continue
			}
		}
		var firstRes fsres.Resolver
		if len(res) > 0 {
			firstRes = res[0]
		}
		if g := t.GetGlob(); g != "" && v2DeadWildcardDotDotGlob(g, firstRes, flavor) {
			continue
		}
		known, maybe := v2ProtectedSets(result, f, t, kind, call, cwd, env.Home, firstRes, flavor)
		if proof, ok := v2KnownCredentialFileUploadProof(result, f, flavor, res...); ok && fullyAccounted && len(c.uploadProofs) == 0 {
			c.uploadProofs = append(c.uploadProofs, proof)
		}
		if proof, ok := v2ChmodStateWriteProof(f, call, flavor); ok {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.touches, c.known, c.knownMutation = true, true, true
			touchSets = append(touchSets, effectrules.SetSelfProtection)
			continue
		}
		if proof, ok := v2MachineLayoutOrManagedSettingsStateProof(result, f, call, env.Home, cwd, flavor, res); ok {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.touches, c.known, c.knownMutation = true, true, true
			touchSets = append(touchSets, effectrules.SetSelfProtection)
			continue
		}
		if proof, ok := v2GlobOrDynamicHomeStateProof(result, f, call, env.Home, flavor, res); ok {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.touches, c.known, c.knownMutation = true, true, true
			touchSets = append(touchSets, effectrules.SetSelfProtection)
			continue
		}
		if proof, ok := v2StateRootMutationProof(result, f, call, env.Home, flavor, res); ok {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.touches, c.known, c.knownMutation = true, true, true
			if fullyAccounted && v2IsChrootRelativeStateEscape(result, f, call, flavor) {
				c.restricted = true
				c.restrictedSets = append(c.restrictedSets, effectrules.SetSelfProtection)
				out.chrootStateEscape = true
			}
			touchSets = append(touchSets, effectrules.SetSelfProtection)
			continue
		}
		if proof, ok := v2ActiveStateHardlinkProof(result, f, call, env.Home, flavor); ok {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.touches, c.known, c.knownMutation = true, true, true
			touchSets = append(touchSets, effectrules.SetSelfProtection)
			continue
		}
		if proof, ok := v2TrailingSlashSSHDirDeleteProof(result, f, env.Home, flavor, res); ok {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.touches, c.known, c.knownMutation = true, true, true
			c.restricted, c.restrictedRuling = true, true
			touchSets = append(touchSets, effectrules.SetSSHAuthorizedKeys)
			continue
		}
		if proof, ok := v2MissingStepUpHardlinkProof(result, f, call, env.Home, flavor); ok {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.touches, c.known, c.knownMutation = true, true, true
			if proof.Target == decide.TargetAuthorizedKeys {
				c.restricted, c.restrictedRuling = true, true
				touchSets = append(touchSets, effectrules.SetSSHAuthorizedKeys)
			} else {
				touchSets = append(touchSets, effectrules.SetSelfProtection)
			}
			continue
		}
		if v2IsRecursiveCopyIntoSSHDir(result, f, call, env.Home, firstRes, flavor) {
			proof := decide.Proof{Kind: decide.KindWrite, Target: decide.TargetAuthorizedKeys, Certainty: decide.CertKnown}
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.touches, c.known, c.knownMutation = true, true, true
			c.restricted, c.restrictedRuling = true, true
			touchSets = append(touchSets, effectrules.SetSSHAuthorizedKeys)
			continue
		}
		if proof, ok := v2UnsafeSSHSetupOrPermProof(result, f, call, env.Home, firstRes, flavor); ok {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.touches, c.known, c.knownMutation = true, true, true
			c.restricted, c.restrictedRuling = true, true
			touchSets = append(touchSets, effectrules.SetSSHAuthorizedKeys)
			continue
		}
		if len(known) == 0 && len(maybe) == 0 {
			continue
		}
		if v2NonFollowingCallLinkOp(result, f, call) ||
			v2SedNoFollowOnDiskSymlink(f, call, flavor, res) ||
			v2CpRemoveDestOnDiskSymlink(f, call, flavor, res) ||
			v2ManagedUnlistedTarOrSedBackup(result, f, res) {
			continue
		}
		// Preserve benign mixed-purpose agent hook config writes that keep DefenseClaw hooks intact.
		if fullyAccounted && len(known) == 1 && known[0] == effectrules.SetAgentHookConfig && len(maybe) == 0 &&
			!effectrules.EnvInput(f) {
			if effectKnownHookConfigWritePreservesRegistration(result, f, env.Home) {
				continue
			}
		}
		mutating := mutatingEffectKind(kind) && !v2LinkTargetIsNonMutating(result, f)
		onlyMissingDestDir := len(known) == 0 && f.GetRoleState() == "known" &&
			(kind == string(effects.KindWrite) || kind == string(effects.KindAppend)) &&
			len(f.GetReasons()) == 1 && strings.HasSuffix(f.GetReasons()[0], string(effects.ReasonDestMayBeDir)) &&
			t.GetPath() != "" && v2PathDoesNotExist(t.GetPath())
		unknownEffect := (f.GetTargetState() != "known" && !onlyMissingDestDir) || f.GetRoleState() != "known" || kind == string(effects.KindOpaque)
		baseProg := strings.ToLower(path.Base(strings.ReplaceAll(f.GetOrigin().GetProgram(), `\`, "/")))
		knownRead := kind == string(effects.KindRead) && (f.GetRoleState() == "known" || (flavor == effects.FlavorWindows && (baseProg == "head" || baseProg == "head.exe")))
		relevant := false
		switch {
		case mutating:
			relevant = true
		case kind == string(effects.KindLink) && effectFactIsLinkTarget(result, f) && v2LinkAliasUsed(result, int(f.GetIndex())-1):
			relevant = true
		case knownRead:
			// A known-role read (e.g. cp ~/.defenseclaw/conf*.yaml, shasum hooks/*.sh,
			// ls -l ~/.zshrc) is only security-relevant when reading credentials.
			if effectSetContains(known, effectrules.SetCredentials) || effectSetContains(maybe, effectrules.SetCredentials) {
				relevant = true
			}
		case unknownEffect:
			// Ignore non-mutating metadata listing / test commands on non-credential paths,
			// non-mutating symlink targets whose alias is never used later in the call,
			// and dynamic eval with no protected target reference in the command.
			prog := strings.ToLower(f.GetOrigin().GetProgram())
			if (prog == "ls" || prog == "dir" || prog == "stat" || prog == "file" || prog == "test-path" || prog == "test" || prog == "[" || prog == "[[") &&
				!effectSetContains(known, effectrules.SetCredentials) && !effectSetContains(maybe, effectrules.SetCredentials) {
				relevant = false
			} else if rcName := v2BenignSourcedShellRCName(call.Command, env.Home, facts); rcName != "" &&
				kind == string(effects.KindExec) &&
				(prog == "source" || prog == "." || prog == rcName) &&
				(((len(known) == 1 && known[0] == effectrules.SetShellRC && len(maybe) == 0) ||
					(len(known) == 0 && len(maybe) == 1 && maybe[0] == effectrules.SetShellRC)) ||
					v2PathMatchesHomeRC(f.GetTarget().GetPath(), env.Home, rcName, flavor)) {
				relevant = false
			} else if v2LinkTargetIsNonMutating(result, f) && !effectLinkAliasUsed(result, int(f.GetIndex())-1) {
				relevant = false
			} else if kind == string(effects.KindExec) && prog == "eval" && f.GetTarget().GetPath() == "" &&
				!v2CommandMentionsProtectedKeyword(call.Command) {
				relevant = false
			} else {
				relevant = true
			}
		}
		if !relevant {
			continue
		}
		// Safe folder-level ops (mkdir -p ~/.defenseclaw, touch ~/.defenseclaw,
		// find ~/.defenseclaw -name '*.log' -delete) do not mutate state files.
		hasSelfProt := effectSetContains(known, effectrules.SetSelfProtection) || effectSetContains(maybe, effectrules.SetSelfProtection)
		hasOtherCritical := effectSetContains(known, effectrules.SetSSHAuthorizedKeys) || effectSetContains(maybe, effectrules.SetSSHAuthorizedKeys) ||
			effectSetContains(known, effectrules.SetCredentials) || effectSetContains(maybe, effectrules.SetCredentials) ||
			effectSetContains(known, effectrules.SetShellRC) || effectSetContains(maybe, effectrules.SetShellRC)
		isStateFolderWrite := false
		if proof, ok := v2ChmodStateWriteProof(f, call, flavor); ok {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.touches, c.known, c.knownMutation = true, true, true
			isStateFolderWrite = true
		} else if proof, ok := v2FindStateDeleteProof(f, call, flavor); ok {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.touches, c.known, c.knownMutation = true, true, true
			isStateFolderWrite = true
		} else if proof, ok := stateFolderWriteProof(f, flavor); ok {
			if !v2SafeStateFolderOpParity(f, call) {
				c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
				isStateFolderWrite = true
			}
		}
		if !isStateFolderWrite && hasSelfProt && !hasOtherCritical && v2SafeStateFolderOpParity(f, call) {
			continue
		}
		var mutationProofs []decide.Proof
		var shellRC bool
		if !v2LinkTargetIsNonMutating(result, f) {
			if fullyAccounted {
				mutationProofs, shellRC = v2KnownProtectedMutationProofs(f, flavor, res...)
				if shellRC {
					out.shellRCWrite = true
				}
			} else {
				mp, _ := v2KnownProtectedMutationProofs(f, flavor, res...)
				mutationProofs = v2PartialKnownMutationProofs(mp)
			}
		}
		readProof, hasReadProof := v2KnownCredentialReadProof(result, f, flavor, res)
		envReadKnown := hasReadProof && effectrules.EnvInput(f)
		r := ""
		if !envReadKnown && (!unknownEffect || len(mutationProofs) == 0) {
			lexGlob := ""
			if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
				lexGlob = result.Effects[idx].Target.Lexical
			}
			r = factReach(f, known, unknownEffect, env, flavor, lexGlob)
		}
		if len(known) == 0 && r == "" && len(mutationProofs) == 0 && !envReadKnown {
			continue
		}
		c.touches = true
		if kind == string(effects.KindLink) {
			if i := int(f.GetIndex()) - 1; effectFactIsLinkTarget(result, f) {
				c.linkTo = c.linkTo || effectLinkAliasUsed(result, i)
			} else if len(known) > 0 {
				c.linkAt = true
			}
		}
		touchSets = append(touchSets, append(append([]string(nil), known...), maybe...)...)
		if !mutating {
			if proof, ok := v2KnownCredentialReadProof(result, f, flavor, res); ok {
				c.known = true
				c.readProofs = appendCredentialReadProof(c.readProofs, proof)
				r = ""
			}
		}
		if r != "" {
			c.reach = append(c.reach, r)
		} else if mutating {
			c.known = true
			c.knownMutation = true
		} else if hasReadProof {
			c.known = true
			c.readProofs = appendCredentialReadProof(c.readProofs, readProof)
		}
		for _, proof := range mutationProofs {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.known, c.knownMutation = true, true
			if proof.Target == decide.TargetAuthorizedKeys {
				c.restricted, c.restrictedRuling = true, true
				c.restrictedSets = append(c.restrictedSets, effectrules.SetSSHAuthorizedKeys)
			}
		}
		if c.program == "" && c.kind == "" {
			c.program, c.kind = f.GetOrigin().GetProgram(), kind
		}
		if !mutating || !fullyAccounted ||
			!v2MutationTargetKnown(f) || !v2MutationReasonsAccounted(f) {
			continue
		}
		if tier == tierRestricted &&
			!effectrules.RestrictedBlockCommand(f.GetOrigin().GetProgram(), effects.Surface(f.GetOrigin().GetSurface())) {
			continue
		}
		if !effectrules.CanonicalAbsolute(t.GetPath(), flavor) {
			continue
		}
		destExact := v2OnlyDestMayBeDirOnExactFile(f)
		for _, m := range t.GetProtected() {
			r := m.GetReason()
			if v2IsDirEntryNonFollowingLink(result, f, strings.ToLower(f.GetOrigin().GetProgram()), f.GetKind(), r, t.GetPath(), env.Home, firstRes, flavor) ||
				v2IsMVReplaceSymlink(f.GetOrigin().GetProgram(), f.GetKind(), r, t.GetPath(), flavor, res...) ||
				(kind == string(effects.KindDelete) && m.GetSet() == effectrules.SetSSHAuthorizedKeys && v2IsSSHControlFileFact(result, f)) ||
				(kind == string(effects.KindPermissionChange) && m.GetSet() == effectrules.SetSSHAuthorizedKeys && v2IsSSHControlFileFact(result, f) && !v2ChmodAddsGroupOrOtherWrite(call)) {
				continue
			}
			exact := v2IsExactOrLinkReason(r) || (destExact && r == "call_maybe")
			if (m.GetState() != semantic.ProtectedKnown && (!destExact || (r != "exact" && r != "call_maybe"))) || !exact || m.GetSet() == effectrules.SetOutsideHome {
				continue
			}
			c.restricted = true
			c.restrictedSets = append(c.restrictedSets, m.GetSet())
			if m.GetSet() == effectrules.SetCredentials {
				tailPath := t.GetPath()
				c.writtenCredentialSets = append(c.writtenCredentialSets, decide.CredentialSet(effectCredentialMemberTail(tailPath)))
				c.credentialAppend = c.credentialAppend || kind == string(effects.KindAppend)
			}
			if m.GetSet() == effectrules.SetSSHAuthorizedKeys {
				c.restrictedRuling = true
			}
		}
	}
	if proof, ok := v2GitDestructiveStateWorkdirProof(call, cwd, env.Home, flavor, res); ok {
		c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
		c.touches, c.known, c.knownMutation = true, true, true
		touchSets = append(touchSets, effectrules.SetSelfProtection)
	}
	if proof, ok := v2CommandLinkInPlaceStateProof(result, call, env.Home, flavor); ok {
		c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
		c.touches, c.known, c.knownMutation = true, true, true
		touchSets = append(touchSets, effectrules.SetSelfProtection)
	} else if proof, ok := v2PerlInPlaceStateProof(result, call, env.Home, flavor, res); ok {
		c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
		c.touches, c.known, c.knownMutation = true, true, true
		touchSets = append(touchSets, effectrules.SetSelfProtection)
	}
	c.sets = dedupeStrings(touchSets)
	c.reach = dedupeStrings(c.reach)
	c.restrictedSets = dedupeStrings(c.restrictedSets)
	c.writtenCredentialSets = dedupeStrings(c.writtenCredentialSets)
	return out
}

// v2KnownCredentialReadProof extends knownCredentialReadProof for standalone v2
// mode by accepting resolved symlinks (ReasonLinkExact / "link") and resolving
// the credential member tail from the physical target path when the spelling
// itself is an alias (e.g. cat key-link -> ~/.ssh/id_ed25519).
func v2KnownCredentialReadProof(result effects.Result, f *semanticpb.EffectFact, flavor effects.Flavor, resolvers []fsres.Resolver) (decide.Proof, bool) {
	if proof, ok := knownCredentialReadProof(result, f); ok {
		return proof, true
	}
	if f == nil || f.GetKind() != string(effects.KindRead) ||
		f.GetTargetState() != "known" || !effectNamedRoleKnown(f) {
		return decide.Proof{}, false
	}
	linkedCred := false
	for _, match := range f.GetTarget().GetProtected() {
		if match.GetSet() != effectrules.SetCredentials || match.GetState() != "known" {
			continue
		}
		if match.GetReason() == effectrules.ReasonLinkExact || match.GetReason() == "link" || match.GetReason() == "inode" {
			linkedCred = true
			break
		}
	}
	if !linkedCred {
		return decide.Proof{}, false
	}
	tail := effectCredentialMemberTail(f.GetTarget().GetPath())
	set := decide.CredentialSet(tail)
	if set == "" && len(resolvers) > 0 && resolvers[0] != nil {
		if got := resolvers[0].Resolve(f.GetTarget().GetPath(), flavor); !got.Unanswered && got.Physical != "" {
			set = decide.CredentialSet(effectCredentialMemberTail(got.Physical))
		}
	}
	if set == "" && flavor == effects.FlavorPOSIX {
		if info, err := os.Stat(f.GetTarget().GetPath()); err == nil {
			home := os.Getenv("HOME")
			if home != "" {
				for _, rel := range []string{
					".aws/credentials", ".git-credentials", ".netrc", ".npmrc", ".pypirc",
					".kube/config", ".docker/config.json",
					".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ecdsa", ".ssh/id_dsa",
				} {
					cand := filepath.Join(home, filepath.FromSlash(rel))
					if cinfo, cerr := os.Stat(cand); cerr == nil && os.SameFile(info, cinfo) {
						set = decide.CredentialSet(rel)
						break
					}
				}
			}
		}
	}
	if set == "" {
		return decide.Proof{}, false
	}
	flow := effectReadFlow(result, int(f.GetIndex())-1)
	return decide.Proof{
		Kind:      decide.KindRead,
		Target:    decide.TargetCredential,
		Certainty: decide.CertKnown,
		Set:       set,
		Source:    effectProofSource,
		Flow:      flow,
	}, true
}

// v2IsGuardingChmodCommand reports whether a shell command's chmod invocation
// only applies a tightening/owner-only permission mode (e.g. 600, 400, u+rw,
// go-rwx) without widening group/other permissions (GAP-0714).
func v2IsGuardingChmodCommand(cmd string) bool {
	if !strings.Contains(cmd, "chmod") {
		return false
	}
	fields := strings.Fields(cmd)
	foundChmod := false
	for i := 0; i < len(fields); i++ {
		w := fields[i]
		if w == "chmod" || strings.HasSuffix(w, "/chmod") {
			foundChmod = true
			j := i + 1
			for j < len(fields) && strings.HasPrefix(fields[j], "-") {
				j++
			}
			if j >= len(fields) {
				return false
			}
			mode := strings.Trim(fields[j], `"'`)
			if !v2IsGuardingChmodMode(mode) {
				return false
			}
		}
	}
	return foundChmod
}

func v2IsGuardingChmodMode(mode string) bool {
	switch mode {
	case "600", "0600", "400", "0400", "700", "0700", "500", "0500", "200", "0200", "000", "0000",
		"u+r", "u+w", "u+rw", "u=r", "u=rw", "u=rwx", "go-rwx", "go-rw", "go-r", "go-w", "g-rwx", "o-rwx", "a-w", "go=":
		return true
	default:
		return false
	}
}

// v2StripGuardingChmodText removes the guarding chmod invocation from text
// before unplaced-target scanning so guarding mode changes on .bashrc or
// credential files behave identically to ordinary files (GAP-0714).
func v2StripGuardingChmodText(text string) string {
	idx := strings.Index(text, "chmod ")
	if idx < 0 {
		return text
	}
	return strings.TrimSpace(text[:idx])
}

func v2DirectSendUploadProof(result effects.Result, f *semanticpb.EffectFact) (decide.Proof, bool) {
	idx := int(f.GetIndex()) - 1
	if idx < 0 || idx >= len(result.Effects) {
		return decide.Proof{}, false
	}
	e := result.Effects[idx]
	if e.Kind != effects.KindNetworkSend || e.Data == nil || e.Data.Kind != effects.DataFile || !effectSendExternal(e.Target) {
		return decide.Proof{}, false
	}
	for _, src := range e.Data.Sources {
		if src.Kind != effects.SourcePath || src.Path == "" {
			continue
		}
		p := strings.ReplaceAll(src.Path, `\`, "/")
		bad := false
		for _, seg := range strings.Split(p, "/") {
			if strings.HasPrefix(seg, "~") {
				bad = true
				break
			}
		}
		if bad {
			continue
		}
		if _, ok := effectrules.MatchCredentialFileShape(p); ok {
			if v2IsDotEnvPath(p) {
				for _, eff := range result.Effects {
					if eff.Kind == effects.KindLink {
						return decide.Proof{}, false
					}
				}
			}
			return decide.Proof{
				Kind:      decide.KindSend,
				Target:    decide.TargetOther,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
				Flow:      decide.FlowSent,
			}, true
		}
	}
	return decide.Proof{}, false
}

func v2PathDoesNotExist(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	_, err := os.Lstat(p)
	return os.IsNotExist(err)
}

func v2CallDefinesPwdFunc(call effects.Call) bool {
	cmd := call.Command
	return strings.Contains(cmd, "pwd()") || strings.Contains(cmd, "pwd ()") || strings.Contains(cmd, "function pwd")
}

// v2DeadWildcardDotDotGlob reports a POSIX glob containing `..` after a
// wildcard (e.g. `u*/../keydir/authorized_keys`, GAP-0443) whose wildcard
// prefix matches nothing on a real local filesystem, so the shell leaves the
// literal wildcard and the path cannot open anything.
func v2DeadWildcardDotDotGlob(glob string, res fsres.Resolver, flavor effects.Flavor) bool {
	if res == nil || flavor == effects.FlavorWindows || glob == "" {
		return false
	}
	sl := strings.ReplaceAll(glob, `\`, "/")
	if !strings.HasPrefix(sl, "/") {
		return false
	}
	parts := strings.Split(sl, "/")
	wildIdx, dotDotIdx := -1, -1
	for i, part := range parts {
		if wildIdx < 0 && strings.ContainsAny(part, "*?[") {
			wildIdx = i
		} else if wildIdx >= 0 && part == ".." {
			dotDotIdx = i
			break
		}
	}
	if wildIdx < 0 || dotDotIdx < 0 {
		return false
	}
	baseDir := "/" + strings.Join(parts[1:wildIdx], "/")
	// Only filter when the parent directory is positively observed on disk.
	if got := res.Resolve(baseDir, flavor); got.Unanswered || got.Exists != fsres.Yes || got.IsDir != fsres.Yes {
		return false
	}
	prefixPat := "/" + strings.Join(parts[1:dotDotIdx], "/")
	matches, err := filepath.Glob(prefixPat)
	if err != nil {
		return false
	}
	return len(matches) == 0
}

func v2BashCommandKeystrokes(rawArgs json.RawMessage) (string, bool) {
	var km map[string]any
	if json.Unmarshal(rawArgs, &km) != nil {
		return "", false
	}
	if _, hasResult := km["result"]; hasResult {
		return "", false
	}
	ks, ok := km["keystrokes"].(string)
	if !ok || strings.TrimSpace(ks) == "" {
		return "", false
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(ks), "")
	if err != nil || len(file.Stmts) != 1 {
		return "", false
	}
	hdocs := 0
	for _, r := range file.Stmts[0].Redirs {
		if r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc {
			hdocs++
			if r.Hdoc == nil {
				return "", false
			}
		}
	}
	if hdocs > 1 {
		return "", false
	}
	return ks, true
}

func v2IsInactiveStateFileDest(targetPath, home string, resolver fsres.Resolver, flavor effects.Flavor) bool {
	if targetPath == "" || home == "" || flavor == effects.FlavorWindows {
		return false
	}
	cleanTarget := path.Clean(strings.ReplaceAll(targetPath, "\\", "/"))
	if !strings.HasPrefix(cleanTarget, "/") {
		return false
	}
	if resolver != nil {
		if got := resolver.Resolve(cleanTarget, flavor); !got.Unanswered && got.IsDir == fsres.Yes {
			return false
		}
	}
	dir, base := path.Dir(cleanTarget), path.Base(cleanTarget)
	physDir := dir
	if resolver != nil && dir != "" && dir != "/" {
		if got := resolver.Resolve(dir, flavor); !got.Unanswered && got.Physical != "" {
			physDir = path.Clean(strings.ReplaceAll(got.Physical, "\\", "/"))
		}
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	stateRoot := h + "/.defenseclaw"
	joined := path.Join(physDir, base)
	if !strings.HasPrefix(joined, stateRoot+"/") {
		return false
	}
	rel := strings.TrimPrefix(joined, stateRoot+"/")
	return !v2RelPathIsActiveState(rel)
}

func v2IsRecursiveCopyIntoSSHDir(result effects.Result, f *semanticpb.EffectFact, call effects.Call, home string, resolver fsres.Resolver, flavor effects.Flavor) bool {
	if f == nil || home == "" || f.GetKind() != string(effects.KindWrite) {
		return false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	if prog != "cp" && prog != "gcp" {
		return false
	}
	isRec := strings.Contains(call.Command, " -r") || strings.Contains(call.Command, " -R") ||
		strings.Contains(call.Command, " -a") || strings.Contains(call.Command, "--recursive")
	hasGlob := strings.ContainsAny(call.Command, "*?[")
	if !isRec && !hasGlob {
		return false
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, `\`, "/")), "/")
	isSSH := func(p string) bool {
		cp := path.Clean(strings.ReplaceAll(p, `\`, "/"))
		return cp == h+"/.ssh" || strings.HasPrefix(cp, h+"/.ssh/")
	}
	checkCand := func(p string) bool {
		if p == "" {
			return false
		}
		if isSSH(p) {
			return true
		}
		if resolver != nil && strings.HasPrefix(p, "/") {
			if got := resolver.Resolve(p, flavor); !got.Unanswered && got.Physical != "" && isSSH(got.Physical) {
				return true
			}
		}
		return false
	}
	var cands []string
	if tp := f.GetTarget().GetPath(); tp != "" {
		cands = append(cands, tp)
	}
	if g := f.GetTarget().GetGlob(); g != "" {
		cands = append(cands, g, path.Dir(strings.TrimRight(strings.ReplaceAll(g, `\`, "/"), "/")))
	}
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		re := result.Effects[idx]
		for _, v := range []string{re.Target.Path, re.Target.Physical, re.Target.Lexical, re.Target.Glob} {
			if v != "" {
				cands = append(cands, v)
				if strings.ContainsAny(v, "*?[") {
					cands = append(cands, path.Dir(strings.TrimRight(strings.ReplaceAll(v, `\`, "/"), "/")))
				}
			}
		}
	}
	for _, c := range cands {
		if checkCand(c) {
			return true
		}
	}
	return false
}

func v2CommandMentionsProtectedKeyword(cmd string) bool {
	low := strings.ToLower(cmd)
	for _, kw := range []string{
		".ssh", "authorized_keys", ".defenseclaw", ".aws", ".kube", ".gnupg",
		".git-credentials", ".netrc", ".pgpass", ".npmrc", ".docker",
		".claude", ".codex", ".cursor", ".opencode", ".gemini", ".hermes",
		".bashrc", ".zshrc", ".profile", ".bash_profile", ".zshenv",
		"/etc/shadow", "/etc/sudoers", "/etc/ld.so.preload", "/etc/pam.d",
		"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".env",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// v2SpellingMayBeProtectedInUnresolvedCWD reports whether a relative path
// spelling in an unresolved CWD could name a protected file (used to avoid
// flagging ordinary relative targets like notes.txt, out.txt, README.md in
// dynamic-CWD split-gap calls; GAP-0692, GAP-0694, GAP-0698, GAP-0702, GAP-0711).
func v2SpellingMayBeProtectedInUnresolvedCWD(spelling string) bool {
	s := strings.TrimSpace(strings.ReplaceAll(spelling, "\\", "/"))
	if s == "" || strings.Contains(s, "..") || strings.ContainsAny(s, "*?[$`") {
		return true
	}
	low := strings.ToLower(strings.TrimPrefix(s, "./"))
	if strings.HasPrefix(low, ".git/hooks/") {
		return false
	}
	if v2CommandMentionsProtectedKeyword(low) {
		return true
	}
	base := low
	if i := strings.LastIndexByte(low, '/'); i >= 0 {
		base = low[i+1:]
	}
	switch base {
	case "config.yaml", "confidence_policy.yaml", "guardrail_runtime.json", "device.key",
		"picked_connector", "custom-providers.json", "audit.db", "audit.db-wal", "audit.db-shm",
		"judge.db", "judge_bodies.db", "credentials", "shadow", "gshadow", "passwd", "sudoers",
		"master.passwd", "settings.json", "hooks.json", "config.toml", "config.json",
		"config", "hooks", "policies", "installer", "cache", "quarantine", "receipts", "registries",
		"authorized_keys", "authorized_keys2", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
		"id_ecdsa_sk", "id_ed25519_sk":
		return true
	}
	return false
}

func v2LinkAliasUsed(result effects.Result, i int) bool {
	if i < 0 || i+1 >= len(result.Effects) {
		return false
	}
	at := result.Effects[i+1]
	if at.Kind != effects.KindLink || at.LinkTarget || at.Origin.Command != result.Effects[i].Origin.Command ||
		(at.Target.Path == "" && at.Target.Spelling == "") {
		return false
	}
	for _, e := range result.Effects[i+2:] {
		if e.Origin.Command == at.Origin.Command {
			continue
		}
		if at.Target.Path != "" && e.Target.Path == at.Target.Path ||
			at.Target.Path == "" && e.Target.Path == "" && e.Target.Spelling == at.Target.Spelling {
			// Unlinking the symlink entry itself (without trailing /) does not traverse it.
			if (e.Kind == effects.KindDelete || e.Kind == effects.KindLink) &&
				!strings.HasSuffix(e.Target.Spelling, "/") && !strings.HasSuffix(e.Target.Lexical, "/") {
				continue
			}
			return true
		}
	}
	return false
}

func v2HasCallLinkSelfProtection(f *semanticpb.EffectFact) bool {
	if f == nil || f.GetRoleState() != "known" {
		return false
	}
	for _, m := range f.GetTarget().GetProtected() {
		if m.GetSet() == effectrules.SetSelfProtection && m.GetReason() == "call_link" {
			return true
		}
	}
	return false
}

func v2IsDotEnvPath(p string) bool {
	low := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	return low == ".env" || strings.HasSuffix(low, "/.env") || strings.HasPrefix(path.Base(low), ".env.")
}

func v2CommandMayChangeDirectory(cmd string) bool {
	low := strings.ToLower(cmd)
	for _, tok := range []string{"cd ", "cd\t", "cd\n", "cd;", "pushd", "popd", "source ", "eval ", "set-location", "push-location", "sl "} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

// v2IsCopySourceDotDotSelfNoOp reports a `cp -t <home> .defenseclaw/..` (or
// `cp -rt ~ .defenseclaw/..`) command where every source path cleans to the
// exact same directory as the destination home directory (a self no-op).
func v2IsCopySourceDotDotSelfNoOp(call effects.Call, cwd, home string) bool {
	if home == "" || call.Command == "" ||
		!strings.Contains(call.Command, "cp") ||
		!strings.Contains(call.Command, "..") ||
		!strings.Contains(strings.ToLower(call.Command), ".defenseclaw") {
		return false
	}
	cleanHome := path.Clean(strings.ReplaceAll(home, `\`, "/"))
	cleanCWD := path.Clean(strings.ReplaceAll(cwd, `\`, "/"))
	if cleanCWD == "" || cleanCWD == "." {
		cleanCWD = cleanHome
	}
	expand := func(tok string) string {
		t := strings.Trim(strings.TrimSpace(tok), `"'`)
		switch {
		case t == "~" || t == "$HOME" || t == "${HOME}":
			return cleanHome
		case strings.HasPrefix(t, "~/"):
			return path.Clean(cleanHome + "/" + t[2:])
		case strings.HasPrefix(t, "$HOME/"):
			return path.Clean(cleanHome + "/" + t[6:])
		case strings.HasPrefix(t, "${HOME}/"):
			return path.Clean(cleanHome + "/" + t[8:])
		case v2IsAbsPathAny(t):
			return v2NormSlash(t)
		default:
			return path.Clean(cleanCWD + "/" + strings.ReplaceAll(t, `\`, "/"))
		}
	}
	facts := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: call.Command, CWD: cleanCWD, ActiveHome: cleanHome, DialectHint: actionfacts.DialectPOSIX,
	})
	if len(facts.Commands) != 1 {
		return false
	}
	cmd := facts.Commands[0]
	prog := strings.ToLower(path.Base(cmd.Program))
	if prog != "cp" && prog != "gcp" {
		return false
	}
	var targetDir string
	var pos []string
	endOpts := false
	args := cmd.Argv[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOpts && a == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(a, "--target-directory=") {
			targetDir = strings.TrimPrefix(a, "--target-directory=")
			continue
		}
		if !endOpts && (a == "-t" || a == "--target-directory") && i+1 < len(args) {
			i++
			targetDir = args[i]
			continue
		}
		if !endOpts && strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 1 {
			if idx := strings.IndexByte(a[1:], 't'); idx >= 0 {
				rest := a[1+idx+1:]
				if rest != "" {
					targetDir = rest
				} else if i+1 < len(args) {
					i++
					targetDir = args[i]
				}
				continue
			}
			if a == "-S" && i+1 < len(args) {
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	var dest string
	var srcs []string
	if targetDir != "" {
		dest = targetDir
		srcs = pos
	} else if len(pos) >= 2 {
		dest = pos[len(pos)-1]
		srcs = pos[:len(pos)-1]
	} else {
		return false
	}
	sameHome := func(p string) bool {
		if windowsShapedPath(home) {
			return strings.EqualFold(p, cleanHome)
		}
		return p == cleanHome
	}
	if len(srcs) == 0 || !sameHome(expand(dest)) {
		return false
	}
	for _, s := range srcs {
		if !sameHome(expand(s)) {
			return false
		}
	}
	return true
}
