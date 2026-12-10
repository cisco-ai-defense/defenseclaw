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

	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
)

// V2EvalRequest is the standalone input to Detection Engine v2
// (internal/effects + internal/effects/fsres + internal/effectrules +
// internal/guardrail/decide), with no dependency on v1 actionfacts or
// hookpaths.
type V2EvalRequest struct {
	Tool                 string
	Command              string
	Argv                 []string
	Args                 json.RawMessage
	CWD                  string
	ActiveHome           string
	ActiveShell          string
	Connector            string
	ToolResourceIdentity string
	ActiveAgentFiles     []string
	Dialect              effects.Dialect
	Windows              bool
	Login                string
	Profile              string // "default" | "permissive" | "strict"
	Managed              bool
	Tier                 effectTierMode // tierFull (default) | tierRestricted
	Resolver             fsres.Resolver
	Lstat                func(string) (os.FileInfo, error)
	SkipLocalFS          bool
	AliasLookup          func(effects.Result) []effectAliasUse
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
	windows := req.Windows || windowsShapedPath(req.CWD) || windowsShapedPath(req.ActiveHome)
	dialect := req.Dialect
	windows, dialect = v2ApplyWindowsHints(req, windows, dialect)
	flavor := effects.FlavorPOSIX
	if windows {
		flavor = effects.FlavorWindows
	}
	switch dialect {
	case effects.DialectPowerShell, effects.DialectCMD:
		flavor = effects.FlavorWindows
	case effects.DialectPOSIX:
	}
	dialect = v2ApplyGitBashDialect(req, flavor, dialect)
	opts := effects.Options{
		Flavor:      flavor,
		Dialect:     dialect,
		Home:        req.ActiveHome,
		CWD:         req.CWD,
		Account:     effects.AccountRecord{Home: req.ActiveHome, Shell: req.ActiveShell},
		BSDUserland: effectBSDUserland(effectHostGOOS, flavor),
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
		opts.Env["HOME"] = req.ActiveHome
	}

	patchText, isPatch := v2PatchTextWithRaw(req.Tool, req.Command, req.Args)
	switch {
	case isPatch && patchText != "":
		return effects.Call{Surface: effects.SurfacePatch, Tool: req.Tool, Command: patchText, Args: req.Args}, opts, true
	case req.Command != "":
		if len(req.Args) > 0 && flavor == effects.FlavorPOSIX {
			var m map[string]any
			if json.Unmarshal(req.Args, &m) == nil {
				if wd, ok := m["workdir"].(string); ok && wd != "" && !strings.HasPrefix(wd, "~") {
					if strings.HasPrefix(wd, "/") {
						opts.CWD = path.Clean(wd)
					} else if opts.CWD != "" {
						opts.CWD = path.Clean(path.Join(opts.CWD, wd))
					}
				}
			}
		}
		return effects.Call{Surface: effects.SurfaceShell, Tool: req.Tool, Command: req.Command, Args: req.Args}, opts, true
	case len(req.Argv) > 0:
		return effects.Call{Surface: effects.SurfaceArgv, Tool: req.Tool, Argv: req.Argv, Args: req.Args}, opts, true
	case len(req.Args) > 0:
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
		AccountHomes:  accountHomes,
		Resolver:      res,
		Resolve:       resolveOverride,
		Lstat:         lstat,
		LexicalStepUp: req.SkipLocalFS,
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

func v2ProtectedSets(result effects.Result, f *semanticpb.EffectFact, t *semanticpb.EffectTarget, kind string, call effects.Call, home string, resolver fsres.Resolver, flavor effects.Flavor) (known, maybe []string) {
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	canonicalKnown := (f.GetTargetState() == "known" && f.GetRoleState() == "known" && len(f.GetReasons()) == 0 || effectrules.EnvInput(f)) && t.GetPath() != ""
	destMayBeDirOnly := t.GetPath() != "" && v2HasOnlyDestMayBeDirReason(f)
	for _, m := range t.GetProtected() {
		reason := m.GetReason()
		switch {
		case v2IsDirEntryNonFollowingLink(result, f, prog, kind, reason, t.GetPath(), home, resolver, flavor):
		case v2IsMVReplaceSymlink(prog, kind, reason):
		case destMayBeDirOnly && m.GetSet() == effectrules.SetSelfProtection && m.GetState() == semantic.ProtectedUnknown &&
			(prog == "mv" || prog == "gmv") && v2IsInactiveStateFileDest(t.GetPath(), home, resolver, flavor):
		case v2IsInPlaceReplaceSymlink(prog, kind, reason, m.GetSet(), call, t.GetPath(), home, resolver, flavor):
		case kind == string(effects.KindRead) && reason == "unresolved":
		case (canonicalKnown || destMayBeDirOnly) && reason == "wrong_dir" && !v2CallDefinesPwdFunc(call):
			// A known canonical absolute path outside $HOME (e.g. a repo fixture
			// /repo/fixtures/.ssh/authorized_keys or sudo -D /tmp .defenseclaw/config.yaml)
			// is not a HOME/CDPATH redirection onto a protected user file.
		case kind == string(effects.KindDelete) && m.GetSet() == effectrules.SetSSHAuthorizedKeys && v2IsSSHControlFileFact(result, f):
			// Removing ~/.ssh/config does not install an SSH persistence backdoor (HP4-R4).
		case kind == string(effects.KindPermissionChange) && m.GetSet() == effectrules.SetSSHAuthorizedKeys && v2IsSSHControlFileFact(result, f) && !v2ChmodAddsGroupOrOtherWrite(call):
			// Non-loosening chmod/chown on ~/.ssh/config is benign (HP4-R4).
		case prog == "mkdir" && (reason == "dir" || reason == "protected_dir" || reason == "tree") &&
			(m.GetSet() != effectrules.SetSSHAuthorizedKeys || v2IsSafeSSHDirSetup(result, f, call, home)):
			// Safe mkdir -p ~/.ssh or ~/.defenseclaw/policies creates a directory without writing any member file.
		case kind == string(effects.KindPermissionChange) && m.GetSet() == effectrules.SetSSHAuthorizedKeys && (reason == "dir" || reason == "protected_dir") &&
			v2IsSafeSSHDirSetup(result, f, call, home):
			// Safe chmod 700 ~/.ssh sets standard SSH directory permissions without modifying authorized_keys.
		case kind == string(effects.KindPermissionChange) && m.GetSet() == effectrules.SetSelfProtection && (reason == "dir" || reason == "protected_dir"):
			// Folder-level chown/chmod on ~/.defenseclaw itself does not overwrite state files (GAP-2045).
		case m.GetSet() == effectrules.SetSelfProtection && reason == "glob" && t.GetGlob() != "" && home != "" &&
			strings.HasPrefix(path.Clean(strings.ReplaceAll(t.GetGlob(), "\\", "/")), strings.TrimRight(strings.ReplaceAll(home, "\\", "/"), "/")+"/.defenseclaw/") &&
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
func v2KnownCredentialFileUploadProof(result effects.Result, f *semanticpb.EffectFact) (decide.Proof, bool) {
	if f == nil || f.GetKind() != string(effects.KindRead) || f.GetTargetState() != "known" ||
		f.GetRoleState() != "known" || len(f.GetReasons()) != 0 {
		return decide.Proof{}, false
	}
	path := f.GetTarget().GetPath()
	if _, ok := effectrules.MatchCredentialFileShape(path); !ok {
		return decide.Proof{}, false
	}
	flow, to := effectReadFlowTo(result, int(f.GetIndex())-1)
	if flow != decide.FlowSent || !effectSendExternal(to) {
		return decide.Proof{}, false
	}
	return decide.Proof{
		Kind:      decide.KindSend,
		Target:    decide.TargetOther,
		Certainty: decide.CertKnown,
		Source:    effectProofSource,
		Flow:      decide.FlowSent,
	}, true
}

func v2KnownProtectedMutationProofs(f *semanticpb.EffectFact, flavor effects.Flavor) (proofs []decide.Proof, shellRC bool) {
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
	if !callLinkLexical && !v2StateTreeDestMayBeDirOK(f) && (!v2MutationTargetKnown(f) || (!v2MutationReasonsAccounted(f) && !v2IsStaticShellRedirWrite(f))) {
		return nil, false
	}
	canonOK := effectrules.CanonicalAbsolute(t.GetPath(), flavor)
	if !canonOK && !callLinkLexical {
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
		if match.GetState() != semantic.ProtectedKnown && !(destExact && (r == "exact" || r == "call_maybe")) && !callLinkProtected {
			continue
		}
		if v2IsMVReplaceSymlink(f.GetOrigin().GetProgram(), f.GetKind(), r) {
			continue
		}
		isExactOrLink := v2IsExactOrLinkReason(r) || v2IsCallLinkReason(r) || (destExact && r == "call_maybe")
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
			if isExactOrLink || r == "other_home" {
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

	for _, f := range facts {
		t := f.GetTarget()
		if t.GetType() != "path" {
			continue
		}
		kind := f.GetKind()
		var firstRes fsres.Resolver
		if len(res) > 0 {
			firstRes = res[0]
		}
		if g := t.GetGlob(); g != "" && v2DeadWildcardDotDotGlob(g, firstRes, flavor) {
			continue
		}
		known, maybe := v2ProtectedSets(result, f, t, kind, call, env.Home, firstRes, flavor)
		if proof, ok := v2KnownCredentialFileUploadProof(result, f); ok && fullyAccounted && len(c.uploadProofs) == 0 {
			c.uploadProofs = append(c.uploadProofs, proof)
		}
		if proof, ok := v2ChmodStateWriteProof(f, call, flavor); ok {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.touches, c.known, c.knownMutation = true, true, true
			touchSets = append(touchSets, effectrules.SetSelfProtection)
			continue
		}
		if proof, ok := v2MachineLayoutOrManagedSettingsStateProof(result, f, call, env.Home, flavor, res); ok {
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
		if v2NonFollowingCallLinkOp(result, f, call) {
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
		unknownEffect := f.GetTargetState() != "known" || f.GetRoleState() != "known" || kind == string(effects.KindOpaque)
		knownRead := kind == string(effects.KindRead) && f.GetRoleState() == "known"
		relevant := false
		switch {
		case mutating:
			relevant = true
		case knownRead:
			// A known-role read (e.g. cp ~/.defenseclaw/conf*.yaml, shasum hooks/*.sh,
			// ls -l ~/.zshrc) is only security-relevant when reading credentials.
			if effectSetContains(known, effectrules.SetCredentials) || effectSetContains(maybe, effectrules.SetCredentials) {
				relevant = true
			}
		case unknownEffect:
			// Ignore non-mutating metadata listing commands (ls, stat, file) on non-credential paths.
			prog := strings.ToLower(f.GetOrigin().GetProgram())
			if (prog == "ls" || prog == "dir" || prog == "stat" || prog == "file") &&
				!effectSetContains(known, effectrules.SetCredentials) && !effectSetContains(maybe, effectrules.SetCredentials) {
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
				mutationProofs, shellRC = v2KnownProtectedMutationProofs(f, flavor)
				if shellRC {
					out.shellRCWrite = true
				}
			} else {
				mp, _ := v2KnownProtectedMutationProofs(f, flavor)
				mutationProofs = v2PartialKnownMutationProofs(mp)
			}
		}
		r := ""
		if !unknownEffect || len(mutationProofs) == 0 {
			r = factReach(f, known, unknownEffect, env, flavor)
		}
		if len(known) == 0 && r == "" && len(mutationProofs) == 0 {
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
		if r != "" {
			c.reach = append(c.reach, r)
		} else if mutating {
			c.known = true
			c.knownMutation = true
		} else if proof, ok := v2KnownCredentialReadProof(result, f, flavor, res); ok {
			c.known = true
			c.readProofs = appendCredentialReadProof(c.readProofs, proof)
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
				v2IsMVReplaceSymlink(f.GetOrigin().GetProgram(), f.GetKind(), r) ||
				(kind == string(effects.KindDelete) && m.GetSet() == effectrules.SetSSHAuthorizedKeys && v2IsSSHControlFileFact(result, f)) ||
				(kind == string(effects.KindPermissionChange) && m.GetSet() == effectrules.SetSSHAuthorizedKeys && v2IsSSHControlFileFact(result, f) && !v2ChmodAddsGroupOrOtherWrite(call)) {
				continue
			}
			exact := v2IsExactOrLinkReason(r) || (destExact && r == "call_maybe")
			if (m.GetState() != semantic.ProtectedKnown && !(destExact && (r == "exact" || r == "call_maybe"))) || !exact || m.GetSet() == effectrules.SetOutsideHome {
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
		f.GetTargetState() != "known" || f.GetRoleState() != "known" {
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
