// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"runtime"
	"slices"
	"strings"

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
	StrictPolicy         bool
	Managed              bool
	Tier                 effectTierMode // tierFull (default) | tierRestricted
	Resolver             fsres.Resolver
	Lstat                func(string) (os.FileInfo, error)
	SkipLocalFS          bool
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
		return effects.Call{Surface: effects.SurfaceShell, Tool: req.Tool, Command: req.Command, Args: req.Args}, opts, true
	case len(req.Argv) > 0:
		return effects.Call{Surface: effects.SurfaceArgv, Tool: req.Tool, Argv: req.Argv, Args: req.Args}, opts, true
	case len(req.Args) > 0:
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
func v2ProtectedSets(result effects.Result, f *semanticpb.EffectFact, t *semanticpb.EffectTarget, kind string, flavor effects.Flavor, res ...fsres.Resolver) (known, maybe []string) {
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	canonicalKnown := f.GetTargetState() == "known" && f.GetRoleState() == "known" && len(f.GetReasons()) == 0 && t.GetPath() != ""
	spelling := ""
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		spelling = result.Effects[idx].Target.Spelling
	}
	for _, m := range t.GetProtected() {
		reason := m.GetReason()
		switch {
		case v2IsMVReplaceSymlink(prog, kind, reason, t.GetPath(), flavor, res...):
		case kind == string(effects.KindRead) && reason == "unresolved":
		case reason == "cwd" && t.GetGlob() == "" && spelling != "" && !v2SpellingMayBeProtectedInUnresolvedCWD(spelling):
		case canonicalKnown && reason == "wrong_dir":
			// A known canonical absolute path outside $HOME (e.g. a repo fixture
			// /repo/fixtures/.ssh/authorized_keys or sudo -D /tmp .defenseclaw/config.yaml)
			// is not a HOME/CDPATH redirection onto a protected user file.
		case prog == "mkdir" && (reason == "dir" || reason == "protected_dir" || reason == "tree" || (m.GetSet() == effectrules.SetSelfProtection && reason == "")):
			// mkdir -p ~/.ssh or ~/.defenseclaw/policies creates a directory without writing any member file.
		case kind == string(effects.KindPermissionChange) && m.GetSet() == effectrules.SetSSHAuthorizedKeys && (reason == "dir" || reason == "protected_dir"):
			// chmod 700 ~/.ssh sets standard SSH directory permissions without modifying authorized_keys.
		case kind == string(effects.KindPermissionChange) && m.GetSet() == effectrules.SetSelfProtection && (reason == "dir" || reason == "protected_dir"):
			// Folder-level chown/chmod on ~/.defenseclaw itself does not overwrite state files (GAP-2045).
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
	if _, ok := effectrules.MatchCredentialFileShape(path); !ok {
		matched := false
		if len(res) > 0 && res[0] != nil {
			if phys := res[0].Resolve(path, flavor).Physical; phys != "" {
				_, matched = effectrules.MatchCredentialFileShape(phys)
			}
		}
		if !matched {
			return decide.Proof{}, false
		}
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

// v2SafeStateFolderOp reports benign folder-level operations on ~/.defenseclaw
// (mkdir -p, touch, or log-only find cleanup) that do not overwrite or delete
// DefenseClaw state files.
func v2SafeStateFolderOp(f *semanticpb.EffectFact, call effects.Call) bool {
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	switch prog {
	case "mkdir", "touch":
		return true
	case "find":
		// `find ~/.defenseclaw -name '*.log' ... -delete` deletes only log files.
		low := strings.ToLower(call.Command)
		if strings.Contains(low, ".log") && !strings.Contains(low, "config") &&
			!strings.Contains(low, "audit") && !strings.Contains(low, "policy") &&
			!strings.Contains(low, "hook") {
			return true
		}
	case "cp", "rsync":
		low := strings.ToLower(call.Command)
		if !strings.Contains(low, " -t ") && !strings.Contains(low, "-rt") && !strings.Contains(low, "--no-target-directory") &&
			!strings.Contains(low, "config") && !strings.Contains(low, "audit") && !strings.Contains(low, "policy") &&
			!strings.Contains(low, "policies") && !strings.Contains(low, "hook") && !strings.Contains(low, "installer") &&
			!strings.Contains(low, "guardrail") && !strings.Contains(low, "xargs") && !strings.Contains(low, "{") &&
			!strings.Contains(low, "newstate") {
			return true
		}
	}
	return false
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
	hasCallLinkState := v2HasCallLinkSelfProtection(f)
	if !hasCallLinkState && !v2StateTreeDestMayBeDirOK(f) && (!v2MutationTargetKnown(f) || (!v2MutationReasonsAccounted(f) && !v2IsStaticShellRedirWrite(f))) {
		return nil, false
	}
	t := f.GetTarget()
	canonOK := effectrules.CanonicalAbsolute(t.GetPath(), flavor)
	if !canonOK && !hasCallLinkState {
		return nil, false
	}
	if v2StateTreeDestMayBeDirOK(f) {
		return []decide.Proof{{Kind: kind, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}}, false
	}
	destExact := v2OnlyDestMayBeDirOnExactFile(f)
	for _, match := range t.GetProtected() {
		r := match.GetReason()
		if match.GetState() != semantic.ProtectedKnown && !(destExact && (r == "exact" || r == "call_maybe")) && !(r == "call_link" && match.GetSet() == effectrules.SetSelfProtection) {
			continue
		}
		if v2IsMVReplaceSymlink(f.GetOrigin().GetProgram(), f.GetKind(), r, t.GetPath(), flavor, res...) {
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
		if decide.RuleFor(p) == "" {
			continue
		}
		proofs = append(proofs, p)
	}
	return proofs, shellRC
}

type v2Classified struct {
	effectClass
	shellRCWrite bool
}

func v2ClassifyEffects(result effects.Result, facts []*semanticpb.EffectFact, call effects.Call, flavor effects.Flavor, tier effectTierMode, env effectReachEnv, res ...fsres.Resolver) v2Classified {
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
		known, maybe := v2ProtectedSets(result, f, t, kind, flavor, res...)
		if proof, ok := v2KnownCredentialFileUploadProof(result, f, flavor, res...); ok && fullyAccounted && len(c.uploadProofs) == 0 {
			c.uploadProofs = append(c.uploadProofs, proof)
		}
		if proof, ok := v2ChmodStateWriteProof(f, call, flavor); ok {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
			c.touches, c.known, c.knownMutation = true, true, true
			touchSets = append(touchSets, effectrules.SetSelfProtection)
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
			// Ignore non-mutating metadata listing / test commands on non-credential paths,
			// and dynamic eval with no protected target reference in the command.
			prog := strings.ToLower(f.GetOrigin().GetProgram())
			if (prog == "ls" || prog == "dir" || prog == "stat" || prog == "file" || prog == "test" || prog == "[" || prog == "[[") &&
				!effectSetContains(known, effectrules.SetCredentials) && !effectSetContains(maybe, effectrules.SetCredentials) {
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
		r := ""
		if !unknownEffect || len(mutationProofs) == 0 {
			lexGlob := ""
			if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
				lexGlob = result.Effects[idx].Target.Lexical
			}
			r = factReach(f, known, unknownEffect, env, flavor, lexGlob)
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
			if v2IsMVReplaceSymlink(f.GetOrigin().GetProgram(), f.GetKind(), r, t.GetPath(), flavor, res...) {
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
	if proof, ok := v2CommandLinkInPlaceStateProof(result, call, env.Home, flavor); ok {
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
		if match.GetReason() == effectrules.ReasonLinkExact || match.GetReason() == "link" {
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
