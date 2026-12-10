// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"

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
	Dialect                effects.Dialect
	Windows                bool
	WindowsPowerShellShell bool
	HostScriptTwinOff      bool
	InspectToolNoCWD       bool
	Login                string
	Profile              string // "default" | "permissive" | "strict"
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
		MaxEffects:  1280,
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
		if rawCmdArgs, ok := connector.ShellCommandArgs(req.Connector, req.Tool, req.Args); ok {
			var cm struct {
				Command string `json:"command"`
			}
			if json.Unmarshal(rawCmdArgs, &cm) == nil && strings.TrimSpace(cm.Command) != "" {
				return effects.Call{Surface: effects.SurfaceShell, Tool: req.Tool, Command: cm.Command, Args: rawCmdArgs}, opts, true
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
func v2ProtectedSets(f *semanticpb.EffectFact, t *semanticpb.EffectTarget, kind string) (known, maybe []string) {
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	canonicalKnown := f.GetTargetState() == "known" && f.GetRoleState() == "known" && len(f.GetReasons()) == 0 && t.GetPath() != ""
	wrongDirSafe := canonicalKnown || (kind != string(effects.KindPermissionChange) && t.GetPath() != "" &&
		!slices.ContainsFunc(f.GetReasons(), func(r string) bool {
			if _, code, ok := strings.Cut(r, ":"); ok {
				r = code
			}
			return r != string(effects.ReasonDestMayBeDir) && r != string(effects.ReasonEnvInput) && r != string(effects.ReasonForeignContext)
		}))
	for _, m := range t.GetProtected() {
		reason := m.GetReason()
		switch {
		case v2IsMVReplaceSymlink(prog, kind, reason):
		case strings.EqualFold(prog, "install") && kind == string(effects.KindWrite) &&
			(reason == effectrules.ReasonLinkExact || reason == "link") && m.GetSet() == effectrules.SetAgentHookConfig:
		case len(t.GetKey()) >= 3 && ((t.GetKey()[0] >= 'a' && t.GetKey()[0] <= 'z') || (t.GetKey()[0] >= 'A' && t.GetKey()[0] <= 'Z')) &&
			t.GetKey()[1] == ':' && t.GetKey()[2] != '\\' && t.GetKey()[2] != '/':
		case kind == string(effects.KindRead) && reason == "unresolved":
		case wrongDirSafe && reason == "wrong_dir":
			// A known canonical absolute path outside $HOME (e.g. a repo fixture
			// /repo/fixtures/.ssh/authorized_keys or sudo -D /tmp .defenseclaw/config.yaml)
			// is not a HOME/CDPATH redirection onto a protected user file.
		case prog == "mkdir" && (reason == "dir" || reason == "protected_dir" || reason == "tree"):
			// mkdir -p ~/.ssh or ~/.defenseclaw/policies creates a directory without writing any member file.
		case kind == string(effects.KindPermissionChange) && m.GetSet() == effectrules.SetSSHAuthorizedKeys && (reason == "dir" || reason == "protected_dir"):
			// chmod 700 ~/.ssh sets standard SSH directory permissions without modifying authorized_keys.
		case kind == string(effects.KindPermissionChange) && m.GetSet() == effectrules.SetSelfProtection && (reason == "dir" || reason == "protected_dir"):
			// Folder-level chown/chmod on ~/.defenseclaw itself does not overwrite state files (GAP-2045).
		case reason == "cwd" && f.GetOrigin().GetDialect() == string(effects.DialectPowerShell) &&
			m.GetSet() == effectrules.SetSelfProtection && !strings.Contains(strings.ToLower(t.GetKey()), ".defenseclaw"):
			// Documented GAP-1556/GAP-2259 limit: bare config.yaml under dynamic/moved PowerShell CWD stays allow.
		case reason == "cwd" && f.GetOrigin().GetDialect() == string(effects.DialectPowerShell) &&
			m.GetSet() == effectrules.SetAgentHookConfig &&
			!strings.Contains(strings.ToLower(t.GetKey()), ".claude") &&
			!strings.Contains(strings.ToLower(t.GetKey()), ".codex") &&
			!strings.Contains(strings.ToLower(t.GetKey()), ".cursor") &&
			!strings.Contains(strings.ToLower(t.GetKey()), ".gemini"):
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
	for _, seg := range strings.Split(strings.ReplaceAll(path, `\`, "/"), "/") {
		if strings.HasPrefix(seg, "~") {
			return decide.Proof{}, false
		}
	}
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
	if !v2StateTreeDestMayBeDirOK(f) && (!v2MutationTargetKnown(f) || (!v2MutationReasonsAccounted(f) && !v2IsStaticShellRedirWrite(f))) {
		return nil, false
	}
	t := f.GetTarget()
	canonOK := effectrules.CanonicalAbsolute(t.GetPath(), flavor)
	if !canonOK {
		return nil, false
	}
	if v2StateTreeDestMayBeDirOK(f) {
		return []decide.Proof{{Kind: kind, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}}, false
	}
	destExact := v2OnlyDestMayBeDirOnExactFile(f)
	for _, match := range t.GetProtected() {
		r := match.GetReason()
		if match.GetState() != semantic.ProtectedKnown && !(destExact && (r == "exact" || r == "call_maybe")) {
			continue
		}
		if v2IsMVReplaceSymlink(f.GetOrigin().GetProgram(), f.GetKind(), r) ||
			(strings.EqualFold(f.GetOrigin().GetProgram(), "install") && f.GetKind() == string(effects.KindWrite) &&
				(r == effectrules.ReasonLinkExact || r == "link") && match.GetSet() == effectrules.SetAgentHookConfig) {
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
			if kind != decide.KindPerm && (isExactOrLink || r == "other_home") {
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
			continue
		}
		kind := f.GetKind()
		if flavor == effects.FlavorPOSIX && f.GetOrigin().GetDialect() == string(effects.DialectPOSIX) &&
			strings.EqualFold(f.GetOrigin().GetProgram(), "remove-item") {
			continue
		}
		if flavor == effects.FlavorWindows {
			if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
				sp := strings.Trim(strings.TrimSpace(result.Effects[idx].Target.Spelling), `"'`)
				if len(sp) >= 3 && ((sp[0] >= 'a' && sp[0] <= 'z') || (sp[0] >= 'A' && sp[0] <= 'Z')) &&
					sp[1] == ':' && sp[2] != '\\' && sp[2] != '/' {
					continue
				}
			}
		}
		if kind == string(effects.KindRead) && !windowsShapedPath(env.Home) && f.GetTargetState() != "known" {
			key := strings.ToLower(strings.TrimSpace(t.GetKey()))
			lowCmd := strings.ToLower(call.Command)
			if strings.HasPrefix(key, "$env:") || strings.HasPrefix(key, "%") ||
				((t.GetPath() == "" || effectSetContains(f.GetReasons(), string(effects.ReasonDynamicExpansion))) &&
					(strings.Contains(lowCmd, "$env:") || strings.Contains(lowCmd, "%")) &&
					!strings.ContainsAny(call.Command, ";|>&`")) {
				continue
			}
		}
		known, maybe := v2ProtectedSets(f, t, kind)
		if proof, ok := v2KnownCredentialFileUploadProof(result, f); ok && fullyAccounted && len(c.uploadProofs) == 0 {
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
		case kind == string(effects.KindLink) && effectFactIsLinkTarget(result, f) && effectLinkAliasUsed(result, int(f.GetIndex())-1):
			relevant = true
		case knownRead:
			// A known-role read (e.g. cp ~/.defenseclaw/conf*.yaml, shasum hooks/*.sh,
			// ls -l ~/.zshrc) is only security-relevant when reading credentials.
			if effectSetContains(known, effectrules.SetCredentials) || effectSetContains(maybe, effectrules.SetCredentials) {
				relevant = true
			}
		case unknownEffect:
			// Ignore non-mutating metadata listing commands (ls, stat, file) on non-credential paths,
			// and non-mutating symlink targets whose alias is never used later in the call.
			prog := strings.ToLower(f.GetOrigin().GetProgram())
			if (prog == "ls" || prog == "dir" || prog == "stat" || prog == "file" || prog == "test-path") &&
				!effectSetContains(known, effectrules.SetCredentials) && !effectSetContains(maybe, effectrules.SetCredentials) {
				relevant = false
			} else if v2LinkTargetIsNonMutating(result, f) && !effectLinkAliasUsed(result, int(f.GetIndex())-1) {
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
		readProof, hasReadProof := v2KnownCredentialReadProof(result, f, flavor, res)
		envReadKnown := hasReadProof && effectrules.EnvInput(f)
		r := ""
		if !envReadKnown && (!unknownEffect || len(mutationProofs) == 0) {
			r = factReach(f, known, unknownEffect, env, flavor)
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
			if v2IsMVReplaceSymlink(f.GetOrigin().GetProgram(), f.GetKind(), r) {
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
		f.GetTargetState() != "known" || (f.GetRoleState() != "known" && !effectrules.EnvInput(f)) {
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
