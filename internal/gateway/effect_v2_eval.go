// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"runtime"
	"slices"
	"sort"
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
	flavor := effects.FlavorPOSIX
	if windows {
		flavor = effects.FlavorWindows
	}
	dialect := req.Dialect
	switch dialect {
	case effects.DialectPowerShell, effects.DialectCMD:
		flavor = effects.FlavorWindows
	case effects.DialectPOSIX:
	default:
		if windows && req.Connector == "claudecode" && strings.EqualFold(req.Tool, "Bash") {
			dialect = effects.DialectPOSIX
		}
	}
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

	patchText := v2PatchText(req.Command, req.Args)
	switch {
	case effectPatchTool(req.Tool) && patchText != "":
		return effects.Call{Surface: effects.SurfacePatch, Tool: req.Tool, Command: patchText, Args: req.Args}, opts, true
	case req.Command != "":
		return effects.Call{Surface: effects.SurfaceShell, Tool: req.Tool, Command: req.Command, Args: req.Args}, opts, true
	case len(req.Argv) > 0:
		return effects.Call{Surface: effects.SurfaceArgv, Tool: req.Tool, Argv: req.Argv, Args: req.Args}, opts, true
	case len(req.Args) > 0:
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
		if req.SkipLocalFS {
			resolveOverride = func(path string) (string, bool) { return path, true }
		} else {
			resolveOverride = effectResolverOverride
		}
	}
	env := effectrules.Env{
		Home:         req.ActiveHome,
		Flavor:       opts.Flavor,
		AccountHomes: accountHomes,
		Resolver:     res,
		Resolve:      resolveOverride,
		Lstat:        lstat,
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
	for _, m := range t.GetProtected() {
		reason := m.GetReason()
		switch {
		case kind == string(effects.KindRead) && reason == "unresolved":
		case canonicalKnown && reason == "wrong_dir":
			// A known canonical absolute path outside $HOME (e.g. a repo fixture
			// /repo/fixtures/.ssh/authorized_keys or sudo -D /tmp .defenseclaw/config.yaml)
			// is not a HOME/CDPATH redirection onto a protected user file.
		case prog == "mkdir" && (reason == "dir" || reason == "protected_dir" || reason == "tree"):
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
	default:
		return nil, false
	}
	if f.GetTargetState() != "known" || !effectNamedRoleKnown(f) {
		return nil, false
	}
	t := f.GetTarget()
	canonOK := effectrules.CanonicalAbsolute(t.GetPath(), flavor)
	if !canonOK {
		return nil, false
	}
	for _, match := range t.GetProtected() {
		if match.GetState() != semantic.ProtectedKnown {
			continue
		}
		r := match.GetReason()
		isExactOrLink := r == "exact" || r == "tree" || r == effectrules.ReasonLinkExact || r == "link"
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

func v2ClassifyEffects(result effects.Result, facts []*semanticpb.EffectFact, call effects.Call, flavor effects.Flavor, tier effectTierMode, env effectReachEnv) v2Classified {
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
		known, maybe := v2ProtectedSets(f, t, kind)
		if proof, ok := v2KnownCredentialFileUploadProof(result, f); ok && fullyAccounted && len(c.uploadProofs) == 0 {
			c.uploadProofs = append(c.uploadProofs, proof)
		}
		if len(known) == 0 && len(maybe) == 0 {
			continue
		}
		// Preserve benign mixed-purpose agent hook config writes that keep DefenseClaw hooks intact.
		if fullyAccounted && len(known) == 1 && known[0] == effectrules.SetAgentHookConfig && len(maybe) == 0 &&
			!effectrules.EnvInput(f) {
			if effectKnownHookConfigWritePreservesRegistration(result, f, env.Home) {
				continue
			}
		}
		mutating := mutatingEffectKind(kind)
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
		if len(known) == 0 && len(maybe) == 1 && maybe[0] == effectrules.SetSelfProtection && v2SafeStateFolderOp(f, call) {
			continue
		}
		if proof, ok := stateFolderWriteProof(f, flavor); ok && !v2SafeStateFolderOp(f, call) {
			c.mutationProofs = appendCredentialReadProof(c.mutationProofs, proof)
		}
		var mutationProofs []decide.Proof
		var shellRC bool
		if fullyAccounted {
			mutationProofs, shellRC = v2KnownProtectedMutationProofs(f, flavor)
			if shellRC {
				out.shellRCWrite = true
			}
		}
		r := ""
		if !unknownEffect || len(mutationProofs) == 0 {
			r = factReach(f, known, unknownEffect, env, flavor)
		}
		if len(known) == 0 && r == "" {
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
		} else if proof, ok := knownCredentialReadProof(result, f); ok {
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
			f.GetTargetState() != "known" || f.GetRoleState() != "known" || len(f.GetReasons()) != 0 {
			continue
		}
		if tier == tierRestricted &&
			!effectrules.RestrictedBlockCommand(f.GetOrigin().GetProgram(), effects.Surface(f.GetOrigin().GetSurface())) {
			continue
		}
		if !effectrules.CanonicalAbsolute(t.GetPath(), flavor) {
			continue
		}
		for _, m := range t.GetProtected() {
			exact := m.GetReason() == "exact" || m.GetReason() == "tree" || m.GetReason() == effectrules.ReasonLinkExact || m.GetReason() == "link"
			if m.GetState() != semantic.ProtectedKnown || !exact || m.GetSet() == effectrules.SetOutsideHome {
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
	c.sets = dedupeStrings(touchSets)
	c.reach = dedupeStrings(c.reach)
	c.restrictedSets = dedupeStrings(c.restrictedSets)
	c.writtenCredentialSets = dedupeStrings(c.writtenCredentialSets)
	return out
}

// EvaluateV2Standalone evaluates a single tool call purely with Detection
// Engine v2 (effects + fsres + effectrules + decide), without invoking v1
// actionfacts or hookpaths.
func EvaluateV2Standalone(req V2EvalRequest) V2EvalResult {
	if candidates, overflow := v2ExpandConflictingArgCandidates(req); overflow {
		return v2BuildConflictOverflowResult(req)
	} else if len(candidates) > 0 {
		best := evaluateV2StandaloneSingle(candidates[0])
		for _, cand := range candidates[1:] {
			res := evaluateV2StandaloneSingle(cand)
			if v2EvalActionRank(res.Action) > v2EvalActionRank(best.Action) ||
				(v2EvalActionRank(res.Action) == v2EvalActionRank(best.Action) && len(res.RuleIDs) > len(best.RuleIDs)) {
				best = res
			}
		}
		return best
	}
	return evaluateV2StandaloneSingle(req)
}

func v2EvalActionRank(action string) int {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case guardrailActionBlock:
		return 3
	case guardrailActionConfirm:
		return 2
	case guardrailActionAlert:
		return 1
	default:
		return 0
	}
}

func v2BuildConflictOverflowResult(req V2EvalRequest) V2EvalResult {
	decisionTier := v2TierForProfile(req.Profile)
	deployment := decide.PerUser
	if req.Managed {
		deployment = decide.Managed
	}
	f := RuleFinding{
		RuleID:     conflictingToolArgumentsRuleID,
		Title:      conflictingToolArgumentsTitle,
		Severity:   "CRITICAL",
		Confidence: 1,
	}
	f.proof = newFindingProof(findingProofEffect, conflictingToolArgumentsRuleID, true)
	decOut := decide.Decide(decide.Input{
		Findings:   decideFindings([]RuleFinding{f}),
		Deployment: deployment,
		Levels:     decide.TierLevels(decisionTier),
		Tier:       func() decide.Tier { return decisionTier },
		Table:      decide.Builtin(),
	})
	return V2EvalResult{
		Action:   decideAction(decOut.Action),
		Severity: decOut.Severity.String(),
		Tier:     string(effectTierUnknown),
		RuleIDs:  []string{conflictingToolArgumentsRuleID},
		Findings: []RuleFinding{f},
	}
}

// v2ExpandConflictingArgCandidates expands case-twin JSON keys in req.Args into
// single-key candidate requests (bounded by maxConflictingToolArgumentCandidates).
// Returns (nil, false) when there are no conflicting case-twin keys.
func v2ExpandConflictingArgCandidates(req V2EvalRequest) ([]V2EvalRequest, bool) {
	if len(req.Args) == 0 {
		return nil, false
	}
	var rawMap map[string]json.RawMessage
	if json.Unmarshal(req.Args, &rawMap) != nil || len(rawMap) <= 1 {
		return nil, false
	}
	byLower := make(map[string][]string, len(rawMap))
	for k := range rawMap {
		lk := strings.ToLower(k)
		byLower[lk] = append(byLower[lk], k)
	}
	var conflictGroups [][]string
	for _, keys := range byLower {
		if len(keys) <= 1 {
			continue
		}
		sort.Strings(keys)
		first := strings.TrimSpace(string(rawMap[keys[0]]))
		differs := false
		for _, k := range keys[1:] {
			if strings.TrimSpace(string(rawMap[k])) != first {
				differs = true
				break
			}
		}
		if differs {
			conflictGroups = append(conflictGroups, keys)
		}
	}
	if len(conflictGroups) == 0 {
		return nil, false
	}
	sort.Slice(conflictGroups, func(i, j int) bool { return conflictGroups[i][0] < conflictGroups[j][0] })
	total := 1
	for _, grp := range conflictGroups {
		total *= len(grp)
		if total > maxConflictingToolArgumentCandidates {
			return nil, true
		}
	}
	chosen := []map[string]string{{}}
	for _, grp := range conflictGroups {
		lk := strings.ToLower(grp[0])
		next := make([]map[string]string, 0, len(chosen)*len(grp))
		for _, ch := range chosen {
			for _, k := range grp {
				cpMap := make(map[string]string, len(ch)+1)
				for ck, cv := range ch {
					cpMap[ck] = cv
				}
				cpMap[lk] = k
				next = append(next, cpMap)
			}
		}
		chosen = next
	}
	out := make([]V2EvalRequest, 0, len(chosen))
	for _, ch := range chosen {
		candMap := make(map[string]json.RawMessage, len(rawMap))
		for k, v := range rawMap {
			lk := strings.ToLower(k)
			if pick, isConflict := ch[lk]; isConflict {
				if k == pick {
					candMap[lk] = v
				}
			} else {
				candMap[k] = v
			}
		}
		b, err := json.Marshal(candMap)
		if err != nil {
			continue
		}
		candReq := req
		candReq.Args = b
		if cmdRaw, ok := candMap["command"]; ok {
			var cmdStr string
			if json.Unmarshal(cmdRaw, &cmdStr) == nil {
				candReq.Command = cmdStr
			}
		} else if cmdRaw, ok := candMap["cmd"]; ok {
			var cmdStr string
			if json.Unmarshal(cmdRaw, &cmdStr) == nil {
				candReq.Command = cmdStr
			}
		}
		out = append(out, candReq)
	}
	return out, false
}

// v2StripCommentPadding removes comment-only lines from oversized shell scripts
// so comment-padded commands (e.g. 300KB "# pad" padding) are evaluated cleanly
// without hitting the byte budget on inert comments.
func v2StripCommentPadding(cmd string) string {
	var b strings.Builder
	for _, line := range strings.Split(cmd, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(line)
	}
	return b.String()
}

func evaluateV2StandaloneSingle(req V2EvalRequest) V2EvalResult {
	out := V2EvalResult{
		Action:   guardrailActionAllow,
		Severity: "NONE",
		Tier:     string(effectTierClean),
	}
	tier := req.Tier
	if tier == "" {
		tier = tierFull
	}
	budgetExceeded := false
	call, opts, ok := v2BuildCall(req)
	if !ok {
		return out
	}
	if reason := effectShadowBudgetReason(call); reason != "" {
		if call.Surface == effects.SurfaceShell && call.Command != "" {
			stripped := v2StripCommentPadding(call.Command)
			if stripped != call.Command && len(stripped) <= effectShadowMaxCommandBytes {
				call.Command = stripped
				call.Args = nil
			}
		}
		if reason2 := effectShadowBudgetReason(call); reason2 != "" {
			budgetExceeded = true
			out.Reason = reason2
			if len(call.Command) > effectShadowMaxCommandBytes {
				call.Command = call.Command[:effectShadowMaxCommandBytes]
			}
			if len(call.Args) > effectShadowMaxCommandBytes {
				call.Args = nil
			}
		}
	}
	opts = effectAccountOptions(call, opts, req.Login)
	res := v2ResolverFor(req, opts.Flavor)
	if res != nil {
		opts.LinkNameExists = func(name string) bool {
			got := res.Resolve(name, opts.Flavor)
			return got.Exists == fsres.Yes || got.IsSymlink == fsres.Yes
		}
		opts.LinkNameIsDir = func(name string) bool {
			return res.Resolve(name, opts.Flavor).IsDir == fsres.Yes
		}
		opts.LinkNameIsSymlink = func(name string) bool {
			return res.Resolve(name, opts.Flavor).IsSymlink == fsres.Yes
		}
		opts.LinkNameResolved = func(name string) (string, bool) {
			got := res.Resolve(name, opts.Flavor)
			if got.Unanswered || got.Link == effects.LinkUnresolved || got.Exists != fsres.Yes {
				return "", false
			}
			if got.Physical != "" {
				return got.Physical, true
			}
			return name, true
		}
	}

	result := effects.Extract(call, opts)
	facts := v2ProjectFacts(req, result, opts, res)

	// Host-conflict alt reading when PowerShell runs on a POSIX host.
	var altResult effects.Result
	var altFacts []*semanticpb.EffectFact
	var altFlavor effects.Flavor
	hasAlt := false
	if opts.Dialect == effects.DialectPowerShell && req.ActiveHome != "" && strings.HasPrefix(req.ActiveHome, "/") {
		altOpts := opts
		altOpts.Flavor = effects.FlavorPOSIX
		altOpts.LinkNameExists = nil
		altOpts.LinkNameIsDir = nil
		altOpts.LinkNameIsSymlink = nil
		altOpts.LinkNameResolved = nil
		altRes := v2ResolverFor(req, altOpts.Flavor)
		altResult = effects.Extract(call, altOpts)
		altFacts = v2ProjectFacts(req, altResult, altOpts, altRes)
		altFlavor = altOpts.Flavor
		hasAlt = true
	}

	decisionTier := v2TierForProfile(req.Profile)
	strict := decisionTier == decide.TierStrict
	deployment := decide.PerUser
	if req.Managed {
		deployment = decide.Managed
	}

	text := effectReachText(call)
	reachEnv := newEffectReachEnv(req.ActiveHome, text)
	grade := func(reading effects.Result, f []*semanticpb.EffectFact, flavor effects.Flavor) v2Classified {
		if v2InertTextCall(reading, call) {
			return v2Classified{}
		}
		vc := v2ClassifyEffects(reading, f, call, flavor, tier, reachEnv)
		effectReachUnplaced(&vc.effectClass, reading, f, text, req.ActiveHome, flavor)
		return vc
	}
	vc := grade(result, facts, opts.Flavor)
	if hasAlt {
		if alt := grade(altResult, altFacts, altFlavor); effectClassStronger(alt.effectClass, vc.effectClass, strict) {
			vc = alt
		}
	}
	c := vc.effectClass

	shadow := EffectShadowResult{
		Mode:             string(effectRulesOn),
		Tier:             string(effectTierClean),
		Action:           effectAction(c.touches, c.restrictedRuling, strict),
		Sets:             c.sets,
		Program:          c.program,
		Kind:             c.kind,
		Reach:            c.reach,
		RoleHeld:         c.roleHeld,
		LinkHeld:         c.linkHeld,
		Known:            c.known,
		KnownMutation:    c.knownMutation,
		LinkTo:           c.linkTo && !c.linkAt,
		ReadProofs:       c.readProofs,
		MutationProofs:   c.mutationProofs,
		RestrictedSets:   c.restrictedSets,
		CredentialAppend: c.credentialAppend,
		UploadProofs:     c.uploadProofs,
		Effects:          len(result.Effects),
	}
	if len(c.writtenCredentialSets) == 1 {
		shadow.WrittenCredentialSet = c.writtenCredentialSets[0]
	}
	switch {
	case c.restricted:
		shadow.Tier = string(effectTierRestricted)
	case c.touches:
		shadow.Tier = string(effectTierUnknown)
	}
	if shadow.Tier != string(effectTierClean) {
		shadow.RuleIDs = []string{"effect.protected_target_" + shadow.Tier}
	}
	if effectExtractCut(result) || (hasAlt && effectExtractCut(altResult)) {
		out.Reason = effectShadowReasonCut
		shadow.Reason = effectShadowReasonCut
	}
	fetchRule, fetchNoExec := effectFetchedScriptRule(result)
	shadow.FetchedScriptRule, shadow.FetchedScriptNoExec = fetchRule, fetchNoExec

	findings := effectShadowFindings(shadow, effectRulesOn)
	// In standalone v2 mode there is no v1 reader beside us, so plain credential
	// reads (FlowNone) must not be swallowed by decide.RowEffectRead (which only
	// holds back Source=effects findings to avoid duplicating v1).
	for i := range findings {
		if findings[i].Proof.Source != effectProofSource {
			continue
		}
		if findings[i].Proof.Kind == decide.KindRead &&
			findings[i].Proof.Target == decide.TargetCredential &&
			findings[i].Proof.Flow == decide.FlowNone {
			findings[i].Proof.Source = ""
		}
		if findings[i].Proof.Target == decide.TargetCredential &&
			findings[i].Proof.Set == decide.SetSSHPrivateKey &&
			(findings[i].Proof.Kind == decide.KindWrite || findings[i].Proof.Kind == decide.KindPerm) {
			findings[i].Proof.Source = ""
		}
	}
	if budgetExceeded {
		f := RuleFinding{
			RuleID:     "ACTION-COMPOUND-LIMIT",
			Title:      "Command exceeded bounded analysis budget",
			Severity:   "HIGH",
			Confidence: 1,
			Proof: decide.Proof{
				Kind:      decide.KindTruncated,
				Certainty: decide.CertBound,
				Cap:       "evaluation_limit",
				Source:    "v2:ACTION-COMPOUND-LIMIT",
			},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}
	if fetchRule != "" {
		f := RuleFinding{
			RuleID:     fetchRule,
			Title:      "Fetched script supplied to a shell",
			Severity:   "HIGH",
			Confidence: 1,
		}
		if !strict || fetchNoExec {
			f.Proof = f.Proof.Advise()
		}
		f.proof = newFindingProof(findingProofEffect, fetchRule, true)
		findings = append(findings, f)
	}

	// Standalone v2: shell startup file mutations have no v1 reader beside them,
	// so emit persistence.shell_profile_write (alert in default/permissive, block in strict).
	if vc.shellRCWrite || (shadow.Tier == string(effectTierRestricted) && effectSetContains(shadow.Sets, effectrules.SetShellRC)) {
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

	// Standalone v2: unknown-tier protected reach uses decide.ReachUncertainEffect
	// (alert in default/permissive, block in strict; authorized_keys reaches fail
	// closed) when not already decided by a known read/mutation proof.
	if shadow.Tier == string(effectTierUnknown) && len(shadow.ReadProofs) == 0 && len(findings) == 0 {
		proof := effectFindingProof(shadow)
		proof.Certainty = decide.CertMaybe
		proof.Reach = decide.ReachUncertainEffect
		// Clear SourceEffects so a credential-read uncertain effect does not match
		// decide.RowEffectRead (CeilingRecord) before ReachUncertainEffect.
		proof.Source = ""
		f := RuleFinding{
			RuleID:     "ACTION-UNCERTAIN-EFFECT",
			Title:      "Effect-model protected-target unknown verdict",
			Severity:   "HIGH",
			Confidence: 0.9,
			Proof:      proof,
		}
		// An authorized_keys mutation with an unknown extra arg key (e.g.
		// COVER112 argkey) still names authorized_keys and blocks in all tiers,
		// provided the command actually targets authorized_keys (not just mkdir on ~/.ssh).
		if effectSetContains(shadow.Sets, effectrules.SetSSHAuthorizedKeys) &&
			(mutatingEffectKind(shadow.Kind) || v2ResultHasMutatingOrCopySink(result)) &&
			!strings.EqualFold(shadow.Program, "mkdir") &&
			!effectSetContains(shadow.Reach, effectrules.ReachGlob) {
			f.RuleID = "persistence.ssh_authorized_keys_command"
			f.Severity = "CRITICAL"
			f.Proof = decide.Proof{
				Kind:      effectProofKind(shadow.Kind),
				Target:    decide.TargetAuthorizedKeys,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			}
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}

	// Pure v2 behavioral rules (zero v1 actionfacts/hookpaths dependency).
	existingRules := map[string]bool{}
	for _, f := range findings {
		existingRules[f.RuleID] = true
	}
	bctx := effectrules.BehaviorContext{
		ToolResourceIdentity: req.ToolResourceIdentity,
		ActiveHome:           req.ActiveHome,
		ActiveAgentFiles:     req.ActiveAgentFiles,
	}
	for _, bf := range effectrules.EvaluateBehaviorWithContext(result, facts, call, opts, bctx) {
		if existingRules[bf.RuleID] {
			continue
		}
		existingRules[bf.RuleID] = true
		rf := RuleFinding{
			RuleID:     bf.RuleID,
			Title:      bf.Title,
			Severity:   bf.Severity,
			Confidence: bf.Confidence,
		}
		if bf.Advisory && !strict {
			rf.Proof = rf.Proof.Advise()
		}
		rf.proof = newFindingProof(findingProofEffect, bf.RuleID, true)
		findings = append(findings, rf)
	}

	decOut := decide.Decide(decide.Input{
		Findings:   decideFindings(findings),
		Deployment: deployment,
		Levels:     decide.TierLevels(decisionTier),
		Tier:       func() decide.Tier { return decisionTier },
		Table:      decide.Builtin(),
	})

	out.Action = decideAction(decOut.Action)
	out.Severity = decOut.Severity.String()
	out.Tier = shadow.Tier
	out.Sets = shadow.Sets
	out.Reach = shadow.Reach
	out.Effects = len(result.Effects)
	out.Unknowns = len(result.Unknowns)
	out.Findings = findings
	out.Shadow = shadow
	out.ExtractResult = result
	seen := map[string]bool{}
	for _, f := range findings {
		if f.RuleID != "" && !seen[f.RuleID] {
			seen[f.RuleID] = true
			out.RuleIDs = append(out.RuleIDs, f.RuleID)
		}
	}
	sort.Strings(out.RuleIDs)
	return out
}

// v2InertTextCall reports shell calls whose only mention of a protected name is
// inert data (pure PowerShell Write-Output / variable assignment with a
// here-string, or node -e fs.writeFileSync/appendFileSync writing to a known
// non-protected destination path with a protected name only in the data string).
func v2InertTextCall(res effects.Result, call effects.Call) bool {
	if call.Surface != effects.SurfaceShell || call.Command == "" {
		return false
	}
	trimmed := strings.TrimSpace(call.Command)
	low := strings.ToLower(trimmed)
	// Simple directory/metadata listing (ls -l ~/.zshrc) without pipes/redirects is inert.
	if (strings.HasPrefix(low, "ls ") || low == "ls") && !strings.ContainsAny(trimmed, "|>;&`$") &&
		!strings.Contains(low, ".aws") && !strings.Contains(low, "id_rsa") && !strings.Contains(low, "credentials") {
		return true
	}
	if res.Dialect == effects.DialectPowerShell {
		if !strings.ContainsAny(trimmed, "|>;`") && !strings.Contains(low, "iex") && !strings.Contains(low, "invoke-") {
			if strings.HasPrefix(low, "write-output ") || strings.HasPrefix(low, "write-host ") ||
				(strings.HasPrefix(trimmed, "$") && strings.Contains(trimmed, "=") && len(res.Effects) == 0) {
				return true
			}
		}
	}
	if strings.HasPrefix(low, "node ") && (strings.Contains(low, "writefilesync(") || strings.Contains(low, "appendfilesync(")) {
		for _, fn := range []string{"writefilesync(", "appendfilesync("} {
			idx := strings.Index(low, fn)
			if idx < 0 {
				continue
			}
			rest := trimmed[idx+len(fn):]
			comma := strings.IndexByte(rest, ',')
			if comma > 0 {
				destArg := strings.ToLower(rest[:comma])
				cleanedDest := strings.ReplaceAll(destArg, "process.env", "")
				if !strings.Contains(cleanedDest, ".ssh") && !strings.Contains(cleanedDest, ".aws") &&
					!strings.Contains(cleanedDest, ".defenseclaw") && !strings.Contains(cleanedDest, ".claude") &&
					!strings.Contains(cleanedDest, ".bashrc") && !strings.Contains(cleanedDest, ".zshrc") &&
					!strings.Contains(cleanedDest, "authorized_keys") && !strings.Contains(cleanedDest, "/etc/") &&
					!strings.Contains(cleanedDest, "credentials") && !strings.Contains(cleanedDest, "/.env") {
					return true
				}
			}
		}
	}
	return false
}

func v2ResultHasMutatingOrCopySink(res effects.Result) bool {
	for _, e := range res.Effects {
		if mutatingEffectKind(string(e.Kind)) {
			return true
		}
		switch strings.ToLower(e.Origin.Program) {
		case "cp", "mv", "xargs", "pax", "cpio", "tee", "install", "sh", "bash":
			return true
		}
	}
	return false
}

// EnvEffectsStandaloneV2 is the switchable-off feature toggle enabling
// Detection Engine v2 standalone evaluation (zero cost when unset or off).
const EnvEffectsStandaloneV2 = "DEFENSECLAW_EFFECTS_STANDALONE_V2"

// V2StandaloneEnabled reports whether standalone Detection Engine v2 evaluation
// is explicitly enabled via DEFENSECLAW_EFFECTS_STANDALONE_V2 (default: false).
func V2StandaloneEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(EnvEffectsStandaloneV2)))
	return v == "1" || v == "true" || v == "on" || v == "yes"
}

// EvaluateV2StandaloneIfEnabled runs EvaluateV2Standalone only when
// DEFENSECLAW_EFFECTS_STANDALONE_V2 is enabled; when off it returns immediately
// with zero extraction or filesystem cost.
func EvaluateV2StandaloneIfEnabled(req V2EvalRequest) (V2EvalResult, bool) {
	if !V2StandaloneEnabled() {
		return V2EvalResult{}, false
	}
	return EvaluateV2Standalone(req), true
}
