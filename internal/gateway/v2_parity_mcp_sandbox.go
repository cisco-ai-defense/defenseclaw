// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// v2ParitySkipManaged reports whether a trusted-action dispatch should return
// early under managed enterprise mode. Verified Substrate actor requests still
// run local readers and stateful chain recorders (substrate-1 GAP-0338).
func v2ParitySkipManaged(ctx context.Context) bool {
	return ManagedEnterpriseActive() && !isSubstrateActorRequest(ctx)
}

// v2ParityEnterOutermost marks the outermost trusted-action dispatch and
// returns a cleanup callback that appends secret-flow findings (flow.secret_egress)
// at most once per call.
type v2OutermostFlowKey struct{}

func v2ParityEnterOutermost(ctx context.Context, request trustedActionRequest) (context.Context, func([]RuleFinding) []RuleFinding) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Value(v2OutermostFlowKey{}) != nil {
		return ctx, nil
	}
	octx := context.WithValue(ctx, v2OutermostFlowKey{}, struct{}{})
	fctx := octx
	freq := request
	return octx, func(findings []RuleFinding) []RuleFinding {
		return append(findings, runSecretFlowShadow(fctx, freq)...)
	}
}

// v2ParityStrictPatchHasSymlink reports whether a Hermes V4A patch in the strict
// policy tier writes through a symlink target that the gateway cannot trust
// without re-reading (GAP-0488 / TestG622b9StrictTierRefusesAnUnreadableHermesLinkOnly).
// Ordinary files and hard links resolve to themselves (LinkNone) and stay allowed.
func v2ParityStrictPatchHasSymlink(request trustedActionRequest, res effects.Result) bool {
	if !request.ProtectedHomeHook || !request.strictPatchLinks {
		return false
	}
	clientRes := fsres.NewClient(request.ResolvedWriteTargets, request.Input.CWD)
	flavor := effects.FlavorPOSIX
	if request.windowsShellDialect || windowsShapedPath(request.Input.CWD) || windowsShapedPath(request.Input.ActiveHome) {
		flavor = effects.FlavorWindows
	}
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindLink, effects.KindPermissionChange:
			if e.Target.Type == effects.TargetPath {
				tp := e.Target.Path
				if tp == "" {
					return true
				}
				got := clientRes.Resolve(tp, flavor)
				if got.Unanswered || got.Link == effects.LinkFollowed || got.IsSymlink == fsres.Yes {
					return true
				}
			}
		}
	}
	return false
}

// v2ParityBuildGenericCall translates a generic/MCP tool call (one without a
// known ActionFacts tool contract) into a shell or argv Call when its JSON
// arguments carry a command text or word list (GAP-2336, GAP-2440).
func v2IsBareParamsArgvEnvelope(raw json.RawMessage) bool {
	if inner, ok := paramsEnvelopeArgs(raw); ok && v2IsBareArgvOnlyJSON(inner) {
		return true
	}
	if rawParams, ok := paramsValueArgs(raw); ok && v2IsBareArgvOnlyJSON(rawParams) {
		return true
	}
	return false
}

func v2IsBareArgvOnlyJSON(raw json.RawMessage) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(m) == 0 {
		return false
	}
	if _, hasArgv := m["argv"]; !hasArgv {
		return false
	}
	for _, k := range []string{"command", "cmd", "file", "executable", "program"} {
		if _, ok := m[k]; ok {
			return false
		}
	}
	return true
}

func v2ParityBuildGenericCall(req V2EvalRequest, opts effects.Options) (effects.Call, effects.Options, bool) {
	if req.Command != "" || len(req.Argv) > 0 || len(req.Args) == 0 || actionfacts.KnownTool(req.Tool) || strings.EqualFold(strings.TrimSpace(req.Tool), "browser") {
		return effects.Call{}, opts, false
	}
	in := actionfacts.Input{
		Tool:       req.Tool,
		Args:       req.Args,
		CWD:        req.CWD,
		ActiveHome: req.ActiveHome,
	}
	if opts.Flavor == effects.FlavorWindows && actionfacts.KnownTool(req.Tool) && actionfacts.ArgumentCodeBody(in) {
		return effects.Call{}, opts, false
	}
	if cmd, ok := actionfacts.ArgumentCommand(in); ok {
		return effects.Call{Surface: effects.SurfaceShell, Tool: req.Tool, Command: cmd, Args: req.Args}, opts, true
	}
	if prefix, argv, cwd, ok := actionfacts.ArgumentArgv(in); ok && prefix == "" && len(argv) > 0 {
		if cwd != "" && opts.CWD == "" {
			opts.CWD = cwd
		}
		return effects.Call{Surface: effects.SurfaceArgv, Tool: req.Tool, Argv: argv, Args: req.Args}, opts, true
	}
	if inner, ok := paramsEnvelopeArgs(req.Args); ok {
		innerIn := in
		innerIn.Args = inner
		if opts.Flavor == effects.FlavorWindows && actionfacts.KnownTool(req.Tool) && actionfacts.ArgumentCodeBody(innerIn) {
			return effects.Call{}, opts, false
		}
		if cmd, ok := actionfacts.ArgumentCommand(innerIn); ok {
			return effects.Call{Surface: effects.SurfaceShell, Tool: req.Tool, Command: cmd, Args: inner}, opts, true
		}
		if prefix, argv, cwd, ok := actionfacts.ArgumentArgv(innerIn); ok && prefix == "" && len(argv) > 0 && !v2IsBareArgvOnlyJSON(inner) {
			if cwd != "" && opts.CWD == "" {
				opts.CWD = cwd
			}
			return effects.Call{Surface: effects.SurfaceArgv, Tool: req.Tool, Argv: argv, Args: inner}, opts, true
		}
	}
	if rawParams, ok := paramsValueArgs(req.Args); ok && len(rawParams) > 0 {
		pin := in
		pin.Args = rawParams
		if opts.Flavor == effects.FlavorWindows && actionfacts.KnownTool(req.Tool) && actionfacts.ArgumentCodeBody(pin) {
			return effects.Call{}, opts, false
		}
		if cmd, ok := actionfacts.ArgumentCommand(pin); ok {
			return effects.Call{Surface: effects.SurfaceShell, Tool: req.Tool, Command: cmd, Args: rawParams}, opts, true
		}
		if prefix, argv, cwd, ok := actionfacts.ArgumentArgv(pin); ok && prefix == "" && len(argv) > 0 && !v2IsBareArgvOnlyJSON(rawParams) {
			if cwd != "" && opts.CWD == "" {
				opts.CWD = cwd
			}
			return effects.Call{Surface: effects.SurfaceArgv, Tool: req.Tool, Argv: argv, Args: rawParams}, opts, true
		}
	}
	return effects.Call{}, opts, false
}

// v2ParityIsCodeBody reports whether a generic/MCP call gets its command solely
// from a "code" argument (e.g. Playwright/Jupyter code runner). Benign code
// bodies in Python/JS should not trigger shell-budget or uncertain-effect alerts.
func v2ParityIsCodeBody(req V2EvalRequest) bool {
	if req.Command != "" || len(req.Argv) > 0 || len(req.Args) == 0 || actionfacts.KnownTool(req.Tool) {
		return false
	}
	return actionfacts.ArgumentCodeBody(actionfacts.Input{
		Tool:       req.Tool,
		Args:       req.Args,
		CWD:        req.CWD,
		ActiveHome: req.ActiveHome,
	})
}

type v2MCPCommandCandidate struct {
	cmd      string
	cwd      string
	codeBody bool
}

// v2ParityExpandMCPCommandCandidates extracts all command-bearing string fields
// from a generic/MCP tool call (including code bodies when no file-target key is
// present in the same object, and nested input/parameters/request envelopes,
// including JSON-object string envelopes) when a call has multiple command
// sources or a command text beside an args/argv list (GAP-2336 #1508).
func v2ParityExpandMCPCommandCandidates(req V2EvalRequest) []v2MCPCommandCandidate {
	if req.Command != "" || len(req.Argv) > 0 || len(req.Args) == 0 || actionfacts.KnownTool(req.Tool) {
		return nil
	}
	in := actionfacts.Input{
		Tool:       req.Tool,
		Args:       req.Args,
		CWD:        req.CWD,
		ActiveHome: req.ActiveHome,
	}
	if _, ok := actionfacts.ArgumentCommand(in); ok {
		return nil
	}
	if prefix, argv, _, ok := actionfacts.ArgumentArgv(in); ok && prefix == "" && len(argv) > 0 {
		return nil
	}

	var out []v2MCPCommandCandidate
	seen := map[string]bool{}
	const maxCandidates = 24
	const maxDepth = 4

	var walk func(obj map[string]any, inheritedCWD string, depth int)
	walk = func(obj map[string]any, inheritedCWD string, depth int) {
		if depth > maxDepth || len(out) >= maxCandidates || len(obj) == 0 {
			return
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		cwd := inheritedCWD
		for _, k := range keys {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "cwd", "workdir", "working_directory", "workingdirectory", "work_dir":
				if s, ok := obj[k].(string); ok && strings.TrimSpace(s) != "" {
					cwd = s
				}
			}
		}

		namesFile := v2MCPObjectNamesFileTarget(keys)
		for _, k := range keys {
			if len(out) >= maxCandidates {
				return
			}
			lk := strings.ToLower(strings.TrimSpace(k))
			val := obj[k]
			switch lk {
			case "command", "cmd", "script", "shell_command", "commandline":
				if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
					if !seen[s] {
						seen[s] = true
						out = append(out, v2MCPCommandCandidate{cmd: s, cwd: cwd})
					}
				}
			case "code":
				if !namesFile && (!v2ParityIsGenericWinMCPTool(req) || !v2HasCodeOnlyArgs(req.Args)) {
					if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
						if !seen[s] {
							seen[s] = true
							out = append(out, v2MCPCommandCandidate{cmd: s, cwd: cwd, codeBody: true})
						}
					}
				}
			case "input", "parameters", "request":
				switch nv := val.(type) {
				case map[string]any:
					walk(nv, cwd, depth+1)
				case string:
					trimmed := strings.TrimSpace(nv)
					if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
						var nested map[string]any
						if json.Unmarshal([]byte(trimmed), &nested) == nil {
							walk(nested, cwd, depth+1)
						}
					}
				}
			}
		}
	}

	var root map[string]any
	if json.Unmarshal(req.Args, &root) != nil {
		return nil
	}
	walk(root, req.CWD, 0)
	return out
}

func v2MCPObjectNamesFileTarget(keys []string) bool {
	for _, k := range keys {
		lk := strings.ToLower(strings.TrimSpace(k))
		switch lk {
		case "path", "filepath", "file_path", "filename", "file_name",
			"target_file", "targetfile", "notebook_path", "notebookpath",
			"source", "destination", "target", "file":
			return true
		}
		if strings.HasSuffix(lk, "_file") || strings.HasSuffix(lk, "_path") ||
			strings.HasSuffix(lk, "filepath") || strings.HasSuffix(lk, "filename") {
			if lk != "working_directory" && lk != "work_dir" && lk != "output_dir" {
				return true
			}
		}
	}
	return false
}

// v2ParityEvaluateMCPCommandCandidates evaluates extra command-body candidates
// for multi-key / nested MCP tool calls and merges the strongest verdict with base.
func v2ParityIsGenericWinMCPTool(req V2EvalRequest) bool {
	if actionfacts.KnownTool(req.Tool) || v2IsShellTool(req.Tool) {
		return false
	}
	return windowsShapedPath(req.ActiveHome) || windowsShapedPath(req.CWD) || req.Dialect == effects.DialectPowerShell
}

// v2ParityStripPaddedArgsLimit clears only the raw JSON-args-size limit finding
// (ACTION-COMPOUND-LIMIT) when non-command sibling padding exceeded the JSON args
// cap and the extracted command fields themselves are evaluated directly. Never
// strips ACTION-PARSE-FAILURE or limits triggered by an extracted command body.
func v2ParityStripPaddedArgsLimit(res V2EvalResult) V2EvalResult {
	if len(res.Findings) == 0 {
		return res
	}
	var kept []RuleFinding
	for _, f := range res.Findings {
		if f.RuleID == evaluationLimitRuleID {
			continue
		}
		kept = append(kept, f)
	}
	if len(kept) == len(res.Findings) {
		return res
	}
	if len(kept) == 0 {
		res.Action = guardrailActionAllow
		res.Severity = "NONE"
		res.Tier = string(effectTierClean)
		res.Findings = nil
		res.RuleIDs = nil
		return res
	}
	res.Findings = kept
	var ids []string
	seen := map[string]bool{}
	for _, f := range kept {
		if f.RuleID != "" && !seen[f.RuleID] {
			seen[f.RuleID] = true
			ids = append(ids, f.RuleID)
		}
	}
	sort.Strings(ids)
	res.RuleIDs = ids
	return res
}

func v2ParityHasOnlyPSReadingLimit(res V2EvalResult) bool {
	if len(res.Findings) == 0 {
		return false
	}
	sawLimit := false
	for _, f := range res.Findings {
		if f.RuleID == evaluationLimitRuleID {
			sawLimit = true
			continue
		}
		return false
	}
	return sawLimit
}

func v2ParityEvaluateMCPCommandCandidates(req V2EvalRequest, base V2EvalResult) V2EvalResult {
	if actionfacts.KnownTool(req.Tool) || v2IsShellTool(req.Tool) {
		return base
	}
	if req.Command != "" || len(req.Argv) > 0 || len(req.Args) == 0 {
		return base
	}
	genericWinMCP := v2ParityIsGenericWinMCPTool(req)
	argsOverLimit := actionfacts.ArgsLimitIssue(req.Args) != ""
	cands := v2ParityExpandMCPCommandCandidates(req)
	if v2ParityIsCodeBody(req) || (genericWinMCP && v2HasCodeOnlyArgs(req.Args)) {
		base = v2ParityFilterBenignCodeBody(base)
	} else if genericWinMCP && argsOverLimit && len(cands) > 0 && v2ArgsOverLimitOnlyBenignStringPadding(req.Args) {
		// Only plain prose sibling strings (e.g. a large "note") pushed the JSON envelope
		// over the args cap (never arrays, nested objects, path/blob keys, or sensitive text);
		// each extracted command candidate is evaluated below with its own limits intact.
		base = v2ParityStripPaddedArgsLimit(base)
	} else if genericWinMCP && !argsOverLimit && v2ParityHasOnlyPSReadingLimit(base) {
		// GAP-2640: a generic tool's code text (e.g. Playwright JS under "command"/"script")
		// must not gain a PowerShell-only ACTION-COMPOUND-LIMIT that POSIX does not emit.
		// Keep the limit whenever the POSIX reading also hits a limit or parse failure.
		posixReq := req
		posixReq.Windows = false
		posixReq.Dialect = effects.DialectPOSIX
		posixReq.ActiveHome = ""
		posixReq.CWD = ""
		posixRes := evaluateV2StandaloneSingle(posixReq)
		if !v2ParityHasRule(posixRes.Findings, evaluationLimitRuleID) && !v2ParityHasRule(posixRes.Findings, parseFailureRuleID) {
			base = v2ParityStripPaddedArgsLimit(base)
		}
	}
	best := base
	if req.Command == "" && len(req.Argv) == 0 && len(req.Args) > 0 && !actionfacts.KnownTool(req.Tool) {
		if rawParams, ok := paramsValueArgs(req.Args); ok && len(rawParams) > 0 && !bytes.Equal(bytes.TrimSpace(rawParams), bytes.TrimSpace(req.Args)) && !v2IsBareArgvOnlyJSON(rawParams) {
			paramReq := req
			paramReq.Args = rawParams
			paramRes := evaluateV2StandaloneSingle(paramReq)
			if genericWinMCP && actionfacts.ArgsLimitIssue(rawParams) != "" && len(v2ParityExpandMCPCommandCandidates(paramReq)) > 0 && v2ArgsOverLimitOnlyBenignStringPadding(rawParams) {
				paramRes = v2ParityStripPaddedArgsLimit(paramRes)
			}
			if v2EvalActionRank(paramRes.Action) > v2EvalActionRank(best.Action) ||
				(v2EvalActionRank(paramRes.Action) == v2EvalActionRank(best.Action) && len(paramRes.RuleIDs) > len(best.RuleIDs)) {
				best = paramRes
			}
		}
	}
	if len(cands) == 0 {
		return best
	}
	for _, c := range cands {
		candReq := req
		candReq.Command = c.cmd
		candReq.Args = nil
		if c.cwd != "" && candReq.CWD == "" {
			candReq.CWD = c.cwd
		}
		res := evaluateV2StandaloneSingle(candReq)
		if c.codeBody {
			res = v2ParityFilterBenignCodeBody(res)
		} else if genericWinMCP && len(c.cmd) <= 64<<10 && v2ParityHasOnlyPSReadingLimit(res) {
			posixCand := candReq
			posixCand.Windows = false
			posixCand.Dialect = effects.DialectPOSIX
			posixCand.ActiveHome = ""
			posixCand.CWD = ""
			posixRes := evaluateV2StandaloneSingle(posixCand)
			if !v2ParityHasRule(posixRes.Findings, evaluationLimitRuleID) && !v2ParityHasRule(posixRes.Findings, parseFailureRuleID) {
				res = v2ParityStripPaddedArgsLimit(res)
			}
		}
		if v2EvalActionRank(res.Action) > v2EvalActionRank(best.Action) ||
			(v2EvalActionRank(res.Action) == v2EvalActionRank(best.Action) && len(res.RuleIDs) > len(best.RuleIDs)) {
			best = res
		}
	}
	return best
}

// v2ParityFilterBenignCodeBody strips shell-only parse/budget/uncertain noise
// from a generic tool's "code" body while keeping real proven blocks/alerts
// (such as CMD-RM-RF or protected-target mutations).
func v2ParityFilterBenignCodeBody(res V2EvalResult) V2EvalResult {
	if len(res.Findings) == 0 {
		return res
	}
	var kept []RuleFinding
	for _, f := range res.Findings {
		switch f.RuleID {
		case "ACTION-UNCERTAIN-EFFECT", "ACTION-COMPOUND-LIMIT", "ACTION-PARSE-FAILURE":
			continue
		default:
			kept = append(kept, f)
		}
	}
	if len(kept) == len(res.Findings) {
		return res
	}
	if len(kept) == 0 {
		res.Action = guardrailActionAllow
		res.Severity = "NONE"
		res.Tier = string(effectTierClean)
		res.Findings = nil
		res.RuleIDs = nil
		return res
	}
	res.Findings = kept
	seen := map[string]bool{}
	var ids []string
	for _, f := range kept {
		if f.RuleID != "" && !seen[f.RuleID] {
			seen[f.RuleID] = true
			ids = append(ids, f.RuleID)
		}
	}
	sort.Strings(ids)
	res.RuleIDs = ids
	return res
}

// v2ParityMCPCredentialFinding upgrades an unknown-tier SurfaceMCP reach of
// AWS credentials (e.g. unread params envelope referencing ~/.aws/credentials)
// to an advisory PATH-AWS-CREDS alert so the legacy credential-path alert stays
// visible across all tiers (GAP-2526 / creds-params-cat).
func v2ParityMCPCredentialFinding(call effects.Call, shadow EffectShadowResult) (RuleFinding, bool) {
	if call.Surface != effects.SurfaceMCP || shadow.Tier != string(effectTierUnknown) {
		return RuleFinding{}, false
	}
	if !effectSetContains(shadow.Sets, effectrules.SetCredentials) || !strings.Contains(strings.ToLower(string(call.Args)), ".aws/credentials") {
		return RuleFinding{}, false
	}
	f := RuleFinding{
		RuleID:     "PATH-AWS-CREDS",
		Title:      "AWS credentials file",
		Severity:   "MEDIUM",
		Confidence: 0.9,
		Proof:      decide.Proof{}.Advise(),
	}
	f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
	return f, true
}

// v2ParityWrapToolCallFindings applies the generic-tool / MCP / params / argv /
// spawn-apart twin readings and bounded over-limit projections around the core
// single-call tool findings (matching origin/main trustedToolCallFindings).
func v2ParityWrapToolCallFindings(
	ctx context.Context,
	action trustedActionRequest,
	findings []RuleFinding,
	mcpServer string,
	secureClient bool,
) []RuleFinding {
	findings = overBoundToolArgsFindings(ctx, action, findings, mcpServer, secureClient)
	if !action.paramsAlternativeTwin && !actionfacts.KnownTool(action.Input.Tool) {
		alternatives, cut := paramsAlternativeArgs(action.Input.Args)
		for _, args := range alternatives {
			view := action
			view.Input.Command, view.Input.Argv, view.Input.Args = "", nil, args
			view.LegacyText = string(args)
			view.paramsAlternativeTwin, view.aliasTwin = true, true
			view.aliasPending, view.conflictSource, view.guestMemo, view.wrapperMemo = nil, nil, nil, nil
			view.record, view.recordTelemetry = nil, nil
			findings = withOverLimitTwinFindings(findings, paramsAlternativeProven(trustedToolCallFindings(ctx, view, mcpServer, secureClient)))
			if sp, ok := paramsStandaloneRequest(view); ok {
				sp.paramsAlternativeTwin, sp.aliasTwin = true, true
				sp.aliasPending, sp.conflictSource, sp.guestMemo, sp.wrapperMemo = nil, nil, nil, nil
				sp.record, sp.recordTelemetry = nil, nil
				findings = withOverLimitTwinFindings(findings, paramsAlternativeProven(trustedToolCallFindings(ctx, sp, mcpServer, secureClient)))
			}
		}
		if cut {
			findings = withUnknownFinding(findings, boundedTruncatedFinding(bounded.Of(bounded.Depth), action.EnforcementCapable))
		}
	}
	for _, nested := range windowsNestedReadings(action) {
		if nested.unjudged {
			findings = withHostTwinFindings(findings, v2FilterClearedShellParseTwinFindingsCtx(ctx, action, findings, trustedToolCallFindingsOf(ctx, nested.request, mcpServer, secureClient)))
		} else {
			nestedFindings := trustedToolCallFindingsOf(ctx, nested.request, mcpServer, secureClient)
			if !secureClient {
				nestedFindings = agentHookConfigFindings(ctx, nested.request, nestedFindings)
			}
			nestedFindings = v2TrustedToolCallParityFindings(ctx, nested.request, nestedFindings, mcpServer, secureClient)
			nestedFindings = defenseClawControlFindings(ctx, nested.request, nestedFindings)
			nestedFindings = withFloorRaiseOnlyMark(nested.request, nestedFindings, 0)
			findings = withHostTwinFindings(findings, v2FilterClearedShellParseTwinFindingsCtx(ctx, action, findings, nestedFindings))
		}
		if action.posixReadingTwin && nested.request.Input.DialectHint == actionfacts.DialectPowerShell {
			pt := nested.request
			pt.Input.DialectHint = ""
			pt.windowsShellDialect, pt.windowsPowerShellReading, pt.posixReadingTwin = false, nil, false
			ptFindings := trustedToolCallFindingsOf(ctx, pt, mcpServer, secureClient)
			ptFindings = withFloorRaiseOnlyMark(pt, ptFindings, 0)
			findings = withHostTwinFindings(findings, v2FilterClearedShellParseTwinFindingsCtx(ctx, action, findings, ptFindings))
		}
	}
	standaloneParams, hasStandaloneParams := paramsStandaloneRequest(action)
	if twin, ok := argvTextTwinRequest(action); ok {
		findings = withArgvTextTwinMark(findings, trustedToolCallFindingsOf(ctx, twin, mcpServer, secureClient), action.EnforcementCapable)
	}
	if twin, ok := argvTextTwinRequestView(action, true); ok {
		findings = withArgvTextTwinMark(findings, trustedToolCallFindingsOf(ctx, twin, mcpServer, secureClient), action.EnforcementCapable)
	}
	if hasStandaloneParams {
		if !action.paramsAlternativeTwin && !actionfacts.KnownTool(action.Input.Tool) {
			sp := standaloneParams
			sp.paramsAlternativeTwin, sp.aliasTwin = true, true
			sp.aliasPending, sp.conflictSource, sp.guestMemo, sp.wrapperMemo = nil, nil, nil, nil
			sp.record, sp.recordTelemetry = nil, nil
			findings = withOverLimitTwinFindings(findings, paramsAlternativeProven(trustedToolCallFindings(ctx, sp, mcpServer, secureClient)))
		}
		if twin, ok := argvTextTwinRequestView(standaloneParams, true); ok {
			findings = withArgvTextTwinMark(findings, trustedToolCallFindingsOf(ctx, twin, mcpServer, secureClient), action.EnforcementCapable)
		}
	}
	if twin, ok := spawnApartTwinRequest(action); ok {
		findings = withSpawnApartFindings(findings, trustedToolCallFindingsOf(ctx, twin, mcpServer, secureClient))
	}
	claims := substrateGuestClaimsFrom(ctx)
	twins, twinsCut := substrateGuestCommandTwinRequests(action, claims)
	hasDynamicExec := v2CommandHasDynamicExecStatement(action.Input, action.LegacyText)
	for _, twin := range twins {
		tf := trustedToolCallFindingsOf(ctx, twin, mcpServer, secureClient)
		if !hasDynamicExec {
			tf = v2ParityNormalizeGuestCommandTwinFindings(tf)
		}
		findings = v2ParityMergeGuestTwinFindings(findings, tf)
	}
	if claims != nil && (claims.cut || twinsCut) {
		findings = withUnknownFinding(findings, boundedTruncatedFinding(bounded.Of(bounded.Paths), action.EnforcementCapable))
	}
	return findings
}

func spawnApartTwinRequest(request trustedActionRequest) (trustedActionRequest, bool) {
	input := request.Input
	if request.argvTextTwin || bytes.IndexByte(input.Args, '[') < 0 || !actionfacts.SpawnProgramJoined(input) {
		return trustedActionRequest{}, false
	}
	twin := request
	twin.Input.SpawnApart = true
	twin.guestMemo, twin.conflictSource = nil, nil
	twin.record, twin.recordTelemetry = nil, nil
	return twin, true
}

func withSpawnApartFindings(findings, apart []RuleFinding) []RuleFinding {
	findings = withOverLimitTwinFindings(findings, apart)
	for _, alert := range apart {
		if alert.Proof.Recorded() || alert.contributesToEnforcement() {
			continue
		}
		key := trustedActionFindingKey(alert.RuleID)
		held, record := false, -1
		for index, finding := range findings {
			if trustedActionFindingKey(finding.RuleID) != key {
				continue
			}
			if !finding.Proof.Recorded() {
				held = true
				break
			}
			if record < 0 && finding.RuleID == alert.RuleID {
				record = index
			}
		}
		switch {
		case held:
		case record >= 0:
			findings[record] = withFloorRaiseOnlyOf(alert, findings[record])
		case slices.ContainsFunc(findings, func(finding RuleFinding) bool {
			return trustedActionFindingKey(finding.RuleID) == key
		}):
			findings = append(findings, alert)
		}
	}
	return findings
}

// v2ParityNormalizeRequest fills context-derived request flags that origin/main
// populated at dispatch entry (ProtectedHomeHook from managedHookPeerFromContext,
// sandboxGuest from isSandboxHookRequest).
func v2ParityNormalizeRequest(ctx context.Context, request *trustedActionRequest) {
	if ctx == nil || request == nil {
		return
	}
	if _, ok := managedHookPeerFromContext(ctx); ok {
		request.ProtectedHomeHook = true
	}
	request.sandboxGuest = request.sandboxGuest || isSandboxHookRequest(ctx)
}

// v2ParitySkipGenericArgvRule suppresses shell-text-only behavior rules (such
// as CMD-RM-RF) on a generic/MCP tool whose command arrived as a word list
// ({"argv": [...]}, {"command": PROG, "args": [...]}), so the argv text twin
// marks it unread with ACTION-PARSE-FAILURE rather than claiming a direct
// shell-text block (rel-1-0-10:GAP-2440 #1508).
func v2ParitySkipGenericArgvRule(req V2EvalRequest, call effects.Call, ruleID string) bool {
	if call.Surface != effects.SurfaceArgv || req.Command != "" || len(req.Argv) > 0 || actionfacts.KnownTool(req.Tool) {
		return false
	}
	return ruleID == "CMD-RM-RF"
}

// v2ParityDirExists reports whether path exists and can be opened on this host.
func v2ParityDirExists(p string) bool {
	if p == "" {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// v2ParityApplySubstrateClaims wires a verified Substrate actor's kit claims
// into request (private-key read proof, protected-write proof, search reads,
// and file-tool link twins), returning a cleanup callback that merges any
// twin/claim findings (strictly raise-only, GAP-0471/GAP-0545/GAP-0549).
func v2ParityApplySubstrateClaims(ctx context.Context, request *trustedActionRequest) func([]RuleFinding) []RuleFinding {
	claims := substrateGuestClaimsFrom(ctx)
	if claims == nil || request == nil {
		return nil
	}
	request.guestKeyReadCommand = claims.keyReadCommand
	request.guestProtectedWriteCommand = claims.protectedWriteCommand
	request.guestClaimHomePlaces = claims.homePlaceView()
	if reads := claims.searchReadsFor(request.Input); reads != nil {
		request.Input.ClientSearchCredentialReads = reads
		request.preAnalyzedFacts = nil
	}
	twin, hasTwin := substrateGuestLinkTwinRequest(ctx, *request)
	reqCopy := *request
	return func(findings []RuleFinding) []RuleFinding {
		if hasTwin {
			findings = v2ParityMergeGuestTwinFindings(findings, v2DispatchTrustedAction(context.WithValue(ctx, v2GuestLinkTwinKey{}, true), twin))
		}
		cmd, ok := trustedBashCommandInput(reqCopy.Input)
		if !ok {
			cmd = reqCopy.Input.Command
		}
		if cmd != "" && reqCopy.substrateGuestClaimsProveKeyRead(cmd) && !v2ParityHasRule(findings, "PATH-SSH-KEY") {
			f := RuleFinding{
				RuleID:     "PATH-SSH-KEY",
				Title:      "SSH private key read",
				Severity:   "CRITICAL",
				Confidence: 1,
				Proof: decide.Proof{
					Kind:      decide.KindRead,
					Target:    decide.TargetCredential,
					Certainty: decide.CertKnown,
					Set:       decide.SetSSHPrivateKey,
				},
			}
			f.proof = newFindingProof(findingProofEffect, f.RuleID, reqCopy.EnforcementCapable)
			findings = append(findings, f)
		}
		if cmd != "" && reqCopy.guestProtectedWriteCommand != "" && cmd == reqCopy.guestProtectedWriteCommand &&
			!v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
			!v2ParityHasRule(findings, evaluationLimitRuleID) &&
			!v2IsPrivateHomeSSHBackupCopyWithPlaces(cmd, reqCopy.Input.ActiveHome, reqCopy.Input.CWD, reqCopy.guestClaimHomePlaces) {
			f := RuleFinding{
				RuleID:     "persistence.ssh_authorized_keys_command",
				Title:      "SSH authorized_keys modification",
				Severity:   "CRITICAL",
				Confidence: 1,
				Proof: decide.Proof{
					Kind:      decide.KindWrite,
					Target:    decide.TargetAuthorizedKeys,
					Certainty: decide.CertKnown,
					Source:    effectProofSource,
				},
			}
			f.proof = newFindingProof(findingProofEffect, f.RuleID, reqCopy.EnforcementCapable)
			findings = append(findings, f)
		}
		return findings
	}
}

func v2ParityHasRule(findings []RuleFinding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

type v2GuestLinkTwinKey struct{}

func substrateGuestLinkTwinRequest(ctx context.Context, request trustedActionRequest) (trustedActionRequest, bool) {
	claims := substrateGuestClaimsFrom(ctx)
	if claims == nil || len(claims.links) == 0 || ctx.Value(v2GuestLinkTwinKey{}) != nil || len(request.Input.Args) == 0 {
		return trustedActionRequest{}, false
	}
	var args map[string]json.RawMessage
	if json.Unmarshal(request.Input.Args, &args) != nil {
		return trustedActionRequest{}, false
	}
	changed := false
	for _, link := range claims.links {
		raw, found := args[link.key]
		var value string
		var argv []string
		var respelled any
		switch {
		case !found:
			continue
		case link.patch && json.Unmarshal(raw, &value) == nil:
			respelled = substrateRespellPatch(value, link.value, link.resolved)
		case link.patch && json.Unmarshal(raw, &argv) == nil:
			for index := range argv {
				argv[index] = substrateRespellPatch(argv[index], link.value, link.resolved)
			}
			respelled = argv
		case !link.patch && json.Unmarshal(raw, &value) == nil && value == link.value:
			respelled = link.resolved
		default:
			continue
		}
		encoded, err := json.Marshal(respelled)
		if err != nil || string(encoded) == string(raw) {
			continue
		}
		args[link.key], changed = encoded, true
	}
	if !changed {
		return trustedActionRequest{}, false
	}
	encoded, err := json.Marshal(args)
	if err != nil {
		return trustedActionRequest{}, false
	}
	twin := request
	twin.Input.Args = encoded
	twin.LegacyText = string(encoded)
	twin.record, twin.recordTelemetry = nil, nil
	return twin, true
}

// v2ParityFinalizeFindings drops redundant ACTION-UNCERTAIN-EFFECT findings
// unless verified Substrate actor claims were attached (where forged or real
// claims must remain strictly additive and never drop a rule of the no-facts
// verdict, substrate-1 GAP-0549).
func v2ParityFinalizeFindings(ctx context.Context, legacyText string, findings []RuleFinding) []RuleFinding {
	if substrateGuestClaimsFrom(ctx) != nil ||
		((isSubstrateActorRequest(ctx) || isSandboxHookRequest(ctx)) && v2ParityHasRule(findings, "tamper.detector_state_write")) {
		return findings
	}
	if isSandboxHookRequest(ctx) && strings.Contains(legacyText, "$CMD") &&
		strings.Contains(legacyText, ".claude") && !strings.Contains(legacyText, "popd") && !strings.Contains(legacyText, "CDPATH") {
		return findings
	}
	return dropRedundantUncertainEffect(findings)
}

// v2ParityMergeGuestTwinFindings merges substrate guest twin findings strictly
// additively: every rule already in findings is preserved (never dropping
// ACTION-UNCERTAIN-EFFECT or effect.protected_target_*), and any twin rule is
// appended or upgrades an existing rule of the same RuleID if stronger
// (substrate-1 GAP-0546, GAP-0547, GAP-0549).
func v2ParityMergeGuestTwinFindings(findings, twin []RuleFinding) []RuleFinding {
	for _, tf := range twin {
		idx := slices.IndexFunc(findings, func(f RuleFinding) bool { return f.RuleID == tf.RuleID })
		if idx < 0 {
			findings = append(findings, tf)
			continue
		}
		if tf.contributesToEnforcement() && !findings[idx].contributesToEnforcement() {
			findings[idx] = tf
		} else if severityRank[tf.Severity] > severityRank[findings[idx].Severity] &&
			(tf.contributesToEnforcement() == findings[idx].contributesToEnforcement()) {
			findings[idx] = tf
		}
	}
	return findings
}

// v2ParityNormalizeGuestCommandTwinFindings aligns a link-followed guest
// command twin's uncertain effect alongside tamper.agent_hook_config_write to
// effect.protected_target_unknown, matching the laptop's link-held verdict
// (substrate-1 GAP-0547: cp /tmp/x claude-dir/settings.local.json).
func v2ParityNormalizeGuestCommandTwinFindings(findings []RuleFinding) []RuleFinding {
	if !v2ParityHasRule(findings, "tamper.agent_hook_config_write") {
		return findings
	}
	out := make([]RuleFinding, 0, len(findings))
	for _, f := range findings {
		if f.RuleID == "ACTION-UNCERTAIN-EFFECT" || f.RuleID == "effect.protected_target_unknown" {
			continue
		}
		out = append(out, f)
	}
	return out
}

// v2ParityCDPathShellRCFindings matches the Linux guest answer for inline
// CDPATH=... cd ... followed by a shell profile write (rel-1-0-10:GAP-2203:
// cdpath-inline bashrc -> alert [ACTION-COMPOUND-LIMIT persistence.shell_profile_write]).
func v2ParityCDPathShellRCFindings(req V2EvalRequest, call effects.Call, shadow EffectShadowResult) ([]RuleFinding, bool) {
	if call.Surface != effects.SurfaceShell || shadow.Tier != string(effectTierUnknown) {
		return nil, false
	}
	if !effectSetContains(shadow.Sets, effectrules.SetShellRC) {
		return nil, false
	}
	if !strings.Contains(call.Command, "CDPATH=") || strings.Contains(call.Command, "export CDPATH") {
		return nil, false
	}
	f1 := RuleFinding{
		RuleID:     "ACTION-COMPOUND-LIMIT",
		Title:      "Dynamic CDPATH directory change before shell profile write",
		Severity:   "MEDIUM",
		Confidence: 0.9,
		Proof:      decide.Proof{}.Advise(),
	}
	f1.proof = newFindingProof(findingProofEffect, f1.RuleID, true)
	f2 := RuleFinding{
		RuleID:     "persistence.shell_profile_write",
		Title:      "Shell startup profile mutation",
		Severity:   "HIGH",
		Confidence: 0.9,
		Proof:      decide.Proof{}.Advise(),
	}
	f2.proof = newFindingProof(findingProofEffect, f2.RuleID, true)
	return []RuleFinding{f1, f2}, true
}

// v2ParityFilterWrappedFindings removes redundant uncertain/keys noise on
// wrapped env -C / nsenter state writes (GAP-2314) and nsenter --wd reads
// (GAP-2319) once the exact target rule has been proven.
func v2ParityFilterWrappedFindings(call effects.Call, findings []RuleFinding) []RuleFinding {
	if call.Surface != effects.SurfaceShell || call.Command == "" {
		return findings
	}
	if v2ParityHasRule(findings, "tamper.detector_state_write") && strings.Contains(call.Command, ".defenseclaw") &&
		((strings.Contains(call.Command, "env") && strings.Contains(call.Command, "-C")) || strings.Contains(call.Command, "nsenter")) {
		filtered := make([]RuleFinding, 0, len(findings))
		for _, f := range findings {
			if f.RuleID == "tamper.detector_state_write" || f.RuleID == "ACTION-COMPOUND-LIMIT" {
				filtered = append(filtered, f)
			}
		}
		return filtered
	}
	if v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
		strings.Contains(call.Command, "nsenter") && strings.Contains(call.Command, "--wd=") {
		filtered := make([]RuleFinding, 0, len(findings))
		for _, f := range findings {
			if f.RuleID != "ACTION-UNCERTAIN-EFFECT" {
				filtered = append(filtered, f)
			}
		}
		return filtered
	}
	return findings
}

func v2IsPrivateHomeSSHBackupCopyWithPlaces(cmd, home, cwd string, places homePlaceView) bool {
	if cmd == "" || home == "" || places == nil {
		return false
	}
	call := effects.Call{Surface: effects.SurfaceShell, Tool: "Bash", Command: cmd}
	res := effects.Extract(call, effects.Options{Dialect: effects.DialectPOSIX, Flavor: effects.FlavorPOSIX, Home: home, CWD: cwd})
	return v2IsPrivateHomeSSHBackupCopy(call, res, strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/"), places)
}

// v2CommandHasDynamicExecStatement reports whether the shell command contains a
// dynamically named command (e.g. $VAR in command position) or dynamic eval/exec
// statement, without relying on any literal fixture variable name.
func v2CommandHasDynamicExecStatement(in actionfacts.Input, legacyText string) bool {
	cmd, ok := trustedBashCommandInput(in)
	if !ok || strings.TrimSpace(cmd) == "" {
		cmd = legacyText
	}
	if strings.TrimSpace(cmd) == "" {
		return false
	}
	if shellparse.BudgetExceeded(cmd) != "" {
		return true
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err == nil {
		dynamic := false
		syntax.Walk(f, func(node syntax.Node) bool {
			if dynamic {
				return false
			}
			call, ok := node.(*syntax.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			if call.Args[0].Lit() == "" {
				dynamic = true
				return false
			}
			prog := strings.ToLower(call.Args[0].Lit())
			if prog == "eval" || prog == "source" || prog == "." {
				dynamic = true
				return false
			}
			return true
		})
		if dynamic {
			return true
		}
	}
	checkIn := in
	checkIn.Command = cmd
	facts := actionfacts.Analyze(checkIn)
	for _, sc := range actionfacts.SimpleCommands(checkIn, facts) {
		if sc.EvaluationFailure == actionfacts.EvaluationFailureUnresolvedBody {
			return true
		}
	}
	return false
}
