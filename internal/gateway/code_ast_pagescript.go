// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/codeast"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/toolshape"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// codeASTLangEnabled reports whether lang is enabled for the code_ast lane.
// Misc interpreters (php, lua, r, awk) are enabled whenever the lane is on
// and Secure Client is inactive; the seven primary languages keep their
// explicit per-language guardrail.code_ast.languages switches.
func codeASTLangEnabled(cfg *config.Config) func(string) bool {
	return func(lang string) bool {
		switch strings.ToLower(strings.TrimSpace(lang)) {
		case "php", "lua", "r", "awk":
			return cfg == nil || !cfg.SecureClientIntegration()
		default:
			return cfg.CodeASTLanguageEnabled(lang)
		}
	}
}

// codeASTMetricLanguageAccepted reports whether lang is in the generated v8
// telemetry enum for defenseclaw.code_ast.language.
func codeASTMetricLanguageAccepted(lang string) bool {
	switch lang {
	case "python", "javascript", "typescript", "tsx", "ruby", "perl", "powershell":
		return true
	}
	return false
}

type codeASTLoadedRoot struct{ program, path, body string }

// codeASTFollowLocalImports performs a bounded 1-hop relative import follow-up
// for loaded local root scripts within codeASTMaxScriptFiles and codeASTMaxScriptBytes.
func codeASTFollowLocalImports(ctx context.Context, roots []codeASTLoadedRoot, bodies map[string]string, total int) {
	for _, root := range roots {
		if len(bodies) >= codeASTMaxScriptFiles || total >= codeASTMaxScriptBytes {
			return
		}
		rootDir, err := winpath.EvalLinks(filepath.Dir(root.path))
		if err != nil {
			continue
		}
		for _, cand := range effects.ExtractRelativeImports(root.program, root.path, root.body) {
			cleanCand := filepath.Clean(cand)
			if _, known := bodies[cleanCand]; known || !codeASTImportWithinDir(rootDir, cleanCand) {
				continue
			}
			body, _, ok, _ := readPromotedArtifactBounded(ctx, cleanCand, actionfacts.DialectPOSIX)
			if !ok || len(body) == 0 || total+len(body) > codeASTMaxScriptBytes {
				continue
			}
			total += len(body)
			bodies[cleanCand] = string(body)
			break
		}
	}
}

// codeASTImportWithinDir verifies that candPath's resolved parent directory
// stays inside resolvedRootDir so symlinked subdirectories cannot escape.
func codeASTImportWithinDir(resolvedRootDir, candPath string) bool {
	candDir, err := winpath.EvalLinks(filepath.Dir(candPath))
	if err != nil {
		return false
	}
	if candDir == resolvedRootDir {
		return true
	}
	prefix := resolvedRootDir
	if !strings.HasSuffix(prefix, string(os.PathSeparator)) {
		prefix += string(os.PathSeparator)
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(candDir, resolvedRootDir) ||
			(len(candDir) > len(prefix) && strings.EqualFold(candDir[:len(prefix)], prefix))
	}
	return strings.HasPrefix(candDir, prefix)
}

// nonShellPageScriptCodeAST runs JavaScript code_ast inspection on a browser
// evaluation MCP tool's page script when invoked from nonShellToolFindings.
func nonShellPageScriptCodeAST(
	ctx context.Context,
	request trustedActionRequest,
	gen *compiledRulePackCategories,
	code string,
	findings []RuleFinding,
) []RuleFinding {
	lane := pageScriptCodeASTLane(ctx, request)
	if lane == nil {
		return findings
	}
	return lane.inspectPageScript(ctx, request, gen, code, findings)
}

func pageScriptCodeASTLane(ctx context.Context, request trustedActionRequest) *codeASTLane {
	if ManagedEnterpriseActive() {
		return nil
	}
	if request.codeAST != nil {
		return request.codeAST
	}
	// Inside trustedToolCallFindings (wrapperMemo != nil), applyCodeASTLane runs
	// right after nonShellToolFindings with the server's own lane. Only run here
	// when a generation is explicitly pinned on ctx (the production HTTP/MCP
	// path, where mcpServer is also known); otherwise defer to applyCodeASTLane.
	if request.wrapperMemo != nil {
		if pinnedGeneration(ctx) == nil {
			return nil
		}
		cfg := requestPolicyConfig(ctx)
		if cfg == nil || cfg.SecureClientIntegration() {
			return nil
		}
		return newCodeASTLane(cfg, request.Connector, false)
	}
	if cfg := requestPolicyConfig(ctx); cfg != nil {
		if cfg.SecureClientIntegration() {
			return nil
		}
		return newCodeASTLane(cfg, request.Connector, false)
	}
	return &codeASTLane{mode: config.CascadeLaneAlert}
}

// applyPageScripts inspects browser evaluation MCP tool calls from the
// code_ast lane when nonShellToolFindings deferred (no pinned generation on ctx).
func (lane *codeASTLane) applyPageScripts(ctx context.Context, action trustedActionRequest, findings []RuleFinding) []RuleFinding {
	if lane == nil || len(action.Input.Args) == 0 || ManagedEnterpriseActive() ||
		pinnedGeneration(ctx) != nil || !nonShellToolApplies(action, "") {
		return findings
	}
	if lane.langEnabled != nil && !lane.langEnabled("javascript") {
		return findings
	}
	mapping, err := toolshape.Map(action.Input.Tool, action.Input.Args, "")
	if err != nil || len(mapping.Effects) == 0 {
		return findings
	}
	var gen *compiledRulePackCategories
	out := findings
	for _, e := range mapping.Effects {
		if e.Kind != toolshape.KindPageScript || e.Code == "" {
			continue
		}
		if gen == nil {
			gen = v2ResolveRuleGeneration(ctx, action)
			if gen == nil {
				gen = snapshotRulePackGenerationFor(ctx, action.Connector)
			}
		}
		out = lane.inspectPageScript(ctx, action, gen, e.Code, out)
	}
	return out
}

// inspectPageScript parses a browser page script with the JavaScript code_ast
// reader, emits exec.inline_dynamic_code on DynamicEval, and lowers proved
// host-escape operations (exec/shell/file ops) via V2 rule evaluation.
// Browser HTTP/network ops (CodeOpHTTP, CodeOpNetConnect) are intentionally
// excluded: browser session egress remains owned by PAGE-SCRIPT-SESSION-EGRESS.
func (lane *codeASTLane) inspectPageScript(
	ctx context.Context,
	request trustedActionRequest,
	gen *compiledRulePackCategories,
	code string,
	findings []RuleFinding,
) (out []RuleFinding) {
	if lane == nil || code == "" || len(code) > codeast.MaxBodyBytes || ManagedEnterpriseActive() {
		return findings
	}
	if lane.langEnabled != nil && !lane.langEnabled("javascript") {
		return findings
	}
	parseTime, ok := codeASTTimeBudget(ctx)
	if !ok {
		return findings
	}
	out = findings
	defer func() {
		if recovered := recover(); recovered != nil {
			logEvaluatorFault("code syntax-tree page script connector="+request.Connector, recovered)
			out = findings
		}
	}()

	reader := newCodeASTTimedReader(lane, parseTime)
	src := effects.CodeSource{
		Program: "javascript",
		Code:    code,
		CWD:     request.Input.CWD,
		Home:    request.Input.ActiveHome,
	}
	reading := reader.read(src)
	if reading.Stop == effects.CodeStopSyntax && len(code)+2 <= codeast.MaxBodyBytes {
		trimmed := strings.TrimSpace(code)
		if strings.HasPrefix(trimmed, "function") || strings.HasPrefix(trimmed, "async function") {
			wrapped := src
			wrapped.Code = "(" + code + ")"
			if retry := reader.read(wrapped); retry.Stop != effects.CodeStopSyntax {
				src, reading = wrapped, retry
			}
		}
	}
	if lane.metrics != nil {
		if rt := lane.metrics(); rt != nil {
			outcome := effects.CodeASTOutcome{
				Language: firstNonEmpty(reading.Language, "javascript"),
				Bytes:    len(src.Code),
				Ops:      len(reading.Ops),
				Dynamic:  len(reading.Dynamic),
				Complete: reading.Complete,
				Stop:     reading.Stop,
			}
			recordCodeASTMetricsV8(ctx, rt, request.Connector, lane.readings([]effects.CodeASTOutcome{outcome}, reader))
		}
	}

	var hostOps []effects.CodeOp
	for _, op := range reading.Ops {
		switch op.Kind {
		case effects.CodeOpExec, effects.CodeOpShell,
			effects.CodeOpFileRead, effects.CodeOpFileWrite,
			effects.CodeOpFileAppend, effects.CodeOpFileDelete:
			hostOps = append(hostOps, op)
		}
	}
	hasDynamicEval := slices.ContainsFunc(reading.Dynamic, func(d effects.DynamicUse) bool {
		return d.Kind == effects.DynamicEval
	})
	if !hasDynamicEval && len(hostOps) == 0 {
		return findings
	}

	v2Req := v2RequestFromTrustedAction(request)
	if v2Req.Login == "" {
		v2Req.Login = v2ActiveLogin(ctx, request.Input)
	}
	var added []RuleFinding
	if len(hostOps) > 0 {
		hostReq := v2Req
		hostReq.Tool = "Bash"
		hostReq.Command = "node -e page_script"
		hostReq.Args = nil
		hostReq.Argv = nil
		hostReq.Resolver, hostReq.SkipLocalFS = nil, true
		hostReq.codeAST = &v2CodeASTPass{
			reader: func(effects.CodeSource) effects.CodeReading {
				return effects.CodeReading{
					Language: "javascript",
					Ops:      hostOps,
					Complete: reading.Complete,
				}
			},
		}
		res := EvaluateV2Standalone(hostReq)
		for _, f := range res.Findings {
			if f.Proof.Kind == decide.KindTruncated || canonicalTrustedRuleID(f.RuleID) == evaluationLimitRuleID {
				continue
			}
			if f.Proof.IsUncertainEffect() && !codeASTLeavesDoubt(res) {
				continue
			}
			added = append(added, f)
		}
		if len(added) > 0 {
			added = codeASTGatewayFindings(request, added)
		}
	}
	if hasDynamicEval {
		dyn := RuleFinding{
			RuleID:     inlineDynamicCodeRuleID,
			Title:      inlineDynamicCodeTitle,
			Severity:   "HIGH",
			Confidence: 0.9,
			Proof:      decide.Proof{Kind: decide.KindExec, Target: decide.TargetNone},
			LineNumber: 1,
		}
		dyn.proof = newFindingProof(findingProofEffect, dyn.RuleID, true)
		added = append(added, dyn)
	}
	if len(added) == 0 {
		return findings
	}
	added = codeASTPackFindings(gen, added)
	strict := v2IsStrictRequest(request, v2Req.Profile)
	out = slices.Clip(findings)
	for _, f := range added {
		if !request.EnforcementCapable {
			f.Proof = f.Proof.Record()
			f.proof.authoritative = false
		}
		f = lane.grade(f, strict)
		if !slices.ContainsFunc(out, func(prior RuleFinding) bool {
			return (prior.profile == "" || prior.profile == f.profile) && codeASTCovers(prior, f)
		}) {
			out = append(out, f)
		}
	}
	return out
}
