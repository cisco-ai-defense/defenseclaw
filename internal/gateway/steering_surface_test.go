// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

// steeringExemption is why a surface carries no steering and who owns
// steering it: phase 1, or the plan's workstream.
type steeringExemption struct{ owner, reason string }

var steeringOwners = []string{"phase 1", "A1", "A2", "A3", "A4", "B", "F"}

// packageFuncs are the function declarations of this package's non-test
// files, keyed by name, or Type.Name for a method.
func packageFuncs(t *testing.T) map[string]*ast.FuncDecl {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	funcs := map[string]*ast.FuncDecl{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		for _, fn := range parseGoFuncs(t, file) {
			funcs[funcKey(fn)] = fn
		}
	}
	return funcs
}

func parseGoFile(t *testing.T, file string) *ast.File {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func parseGoFuncs(t *testing.T, file string) []*ast.FuncDecl {
	t.Helper()
	parsed := parseGoFile(t, file)
	var funcs []*ast.FuncDecl
	for _, decl := range parsed.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			funcs = append(funcs, fn)
		}
	}
	return funcs
}

func funcKey(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	recv := fn.Recv.List[0].Type
	if star, ok := recv.(*ast.StarExpr); ok {
		recv = star.X
	}
	if ident, ok := recv.(*ast.Ident); ok {
		return ident.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// calledName is the name a call calls: f for f(...) and x.f(...).
func calledName(call *ast.CallExpr) string {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name
	case *ast.SelectorExpr:
		return fun.Sel.Name
	}
	return ""
}

// checkSteeringSurface fails when the scan found fewer than floor sites, a
// site is neither covered (sites[site]) nor listed, or a listed site is
// gone, is covered now, or has no owner or reason.
func checkSteeringSurface(t *testing.T, sites map[string]bool, listed map[string]steeringExemption, floor int) {
	t.Helper()
	if len(sites) < floor {
		t.Fatalf("the scan found %d sites, want at least %d: %v", len(sites), floor, slices.Sorted(maps.Keys(sites)))
	}
	for _, site := range slices.Sorted(maps.Keys(sites)) {
		_, isListed := listed[site]
		switch steered := sites[site]; {
		case !steered && !isListed:
			t.Errorf("%s is neither covered nor listed with an owner and a reason", site)
		case steered && isListed:
			t.Errorf("%s is covered now; drop it from the list", site)
		}
	}
	for _, site := range slices.Sorted(maps.Keys(listed)) {
		if _, ok := sites[site]; !ok {
			t.Errorf("listed %s matches no site", site)
		}
		if e := listed[site]; !slices.Contains(steeringOwners, e.owner) || e.reason == "" {
			t.Errorf("listed %s needs an owner (%v) and a reason", site, steeringOwners)
		}
	}
}

// hookSteeringCalls put steering in a hook answer.
var hookSteeringCalls = []string{
	"withHookSteering", "applySteeringSentence", "sourceHookSteering", "evaluatedHookSteering",
	"foldedHookSteering", "steeringFor", "hookPayloadRefusal",
}

const (
	deliveryFailModeReason = "the hook answers with its own fail mode once the gateway's answer is lost; the agent never reads this one"
	saysTryAgain           = "a temporary refusal that tells the agent when to try again"
)

var unsteeredHookRenderSites = map[string]steeringExemption{
	"handleAgentHook: agentHookResponse{}":                    {"A1", "a Hermes call whose event fields disagree, on the generic hook path"},
	"handleAgentHook: agentHookResponseForProfile":            {"phase 1", "CONNECTOR-NOT-STARTED: its answer says to restart the gateway or remove the connector"},
	"handleAgentHook: sessionStartGate.begin":                 {"phase 1", "opens a session's start gate and answers nothing"},
	"handleAgentHook: copilotDedupe.begin":                    {"A1", "finds an earlier Copilot or Kiro verdict, on the generic hook path"},
	"handleAgentHook: copilotDedupedResponse":                 {"A1", "repeats a Copilot or Kiro verdict, on the generic hook path"},
	"handleAgentHook: hookPanicResponse":                      {"phase 1", "the closed answer of a call whose check panicked, as a failed check"},
	"handleAgentHook: pending.NoReceipt.response":             {"phase 1", deliveryFailModeReason},
	"handleAgentHook: refuseProfileHook":                      {"phase 1", "refuses a call whose identity fact is unproven; no rule or source decided it"},
	"handleAgentHook: unparsedStructuredHookResponse":         {"phase 1", "HOOK-TOOL-CALL-UNPARSED: its answer says to update DefenseClaw and the agent"},
	"handleAgentHook: sessionStartGateRefusal":                {"phase 1", saysTryAgain + ", or refuses a session whose start a policy verdict blocked"},
	"handleAgentHook: requireSandboxHostRun":                  {"phase 1", "a host run the organization requires in a sandbox: its answer says to start the agent in one"},
	"handleAgentHook: strictInstallWindowGate":                {"phase 1", saysTryAgain},
	"handleAgentHook: safeEvaluateHookCalls":                  {"phase 1", "gives the evaluators' answer, which each evaluator steered (evaluatedHookSteering)"},
	"handleAgentHook: safeApplyExperimentalArtifactPromotion": {"phase 1", "folds findings into an answer, which the fold steers again (mergeAgentHookFindings)"},
	"handleAgentHook: safeApplyAgentHookToolChains":           {"phase 1", "folds findings into an answer, which the fold steers again (mergeAgentHookFindings)"},
	"handleAgentHook: safeApplySandboxVerdictReason":          {"phase 1", "words a sandbox verdict with its steering (sandboxVerdictWithReason)"},
	"handleAgentHook: safeAddKernelBlockNotice":               {"phase 1", "a post-tool notice of kernel denials: the call already ran"},
	"handleAgentHook: applySandboxVaultCapture":               {"phase 1", "a vault capture words its own message, and is none of the plan's block sources"},
	"handleAgentHook: hermesWireBlockText":                    {"A1", "a Hermes block, on the generic hook path"},
	"handleAgentHook: pendingFailureHookDecision":             {"phase 1", deliveryFailModeReason},
	"handleAgentHook: deliveredHookDecision":                  {"phase 1", deliveryFailModeReason},
	"handleAgentHook: unreceiptedHookDecision":                {"phase 1", deliveryFailModeReason},

	"agentHookOutput":                    {"phase 1", "renders the answer it is given; withHookSteering steers an answer before it renders"},
	"agentHookResponseForProfile":        {"phase 1", "builds the answer of a decision, which its caller then steers (handleAgentHook)"},
	"codexResponseFor":                   {"phase 1", "builds the Codex answer the evaluator then steers (evaluatedHookSteering)"},
	"claudeCodeResponseFor":              {"phase 1", "builds the Claude Code answer the evaluator then steers (evaluatedHookSteering)"},
	"clearCodexAdditionalContext":        {"phase 1", "drops additional context and keeps the reason as it was"},
	"APIServer.hookAnswerBody":           {"phase 1", "writes an answer already rendered; a failed render falls back to its action's callback-free output (GAP-1014)"},
	"failedCheckFallbackOutput":          {"phase 1", "the callback-free output of an answer whose render failed; it reads no policy"},
	"APIServer.hookFailedCheckResponse":  {"phase 1", "the closed answer of a check that did not finish: no rule or source decided it"},
	"committedAgentHookChainPanicBlock":  {"phase 1", "the closed answer of a chain step that panicked, as a failed check"},
	"APIServer.failSandboxHookClosedFor": {"phase 1", "the closed answer of a sandbox check that did not finish, as a failed check"},
	"APIServer.requireSandboxGateFailed": {"phase 1", "the refusal of a sandbox gate that panicked, as a failed check"},
	"APIServer.refuseProfileHook":        {"phase 1", "refuses a call whose identity fact is unproven; no rule or source decided it"},
	"failedOpenHookDelivery":             {"phase 1", deliveryFailModeReason},
	"failedClosedHookDelivery":           {"phase 1", deliveryFailModeReason},
	"unconfirmedHookDelivery":            {"phase 1", deliveryFailModeReason},
	"addKernelBlockNotice":               {"phase 1", "a post-tool notice of kernel denials: the call already ran"},
	"APIServer.addSandboxEgressRefusals": {"phase 1", "a post-tool notice of egress refusals; a block keeps its own answer"},
	"APIServer.applySandboxVaultCapture": {"phase 1", "a vault capture words its own message, and is none of the plan's block sources"},
	"APIServer.renderSandboxVerdict":     {"phase 1", "renders the reason its caller gives, which the caller steers (emergencyStopHook, the sandbox verdict)"},
	"sandboxHookOutput":                  {"phase 1", "renders renderSandboxVerdict's reason"},
	"withCopilotBlockedPrompt":           {"A1", "a Copilot CLI prompt block, on the generic hook path"},
	"hermesBlockText":                    {"A1", "a Hermes block, on the generic hook path"},
	"APIServer.evaluateAgentHook":        {"A1", "renders the Copilot blocked-prompt output, on the generic hook path"},
}

// hookHandlerAnswers are the answers handleAgentHook can give: each
// agentHookResponse it writes out and each call of a function that returns
// one. A function that builds an answer rather than changing the one it is
// given is numbered from its second call on, so another branch that builds one
// is another answer. An answer is steered when the statement that makes it or
// the next one, or the function it calls, puts steering in it.
func hookHandlerAnswers(t *testing.T, funcs map[string]*ast.FuncDecl) map[string]bool {
	t.Helper()
	isAnswer := func(expr ast.Expr) bool {
		ident, ok := expr.(*ast.Ident)
		return ok && ident.Name == "agentHookResponse"
	}
	holdsAnswer := func(fields *ast.FieldList) bool {
		return fields != nil && slices.ContainsFunc(fields.List, func(field *ast.Field) bool { return isAnswer(field.Type) })
	}
	steers := func(node ast.Node) bool {
		found := false
		ast.Inspect(node, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				found = found || slices.Contains(hookSteeringCalls, calledName(call))
			}
			return true
		})
		return found
	}
	builds, changes, steered := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, fn := range funcs {
		if !holdsAnswer(fn.Type.Results) || slices.Contains(hookSteeringCalls, fn.Name.Name) {
			continue
		}
		if holdsAnswer(fn.Type.Params) {
			changes[fn.Name.Name] = true
		} else {
			builds[fn.Name.Name] = true
		}
		steered[fn.Name.Name] = steered[fn.Name.Name] || steers(fn.Body)
	}
	handler := funcs["APIServer.handleAgentHook"]
	if handler == nil {
		t.Fatal("handleAgentHook is gone")
	}
	// What the statement after an answer steers.
	thenSteered := map[ast.Node]bool{}
	ast.Inspect(handler.Body, func(n ast.Node) bool {
		block, ok := n.(*ast.BlockStmt)
		if !ok {
			return true
		}
		for i := range block.List[:max(len(block.List)-1, 0)] {
			if assign, ok := block.List[i].(*ast.AssignStmt); ok && steers(block.List[i+1]) {
				for _, value := range assign.Rhs {
					thenSteered[value] = true
				}
			}
		}
		return true
	})
	answers, built := map[string]bool{}, map[string]int{}
	ast.Inspect(handler.Body, func(n ast.Node) bool {
		name, called := "", ""
		switch n := n.(type) {
		case *ast.CompositeLit:
			if isAnswer(n.Type) {
				name = "agentHookResponse{}"
			}
		case *ast.CallExpr:
			if called = calledName(n); builds[called] || changes[called] {
				name = strings.TrimPrefix(exprName(n.Fun), "a.")
			}
		}
		if name == "" {
			return true
		}
		if !changes[called] {
			if built[name]++; built[name] > 1 {
				name += " " + strconv.Itoa(built[name])
			}
		}
		answers["handleAgentHook: "+name] = steered[called] || thenSteered[n]
		return true
	})
	return answers
}

// Every function that renders a hook answer (it builds a
// connector.HookRespondInput, sets a native output, or calls hookOutputFor),
// and every answer the hook handler can give, puts steering in it or is
// listed with an owner and a reason. A new block branch in the handler fails
// here until someone steers it or says why it carries none.
func TestEveryHookRenderSiteIsSteeredOrListed(t *testing.T) {
	funcs := packageFuncs(t)
	sites := hookHandlerAnswers(t, funcs)
	for name, fn := range funcs {
		if name == "APIServer.handleAgentHook" {
			continue
		}
		renders, steered := false, false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CompositeLit:
				if sel, ok := n.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "HookRespondInput" {
					renders = true
				}
			case *ast.AssignStmt:
				for _, lhs := range n.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && slices.Contains([]string{"HookOutput", "CodexOutput", "ClaudeCodeOutput"}, sel.Sel.Name) {
						renders = true
					}
				}
			case *ast.CallExpr:
				renders = renders || calledName(n) == "hookOutputFor"
				steered = steered || slices.Contains(hookSteeringCalls, calledName(n))
			}
			return true
		})
		if renders {
			sites[name] = steered
		}
	}
	checkSteeringSurface(t, sites, unsteeredHookRenderSites, 45)
}

var unsteeredBlockNotifications = map[string]steeringExemption{
	"APIServer.dispatchCodexHookNotification":      {"phase 1", "no caller outside tests; a Codex hook notifies through dispatchAgentHookNotification"},
	"APIServer.dispatchClaudeCodeHookNotification": {"phase 1", "no caller outside tests; a Claude Code hook notifies through dispatchAgentHookNotification"},
	"APIServer.dispatchAssetPolicyNotification":    {"phase 1", "the asset decision's own notice, sent before the answer exists; the hook answer's notice carries the approved path"},
	"GuardrailProxy.enqueueBlockNotification":      {"F", "a proxy block: its steering is the proxy route's"},
	"GuardrailProxy.enqueueWouldBlockNotification": {"F", "a proxy would-block notice: its steering is the proxy route's"},
	"notifyKernelBlocks":                           {"phase 1", "a kernel denial: the process already ran, no agent call is answered"},
	"HILTApprovalManager.Request":                  {"phase 1", "an approval prompt, which keeps its text"},
	"Sidecar.runGatewayLoop":                       {"phase 1", "a service state notice, not a block"},
}

// Every function that sends an OS notification through the dispatcher
// gives a block notice its approved path (BlockEvent.Instead), or is listed
// with an owner and a reason.
func TestEveryBlockNotificationIsSteeredOrListed(t *testing.T) {
	sites := map[string]bool{}
	for name, fn := range packageFuncs(t) {
		notifies, steered := false, false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				notifies = notifies || slices.Contains([]string{"OnBlock", "OnWouldBlock", "OnApprovalPending", "OnServiceState"}, calledName(n))
			case *ast.KeyValueExpr:
				if key, ok := n.Key.(*ast.Ident); ok && key.Name == "Instead" {
					steered = true
				}
			}
			return true
		})
		if notifies {
			sites[name] = steered
		}
	}
	checkSteeringSurface(t, sites, unsteeredBlockNotifications, 8)
}

// packComponentConstants are the constants the pack inventories name
// their components by.
var packComponentConstants = map[string]string{
	"decide.TiersFile": decide.TiersFile,
	"SteeringFile":     guardrail.SteeringFile,
	"steeringFile":     guardrail.SteeringFile,
}

// packComponents are the components isRecognizedRulePackYAML in file lets
// a pack hold.
func packComponents(t *testing.T, file string) []string {
	t.Helper()
	var components []string
	for _, fn := range parseGoFuncs(t, file) {
		if fn.Name.Name != "isRecognizedRulePackYAML" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CaseClause:
				for _, expr := range n.List {
					switch expr := expr.(type) {
					case *ast.BasicLit:
						value, err := strconv.Unquote(expr.Value)
						if err != nil {
							t.Fatal(err)
						}
						components = append(components, value)
					default:
						name := exprName(expr)
						value, ok := packComponentConstants[name]
						if !ok {
							t.Fatalf("%s: resolve component constant %s in packComponentConstants", file, name)
						}
						components = append(components, value)
					}
				}
			case *ast.Ident:
				if n.Name == "knownJudgeNames" {
					components = append(components, "judge/*.yaml")
				}
			case *ast.BasicLit:
				if n.Value == `"rules"` {
					components = append(components, "rules/*.yaml")
				}
			}
			return true
		})
	}
	slices.Sort(components)
	return slices.Compact(components)
}

func exprName(expr ast.Expr) string {
	switch expr := expr.(type) {
	case *ast.Ident:
		return expr.Name
	case *ast.SelectorExpr:
		return exprName(expr.X) + "." + expr.Sel.Name
	}
	return ""
}

var pythonOverlaySkippedComponents = map[string]steeringExemption{
	"suppressions.yaml":    {"phase 1", "traffic-oriented: the overlay scans static files (rulepack.py says so)"},
	"sensitive-tools.yaml": {"phase 1", "traffic-oriented: the overlay scans static files (rulepack.py says so)"},
	"judge/*.yaml":         {"phase 1", "LLM-oriented: the overlay scans static files (rulepack.py says so)"},
	"tiers.yaml":           {"phase 1", "the tier table decides the gateway's answers; the overlay answers nothing"},
	"steering.yaml":        {"phase 1", "what the gateway tells an agent; the overlay finds nothing by it (rulepack.py says so)"},
}

// pythonProse are the docstrings and comments of a Python file.
var pythonProse = regexp.MustCompile(`(?ms)""".*?"""|^\s*#.*?$`)

// Every component a pack may hold is one the gateway and rulepackcheck both
// read, and one the Python overlay reads or is listed as skipping. The
// overlay reads a component when its code opens the folder and names the file.
func TestEveryPackComponentIsInGoAndPython(t *testing.T) {
	gateway := packComponents(t, filepath.Join("..", "guardrail", "rulepack.go"))
	check := packComponents(t, filepath.Join("..", "rulepackcheck", "rulepackcheck.go"))
	if !slices.Equal(gateway, check) {
		t.Fatalf("guardrail components %v, rulepackcheck components %v", gateway, check)
	}
	if !slices.Contains(gateway, guardrail.SteeringFile) {
		t.Fatalf("components %v leave out %s", gateway, guardrail.SteeringFile)
	}
	overlay, err := os.ReadFile(filepath.Join("..", "..", "cli", "defenseclaw", "scanner", "rulepack.py"))
	if err != nil {
		t.Fatal(err)
	}
	code := pythonProse.ReplaceAllString(string(overlay), "")
	sites := map[string]bool{}
	for _, component := range gateway {
		folder, file := path.Split(component)
		reads := folder == "" || strings.Contains(code, `os.path.join(dir_path, "`+path.Clean(folder)+`")`)
		sites[component] = reads && (file == "*.yaml" || strings.Contains(code, `"`+file+`"`))
	}
	checkSteeringSurface(t, sites, pythonOverlaySkippedComponents, 7)
}
