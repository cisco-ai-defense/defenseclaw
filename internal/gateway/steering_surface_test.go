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

// packageTestNames are the Test functions of this package's test files.
func packageTestNames(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, file := range files {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range testFuncPattern.FindAllSubmatch(src, -1) {
			names[string(match[1])] = true
		}
	}
	return names
}

var testFuncPattern = regexp.MustCompile(`(?m)^func (Test\w+)\(t \*testing\.T\)`)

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

const deliveryFailModeReason = "the hook answers with its own fail mode once the gateway's answer is lost; the agent never reads this one"

var unsteeredHookRenderSites = map[string]steeringExemption{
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

// Every function that renders a hook answer (it builds a
// connector.HookRespondInput, sets a native output, or calls hookOutputFor)
// puts steering in it or is listed with an owner and a reason.
func TestEveryHookRenderSiteIsSteeredOrListed(t *testing.T) {
	sites := map[string]bool{}
	for name, fn := range packageFuncs(t) {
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
	checkSteeringSurface(t, sites, unsteeredHookRenderSites, 25)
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

// steeredReasonProducers are the reason producers whose block its rules'
// entries ("rules") or a source steers.
var steeredReasonProducers = map[string]string{
	"agentVerdictReason":           "rules",
	"agentVerdictReasonOf":         "rules",
	"agentBlockSentence":           "rules",
	"agentMatchedRules":            "rules",
	"agentMatchedRuleSubject":      "rules",
	"agentJudgeSubject":            "rules",
	"agentRuleAndJudgeSubject":     "rules",
	"agentBlockListSubject":        string(guardrail.SourceBlockList),
	"agentMCPAdmissionSubject":     string(guardrail.SourceMCPAdmission),
	"agentAssetPolicySubject":      string(guardrail.SourceAssetPolicy),
	"agentJudgeUnavailableSubject": string(guardrail.SourceJudgeUnavailable),
}

const admissionWaitReason = "a temporary refusal that tells the agent when to try again"

var unsteeredReasonProducers = map[string]steeringExemption{
	"logDisplayReason":                 {"phase 1", "the stderr form of a reason; no agent reads it"},
	"agentDisplayReason":               {"phase 1", "redacts a reason for agent surfaces and words no block"},
	"notificationDisplayReason":        {"phase 1", "a notice's reason; the approved path follows it (BlockEvent.Instead)"},
	"defaultSinkDisplayReason":         {"phase 1", "redacts a response body and words no block"},
	"agentReasonSubject":               {"phase 1", "picks one of the other subjects, each listed here"},
	"agentConfirmSentence":             {"phase 1", "a confirmation: approval prompts keep their text"},
	"agentObservedReason":              {"phase 1", "an alert or observe notice: the action ran"},
	"agentConfirmUnavailableReason":    {"phase 1", "the standalone enterprise profile's block, whose answers keep their text"},
	"mcpLauncherRefusalVerdict":        {"phase 1", "a refused launcher's answer says how to fix it (mcpBlockSteeringSource)"},
	"agentMCPAdmissionPendingSentence": {"phase 1", admissionWaitReason},
	"agentMCPAdmissionRetryText":       {"phase 1", admissionWaitReason},
	"agentProjectSkillPendingSentence": {"phase 1", admissionWaitReason},
	"agentMCPAdmissionAllowedSentence": {"phase 1", "a call allowed with a warning, not a block"},
	"unclearedReadNote":                {"phase 1", "a note on a reason that words no block"},
	"withUnclearedReadNote":            {"phase 1", "a note on a reason that words no block"},
}

// Every function of reason_display.go that returns text is steered by its
// rules' entries or a source that has built-in steering, or is listed with
// an owner and a reason.
func TestEveryReasonProducerIsSteeredOrListed(t *testing.T) {
	pack, err := guardrail.LoadRulePack("")
	if err != nil {
		t.Fatal(err)
	}
	sites := map[string]bool{}
	for _, fn := range parseGoFuncs(t, "reason_display.go") {
		results := fn.Type.Results
		if results == nil || len(results.List) != 1 || len(results.List[0].Names) > 1 {
			continue
		}
		if ident, ok := results.List[0].Type.(*ast.Ident); !ok || ident.Name != "string" {
			continue
		}
		by, steered := steeredReasonProducers[funcKey(fn)]
		if steered && by != "rules" {
			if _, ok := pack.SteeringIndex().Source(guardrail.SteeringSource(by)); !ok {
				t.Errorf("%s is steered by source %s, which has no built-in steering", funcKey(fn), by)
			}
		}
		sites[funcKey(fn)] = steered
	}
	for name := range steeredReasonProducers {
		if _, ok := sites[name]; !ok {
			t.Errorf("steered %s matches no reason producer", name)
		}
	}
	checkSteeringSurface(t, sites, unsteeredReasonProducers, 20)
}

// steeringReaders read an answer: the model, the person in the agent's UI,
// the OS notification and the audit row.
var steeringReaders = []string{"model", "person", "notification", "audit"}

// steeringReaderCell is the test that shows a reader an outcome's steering,
// or why it reads none.
type steeringReaderCell struct {
	test string
	steeringExemption
}

func readersBy(owner, reason string) map[string]steeringReaderCell {
	cells := map[string]steeringReaderCell{}
	for _, reader := range steeringReaders {
		cells[reader] = steeringReaderCell{steeringExemption: steeringExemption{owner, reason}}
	}
	return cells
}

var steeringOutcomeReaders = map[string]map[string]steeringReaderCell{
	"steerBlock": {
		"model":        {test: "TestCodexPreToolUseBlockCarriesSteering"},
		"person":       {test: "TestClaudeCodePreToolUseBlockCarriesSteering"},
		"notification": {test: "TestSteeredBlockNotificationShowsTheApprovedPath"},
		"audit":        {test: "TestSteeringAuditRowNamesEntriesOnly"},
	},
	"steerSandboxBlock": {
		"model":        {test: "TestSandboxBlockCarriesSteeringAfterItsSentence"},
		"person":       {test: "TestSandboxBlockCarriesSteeringAfterItsSentence"},
		"notification": {steeringExemption: steeringExemption{"phase 1", "notifies through dispatchAgentHookNotification with the answer's steering, as steerBlock; no test drives a sandbox call there"}},
		"audit":        {steeringExemption: steeringExemption{"phase 1", "records the answer's steering as steerBlock does; no test drives a sandbox call there"}},
	},
	"steerBlockAfterTool": {
		"model":        {test: "TestPromptPermissionAndAfterToolBlocksCarrySteering"},
		"person":       {test: "TestPromptPermissionAndAfterToolBlocksCarrySteering"},
		"notification": {steeringExemption: steeringExemption{"phase 1", "notifies through dispatchAgentHookNotification with the answer's steering, as steerBlock; no test drives a tool result there"}},
		"audit":        {steeringExemption: steeringExemption{"phase 1", "records the answer's steering as steerBlock does; no test drives a tool result there"}},
	},
	"steerNoticeBlock": readersBy("F", "no render carries it yet: the proxy's next-request notice"),
	"steerPromptBlock": {
		"model":        {steeringExemption: steeringExemption{"phase 1", "Codex and Claude Code show a blocked prompt's reason to the person only"}},
		"person":       {test: "TestPromptPermissionAndAfterToolBlocksCarrySteering"},
		"notification": {steeringExemption: steeringExemption{"phase 1", "notifies through dispatchAgentHookNotification with the answer's steering, as steerBlock; no test drives a prompt there"}},
		"audit":        {steeringExemption: steeringExemption{"phase 1", "records the answer's steering as steerBlock does; no test drives a prompt there"}},
	},
	"steerConfirm":  readersBy("A1", "no render carries it yet: approval prompts keep their text until a connector's render is checked"),
	"steerAdvisory": readersBy("A1", "no render carries it yet: alerts and observe answers keep their text until a connector's render is checked"),
}

// Every outcome × reader pair names the test that shows the reader its
// steering, or is listed with an owner and a reason. An outcome no reader
// gets has no producer outside steering.go.
func TestEveryOutcomeReaderPairIsCoveredOrListed(t *testing.T) {
	var outcomes []string
	for _, decl := range parseGoFile(t, "steering.go").Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		typed := false
		for _, spec := range gen.Specs {
			value := spec.(*ast.ValueSpec)
			if ident, ok := value.Type.(*ast.Ident); ok {
				typed = ident.Name == "steeringOutcome"
			}
			if typed {
				for _, name := range value.Names {
					outcomes = append(outcomes, name.Name)
				}
			}
		}
	}
	if len(outcomes) < 7 {
		t.Fatalf("found outcomes %v, want at least 7", outcomes)
	}
	tests := packageTestNames(t)
	produced := map[string]bool{}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") || file == "steering.go" {
			continue
		}
		ast.Inspect(parseGoFile(t, file), func(n ast.Node) bool {
			if ident, ok := n.(*ast.Ident); ok && slices.Contains(outcomes, ident.Name) {
				produced[ident.Name] = true
			}
			return true
		})
	}
	for _, outcome := range outcomes {
		cells, ok := steeringOutcomeReaders[outcome]
		if !ok {
			t.Errorf("outcome %s has no reader row", outcome)
			continue
		}
		covered := false
		for _, reader := range steeringReaders {
			cell, ok := cells[reader]
			switch {
			case !ok:
				t.Errorf("%s × %s is neither covered nor listed", outcome, reader)
			case cell.test != "":
				covered = true
				if !tests[cell.test] {
					t.Errorf("%s × %s names test %s, which does not exist", outcome, reader, cell.test)
				}
			case !slices.Contains(steeringOwners, cell.owner) || cell.reason == "":
				t.Errorf("%s × %s needs a test, or an owner and a reason", outcome, reader)
			}
		}
		if !covered && produced[outcome] {
			t.Errorf("outcome %s is produced outside steering.go now; name the tests that show its readers", outcome)
		}
	}
	for outcome := range steeringOutcomeReaders {
		if !slices.Contains(outcomes, outcome) {
			t.Errorf("reader row %s matches no outcome", outcome)
		}
	}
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
