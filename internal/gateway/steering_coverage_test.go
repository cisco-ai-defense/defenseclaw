// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	gatewayconnector "github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

const genericHookPath = "steered on the generic hook path once its render is checked"

var unsteeredConnectors = map[string]steeringExemption{
	"openclaw":    {"A4", "the OpenClaw plugin renders its own answers; its proxy route is F's"},
	"zeptoclaw":   {"F", "answers through the proxy route's next-request notice"},
	"hermes":      {"A1", genericHookPath},
	"cursor":      {"A1", genericHookPath},
	"devin":       {"A1", genericHookPath},
	"copilot":     {"A1", genericHookPath},
	"antigravity": {"A1", genericHookPath},
	"kiro":        {"A1", genericHookPath + "; Kiro ACP is F's"},
	"opencode":    {"A4", "the OpenCode plugin renders its own answers"},
	"amp":         {"A4", "the Amp plugin renders its own answers"},
}

// Every connector the gateway registers carries steering in its hook
// answers, or is listed with the workstream that owns it and a reason.
func TestEveryConnectorHasASteeringRow(t *testing.T) {
	sites := map[string]bool{}
	for _, name := range gatewayconnector.NewDefaultRegistry().Names() {
		sites[name] = steeredHookConnectors[name]
	}
	for name := range steeredHookConnectors {
		if _, ok := sites[name]; !ok {
			t.Errorf("steered connector %s is not registered", name)
		}
	}
	checkSteeringSurface(t, sites, unsteeredConnectors, 12)
}

// blockMarkerConstants are the constants of other packages the gateway
// marks a verdict with.
var blockMarkerConstants = map[string]string{"emergencystop.RuleID": emergencystop.RuleID}

// blockMarkers are the fixed findings the gateway's code puts on a verdict
// or a hook answer, in a Findings or RuleIDs list or an argument named
// findings or ruleIDs: the marks of what decided it when no rule did. A
// finding the code takes from a rule's result is the rule's.
func blockMarkers(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var parsed []*ast.File
	consts := map[string]string{}
	markerParams := map[string][]int{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f := parseGoFile(t, file)
		parsed = append(parsed, f)
		for _, decl := range f.Decls {
			switch decl := decl.(type) {
			case *ast.GenDecl:
				if decl.Tok != token.CONST {
					continue
				}
				for _, spec := range decl.Specs {
					value := spec.(*ast.ValueSpec)
					for i, name := range value.Names {
						if i < len(value.Values) {
							if lit, ok := value.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
								consts[name.Name], _ = strconv.Unquote(lit.Value)
							}
						}
					}
				}
			case *ast.FuncDecl:
				i := 0
				for _, field := range decl.Type.Params.List {
					for _, name := range field.Names {
						if name.Name == "findings" || name.Name == "ruleIDs" {
							markerParams[decl.Name.Name] = append(markerParams[decl.Name.Name], i)
						}
						i++
					}
				}
			}
		}
	}
	var stringValue func(expr ast.Expr) (string, bool)
	stringValue = func(expr ast.Expr) (string, bool) {
		switch expr := expr.(type) {
		case *ast.BasicLit:
			if expr.Kind == token.STRING {
				value, err := strconv.Unquote(expr.Value)
				return value, err == nil && value != ""
			}
		case *ast.Ident:
			value, ok := consts[expr.Name]
			return value, ok
		case *ast.BinaryExpr:
			// A marker with its detail appended ("CASCADE-POLICY:" + rule)
			// is its leading constant.
			if expr.Op == token.ADD {
				return stringValue(expr.X)
			}
		}
		return "", false
	}
	markers := map[string]bool{}
	mark := func(f *ast.File, locals map[string][]string, expr ast.Expr) {
		switch expr := expr.(type) {
		case *ast.BasicLit, *ast.Ident:
			if ident, ok := expr.(*ast.Ident); ok && len(locals[ident.Name]) > 0 {
				for _, value := range locals[ident.Name] {
					markers[value] = true
				}
				return
			}
			if value, ok := stringValue(expr); ok {
				markers[value] = true
			}
		case *ast.SelectorExpr:
			pkg, ok := expr.X.(*ast.Ident)
			if !ok || !slices.ContainsFunc(f.Imports, func(spec *ast.ImportSpec) bool {
				importPath, _ := strconv.Unquote(spec.Path.Value)
				return (spec.Name != nil && spec.Name.Name == pkg.Name) || (spec.Name == nil && filepath.Base(importPath) == pkg.Name)
			}) {
				return
			}
			value, ok := blockMarkerConstants[pkg.Name+"."+expr.Sel.Name]
			if !ok {
				t.Fatalf("resolve the marker constant %s.%s in blockMarkerConstants", pkg.Name, expr.Sel.Name)
			}
			markers[value] = true
		}
	}
	marksList := func(name string) bool { return name == "Findings" || name == "RuleIDs" }
	for _, f := range parsed {
		for _, decl := range f.Decls {
			locals := map[string][]string{}
			ast.Inspect(decl, func(n ast.Node) bool {
				if assign, ok := n.(*ast.AssignStmt); ok && len(assign.Lhs) == len(assign.Rhs) {
					for i, lhs := range assign.Lhs {
						if name, ok := lhs.(*ast.Ident); ok {
							if value, ok := stringValue(assign.Rhs[i]); ok {
								locals[name.Name] = append(locals[name.Name], value)
							}
						}
					}
				}
				return true
			})
			markList := func(expr ast.Expr) {
				switch expr := expr.(type) {
				case *ast.CompositeLit:
					for _, elt := range expr.Elts {
						mark(f, locals, elt)
					}
				case *ast.CallExpr:
					if calledName(expr) == "append" {
						for _, arg := range expr.Args[1:] {
							mark(f, locals, arg)
						}
					}
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.KeyValueExpr:
					if key, ok := n.Key.(*ast.Ident); ok && marksList(key.Name) {
						markList(n.Value)
					}
				case *ast.AssignStmt:
					for i, lhs := range n.Lhs {
						if sel, ok := lhs.(*ast.SelectorExpr); ok && marksList(sel.Sel.Name) && i < len(n.Rhs) {
							markList(n.Rhs[i])
						}
					}
				case *ast.CallExpr:
					for _, i := range markerParams[calledName(n)] {
						if i < len(n.Args) {
							markList(n.Args[i])
						}
					}
				}
				return true
			})
		}
	}
	return markers
}

const (
	anAllow           = "an allow, not a block"
	saysWhatToDoNext  = "its answer already says what to do next: "
	proxySourceUnused = "the proxy route's; its source text ships but the proxy does not map this finding to it yet"
	// The verdict keeps the rule findings that proved the block, and those
	// carry their entries' steering.
	cascadeKeptARuleBlock = "notes that the cascade policy could not lower a block a rule finding proved"
)

var unsteeredBlockMarkers = map[string]steeringExemption{
	"STATIC-ALLOW":               {"phase 1", anAllow},
	"CODEX-COMPONENT-SCAN":       {"phase 1", anAllow + " (the count of components a session start scanned)"},
	"CLAUDE-CODE-COMPONENT-SCAN": {"phase 1", anAllow + " (the count of components a session start scanned)"},
	"CONNECTOR-NOT-STARTED":      {"phase 1", saysWhatToDoNext + "reinstall and restart the gateway, or remove the connector"},
	"SESSION-START-PENDING":      {"phase 1", saysWhatToDoNext + "try again in a moment, or restart the agent"},
	"HOOK-INSTALL-WINDOW-STRICT": {"phase 1", saysWhatToDoNext + "try again in a moment, or rerun the installer"},
	"HOOK-TOOL-CALL-UNPARSED": {"phase 1", saysWhatToDoNext + "update DefenseClaw and the agent; " +
		"the agent cannot reshape a call the connector's decoder cannot read"},
	"ENTERPRISE-FOREIGN-HOOK-BLOCKED": {"phase 1", "labels the audit row of another enterprise hook guard's denial; " +
		"that guard writes the agent's answer"},
	"CISCO-ACCESS-POLICY-DENY": {"phase 1", "the tenant's AI Defense access policy denied the step without running " +
		"a guardrail, so no entry matches and DefenseClaw owns no approved path for it"},
	"SESSION-START-BLOCKED": {"phase 1", "refuses every call of a session whose start a policy verdict blocked; " +
		"nothing in that session is allowed, so there is no approved path to name"},
	"CASCADE-POLICY": {"phase 1", "an operator's cascade policy rule set the action; its note names that rule " +
		"and its reason, and no entry speaks for an operator's own policy"},
	"CASCADE-CRITICAL-FLOOR":     {"phase 1", cascadeKeptARuleBlock},
	"CASCADE-PROVEN-BLOCK-FLOOR": {"phase 1", cascadeKeptARuleBlock},
	"PROXY-PROMPT-UNINSPECTABLE": {"F", proxySourceUnused},
	"PROXY-REPLY-UNINSPECTABLE":  {"F", proxySourceUnused},
	"PROXY-HISTORY-REFUSED-TURN": {"F", proxySourceUnused},
}

// Every fixed finding the gateway marks a verdict or an answer with gets
// steering (its source's, or its entry's), or is listed with an owner and a
// reason. The markers come from the code that sets them, so a new block
// source shows up here without anyone typing it.
func TestEveryBlockMarkerIsSteeredOrListed(t *testing.T) {
	index := builtinSteeringIndex(t)
	sites := map[string]bool{}
	for marker := range blockMarkers(t) {
		if source, ok := steeringSourceOf(&ToolInspectVerdict{Findings: []string{marker}}); ok {
			_, steered := index.Source(source)
			sites[marker] = steered
			continue
		}
		sites[marker] = len(index.Corrective([]string{steeringRuleID(marker)})) > 0
	}
	checkSteeringSurface(t, sites, unsteeredBlockMarkers, 32)
}

func builtinSteeringIndex(t *testing.T) *guardrail.SteeringIndex {
	t.Helper()
	pack, err := guardrail.LoadRulePack("")
	if err != nil {
		t.Fatal(err)
	}
	return pack.SteeringIndex()
}

var unproducedSteeringSources = map[string]steeringExemption{
	string(guardrail.SourceProxyUninspectable):  {"F", "the proxy route does not raise it yet"},
	string(guardrail.SourceProxyRefusedHistory): {"F", "the proxy route does not raise it yet"},
}

// Every steering source the guardrail package declares is raised by the
// gateway: a block marker maps to it, or code outside that map names it.
// A source no code raises is text no agent ever reads.
func TestEverySteeringSourceHasAProducer(t *testing.T) {
	declared := map[string]string{}
	for _, decl := range parseGoFile(t, filepath.Join("..", "guardrail", "steering.go")).Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			value := spec.(*ast.ValueSpec)
			if typ, ok := value.Type.(*ast.Ident); ok && typ.Name == "SteeringSource" {
				for i, name := range value.Names {
					declared[name.Name], _ = strconv.Unquote(value.Values[i].(*ast.BasicLit).Value)
				}
			}
		}
	}
	index := builtinSteeringIndex(t)
	sites := map[string]bool{}
	for _, source := range declared {
		if _, ok := index.Source(guardrail.SteeringSource(source)); !ok {
			t.Errorf("source %s has no built-in steering", source)
		}
		sites[source] = false
	}
	for marker := range blockMarkers(t) {
		if source, ok := steeringSourceOf(&ToolInspectVerdict{Findings: []string{marker}}); ok {
			sites[string(source)] = true
		}
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		ast.Inspect(parseGoFile(t, file), func(n ast.Node) bool {
			if spec, ok := n.(*ast.ValueSpec); ok && spec.Names[0].Name == "steeringSourceByFinding" {
				return false
			}
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "guardrail" {
					if source, ok := declared[sel.Sel.Name]; ok {
						sites[source] = true
					}
				}
			}
			return true
		})
	}
	checkSteeringSurface(t, sites, unproducedSteeringSources, 11)
}
