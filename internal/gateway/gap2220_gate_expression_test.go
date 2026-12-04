// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// gap0299GateFunc is the glob-options text gate of internal/hookpaths: it
// reads every Bash call's whole text, so an expression it runs is a regex
// run over the 1 MiB here-document of TestGAP0299ProseHereDocumentRegexRuns.
const gap0299GateFunc = "globOptionsChangeTextMatches"

// gap0299GateExpressionRuns lists the regular-expression runs the
// glob-options text gate holds: each call of a regexp function, or of a
// method of a package-level value compiled by the regexp package, in the
// gate or in any internal/hookpaths function it calls or passes on
// (rel-1-0-10:GAP-2220). workcount.RegexRun counts only the rule regexes
// (rxprefilter), so the GAP-0299 gate expression back in the gate (the
// befff79e53 shape, the expression's own value or one in a helper) ran
// uncounted and passed the bound; the gate's expressions are counted here
// from its source instead, with no change to the hook path.
func gap0299GateExpressionRuns(t *testing.T) []string {
	t.Helper()
	dir := filepath.Join("..", "hookpaths")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	funcs := map[string][]*ast.FuncDecl{}
	compiled := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		regexpName := ""
		for _, spec := range file.Imports {
			if strings.Trim(spec.Path.Value, `"`) != "regexp" {
				continue
			}
			regexpName = "regexp"
			if spec.Name != nil {
				regexpName = spec.Name.Name
			}
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Body != nil {
					funcs[d.Name.Name] = append(funcs[d.Name.Name], d)
				}
			case *ast.GenDecl:
				if d.Tok != token.VAR || regexpName == "" {
					continue
				}
				for _, spec := range d.Specs {
					value := spec.(*ast.ValueSpec)
					for i, ident := range value.Names {
						if i < len(value.Values) && gap0299IsRegexpCall(value.Values[i], regexpName) {
							compiled[ident.Name] = true
						}
					}
				}
			}
		}
	}
	if len(funcs[gap0299GateFunc]) == 0 {
		t.Fatalf("internal/hookpaths has no func %s: update gap0299GateFunc", gap0299GateFunc)
	}
	var runs []string
	seen := map[string]bool{gap0299GateFunc: true}
	queue := []string{gap0299GateFunc}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		for _, decl := range funcs[name] {
			ast.Inspect(decl.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.Ident:
					if len(funcs[x.Name]) > 0 && !seen[x.Name] {
						seen[x.Name] = true
						queue = append(queue, x.Name)
					}
				case *ast.CallExpr:
					sel, ok := x.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					if recv, ok := sel.X.(*ast.Ident); ok && (compiled[recv.Name] || recv.Name == "regexp") {
						runs = append(runs, name+": "+recv.Name+"."+sel.Sel.Name)
					}
				}
				return true
			})
		}
	}
	sort.Strings(runs)
	return runs
}

// gap0299IsRegexpCall reports whether expr is a call of the regexp package
// (regexp.MustCompile and the other compilers).
func gap0299IsRegexpCall(expr ast.Expr, regexpName string) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == regexpName
}
