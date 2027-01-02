// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strings"

	"github.com/odvcencio/gotreesitter"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// walk traverses the AST, tracking lexical constScope and conditional context.
// cond is true when the current code may not execute unconditionally (for CodeOp.Cond).
// inScopeCond is true when an assignment inside the current lexical scope is
// conditional relative to that scope (e.g. postfix `if`, ternary, `&&`/`||`).
func (e *perlExtractor) walk(n *gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	if n == nil || e.aborted {
		return
	}
	if depth > maxPerlWalkDepth {
		e.aborted = true
		return
	}

	children := n.Children()
	t := n.Type(e.lang)

	switch t {
	case "block", "block_statement":
		childScope := newConstScope(scope)
		for _, c := range children {
			if c != nil && c.IsNamed() {
				e.walk(c, childScope, cond, false, depth+1)
			}
		}
		return

	case "conditional_statement":
		e.walkConditionalStatement(n, children, scope, cond, inScopeCond, depth)
		return

	case "elsif":
		e.walkElsif(n, children, scope, depth)
		return

	case "else":
		for _, c := range children {
			if c != nil && c.IsNamed() {
				e.walk(c, scope, true, false, depth+1)
			}
		}
		return

	case "loop_statement":
		e.walkLoopStatement(n, children, scope, cond, inScopeCond, depth)
		return

	case "for_statement":
		e.walkForStatement(n, children, scope, cond, inScopeCond, depth)
		return

	case "cstyle_for_statement":
		e.walkCStyleFor(n, children, scope, cond, inScopeCond, depth)
		return

	case "try_statement":
		e.walkTryStatement(n, children, scope, depth)
		return

	case "subroutine_declaration_statement", "anonymous_subroutine_expression":
		for i, c := range children {
			if c != nil && c.IsNamed() && (n.FieldNameForChild(i, e.lang) == "body" || c.Type(e.lang) == "block") {
				e.walk(c, scope, true, false, depth+1)
			}
		}
		return

	case "phaser_statement":
		// BEGIN/UNITCHECK/CHECK already bailed out; INIT/END run conditionally.
		for _, c := range children {
			if c != nil && c.IsNamed() && c.Type(e.lang) == "block" {
				e.walk(c, scope, true, false, depth+1)
			}
		}
		return

	case "postfix_conditional_expression", "postfix_loop_expression":
		e.walkPostfixMod(n, children, scope, cond, inScopeCond, depth)
		return

	case "postfix_for_expression":
		e.walkPostfixFor(n, children, scope, cond, inScopeCond, depth)
		return

	case "conditional_expression":
		e.walkTernary(n, children, scope, cond, inScopeCond, depth)
		return

	case "binary_expression", "lowprec_logical_expression":
		e.walkBinaryExpr(n, children, scope, cond, inScopeCond, depth)
		return

	case "map_grep_expression", "sort_expression":
		e.walkMapGrepSort(n, children, scope, cond, inScopeCond, depth)
		return

	case "eval_expression":
		e.walkEvalOrDoFile(children, scope, cond, inScopeCond, depth)
		return

	case "do_expression":
		// `do { ... }` block: normal Perl block, no dynamic alert.
		for _, c := range children {
			if c != nil && c.IsNamed() {
				e.walk(c, scope, cond, inScopeCond, depth+1)
			}
		}
		return

	case "substitution_regexp":
		e.handleSubstitutionRegexp(n, children)
		for _, c := range children {
			if c != nil && c.IsNamed() {
				e.walk(c, scope, cond, inScopeCond, depth+1)
			}
		}
		return

	case "assignment_expression":
		e.walkAssignment(n, children, scope, cond, inScopeCond, depth)
		return

	case "variable_declaration":
		// Bare `my $x;` without initializer: if shadowing an outer variable,
		// prevent stale lookups from the outer scope.
		e.handleBareVarDecl(children, scope, inScopeCond)
		return

	case "command_string":
		e.handleCommandString(n, children, scope, cond)
		for _, c := range children {
			if c != nil && c.IsNamed() {
				e.walk(c, scope, cond, inScopeCond, depth+1)
			}
		}
		return

	case "function_call_expression", "ambiguous_function_call_expression", "func1op_call_expression":
		e.walkFunctionCall(n, children, scope, cond, inScopeCond, depth)
		return

	case "method_call_expression":
		e.walkMethodCall(n, children, scope, cond, inScopeCond, depth)
		return
	}

	for _, c := range children {
		if c != nil && c.IsNamed() {
			e.walk(c, scope, cond, inScopeCond, depth+1)
		}
	}
}

func (e *perlExtractor) walkConditionalStatement(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	// Perl allows `if (my $x = expr) { ... }` where $x is scoped to the statement.
	stmtScope := newConstScope(scope)
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		switch field {
		case "condition":
			e.walk(c, stmtScope, cond, inScopeCond, depth+1)
		case "block":
			e.walk(c, stmtScope, true, false, depth+1)
		default:
			// elsif / else clauses
			e.walk(c, stmtScope, true, false, depth+1)
		}
	}
}

func (e *perlExtractor) walkElsif(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, depth int) {
	stmtScope := newConstScope(scope)
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		if field == "condition" {
			e.walk(c, stmtScope, true, true, depth+1)
		} else {
			e.walk(c, stmtScope, true, false, depth+1)
		}
	}
}

func (e *perlExtractor) walkLoopStatement(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	stmtScope := newConstScope(scope)
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		if field == "condition" {
			e.walk(c, stmtScope, cond, inScopeCond, depth+1)
		} else {
			e.walk(c, stmtScope, true, false, depth+1)
		}
	}
}

func (e *perlExtractor) walkForStatement(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	stmtScope := newConstScope(scope)
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		switch field {
		case "variable":
			if name, ok := e.scalarVarName(c); ok {
				stmtScope.setVar(name, "", false, true)
			}
		case "list":
			e.walk(c, stmtScope, cond, inScopeCond, depth+1)
		default:
			e.walk(c, stmtScope, true, false, depth+1)
		}
	}
}

func (e *perlExtractor) walkCStyleFor(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	stmtScope := newConstScope(scope)
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		switch field {
		case "initialiser", "condition":
			e.walk(c, stmtScope, cond, inScopeCond, depth+1)
		default:
			e.walk(c, stmtScope, true, true, depth+1)
		}
	}
}

func (e *perlExtractor) walkTryStatement(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, depth int) {
	for _, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		e.walk(c, scope, true, false, depth+1)
	}
}

func (e *perlExtractor) walkPostfixMod(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var condNode, exprNode *gotreesitter.Node
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		if n.FieldNameForChild(i, e.lang) == "condition" {
			condNode = c
		} else if exprNode == nil {
			exprNode = c
		}
	}
	if condNode != nil {
		e.walk(condNode, scope, cond, inScopeCond, depth+1)
	}
	if exprNode != nil {
		e.walk(exprNode, scope, true, true, depth+1)
	}
}

func (e *perlExtractor) walkPostfixFor(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var listNode, exprNode *gotreesitter.Node
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		if n.FieldNameForChild(i, e.lang) == "list" {
			listNode = c
		} else if exprNode == nil {
			exprNode = c
		}
	}
	if listNode != nil {
		e.walk(listNode, scope, cond, inScopeCond, depth+1)
	}
	if exprNode != nil {
		e.walk(exprNode, scope, true, true, depth+1)
	}
}

func (e *perlExtractor) walkTernary(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		if n.FieldNameForChild(i, e.lang) == "condition" {
			e.walk(c, scope, cond, inScopeCond, depth+1)
		} else {
			e.walk(c, scope, true, true, depth+1)
		}
	}
}

func (e *perlExtractor) walkBinaryExpr(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var left, right *gotreesitter.Node
	var op string
	for i, c := range children {
		if c == nil {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		switch field {
		case "left":
			if c.IsNamed() {
				left = c
			}
		case "right":
			if c.IsNamed() {
				right = c
			}
		case "operator":
			op = nodeText(c, e.srcBytes)
		}
	}

	if left != nil {
		e.walk(left, scope, cond, inScopeCond, depth+1)
	}

	// `$x =~ s/.../.../` or `$x =~ tr/.../.../` mutates $x in place: drop any
	// proved constant value for $x.
	if op == "=~" && left != nil && right != nil {
		rt := right.Type(e.lang)
		if rt == "substitution_regexp" || rt == "transliteration_expression" {
			if name, ok := e.scalarVarName(left); ok {
				e.invalidateVar(scope, name, cond || inScopeCond)
			}
		}
	}

	if right != nil {
		rightCond := cond
		rightInScopeCond := inScopeCond
		switch op {
		case "&&", "||", "//", "and", "or":
			rightCond = true
			rightInScopeCond = true
		}
		e.walk(right, scope, rightCond, rightInScopeCond, depth+1)
	}
}

func (e *perlExtractor) walkMapGrepSort(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var listNode, cbNode *gotreesitter.Node
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, e.lang) {
		case "list":
			listNode = c
		case "callback":
			cbNode = c
		}
	}
	if listNode != nil {
		e.walk(listNode, scope, cond, inScopeCond, depth+1)
	}
	if cbNode != nil {
		e.walk(cbNode, scope, true, false, depth+1)
	}
}

func (e *perlExtractor) walkEvalOrDoFile(children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var keyword string
	var blockNode *gotreesitter.Node
	var argNodes []*gotreesitter.Node

	for _, c := range children {
		if c == nil {
			continue
		}
		ct := c.Type(e.lang)
		if !c.IsNamed() {
			if ct == "eval" || ct == "do" {
				keyword = ct
			}
			continue
		}
		if ct == "block" {
			blockNode = c
			continue
		}
		argNodes = append(argNodes, c)
	}

	if keyword == "eval" {
		if blockNode != nil {
			// Block `eval { ... }` is standard Perl exception handling: walk its
			// body with Cond=true and do NOT emit a DynamicEval alert.
			e.walk(blockNode, scope, true, false, depth+1)
			return
		}
		// String `eval $str` / `eval($expr)` / `eval "..."` / bare `eval`.
		line := 0
		if len(children) > 0 && children[0] != nil {
			line = e.nodeLine(children[0])
		}
		e.col.addDynamic(effects.DynamicEval, "eval", line)
		for _, a := range argNodes {
			e.walk(a, scope, cond, inScopeCond, depth+1)
		}
		if len(argNodes) == 1 {
			if decoded, ok := e.evalString(argNodes[0], scope, 0); ok && decoded != "" {
				e.mergeDecodedPass(decoded, cond)
			}
		}
		return
	}

	if keyword == "do" {
		// `do $var` / `do($var)` vs literal `do "file.pl"`.
		// Note `do { ... }` is parsed as `do_expression`, not `eval_expression`.
		line := 0
		if len(children) > 0 && children[0] != nil {
			line = e.nodeLine(children[0])
		}
		var target *gotreesitter.Node
		for _, a := range argNodes {
			if a.Type(e.lang) == "filename" {
				target = e.unwrapSingleNamedChild(a)
			} else {
				target = a
			}
		}
		if target == nil || !e.isPureLiteralString(target, 0) {
			e.col.addDynamic(effects.DynamicEval, "do_dynamic", line)
		}
		for _, a := range argNodes {
			e.walk(a, scope, cond, inScopeCond, depth+1)
		}
	}
}

func (e *perlExtractor) handleSubstitutionRegexp(n *gotreesitter.Node, children []*gotreesitter.Node) {
	for _, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		if c.Type(e.lang) == "substitution_regexp_modifiers" {
			mods := nodeText(c, e.srcBytes)
			if strings.Count(mods, "e") >= 2 {
				e.col.addDynamic(effects.DynamicEval, "regex_eval_ee", e.nodeLine(n))
			}
			return
		}
	}
}

func (e *perlExtractor) handleBareVarDecl(children []*gotreesitter.Node, scope *constScope, inScopeCond bool) {
	for _, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		if name, ok := e.scalarVarName(c); ok {
			// Only shadow when an enclosing scope already holds a binding for name,
			// so `my $x; $x = "/etc/passwd";` inside the same scope stays single-assigned.
			if scope.parent != nil {
				if _, exists := scope.parent.lookupSingle(name); exists {
					scope.setVar(name, "", false, inScopeCond)
				}
			}
		}
	}
}

func (e *perlExtractor) walkAssignment(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var left *gotreesitter.Node
	var rightNodes []*gotreesitter.Node
	var op string

	for i, c := range children {
		if c == nil {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		switch field {
		case "left":
			if c.IsNamed() {
				left = c
			}
		case "operator":
			op = nodeText(c, e.srcBytes)
		case "right":
			if c.IsNamed() {
				rightNodes = append(rightNodes, c)
			}
		}
	}

	var right *gotreesitter.Node
	if len(rightNodes) == 1 {
		right = rightNodes[0]
	}

	// Walk RHS expressions first so sinks on the right-hand side are recorded.
	for _, r := range rightNodes {
		e.walk(r, scope, cond, inScopeCond, depth+1)
	}

	if left == nil {
		return
	}

	// Compound assignments (.=, +=, ||=, etc.) always drop single-assignment proof.
	if op != "=" {
		e.invalidateLHS(left, scope, cond || inScopeCond)
		return
	}

	// Handle single scalar declaration or assignment.
	switch left.Type(e.lang) {
	case "variable_declaration":
		lhsVars, isList := e.extractVarDeclScalars(left)
		if isList {
			e.assignList(lhsVars, right, scope, true, inScopeCond)
			return
		}
		if len(lhsVars) == 1 {
			e.assignSingle(lhsVars[0], right, scope, true, cond, inScopeCond)
		}

	case "localization_expression":
		// `local $x = ...`
		var target string
		for _, lc := range left.Children() {
			if lc != nil && lc.IsNamed() {
				if name, ok := e.scalarVarName(lc); ok {
					target = name
					break
				}
			}
		}
		if target != "" {
			e.assignSingle(target, right, scope, true, cond, inScopeCond)
		}

	case "scalar":
		if name, ok := e.scalarVarName(left); ok {
			e.assignSingle(name, right, scope, false, cond, inScopeCond)
		}

	case "list_expression":
		lhsVars := e.extractScalarList(left)
		if len(lhsVars) > 0 {
			e.assignList(lhsVars, right, scope, false, cond || inScopeCond)
		}
	}
}

func (e *perlExtractor) assignSingle(varName string, right *gotreesitter.Node, scope *constScope, isDecl bool, cond bool, inScopeCond bool) {
	targetScope := scope
	assignCond := inScopeCond
	if !isDecl {
		if owner := findOwningScope(scope, varName); owner != nil {
			targetScope = owner
			if owner != scope {
				// Reassigning an outer variable from inside a conditional/block.
				assignCond = cond || inScopeCond
			}
		} else {
			assignCond = cond || inScopeCond
		}
	}

	// Track HTTP client instances (`my $ua = LWP::UserAgent->new` / `HTTP::Tiny->new`)
	// and `HTTP::Request->new(METHOD => $url)`.
	if right != nil && right.Type(e.lang) == "method_call_expression" {
		if cls, ok := e.httpClientConstructor(right); ok {
			targetScope.setAlias(varName, cls)
			targetScope.setVar(varName, "", false, assignCond)
			return
		}
		if reqURL, ok := e.httpRequestConstructorURL(right, scope); ok {
			targetScope.setAlias(varName, "HTTP::Request:"+reqURL)
			targetScope.setVar(varName, "", false, assignCond)
			return
		}
	}

	val, ok := e.evalString(right, scope, 0)
	targetScope.setVar(varName, val, ok, assignCond)
}

func (e *perlExtractor) assignList(lhsVars []string, right *gotreesitter.Node, scope *constScope, isDecl bool, assignCond bool) {
	if right == nil {
		for _, v := range lhsVars {
			e.setVarScoped(scope, v, "", false, isDecl, assignCond)
		}
		return
	}
	var rhsItems []*gotreesitter.Node
	if right.Type(e.lang) == "list_expression" {
		rhsItems = e.listItems(right)
	} else {
		rhsItems = []*gotreesitter.Node{right}
	}
	for i, v := range lhsVars {
		if v == "" {
			continue
		}
		if i < len(rhsItems) {
			val, ok := e.evalString(rhsItems[i], scope, 0)
			e.setVarScoped(scope, v, val, ok, isDecl, assignCond)
		} else {
			e.setVarScoped(scope, v, "", false, isDecl, assignCond)
		}
	}
}

func (e *perlExtractor) setVarScoped(scope *constScope, varName, val string, ok, isDecl, assignCond bool) {
	targetScope := scope
	if !isDecl {
		if owner := findOwningScope(scope, varName); owner != nil {
			targetScope = owner
		}
	}
	targetScope.setVar(varName, val, ok, assignCond)
}

func (e *perlExtractor) invalidateLHS(left *gotreesitter.Node, scope *constScope, assignCond bool) {
	if left == nil {
		return
	}
	switch left.Type(e.lang) {
	case "scalar":
		if name, ok := e.scalarVarName(left); ok {
			e.invalidateVar(scope, name, assignCond)
		}
	case "variable_declaration":
		vars, _ := e.extractVarDeclScalars(left)
		for _, v := range vars {
			if v != "" {
				scope.setVar(v, "", false, assignCond)
			}
		}
	case "list_expression":
		for _, v := range e.extractScalarList(left) {
			if v != "" {
				e.invalidateVar(scope, v, assignCond)
			}
		}
	}
}

func (e *perlExtractor) invalidateVar(scope *constScope, name string, assignCond bool) {
	if owner := findOwningScope(scope, name); owner != nil {
		owner.setVar(name, "", false, assignCond)
		return
	}
	scope.setVar(name, "", false, assignCond)
}

func findOwningScope(scope *constScope, name string) *constScope {
	for cur := scope; cur != nil; cur = cur.parent {
		if cur.vars != nil {
			if _, ok := cur.vars[name]; ok {
				return cur
			}
		}
	}
	return nil
}

func (e *perlExtractor) extractVarDeclScalars(n *gotreesitter.Node) ([]string, bool) {
	var vars []string
	isList := false
	for i, c := range n.Children() {
		if c == nil {
			continue
		}
		if n.FieldNameForChild(i, e.lang) == "variables" {
			isList = true
		}
		if !c.IsNamed() {
			continue
		}
		if name, ok := e.scalarVarName(c); ok {
			vars = append(vars, name)
		} else if isList {
			// Placeholder to preserve positional alignment in `my ($a, @b, $c)`.
			vars = append(vars, "")
		}
	}
	return vars, isList
}

func (e *perlExtractor) extractScalarList(n *gotreesitter.Node) []string {
	var vars []string
	for _, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		if name, ok := e.scalarVarName(c); ok {
			vars = append(vars, name)
		} else {
			vars = append(vars, "")
		}
	}
	return vars
}
