// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strings"

	"github.com/odvcencio/gotreesitter"
)

var cgJSASTBackedRules = map[string]bool{
	"CG-EXEC-001": true, "CG-SQL-001": true, "CG-CRYPTO-001": true, "CG-PATH-001": true,
}

var cgJSRegExpMembers = map[string]bool{
	"exec": true, "test": true, "source": true, "flags": true, "lastIndex": true, "global": true,
	"ignoreCase": true, "multiline": true, "sticky": true, "unicode": true, "unicodeSets": true,
	"dotAll": true, "hasIndices": true, "toString": true, "compile": true,
}

var cgJSChildProcessExecMembers = map[string]bool{
	"exec": true, "execSync": true, "execFile": true, "execFileSync": true,
}

var cgJSTamperMutators = map[string]bool{
	"Object.assign": true, "Object.defineProperty": true, "Object.defineProperties": true,
	"Object.setPrototypeOf": true, "Reflect.set": true, "Reflect.defineProperty": true,
	"Reflect.setPrototypeOf": true,
}

type cgJSRegExpCandidate struct {
	scopeID     int
	needsRegExp bool
}

type cgJSUseRange struct {
	seen   bool
	minTin int
	maxTin int
}

type cgJSAnalyzer struct {
	src            []byte
	lang           *gotreesitter.Language
	col            *cgCollector
	aliases        map[string]string
	regexpTampered bool
	regexpShadowed bool

	tin  []int
	tout []int

	candidates   map[string]cgJSRegExpCandidate
	candCount    map[string]int
	bindCount    map[string]int
	badNames     map[string]bool
	useRanges    map[string]cgJSUseRange
	provenRegExp map[string]bool
}

func analyzeCodeGuardJS(lang Language, content string) CodeGuardASTResult {
	src := []byte(content)
	if stop := codeGuardPreflight(src); stop != StopNone {
		return CodeGuardASTResult{}
	}
	if strings.Trim(content, asciiSpace) == "" {
		return CodeGuardASTResult{Handled: true, ASTBackedRules: cgCloneRuleSet(cgJSASTBackedRules)}
	}
	tree, glang, stop := parseForCodeGuard(lang, src)
	if stop != StopNone || tree == nil {
		return CodeGuardASTResult{}
	}
	defer tree.Release()

	a := &cgJSAnalyzer{
		src:        src,
		lang:       glang,
		col:        newCGCollector(content),
		aliases:    make(map[string]string),
		candidates: make(map[string]cgJSRegExpCandidate),
		candCount:  make(map[string]int),
		bindCount:  make(map[string]int),
		badNames:   make(map[string]bool),
		useRanges:  make(map[string]cgJSUseRange),
	}
	root := tree.RootNode()
	a.pass1Collect(root)
	a.finalizeProvenRegExp()
	a.pass2Detect(root)
	return CodeGuardASTResult{
		Handled:        true,
		ASTBackedRules: cgCloneRuleSet(cgJSASTBackedRules),
		Findings:       a.col.findings,
	}
}

func (a *cgJSAnalyzer) typ(n *gotreesitter.Node) string { return nodeType(n, a.lang) }

func cgJSIsScopeNode(t string) bool {
	switch t {
	case "program", "statement_block", "switch_body",
		"for_statement", "for_in_statement", "catch_clause",
		"function_declaration", "generator_function_declaration",
		"function_expression", "generator_function",
		"arrow_function", "method_definition",
		"class_static_block", "module", "internal_module":
		return true
	}
	return false
}

func cgJSIsTypeOnlyNode(t string) bool {
	switch t {
	case "comment", "html_comment", "hash_bang_line",
		"type_annotation", "type_arguments", "type_parameters",
		"type_alias_declaration", "interface_declaration",
		"ambient_declaration", "implements_clause",
		"type_predicate_annotation", "asserts_annotation",
		"function_signature", "method_signature",
		"abstract_method_signature", "index_signature":
		return true
	}
	return false
}

func cgJSContainsTamperWord(s string) bool {
	if len(s) < 9 {
		return false
	}
	low := strings.ToLower(s)
	return strings.Contains(low, "prototype") ||
		strings.Contains(low, "__proto__") ||
		strings.Contains(low, "defineproperty") ||
		strings.Contains(low, "defineproperties")
}

func cgJSCanonicalModule(spec string) string {
	switch strings.TrimPrefix(spec, "node:") {
	case "child_process":
		return "child_process"
	case "crypto":
		return "crypto"
	case "path":
		return "path"
	}
	return ""
}

// pass1Collect runs a single iterative O(N) DFS with enter/exit scope
// timestamps to gather imports, bindings, assignments, kill-switches, and
// candidate const RegExp declarations.
func (a *cgJSAnalyzer) pass1Collect(root *gotreesitter.Node) {
	type frame struct {
		node      *gotreesitter.Node
		parentTyp string
		field     string
		exitScope int
	}
	timer := 0
	scopeStack := make([]int, 0, 32)
	stack := make([]frame, 0, 64)
	stack = append(stack, frame{node: root, exitScope: -1})

	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if f.exitScope >= 0 {
			timer++
			a.tout[f.exitScope] = timer
			scopeStack = scopeStack[:len(scopeStack)-1]
			continue
		}
		n := f.node
		if n == nil {
			continue
		}
		t := a.typ(n)
		if cgJSIsTypeOnlyNode(t) {
			continue
		}

		if cgJSIsScopeNode(t) {
			id := len(a.tin)
			timer++
			a.tin = append(a.tin, timer)
			a.tout = append(a.tout, 0)
			scopeStack = append(scopeStack, id)
			stack = append(stack, frame{exitScope: id})
		}
		curScope := 0
		if len(scopeStack) > 0 {
			curScope = scopeStack[len(scopeStack)-1]
		}
		curTin := a.tin[curScope]

		switch t {
		case "with_statement":
			a.regexpTampered = true
		case "import_statement":
			a.recordImportStatement(n)
		case "lexical_declaration", "variable_declaration", "using_declaration":
			a.recordVarDeclaration(n, t, curScope)
		case "function_declaration", "generator_function_declaration",
			"function_expression", "generator_function",
			"class_declaration", "abstract_class_declaration", "class":
			if name := cgField(n, a.lang, "name"); name != nil {
				a.recordBind(nodeText(name, a.src))
			}
		case "formal_parameters":
			a.walkPatternIdents(n, a.recordBind)
		case "arrow_function", "catch_clause":
			if p := cgField(n, a.lang, "parameter"); p != nil {
				a.walkPatternIdents(p, a.recordBind)
			}
		case "for_in_statement":
			if left := cgField(n, a.lang, "left"); left != nil {
				a.walkPatternIdents(left, func(name string) {
					a.recordBind(name)
					a.markNameBad(name)
				})
			}
		case "assignment_expression", "augmented_assignment_expression":
			if left := cgField(n, a.lang, "left"); left != nil {
				a.markAssignedExpr(left)
			}
		case "update_expression":
			if arg := cgField(n, a.lang, "argument"); arg != nil {
				a.markAssignedExpr(arg)
			}
		case "call_expression":
			a.recordCallPass1(n)
		case "member_expression":
			a.recordMemberPass1(n, f.parentTyp, f.field)
		case "subscript_expression":
			if obj := cgUnwrapParens(cgField(n, a.lang, "object"), a.lang); obj != nil && a.typ(obj) == "identifier" {
				a.badNames[nodeText(obj, a.src)] = true
			}
		case "identifier", "shorthand_property_identifier":
			name := nodeText(n, a.src)
			if cgJSContainsTamperWord(name) {
				a.regexpTampered = true
			}
			if !cgJSIsNonReferenceIdent(f.parentTyp, f.field) {
				a.recordUse(name, curTin)
			}
		case "property_identifier", "string", "string_fragment":
			if !a.regexpTampered && cgJSContainsTamperWord(nodeText(n, a.src)) {
				a.regexpTampered = true
			}
		}

		kids := n.Children()
		for i := len(kids) - 1; i >= 0; i-- {
			if c := kids[i]; c != nil && c.IsNamed() {
				stack = append(stack, frame{
					node: c, parentTyp: t, field: n.FieldNameForChild(i, a.lang), exitScope: -1,
				})
			}
		}
	}
}

func cgJSIsNonReferenceIdent(parentTyp, field string) bool {
	switch parentTyp {
	case "variable_declarator", "function_declaration", "generator_function_declaration",
		"function_expression", "generator_function",
		"class_declaration", "abstract_class_declaration", "class":
		return field == "name"
	case "import_clause", "namespace_import", "import_specifier", "import_require_clause",
		"formal_parameters", "required_parameter", "optional_parameter",
		"rest_pattern", "array_pattern", "object_pattern", "pair_pattern", "catch_clause":
		return true
	case "assignment_pattern", "object_assignment_pattern", "for_in_statement":
		return field == "left"
	case "arrow_function":
		return field == "parameter"
	case "labeled_statement", "break_statement", "continue_statement":
		return field == "label"
	}
	return false
}

func (a *cgJSAnalyzer) recordBind(name string) {
	if name == "" {
		return
	}
	a.bindCount[name]++
	if name == "RegExp" {
		a.regexpShadowed = true
	}
}

func (a *cgJSAnalyzer) markNameBad(name string) {
	if name == "" {
		return
	}
	a.badNames[name] = true
	if name == "RegExp" {
		a.regexpShadowed = true
	}
}

func (a *cgJSAnalyzer) recordUse(name string, tin int) {
	if name == "" {
		return
	}
	r := a.useRanges[name]
	if !r.seen {
		a.useRanges[name] = cgJSUseRange{seen: true, minTin: tin, maxTin: tin}
		return
	}
	if tin < r.minTin {
		r.minTin = tin
	}
	if tin > r.maxTin {
		r.maxTin = tin
	}
	a.useRanges[name] = r
}

func (a *cgJSAnalyzer) walkPatternIdents(root *gotreesitter.Node, fn func(string)) {
	stack := []*gotreesitter.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == nil {
			continue
		}
		t := a.typ(n)
		if cgJSIsTypeOnlyNode(t) {
			continue
		}
		switch t {
		case "identifier", "shorthand_property_identifier_pattern":
			fn(nodeText(n, a.src))
		case "assignment_pattern", "object_assignment_pattern":
			if left := cgField(n, a.lang, "left"); left != nil {
				stack = append(stack, left)
			}
		case "pair_pattern":
			if val := cgField(n, a.lang, "value"); val != nil {
				stack = append(stack, val)
			}
		case "required_parameter", "optional_parameter":
			if pat := cgField(n, a.lang, "pattern"); pat != nil {
				stack = append(stack, pat)
			}
		case "formal_parameters", "object_pattern", "array_pattern", "rest_pattern":
			kids := n.Children()
			for i := len(kids) - 1; i >= 0; i-- {
				if kids[i] != nil && kids[i].IsNamed() {
					stack = append(stack, kids[i])
				}
			}
		}
	}
}

func (a *cgJSAnalyzer) markAssignedExpr(left *gotreesitter.Node) {
	left = cgUnwrapParens(left, a.lang)
	if left == nil {
		return
	}
	switch a.typ(left) {
	case "identifier":
		a.markNameBad(nodeText(left, a.src))
	case "object_pattern", "array_pattern":
		a.walkPatternIdents(left, a.markNameBad)
	case "member_expression":
		obj, prop := a.memberParts(left)
		if prop == "exec" {
			a.regexpTampered = true
		}
		if obj = cgUnwrapParens(obj, a.lang); obj != nil && a.typ(obj) == "identifier" && prop != "lastIndex" {
			a.badNames[nodeText(obj, a.src)] = true
		}
	case "subscript_expression":
		obj, idx := cgFields2(left, a.lang, "object", "index")
		if k, ok := a.staticString(idx); ok && k == "exec" {
			a.regexpTampered = true
		}
		if obj = cgUnwrapParens(obj, a.lang); obj != nil && a.typ(obj) == "identifier" {
			a.badNames[nodeText(obj, a.src)] = true
		}
	}
}

func (a *cgJSAnalyzer) hasKeywordToken(n *gotreesitter.Node, kw string) bool {
	for _, c := range n.Children() {
		if c != nil && !c.IsNamed() && nodeText(c, a.src) == kw {
			return true
		}
	}
	return false
}

func (a *cgJSAnalyzer) recordImportStatement(n *gotreesitter.Node) {
	if a.hasKeywordToken(n, "type") {
		return
	}
	mod := ""
	if s, ok := a.staticString(cgField(n, a.lang, "source")); ok {
		mod = cgJSCanonicalModule(s)
	}
	for _, clause := range n.Children() {
		if clause == nil || !clause.IsNamed() {
			continue
		}
		switch a.typ(clause) {
		case "import_require_clause":
			var alias string
			for _, k := range clause.Children() {
				if k != nil && a.typ(k) == "identifier" {
					alias = nodeText(k, a.src)
					break
				}
			}
			if alias != "" {
				a.recordBind(alias)
				if s, ok := a.staticString(cgField(clause, a.lang, "source")); ok {
					if m := cgJSCanonicalModule(s); m != "" {
						a.aliases[alias] = m
					}
				}
			}
		case "import_clause":
			for _, k := range clause.Children() {
				if k == nil || !k.IsNamed() {
					continue
				}
				switch a.typ(k) {
				case "identifier":
					name := nodeText(k, a.src)
					a.recordBind(name)
					if mod != "" {
						a.aliases[name] = mod
					}
				case "namespace_import":
					for _, sub := range k.Children() {
						if sub != nil && a.typ(sub) == "identifier" {
							name := nodeText(sub, a.src)
							a.recordBind(name)
							if mod != "" {
								a.aliases[name] = mod
							}
						}
					}
				case "named_imports":
					for _, spec := range k.Children() {
						if spec == nil || a.typ(spec) != "import_specifier" || a.hasKeywordToken(spec, "type") {
							continue
						}
						nameNode, aliasNode := cgFields2(spec, a.lang, "name", "alias")
						if nameNode == nil {
							continue
						}
						orig := nodeText(nameNode, a.src)
						if a.typ(nameNode) == "string" {
							if s, ok := a.staticString(nameNode); ok {
								orig = s
							}
						}
						local := orig
						if aliasNode != nil {
							local = nodeText(aliasNode, a.src)
						}
						a.recordBind(local)
						if mod != "" && orig != "" {
							a.aliases[local] = mod + "." + orig
						}
					}
				}
			}
		}
	}
}

func (a *cgJSAnalyzer) recordVarDeclaration(decl *gotreesitter.Node, declTyp string, curScope int) {
	isConst := declTyp == "lexical_declaration" && a.hasKeywordToken(decl, "const")
	for _, d := range decl.Children() {
		if d == nil || a.typ(d) != "variable_declarator" {
			continue
		}
		nameNode, valNode := cgFields2(d, a.lang, "name", "value")
		if nameNode == nil {
			continue
		}
		a.walkPatternIdents(nameNode, a.recordBind)
		if valNode == nil {
			continue
		}
		a.recordRequireOrMemberAlias(nameNode, valNode)
		if isConst && a.typ(nameNode) == "identifier" {
			if kind, ok := a.regexpInitializerKind(valNode); ok {
				name := nodeText(nameNode, a.src)
				a.candCount[name]++
				a.candidates[name] = cgJSRegExpCandidate{scopeID: curScope, needsRegExp: kind == 2}
			}
		}
	}
}

func (a *cgJSAnalyzer) regexpInitializerKind(val *gotreesitter.Node) (int, bool) {
	val = cgUnwrapParens(val, a.lang)
	if val == nil {
		return 0, false
	}
	switch a.typ(val) {
	case "regex":
		return 1, true
	case "new_expression":
		if c := cgField(val, a.lang, "constructor"); c != nil && a.typ(c) == "identifier" && nodeText(c, a.src) == "RegExp" {
			return 2, true
		}
	case "call_expression":
		if fn := cgField(val, a.lang, "function"); fn != nil && a.typ(fn) == "identifier" && nodeText(fn, a.src) == "RegExp" {
			return 2, true
		}
	}
	return 0, false
}

func (a *cgJSAnalyzer) recordRequireOrMemberAlias(nameNode, valNode *gotreesitter.Node) {
	val := cgUnwrapParens(valNode, a.lang)
	if val == nil {
		return
	}
	if mod, ok := a.requireModule(val); ok {
		switch a.typ(nameNode) {
		case "identifier":
			a.aliases[nodeText(nameNode, a.src)] = mod
		case "object_pattern":
			for _, c := range nameNode.Children() {
				if c == nil || !c.IsNamed() {
					continue
				}
				switch a.typ(c) {
				case "shorthand_property_identifier_pattern":
					k := nodeText(c, a.src)
					a.aliases[k] = mod + "." + k
				case "pair_pattern":
					keyNode, valPat := cgFields2(c, a.lang, "key", "value")
					if keyNode != nil && valPat != nil && a.typ(valPat) == "identifier" {
						k := nodeText(keyNode, a.src)
						if a.typ(keyNode) == "string" {
							if s, sok := a.staticString(keyNode); sok {
								k = s
							}
						}
						a.aliases[nodeText(valPat, a.src)] = mod + "." + k
					}
				}
			}
		}
		return
	}
	if a.typ(nameNode) == "identifier" && a.typ(val) == "member_expression" {
		obj, prop := a.memberParts(val)
		if a.isModuleExpr(obj, "child_process") && cgJSChildProcessExecMembers[prop] {
			a.aliases[nodeText(nameNode, a.src)] = "child_process." + prop
		}
	}
}

func (a *cgJSAnalyzer) recordCallPass1(call *gotreesitter.Node) {
	fn, args := cgFields2(call, a.lang, "function", "arguments")
	fn = cgUnwrapParens(fn, a.lang)
	if fn == nil {
		return
	}
	calleeName := ""
	switch a.typ(fn) {
	case "identifier":
		calleeName = nodeText(fn, a.src)
		if calleeName == "eval" {
			a.regexpTampered = true
		}
	case "member_expression":
		obj, prop := a.memberParts(fn)
		if obj = cgUnwrapParens(obj, a.lang); obj != nil && a.typ(obj) == "identifier" {
			recv := nodeText(obj, a.src)
			calleeName = recv + "." + prop
			if prop == "eval" && (recv == "globalThis" || recv == "window" || recv == "global") {
				a.regexpTampered = true
			}
			if calleeName == "Reflect.set" || calleeName == "Reflect.defineProperty" || calleeName == "Reflect.setPrototypeOf" {
				a.regexpTampered = true
			}
		}
	}
	if args == nil {
		return
	}
	suspect := cgJSTamperMutators[calleeName]
	kids := args.Children()
	if !suspect {
		for _, c := range kids {
			if c == nil || !c.IsNamed() {
				continue
			}
			ct := a.typ(c)
			if ct == "arrow_function" || ct == "function_expression" || ct == "generator_function" ||
				(ct == "call_expression" && a.isRequireCall(c)) {
				suspect = true
				break
			}
		}
	}
	if suspect {
		for _, c := range kids {
			if c != nil && a.typ(c) == "identifier" {
				a.badNames[nodeText(c, a.src)] = true
			}
		}
	}
}

func (a *cgJSAnalyzer) recordMemberPass1(m *gotreesitter.Node, parentTyp, field string) {
	obj, prop := a.memberParts(m)
	obj = cgUnwrapParens(obj, a.lang)
	if obj == nil || a.typ(obj) != "identifier" {
		return
	}
	name := nodeText(obj, a.src)
	if !cgJSRegExpMembers[prop] {
		a.badNames[name] = true
		return
	}
	if prop != "lastIndex" &&
		(((parentTyp == "assignment_expression" || parentTyp == "augmented_assignment_expression") && field == "left") ||
			(parentTyp == "update_expression" && field == "argument")) {
		a.badNames[name] = true
	}
}

func (a *cgJSAnalyzer) finalizeProvenRegExp() {
	if a.regexpTampered || len(a.candidates) == 0 {
		return
	}
	a.provenRegExp = make(map[string]bool, len(a.candidates))
	for name, cand := range a.candidates {
		if a.candCount[name] != 1 || a.bindCount[name] != 1 || a.badNames[name] {
			continue
		}
		if cand.needsRegExp && a.regexpShadowed {
			continue
		}
		if r, ok := a.useRanges[name]; ok && r.seen {
			if r.minTin < a.tin[cand.scopeID] || r.maxTin > a.tout[cand.scopeID] {
				continue
			}
		}
		a.provenRegExp[name] = true
	}
}

func (a *cgJSAnalyzer) pass2Detect(root *gotreesitter.Node) {
	type frame struct {
		node        *gotreesitter.Node
		parent      *gotreesitter.Node
		parentTyp   string
		grandParent *gotreesitter.Node
		field       string
	}
	stack := make([]frame, 0, 64)
	stack = append(stack, frame{node: root})
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		n := f.node
		if n == nil {
			continue
		}
		t := a.typ(n)
		if cgJSIsTypeOnlyNode(t) {
			continue
		}
		switch t {
		case "call_expression":
			a.checkCallPass2(n)
		case "member_expression":
			obj, prop := a.memberParts(n)
			if cgJSChildProcessExecMembers[prop] && a.isModuleExpr(obj, "child_process") {
				a.col.addNode("CG-EXEC-001", n)
			}
		case "subscript_expression":
			obj, idx := cgFields2(n, a.lang, "object", "index")
			if key, ok := a.staticString(idx); ok && cgJSChildProcessExecMembers[key] && a.isModuleExpr(obj, "child_process") {
				a.col.addNode("CG-EXEC-001", n)
			}
		case "string":
			if !a.isStaticModuleSpecifier(f.parentTyp, f.grandParent, f.field) {
				if decoded, ok := a.staticString(n); ok && cgHasPathTraversal(decoded) {
					a.col.addNode("CG-PATH-001", n)
				}
			}
		case "template_string":
			isStatic := !cgHasChildType(n, a.lang, "template_substitution")
			if !(isStatic && a.isStaticModuleSpecifier(f.parentTyp, f.grandParent, f.field)) {
				for _, c := range n.Children() {
					if c != nil && a.typ(c) == "string_fragment" && cgHasPathTraversal(cgUnescapeBody(nodeText(c, a.src), false)) {
						a.col.addNode("CG-PATH-001", n)
						break
					}
				}
			}
		}
		kids := n.Children()
		for i := len(kids) - 1; i >= 0; i-- {
			if c := kids[i]; c != nil && c.IsNamed() {
				stack = append(stack, frame{
					node: c, parent: n, parentTyp: t, grandParent: f.parent, field: n.FieldNameForChild(i, a.lang),
				})
			}
		}
	}
}

func (a *cgJSAnalyzer) checkCallPass2(call *gotreesitter.Node) {
	fn, argsNode := cgFields2(call, a.lang, "function", "arguments")
	fn = cgUnwrapParens(fn, a.lang)
	if fn == nil {
		return
	}
	args := a.callArgs(argsNode)
	switch a.typ(fn) {
	case "identifier":
		name := nodeText(fn, a.src)
		target := a.aliases[name]
		if name == "eval" || name == "exec" || name == "system" ||
			strings.HasPrefix(target, "child_process.exec") {
			a.col.addNode("CG-EXEC-001", call)
		}
		if (name == "query" || name == "execute") && len(args) > 0 && a.isDynamicSQL(args[0]) {
			a.col.addNode("CG-SQL-001", call)
		}
		if target == "crypto.createHash" && len(args) > 0 && a.isWeakHashArg(args[0]) {
			a.col.addNode("CG-CRYPTO-001", call)
		}
		if target == "path.join" || target == "path.resolve" {
			a.checkPathJoinArgs(call, args)
		}
	case "member_expression":
		obj, prop := a.memberParts(fn)
		switch prop {
		case "eval":
			if u := cgUnwrapParens(obj, a.lang); u != nil && a.typ(u) == "identifier" {
				if r := nodeText(u, a.src); r == "globalThis" || r == "window" || r == "global" {
					a.col.addNode("CG-EXEC-001", call)
				}
			}
		case "exec":
			if !a.isProvenRegExpReceiver(obj) {
				a.col.addNode("CG-EXEC-001", call)
			}
		case "execSync", "execFile", "execFileSync":
			if a.isModuleExpr(obj, "child_process") {
				a.col.addNode("CG-EXEC-001", call)
			}
		case "query", "execute":
			if len(args) > 0 && a.isDynamicSQL(args[0]) {
				a.col.addNode("CG-SQL-001", call)
			}
		case "createHash":
			if a.isModuleExpr(obj, "crypto") && len(args) > 0 && a.isWeakHashArg(args[0]) {
				a.col.addNode("CG-CRYPTO-001", call)
			}
		case "join", "resolve":
			if a.isModuleExpr(obj, "path") {
				a.checkPathJoinArgs(call, args)
			}
		}
	case "subscript_expression":
		obj, idx := cgFields2(fn, a.lang, "object", "index")
		if key, ok := a.staticString(idx); ok &&
			(key == "exec" || (cgJSChildProcessExecMembers[key] && a.isModuleExpr(obj, "child_process"))) {
			a.col.addNode("CG-EXEC-001", call)
		}
	}
}

func (a *cgJSAnalyzer) isProvenRegExpReceiver(obj *gotreesitter.Node) bool {
	if a.regexpTampered {
		return false
	}
	obj = cgUnwrapParens(obj, a.lang)
	if obj == nil {
		return false
	}
	switch a.typ(obj) {
	case "regex":
		return true
	case "new_expression":
		c := cgField(obj, a.lang, "constructor")
		return !a.regexpShadowed && c != nil && a.typ(c) == "identifier" && nodeText(c, a.src) == "RegExp"
	case "call_expression":
		fn := cgField(obj, a.lang, "function")
		return !a.regexpShadowed && fn != nil && a.typ(fn) == "identifier" && nodeText(fn, a.src) == "RegExp"
	case "identifier":
		return a.provenRegExp[nodeText(obj, a.src)]
	}
	return false
}

func (a *cgJSAnalyzer) isModuleExpr(obj *gotreesitter.Node, mod string) bool {
	obj = cgUnwrapParens(obj, a.lang)
	if obj == nil {
		return false
	}
	switch a.typ(obj) {
	case "identifier":
		name := nodeText(obj, a.src)
		return name == mod || a.aliases[name] == mod
	case "call_expression":
		m, ok := a.requireModule(obj)
		return ok && m == mod
	}
	return false
}

func (a *cgJSAnalyzer) isRequireCall(call *gotreesitter.Node) bool {
	fn := cgField(call, a.lang, "function")
	return fn != nil && a.typ(fn) == "identifier" && nodeText(fn, a.src) == "require"
}

func (a *cgJSAnalyzer) requireModule(call *gotreesitter.Node) (string, bool) {
	if a.typ(call) != "call_expression" {
		return "", false
	}
	fn, argsNode := cgFields2(call, a.lang, "function", "arguments")
	if fn == nil || a.typ(fn) != "identifier" || nodeText(fn, a.src) != "require" {
		return "", false
	}
	args := a.callArgs(argsNode)
	if len(args) != 1 {
		return "", false
	}
	if s, ok := a.staticString(args[0]); ok {
		if mod := cgJSCanonicalModule(s); mod != "" {
			return mod, true
		}
	}
	return "", false
}

func (a *cgJSAnalyzer) isStaticModuleSpecifier(parentTyp string, grandParent *gotreesitter.Node, field string) bool {
	switch parentTyp {
	case "import_statement", "export_statement", "import_require_clause":
		return field == "source"
	case "arguments":
		if grandParent == nil || a.typ(grandParent) != "call_expression" {
			return false
		}
		for i, c := range grandParent.Children() {
			if c != nil && grandParent.FieldNameForChild(i, a.lang) == "function" {
				ft := a.typ(c)
				return ft == "import" || (ft == "identifier" && nodeText(c, a.src) == "require")
			}
		}
	}
	return false
}

func (a *cgJSAnalyzer) checkPathJoinArgs(call *gotreesitter.Node, args []*gotreesitter.Node) {
	for _, arg := range args {
		if decoded, ok := a.staticString(arg); ok && cgIsPathDotDotArg(decoded) {
			a.col.addNode("CG-PATH-001", call)
			return
		}
	}
}

func (a *cgJSAnalyzer) isWeakHashArg(n *gotreesitter.Node) bool {
	s, ok := a.staticString(n)
	return ok && cgIsWeakHashName(s)
}

func (a *cgJSAnalyzer) isDynamicSQL(n *gotreesitter.Node) bool {
	n = cgUnwrapParens(n, a.lang)
	if n == nil {
		return false
	}
	switch a.typ(n) {
	case "template_string":
		return cgHasChildType(n, a.lang, "template_substitution")
	case "binary_expression":
		return cgConcatHasDynamicString(n, a.lang, a.src, "binary_expression", "+",
			func(x *gotreesitter.Node) *gotreesitter.Node { return cgUnwrapParens(x, a.lang) },
			func(x *gotreesitter.Node) bool { _, ok := a.staticString(x); return ok })
	}
	return false
}

func (a *cgJSAnalyzer) staticString(n *gotreesitter.Node) (string, bool) {
	n = cgUnwrapParens(n, a.lang)
	if n == nil {
		return "", false
	}
	switch a.typ(n) {
	case "string":
		raw := nodeText(n, a.src)
		if len(raw) < 2 {
			return "", false
		}
		return cgUnescapeBody(raw[1:len(raw)-1], false), true
	case "template_string":
		if cgHasChildType(n, a.lang, "template_substitution") {
			return "", false
		}
		raw := nodeText(n, a.src)
		if len(raw) < 2 {
			return "", false
		}
		return cgUnescapeBody(raw[1:len(raw)-1], false), true
	}
	return "", false
}

func (a *cgJSAnalyzer) memberParts(m *gotreesitter.Node) (*gotreesitter.Node, string) {
	obj, prop := cgFields2(m, a.lang, "object", "property")
	if prop == nil {
		return obj, ""
	}
	return obj, nodeText(prop, a.src)
}

func (a *cgJSAnalyzer) callArgs(argsNode *gotreesitter.Node) []*gotreesitter.Node {
	if argsNode == nil {
		return nil
	}
	var out []*gotreesitter.Node
	for _, c := range argsNode.Children() {
		if c != nil && c.IsNamed() && !cgJSIsTypeOnlyNode(a.typ(c)) {
			out = append(out, c)
		}
	}
	return out
}
