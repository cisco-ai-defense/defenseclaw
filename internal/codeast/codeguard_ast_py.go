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
	"golang.org/x/text/unicode/norm"
)

var cgPythonASTBackedRules = map[string]bool{
	"CG-EXEC-001": true, "CG-EXEC-002": true, "CG-DESER-001": true,
	"CG-SQL-001": true, "CG-CRYPTO-001": true, "CG-PATH-001": true,
}

var cgPyExecTargets = map[string]bool{
	"os.system": true, "os.popen": true, "subprocess.call": true,
	"eval": true, "builtins.eval": true, "exec": true, "builtins.exec": true,
	"system": true,
}

var cgPySafeYAMLLoaders = map[string]bool{
	"yaml.SafeLoader": true, "yaml.CSafeLoader": true, "yaml.BaseLoader": true, "yaml.CBaseLoader": true,
	"SafeLoader": true, "CSafeLoader": true, "BaseLoader": true, "CBaseLoader": true,
}

var cgPyPathJoinTargets = map[string]bool{
	"os.path.join": true, "posixpath.join": true, "ntpath.join": true,
	"pathlib.Path": true, "pathlib.PurePath": true, "pathlib.PosixPath": true, "pathlib.WindowsPath": true,
}

var cgPySQLMethods = map[string]bool{
	"execute": true, "executemany": true, "executescript": true, "query": true,
}

type cgPyAnalyzer struct {
	src     []byte
	lang    *gotreesitter.Language
	col     *cgCollector
	aliases map[string]string
	rebound map[string]bool
}

func analyzeCodeGuardPython(content string) CodeGuardASTResult {
	src := []byte(content)
	if stop := codeGuardPreflight(src); stop != StopNone {
		return CodeGuardASTResult{}
	}
	if strings.Trim(content, asciiSpace) == "" {
		return CodeGuardASTResult{Handled: true, ASTBackedRules: cgCloneRuleSet(cgPythonASTBackedRules)}
	}
	tree, glang, stop := parseForCodeGuard(LangPython, src)
	if stop != StopNone || tree == nil {
		return CodeGuardASTResult{}
	}
	defer tree.Release()

	a := &cgPyAnalyzer{
		src:     src,
		lang:    glang,
		col:     newCGCollector(content),
		aliases: make(map[string]string),
		rebound: make(map[string]bool),
	}
	root := tree.RootNode()
	a.collectImportsAndAssignments(root)
	a.walk(root)
	return CodeGuardASTResult{
		Handled:        true,
		ASTBackedRules: cgCloneRuleSet(cgPythonASTBackedRules),
		Findings:       a.col.findings,
	}
}

func (a *cgPyAnalyzer) typ(n *gotreesitter.Node) string { return nodeType(n, a.lang) }
func (a *cgPyAnalyzer) ident(n *gotreesitter.Node) string {
	return norm.NFKC.String(nodeText(n, a.src))
}

func cgPyCanonicalModule(mod string) string {
	if mod == "_pickle" || mod == "cPickle" {
		return "pickle"
	}
	return mod
}

func (a *cgPyAnalyzer) dottedName(n *gotreesitter.Node) string {
	if n == nil {
		return ""
	}
	switch a.typ(n) {
	case "identifier":
		return a.ident(n)
	case "dotted_name":
		var parts []string
		for _, c := range n.Children() {
			if c != nil && a.typ(c) == "identifier" {
				parts = append(parts, a.ident(c))
			}
		}
		return strings.Join(parts, ".")
	}
	return ""
}

func (a *cgPyAnalyzer) collectImportsAndAssignments(root *gotreesitter.Node) {
	type assignPair struct {
		lhs string
		rhs *gotreesitter.Node
	}
	var simpleAssigns []assignPair
	stack := []*gotreesitter.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == nil {
			continue
		}
		switch a.typ(n) {
		case "comment":
			continue
		case "import_statement":
			a.recordImport(n)
			continue
		case "import_from_statement":
			a.recordFromImport(n)
			continue
		case "parameters", "lambda_parameters":
			a.markParamNamesRebound(n)
		case "assignment":
			left, right := cgFields2(n, a.lang, "left", "right")
			if left != nil && a.typ(left) == "identifier" {
				name := a.ident(left)
				a.rebound[name] = true
				if right != nil {
					simpleAssigns = append(simpleAssigns, assignPair{lhs: name, rhs: right})
				}
			}
		}
		kids := n.Children()
		for i := len(kids) - 1; i >= 0; i-- {
			if kids[i] != nil && kids[i].IsNamed() {
				stack = append(stack, kids[i])
			}
		}
	}
	for _, pair := range simpleAssigns {
		if target := a.resolveTarget(pair.rhs); target != "" && !cgPySafeYAMLLoaders[target] {
			if _, exists := a.aliases[pair.lhs]; !exists {
				a.aliases[pair.lhs] = target
			}
		}
	}
}

func (a *cgPyAnalyzer) markParamNamesRebound(params *gotreesitter.Node) {
	stack := []*gotreesitter.Node{params}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == nil {
			continue
		}
		switch a.typ(n) {
		case "identifier":
			a.rebound[a.ident(n)] = true
		case "default_parameter", "typed_parameter", "typed_default_parameter":
			if name := cgField(n, a.lang, "name"); name != nil {
				stack = append(stack, name)
			}
		case "parameters", "lambda_parameters", "list_splat_pattern", "dictionary_splat_pattern", "tuple_pattern", "list_pattern":
			for _, c := range n.Children() {
				if c != nil && c.IsNamed() {
					stack = append(stack, c)
				}
			}
		}
	}
}

func (a *cgPyAnalyzer) recordImport(n *gotreesitter.Node) {
	for _, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch a.typ(c) {
		case "dotted_name":
			if mod := cgPyCanonicalModule(a.dottedName(c)); mod != "" {
				a.aliases[mod] = mod
				if dot := strings.IndexByte(mod, '.'); dot > 0 {
					rootMod := cgPyCanonicalModule(mod[:dot])
					a.aliases[rootMod] = rootMod
				}
			}
		case "aliased_import":
			modNode, aliasNode := cgFields2(c, a.lang, "name", "alias")
			mod, alias := cgPyCanonicalModule(a.dottedName(modNode)), a.ident(aliasNode)
			if mod != "" && alias != "" {
				a.aliases[alias] = mod
			}
		}
	}
}

func (a *cgPyAnalyzer) recordFromImport(n *gotreesitter.Node) {
	var mod string
	var items []*gotreesitter.Node
	for i, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, a.lang) {
		case "module_name":
			mod = cgPyCanonicalModule(a.dottedName(c))
		case "name":
			items = append(items, c)
		}
	}
	if mod == "" {
		return
	}
	for _, item := range items {
		switch a.typ(item) {
		case "dotted_name", "identifier":
			if name := a.dottedName(item); name != "" {
				a.aliases[name] = mod + "." + name
			}
		case "aliased_import":
			nameNode, aliasNode := cgFields2(item, a.lang, "name", "alias")
			orig, alias := a.dottedName(nameNode), a.ident(aliasNode)
			if orig != "" && alias != "" {
				a.aliases[alias] = mod + "." + orig
			}
		}
	}
}

func (a *cgPyAnalyzer) resolveTarget(n *gotreesitter.Node) string {
	n = cgUnwrapParens(n, a.lang)
	if n == nil {
		return ""
	}
	var rev []string
	for cur := n; cur != nil; {
		switch a.typ(cur) {
		case "identifier":
			rev = append(rev, a.ident(cur))
			cur = nil
		case "attribute":
			obj, attr := cgFields2(cur, a.lang, "object", "attribute")
			if attr == nil {
				return ""
			}
			rev = append(rev, a.ident(attr))
			cur = obj
		default:
			return ""
		}
	}
	if len(rev) == 0 {
		return ""
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	for end := len(rev); end >= 1; end-- {
		prefix := strings.Join(rev[:end], ".")
		if mapped, ok := a.aliases[prefix]; ok {
			if end == len(rev) {
				return mapped
			}
			return mapped + "." + strings.Join(rev[end:], ".")
		}
	}
	return strings.Join(rev, ".")
}

func (a *cgPyAnalyzer) walk(root *gotreesitter.Node) {
	type frame struct {
		node      *gotreesitter.Node
		parentTyp string
	}
	stack := []frame{{node: root}}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		n := f.node
		if n == nil {
			continue
		}
		t := a.typ(n)
		switch t {
		case "comment":
			continue
		case "expression_statement":
			if a.isDocstringStatement(n) {
				continue
			}
		case "concatenated_string":
			if (f.parentTyp == "module" || f.parentTyp == "block") && a.isStaticStringExpr(n) {
				continue
			}
		case "exec_statement":
			a.col.addNode("CG-EXEC-001", n)
		case "call":
			a.checkCall(n)
		case "string":
			if (f.parentTyp == "module" || f.parentTyp == "block") && !cgHasChildType(n, a.lang, "interpolation") {
				continue
			}
			a.checkStringPathTraversal(n)
		}
		kids := n.Children()
		for i := len(kids) - 1; i >= 0; i-- {
			if kids[i] != nil && kids[i].IsNamed() {
				stack = append(stack, frame{node: kids[i], parentTyp: t})
			}
		}
	}
}

func (a *cgPyAnalyzer) isDocstringStatement(n *gotreesitter.Node) bool {
	var expr *gotreesitter.Node
	for _, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		if t := a.typ(c); t == "comment" || t == "line_continuation" {
			continue
		}
		if expr != nil {
			return false
		}
		expr = c
	}
	return expr != nil && a.isStaticStringExpr(expr)
}

func (a *cgPyAnalyzer) extractCallArgs(argsNode *gotreesitter.Node) ([]*gotreesitter.Node, map[string]*gotreesitter.Node) {
	if argsNode == nil {
		return nil, nil
	}
	var pos []*gotreesitter.Node
	var kw map[string]*gotreesitter.Node
	for _, c := range argsNode.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		t := a.typ(c)
		if t == "comment" {
			continue
		}
		if t == "keyword_argument" {
			kNode, vNode := cgFields2(c, a.lang, "name", "value")
			if kNode != nil && vNode != nil {
				if kw == nil {
					kw = make(map[string]*gotreesitter.Node)
				}
				kw[a.ident(kNode)] = vNode
			}
			continue
		}
		pos = append(pos, c)
	}
	return pos, kw
}

func (a *cgPyAnalyzer) checkCall(call *gotreesitter.Node) {
	fnNode, argsNode := cgFields2(call, a.lang, "function", "arguments")
	if fnNode == nil {
		return
	}
	target := a.resolveTarget(fnNode)
	pos, kw := a.extractCallArgs(argsNode)

	if cgPyExecTargets[target] {
		a.col.addNode("CG-EXEC-001", call)
	}
	if strings.HasPrefix(target, "subprocess.") {
		if shellVal, ok := kw["shell"]; ok && a.isTruthyShellArg(shellVal) {
			a.col.addNode("CG-EXEC-002", call)
		}
	}
	switch target {
	case "pickle.load", "pickle.loads", "yaml.unsafe_load", "yaml.unsafe_load_all":
		a.col.addNode("CG-DESER-001", call)
	case "yaml.load", "yaml.load_all":
		loader := kw["Loader"]
		if loader == nil && len(pos) >= 2 {
			loader = pos[1]
		}
		if !a.isSafeYAMLLoader(loader) {
			a.col.addNode("CG-DESER-001", call)
		}
	}
	if a.isWeakHashCall(target, pos, kw) && !a.isUsedForSecurityFalse(kw) {
		a.col.addNode("CG-CRYPTO-001", call)
	}
	if method := a.callMethodName(fnNode, target); cgPySQLMethods[method] {
		var q *gotreesitter.Node
		switch {
		case len(pos) > 0:
			q = pos[0]
		case kw["sql"] != nil:
			q = kw["sql"]
		case kw["query"] != nil:
			q = kw["query"]
		case kw["statement"] != nil:
			q = kw["statement"]
		}
		if q != nil && a.isDynamicSQL(q) {
			a.col.addNode("CG-SQL-001", call)
		}
	}
	if cgPyPathJoinTargets[target] || strings.HasSuffix(target, ".path.join") || target == "path.join" {
		for _, arg := range pos {
			if decoded, ok := a.staticString(arg); ok && cgIsPathDotDotArg(decoded) {
				a.col.addNode("CG-PATH-001", call)
				break
			}
		}
	}
}

func (a *cgPyAnalyzer) callMethodName(fnNode *gotreesitter.Node, resolved string) string {
	if resolved != "" {
		if dot := strings.LastIndexByte(resolved, '.'); dot >= 0 {
			return resolved[dot+1:]
		}
		return resolved
	}
	if a.typ(fnNode) == "attribute" {
		if attr := cgField(fnNode, a.lang, "attribute"); attr != nil {
			return a.ident(attr)
		}
	}
	return ""
}

func (a *cgPyAnalyzer) isTruthyShellArg(n *gotreesitter.Node) bool {
	if n == nil {
		return false
	}
	switch a.typ(n) {
	case "true":
		return true
	case "integer":
		txt := strings.TrimSpace(nodeText(n, a.src))
		return txt != "" && txt != "0" && txt != "0x0" && txt != "0b0" && txt != "0o0"
	}
	return false
}

func (a *cgPyAnalyzer) isSafeYAMLLoader(n *gotreesitter.Node) bool {
	if n == nil {
		return false
	}
	root := n
	for root != nil && a.typ(root) == "attribute" {
		root = cgField(root, a.lang, "object")
	}
	if root != nil && a.typ(root) == "identifier" && a.rebound[a.ident(root)] {
		return false
	}
	return cgPySafeYAMLLoaders[a.resolveTarget(n)]
}

func (a *cgPyAnalyzer) isWeakHashCall(target string, pos []*gotreesitter.Node, kw map[string]*gotreesitter.Node) bool {
	switch target {
	case "hashlib.md5", "hashlib.sha1":
		return true
	case "hashlib.new":
		alg := kw["name"]
		if len(pos) > 0 {
			alg = pos[0]
		}
		s, ok := a.staticString(alg)
		return ok && cgIsWeakHashName(s)
	}
	return false
}

func (a *cgPyAnalyzer) isUsedForSecurityFalse(kw map[string]*gotreesitter.Node) bool {
	v := kw["usedforsecurity"]
	if v == nil {
		return false
	}
	t := a.typ(v)
	return t == "false" || (t == "integer" && strings.TrimSpace(nodeText(v, a.src)) == "0")
}

func (a *cgPyAnalyzer) isDynamicSQL(n *gotreesitter.Node) bool {
	n = cgUnwrapParens(n, a.lang)
	if n == nil {
		return false
	}
	switch a.typ(n) {
	case "string":
		return cgHasChildType(n, a.lang, "interpolation")
	case "concatenated_string":
		for _, c := range n.Children() {
			if c != nil && a.typ(c) == "string" && cgHasChildType(c, a.lang, "interpolation") {
				return true
			}
		}
	case "binary_operator":
		left, _, op := cgBinaryParts(n, a.lang, a.src)
		if op == "%" {
			return left != nil && (a.isStaticStringExpr(left) || a.isDynamicSQL(left))
		}
		if op == "+" {
			return cgConcatHasDynamicString(n, a.lang, a.src, "binary_operator", "+",
				func(x *gotreesitter.Node) *gotreesitter.Node { return cgUnwrapParens(x, a.lang) },
				a.isStaticStringExpr)
		}
	case "call":
		if fn := cgField(n, a.lang, "function"); fn != nil && a.typ(fn) == "attribute" {
			obj, attr := cgFields2(fn, a.lang, "object", "attribute")
			if attr != nil && a.ident(attr) == "format" && obj != nil {
				return a.isStaticStringExpr(obj) || a.isDynamicSQL(obj)
			}
		}
	}
	return false
}

func (a *cgPyAnalyzer) isStaticStringExpr(n *gotreesitter.Node) bool {
	_, ok := a.staticString(n)
	return ok
}

func (a *cgPyAnalyzer) staticString(n *gotreesitter.Node) (string, bool) {
	n = cgUnwrapParens(n, a.lang)
	if n == nil {
		return "", false
	}
	switch a.typ(n) {
	case "string":
		if cgHasChildType(n, a.lang, "interpolation") {
			return "", false
		}
		return a.decodeStringStatic(n), true
	case "concatenated_string":
		var b strings.Builder
		for _, c := range n.Children() {
			if c == nil || !c.IsNamed() || a.typ(c) == "comment" {
				continue
			}
			if a.typ(c) != "string" || cgHasChildType(c, a.lang, "interpolation") {
				return "", false
			}
			b.WriteString(a.decodeStringStatic(c))
		}
		return b.String(), true
	}
	return "", false
}

func (a *cgPyAnalyzer) pyStringSpans(n *gotreesitter.Node) (isRaw bool, bodyStart, bodyEnd int, interps []*gotreesitter.Node, ok bool) {
	var startNode, endNode *gotreesitter.Node
	for _, c := range n.Children() {
		if c == nil {
			continue
		}
		switch a.typ(c) {
		case "string_start":
			startNode = c
		case "string_end":
			endNode = c
		case "interpolation":
			interps = append(interps, c)
		}
	}
	if startNode == nil || endNode == nil {
		return false, 0, 0, nil, false
	}
	bodyStart, bodyEnd = int(startNode.EndByte()), int(endNode.StartByte())
	if bodyStart < 0 || bodyEnd < bodyStart || bodyEnd > len(a.src) {
		return false, 0, 0, nil, false
	}
	return strings.ContainsAny(nodeText(startNode, a.src), "rR"), bodyStart, bodyEnd, interps, true
}

func (a *cgPyAnalyzer) decodeStringStatic(n *gotreesitter.Node) string {
	isRaw, s, e, _, ok := a.pyStringSpans(n)
	if !ok || s >= e {
		return ""
	}
	raw := string(a.src[s:e])
	if isRaw {
		return raw
	}
	return cgUnescapeBody(raw, true)
}

func (a *cgPyAnalyzer) checkStringPathTraversal(n *gotreesitter.Node) {
	isRaw, bodyStart, bodyEnd, interps, ok := a.pyStringSpans(n)
	if !ok {
		return
	}
	checkSpan := func(s, e int) bool {
		if s >= e {
			return false
		}
		raw := string(a.src[s:e])
		if !isRaw {
			raw = cgUnescapeBody(raw, true)
		}
		return cgHasPathTraversal(raw)
	}
	cur := bodyStart
	for _, ip := range interps {
		if checkSpan(cur, min(int(ip.StartByte()), bodyEnd)) {
			a.col.addNode("CG-PATH-001", n)
			return
		}
		if ie := int(ip.EndByte()); ie > cur {
			cur = ie
		}
	}
	if checkSpan(cur, bodyEnd) {
		a.col.addNode("CG-PATH-001", n)
	}
}
