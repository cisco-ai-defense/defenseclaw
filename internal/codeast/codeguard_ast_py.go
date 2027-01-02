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

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

var cgPythonASTBackedRules = map[string]bool{
	"CG-EXEC-001": true, "CG-EXEC-002": true, "CG-DESER-001": true,
	"CG-SQL-001": true, "CG-CRYPTO-001": true, "CG-PATH-001": true,
}

const cgPyMaxDotted = 16

var cgPyExecTargets = map[string]bool{
	"os.system": true, "os.popen": true, "subprocess.call": true,
	"subprocess.getoutput": true, "subprocess.getstatusoutput": true,
	"asyncio.create_subprocess_shell": true,
	"eval":                            true, "builtins.eval": true, "exec": true, "builtins.exec": true,
	"system": true,
}

var cgPyDeserTargets = map[string]bool{
	"pickle.load": true, "pickle.loads": true, "pickle.Unpickler": true,
	"_pickle.load": true, "_pickle.loads": true, "_pickle.Unpickler": true,
	"cPickle.load": true, "cPickle.loads": true, "cPickle.Unpickler": true,
	"marshal.load": true, "marshal.loads": true,
	"yaml.unsafe_load": true, "yaml.unsafe_load_all": true,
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
	src             []byte
	lang            *gotreesitter.Language
	col             *cgCollector
	aliases         map[string]string
	rebound         map[string]bool
	paramRebound    map[string]bool
	safeYAMLLoaders map[string]bool
	sqlScopes       []map[string]uint8
}

func analyzeCodeGuardPython(content string) CodeGuardASTResult {
	if stop := codeGuardPreflight([]byte(content)); stop != StopNone {
		return CodeGuardASTResult{}
	}
	content, _, dec := pyDecode(content, true)
	if dec != effects.CodeStopNone {
		return CodeGuardASTResult{}
	}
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
		src:             src,
		lang:            glang,
		col:             newCGCollector(content),
		aliases:         make(map[string]string),
		rebound:         make(map[string]bool),
		paramRebound:    make(map[string]bool),
		safeYAMLLoaders: make(map[string]bool),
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
	type classInfo struct {
		name  string
		bases []*gotreesitter.Node
	}
	var simpleAssigns []assignPair
	lhsAssigns := make(map[string][]*gotreesitter.Node)
	var classes []classInfo
	classCount := make(map[string]int)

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
		case "for_statement":
			if left := cgField(n, a.lang, "left"); left != nil {
				a.markParamNamesRebound(left)
			}
		case "as_pattern_target":
			a.markParamNamesRebound(n)
		case "named_expression":
			if name := cgField(n, a.lang, "name"); name != nil {
				a.markParamNamesRebound(name)
			}
		case "augmented_assignment":
			if left := cgField(n, a.lang, "left"); left != nil && a.typ(left) == "identifier" {
				name := a.ident(left)
				a.rebound[name] = true
				a.paramRebound[name] = true
			}
		case "assignment":
			left, right := cgFields2(n, a.lang, "left", "right")
			if left != nil && a.typ(left) == "identifier" {
				name := a.ident(left)
				if right != nil {
					a.rebound[name] = true
					simpleAssigns = append(simpleAssigns, assignPair{lhs: name, rhs: right})
					lhsAssigns[name] = append(lhsAssigns[name], right)
				}
			} else if left != nil {
				a.markParamNamesRebound(left)
			}
		case "class_definition":
			nameNode, supersNode := cgFields2(n, a.lang, "name", "superclasses")
			if nameNode != nil && a.typ(nameNode) == "identifier" {
				cname := a.ident(nameNode)
				classCount[cname]++
				var bases []*gotreesitter.Node
				if supersNode != nil {
					for _, c := range supersNode.Children() {
						if c != nil && c.IsNamed() && a.typ(c) != "comment" && a.typ(c) != "keyword_argument" {
							bases = append(bases, c)
						}
					}
				}
				classes = append(classes, classInfo{name: cname, bases: bases})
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

	// Identify pure local mixins (single class definition, no unsafe bases).
	emptyBaseMixins := make(map[string]bool)
	for _, cls := range classes {
		if classCount[cls.name] != 1 || a.paramRebound[cls.name] || len(lhsAssigns[cls.name]) > 0 {
			continue
		}
		pure := true
		for _, b := range cls.bases {
			t := a.resolveTarget(b)
			if t != "object" && t != "builtins.object" {
				pure = false
				break
			}
		}
		if pure {
			emptyBaseMixins[cls.name] = true
		}
	}

	// Fixed-point resolution of proven safe YAML loader aliases & subclasses.
	safeBaseOnly := make(map[string]bool)
	for round := 0; round < 6; round++ {
		changed := false
		for name, rhsList := range lhsAssigns {
			if a.paramRebound[name] || classCount[name] > 0 || a.safeYAMLLoaders[name] || len(rhsList) == 0 {
				continue
			}
			allDirect, allBase := true, true
			for _, rhs := range rhsList {
				if !a.isSafeYAMLLoaderExpr(rhs, false, nil) {
					allDirect = false
				}
				if !a.isSafeYAMLLoaderExpr(rhs, true, nil) {
					allBase = false
					break
				}
			}
			if allDirect {
				a.safeYAMLLoaders[name] = true
				changed = true
			} else if allBase && !safeBaseOnly[name] {
				safeBaseOnly[name] = true
				changed = true
			}
		}
		for _, cls := range classes {
			if classCount[cls.name] != 1 || a.paramRebound[cls.name] || len(lhsAssigns[cls.name]) > 0 ||
				a.safeYAMLLoaders[cls.name] || len(cls.bases) == 0 {
				continue
			}
			hasSafe, allOK := false, true
			for _, b := range cls.bases {
				if a.isSafeYAMLLoaderRef(b, safeBaseOnly) {
					hasSafe = true
				} else if bu := cgUnwrapParens(b, a.lang); bu != nil && a.typ(bu) == "identifier" && emptyBaseMixins[a.ident(bu)] {
					// Local mixin with no unsafe bases.
				} else {
					allOK = false
					break
				}
			}
			if allOK && hasSafe {
				a.safeYAMLLoaders[cls.name] = true
				changed = true
			}
		}
		if !changed {
			break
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
			id := a.ident(n)
			a.rebound[id] = true
			a.paramRebound[id] = true
		case "default_parameter", "typed_parameter", "typed_default_parameter":
			if name := cgField(n, a.lang, "name"); name != nil {
				stack = append(stack, name)
			}
		case "parameters", "lambda_parameters", "list_splat_pattern", "dictionary_splat_pattern", "tuple_pattern", "list_pattern", "pattern_list", "as_pattern_target":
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

func (a *cgPyAnalyzer) dottedParts(n *gotreesitter.Node) ([]string, bool) {
	n = cgUnwrapParens(n, a.lang)
	if n == nil {
		return nil, false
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
				return nil, false
			}
			rev = append(rev, a.ident(attr))
			if len(rev) >= cgPyMaxDotted {
				return nil, false
			}
			cur = cgUnwrapParens(obj, a.lang)
		default:
			return nil, false
		}
	}
	if len(rev) == 0 {
		return nil, false
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev, true
}

func (a *cgPyAnalyzer) spelledName(n *gotreesitter.Node) string {
	parts, ok := a.dottedParts(n)
	if !ok {
		return ""
	}
	if len(parts) >= 2 {
		parts[0] = cgPyCanonicalModule(parts[0])
	}
	return strings.Join(parts, ".")
}

func (a *cgPyAnalyzer) resolveTarget(n *gotreesitter.Node) string {
	parts, ok := a.dottedParts(n)
	if !ok {
		return ""
	}
	for end := len(parts); end >= 1; end-- {
		prefix := strings.Join(parts[:end], ".")
		if mapped, ok := a.aliases[prefix]; ok {
			if end == len(parts) {
				return mapped
			}
			return mapped + "." + strings.Join(parts[end:], ".")
		}
	}
	if len(parts) >= 2 {
		parts[0] = cgPyCanonicalModule(parts[0])
	}
	return strings.Join(parts, ".")
}

func (a *cgPyAnalyzer) walk(root *gotreesitter.Node) {
	type frame struct {
		node             *gotreesitter.Node
		parent           *gotreesitter.Node
		parentTyp        string
		grandParent      *gotreesitter.Node
		greatGrandParent *gotreesitter.Node
		exitScope        bool
	}
	stack := []frame{{node: root}}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if f.exitScope {
			if len(a.sqlScopes) > 0 {
				a.sqlScopes = a.sqlScopes[:len(a.sqlScopes)-1]
			}
			continue
		}
		n := f.node
		if n == nil {
			continue
		}
		t := a.typ(n)
		switch t {
		case "module", "function_definition", "class_definition":
			scope := make(map[string]uint8)
			if t == "function_definition" {
				if params := cgField(n, a.lang, "parameters"); params != nil {
					a.initScopeParams(params, scope)
				}
			}
			a.sqlScopes = append(a.sqlScopes, scope)
			stack = append(stack, frame{exitScope: true})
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
		case "assignment":
			a.trackSQLAssignment(n)
		case "augmented_assignment":
			a.trackSQLAugAssignment(n)
		case "exec_statement":
			a.col.addNode("CG-EXEC-001", n)
		case "call":
			a.checkCall(n)
		case "attribute":
			if f.parentTyp != "call" && f.parentTyp != "attribute" {
				if f.parentTyp != "parenthesized_expression" || f.grandParent == nil ||
					a.typ(f.grandParent) != "call" || cgField(f.grandParent, a.lang, "function") != f.parent {
					a.checkReference(n)
				}
			}
		case "string":
			if !cgHasChildType(n, a.lang, "interpolation") {
				if f.parentTyp == "module" || f.parentTyp == "block" ||
					a.isValidatorComparisonString(f.parent, f.grandParent, f.greatGrandParent) {
					continue
				}
			}
			a.checkStringPathTraversal(n)
		}
		kids := n.Children()
		for i := len(kids) - 1; i >= 0; i-- {
			if kids[i] != nil && kids[i].IsNamed() {
				stack = append(stack, frame{
					node:             kids[i],
					parent:           n,
					parentTyp:        t,
					grandParent:      f.parent,
					greatGrandParent: f.grandParent,
				})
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

func (a *cgPyAnalyzer) checkReference(n *gotreesitter.Node) {
	target := a.resolveTarget(n)
	spelled := a.spelledName(n)
	check := func(name string) {
		switch name {
		case "os.system", "os.popen", "subprocess.call",
			"subprocess.getoutput", "subprocess.getstatusoutput",
			"asyncio.create_subprocess_shell":
			a.col.addNode("CG-EXEC-001", n)
		case "hashlib.md5", "hashlib.sha1":
			a.col.addNode("CG-CRYPTO-001", n)
		default:
			if cgPyDeserTargets[name] {
				a.col.addNode("CG-DESER-001", n)
			}
		}
	}
	check(target)
	if spelled != target {
		check(spelled)
	}
}

func (a *cgPyAnalyzer) checkCall(call *gotreesitter.Node) {
	fnNode, argsNode := cgFields2(call, a.lang, "function", "arguments")
	if fnNode == nil {
		return
	}
	target := a.resolveTarget(fnNode)
	spelled := a.spelledName(fnNode)
	method := a.callMethodName(fnNode, target)
	pos, kw := a.extractCallArgs(argsNode)

	if cgPyExecTargets[target] || (spelled != "system" && cgPyExecTargets[spelled]) || (method == "system" && target != "platform.system") {
		a.col.addNode("CG-EXEC-001", call)
	}
	if strings.HasPrefix(target, "subprocess.") || strings.HasPrefix(spelled, "subprocess.") {
		if shellVal, ok := kw["shell"]; ok && a.isTruthyShellArg(shellVal) {
			a.col.addNode("CG-EXEC-002", call)
		}
	}
	switch {
	case cgPyDeserTargets[target] || cgPyDeserTargets[spelled]:
		a.col.addNode("CG-DESER-001", call)
	case target == "yaml.load" || target == "yaml.load_all" || spelled == "yaml.load" || spelled == "yaml.load_all":
		loader := kw["Loader"]
		if loader == nil && len(pos) >= 2 {
			loader = pos[1]
		}
		if !a.isSafeYAMLLoader(loader) {
			a.col.addNode("CG-DESER-001", call)
		}
	}
	if (a.isWeakHashCall(target, pos, kw) || (spelled != target && a.isWeakHashCall(spelled, pos, kw))) && !a.isUsedForSecurityFalse(kw) {
		a.col.addNode("CG-CRYPTO-001", call)
	}
	if cgPySQLMethods[method] {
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
		if q != nil && (a.isDynamicSQL(q) || a.isDynSQLVar(q)) {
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
	fnNode = cgUnwrapParens(fnNode, a.lang)
	if fnNode != nil && a.typ(fnNode) == "attribute" {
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
	return a.isSafeYAMLLoaderExpr(n, false, nil)
}

func (a *cgPyAnalyzer) isSafeYAMLLoaderRef(n *gotreesitter.Node, safeBaseOnly map[string]bool) bool {
	n = cgUnwrapParens(n, a.lang)
	if n == nil {
		return false
	}
	if a.typ(n) == "identifier" {
		name := a.ident(n)
		if a.safeYAMLLoaders[name] || (safeBaseOnly != nil && safeBaseOnly[name]) {
			return true
		}
		if a.rebound[name] || a.paramRebound[name] {
			return false
		}
		return cgPySafeYAMLLoaders[a.resolveTarget(n)]
	}
	root := n
	for steps := 0; root != nil && a.typ(root) == "attribute"; steps++ {
		if steps >= cgPyMaxDotted {
			return false
		}
		root = cgField(root, a.lang, "object")
	}
	if root != nil && a.typ(root) == "identifier" {
		name := a.ident(root)
		if a.rebound[name] || a.paramRebound[name] {
			return false
		}
	}
	return cgPySafeYAMLLoaders[a.resolveTarget(n)]
}

func (a *cgPyAnalyzer) isSafeYAMLLoaderExpr(n *gotreesitter.Node, allowNoneDefault bool, safeBaseOnly map[string]bool) bool {
	n = cgUnwrapParens(n, a.lang)
	if n == nil {
		return false
	}
	if a.isSafeYAMLLoaderRef(n, safeBaseOnly) {
		return true
	}
	if a.typ(n) != "call" {
		return false
	}
	fnNode, argsNode := cgFields2(n, a.lang, "function", "arguments")
	fnTarget := a.resolveTarget(fnNode)
	if fnTarget != "getattr" && fnTarget != "builtins.getattr" {
		return false
	}
	pos, kw := a.extractCallArgs(argsNode)
	if len(kw) != 0 || (len(pos) != 2 && len(pos) != 3) {
		return false
	}
	obj := cgUnwrapParens(pos[0], a.lang)
	if obj == nil || a.resolveTarget(obj) != "yaml" {
		return false
	}
	if a.typ(obj) == "identifier" && (a.rebound[a.ident(obj)] || a.paramRebound[a.ident(obj)]) {
		return false
	}
	attrName, ok := a.staticString(pos[1])
	if !ok || !cgPySafeYAMLLoaders["yaml."+attrName] {
		return false
	}
	if len(pos) == 2 {
		return true
	}
	defArg := cgUnwrapParens(pos[2], a.lang)
	if allowNoneDefault && defArg != nil && a.typ(defArg) == "none" {
		return true
	}
	return a.isSafeYAMLLoaderExpr(defArg, allowNoneDefault, safeBaseOnly)
}
