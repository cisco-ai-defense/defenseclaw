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

func (a *cgPyAnalyzer) initScopeParams(params *gotreesitter.Node, scope map[string]uint8) {
	stack := []*gotreesitter.Node{params}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == nil {
			continue
		}
		switch a.typ(n) {
		case "identifier":
			scope[a.ident(n)] = 0
		case "default_parameter", "typed_parameter", "typed_default_parameter":
			if name := cgField(n, a.lang, "name"); name != nil {
				stack = append(stack, name)
			}
		case "parameters", "list_splat_pattern", "dictionary_splat_pattern", "tuple_pattern", "list_pattern":
			for _, c := range n.Children() {
				if c != nil && c.IsNamed() {
					stack = append(stack, c)
				}
			}
		}
	}
}

func (a *cgPyAnalyzer) trackSQLAssignment(n *gotreesitter.Node) {
	if len(a.sqlScopes) == 0 {
		return
	}
	left, right := cgFields2(n, a.lang, "left", "right")
	if left == nil || a.typ(left) != "identifier" || right == nil {
		return
	}
	name := a.ident(left)
	cur := a.sqlScopes[len(a.sqlScopes)-1]
	switch {
	case a.isDynamicSQL(right) && a.exprHasSQLKeyword(right):
		cur[name] = 2
	case func() bool { s, ok := a.staticString(right); return ok && cgPyHasSQLKeyword(s) }():
		cur[name] = 1
	default:
		cur[name] = 0
	}
}

func (a *cgPyAnalyzer) trackSQLAugAssignment(n *gotreesitter.Node) {
	if len(a.sqlScopes) == 0 {
		return
	}
	left, right, op := cgBinaryParts(n, a.lang, a.src)
	if left == nil || a.typ(left) != "identifier" || right == nil || op != "+=" {
		return
	}
	name := a.ident(left)
	if a.isDynamicSQL(right) || !a.isStaticStringExpr(right) {
		if a.lookupSQLVar(name) >= 1 || a.exprHasSQLKeyword(right) {
			a.sqlScopes[len(a.sqlScopes)-1][name] = 2
		}
	}
}

func (a *cgPyAnalyzer) lookupSQLVar(name string) uint8 {
	for i := len(a.sqlScopes) - 1; i >= 0; i-- {
		if st, ok := a.sqlScopes[i][name]; ok {
			return st
		}
	}
	return 0
}

func (a *cgPyAnalyzer) isDynSQLVar(n *gotreesitter.Node) bool {
	n = cgUnwrapParens(n, a.lang)
	return n != nil && a.typ(n) == "identifier" && a.lookupSQLVar(a.ident(n)) == 2
}

func (a *cgPyAnalyzer) exprHasSQLKeyword(root *gotreesitter.Node) bool {
	stack := []*gotreesitter.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == nil {
			continue
		}
		if a.typ(n) == "string" {
			_, bodyStart, bodyEnd, interps, ok := a.pyStringSpans(n)
			if !ok {
				continue
			}
			cur := bodyStart
			for _, ip := range interps {
				s := min(int(ip.StartByte()), bodyEnd)
				if cur < s && cgPyHasSQLKeyword(string(a.src[cur:s])) {
					return true
				}
				if ie := int(ip.EndByte()); ie > cur {
					cur = ie
				}
			}
			if cur < bodyEnd && cgPyHasSQLKeyword(string(a.src[cur:bodyEnd])) {
				return true
			}
			continue
		}
		for _, c := range n.Children() {
			if c != nil && c.IsNamed() && a.typ(c) != "interpolation" {
				stack = append(stack, c)
			}
		}
	}
	return false
}

func cgPyHasSQLKeyword(s string) bool {
	isWord := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
	}
	for i := 0; i < len(s); {
		if !isWord(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isWord(s[j]) {
			j++
		}
		w := s[i:j]
		if len(w) >= 4 && len(w) <= 6 {
			switch strings.ToUpper(w) {
			case "SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "WHERE":
				return true
			}
		}
		i = j
	}
	return false
}

func (a *cgPyAnalyzer) isValidatorComparisonString(parent, grandParent, greatGrandParent *gotreesitter.Node) bool {
	if parent == nil {
		return false
	}
	if a.typ(parent) == "parenthesized_expression" {
		parent, grandParent, greatGrandParent = grandParent, greatGrandParent, nil
		if parent == nil {
			return false
		}
	}
	pt := a.typ(parent)
	switch pt {
	case "comparison_operator":
		return a.comparisonOpsAllowed(parent, true)
	case "tuple", "set", "list":
		if grandParent != nil {
			gt := a.typ(grandParent)
			if gt == "comparison_operator" {
				return a.comparisonOpsAllowed(grandParent, false)
			}
			if pt == "tuple" && gt == "argument_list" && a.isStartsOrEndsWithCall(greatGrandParent) {
				return true
			}
		}
	case "argument_list":
		return a.isStartsOrEndsWithCall(grandParent)
	}
	return false
}

func (a *cgPyAnalyzer) comparisonOpsAllowed(cmp *gotreesitter.Node, allowEq bool) bool {
	hasOp := false
	for _, c := range cmp.Children() {
		if c == nil || c.IsNamed() {
			continue
		}
		op := strings.TrimSpace(nodeText(c, a.src))
		switch op {
		case "in", "not in", "not":
			hasOp = true
		case "==", "!=":
			if !allowEq {
				return false
			}
			hasOp = true
		default:
			return false
		}
	}
	return hasOp
}

func (a *cgPyAnalyzer) isStartsOrEndsWithCall(call *gotreesitter.Node) bool {
	if call == nil || a.typ(call) != "call" {
		return false
	}
	fn := cgField(call, a.lang, "function")
	if fn == nil || a.typ(fn) != "attribute" {
		return false
	}
	attr := cgField(fn, a.lang, "attribute")
	if attr == nil {
		return false
	}
	m := a.ident(attr)
	return m == "startswith" || m == "endswith"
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
