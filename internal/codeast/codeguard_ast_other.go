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

var cgRubyASTBackedRules = map[string]bool{
	"CG-EXEC-001":   true,
	"CG-DESER-001":  true,
	"CG-SQL-001":    true,
	"CG-CRYPTO-001": true,
	"CG-PATH-001":   true,
}

var cgPerlASTBackedRules = map[string]bool{
	"CG-EXEC-001":   true,
	"CG-SQL-001":    true,
	"CG-CRYPTO-001": true,
	"CG-PATH-001":   true,
}

var cgRubyExecMethods = map[string]bool{
	"system":        true,
	"exec":          true,
	"eval":          true,
	"instance_eval": true,
	"class_eval":    true,
	"module_eval":   true,
}

var cgRubySQLMethods = map[string]bool{
	"execute":     true,
	"exec_query":  true,
	"query":       true,
	"find_by_sql": true,
}

var cgRubyWeakCryptoConsts = map[string]bool{
	"Digest::MD5":           true,
	"Digest::SHA1":          true,
	"OpenSSL::Digest::MD5":  true,
	"OpenSSL::Digest::SHA1": true,
}

var cgPerlSQLMethods = map[string]bool{
	"do":                 true,
	"prepare":            true,
	"selectall_arrayref": true,
	"selectrow_array":    true,
	"selectrow_hashref":  true,
	"execute":            true,
	"query":              true,
}

// --- Ruby analyzer ---

type cgRubyAnalyzer struct {
	src  []byte
	lang *gotreesitter.Language
	col  *cgCollector
}

func analyzeCodeGuardRuby(content string) CodeGuardASTResult {
	src := []byte(content)
	if stop := codeGuardPreflight(src); stop != StopNone {
		return CodeGuardASTResult{}
	}
	if strings.Trim(content, asciiSpace) == "" {
		return CodeGuardASTResult{
			Handled:        true,
			ASTBackedRules: cgCloneRuleSet(cgRubyASTBackedRules),
		}
	}
	tree, glang, stop := parseForCodeGuard(LangRuby, src)
	if stop != StopNone || tree == nil {
		return CodeGuardASTResult{}
	}
	defer tree.Release()

	a := &cgRubyAnalyzer{
		src:  src,
		lang: glang,
		col:  newCGCollector(content),
	}
	a.walk(tree.RootNode())
	return CodeGuardASTResult{
		Handled:        true,
		ASTBackedRules: cgCloneRuleSet(cgRubyASTBackedRules),
		Findings:       a.col.findings,
	}
}

func (a *cgRubyAnalyzer) typ(n *gotreesitter.Node) string { return nodeType(n, a.lang) }

func (a *cgRubyAnalyzer) walk(root *gotreesitter.Node) {
	type frame struct {
		node        *gotreesitter.Node
		parent      *gotreesitter.Node
		parentTyp   string
		grandParent *gotreesitter.Node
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
		case "comment", "uninterpreted":
			continue
		case "subshell":
			a.col.addNode("CG-EXEC-001", n)
		case "scope_resolution":
			norm := strings.TrimPrefix(strings.ReplaceAll(nodeText(n, a.src), " ", ""), "::")
			if cgRubyWeakCryptoConsts[norm] {
				a.col.addNode("CG-CRYPTO-001", n)
			}
		case "call":
			a.checkCall(n)
		case "string":
			isStatic := !a.stringHasInterpolation(n)
			if !isStatic || !a.isStaticRequireArg(f.parentTyp, f.grandParent) {
				a.checkStringPathTraversal(n)
			}
		}
		kids := n.Children()
		for i := len(kids) - 1; i >= 0; i-- {
			c := kids[i]
			if c != nil && c.IsNamed() {
				stack = append(stack, frame{
					node:        c,
					parent:      n,
					parentTyp:   t,
					grandParent: f.parent,
				})
			}
		}
	}
}

func (a *cgRubyAnalyzer) callParts(call *gotreesitter.Node) (recv, method *gotreesitter.Node, args []*gotreesitter.Node) {
	var argList *gotreesitter.Node
	for i, c := range call.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch call.FieldNameForChild(i, a.lang) {
		case "receiver":
			recv = c
		case "method":
			method = c
		case "arguments":
			argList = c
		}
	}
	if argList != nil {
		for _, c := range argList.Children() {
			if c != nil && c.IsNamed() && a.typ(c) != "comment" {
				args = append(args, c)
			}
		}
	}
	return recv, method, args
}

func (a *cgRubyAnalyzer) checkCall(call *gotreesitter.Node) {
	recv, methodNode, args := a.callParts(call)
	if methodNode == nil {
		return
	}
	method := nodeText(methodNode, a.src)
	recvNorm := ""
	if recv != nil {
		recvNorm = strings.TrimPrefix(strings.ReplaceAll(nodeText(recv, a.src), " ", ""), "::")
	}

	// CG-EXEC-001
	switch {
	case method == "class_eval" || method == "module_eval" || method == "instance_eval":
		if len(args) > 0 && a.typ(args[0]) != "block_argument" {
			a.col.addNode("CG-EXEC-001", call)
		}
	case cgRubyExecMethods[method] || recvNorm == "Open3" || (recvNorm == "Process" && method == "spawn"):
		a.col.addNode("CG-EXEC-001", call)
	}

	// CG-DESER-001: Marshal.load / Marshal.restore / YAML.unsafe_load
	if (recvNorm == "Marshal" && (method == "load" || method == "restore")) ||
		(recvNorm == "YAML" && method == "unsafe_load") {
		a.col.addNode("CG-DESER-001", call)
	}

	// CG-SQL-001
	if cgRubySQLMethods[method] && len(args) > 0 && a.isDynamicSQL(args[0]) {
		a.col.addNode("CG-SQL-001", call)
	}

	// CG-CRYPTO-001: OpenSSL::Digest.new("MD5"|"SHA1") / Digest.new(...)
	if method == "new" && (recvNorm == "OpenSSL::Digest" || recvNorm == "Digest") && len(args) > 0 {
		if s, ok := a.staticString(args[0]); ok {
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "md5", "sha1", "sha-1":
				a.col.addNode("CG-CRYPTO-001", call)
			}
		}
	}

	// CG-PATH-001: File.join / File.expand_path / Pathname.new with ".."
	if (recvNorm == "File" && (method == "join" || method == "expand_path" || method == "absolute_path")) ||
		(recvNorm == "Pathname" && method == "new") {
		for _, arg := range args {
			if s, ok := a.staticString(arg); ok && cgIsPathDotDotArg(s) {
				a.col.addNode("CG-PATH-001", call)
				break
			}
		}
	}
}

func (a *cgRubyAnalyzer) isStaticRequireArg(parentTyp string, grandParent *gotreesitter.Node) bool {
	if parentTyp != "argument_list" || grandParent == nil || a.typ(grandParent) != "call" {
		return false
	}
	recv, methodNode, _ := a.callParts(grandParent)
	if recv != nil || methodNode == nil {
		return false
	}
	m := nodeText(methodNode, a.src)
	return m == "require" || m == "require_relative"
}

func (a *cgRubyAnalyzer) stringHasInterpolation(n *gotreesitter.Node) bool {
	for _, c := range n.Children() {
		if c != nil && a.typ(c) == "interpolation" {
			return true
		}
	}
	return false
}

func (a *cgRubyAnalyzer) staticString(n *gotreesitter.Node) (string, bool) {
	if n == nil || a.typ(n) != "string" || a.stringHasInterpolation(n) {
		return "", false
	}
	raw := nodeText(n, a.src)
	if len(raw) < 2 {
		return "", false
	}
	if raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		return cgUnescapeSingleQuoted(raw[1 : len(raw)-1]), true
	}
	if raw[0] == '"' && raw[len(raw)-1] == '"' {
		return cgUnescapeBody(raw[1:len(raw)-1], true), true
	}
	var b strings.Builder
	for _, c := range n.Children() {
		if c != nil && a.typ(c) == "string_content" {
			b.WriteString(cgUnescapeBody(nodeText(c, a.src), true))
		}
	}
	return b.String(), true
}

func (a *cgRubyAnalyzer) checkStringPathTraversal(n *gotreesitter.Node) {
	raw := nodeText(n, a.src)
	singleQuoted := len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\''
	for _, c := range n.Children() {
		if c == nil || a.typ(c) != "string_content" {
			continue
		}
		seg := nodeText(c, a.src)
		var decoded string
		if singleQuoted {
			decoded = cgUnescapeSingleQuoted(seg)
		} else {
			decoded = cgUnescapeBody(seg, true)
		}
		if cgHasPathTraversal(decoded) {
			a.col.addNode("CG-PATH-001", n)
			return
		}
	}
}

func (a *cgRubyAnalyzer) isDynamicSQL(n *gotreesitter.Node) bool {
	if n == nil {
		return false
	}
	switch a.typ(n) {
	case "string":
		return cgHasChildType(n, a.lang, "interpolation")
	case "binary":
		return cgConcatHasDynamicString(n, a.lang, a.src, "binary", "+", nil,
			func(x *gotreesitter.Node) bool { _, ok := a.staticString(x); return ok })
	}
	return false
}

// --- Perl analyzer ---

type cgPerlAnalyzer struct {
	src          []byte
	lang         *gotreesitter.Language
	col          *cgCollector
	hasDigestMD5 bool
	hasDigestSHA bool
}

func analyzeCodeGuardPerl(content string) CodeGuardASTResult {
	src := []byte(content)
	if stop := codeGuardPreflight(src); stop != StopNone {
		return CodeGuardASTResult{}
	}
	if strings.Trim(content, asciiSpace) == "" {
		return CodeGuardASTResult{
			Handled:        true,
			ASTBackedRules: cgCloneRuleSet(cgPerlASTBackedRules),
		}
	}
	tree, glang, stop := parseForCodeGuard(LangPerl, src)
	if stop != StopNone || tree == nil {
		return CodeGuardASTResult{}
	}
	defer tree.Release()

	a := &cgPerlAnalyzer{
		src:  src,
		lang: glang,
		col:  newCGCollector(content),
	}
	root := tree.RootNode()
	a.collectUses(root)
	a.walk(root)
	return CodeGuardASTResult{
		Handled:        true,
		ASTBackedRules: cgCloneRuleSet(cgPerlASTBackedRules),
		Findings:       a.col.findings,
	}
}

func (a *cgPerlAnalyzer) typ(n *gotreesitter.Node) string { return nodeType(n, a.lang) }

func (a *cgPerlAnalyzer) collectUses(root *gotreesitter.Node) {
	stack := []*gotreesitter.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == nil {
			continue
		}
		switch a.typ(n) {
		case "comment", "pod":
			continue
		case "use_statement":
			mod := ""
			if m := cgField(n, a.lang, "module"); m != nil {
				mod = strings.TrimPrefix(strings.TrimSpace(nodeText(m, a.src)), "::")
			} else {
				for _, c := range n.Children() {
					if c != nil && a.typ(c) == "package" {
						mod = strings.TrimPrefix(strings.TrimSpace(nodeText(c, a.src)), "::")
						break
					}
				}
			}
			switch mod {
			case "Digest::MD5":
				a.hasDigestMD5 = true
			case "Digest::SHA", "Digest::SHA1":
				a.hasDigestSHA = true
			}
			continue
		}
		for _, c := range n.Children() {
			if c != nil && c.IsNamed() {
				stack = append(stack, c)
			}
		}
	}
}

func (a *cgPerlAnalyzer) walk(root *gotreesitter.Node) {
	type frame struct {
		node         *gotreesitter.Node
		inUseRequire bool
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
		inImport := f.inUseRequire
		switch t {
		case "comment", "pod":
			continue
		case "use_statement", "require_expression":
			inImport = true
		case "command_string":
			a.col.addNode("CG-EXEC-001", n)
		case "eval_expression":
			if !a.isBlockEval(n) {
				a.col.addNode("CG-EXEC-001", n)
			}
		case "function_call_expression", "ambiguous_function_call_expression", "func1op_call_expression":
			fnName := a.checkFunctionCall(n)
			if fnName == "require" {
				inImport = true
			}
		case "method_call_expression":
			a.checkMethodCall(n)
		case "string_literal":
			if !inImport {
				if s, ok := a.staticString(n); ok && cgHasPathTraversal(s) {
					a.col.addNode("CG-PATH-001", n)
				}
			}
		case "interpolated_string_literal":
			isStatic := !a.hasVariableInterpolation(n)
			if !isStatic || !inImport {
				a.checkInterpolatedPathTraversal(n)
			}
		}
		kids := n.Children()
		for i := len(kids) - 1; i >= 0; i-- {
			c := kids[i]
			if c != nil && c.IsNamed() {
				stack = append(stack, frame{node: c, inUseRequire: inImport})
			}
		}
	}
}

func (a *cgPerlAnalyzer) isBlockEval(n *gotreesitter.Node) bool {
	for _, c := range n.Children() {
		if c != nil && a.typ(c) == "block" {
			return true
		}
	}
	return false
}

func (a *cgPerlAnalyzer) checkFunctionCall(n *gotreesitter.Node) string {
	var fnNode *gotreesitter.Node
	for i, c := range n.Children() {
		if c == nil {
			continue
		}
		if n.FieldNameForChild(i, a.lang) == "function" || (fnNode == nil && a.typ(c) == "function") {
			fnNode = c
			break
		}
	}
	if fnNode == nil {
		return ""
	}
	fn := strings.TrimPrefix(strings.TrimPrefix(nodeText(fnNode, a.src), "::"), "CORE::")
	switch fn {
	case "system", "exec", "eval", "evalbytes", "readpipe":
		a.col.addNode("CG-EXEC-001", n)
	case "Digest::MD5::md5_hex", "Digest::MD5::md5", "Digest::MD5::md5_base64",
		"Digest::SHA::sha1_hex", "Digest::SHA::sha1", "Digest::SHA::sha1_base64",
		"Digest::SHA1::sha1_hex", "Digest::SHA1::sha1", "Digest::SHA1::sha1_base64":
		a.col.addNode("CG-CRYPTO-001", n)
	case "md5_hex", "md5", "md5_base64":
		if a.hasDigestMD5 {
			a.col.addNode("CG-CRYPTO-001", n)
		}
	case "sha1_hex", "sha1", "sha1_base64":
		if a.hasDigestSHA {
			a.col.addNode("CG-CRYPTO-001", n)
		}
	}
	return fn
}

func (a *cgPerlAnalyzer) checkMethodCall(n *gotreesitter.Node) {
	var invocantNode, methodNode *gotreesitter.Node
	var argContainers []*gotreesitter.Node
	for i, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, a.lang) {
		case "invocant":
			invocantNode = c
		case "method":
			methodNode = c
		case "arguments":
			argContainers = append(argContainers, c)
		}
	}
	if methodNode == nil {
		return
	}
	method := nodeText(methodNode, a.src)
	args := a.flattenArgs(argContainers)

	if invocantNode != nil {
		inv := strings.TrimPrefix(strings.TrimSpace(nodeText(invocantNode, a.src)), "::")
		switch {
		case method == "new" && (inv == "Digest::MD5" || inv == "Digest::SHA1"):
			a.col.addNode("CG-CRYPTO-001", n)
		case method == "new" && inv == "Digest::SHA" && len(args) > 0:
			argTxt := strings.TrimSpace(nodeText(args[0], a.src))
			if s, ok := a.staticString(args[0]); ok {
				argTxt = strings.TrimSpace(s)
			}
			if argTxt == "1" || cgIsWeakHashName(argTxt) {
				a.col.addNode("CG-CRYPTO-001", n)
			}
		case method == "new" && inv == "Digest" && len(args) > 0:
			if s, ok := a.staticString(args[0]); ok && cgIsWeakHashName(s) {
				a.col.addNode("CG-CRYPTO-001", n)
			}
		case inv == "Digest::MD5" && (method == "md5_hex" || method == "md5" || method == "md5_base64"):
			a.col.addNode("CG-CRYPTO-001", n)
		case (inv == "Digest::SHA" || inv == "Digest::SHA1") && (method == "sha1_hex" || method == "sha1" || method == "sha1_base64"):
			a.col.addNode("CG-CRYPTO-001", n)
		}
	}

	if cgPerlSQLMethods[method] && len(args) > 0 && a.isDynamicSQL(args[0]) {
		a.col.addNode("CG-SQL-001", n)
	}
	if method == "catfile" || method == "catdir" {
		for _, arg := range args {
			if s, ok := a.staticString(arg); ok && cgIsPathDotDotArg(s) {
				a.col.addNode("CG-PATH-001", n)
				break
			}
		}
	}
}

func (a *cgPerlAnalyzer) flattenArgs(nodes []*gotreesitter.Node) []*gotreesitter.Node {
	var out []*gotreesitter.Node
	stack := make([]*gotreesitter.Node, 0, len(nodes))
	for i := len(nodes) - 1; i >= 0; i-- {
		stack = append(stack, nodes[i])
	}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == nil || !n.IsNamed() {
			continue
		}
		t := a.typ(n)
		if t == "list_expression" || t == "parenthesized_expression" {
			kids := n.Children()
			for i := len(kids) - 1; i >= 0; i-- {
				if kids[i] != nil && kids[i].IsNamed() {
					stack = append(stack, kids[i])
				}
			}
			continue
		}
		out = append(out, n)
	}
	return out
}

func (a *cgPerlAnalyzer) hasVariableInterpolation(root *gotreesitter.Node) bool {
	stack := []*gotreesitter.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == nil {
			continue
		}
		switch a.typ(n) {
		case "scalar", "array", "hash_element_expression", "array_element_expression":
			return true
		}
		for _, c := range n.Children() {
			if c != nil && c.IsNamed() {
				stack = append(stack, c)
			}
		}
	}
	return false
}

func (a *cgPerlAnalyzer) isDynamicSQL(n *gotreesitter.Node) bool {
	if n == nil {
		return false
	}
	switch a.typ(n) {
	case "interpolated_string_literal":
		return a.hasVariableInterpolation(n)
	case "binary_expression":
		return cgConcatHasDynamicString(n, a.lang, a.src, "binary_expression", ".", nil,
			func(x *gotreesitter.Node) bool { _, ok := a.staticString(x); return ok })
	}
	return false
}

func (a *cgPerlAnalyzer) staticString(n *gotreesitter.Node) (string, bool) {
	if n == nil {
		return "", false
	}
	switch a.typ(n) {
	case "string_literal":
		var b strings.Builder
		found := false
		for _, c := range n.Children() {
			if c != nil && a.typ(c) == "string_content" {
				found = true
				b.WriteString(cgUnescapeSingleQuoted(nodeText(c, a.src)))
			}
		}
		if found {
			return b.String(), true
		}
		raw := nodeText(n, a.src)
		if len(raw) >= 2 {
			return cgUnescapeSingleQuoted(raw[1 : len(raw)-1]), true
		}
	case "interpolated_string_literal":
		if a.hasVariableInterpolation(n) {
			return "", false
		}
		var b strings.Builder
		found := false
		for _, c := range n.Children() {
			if c != nil && a.typ(c) == "string_content" {
				found = true
				b.WriteString(cgUnescapeBody(nodeText(c, a.src), true))
			}
		}
		if found {
			return b.String(), true
		}
		raw := nodeText(n, a.src)
		if len(raw) >= 2 {
			return cgUnescapeBody(raw[1:len(raw)-1], true), true
		}
	}
	return "", false
}

func (a *cgPerlAnalyzer) checkInterpolatedPathTraversal(n *gotreesitter.Node) {
	for _, c := range n.Children() {
		if c == nil || a.typ(c) != "string_content" {
			continue
		}
		// Extract literal spans inside string_content excluding variable subtrees.
		var vars []*gotreesitter.Node
		for _, sub := range c.Children() {
			if sub == nil || !sub.IsNamed() {
				continue
			}
			switch a.typ(sub) {
			case "scalar", "array", "hash_element_expression", "array_element_expression":
				vars = append(vars, sub)
			}
		}
		start := int(c.StartByte())
		end := int(c.EndByte())
		if start < 0 || end < start || end > len(a.src) {
			continue
		}
		cur := start
		for _, v := range vars {
			vs := int(v.StartByte())
			ve := int(v.EndByte())
			if vs > cur && vs <= end {
				if cgHasPathTraversal(cgUnescapeBody(string(a.src[cur:vs]), true)) {
					a.col.addNode("CG-PATH-001", n)
					return
				}
			}
			if ve > cur {
				cur = ve
			}
		}
		if cur < end {
			if cgHasPathTraversal(cgUnescapeBody(string(a.src[cur:end]), true)) {
				a.col.addNode("CG-PATH-001", n)
				return
			}
		}
	}
}

func cgUnescapeSingleQuoted(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\\' || s[i+1] == '\'') {
			b.WriteByte(s[i+1])
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
