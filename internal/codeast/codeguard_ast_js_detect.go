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
		case "new_expression":
			if a.isFunctionCtor(cgField(n, a.lang, "constructor")) {
				a.col.addNode("CG-EXEC-001", n)
			}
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
			if !isStatic || !a.isStaticModuleSpecifier(f.parentTyp, f.grandParent, f.field) {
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
	case "import":
		if len(args) > 0 {
			if s, ok := a.staticString(args[0]); ok && cgJSCanonicalModule(s) == "child_process" {
				a.col.addNode("CG-EXEC-001", call)
			}
		}
	case "identifier":
		name := nodeText(fn, a.src)
		target := a.aliases[name]
		if name == "eval" || name == "Function" || name == "exec" || name == "system" ||
			strings.HasPrefix(target, "child_process.exec") ||
			((target == "child_process.spawn" || target == "child_process.spawnSync") && a.hasShellTrueOption(args)) {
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
		case "eval", "Function":
			if a.isGlobalObject(obj) {
				a.col.addNode("CG-EXEC-001", call)
			}
		case "exec":
			if !a.isProvenRegExpReceiver(obj) {
				a.col.addNode("CG-EXEC-001", call)
			}
		case "execSync", "execFile", "execFileSync":
			if a.isModuleExpr(obj, "child_process") {
				a.col.addNode("CG-EXEC-001", call)
			}
		case "spawn", "spawnSync":
			if a.isModuleExpr(obj, "child_process") && a.hasShellTrueOption(args) {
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
		if key, ok := a.staticString(idx); ok {
			switch {
			case key == "exec",
				cgJSChildProcessExecMembers[key] && a.isModuleExpr(obj, "child_process"),
				(key == "eval" || key == "Function") && a.isGlobalObject(obj),
				(key == "spawn" || key == "spawnSync") && a.isModuleExpr(obj, "child_process") && a.hasShellTrueOption(args):
				a.col.addNode("CG-EXEC-001", call)
			}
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

func (a *cgJSAnalyzer) hasShellTrueOption(args []*gotreesitter.Node) bool {
	for i := 1; i < len(args) && i <= 2; i++ {
		opt := cgUnwrapParens(args[i], a.lang)
		if opt == nil || a.typ(opt) != "object" {
			continue
		}
		for _, c := range opt.Children() {
			if c == nil || a.typ(c) != "pair" {
				continue
			}
			k, v := cgFields2(c, a.lang, "key", "value")
			if k == nil || v == nil {
				continue
			}
			keyName := ""
			switch a.typ(k) {
			case "property_identifier", "identifier":
				keyName = nodeText(k, a.src)
			case "string", "template_string":
				if s, ok := a.staticString(k); ok {
					keyName = s
				}
			}
			if keyName != "shell" {
				continue
			}
			v = cgUnwrapParens(v, a.lang)
			if v == nil {
				continue
			}
			if a.typ(v) == "true" {
				return true
			}
			if s, ok := a.staticString(v); ok && s != "" {
				return true
			}
		}
	}
	return false
}
