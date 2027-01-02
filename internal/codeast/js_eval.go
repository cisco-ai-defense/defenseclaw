// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// jsScriptArgs is added to the index of Deno.args, which holds the arguments of
// the script alone.
const jsScriptArgs = 1 << 20

// jsRequires are the functions that load the module their argument names.
var jsRequires = map[string]bool{"require": true, "import": true, "import.meta.require": true,
	"node:module._load": true, "process.getBuiltinModule": true}

// ref names the module, global or member that e is, or "".
func (j *jsReader) ref(e *jsExpr) string {
	j.resolve++
	defer func() { j.resolve-- }()
	if e == nil || !j.spend(1) {
		return ""
	}
	e = j.deref(e)
	switch e.n.typ {
	case "import":
		return "import"
	case "meta_property":
		if strings.HasPrefix(e.n.text, "import") {
			return "import.meta"
		}
	case "identifier", "shorthand_property_identifier":
		name := jsName(e.n.text)
		b := j.binding(name, e.s)
		if b == nil {
			return j.global(name)
		}
		if b.busy {
			return ""
		}
		b.busy = true
		defer func() { b.busy = false }()
		if w := b.sole(); w != nil {
			j.maybe = j.maybe || w.cond
			return j.writeRef(w)
		}
		// A name that is eval only some of the time still evaluates code.
		for i := range b.writes {
			if ref := j.writeRef(&b.writes[i]); ref == "eval" || ref == "Function" {
				return ref
			}
		}
	case "member_expression", "subscript_expression":
		object := e.child("object")
		key, ok := j.key(e)
		if !ok || object == nil {
			return ""
		}
		if base := j.ref(object); base != "" {
			return j.member(base, key)
		}
		if key == "constructor" {
			// (()=>{}).constructor and x.constructor.constructor are Function.
			object = j.deref(object)
			if object.n.isFunction() {
				return "Function"
			}
			if object.n.typ == "member_expression" || object.n.typ == "subscript_expression" {
				if inner, ok := j.key(object); ok && inner == "constructor" {
					return "Function"
				}
			}
		}
		return j.spreadRef(j.deref(object), key)
	case "binary_expression":
		if op := e.n.child("operator"); op != nil && (op.text == "||" || op.text == "??") {
			if ref := j.ref(e.child("left")); ref != "" {
				return ref
			}
			return j.ref(e.child("right"))
		}
	case "call_expression", "new_expression":
		return j.callRef(e)
	}
	return ""
}

func (j *jsReader) writeRef(w *jsWrite) string {
	base := w.ref
	if base == "" && w.expr != nil {
		base = j.ref(w.expr)
	}
	for i, key := range w.path {
		if base == "" {
			if i == 0 && w.expr != nil {
				return j.spreadRef(j.deref(w.expr), key)
			}
			return ""
		}
		base = j.member(base, key)
	}
	return base
}

// spreadRef is the ref of key in an object literal that spreads a module.
func (j *jsReader) spreadRef(e *jsExpr, key string) string {
	if e.n.typ != "object" {
		return ""
	}
	for i := len(e.n.kids) - 1; i >= 0; i-- {
		k := e.n.kids[i]
		if k.typ == "spread_element" && len(k.kids) == 1 {
			if base := j.ref(&jsExpr{k.kids[0], e.s}); base != "" {
				return j.member(base, key)
			}
		}
	}
	return ""
}

func (j *jsReader) callRef(e *jsExpr) string {
	callee := e.child("function")
	if callee == nil {
		callee = e.child("constructor")
	}
	ref := j.ref(callee)
	args := j.args(e)
	switch {
	case ref == "":
		return ""
	case jsRequires[ref]:
		if len(args) > 0 {
			if v, ok := j.fold(args[0]); ok {
				return jsModule(v.s)
			}
		}
		return ""
	case ref == "node:module.createRequire":
		return "require"
	case ref == "node:util.promisify" && len(args) > 0:
		return j.ref(args[0])
	case strings.HasSuffix(ref, ".bind") && len(args) <= 1:
		return strings.TrimSuffix(ref, ".bind")
	case strings.HasPrefix(ref, "argv:") && strings.HasSuffix(ref, ".slice"):
		if len(args) == 1 {
			if v, ok := j.fold(args[0]); ok && v.num {
				return j.member(strings.TrimSuffix(ref, ".slice"), jsSliceKey+v.s)
			}
		}
		return ""
	}
	return ref + "()"
}

// member is the ref of base[key].
func (j *jsReader) member(base, key string) string {
	if key == "default" && (strings.HasPrefix(base, "node:") || base == "process" || base == "Bun") {
		return base
	}
	if at, ok := strings.CutPrefix(base, "argv:"); ok {
		from, _ := strconv.Atoi(at)
		if n, ok := strings.CutPrefix(key, jsSliceKey); ok {
			by, _ := strconv.Atoi(n)
			return "argv:" + strconv.Itoa(from+by)
		}
		if by, err := strconv.Atoi(key); err == nil {
			return "arg:" + strconv.Itoa(from+by)
		}
	}
	if base == "globalThis" {
		return j.global(key)
	}
	switch ref := base + "." + key; ref {
	case "process.argv", "Bun.argv":
		return "argv:0"
	case "Deno.args":
		return "argv:" + strconv.Itoa(jsScriptArgs)
	case "process.mainModule", "require.main":
		return "module"
	case "module.require":
		return "require"
	case "module.createRequire":
		return "node:module.createRequire"
	case "module.constructor", "node:module.Module":
		return "node:module"
	case "node:path.posix", "node:path.win32":
		return "node:path"
	case "Bun.env":
		return "process.env"
	case "node:buffer.Buffer":
		return "Buffer"
	default:
		return ref
	}
}

// args are the arguments of a call. A tagged template passes its text, which
// only the callers that know the tag may read.
func (j *jsReader) args(e *jsExpr) []*jsExpr {
	list := e.n.child("arguments")
	if list == nil || list.typ != "arguments" {
		return nil
	}
	out := make([]*jsExpr, len(list.kids))
	for i, k := range list.kids {
		out[i] = &jsExpr{k, e.s}
	}
	return out
}

// visit walks the program. cond: n may not run.
func (j *jsReader) visit(n *jsNode, s *jsScope, cond bool) {
	if n.scope != nil {
		s = n.scope
	}
	always := ""
	switch n.typ {
	case "call_expression", "new_expression":
		j.visitCall(n, s, cond)
		return
	case "subscript_expression":
		j.computedMember(&jsExpr{n, s})
		for _, k := range n.kids {
			j.visit(k, s, cond)
		}
		return
	case "if_statement", "ternary_expression", "while_statement":
		always = "condition"
	case "for_statement":
		always = "initializer"
	case "for_in_statement":
		always = "right"
	case "switch_statement":
		always = "value"
	case "binary_expression":
		if op := n.child("operator"); op == nil || !jsShortCircuit(op.text) {
			for _, k := range n.kids {
				j.visit(k, s, cond)
			}
			return
		}
		always = "left"
	case "do_statement", "try_statement", "class_declaration", "class", "abstract_class_declaration",
		"function_declaration", "generator_function_declaration", "function_expression", "generator_function",
		"arrow_function", "method_definition":
		cond = true
	}
	for _, k := range n.kids {
		j.visit(k, s, cond || always != "" && k.field != always)
	}
}

// jsGuarded are the objects whose computed members are reported.
var jsGuarded = map[string]bool{"globalThis": true, "node:fs": true, "node:fs.promises": true, "node:child_process": true,
	"node:http": true, "node:https": true, "node:net": true, "node:vm": true}

func (j *jsReader) computedMember(e *jsExpr) {
	if object := e.child("object"); object != nil && jsGuarded[j.ref(object)] {
		if _, ok := j.key(e); !ok {
			j.out.addDynamic(effects.DynamicComputedCall, "computed_member", e.n.line)
		}
	}
}

func (j *jsReader) visitCall(n *jsNode, s *jsScope, cond bool) {
	e := &jsExpr{n, s}
	callee := e.child("function")
	if callee == nil {
		callee = e.child("constructor")
	}
	if callee == nil {
		return
	}
	ref := j.ref(callee)
	args := j.args(e)
	if ref == "Bun.write" && len(args) > 0 && j.bunFile(args[0]) != nil {
		args[0].n.handled = true
	}
	if m := callee.n; (m.typ == "member_expression" || m.typ == "subscript_expression") && strings.HasPrefix(ref, "Bun.file().") {
		switch strings.TrimPrefix(ref, "Bun.file().") {
		case "delete", "unlink", "writer", "write":
			m.child("object").handled = true
		}
	}
	// The arguments are evaluated before the call, a callback runs after it.
	j.visit(callee.n, s, cond)
	var later []*jsNode
	if list := n.child("arguments"); list != nil {
		for _, k := range list.kids {
			if k.isFunction() {
				later = append(later, k)
			} else {
				j.visit(k, s, cond)
			}
		}
	}
	if ref != "" {
		c := &jsCall{jsReader: j, e: e, line: n.line, cond: cond}
		ref, args = c.direct(ref, args)
		c.sink(ref, args)
	}
	for _, a := range args {
		if a.n.typ != "unknown" && j.ref(a) == "eval" { // codes.forEach(eval)
			j.out.addDynamic(effects.DynamicEval, "eval", n.line)
		}
	}
	for _, k := range later {
		j.visit(k, s, cond)
	}
}

// bunFile is the path argument when e is Bun.file(path).
func (j *jsReader) bunFile(e *jsExpr) *jsExpr {
	if e = j.deref(e); e.n.typ == "call_expression" && j.ref(e.child("function")) == "Bun.file" {
		if args := j.args(e); len(args) > 0 {
			return args[0]
		}
	}
	return nil
}

// jsCall is one call while its operations are read.
type jsCall struct {
	*jsReader
	e    *jsExpr
	line int
	cond bool
}

// direct rewrites f.call(t, a), f.apply(t, [a]), Reflect.apply(f, t, [a]) and
// f.bind(t, a) as f(a).
func (c *jsCall) direct(ref string, args []*jsExpr) (string, []*jsExpr) {
	rest := func(n int) []*jsExpr {
		if len(args) < n {
			return nil
		}
		return args[n:]
	}
	list := func(n int) []*jsExpr {
		if len(args) <= n {
			return nil
		}
		if items, ok := c.items(args[n]); ok {
			return items
		}
		return []*jsExpr{{&jsNode{typ: "unknown"}, c.e.s}}
	}
	for range 4 {
		if ref == "Reflect.apply" && len(args) > 0 {
			ref, args = c.ref(args[0]), list(2)
		} else if f, ok := strings.CutSuffix(ref, ".call"); ok {
			ref, args = f, rest(1)
		} else if f, ok := strings.CutSuffix(ref, ".apply"); ok {
			ref, args = f, list(1)
		} else if f, ok := strings.CutSuffix(ref, ".bind"); ok && len(args) > 1 {
			ref, args = f, rest(1)
		} else {
			break
		}
	}
	return ref, args
}

func (c *jsCall) emit(op effects.CodeOp) {
	op.Line, op.Cond = c.line, c.cond || c.maybe
	c.out.addOp(op)
}

func (c *jsCall) sink(ref string, args []*jsExpr) {
	c.maybe = false
	arg := func(i int) *jsExpr {
		if i < len(args) {
			return args[i]
		}
		return nil
	}
	if jsRequires[ref] {
		if len(args) > 0 {
			if _, ok := c.fold(args[0]); !ok {
				c.out.addDynamic(effects.DynamicComputedCall, "dynamic_import", c.line)
			}
		}
		return
	}
	module, name, _ := strings.Cut(ref, ".")
	switch module {
	case "eval":
		if name == "" && len(args) > 0 {
			c.evaluate(args[0], "eval", c.e.s)
		}
	case "Function":
		if name == "" {
			c.newFunction(args)
		}
	case "setTimeout", "setInterval":
		if name == "" && len(args) > 0 && c.stringy(args[0]) {
			c.out.addDynamic(effects.DynamicEval, "timer_string", c.line)
		}
	case "fetch":
		if name == "" && len(args) > 0 {
			c.fetch(args[0])
		}
	case "process":
		if name == "chdir" {
			c.chdir(arg(0))
		}
	case "node:fs":
		c.fs(strings.TrimPrefix(name, "promises."), args)
	case "node:child_process":
		c.childProcess(name, args)
	case "node:http", "node:https":
		if name == "get" || name == "request" {
			c.httpRequest(strings.TrimPrefix(module, "node:"), args)
		}
	case "node:net", "node:tls":
		switch name {
		case "connect", "createConnection", "Socket().connect":
			c.connect(args)
		}
	case "node:vm":
		switch name {
		case "runInThisContext", "runInNewContext", "runInContext", "compileFunction", "Script":
			c.out.addDynamic(effects.DynamicEval, "vm_run", c.line)
			if len(args) > 0 {
				c.evaluate(args[0], "vm_run", c.root)
			}
		}
	case "Bun":
		c.bun(name, args)
	case "Deno":
		c.deno(name, args)
	}
}

// evaluate reports code that is not fixed, and reads code that is.
func (c *jsCall) evaluate(code *jsExpr, primitive string, s *jsScope) {
	v, ok := c.fold(code)
	if ok && v.num {
		return
	}
	if ok && v.decoded {
		c.out.addDynamic(effects.DynamicEval, primitive, c.line)
		if left := time.Until(c.deadline).Microseconds(); left > 0 {
			mergeDecodedEvalCollector(c.lang, c.src, v.s, c.cond || c.maybe, c.decodeDepth, uint64(left), &c.out)
		}
		return
	}
	if !ok || !c.literalCode(v.s, nil, s) {
		c.out.addDynamic(effects.DynamicEval, primitive, c.line)
	}
}

func (c *jsCall) newFunction(args []*jsExpr) {
	if list := c.e.n.child("arguments"); list != nil && list.typ == "template_string" {
		args = []*jsExpr{{list, c.e.s}} // Function`code`
	}
	if len(args) == 0 {
		return
	}
	var texts []string
	decoded := false
	for _, a := range args {
		v, ok := c.fold(a)
		if !ok {
			c.out.addDynamic(effects.DynamicEval, "new_function", c.line)
			return
		}
		decoded = decoded || v.decoded
		texts = append(texts, v.s)
	}
	last := len(texts) - 1
	if decoded {
		c.out.addDynamic(effects.DynamicEval, "new_function", c.line)
		if left := time.Until(c.deadline).Microseconds(); left > 0 {
			mergeDecodedEvalCollector(c.lang, c.src, texts[last], c.cond || c.maybe, c.decodeDepth, uint64(left), &c.out)
		}
		return
	}
	if !c.literalCode(texts[last], texts[:last], c.root) {
		c.out.addDynamic(effects.DynamicEval, "new_function", c.line)
	}
}

// literalCode reads code that stands in the program as a string. It is false
// when the code cannot be shown.
func (c *jsCall) literalCode(code string, params []string, s *jsScope) bool {
	j := c.jsReader
	if j.nesting+1 >= MaxDepth || j.nested+len(code) > MaxBodyBytes {
		return false
	}
	j.nested += len(code)
	root, stop := jsParse(j.lang, code, j.deadline, c.line)
	if stop != StopNone {
		return false
	}
	inner := &jsScope{parent: s, fn: true, depth: s.depth}
	for _, list := range params {
		for _, p := range strings.Split(list, ",") {
			inner.bind(strings.TrimSpace(p)).writes = []jsWrite{{}}
		}
	}
	j.nesting++
	j.program(root, inner, c.cond || c.maybe)
	j.nesting--
	return true
}
