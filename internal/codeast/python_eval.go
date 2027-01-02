// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"slices"
	"strconv"
	"strings"

	"github.com/odvcencio/gotreesitter"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// ---- declarations ----

// pyMutators are the methods that change a list or a dict in place.
var pyMutators = map[string]bool{"append": true, "extend": true, "insert": true, "pop": true, "remove": true,
	"clear": true, "reverse": true, "sort": true, "update": true, "setdefault": true, "popitem": true}

// declare finds every scope and every assignment below n before any value is
// read, so that a use knows about the assignments after it.
func (p *pyProgram) declare(n *gotreesitter.Node, scope *pyScope, depth int) effects.CodeStop {
	if depth > pyMaxNesting {
		return effects.CodeStopLimit
	}
	kids := p.kids(n)
	if p.refused(n, kids) {
		return effects.CodeStopSyntax
	}
	inner := scope // the scope of the children
	switch p.typ(n) {
	case "function_definition", "lambda":
		inner = newPyScope(scope, pyFunction)
		p.scopes[n.StartByte()] = inner
		named := false
		for _, c := range kids {
			t := p.typ(c)
			to := scope
			switch {
			case t == "identifier" && !named:
				named = true
				if p.typ(n) == "function_definition" {
					p.bind(c, scope)
				} else {
					to = inner // lambda: the body is one name
				}
			case t == "parameters" || t == "lambda_parameters":
				p.bindParameters(c, inner)
			case t == "block" || p.typ(n) == "lambda":
				to = inner
			}
			if stop := p.declare(c, to, depth+1); stop != effects.CodeStopNone {
				return stop
			}
		}
		return effects.CodeStopNone
	case "class_definition":
		inner = newPyScope(scope, pyClass)
		p.scopes[n.StartByte()] = inner
		for _, c := range kids {
			to := scope
			switch p.typ(c) {
			case "identifier":
				p.bind(c, scope)
			case "block":
				to = inner
			}
			if stop := p.declare(c, to, depth+1); stop != effects.CodeStopNone {
				return stop
			}
		}
		return effects.CodeStopNone
	case "list_comprehension", "set_comprehension", "dictionary_comprehension", "generator_expression":
		inner = newPyScope(scope, pyComprehension)
		p.scopes[n.StartByte()] = inner
	case "assignment", "augmented_assignment", "for_statement", "for_in_clause":
		for _, c := range kids {
			if t := p.typ(c); t != "for" && t != "async" {
				p.bindTarget(c, scope)
				break
			}
		}
	case "named_expression":
		to := scope
		for to.kind == pyComprehension {
			to = to.parent
		}
		if len(kids) > 0 {
			p.bind(kids[0], to)
		}
	case "as_pattern":
		if last := kids[len(kids)-1]; p.typ(last) == "identifier" {
			p.bind(last, scope)
		}
	case "as_pattern_target":
		for _, c := range kids {
			p.bindTarget(c, scope)
		}
	case "case_pattern", "keyword_pattern", "splat_pattern":
		for _, c := range kids {
			if p.typ(c) == "dotted_name" {
				if parts := p.named(c); len(parts) == 1 {
					p.bind(parts[0], scope)
				}
			} else if p.typ(n) == "splat_pattern" {
				p.bind(c, scope)
			}
		}
	case "delete_statement":
		for _, c := range kids {
			p.noteMutation(c, scope)
			for _, e := range p.kids(c) {
				p.noteMutation(e, scope)
			}
		}
	case "global_statement", "nonlocal_statement":
		p.moveOut(p.named(n), scope, p.typ(n) == "global_statement")
	case "import_statement", "import_from_statement":
		p.declareImport(n, kids, scope)
		return effects.CodeStopNone
	case "call":
		if len(kids) > 0 && p.typ(kids[0]) == "attribute" {
			if f := p.named(kids[0]); len(f) == 2 && p.typ(f[0]) == "identifier" && pyMutators[p.ident(f[1])] {
				p.mutated = append(p.mutated, pyMutation{scope, p.ident(f[0])})
			}
		}
	}
	for _, c := range kids {
		if stop := p.declare(c, inner, depth+1); stop != effects.CodeStopNone {
			return stop
		}
	}
	return effects.CodeStopNone
}

// refused reports what the grammar accepts and Python 3 does not, mostly Python
// 2. Such a program does not run at all, so it proves nothing.
func (p *pyProgram) refused(n *gotreesitter.Node, kids []*gotreesitter.Node) bool {
	has := func(types ...string) bool {
		return slices.ContainsFunc(kids, func(c *gotreesitter.Node) bool { return slices.Contains(types, p.typ(c)) })
	}
	switch p.typ(n) {
	case "print_statement", "exec_statement": // print >>f, x and print (x), y are expressions in both
		return len(kids) < 2 || p.typ(kids[1]) != "chevron" && !strings.HasPrefix(nodeText(kids[1], p.text), "(")
	case "block":
		return len(kids) == 0 // the next line is not indented
	case "try_statement":
		return !has("except_clause", "except_group_clause", "finally_clause")
	case "raise_statement":
		return has("expression_list")
	case "comparison_operator":
		return has("<>")
	case "string":
		return len(kids) > 0 && strings.HasPrefix(nodeText(kids[0], p.text), "`")
	}
	return false
}

// noteMutation marks the list or dict changed by x[i] = v or del x[i].
func (p *pyProgram) noteMutation(n *gotreesitter.Node, scope *pyScope) {
	if p.typ(n) != "subscript" {
		return
	}
	if kids := p.kids(n); len(kids) > 0 && p.typ(kids[0]) == "identifier" {
		p.mutated = append(p.mutated, pyMutation{scope, p.ident(kids[0])})
	}
}

// bind counts one assignment to the identifier n.
func (p *pyProgram) bind(n *gotreesitter.Node, scope *pyScope) *pyBinding {
	if p.typ(n) != "identifier" {
		return nil
	}
	name := p.ident(n)
	target := scope
	if scope.global[name] {
		for target.parent != nil {
			target = target.parent
		}
	}
	b := target.binding(name)
	if target != scope {
		b.escaped = true
	}
	b.total++
	p.binds[n.StartByte()] = b
	return b
}

func (p *pyProgram) bindTarget(n *gotreesitter.Node, scope *pyScope) {
	switch p.typ(n) {
	case "identifier":
		p.bind(n, scope)
	case "subscript":
		p.noteMutation(n, scope)
	case "pattern_list", "tuple_pattern", "list_pattern", "list_splat_pattern", "tuple", "list", "list_splat",
		"expression_list", "parenthesized_expression", "tuple_expression":
		for _, c := range p.kids(n) {
			p.bindTarget(c, scope)
		}
	}
}

func (p *pyProgram) bindParameters(n *gotreesitter.Node, scope *pyScope) {
	for _, c := range p.named(n) {
		switch p.typ(c) {
		case "identifier":
			p.fill(c, p.bind(c, scope), pyValue{}, nil)
		case "default_parameter", "typed_default_parameter", "typed_parameter", "list_splat_pattern", "dictionary_splat_pattern":
			if names := p.named(c); len(names) > 0 { // the name comes first
				name := names[0]
				if t := p.typ(name); t == "identifier" {
					p.fill(name, p.bind(name, scope), pyValue{}, nil)
				} else if strings.HasSuffix(t, "_splat_pattern") {
					for _, id := range p.named(name) {
						p.fill(id, p.bind(id, scope), pyValue{}, nil)
					}
				}
			}
		}
	}
}

// moveOut handles global and nonlocal: the scope around can no longer count
// its own assignments, so the name has no value there either.
func (p *pyProgram) moveOut(names []*gotreesitter.Node, scope *pyScope, global bool) {
	for _, n := range names {
		name := p.ident(n)
		if scope.global == nil {
			scope.global = map[string]bool{}
		}
		if global {
			scope.global[name] = true
			continue
		}
		for s := scope; s != nil; s = s.parent {
			if s.kind == pyFunction {
				b := s.binding(name)
				b.conflict = true
				b.escaped = true
			}
		}
	}
}

func (p *pyProgram) declareImport(n *gotreesitter.Node, kids []*gotreesitter.Node, scope *pyScope) {
	from, module := p.typ(n) == "import_from_statement", ""
	for _, c := range kids {
		if !c.IsNamed() {
			continue
		}
		t := p.typ(c)
		if from && module == "" {
			module = p.dotted(c)
			if t == "relative_import" {
				module = "." + module
			}
			continue
		}
		if t == "wildcard_import" {
			scope.stars = append(scope.stars, module)
			continue
		}
		name, local := c, (*gotreesitter.Node)(nil)
		if t == "aliased_import" {
			parts := p.named(c)
			if len(parts) != 2 {
				continue
			}
			name, local = parts[0], parts[1]
		} else if t != "dotted_name" {
			continue
		}
		target := p.dotted(name)
		if local == nil {
			parts := p.named(name)
			if len(parts) == 0 {
				continue
			}
			local = parts[0]
			if !from {
				target = p.ident(local) // import a.b binds a
			}
		}
		if from {
			target = module + "." + target
		}
		if b := p.bind(local, scope); b != nil {
			b.done++
			b.imported = true
			b.merge(pyName(pyCanonical(target)))
		}
	}
}

// fill records the value of one assignment.
func (p *pyProgram) fill(n *gotreesitter.Node, b *pyBinding, v pyValue, block *pyBlock) {
	if b == nil {
		if b = p.binds[n.StartByte()]; b == nil {
			return
		}
	}
	b.done++
	b.merge(v)
	if block != nil && len(b.blocks) < pyMaxBlocks && (len(b.blocks) == 0 || b.blocks[len(b.blocks)-1] != block) {
		b.blocks = append(b.blocks, block)
	}
	switch {
	case block == nil:
		b.cur, b.curBlock = nil, nil
	case b.curBlock == nil || b.curBlock == block:
		b.curBlock = block
		if v.kind == pyUnknown || v.kind == pyNone {
			b.cur = nil
		} else {
			vc := v
			b.cur = &vc
		}
	default:
		b.cur, b.curBlock = nil, nil
	}
}

// lookup is the value of a name at ctx.
func (p *pyProgram) lookup(name string, ctx pyCtx) pyValue {
	var stars []string
	for s := ctx.scope; s != nil; s = s.parent {
		stars = append(append([]string(nil), s.stars...), stars...)
		b := s.names[name]
		if b == nil || s.kind == pyClass && s != ctx.scope {
			continue
		}
		reaches := b.imported || b.reaches(ctx.block)
		if !reaches && (s.kind == pyModule || s.kind == pyClass) && pyEvaluators["builtins."+name] {
			continue // `if 0: exec = None` leaves exec what it was
		}
		if s == ctx.scope && !b.imported && !b.escaped && b.cur != nil && b.curBlock == ctx.block &&
			(!b.mutated || (b.cur.kind != pySeq && b.cur.kind != pyDict)) {
			if b.cur.kind == pyRef {
				return p.constant(b.cur.s)
			}
			return *b.cur
		}
		if b.value == nil || b.conflict || !reaches || b.done < b.total ||
			b.mutated && (b.value.kind == pySeq || b.value.kind == pyDict) {
			return pyValue{}
		}
		if b.value.kind == pyRef {
			return p.constant(b.value.s) // from sys import argv
		}
		return *b.value
	}
	for i := len(stars) - 1; i >= 0; i-- {
		if full := pyCanonical(stars[i] + "." + name); pyKnown[full] || p.constant(full).kind != pyRef {
			return p.constant(full)
		}
	}
	return p.constant(pyCanonical("builtins." + name))
}

// ---- visitor ----

// visit reads n and everything below it once.
func (p *pyProgram) visit(n *gotreesitter.Node, ctx pyCtx) pyValue {
	ctx.depth++
	if ctx.depth > pyMaxNesting {
		p.stop = effects.CodeStopLimit
	}
	if p.stop != effects.CodeStopNone {
		return pyValue{}
	}
	switch p.typ(n) {
	case "identifier":
		return p.lookup(p.ident(n), ctx)
	case "integer":
		if v, err := strconv.ParseInt(nodeText(n, p.text), 0, 64); err == nil {
			return pyValue{kind: pyInt, n: v}
		}
		return pyValue{}
	case "true":
		return pyValue{kind: pyBool, n: 1}
	case "false":
		return pyValue{kind: pyBool}
	case "none":
		return pyValue{kind: pyNone}
	case "string":
		return p.str(n, ctx)
	case "comment", "global_statement", "nonlocal_statement", "future_import_statement":
		return pyValue{}
	case "import_statement", "import_from_statement":
		p.visitImport(n)
		return pyValue{}
	}

	kids := p.kids(n)
	switch p.typ(n) {
	case "concatenated_string":
		parts := make([]pyValue, len(kids))
		for i, c := range kids {
			parts[i] = p.visit(c, ctx)
		}
		return p.concat(parts...)
	case "parenthesized_expression", "await", "type", "interpolation", "format_expression", "expression_statement":
		var v pyValue
		for _, c := range kids {
			if c.IsNamed() {
				v = p.visit(c, ctx)
			}
		}
		return v
	case "tuple", "list", "tuple_expression", "expression_list", "set":
		return p.seq(n, kids, ctx)
	case "dictionary":
		return p.dict(kids, ctx)
	case "attribute":
		if len(kids) < 3 {
			break
		}
		v := p.attr(p.visit(kids[0], ctx), p.ident(kids[len(kids)-1]))
		if v.kind == pyRef && strings.HasPrefix(v.s, "ctypes.") {
			p.dyn(n, effects.DynamicComputedCall, "ctypes")
		}
		return v
	case "subscript":
		return p.subscript(kids, ctx)
	case "call":
		return p.call(n, kids, ctx)
	case "binary_operator":
		return p.binary(kids, ctx)
	case "unary_operator":
		if len(kids) != 2 {
			break
		}
		if v := p.visit(kids[1], ctx); v.kind == pyInt && p.typ(kids[0]) == "-" {
			v.n = -v.n
			return v
		}
		return pyValue{}
	case "not_operator":
		if val, known := p.visit(kids[len(kids)-1], ctx).truth(); known {
			if val {
				return pyValue{kind: pyBool}
			}
			return pyValue{kind: pyBool, n: 1}
		}
		return pyValue{}
	case "boolean_operator":
		if len(kids) == 3 {
			p.visit(kids[0], ctx)
			p.visit(kids[2], ctx.branch())
			return pyValue{}
		}
	case "conditional_expression": // a if c else b: c runs first
		named := p.named(n)
		if len(named) != 3 {
			break
		}
		p.visit(named[1], ctx)
		a, b := p.visit(named[0], ctx.branch()), p.visit(named[2], ctx.branch())
		if a.same(b) {
			return a
		}
		return pyValue{}
	case "named_expression":
		if len(kids) != 3 {
			break
		}
		v := p.visit(kids[2], ctx)
		p.fill(kids[0], nil, v, ctx.block)
		return v
	case "assignment":
		return p.assign(kids, ctx)
	case "augmented_assignment":
		if len(kids) == 3 {
			p.visit(kids[2], ctx)
			p.target(kids[0], pyValue{}, ctx)
		}
		return pyValue{}
	case "function_definition":
		p.function(n, kids, ctx)
		return pyValue{}
	case "lambda":
		inner := ctx.branch()
		inner.scope = p.scopes[n.StartByte()]
		for i, c := range kids {
			if p.typ(c) == "lambda_parameters" {
				p.defaults(c, ctx)
			} else if i == len(kids)-1 && inner.scope != nil {
				p.later = append(p.later, func() { p.visit(c, inner) })
			}
		}
		return pyValue{}
	case "class_definition":
		for _, c := range kids {
			switch p.typ(c) {
			case "identifier":
				p.fill(c, nil, pyValue{}, ctx.block)
			case "argument_list":
				p.visit(c, ctx)
			case "block":
				inner := ctx.branch()
				if inner.scope = p.scopes[n.StartByte()]; inner.scope != nil {
					p.visit(c, inner)
				}
			}
		}
		return pyValue{}
	case "decorated_definition":
		for _, c := range kids {
			if p.typ(c) != "decorator" {
				p.visit(c, ctx)
				continue
			}
			for _, d := range p.named(c) { // @exec calls exec(f)
				if v := p.visit(d, ctx); v.kind == pyRef && pyEvaluators[v.s] {
					p.dyn(c, effects.DynamicEval, strings.TrimPrefix(v.s, "builtins."))
				}
			}
		}
		return pyValue{}
	case "list_comprehension", "set_comprehension", "dictionary_comprehension", "generator_expression":
		p.comprehension(n, kids, ctx)
		return pyValue{}
	case "for_statement":
		p.loop(kids, ctx)
		return pyValue{}
	case "as_pattern": // with a as b, except a as b, case a as b
		var v pyValue
		for _, c := range kids {
			switch p.typ(c) {
			case "as_pattern_target":
				switch v.kind {
				case pySocket, pyClient, pyFile: // __enter__ returns the object itself
				default:
					v = pyValue{}
				}
				for _, t := range p.kids(c) {
					p.target(t, v, ctx)
				}
			case "case_pattern":
				p.visit(c, ctx)
			default:
				if c.IsNamed() && c == kids[len(kids)-1] && len(kids) == 3 {
					p.target(c, pyValue{}, ctx)
				} else if c.IsNamed() {
					v = p.visit(c, ctx)
				}
			}
		}
		return pyValue{}
	case "case_pattern", "keyword_pattern", "splat_pattern":
		for _, c := range kids {
			switch p.typ(c) {
			case "dotted_name":
				if parts := p.named(c); len(parts) == 1 {
					p.target(parts[0], pyValue{}, ctx)
				}
			case "identifier":
				p.target(c, pyValue{}, ctx)
			default:
				p.visit(c, ctx)
			}
		}
		return pyValue{}
	case "delete_statement":
		for _, c := range kids {
			if !c.IsNamed() {
				continue
			}
			switch p.typ(c) {
			case "identifier":
				if b := ctx.scope.names[p.ident(c)]; b != nil {
					b.cur, b.curBlock, b.conflict = nil, nil, true
				}
			case "expression_list":
				for _, e := range p.kids(c) {
					if p.typ(e) == "identifier" {
						if b := ctx.scope.names[p.ident(e)]; b != nil {
							b.cur, b.curBlock, b.conflict = nil, nil, true
						}
					} else if e.IsNamed() {
						p.visit(e, ctx)
					}
				}
			default:
				p.visit(c, ctx)
			}
		}
		return pyValue{}
	case "assert_statement":
		for i, c := range p.named(n) {
			if i == 0 {
				p.visit(c, ctx)
			} else {
				p.visit(c, ctx.branch())
			}
		}
		return pyValue{}
	case "keyword_argument":
		if len(kids) == 3 {
			p.visit(kids[2], ctx)
		}
		return pyValue{}
	}
	// Everything else only holds other nodes. A suite below a compound statement
	// runs on some paths only.
	p.visitAll(kids, ctx)
	return pyValue{}
}

func (p *pyProgram) visitAll(nodes []*gotreesitter.Node, ctx pyCtx) {
	for _, c := range nodes {
		if !c.IsNamed() {
			continue
		}
		switch p.typ(c) {
		case "block", "elif_clause", "else_clause", "except_clause", "except_group_clause", "finally_clause", "case_clause":
			p.visit(c, ctx.branch())
		default:
			p.visit(c, ctx)
		}
	}
}

func (p *pyProgram) visitImport(n *gotreesitter.Node) {
	from := p.typ(n) == "import_from_statement"
	for i, c := range p.named(n) {
		if p.typ(c) == "aliased_import" {
			if parts := p.named(c); len(parts) > 0 {
				c = parts[0]
			}
		}
		if (i == 0 || !from) && p.typ(c) == "dotted_name" {
			if name := p.dotted(c); name == "ctypes" || strings.HasPrefix(name, "ctypes.") {
				p.dyn(n, effects.DynamicComputedCall, "ctypes")
			}
		}
	}
}

func (p *pyProgram) assign(kids []*gotreesitter.Node, ctx pyCtx) pyValue {
	var v pyValue
	last := len(kids) - 1
	if last >= 2 && p.typ(kids[last-1]) == "=" {
		v = p.visit(kids[last], ctx)
	}
	for _, c := range kids[1:] {
		if p.typ(c) == "type" {
			p.visit(c, ctx.branch()) // evaluated or not by version, scope and __future__
		}
	}
	if last >= 2 && p.typ(kids[last-1]) != "=" { // x: int binds nothing
		if b := p.binds[kids[0].StartByte()]; b != nil && p.typ(kids[0]) == "identifier" {
			b.done++
			return pyValue{}
		}
	}
	p.target(kids[0], v, ctx)
	return v
}

// target assigns v to an assignment target.
func (p *pyProgram) target(n *gotreesitter.Node, v pyValue, ctx pyCtx) {
	switch t := p.typ(n); t {
	case "identifier":
		p.fill(n, nil, v, ctx.block)
	case "pattern_list", "tuple_pattern", "list_pattern", "tuple", "list", "expression_list", "parenthesized_expression", "tuple_expression":
		parts := p.named(n)
		if t == "parenthesized_expression" && len(parts) == 1 {
			p.target(parts[0], v, ctx)
			return
		}
		exact := v.kind == pySeq && !v.open && len(v.items) == len(parts)
		for _, c := range parts {
			exact = exact && !strings.HasPrefix(p.typ(c), "list_splat")
		}
		for i, c := range parts {
			if exact {
				p.target(c, v.items[i], ctx)
			} else {
				p.target(c, pyValue{}, ctx)
			}
		}
	case "list_splat_pattern", "list_splat", "dictionary_splat_pattern":
		for _, c := range p.named(n) {
			p.target(c, pyValue{}, ctx)
		}
	default:
		if n.IsNamed() {
			p.visit(n, ctx)
		}
	}
}

func (p *pyProgram) function(n *gotreesitter.Node, kids []*gotreesitter.Node, ctx pyCtx) {
	named := false
	for _, c := range kids {
		switch p.typ(c) {
		case "identifier":
			if !named {
				named = true
				p.fill(c, nil, pyValue{}, ctx.block)
			}
		case "parameters":
			p.defaults(c, ctx)
		case "type":
			p.visit(c, ctx.branch())
		case "block":
			inner := ctx.branch()
			if inner.scope = p.scopes[n.StartByte()]; inner.scope != nil {
				p.later = append(p.later, func() { p.visit(c, inner) })
			}
		}
	}
}

// defaults visits the default values and annotations of a parameter list, which
// run with the def statement.
func (p *pyProgram) defaults(n *gotreesitter.Node, ctx pyCtx) {
	for _, c := range p.named(n) {
		if strings.HasSuffix(p.typ(c), "_parameter") {
			for i, part := range p.named(c) {
				if p.typ(part) == "type" {
					p.visit(part, ctx.branch())
				} else if i > 0 {
					p.visit(part, ctx)
				}
			}
		}
	}
}

func (p *pyProgram) comprehension(n *gotreesitter.Node, kids []*gotreesitter.Node, ctx pyCtx) {
	inner := ctx.branch()
	if inner.scope = p.scopes[n.StartByte()]; inner.scope == nil {
		return
	}
	// The clauses run before the element; the first iterable always does.
	first := true
	for _, c := range kids {
		switch p.typ(c) {
		case "for_in_clause":
			at := inner
			if first {
				at.block, at.cond, first = ctx.block, ctx.cond, false
			}
			p.loop(p.kids(c), at)
		case "if_clause":
			p.visit(c, inner)
		}
	}
	for _, c := range kids {
		if t := p.typ(c); c.IsNamed() && t != "for_in_clause" && t != "if_clause" {
			p.visit(c, inner)
		}
	}
}

// loop reads a for statement or a for clause: for TARGET in ITERABLE.
func (p *pyProgram) loop(kids []*gotreesitter.Node, ctx pyCtx) {
	var target *gotreesitter.Node
	in := false
	for _, c := range kids {
		switch t := p.typ(c); {
		case t == "in":
			in = true
		case !c.IsNamed():
		case !in:
			target = c
		case t == "block" || t == "else_clause":
			if target != nil {
				p.target(target, pyValue{}, ctx)
				target = nil
			}
			p.visit(c, ctx.branch())
		default:
			p.visit(c, ctx)
		}
	}
	if target != nil {
		p.target(target, pyValue{}, ctx)
	}
}
