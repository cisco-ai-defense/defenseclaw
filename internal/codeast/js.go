// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strconv"
	"strings"
	"time"

	"github.com/odvcencio/gotreesitter"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// The JavaScript, TypeScript and TSX extractor.
//
// It copies the syntax tree into jsNode once, records every declaration and
// every write of every name (jsScope), and only then walks the program. Scopes
// are complete before the first lookup because JavaScript hoists: a write
// further down, or in a function that runs later, makes a name not constant,
// and an inner declaration hides an outer one wherever it stands in its block.
//
// An expression resolves in one of three ways: deref follows constant names and
// literal members to the syntax they stand for, fold gives a fixed string, and
// ref names a module, runtime global or member of one ("node:fs.readFile",
// "Bun.write", "eval").

const (
	// maxJSDepth bounds the recursion over the tree, maxJSResolve the recursion
	// of deref, fold and ref.
	maxJSDepth   = 10_000
	maxJSResolve = 256
	// maxJSSteps bounds the lookups and folded bytes of one body.
	maxJSSteps = 1_000_000
	// maxJSMasks is how many legacy HTML comments jsParse reads again.
	maxJSMasks = 16
)

func extractJS(lang Language, src effects.CodeSource, timeoutMicros uint64) effects.CodeReading {
	return extractJSDepth(lang, src, timeoutMicros, 0)
}

func extractJSDepth(lang Language, src effects.CodeSource, timeoutMicros uint64, depth int) (reading effects.CodeReading) {
	deadline := time.Now().Add(time.Duration(timeoutMicros) * time.Microsecond)
	// The body is untrusted: a panic here must not take the gateway down.
	defer func() {
		if recover() != nil {
			reading = effects.CodeReading{Language: lang.String(), Stop: mapStop(StopInternal)}
		}
	}()
	root, stop := jsParse(lang, src.Code, deadline, 0)
	if stop == StopSyntax && lang == LangJavaScript && src.File == "" {
		// node -e and node - strip types from a program that is not JavaScript.
		if ts, tsStop := jsParse(LangTypeScript, src.Code, deadline, 0); tsStop == StopNone {
			root, stop = ts, StopNone
			defer func() { reading.Language = LangTypeScript.String() }()
		}
	}
	if stop != StopNone {
		return effects.CodeReading{Language: lang.String(), Stop: mapStop(stop)}
	}
	j := &jsReader{src: src, lang: lang, deadline: deadline, decodeDepth: depth, steps: maxJSSteps,
		inline: src.File == "" || src.FromStdin, root: &jsScope{fn: true}}
	j.program(root, j.root, false)
	reading = effects.CodeReading{Language: lang.String(), Ops: j.out.ops, Dynamic: j.out.dynamic, Complete: true}
	if j.steps <= 0 {
		reading.Complete, reading.Stop = false, effects.CodeStopLimit
	}
	return reading
}

// jsNode is a syntax node without comments, types and punctuation. Parentheses,
// await and the type operators of TypeScript are replaced by their operand.
type jsNode struct {
	typ, field, text string
	start, line      int
	kids             []*jsNode
	scope            *jsScope  // the scope the node opens
	params           []*jsExpr // function: what its one caller passes
	handled          bool      // Bun.file(x) that its parent accounts for
}

func (n *jsNode) child(field string) *jsNode {
	if n != nil {
		for _, k := range n.kids {
			if k.field == field {
				return k
			}
		}
	}
	return nil
}

func (n *jsNode) has(typ string) bool {
	for _, k := range n.kids {
		if k.typ == typ {
			return true
		}
	}
	return false
}

func (n *jsNode) isFunction() bool {
	switch n.typ {
	case "function_declaration", "generator_function_declaration", "function_expression", "generator_function",
		"arrow_function", "method_definition":
		return true
	}
	return false
}

// jsParse parses code and copies the tree. line, when not 0, is the line every
// node gets: code inside a string literal has the line of the literal.
func jsParse(lang Language, code string, deadline time.Time, line int) (*jsNode, StopReason) {
	if len(code) > MaxBodyBytes {
		return nil, StopLimit
	}
	if strings.HasPrefix(code, "#!") {
		// The grammar ends this line at \n only, the language also at \r.
		end := jsLineEnd(code)
		code = strings.Repeat(" ", end) + code[end:]
	}
	for range maxJSMasks {
		left := time.Until(deadline).Microseconds()
		if left <= 0 {
			return nil, StopTimeout
		}
		root, masked, stop := jsParseOnce(lang, code, uint64(left), line)
		if masked == "" {
			return root, stop
		}
		code = masked
	}
	return nil, StopSyntax
}

// jsParseOnce returns the tree, or the code to parse in its place.
func jsParseOnce(lang Language, code string, timeoutMicros uint64, line int) (root *jsNode, masked string, stop StopReason) {
	tree, stop := parse(lang, []byte(code), timeoutMicros)
	if tree == nil {
		return nil, "", stop
	}
	defer tree.Release()
	if masked := jsMaskLegacyComment(tree, code); masked != "" {
		return nil, masked, stop
	}
	if stop != StopNone {
		return nil, "", stop
	}
	root, ok := jsCopy(tree, code, line)
	if !ok {
		return nil, "", StopLimit
	}
	return root, "", StopNone
}

// jsLineEnd is the offset of the first line terminator of s, or its length.
func jsLineEnd(s string) int {
	if i := strings.IndexAny(s, "\n\r\u2028\u2029"); i >= 0 {
		return i
	}
	return len(s)
}

// jsMaskLegacyComment blanks the first HTML-like comment the grammar reads
// differently from a script engine, byte for byte, so that lines stay. Outside
// of literals and comments an engine takes <!-- anywhere, and --> at the start
// of a line, as a comment up to the end of the line. The grammar takes
// a<!--b as operators, and ends the comment at \n only; either hides code:
//
//	a<!-- /*
//	eval(x)
//	// */ b
//
// It returns "" when there is none.
func jsMaskLegacyComment(tree *gotreesitter.Tree, code string) string {
	if !strings.Contains(code, "<!--") && !strings.Contains(code, "-->") {
		return ""
	}
	type span struct {
		start, end    int
		comment, html bool
	}
	var spans []span
	lang := tree.Language()
	pending := []*gotreesitter.Node{tree.RootNode()}
	for len(pending) > 0 {
		n := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if n == nil {
			continue
		}
		typ := n.Type(lang)
		switch typ {
		case "string", "string_fragment", "regex", "jsx_text", "comment", "html_comment":
			if n.IsNamed() {
				spans = append(spans, span{int(n.StartByte()), int(n.EndByte()), typ == "comment" || typ == "html_comment", typ == "html_comment"})
				continue
			}
		}
		kids := n.Children()
		for i := len(kids) - 1; i >= 0; i-- {
			pending = append(pending, kids[i])
		}
	}
	mask := func(start int) string {
		end := start + jsLineEnd(code[start:])
		return code[:start] + strings.Repeat(" ", end-start) + code[end:]
	}
	next := 0 // the first span that ends after i
	for i := 0; i < len(code); i++ {
		for next < len(spans) && spans[next].end <= i {
			next++
		}
		if next < len(spans) && spans[next].start <= i {
			sp := spans[next]
			if end := sp.start + jsLineEnd(code[sp.start:]); sp.html && end < sp.end && strings.TrimSpace(code[end:sp.end]) != "" {
				return mask(sp.start)
			}
			i = sp.end - 1
			continue
		}
		if strings.HasPrefix(code[i:], "<!--") {
			return mask(i)
		}
		if !strings.HasPrefix(code[i:], "-->") {
			continue
		}
		// Only blanks and comments may stand between --> and the line start.
		for p, k := i, next-1; ; k-- {
			blanks := strings.TrimRight(code[:p], " \t\f\v\u00a0\ufeff")
			if blanks == "" || strings.HasSuffix(blanks, "\n") || strings.HasSuffix(blanks, "\r") ||
				strings.HasSuffix(blanks, "\u2028") || strings.HasSuffix(blanks, "\u2029") {
				return mask(i)
			}
			if k < 0 || !spans[k].comment || spans[k].end != len(blanks) {
				break
			}
			if text := code[spans[k].start:spans[k].end]; jsLineEnd(text) < len(text) {
				return mask(i)
			}
			p = spans[k].start
		}
	}
	return ""
}

// jsCopy reads the children of each node once. It is false when the tree is too
// deep to walk.
func jsCopy(tree *gotreesitter.Tree, code string, line int) (*jsNode, bool) {
	type item struct {
		n      *gotreesitter.Node
		parent *jsNode
		field  string
		depth  int
	}
	lang := tree.Language()
	top := &jsNode{}
	pending := []item{{n: tree.RootNode(), parent: top}}
	for len(pending) > 0 {
		it := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if it.depth > maxJSDepth {
			return nil, false
		}
		n := it.n
		typ := n.Type(lang)
		kids := n.Children()
		for {
			inner := jsOperand(typ, kids, lang)
			if inner == nil {
				break
			}
			n = inner
			typ, kids = n.Type(lang), n.Children()
		}
		start, end := int(n.StartByte()), int(n.EndByte())
		out := &jsNode{typ: typ, field: it.field, text: code[start:end], start: start, line: line}
		if line == 0 {
			out.line = int(n.StartPoint().Row) + 1
		}
		it.parent.kids = append(it.parent.kids, out)
		first := len(pending)
		for i, k := range kids {
			field := n.FieldNameForChild(i, lang)
			if jsKeeps(typ, k.Type(lang), field, k.IsNamed()) {
				pending = append(pending, item{k, out, field, it.depth + 1})
			}
		}
		for a, b := first, len(pending)-1; a < b; a, b = a+1, b-1 {
			pending[a], pending[b] = pending[b], pending[a]
		}
	}
	return top.kids[0], true
}

// jsOperand is the operand of a node that does not change what its operand is.
func jsOperand(typ string, kids []*gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	last := false
	switch typ {
	case "parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression", "instantiation_expression", "await_expression":
	case "type_assertion":
		last = true
	default:
		return nil
	}
	var operand *gotreesitter.Node
	for _, k := range kids {
		if k.IsNamed() && !jsIsComment(k.Type(lang)) {
			if operand = k; !last {
				break
			}
		}
	}
	return operand
}

func jsIsComment(typ string) bool { return typ == "comment" || typ == "html_comment" }

func jsKeeps(parent, typ, field string, named bool) bool {
	if !named {
		switch typ {
		case ",":
			return parent == "array" || parent == "array_pattern" // holes count
		case "type":
			return parent == "import_statement" || parent == "import_specifier"
		}
		return field != "" && field != "member"
	}
	switch typ {
	case "comment", "html_comment", "hash_bang_line", "optional_chain",
		// Types do not run.
		"type_annotation", "type_arguments", "type_parameters", "type_alias_declaration", "interface_declaration",
		"ambient_declaration", "implements_clause", "type_predicate_annotation", "asserts_annotation",
		"function_signature", "method_signature", "abstract_method_signature", "index_signature":
		return false
	}
	return true
}

// jsScope is one lexical scope.
type jsScope struct {
	parent *jsScope
	fn     bool // var declarations land here
	depth  int  // how many conditional constructs enclose it
	names  map[string]*jsBinding
}

// jsBinding is one name and every write of it.
type jsBinding struct {
	scope    *jsScope
	writes   []jsWrite
	implicit bool // assigned and never declared: a global
	mutated  bool // a member of it is written
	busy     bool
}

// jsWrite gives a name the value at path of expr, or of ref. With neither the
// value is unknown.
type jsWrite struct {
	expr *jsExpr
	ref  string
	path []string
	cond bool // may not run, seen from the scope of the name
}

// jsExpr is an expression and the scope it is read in.
type jsExpr struct {
	n *jsNode
	s *jsScope
}

func (e *jsExpr) child(field string) *jsExpr {
	if k := e.n.child(field); k != nil {
		return &jsExpr{k, e.s}
	}
	return nil
}

func (s *jsScope) bind(name string) *jsBinding {
	b := s.names[name]
	if b == nil {
		if s.names == nil {
			s.names = map[string]*jsBinding{}
		}
		b = &jsBinding{scope: s}
		s.names[name] = b
	}
	return b
}

func (s *jsScope) lookup(name string) *jsBinding {
	for ; s != nil; s = s.parent {
		if b := s.names[name]; b != nil {
			return b
		}
	}
	return nil
}

func (s *jsScope) function() *jsScope {
	for !s.fn {
		s = s.parent
	}
	return s
}

// sole is the one write that gives the name its value. A placeholder (let x =
// null) does not count next to a real value.
func (b *jsBinding) sole() *jsWrite {
	if len(b.writes) == 1 {
		return &b.writes[0]
	}
	var found *jsWrite
	for i := range b.writes {
		if w := &b.writes[i]; !w.placeholder() {
			if found != nil {
				return nil
			}
			found = w
		}
	}
	return found
}

func (w *jsWrite) placeholder() bool {
	if w.expr == nil || len(w.path) > 0 {
		return false
	}
	switch w.expr.n.typ {
	case "null", "undefined", "true", "false", "number":
		return true
	case "identifier":
		return w.expr.n.text == "undefined"
	}
	return false
}

type jsReader struct {
	src         effects.CodeSource
	lang        Language
	deadline    time.Time
	decodeDepth int
	steps       int
	resolve     int // recursion of deref, fold and ref
	nesting     int // levels of code inside string literals
	nested      int // bytes of such code
	inline      bool
	root        *jsScope
	out         opCollector

	assigns   []jsAssign // writes of names, placed once all scopes are known
	mutations []jsAssign
	maybe     bool // a resolved value came from a conditional write

	cwd        string // process.chdir
	cwdUnknown bool
}

type jsAssign struct {
	name  string
	s     *jsScope
	write jsWrite
	depth int
}

// program reads one body whose own scope is s.
func (j *jsReader) program(root *jsNode, s *jsScope, cond bool) {
	j.assigns, j.mutations = nil, nil
	j.declare(root, s, s.depth)
	for _, a := range j.assigns {
		b := a.s.lookup(a.name)
		if b == nil {
			b = j.root.bind(a.name)
			b.implicit = true
		}
		a.write.cond = a.depth > b.scope.depth
		b.writes = append(b.writes, a.write)
	}
	for _, m := range j.mutations {
		if b := m.s.lookup(m.name); b != nil {
			b.mutated = true
		}
	}
	j.visit(root, s, cond)
}

// declare opens the scopes of n and records its declarations and writes.
func (j *jsReader) declare(n *jsNode, s *jsScope, depth int) {
	open := func(fn bool, inner int) {
		n.scope = &jsScope{parent: s, fn: fn, depth: inner}
		s = n.scope
		depth = inner
	}
	name := n.child("name")
	switch n.typ {
	case "function_declaration", "generator_function_declaration", "class_declaration", "abstract_class_declaration",
		"enum_declaration", "internal_module", "module":
		if name != nil {
			b := s.bind(jsName(name.text))
			b.writes = append(b.writes, jsWrite{cond: depth > s.depth})
		}
	}
	switch n.typ {
	case "function_declaration", "generator_function_declaration", "function_expression", "generator_function",
		"arrow_function", "method_definition":
		open(true, depth+1)
		if n.typ == "function_expression" || n.typ == "generator_function" {
			if name != nil {
				s.bind(jsName(name.text)).writes = []jsWrite{{}}
			}
		}
		params := []*jsNode{n.child("parameter")}
		if list := n.child("parameters"); list != nil {
			params = list.kids
		}
		for i, p := range params {
			if p == nil {
				continue
			}
			var w jsWrite
			if i < len(n.params) {
				w.expr = n.params[i]
			}
			j.pattern(p, w, func(name string, w jsWrite) {
				b := s.bind(name)
				b.writes = append(b.writes, w)
			}, s)
		}
	case "internal_module", "module", "class_static_block":
		open(true, depth)
	case "class_declaration", "class", "abstract_class_declaration":
		open(false, depth+1)
		if name != nil {
			s.bind(jsName(name.text)).writes = []jsWrite{{}}
		}
	case "statement_block", "switch_body":
		open(false, depth)
	case "for_statement", "while_statement", "do_statement", "try_statement", "switch_statement":
		open(false, depth+1)
	case "if_statement", "ternary_expression":
		depth++
	case "binary_expression":
		if op := n.child("operator"); op != nil && jsShortCircuit(op.text) {
			depth++
		}
	case "for_in_statement":
		open(false, depth+1)
		if left := n.child("left"); left != nil {
			if kind := n.child("kind"); kind != nil {
				target := s
				if kind.text == "var" {
					target = s.parent.function()
				}
				j.pattern(left, jsWrite{}, func(name string, w jsWrite) {
					b := target.bind(name)
					b.writes = append(b.writes, w)
				}, s)
			} else {
				j.pattern(left, jsWrite{}, j.assigner(s, depth), s)
			}
		}
	case "catch_clause":
		open(false, depth+1)
		if p := n.child("parameter"); p != nil {
			j.pattern(p, jsWrite{}, func(name string, w jsWrite) { s.bind(name).writes = []jsWrite{w} }, s)
		}
	case "lexical_declaration", "using_declaration", "variable_declaration":
		target := s
		if n.typ == "variable_declaration" {
			target = s.function()
		}
		for _, d := range n.kids {
			if d.typ != "variable_declarator" {
				continue
			}
			value := d.child("value")
			w := jsWrite{cond: depth > target.depth}
			if value != nil {
				w.expr = &jsExpr{value, s}
			}
			j.pattern(d.child("name"), w, func(name string, w jsWrite) {
				if b := target.bind(name); value != nil {
					b.writes = append(b.writes, w)
				}
			}, s)
		}
	case "assignment_expression":
		if right := n.child("right"); right != nil {
			j.pattern(n.child("left"), jsWrite{expr: &jsExpr{right, s}}, j.assigner(s, depth), s)
		}
	case "augmented_assignment_expression":
		j.pattern(n.child("left"), jsWrite{}, j.assigner(s, depth), s)
	case "update_expression", "unary_expression":
		if op := n.child("operator"); n.typ == "update_expression" || op != nil && op.text == "delete" {
			j.pattern(n.child("argument"), jsWrite{}, j.assigner(s, depth), s)
		}
	case "import_statement":
		j.imports(n, s)
		return
	case "call_expression":
		j.declareCall(n, s)
	}
	for _, k := range n.kids {
		j.declare(k, s, depth)
	}
}

func jsShortCircuit(op string) bool { return op == "&&" || op == "||" || op == "??" }

func (j *jsReader) assigner(s *jsScope, depth int) func(string, jsWrite) {
	return func(name string, w jsWrite) {
		j.assigns = append(j.assigns, jsAssign{name: name, s: s, write: w, depth: depth})
	}
}

// pattern hands each name of a binding pattern and its write to bind.
func (j *jsReader) pattern(p *jsNode, w jsWrite, bind func(string, jsWrite), s *jsScope) {
	if p == nil {
		return
	}
	at := func(key string) jsWrite {
		w := w
		w.path = append(w.path[:len(w.path):len(w.path)], key)
		return w
	}
	unknown := jsWrite{cond: w.cond}
	switch p.typ {
	case "identifier", "shorthand_property_identifier_pattern":
		name := jsName(p.text)
		if p.typ != "identifier" {
			w = at(name)
		}
		bind(name, w)
	case "object_pattern":
		for _, k := range p.kids {
			switch k.typ {
			case "pair_pattern":
				value := unknown
				if key, ok := jsLiteralKey(k.child("key")); ok {
					value = at(key)
				}
				j.pattern(k.child("value"), value, bind, s)
			case "object_assignment_pattern", "shorthand_property_identifier_pattern", "rest_pattern":
				j.pattern(k, w, bind, s)
			}
		}
	case "object_assignment_pattern", "assignment_pattern":
		j.pattern(p.child("left"), w, bind, s)
	case "rest_pattern": // of an object: a copy of it
		for _, k := range p.kids {
			j.pattern(k, w, bind, s)
		}
	case "array_pattern":
		i := 0
		for _, k := range p.kids {
			switch k.typ {
			case ",":
				i++
			case "rest_pattern":
				for _, r := range k.kids {
					j.pattern(r, at(jsSliceKey+strconv.Itoa(i)), bind, s)
				}
			default:
				j.pattern(k, at(strconv.Itoa(i)), bind, s)
			}
		}
	case "required_parameter", "optional_parameter":
		j.pattern(p.child("pattern"), w, bind, s)
	case "member_expression", "subscript_expression":
		j.mutate(p, s)
	}
}

// jsSliceKey and a number name the elements of an array from that index on.
const jsSliceKey = "\x00slice:"

func (j *jsReader) mutate(n *jsNode, s *jsScope) {
	for n != nil && (n.typ == "member_expression" || n.typ == "subscript_expression") {
		n = n.child("object")
	}
	if n != nil && n.typ == "identifier" {
		j.mutations = append(j.mutations, jsAssign{name: jsName(n.text), s: s})
	}
}

// declareCall records what a call passes to a function literal: its arguments
// when it calls the literal, or the awaited value for x.then(f). It also
// records the calls that change an array or object.
func (j *jsReader) declareCall(n *jsNode, s *jsScope) {
	fn, list := n.child("function"), n.child("arguments")
	if fn == nil || list == nil || list.typ != "arguments" {
		return
	}
	if fn.isFunction() {
		for _, a := range list.kids {
			if a.typ == "spread_element" {
				break
			}
			fn.params = append(fn.params, &jsExpr{a, s})
		}
		return
	}
	object, key := fn.child("object"), fn.child("property")
	if fn.typ != "member_expression" || object == nil || key == nil {
		return
	}
	switch jsName(key.text) {
	case "then":
		if len(list.kids) > 0 && list.kids[0].isFunction() {
			list.kids[0].params = []*jsExpr{{object, s}}
		}
	case "push", "unshift", "splice", "pop", "shift", "reverse", "sort", "fill", "copyWithin":
		j.mutate(object, s)
	case "assign", "defineProperty", "defineProperties", "setPrototypeOf":
		if object.text == "Object" && len(list.kids) > 0 {
			j.mutate(list.kids[0], s)
		}
	}
}

func (j *jsReader) imports(n *jsNode, s *jsScope) {
	if n.has("type") {
		return
	}
	bind := func(name *jsNode, ref string, path ...string) {
		if name != nil {
			s.bind(jsName(name.text)).writes = []jsWrite{{ref: ref, path: path}}
		}
	}
	for _, clause := range n.kids {
		switch clause.typ {
		case "import_require_clause": // import fs = require("fs")
			if len(clause.kids) > 0 {
				bind(clause.kids[0], jsModuleOf(clause.child("source")))
			}
		case "import_clause":
			ref := jsModuleOf(n.child("source"))
			for _, k := range clause.kids {
				switch k.typ {
				case "identifier":
					bind(k, ref, "default")
				case "namespace_import":
					if len(k.kids) > 0 {
						bind(k.kids[0], ref)
					}
				case "named_imports":
					for _, spec := range k.kids {
						name, alias := spec.child("name"), spec.child("alias")
						if name == nil || spec.has("type") {
							continue
						}
						key := jsName(name.text)
						if name.typ == "string" {
							key, _ = jsLiteralKey(name)
						}
						if alias == nil {
							alias = name
						}
						bind(alias, ref, key)
					}
				}
			}
		}
	}
}
