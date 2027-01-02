// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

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

func extractJS(lang Language, src effects.CodeSource, timeoutMicros uint64) (reading effects.CodeReading) {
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
	j := &jsReader{src: src, lang: lang, deadline: deadline, steps: maxJSSteps,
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
	src      effects.CodeSource
	lang     Language
	deadline time.Time
	steps    int
	resolve  int // recursion of deref, fold and ref
	nesting  int // levels of code inside string literals
	nested   int // bytes of such code
	inline   bool
	root     *jsScope
	out      opCollector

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

func jsModuleOf(source *jsNode) string {
	if spec, ok := jsLiteralKey(source); ok {
		return jsModule(spec)
	}
	return ""
}

// jsModule is the ref of a module this reader knows, or "".
func jsModule(spec string) string {
	switch spec = strings.TrimPrefix(spec, "node:"); spec {
	case "fs", "child_process", "http", "https", "net", "tls", "vm", "path", "os", "module", "util":
		return "node:" + spec
	case "fs/promises":
		return "node:fs.promises"
	case "path/posix", "path/win32":
		return "node:path"
	case "process":
		return "process"
	case "bun":
		return "Bun"
	}
	return ""
}

// jsName decodes the Unicode escapes of an identifier: \u0065val is eval.
func jsName(text string) string {
	if !strings.Contains(text, `\`) {
		return text
	}
	if name, ok := jsUnescape(text, false); ok {
		return name
	}
	return text
}

// jsLiteralKey is a property name that needs no scope to read.
func jsLiteralKey(n *jsNode) (string, bool) {
	if n == nil {
		return "", false
	}
	switch n.typ {
	case "property_identifier", "identifier", "private_property_identifier":
		return jsName(n.text), true
	case "string":
		return jsUnescape(n.text[1:len(n.text)-1], false)
	case "number":
		return jsInteger(n.text)
	case "template_string":
		if !n.has("template_substitution") {
			return jsUnescape(n.text[1:len(n.text)-1], true)
		}
	case "computed_property_name":
		if len(n.kids) == 1 && n.kids[0].typ != "identifier" {
			return jsLiteralKey(n.kids[0])
		}
	}
	return "", false
}

// jsInteger accepts the decimal integers that print as they are written.
func jsInteger(text string) (string, bool) {
	if text == "" || len(text) > 15 || len(text) > 1 && text[0] == '0' || strings.Trim(text, "0123456789") != "" {
		return "", false
	}
	return text, true
}

// jsUnescape decodes the text of a string literal, a template or an identifier.
func jsUnescape(s string, template bool) (string, bool) {
	if template {
		s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	}
	if !strings.Contains(s, `\`) {
		return s, true
	}
	var b strings.Builder
	var high rune // the first half of a surrogate pair
	put := func(r rune) {
		if high != 0 {
			pair := utf16.DecodeRune(high, r)
			b.WriteRune(pair) // U+FFFD for a half without its other one
			high = 0
			if pair != utf8.RuneError {
				return
			}
		}
		if r >= 0xD800 && r < 0xDC00 {
			high = r
			return
		}
		b.WriteRune(r)
	}
	hex := func(digits string) bool {
		v, err := strconv.ParseUint(digits, 16, 32)
		if err != nil || v > utf8.MaxRune {
			return false
		}
		put(rune(v))
		return true
	}
	for i := 0; i < len(s); {
		if s[i] != '\\' {
			r, size := utf8.DecodeRuneInString(s[i:])
			put(r)
			i += size
			continue
		}
		i++
		if i >= len(s) {
			return "", false
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch r {
		case 'n':
			put('\n')
		case 't':
			put('\t')
		case 'r':
			put('\r')
		case 'b':
			put('\b')
		case 'f':
			put('\f')
		case 'v':
			put('\v')
		case '\n', '\u2028', '\u2029': // a continued line
		case '\r':
			if i < len(s) && s[i] == '\n' {
				i++
			}
		case 'x':
			if i+2 > len(s) || !hex(s[i:i+2]) {
				return "", false
			}
			i += 2
		case 'u':
			if i < len(s) && s[i] == '{' {
				end := strings.IndexByte(s[i:], '}')
				if end < 0 || !hex(s[i+1:i+end]) {
					return "", false
				}
				i += end + 1
				continue
			}
			if i+4 > len(s) || !hex(s[i:i+4]) {
				return "", false
			}
			i += 4
		case '0', '1', '2', '3', '4', '5', '6', '7':
			end := i
			for most := i + 2; end < len(s) && end < most && s[end] >= '0' && s[end] <= '7'; end++ {
				if r > '3' && end > i {
					break
				}
			}
			if template && (r != '0' || end > i) {
				return "", false
			}
			v, _ := strconv.ParseUint(s[i-1:end], 8, 16)
			put(rune(v))
			i = end
		default:
			put(r)
		}
	}
	if high != 0 {
		b.WriteRune(utf8.RuneError)
	}
	return b.String(), true
}

// spend counts n units of work and the recursion of the resolvers.
func (j *jsReader) spend(n int) bool {
	j.steps -= n
	return j.steps > 0 && j.resolve < maxJSResolve
}

var jsGlobals = map[string]string{
	"eval": "eval", "Function": "Function", "fetch": "fetch", "require": "require", "module": "module",
	"setTimeout": "setTimeout", "setInterval": "setInterval", "process": "process", "Reflect": "Reflect",
	"Bun": "Bun", "Deno": "Deno", "URL": "URL", "Request": "Request",
	"globalThis": "globalThis", "global": "globalThis", "self": "globalThis", "window": "globalThis",
	"__dirname": "__dirname", "__filename": "__filename",
}

// global is the ref of a name no scope of the program gives another value.
func (j *jsReader) global(name string) string {
	if ref := jsGlobals[name]; ref != "" {
		return ref
	}
	if j.inline {
		// node -e has the built-in modules as globals.
		if ref := jsModule(name); strings.HasPrefix(ref, "node:") && !strings.Contains(name, ":") {
			return ref
		}
	}
	return ""
}

// binding finds a name. It is nil for a global, also when the program only may
// have replaced it: if (0) fetch = f must not hide a fetch.
func (j *jsReader) binding(name string, s *jsScope) *jsBinding {
	b := s.lookup(name)
	if b == nil || j.global(name) == "" {
		return b
	}
	if b.implicit {
		return nil
	}
	if b.scope == j.root && j.inline {
		// The top level of -e is the global scope: var eval; changes nothing.
		for i := range b.writes {
			if w := &b.writes[i]; !w.cond && !w.placeholder() {
				return b
			}
		}
		return nil
	}
	return b
}

// deref follows constant names and the members of literals. It returns e itself
// when e stands for nothing simpler.
func (j *jsReader) deref(e *jsExpr) *jsExpr {
	j.resolve++
	defer func() { j.resolve-- }()
	for range maxJSResolve {
		if !j.spend(1) {
			return e
		}
		switch e.n.typ {
		case "identifier", "shorthand_property_identifier":
			b := j.binding(jsName(e.n.text), e.s)
			if b == nil || b.busy {
				return e
			}
			w := b.sole()
			if w == nil || w.expr == nil {
				return e
			}
			b.busy = true
			to := j.deref(w.expr)
			for _, key := range w.path {
				if to = j.pick(to, key); to == nil {
					break
				}
				to = j.deref(to)
			}
			b.busy = false
			if to == nil || b.mutated && (to.n.typ == "object" || to.n.typ == "array") {
				return e
			}
			j.maybe = j.maybe || w.cond
			return to
		case "member_expression", "subscript_expression":
			key, ok := j.key(e)
			if !ok {
				return e
			}
			to := j.pick(j.deref(e.child("object")), key)
			if to == nil {
				return e
			}
			e = to
		case "assignment_expression":
			e = e.child("right")
		case "sequence_expression":
			e = &jsExpr{e.n.kids[len(e.n.kids)-1], e.s}
		default:
			return e
		}
	}
	return e
}

// pick is the value of key in an object or array literal, or nil.
func (j *jsReader) pick(e *jsExpr, key string) *jsExpr {
	switch e.n.typ {
	case "object":
		for i := len(e.n.kids) - 1; i >= 0; i-- {
			k := e.n.kids[i]
			switch k.typ {
			case "pair":
				name, ok := j.propertyKey(&jsExpr{k.child("key"), e.s})
				if !ok {
					return nil
				}
				if name == key {
					return &jsExpr{k.child("value"), e.s}
				}
			case "shorthand_property_identifier":
				if jsName(k.text) == key {
					return &jsExpr{k, e.s}
				}
			case "method_definition":
				if name, ok := j.propertyKey(&jsExpr{k.child("name"), e.s}); !ok || name == key {
					return nil
				}
			default: // a spread may hold any key
				return nil
			}
		}
	case "array":
		items, ok := j.items(e)
		if at, err := strconv.Atoi(key); ok && err == nil && at >= 0 && at < len(items) {
			return items[at]
		}
	}
	return nil
}

// key is the property a member or subscript expression names.
func (j *jsReader) key(e *jsExpr) (string, bool) {
	if e.n.typ == "member_expression" {
		return jsLiteralKey(e.n.child("property"))
	}
	if index := e.child("index"); index != nil {
		v, ok := j.fold(index)
		return v.s, ok
	}
	return "", false
}

func (j *jsReader) propertyKey(e *jsExpr) (string, bool) {
	if e.n == nil {
		return "", false
	}
	if e.n.typ == "computed_property_name" && len(e.n.kids) == 1 {
		v, ok := j.fold(&jsExpr{e.n.kids[0], e.s})
		return v.s, ok
	}
	return jsLiteralKey(e.n)
}

// items are the elements of an array literal; spreads of other literals are
// followed.
func (j *jsReader) items(e *jsExpr) ([]*jsExpr, bool) {
	j.resolve++
	defer func() { j.resolve-- }()
	if e == nil || !j.spend(1) {
		return nil, false
	}
	e = j.deref(e)
	if e.n.typ != "array" || !j.spend(len(e.n.kids)) {
		return nil, false
	}
	var out []*jsExpr
	value := false
	for _, k := range e.n.kids {
		switch k.typ {
		case ",":
			if !value { // a hole
				return nil, false
			}
			value = false
			continue
		case "spread_element":
			if len(k.kids) != 1 {
				return nil, false
			}
			inner, ok := j.items(&jsExpr{k.kids[0], e.s})
			if !ok || !j.spend(len(inner)) {
				return nil, false
			}
			out = append(out, inner...)
		default:
			out = append(out, &jsExpr{k, e.s})
		}
		value = true
	}
	return out, true
}

// strings are the fixed elements of an array literal.
func (j *jsReader) strings(e *jsExpr) ([]string, bool) {
	items, ok := j.items(e)
	if !ok {
		return nil, false
	}
	out := make([]string, len(items))
	for i, item := range items {
		v, ok := j.fold(item)
		if !ok {
			return nil, false
		}
		out[i] = v.s
	}
	return out, true
}

// jsValue is a fixed value. num: it is a number. home: its leading ~ stands for
// the home directory, which Node itself never expands.
type jsValue struct {
	s         string
	num, home bool
}

// fold computes the fixed string of e.
func (j *jsReader) fold(e *jsExpr) (jsValue, bool) {
	j.resolve++
	defer func() { j.resolve-- }()
	if e == nil || !j.spend(1+len(e.n.text)/256) {
		return jsValue{}, false
	}
	switch e.n.typ {
	case "string":
		s, ok := jsLiteralKey(e.n)
		return jsValue{s: s}, ok
	case "number":
		s, ok := jsInteger(e.n.text)
		return jsValue{s: s, num: true}, ok
	case "template_string", "binary_expression":
		parts, ok := j.parts(e)
		if !ok {
			return j.either(e)
		}
		v, n := j.concat(parts)
		return v, n == len(parts)
	case "identifier", "shorthand_property_identifier":
		b := j.binding(jsName(e.n.text), e.s)
		if b != nil && b.busy {
			return jsValue{}, false
		}
		if to := j.deref(e); to != e && to.n.typ != "identifier" {
			if b != nil {
				b.busy = true
				defer func() { b.busy = false }()
			}
			return j.fold(to)
		}
	case "member_expression", "subscript_expression", "assignment_expression", "sequence_expression":
		if to := j.deref(e); to != e {
			return j.fold(to)
		}
	case "call_expression":
		if v, ok := j.foldCall(e); ok {
			return v, true
		}
	default:
		return jsValue{}, false
	}
	return j.refValue(j.ref(e))
}

// jsPart is fixed text or an expression of a concatenation.
type jsPart struct {
	text string
	e    *jsExpr
}

// parts splits a template or a chain of + without recursion on the chain.
func (j *jsReader) parts(e *jsExpr) ([]jsPart, bool) {
	var parts []jsPart
	if e.n.typ == "template_string" {
		at := 1
		for _, k := range e.n.kids {
			if k.typ != "template_substitution" {
				continue
			}
			if len(k.kids) != 1 {
				return nil, false
			}
			parts = append(parts, jsPart{text: e.n.text[at : k.start-e.n.start]}, jsPart{e: &jsExpr{k.kids[0], e.s}})
			at = k.start - e.n.start + len(k.text)
		}
		parts = append(parts, jsPart{text: e.n.text[at : len(e.n.text)-1]})
		for i := range parts {
			if parts[i].e == nil {
				text, ok := jsUnescape(parts[i].text, true)
				if !ok {
					return nil, false
				}
				parts[i].text = text
			}
		}
		return parts, true
	}
	for e.n.typ == "binary_expression" {
		if op := e.n.child("operator"); op == nil || op.text != "+" {
			if len(parts) == 0 {
				return nil, false
			}
			break
		}
		parts = append(parts, jsPart{e: e.child("right")})
		e = e.child("left")
	}
	parts = append(parts, jsPart{e: e})
	for a, b := 0, len(parts)-1; a < b; a, b = a+1, b-1 {
		parts[a], parts[b] = parts[b], parts[a]
	}
	return parts, true
}

// concat joins the leading parts that are fixed and returns how many they are.
func (j *jsReader) concat(parts []jsPart) (jsValue, int) {
	var b strings.Builder
	var out jsValue
	sum := false // the parts so far are numbers, which + adds up
	for i, p := range parts {
		v := jsValue{s: p.text}
		if p.e != nil {
			var ok bool
			if v, ok = j.fold(p.e); !ok || sum && v.num {
				out.s = b.String()
				return out, i
			}
		}
		if b.Len()+len(v.s) > MaxBodyBytes || !j.spend(len(v.s)/64) {
			out.s = b.String()
			return out, i
		}
		sum = v.num && (i == 0 || sum)
		if b.Len() == 0 {
			out.home = v.home
		}
		b.WriteString(v.s)
	}
	out.s = b.String()
	return out, len(parts)
}

// either folds a || b and a ?? b.
func (j *jsReader) either(e *jsExpr) (jsValue, bool) {
	if op := e.n.child("operator"); op == nil || op.text != "||" && op.text != "??" {
		return jsValue{}, false
	}
	v, ok := j.fold(e.child("left"))
	if ok && v.s == "" && e.n.child("operator").text == "||" {
		return j.fold(e.child("right"))
	}
	return v, ok && v.s != "0"
}

func (j *jsReader) foldCall(e *jsExpr) (jsValue, bool) {
	ref := j.ref(e.child("function"))
	args := j.args(e)
	switch ref {
	case "node:path.join", "node:path.resolve", "node:path.normalize":
	case "Deno.env.get":
		if len(args) > 0 {
			if v, ok := j.fold(args[0]); ok {
				return j.refValue("process.env." + v.s)
			}
		}
		return jsValue{}, false
	default:
		return jsValue{}, false
	}
	var parts []string
	home := false
	for _, a := range args {
		v, ok := j.fold(a)
		if !ok || v.num {
			return jsValue{}, false
		}
		if v.s == "" {
			continue
		}
		switch {
		case ref == "node:path.resolve" && (v.home || strings.HasPrefix(v.s, "/")):
			parts, home = nil, v.home
		case len(parts) == 0:
			home = v.home
		case ref == "node:path.join":
			// join("/a", "/b") is /a/b: only resolve starts again at a slash.
			v.s = strings.TrimLeft(v.s, "/")
		}
		if !v.home && strings.HasPrefix(v.s, "~") {
			v.s = "./" + v.s
		}
		parts = append(parts, v.s)
	}
	if len(parts) == 0 {
		return jsValue{s: "."}, true
	}
	return jsValue{s: joinPathParts(parts), home: home}, true
}

// refValue is the fixed string a ref stands for.
func (j *jsReader) refValue(ref string) (jsValue, bool) {
	local := func(s string) (jsValue, bool) { return jsValue{s: s}, !j.src.Foreign && s != "" }
	file := ""
	if !j.inline {
		file = j.src.File
	}
	switch ref {
	case "process.env.HOME", "process.env.USERPROFILE", "node:os.homedir()", "node:os.userInfo().homedir":
		// Under ssh or in a container ~ is that system's home, not ours.
		if j.src.Foreign || j.src.Home == "" {
			return jsValue{s: "~", home: true}, true
		}
		return jsValue{s: j.src.Home}, true
	case "process.cwd()", "Deno.cwd()":
		if j.cwd != "" || j.cwdUnknown {
			return jsValue{s: j.cwd}, !j.cwdUnknown
		}
		return local(j.src.CWD)
	case "__dirname", "import.meta.dirname", "import.meta.dir":
		if file == "" {
			return local(j.src.CWD)
		}
		dir := file[:strings.LastIndexAny(file, `/\`)+1]
		if len(dir) > 1 {
			dir = dir[:len(dir)-1]
		}
		return local(dir)
	case "__filename", "import.meta.filename", "import.meta.path":
		return local(file)
	case "node:path.sep":
		return jsValue{s: "/"}, true
	}
	if at, ok := strings.CutPrefix(ref, "arg:"); ok {
		n, err := strconv.Atoi(at)
		if err != nil {
			return jsValue{}, false
		}
		return j.argv(n)
	}
	return jsValue{}, false
}

// argv is process.argv[n]. Node puts the program first and the script second;
// -e has no script, and the arguments of a program on standard input follow -.
func (j *jsReader) argv(n int) (jsValue, bool) {
	skip := 2
	switch {
	case j.src.FromStdin:
	case j.src.File == "":
		if j.lang != LangJavaScript && n < jsScriptArgs {
			return jsValue{}, false // bun, deno and tsx do not agree here
		}
		skip = 1
	case n == 1:
		return j.refValue("__filename")
	}
	if n >= jsScriptArgs {
		n, skip = n-jsScriptArgs, 0
	}
	v, ok := argWordStatic(j.src.Args, n-skip)
	if !ok {
		return jsValue{}, false
	}
	return jsValue{s: v, home: strings.HasPrefix(v, "~") && !j.src.Args[n-skip].Quoted}, true
}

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
	for _, a := range args {
		v, ok := c.fold(a)
		if !ok {
			c.out.addDynamic(effects.DynamicEval, "new_function", c.line)
			return
		}
		texts = append(texts, v.s)
	}
	last := len(texts) - 1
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

// stringy reports an expression that is a string whatever its parts are.
func (c *jsCall) stringy(e *jsExpr) bool {
	c.resolve++
	defer func() { c.resolve-- }()
	if e == nil || !c.spend(1) {
		return false
	}
	e = c.deref(e)
	switch e.n.typ {
	case "string", "template_string":
		return true
	case "binary_expression":
		if op := e.n.child("operator"); op != nil && op.text == "+" {
			parts, _ := c.parts(e)
			for _, p := range parts {
				if c.stringy(p.e) {
					return true
				}
			}
		}
		return false
	}
	v, ok := c.fold(e)
	return ok && !v.num
}

// path is the fixed path e names, as an operation spells it.
func (c *jsCall) path(e *jsExpr) (string, bool) {
	v, ok := c.fold(e)
	if !ok || v.num || v.s == "" || strings.Contains(v.s, "\x00") {
		return "", false
	}
	if v.home {
		return v.s, v.s == "~" || v.s[1] == '/' || v.s[1] == '\\'
	}
	if strings.HasPrefix(v.s, "~") {
		v.s = "./" + v.s // a folder called ~
	}
	if strings.HasPrefix(v.s, "/") || strings.HasPrefix(v.s, `\`) || len(v.s) > 1 && v.s[1] == ':' {
		return v.s, true
	}
	if c.cwd != "" {
		v.s = strings.TrimSuffix(c.cwd, "/") + "/" + v.s
	}
	c.maybe = c.maybe || c.cwdUnknown
	return v.s, true
}

// chdir moves the folder that later relative paths start from. After a move
// that is not certain a relative path stands where it was, as a conditional
// operation: dropping it would let a chdir hide every one that follows.
func (c *jsCall) chdir(to *jsExpr) {
	if dir, ok := c.path(to); ok && !c.cond && !c.maybe {
		c.cwd, c.cwdUnknown = dir, false
	} else {
		c.cwdUnknown = true
	}
}

func (c *jsCall) file(kind effects.CodeOpKind, e *jsExpr) {
	if p, ok := c.path(e); ok {
		c.emit(effects.CodeOp{Kind: kind, Path: p})
	}
}

// option is the value of a key of the last argument that is an object literal.
func (c *jsCall) option(args []*jsExpr, key string) *jsExpr {
	for i := len(args) - 1; i >= 0; i-- {
		if object := c.deref(args[i]); object.n.typ == "object" {
			if v := c.pick(object, key); v != nil {
				return c.deref(v)
			}
			return nil
		}
	}
	return nil
}

func (c *jsCall) fs(name string, args []*jsExpr) {
	if len(args) == 0 {
		return
	}
	rest := args[1:]
	switch strings.TrimSuffix(name, "Sync") {
	case "readFile", "createReadStream", "readdir", "opendir":
		c.file(effects.CodeOpFileRead, args[0])
	case "writeFile", "createWriteStream", "truncate":
		kind := effects.CodeOpFileWrite
		for _, key := range []string{"flag", "flags"} {
			if v, ok := c.fold(c.option(rest, key)); ok && strings.Contains(v.s, "a") {
				kind = effects.CodeOpFileAppend
			}
		}
		c.file(kind, args[0])
	case "appendFile":
		c.file(effects.CodeOpFileAppend, args[0])
	case "open":
		if kind, ok := c.openKind(rest); ok {
			c.file(kind, args[0])
		}
	case "rm", "unlink", "rmdir":
		c.file(effects.CodeOpFileDelete, args[0])
	case "rename":
		c.move(effects.CodeOpFileDelete, args)
	case "copyFile", "cp":
		c.move(effects.CodeOpFileRead, args)
	}
}

// move reads or deletes the first path and writes the second.
func (c *jsCall) move(source effects.CodeOpKind, args []*jsExpr) {
	c.file(source, args[0])
	if len(args) > 1 {
		c.maybe = false
		c.file(effects.CodeOpFileWrite, args[1])
	}
}

func (c *jsCall) openKind(rest []*jsExpr) (effects.CodeOpKind, bool) {
	if len(rest) == 0 || c.deref(rest[0]).n.isFunction() {
		return effects.CodeOpFileRead, true
	}
	flags := rest[0]
	v, ok := c.fold(flags)
	switch {
	case !ok && strings.Contains(flags.n.text, "O_APPEND"):
		return effects.CodeOpFileAppend, true
	case !ok && (strings.Contains(flags.n.text, "O_WRONLY") || strings.Contains(flags.n.text, "O_RDWR")):
		return effects.CodeOpFileWrite, true
	case !ok && strings.Contains(flags.n.text, "O_RDONLY"), ok && v.num && v.s == "0":
		return effects.CodeOpFileRead, true
	case !ok && flags.n.text == "undefined", !ok && flags.n.typ == "null":
		return effects.CodeOpFileRead, true
	case !ok || v.num:
		return "", false
	case strings.Contains(v.s, "a"):
		return effects.CodeOpFileAppend, true
	case strings.ContainsAny(v.s, "w+"):
		return effects.CodeOpFileWrite, true
	}
	return effects.CodeOpFileRead, true
}

func (c *jsCall) childProcess(name string, args []*jsExpr) {
	if len(args) == 0 {
		return
	}
	command, ok := c.fold(args[0])
	if !ok || command.num || command.s == "" {
		return
	}
	argv := []string{command.s}
	switch strings.TrimSuffix(name, "Sync") {
	case "exec":
		c.shell(command.s, c.option(args[1:], "shell"))
		return
	case "spawn", "execFile":
	case "fork": // runs the module with the same node
		argv = []string{"node", command.s}
	default:
		return
	}
	if len(args) > 1 {
		switch list := c.deref(args[1]); {
		case list.n.typ == "object", list.n.isFunction(), list.n.typ == "null", list.n.text == "undefined":
		default:
			items, ok := c.strings(list)
			if !ok {
				return
			}
			argv = append(argv, items...)
		}
	}
	if shell := c.option(args[1:], "shell"); shell != nil && name != "fork" {
		if v, ok := c.fold(shell); shell.n.typ == "true" || ok && v.s != "" && v.s != "0" {
			c.shell(strings.Join(argv, " "), shell)
			return
		}
	}
	c.emit(effects.CodeOp{Kind: effects.CodeOpExec, Argv: argv})
}

// shell runs text with the shell the option names, or the system's own.
func (c *jsCall) shell(text string, shell *jsExpr) {
	if v, ok := c.fold(shell); ok {
		if interpreter(programName(v.s)) == LangPowerShell {
			c.emit(effects.CodeOp{Kind: effects.CodeOpExec, Argv: []string{v.s, "-Command", text}})
			return
		}
	}
	c.emit(effects.CodeOp{Kind: effects.CodeOpShell, Shell: text})
}

// location is the URL text e names; new URL(x) and new Request(x) are x.
func (c *jsCall) location(e *jsExpr) *jsExpr {
	for range 4 {
		to := c.deref(e)
		if to.n.typ != "new_expression" {
			break
		}
		args := c.args(to)
		if ref := c.ref(to.child("constructor")); len(args) == 0 || ref != "Request" && (ref != "URL" || len(args) != 1) {
			break
		}
		e = args[0]
	}
	return e
}

func (c *jsCall) fetch(target *jsExpr) {
	target = c.location(target)
	if v, ok := c.fold(target); ok && !v.num {
		if v.s != "" {
			c.emit(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: v.s})
		}
		return
	}
	c.hostOf(target)
}

// hostOf proves the host of a URL whose end is not fixed:
// fetch("https://h/?d=" + data).
func (c *jsCall) hostOf(e *jsExpr) {
	e = c.deref(e)
	if e.n.typ != "template_string" && e.n.typ != "binary_expression" {
		return
	}
	parts, ok := c.parts(e)
	if !ok {
		return
	}
	v, _ := c.concat(parts)
	scheme, rest, ok := strings.Cut(v.s, "://")
	end := strings.IndexAny(rest, "/?#")
	if !ok || end <= 0 {
		return
	}
	if u, err := url.Parse(scheme + "://" + rest[:end]); err == nil && u.Hostname() != "" {
		c.emit(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: jsHostPort(u.Hostname(), u.Port(), u.Scheme)})
	}
}

// jsHostPort is host:port, with the port of scheme when port is "".
func jsHostPort(host, port, scheme string) string {
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[scheme]
	}
	if port == "" {
		return host
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), port)
}

// httpRequest reads http.request(url, options), where an option wins over the
// same part of the URL.
func (c *jsCall) httpRequest(scheme string, args []*jsExpr) {
	if len(args) == 0 {
		return
	}
	object := c.deref(args[0])
	base := ""
	if object.n.typ != "object" {
		target := c.location(args[0])
		v, ok := c.fold(target)
		if ok && !v.num {
			base = v.s
		}
		object = nil
		if len(args) > 1 {
			object = c.deref(args[1])
		}
		if object == nil || object.n.typ != "object" ||
			c.pick(object, "hostname") == nil && c.pick(object, "host") == nil && c.pick(object, "port") == nil && c.pick(object, "path") == nil {
			if base != "" {
				c.emit(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: base})
			} else if !ok {
				c.hostOf(target)
			}
			return
		}
	}
	u := &url.URL{Scheme: scheme, Path: "/"}
	if base != "" {
		parsed, err := url.Parse(base)
		if err != nil {
			return
		}
		u = parsed
	}
	// fixed is the value of an option; known is false when it has one that is
	// not fixed.
	fixed := func(key string) (value string, known bool) {
		e := c.pick(object, key)
		if e == nil {
			return "", true
		}
		v, ok := c.fold(e)
		return v.s, ok
	}
	host, known := fixed("hostname")
	if known && host == "" {
		host, known = fixed("host")
	}
	if !known {
		return
	}
	if host == "" {
		if host = u.Hostname(); host == "" {
			for _, k := range object.n.kids {
				if k.typ == "spread_element" {
					return
				}
			}
			host = "localhost"
		}
	}
	if protocol, ok := fixed("protocol"); ok && protocol != "" {
		u.Scheme = strings.TrimSuffix(protocol, ":")
	}
	port, portKnown := fixed("port")
	if port == "" {
		port = u.Port()
	}
	target, pathKnown := fixed("path")
	if !portKnown || !pathKnown {
		scheme := u.Scheme
		if !portKnown {
			port, scheme = "", ""
		}
		c.emit(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: jsHostPort(host, port, scheme)})
		return
	}
	if target == "" {
		target = u.RequestURI()
	}
	if port != "" {
		host = jsHostPort(host, port, "")
	} else if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	c.emit(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u.Scheme + "://" + host + "/" + strings.TrimPrefix(target, "/")})
}

// connect reads (port, host), ({host, port}) and the same with a callback.
func (c *jsCall) connect(args []*jsExpr) {
	if len(args) == 0 {
		return
	}
	var host, port *jsExpr
	if object := c.deref(args[0]); object.n.typ == "object" {
		host, port = c.pick(object, "host"), c.pick(object, "port")
		if host == nil {
			host = c.pick(object, "hostname") // Deno
		}
		if port == nil { // a socket file
			return
		}
	} else {
		port = args[0]
		if v, ok := c.fold(port); ok && !v.num {
			if _, number := jsInteger(v.s); !number {
				return // a socket file
			}
		}
		if len(args) > 1 {
			if second := c.deref(args[1]); second.n.typ == "object" { // tls.connect(port, options)
				host = c.pick(second, "host")
			} else if !second.n.isFunction() {
				host = second
			}
		}
	}
	name := "localhost"
	if host != nil {
		v, ok := c.fold(host)
		if !ok || v.s == "" {
			return
		}
		name = v.s
	}
	number, ok := c.fold(port)
	if !ok {
		if host == nil {
			return
		}
		number.s = ""
	}
	c.emit(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: jsHostPort(name, number.s, "")})
}

// exec emits a child process when every word of its argv is fixed.
func (c *jsCall) exec(list *jsExpr) {
	if argv, ok := c.strings(list); ok && len(argv) > 0 && argv[0] != "" {
		c.emit(effects.CodeOp{Kind: effects.CodeOpExec, Argv: argv})
	}
}

func (c *jsCall) bun(name string, args []*jsExpr) {
	if name == "$" {
		if text, ok := c.bunShell(); ok && strings.TrimSpace(text) != "" {
			c.emit(effects.CodeOp{Kind: effects.CodeOpShell, Shell: text})
		}
		return
	}
	if method, ok := strings.CutPrefix(name, "file()."); ok {
		kind := effects.CodeOpFileWrite
		switch method {
		case "delete", "unlink":
			kind = effects.CodeOpFileDelete
		case "writer", "write":
		default:
			return
		}
		if object := c.e.child("function").child("object"); object != nil {
			if p := c.bunFile(object); p != nil {
				c.file(kind, p)
			}
		}
		return
	}
	if len(args) == 0 {
		return
	}
	switch name {
	case "file":
		if !c.e.n.handled {
			c.file(effects.CodeOpFileRead, args[0])
		}
	case "write":
		if p := c.bunFile(args[0]); p != nil {
			c.file(effects.CodeOpFileWrite, p)
		} else {
			c.file(effects.CodeOpFileWrite, args[0])
		}
	case "spawn", "spawnSync":
		list := c.deref(args[0])
		if list.n.typ == "object" {
			list = c.pick(list, "cmd")
		}
		c.exec(list)
	}
}

// bunShell is the command of Bun.$`...`. Bun reads the raw text and passes each
// substitution as one word.
func (c *jsCall) bunShell() (string, bool) {
	t := c.e.n.child("arguments")
	if t == nil || t.typ != "template_string" {
		return "", false
	}
	var b strings.Builder
	at := 1
	for _, k := range t.kids {
		if k.typ != "template_substitution" {
			continue
		}
		if len(k.kids) != 1 {
			return "", false
		}
		v, ok := c.fold(&jsExpr{k.kids[0], c.e.s})
		if !ok || b.Len()+len(v.s) > MaxBodyBytes || !c.spend(len(v.s)/64) {
			return "", false
		}
		b.WriteString(t.text[at : k.start-t.start])
		if v.s == "" || strings.Trim(v.s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./:=@%+,") != "" && !v.home {
			b.WriteString("'" + strings.ReplaceAll(v.s, "'", `'\''`) + "'")
		} else {
			b.WriteString(v.s)
		}
		at = k.start - t.start + len(k.text)
	}
	b.WriteString(t.text[at : len(t.text)-1])
	return b.String(), true
}

func (c *jsCall) deno(name string, args []*jsExpr) {
	if len(args) == 0 {
		return
	}
	switch strings.TrimSuffix(name, "Sync") {
	case "readTextFile", "readFile", "readDir":
		c.file(effects.CodeOpFileRead, args[0])
	case "writeTextFile", "writeFile":
		kind := effects.CodeOpFileWrite
		if v := c.option(args[1:], "append"); v != nil && v.n.typ == "true" {
			kind = effects.CodeOpFileAppend
		}
		c.file(kind, args[0])
	case "remove":
		c.file(effects.CodeOpFileDelete, args[0])
	case "rename":
		c.move(effects.CodeOpFileDelete, args)
	case "copyFile":
		c.move(effects.CodeOpFileRead, args)
	case "connect", "connectTls":
		c.connect(args)
	case "chdir":
		c.chdir(args[0])
	case "run":
		if object := c.deref(args[0]); object.n.typ == "object" {
			c.exec(c.pick(object, "cmd"))
		}
	case "Command":
		command, ok := c.fold(args[0])
		if !ok || command.s == "" {
			return
		}
		argv := []string{command.s}
		if len(args) > 1 {
			object := c.deref(args[1])
			if object.n.typ != "object" {
				return
			}
			if list := c.pick(object, "args"); list != nil {
				words, ok := c.strings(list)
				if !ok {
					return
				}
				argv = append(argv, words...)
			} else if object.n.has("spread_element") {
				return
			}
		}
		c.emit(effects.CodeOp{Kind: effects.CodeOpExec, Argv: argv})
	}
}
