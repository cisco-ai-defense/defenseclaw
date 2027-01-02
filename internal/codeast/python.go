// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/odvcencio/gotreesitter"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/unicode/norm"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// The Python reader visits every node once, children first: visiting an
// expression returns the value it folds to and records the operations in it.
//
// A name has a value only when that value is the same whenever the name can be
// read: every assignment in its scope gives one value, and an assignment in a
// conditional block counts only inside that block. Function bodies are read
// after the code around them, because that is when they run.

const (
	// pyMaxNesting bounds the recursion. CPython refuses programs nested deeper
	// than a few hundred levels.
	pyMaxNesting = 2000
	// pyMaxFolded bounds the bytes constant folding creates for one body: each
	// of `b=a+a;c=b+b;...` doubles the last.
	pyMaxFolded = 32 << 20
	// pyMaxInner bounds the string literals one body runs with exec or eval.
	pyMaxInner = 16
	// pyMaxBlocks bounds the blocks remembered for one name.
	pyMaxBlocks = 16
	// pyHome stands for the home directory when its path is not known here. A
	// path of the program cannot hold a NUL, so it never collides with "~",
	// which open() takes literally.
	pyHome = "\x00~"
)

func extractPython(src effects.CodeSource, timeoutMicros uint64) (reading effects.CodeReading) {
	stopped := func(stop effects.CodeStop) effects.CodeReading {
		return effects.CodeReading{Language: LangPython.String(), Stop: stop}
	}
	// As in parse: a panic over an untrusted body must not take the gateway down.
	defer func() {
		if recover() != nil {
			reading = stopped(effects.CodeStopUnread)
		}
	}()
	x := &pyReader{src: src, deadline: time.Now().Add(time.Duration(timeoutMicros) * time.Microsecond)}
	// python -c ignores a coding cookie (PyCF_IGNORE_COOKIE).
	stop := x.read(src.Code, src.File != "" || src.FromStdin, nil, 0)
	if x.stop != effects.CodeStopNone {
		stop = x.stop
	}
	if stop == effects.CodeStopEncoding && x.cookieLine > 0 {
		reading = stopped(stop)
		reading.Dynamic = []effects.DynamicUse{{Kind: effects.DynamicEval, Primitive: "coding_cookie", Line: x.cookieLine}}
		return reading
	}
	if stop != effects.CodeStopNone {
		return stopped(stop)
	}
	out := x.collect()
	return effects.CodeReading{Language: LangPython.String(), Ops: out.ops, Dynamic: out.dynamic, Complete: true}
}

// ---- source text ----

// pyCookie is PEP 263's pattern. (?s) is not set: it reads one line.
var pyCookie = regexp.MustCompile(`^[ \t\f]*#.*?coding[:=][ \t]*([-_.a-zA-Z0-9]+)`)

// pyDecode returns the text CPython's tokenizer sees. cookieLine is set when the
// body declares an encoding that is not read here.
func pyDecode(code string, cookie bool) (text string, cookieLine int, stop effects.CodeStop) {
	// The tokenizer ends a line at \r too. The grammar does not: a comment would
	// hide the statement after the \r.
	code = strings.ReplaceAll(strings.ReplaceAll(code, "\r\n", "\n"), "\r", "\n")
	encoding := "utf-8"
	if cookie {
		bom := strings.HasPrefix(code, "\uFEFF")
		rest := strings.TrimPrefix(code, "\uFEFF")
		for line := 1; line <= 2; line++ {
			var text string
			text, rest, _ = strings.Cut(rest, "\n")
			if m := pyCookie.FindStringSubmatch(text); m != nil {
				name, ok := pyEncoding(m[1])
				if !ok {
					return "", line, effects.CodeStopEncoding
				}
				if bom && name != "utf-8" {
					return "", 0, effects.CodeStopEncoding // CPython: "encoding problem: with BOM"
				}
				encoding = name
				break
			}
			// The second line counts only after a blank line or a comment.
			if t := strings.TrimLeft(text, " \t\f"); t != "" && t[0] != '#' {
				break
			}
		}
	}
	switch encoding {
	case "latin-1", "cp1252":
		cm := charmap.ISO8859_1
		if encoding == "cp1252" {
			cm = charmap.Windows1252
		}
		decoded, err := cm.NewDecoder().String(code)
		if err != nil {
			return "", 0, effects.CodeStopEncoding
		}
		return decoded, 0, effects.CodeStopNone
	case "ascii":
		for i := 0; i < len(code); i++ {
			if code[i] >= utf8.RuneSelf {
				return "", 0, effects.CodeStopEncoding
			}
		}
	}
	if !utf8.ValidString(code) {
		return "", 0, effects.CodeStopEncoding
	}
	return code, 0, effects.CodeStopNone
}

// pyEncoding names the allowed encodings. Each is ASCII compatible, so the
// body reads the same before and after the cookie.
func pyEncoding(name string) (string, bool) {
	name = strings.ReplaceAll(strings.ToLower(name), "_", "-")
	// The tokenizer takes utf-8-unix and latin-1-dos, as Emacs writes them.
	for _, eol := range []string{"-unix", "-dos", "-mac"} {
		name = strings.TrimSuffix(name, eol)
	}
	switch name {
	case "utf-8", "utf8", "utf-8-sig":
		return "utf-8", true
	case "ascii", "us-ascii":
		return "ascii", true
	case "latin-1", "latin1", "iso-8859-1", "iso8859-1":
		return "latin-1", true
	case "cp1252":
		return "cp1252", true
	}
	return "", false
}

// ---- values ----

type pyKind uint8

const (
	pyUnknown pyKind = iota
	pyNone
	pyBool
	pyInt
	pyStr    // s; bytes when raw
	pyPrefix // a string that starts with s and goes on with something unknown
	pySeq    // list or tuple; open when more items may follow
	pyDict   // string keys only
	pyRef    // a module, function or class by its dotted name in s
	pyPath   // pathlib.Path of s
	pySocket // socket.socket
	pyConn   // http.client connection; s is scheme://host[:port]
	pyClient // requests.Session and its like; s is a base URL
	pyReq    // urllib.request.Request of the URL v
	pyCode   // a compiled code object of the string v
	pyBound  // the method s of the object v
)

type pyValue struct {
	kind  pyKind
	raw   bool // pyStr: bytes
	open  bool // pySeq, pyDict: not all items are known
	n     int64
	s     string
	v     *pyValue
	items []pyValue
	keys  []string // pyDict, parallel to items
}

func pyString(s string) pyValue { return pyValue{kind: pyStr, s: s} }
func pyName(s string) pyValue   { return pyValue{kind: pyRef, s: s} }

func (v pyValue) same(o pyValue) bool {
	switch v.kind {
	case pyBool, pyInt, pyStr, pyPrefix, pyRef, pyPath, pySocket, pyConn, pyClient:
		return v.kind == o.kind && v.raw == o.raw && v.n == o.n && v.s == o.s
	}
	return false
}

// text is the str a pyStr or an os.PathLike stands for.
func (v pyValue) text() (string, bool) {
	switch v.kind {
	case pyPath:
		return v.s, true
	case pyStr:
		if v.raw && !utf8.ValidString(v.s) {
			s, err := charmap.ISO8859_1.NewDecoder().String(v.s)
			return s, err == nil
		}
		return v.s, true
	}
	return "", false
}

// truth reports the value of v as a condition.
func (v pyValue) truth() (val, known bool) {
	switch v.kind {
	case pyNone:
		return false, true
	case pyBool, pyInt:
		return v.n != 0, true
	case pyStr:
		return v.s != "", true
	case pySeq, pyDict:
		return len(v.items) > 0, len(v.items) > 0 || !v.open
	}
	return false, false
}

func (v pyValue) key(name string) (pyValue, bool) {
	for i := len(v.keys) - 1; i >= 0; i-- {
		if v.keys[i] == name {
			return v.items[i], true
		}
	}
	return pyValue{}, false
}

// ---- scopes ----

// pyBlock is a suite, or a part of an expression, that runs only on some paths.
type pyBlock struct {
	parent *pyBlock
	depth  int
}

func (b *pyBlock) child() *pyBlock { return &pyBlock{parent: b, depth: b.depth + 1} }

func (b *pyBlock) inside(outer *pyBlock) bool {
	for b != nil && b.depth > outer.depth {
		b = b.parent
	}
	return b == outer
}

// pyBinding is every assignment to one name of one scope.
type pyBinding struct {
	total, done int      // assignments in the text, and assignments visited
	value       *pyValue // what those visited agree on
	conflict    bool     // they do not agree, or one is not known
	imported    bool     // an import binds the name; the block it is in does not matter
	mutated     bool     // the list or dict it names is changed in place
	blocks      []*pyBlock
}

func (b *pyBinding) merge(v pyValue) {
	switch {
	case v.kind == pyNone: // every sink refuses None, so the other value is the one that matters
	case v.kind == pyUnknown:
		b.conflict = true
	case b.value == nil:
		b.value = &v
	case !b.value.same(v):
		b.conflict = true
	}
}

func (b *pyBinding) reaches(use *pyBlock) bool {
	for _, block := range b.blocks {
		if use.inside(block) {
			return true
		}
	}
	return false
}

type pyScopeKind uint8

const (
	pyModule pyScopeKind = iota
	pyFunction
	pyClass
	pyComprehension
)

// pyScope is one Python scope. constScope of extract.go holds strings only, and
// drops the difference between "assigned later" and "assigned once"; Python also
// needs lists, paths, sockets and modules here.
type pyScope struct {
	parent *pyScope
	kind   pyScopeKind
	names  map[string]*pyBinding
	global map[string]bool // names that a global or nonlocal statement moves out
	stars  []string        // modules of `from m import *`
}

func newPyScope(parent *pyScope, kind pyScopeKind) *pyScope {
	return &pyScope{parent: parent, kind: kind, names: map[string]*pyBinding{}}
}

func (s *pyScope) inFunction() bool {
	for ; s != nil; s = s.parent {
		if s.kind == pyFunction {
			return true
		}
	}
	return false
}

func (s *pyScope) binding(name string) *pyBinding {
	b := s.names[name]
	if b == nil {
		b = &pyBinding{}
		s.names[name] = b
	}
	return b
}

// pyCtx is where the visitor is.
type pyCtx struct {
	scope *pyScope
	block *pyBlock
	cond  bool
	depth int
}

func (c pyCtx) branch() pyCtx {
	c.block, c.cond = c.block.child(), true
	return c
}

// ---- reader ----

type pyFoundOp struct {
	pos int
	op  effects.CodeOp
}

type pyFoundDynamic struct {
	pos  int
	kind effects.DynamicKind
	name string
	line int
}

// pyReader is the state of one body and of the strings it runs with exec.
type pyReader struct {
	src        effects.CodeSource
	deadline   time.Time
	ops        []pyFoundOp
	dynamic    []pyFoundDynamic
	folded     int
	inner      int
	cookieLine int
	stop       effects.CodeStop // set when the walk itself gives up

	// The working folder after os.chdir: joined in front of relative paths, or
	// unknown.
	chdir      string
	chdirKnown bool
	chdirSeen  bool
}

// pyProgram is one parsed text.
type pyProgram struct {
	*pyReader
	text   []byte
	lang   *gotreesitter.Language
	scopes map[uint32]*pyScope   // by the first byte of the node that opens the scope
	binds  map[uint32]*pyBinding // by the first byte of the bound identifier
	later  []func()              // function bodies
	// A text run by exec reports the place of the call.
	outer    bool
	outerPos int
	outerLn  int
	level    int
	mutated  []pyMutation
}

type pyMutation struct {
	scope *pyScope
	name  string
}

// pyCall is the place of an exec or eval whose text is read.
type pyCall struct {
	ctx  pyCtx
	pos  int
	line int
}

// read parses and walks one program text.
func (x *pyReader) read(code string, cookie bool, at *pyCall, level int) effects.CodeStop {
	text, cookieLine, stop := pyDecode(code, cookie)
	if stop != effects.CodeStopNone {
		x.cookieLine = cookieLine
		return stop
	}
	left := time.Until(x.deadline).Microseconds()
	if left <= 0 {
		return effects.CodeStopLimit
	}
	p := &pyProgram{pyReader: x, text: []byte(text), level: level,
		scopes: map[uint32]*pyScope{}, binds: map[uint32]*pyBinding{}}
	tree, parseStop := parse(LangPython, p.text, uint64(left))
	if tree != nil {
		defer tree.Release()
	}
	if parseStop != StopNone {
		return mapStop(parseStop)
	}
	p.lang = pythonGrammar().lang
	root := tree.RootNode()

	ctx := pyCtx{scope: newPyScope(nil, pyModule), block: &pyBlock{}}
	if at != nil {
		p.outer, p.outerPos, p.outerLn = true, at.pos, at.line
		ctx = pyCtx{scope: newPyScope(at.ctx.scope, pyModule), block: at.ctx.block.child(), cond: at.ctx.cond}
	}
	if stop := p.declare(root, ctx.scope, 0); stop != effects.CodeStopNone {
		return stop
	}
	for _, m := range p.mutated {
		for s := m.scope; s != nil; s = s.parent {
			if b := s.names[m.name]; b != nil {
				b.mutated = true
				break
			}
		}
	}
	p.visit(root, ctx)
	for i := 0; i < len(p.later); i++ {
		p.later[i]()
	}
	return x.stop
}

// collect puts what was found in the order the program runs it: a call after
// the calls in its arguments.
func (x *pyReader) collect() *opCollector {
	out := &opCollector{}
	sort.SliceStable(x.ops, func(i, j int) bool { return x.ops[i].pos < x.ops[j].pos })
	for _, f := range x.ops {
		out.addOp(f.op)
	}
	sort.SliceStable(x.dynamic, func(i, j int) bool { return x.dynamic[i].pos < x.dynamic[j].pos })
	for _, f := range x.dynamic {
		out.addDynamic(f.kind, f.name, f.line)
	}
	return out
}

// spend charges n bytes of folded data; it reports false once the budget is
// gone, which ends the reading as incomplete.
func (x *pyReader) spend(n int) bool {
	x.folded += n
	if x.folded > pyMaxFolded {
		x.stop = effects.CodeStopLimit
	}
	return x.stop == effects.CodeStopNone
}

func (x *pyReader) home() string {
	if x.src.Foreign || x.src.Home == "" {
		return pyHome
	}
	return x.src.Home
}

func (p *pyProgram) typ(n *gotreesitter.Node) string { return nodeType(n, p.lang) }

// kids are the children of n without comments, which may stand between any two
// tokens. It reads Node.Children once.
func (p *pyProgram) kids(n *gotreesitter.Node) []*gotreesitter.Node {
	all := n.Children()
	extra := func(c *gotreesitter.Node) bool {
		t := p.typ(c)
		return c == nil || t == "comment" || t == "line_continuation"
	}
	if !slices.ContainsFunc(all, extra) {
		return all
	}
	return slices.DeleteFunc(slices.Clone(all), extra)
}

func (p *pyProgram) named(n *gotreesitter.Node) []*gotreesitter.Node {
	return slices.DeleteFunc(slices.Clone(p.kids(n)), func(c *gotreesitter.Node) bool { return !c.IsNamed() })
}

func (p *pyProgram) line(n *gotreesitter.Node) int {
	if p.outer {
		return p.outerLn
	}
	return int(n.StartPoint().Row) + 1
}

func (p *pyProgram) pos(n *gotreesitter.Node) int {
	if p.outer {
		return p.outerPos
	}
	return int(n.EndByte())
}

// ident is the name an identifier means: Python compares the NFKC form, so a
// fullwidth exec is exec.
func (p *pyProgram) ident(n *gotreesitter.Node) string {
	return norm.NFKC.String(nodeText(n, p.text))
}

// dotted is the name in a dotted_name or relative_import node.
func (p *pyProgram) dotted(n *gotreesitter.Node) string {
	parts := []string{}
	for _, c := range p.kids(n) {
		switch p.typ(c) {
		case "identifier":
			parts = append(parts, p.ident(c))
		case "import_prefix": // relative: a module of the program's own package
			parts = append(parts, "")
		case "dotted_name":
			parts = append(parts, p.dotted(c))
		}
	}
	return strings.Join(parts, ".")
}

func (p *pyProgram) op(n *gotreesitter.Node, ctx pyCtx, op effects.CodeOp) {
	op.Cond, op.Line = ctx.cond, p.line(n)
	p.ops = append(p.ops, pyFoundOp{p.pos(n), op})
}

func (p *pyProgram) dyn(n *gotreesitter.Node, kind effects.DynamicKind, name string) {
	p.dynamic = append(p.dynamic, pyFoundDynamic{p.pos(n), kind, name, p.line(n)})
}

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
	if scope.global[name] {
		for scope.parent != nil {
			scope = scope.parent
		}
	}
	b := scope.binding(name)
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
				s.binding(name).conflict = true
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

// ---- names of the standard library ----

var pyEvaluators = map[string]bool{"builtins.exec": true, "builtins.eval": true, "builtins.compile": true}

// pyRenames maps other spellings of a module or a member to the one the sinks
// use. A more specific entry comes first.
var pyRenames = [][2]string{
	{"six.moves.urllib.request", "urllib.request"}, {"six.moves.builtins", "builtins"}, {"six.moves.http_client", "http.client"},
	{"posixpath", "os.path"}, {"ntpath", "os.path"}, {"posix", "os"}, {"nt", "os"},
	{"io.open", "builtins.open"}, {"_io.open", "builtins.open"}, {"codecs.open", "builtins.open"},
	{"io.FileIO", "builtins.open"}, {"_io.FileIO", "builtins.open"},
	{"__builtin__", "builtins"}, {"builtins.__builtins__", "builtins"}, {"builtins.__builtin__", "builtins"},
	{"pathlib.PosixPath", "pathlib.Path"}, {"pathlib.WindowsPath", "pathlib.Path"}, {"pathlib.PurePath", "pathlib.Path"},
	{"pathlib.PurePosixPath", "pathlib.Path"}, {"pathlib.PureWindowsPath", "pathlib.Path"},
	{"urllib2", "urllib.request"}, {"httplib", "http.client"},
	{"requests.api", "requests"}, {"requests.sessions.Session", "requests.Session"}, {"requests.session", "requests.Session"},
	{"builtins.__import__", "importlib.__import__"},
}

func pyCanonical(name string) string {
	for _, r := range pyRenames {
		if name == r[0] || strings.HasPrefix(name, r[0]+".") {
			return r[1] + name[len(r[0]):]
		}
	}
	return name
}

// pyReexports are modules that other standard modules hold as an attribute:
// shutil.os is os.
var pyReexports = map[string]bool{"os": true, "sys": true, "subprocess": true, "shutil": true, "socket": true, "builtins": true, "io": true}

var pyReexporters = map[string]bool{"shutil": true, "subprocess": true, "pathlib": true, "socket": true, "tempfile": true, "glob": true,
	"os": true, "urllib.request": true, "http.client": true, "importlib": true, "platform": true, "inspect": true, "logging": true,
	"random": true, "pty": true, "zipfile": true, "tarfile": true, "codecs": true, "webbrowser": true, "uuid": true, "ctypes": true}

var pyHTTPVerbs = map[string]bool{"get": true, "post": true, "put": true, "delete": true, "patch": true, "head": true, "options": true}

// pyKnown are the members the reader knows, for a star import to find.
var pyKnown = func() map[string]bool {
	known := map[string]bool{}
	for module, members := range map[string]string{
		"os": "path environ getenv getcwd chdir fspath fsencode fsdecode open remove unlink rmdir removedirs rename replace system popen " +
			"execv execve execvp execvpe execl execlp execle execlpe spawnv spawnve spawnvp spawnvpe spawnl spawnle spawnlp spawnlpe " +
			"posix_spawn posix_spawnp startfile",
		"os.path":        "join expanduser expandvars abspath normpath realpath dirname basename",
		"shutil":         "rmtree move copy copy2 copyfile copytree",
		"subprocess":     "run Popen call check_call check_output getoutput getstatusoutput",
		"socket":         "socket create_connection",
		"requests":       "get post put delete patch head options request Session",
		"httpx":          "get post put delete patch head options request stream Client AsyncClient",
		"aiohttp":        "ClientSession request",
		"urllib.request": "urlopen urlretrieve Request build_opener",
		"http.client":    "HTTPConnection HTTPSConnection",
		"pathlib":        "Path",
		"importlib":      "import_module",
		"ctypes":         "CDLL PyDLL WinDLL OleDLL cdll windll oledll pydll pythonapi",
		"builtins":       "open exec eval compile getattr vars globals str bytes",
		"base64":         "b64decode standard_b64decode urlsafe_b64decode",
		"pty":            "spawn",
		"sys":            "argv modules executable",
	} {
		for _, m := range strings.Fields(members) {
			known[module+"."+m] = true
		}
	}
	return known
}()

// pyOpenFlags are the flags of os.open, by their Linux values.
var pyOpenFlags = map[string]int64{"O_RDONLY": 0, "O_WRONLY": 1, "O_RDWR": 2, "O_CREAT": 0o100, "O_EXCL": 0o200, "O_NOCTTY": 0o400,
	"O_TRUNC": 0o1000, "O_APPEND": 0o2000, "O_NONBLOCK": 0o4000, "O_DSYNC": 0o10000, "O_SYNC": 0o4010000, "O_DIRECTORY": 0o200000,
	"O_NOFOLLOW": 0o400000, "O_CLOEXEC": 0o2000000, "O_BINARY": 0, "O_TEXT": 0}

// constant is the value of a dotted name: a constant of the standard library, or
// the name itself.
func (x *pyReader) constant(name string) pyValue {
	switch name {
	case "os.sep", "os.path.sep":
		return pyString("/")
	case "os.curdir", "os.path.curdir":
		return pyString(".")
	case "os.pardir", "os.path.pardir":
		return pyString("..")
	case "sys.executable":
		return pyString("python3")
	case "sys.argv":
		return x.argv()
	case "builtins.__file__":
		if x.src.File == "" {
			return pyValue{}
		}
		return pyString(x.src.File)
	}
	if flag, ok := strings.CutPrefix(name, "os.O_"); ok {
		if n, ok := pyOpenFlags["O_"+flag]; ok {
			return pyValue{kind: pyInt, n: n}
		}
	}
	return pyName(name)
}

// argv is sys.argv: CodeSource.Args starts at sys.argv[1]. It ends at the
// first word that may be no argument or several.
func (x *pyReader) argv() pyValue {
	v := pyValue{kind: pySeq, items: make([]pyValue, 1, len(x.src.Args)+1)}
	if x.src.File != "" {
		v.items[0] = pyString(x.src.File)
	}
	for i, w := range x.src.Args {
		if w.Glob || !w.Static && !w.Quoted {
			v.open = true
			break
		}
		if s, ok := argWordStatic(x.src.Args, i); ok {
			v.items = append(v.items, pyString(s))
		} else {
			v.items = append(v.items, pyValue{})
		}
	}
	if !x.spend(16 * len(v.items)) {
		return pyValue{}
	}
	return v
}

// attr is the value of v.name.
func (p *pyProgram) attr(v pyValue, name string) pyValue {
	switch v.kind {
	case pyRef:
		if name == "__dict__" {
			return pyName(v.s + ".__dict__")
		}
		if pyReexports[name] && pyReexporters[v.s] && name != v.s {
			return pyName(name)
		}
		if len(v.s) > MaxBodyBytes/16 {
			return pyValue{} // a.a.a.a...: no known name is that long
		}
		return p.constant(pyCanonical(v.s + "." + name))
	case pyPath:
		switch name {
		case "parent":
			return p.dir(v)
		case "name":
			if s := path.Base(v.s); v.s != pyHome && s != "." && s != "/" {
				return pyString(s)
			}
			return pyValue{}
		}
	case pyUnknown, pyNone, pyPrefix:
		return pyValue{}
	}
	return pyValue{kind: pyBound, s: name, v: &v}
}

func (p *pyProgram) dir(v pyValue) pyValue {
	s, ok := v.text()
	if !ok || s == pyHome || strings.HasPrefix(path.Base(s), "..") {
		return pyValue{}
	}
	return pyValue{kind: v.kind, s: path.Dir(s)}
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
				case pySocket, pyClient: // __enter__ returns the object itself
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

// ---- constant folding ----

var pyBraces = strings.NewReplacer("{{", "{", "}}", "}")

// str folds one string token. A template string (t"") is an object, not a
// string, and never folds.
func (p *pyProgram) str(n *gotreesitter.Node, ctx pyCtx) pyValue {
	kids := p.kids(n)
	if len(kids) < 2 {
		return pyValue{}
	}
	start := nodeText(kids[0], p.text)
	prefix := strings.ToLower(start[:strings.IndexAny(start+`"`, `"'`)])
	raw, bytes, format, template := strings.Contains(prefix, "r"), strings.Contains(prefix, "b"),
		strings.Contains(prefix, "f"), strings.Contains(prefix, "t")

	parts := []pyValue{{kind: pyStr, raw: bytes}}
	at := int(kids[0].EndByte())
	literal := func(end int) {
		if end <= at || end > len(p.text) {
			return
		}
		s, ok := string(p.text[at:end]), true
		if format {
			s = pyBraces.Replace(s)
		}
		if !raw {
			s, ok = pyUnescape(s, bytes)
		}
		if ok {
			parts = append(parts, pyValue{kind: pyStr, raw: bytes, s: s})
		} else {
			parts = append(parts, pyValue{})
		}
	}
	for _, c := range kids[1 : len(kids)-1] {
		if p.typ(c) != "interpolation" {
			continue
		}
		literal(int(c.StartByte()))
		at = int(c.EndByte())
		var v pyValue
		plain := true
		seen := false
		for _, part := range p.kids(c) {
			switch t := p.typ(part); {
			case t == "type_conversion":
				plain = plain && nodeText(part, p.text) == "!s"
			case t == "format_specifier":
				plain = false
				p.visit(part, ctx)
			case t == "=":
				plain = false
			case part.IsNamed() && !seen:
				seen = true
				v = p.visit(part, ctx)
			}
		}
		if !plain {
			v = pyValue{}
		}
		parts = append(parts, pyFormatted(v))
	}
	literal(int(kids[len(kids)-1].StartByte()))
	if template {
		return pyValue{}
	}
	return p.concat(parts...)
}

// pyFormatted is str(v).
func pyFormatted(v pyValue) pyValue {
	switch v.kind {
	case pyInt:
		return pyString(strconv.FormatInt(v.n, 10))
	case pyPath:
		return pyString(v.s)
	case pyStr:
		if !v.raw {
			return v
		}
	case pyPrefix:
		return v
	}
	return pyValue{}
}

// concat is a + b + ... for strings. What follows an unknown part is lost; what
// comes before it is kept as a prefix.
func (p *pyProgram) concat(parts ...pyValue) pyValue {
	if len(parts) == 0 || parts[0].kind != pyStr && parts[0].kind != pyPrefix {
		return pyValue{}
	}
	out, size := pyValue{kind: pyStr, raw: parts[0].raw}, 0
	for i, v := range parts {
		if v.kind == pyStr && v.raw != out.raw {
			return pyValue{} // TypeError
		}
		if v.kind != pyStr {
			out.kind = pyPrefix
			if v.kind == pyPrefix {
				i++
			}
			parts = parts[:i]
			break
		}
	}
	for _, v := range parts {
		size += len(v.s)
	}
	if !p.spend(size) {
		return pyValue{}
	}
	var b strings.Builder
	b.Grow(size)
	for _, v := range parts {
		b.WriteString(v.s)
	}
	out.s = b.String()
	return out
}

// pyUnescape decodes the escapes of a string or bytes literal. ok is false for
// one that Python refuses, and for \N{name}, which is not read here.
func pyUnescape(s string, bytes bool) (string, bool) {
	if !strings.Contains(s, `\`) {
		return s, true
	}
	var b strings.Builder
	put := func(r rune) bool {
		if bytes {
			b.WriteByte(byte(r))
			return true
		}
		if r > utf8.MaxRune || r >= 0xD800 && r <= 0xDFFF {
			return false
		}
		b.WriteRune(r)
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		digits := 0
		switch c := s[i]; c {
		case '\n':
		case '\\', '\'', '"':
			b.WriteByte(c)
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case '0', '1', '2', '3', '4', '5', '6', '7':
			r := rune(0)
			j := i
			for ; j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7'; j++ {
				r = r*8 + rune(s[j]-'0')
			}
			i = j - 1
			put(r)
		case 'x':
			digits = 2
		case 'u':
			digits = 4
		case 'U':
			digits = 8
		case 'N':
			digits = -1
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
		if digits == 0 {
			continue
		}
		if bytes && s[i] != 'x' {
			b.WriteByte('\\')
			b.WriteByte(s[i])
			continue
		}
		if digits < 0 || i+digits >= len(s) {
			return "", false
		}
		r, err := strconv.ParseUint(s[i+1:i+1+digits], 16, 32)
		if err != nil || r > utf8.MaxRune || !put(rune(r)) {
			return "", false
		}
		i += digits
	}
	return b.String(), true
}

func (p *pyProgram) seq(n *gotreesitter.Node, kids []*gotreesitter.Node, ctx pyCtx) pyValue {
	out := pyValue{kind: pySeq}
	for _, c := range kids {
		if !c.IsNamed() {
			continue
		}
		splat := p.typ(c) == "list_splat"
		if splat {
			if in := p.named(c); len(in) == 1 {
				c = in[0]
			}
		}
		v := p.visit(c, ctx)
		switch {
		case out.open:
		case !splat:
			out.items = append(out.items, v)
		case v.kind == pySeq:
			if !p.spend(16 * len(v.items)) {
				return pyValue{}
			}
			out.items, out.open = append(out.items, v.items...), v.open
		default:
			out.open = true
		}
	}
	if p.typ(n) == "set" {
		return pyValue{}
	}
	return out
}

func (p *pyProgram) dict(kids []*gotreesitter.Node, ctx pyCtx) pyValue {
	out := pyValue{kind: pyDict}
	for _, c := range kids {
		if !c.IsNamed() {
			continue
		}
		parts := p.named(c)
		if p.typ(c) != "pair" || len(parts) != 2 {
			p.visit(c, ctx)
			out.open = true
			continue
		}
		k, v := p.visit(parts[0], ctx), p.visit(parts[1], ctx)
		if k.kind != pyStr || k.raw {
			out.open = out.open || k.kind == pyUnknown
			continue
		}
		out.keys, out.items = append(out.keys, k.s), append(out.items, v)
	}
	return out
}

func (p *pyProgram) subscript(kids []*gotreesitter.Node, ctx pyCtx) pyValue {
	if len(kids) < 4 {
		p.visitAll(kids, ctx)
		return pyValue{}
	}
	obj := p.visit(kids[0], ctx)
	if len(kids) > 4 {
		p.visitAll(kids[1:], ctx)
		return pyValue{}
	}
	if p.typ(kids[2]) == "slice" {
		return p.slice(obj, kids[2], ctx)
	}
	index := p.visit(kids[2], ctx)
	name, isName := index.s, index.kind == pyStr && !index.raw
	switch {
	case obj.kind == pySeq && index.kind == pyInt:
		i := index.n
		if i < 0 && !obj.open {
			i += int64(len(obj.items))
		}
		if i >= 0 && i < int64(len(obj.items)) {
			return obj.items[i]
		}
	case obj.kind == pyDict && isName && !obj.open:
		v, _ := obj.key(name)
		return v
	case obj.kind == pyRef && isName:
		switch {
		case obj.s == "os.environ":
			return p.env(name)
		case obj.s == "sys.modules":
			return pyName(pyCanonical(name))
		case obj.s == "builtins.globals()":
			return p.lookup(name, ctx)
		case obj.s == "builtins": // __builtins__ is a dict outside __main__
			return p.attr(obj, name)
		case strings.HasSuffix(obj.s, ".__dict__"):
			return p.attr(pyName(strings.TrimSuffix(obj.s, ".__dict__")), name)
		}
	}
	return pyValue{}
}

func (p *pyProgram) slice(obj pyValue, n *gotreesitter.Node, ctx pyCtx) pyValue {
	bounds, colons := [2]int64{0, int64(len(obj.items))}, 0
	known := obj.kind == pySeq
	for _, c := range p.kids(n) {
		if !c.IsNamed() {
			colons++
			continue
		}
		v := p.visit(c, ctx)
		if v.kind != pyInt || v.n < 0 || colons > 1 || colons == 1 && obj.open {
			known = false
			continue
		}
		bounds[colons] = min(v.n, int64(len(obj.items)))
	}
	if !known || colons > 1 || bounds[0] > bounds[1] {
		return pyValue{}
	}
	return pyValue{kind: pySeq, open: obj.open, items: obj.items[bounds[0]:bounds[1]:bounds[1]]}
}

func (p *pyProgram) binary(kids []*gotreesitter.Node, ctx pyCtx) pyValue {
	if len(kids) != 3 {
		p.visitAll(kids, ctx)
		return pyValue{}
	}
	a, b := p.visit(kids[0], ctx), p.visit(kids[2], ctx)
	switch p.typ(kids[1]) {
	case "+":
		if a.kind == pySeq && b.kind == pySeq && !a.open {
			if !p.spend(16 * (len(a.items) + len(b.items))) {
				return pyValue{}
			}
			items := append(append(make([]pyValue, 0, len(a.items)+len(b.items)), a.items...), b.items...)
			return pyValue{kind: pySeq, open: b.open, items: items}
		}
		if a.kind == pyInt && b.kind == pyInt {
			return pyValue{kind: pyInt, n: a.n + b.n}
		}
		return p.concat(a, b)
	case "|":
		if a.kind == pyInt && b.kind == pyInt {
			return pyValue{kind: pyInt, n: a.n | b.n}
		}
	case "/":
		if a.kind == pyPath || b.kind == pyPath {
			return p.joined(pyPath, []pyValue{a, b})
		}
	case "%":
		if a.kind == pyStr && !a.raw {
			args := []pyValue{b}
			if b.kind == pySeq {
				args = b.items
			}
			return p.percent(a.s, args)
		}
	}
	return pyValue{}
}

// percent is s % args for %s, %d and %%.
func (p *pyProgram) percent(s string, args []pyValue) pyValue {
	var out []pyValue
	for {
		text, rest, found := strings.Cut(s, "%")
		out = append(out, pyString(text))
		if !found {
			return p.concat(out...)
		}
		switch {
		case strings.HasPrefix(rest, "%"):
			out = append(out, pyString("%"))
		case rest != "" && (rest[0] == 's' || rest[0] == 'd') && len(args) > 0:
			out = append(out, pyFormatted(args[0]))
			args = args[1:]
		default:
			return p.concat(append(out, pyValue{})...)
		}
		s = rest[1:]
	}
}

// format is s.format(args) for plain {}, {0} and {name} fields.
func (p *pyProgram) format(s string, args pyArgs) pyValue {
	out, next := []pyValue{pyString("")}, 0
	for s != "" {
		i := strings.IndexAny(s, "{}")
		if i < 0 {
			out = append(out, pyString(s))
			break
		}
		out = append(out, pyString(s[:i]))
		if strings.HasPrefix(s[i+1:], s[i:i+1]) { // {{ and }}
			out, s = append(out, pyString(s[i:i+1])), s[i+2:]
			continue
		}
		field, rest, ok := strings.Cut(s[i+1:], "}")
		if s[i] == '}' || !ok || strings.ContainsAny(field, "!:.[{") {
			out = append(out, pyValue{})
			break
		}
		var v pyValue
		if n, err := strconv.Atoi(field); field == "" || err == nil {
			if field == "" {
				n, next = next, next+1
			}
			v, _ = args.at(n)
		} else {
			v, _ = args.at(-1, field)
		}
		out, s = append(out, pyFormatted(v)), rest
	}
	return p.concat(out...)
}

// joined joins path parts the way os.path.join and pathlib do: an absolute part
// starts again.
func (p *pyProgram) joined(kind pyKind, parts []pyValue) pyValue {
	texts, size := make([]string, 0, len(parts)), 0
	for _, v := range parts {
		s, ok := v.text()
		if !ok {
			return pyValue{}
		}
		if strings.HasPrefix(s, pyHome) {
			texts = texts[:0]
		}
		texts = append(texts, s)
		size += len(s) + 1
	}
	if !p.spend(size) {
		return pyValue{}
	}
	s := joinPathParts(texts)
	if s == "" {
		s = "."
	}
	if len(texts) > 0 && strings.HasPrefix(texts[0], pyHome) && !strings.HasPrefix(s, "/") && !strings.HasPrefix(s, pyHome) {
		return pyValue{} // .. above a home that is not known
	}
	return pyValue{kind: kind, s: s}
}

// expandUser is os.path.expanduser.
func (x *pyReader) expandUser(s string) (string, bool) {
	switch {
	case !strings.HasPrefix(s, "~"):
		return s, true
	case s == "~" || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`):
		return expandTilde(s, x.home()), true
	}
	return "", false // the home of another user
}

func (x *pyReader) env(name string) pyValue {
	if name == "HOME" || name == "USERPROFILE" {
		return pyString(x.home())
	}
	return pyValue{}
}

var pyEnvRef = regexp.MustCompile(`\$(\w+|\{[^}]*\})`)

func (x *pyReader) expandVars(s string) (string, bool) {
	ok := true
	s = pyEnvRef.ReplaceAllStringFunc(s, func(ref string) string {
		if v := x.env(strings.Trim(ref, "${}")); v.kind == pyStr {
			return v.s
		}
		ok = false
		return ref
	})
	return s, ok && x.spend(len(s))
}

// ---- calls ----

type pyArg struct {
	name string
	pyValue
}

// pyArgs are the arguments of one call.
type pyArgs struct {
	pos    []pyValue
	named  []pyArg
	more   bool // *args of unknown length follow pos
	others bool // **kwargs of unknown content
	first  *gotreesitter.Node
}

// at is the argument at position i, or the one called one of names. present
// says that the call passes it, or may pass it.
func (a pyArgs) at(i int, names ...string) (v pyValue, present bool) {
	if i >= 0 && i < len(a.pos) {
		return a.pos[i], true
	}
	for _, name := range names {
		for _, n := range a.named {
			if n.name == name {
				return n.pyValue, true
			}
		}
	}
	return pyValue{}, a.others || i >= 0 && a.more
}

func (p *pyProgram) args(n *gotreesitter.Node, ctx pyCtx) pyArgs {
	var out pyArgs
	if p.typ(n) != "argument_list" { // f(x for x in y)
		p.visit(n, ctx)
		out.pos, out.first = []pyValue{{}}, n
		return out
	}
	for _, c := range p.kids(n) {
		if !c.IsNamed() {
			continue
		}
		kids := p.kids(c)
		if out.first == nil && (p.typ(c) != "keyword_argument" || len(kids) == 3 && p.ident(kids[0]) == "source") {
			out.first = c // the source text of exec, eval and compile
		}
		switch p.typ(c) {
		case "keyword_argument":
			if len(kids) == 3 {
				out.named = append(out.named, pyArg{p.ident(kids[0]), p.visit(kids[2], ctx)})
			}
		case "list_splat":
			v := p.visit(kids[len(kids)-1], ctx)
			if v.kind != pySeq {
				out.more = true
			} else if !out.more && p.spend(16*len(v.items)) {
				out.pos, out.more = append(out.pos, v.items...), v.open
			}
		case "dictionary_splat":
			v := p.visit(kids[len(kids)-1], ctx)
			if v.kind != pyDict || v.open {
				out.others = true
			} else if p.spend(16 * len(v.keys)) {
				for i, k := range v.keys {
					out.named = append(out.named, pyArg{k, v.items[i]})
				}
			}
		default:
			v := p.visit(c, ctx)
			if !out.more {
				out.pos = append(out.pos, v)
			}
		}
	}
	return out
}

func (p *pyProgram) call(n *gotreesitter.Node, kids []*gotreesitter.Node, ctx pyCtx) pyValue {
	if len(kids) < 2 {
		return pyValue{}
	}
	f := p.visit(kids[0], ctx)
	args := p.args(kids[len(kids)-1], ctx)
	if p.stop != effects.CodeStopNone {
		return pyValue{}
	}
	switch f.kind {
	case pyBound:
		return p.method(n, *f.v, f.s, args, ctx)
	case pyRef:
		return p.callName(n, f.s, args, ctx)
	}
	// context.wrap_socket(s): s stays the socket.
	if p.typ(kids[0]) == "attribute" {
		if parts := p.kids(kids[0]); p.ident(parts[len(parts)-1]) == "wrap_socket" {
			if v, _ := args.at(0, "sock"); v.kind == pySocket {
				return v
			}
		}
	}
	return pyValue{}
}

// file records an operation on a file when its path is known.
func (p *pyProgram) file(n *gotreesitter.Node, ctx pyCtx, kind effects.CodeOpKind, v pyValue) {
	s, ok := v.text()
	if !ok || s == "" {
		return
	}
	absolute := func() bool {
		return strings.HasPrefix(s, pyHome) || strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) || len(s) > 1 && s[1] == ':'
	}
	if p.chdirSeen && !absolute() {
		if !p.chdirKnown || ctx.scope.inFunction() {
			return // a function may run before or after the chdir
		}
		s = joinPathParts([]string{p.chdir, s})
	}
	switch {
	case strings.HasPrefix(s, pyHome):
		s = "~" + s[len(pyHome):]
	case strings.HasPrefix(s, "~"):
		s = "./" + s // open() does not expand ~: this is a file of that name
	}
	if strings.IndexByte(s, 0) >= 0 {
		return // ValueError: embedded null byte
	}
	p.op(n, ctx, effects.CodeOp{Kind: kind, Path: s})
}

// opened records open(path, mode); a mode that is not known proves nothing.
func (p *pyProgram) opened(n *gotreesitter.Node, ctx pyCtx, file, mode pyValue, hasMode bool) {
	kind := effects.CodeOpFileRead
	if hasMode {
		if mode.kind != pyStr {
			return
		}
		switch {
		case strings.Contains(mode.s, "a"):
			kind = effects.CodeOpFileAppend
		case strings.ContainsAny(mode.s, "wx+"):
			kind = effects.CodeOpFileWrite
		}
	}
	p.file(n, ctx, kind, file)
}

func (p *pyProgram) moved(n *gotreesitter.Node, ctx pyCtx, from, to pyValue) {
	p.file(n, ctx, effects.CodeOpFileDelete, from)
	p.file(n, ctx, effects.CodeOpFileWrite, to)
}

func (p *pyProgram) shell(n *gotreesitter.Node, ctx pyCtx, v pyValue) {
	s, ok := v.text()
	if ok && s != "" && p.spend(len(s)) {
		p.op(n, ctx, effects.CodeOp{Kind: effects.CodeOpShell, Shell: strings.ReplaceAll(s, pyHome, "$HOME")})
	}
}

// exec records a child process. program, when set, replaces argv[0].
func (p *pyProgram) exec(n *gotreesitter.Node, ctx pyCtx, program *pyValue, argv pyValue) {
	if argv.kind != pySeq || argv.open || len(argv.items) == 0 || !p.spend(16*len(argv.items)) {
		return
	}
	words := make([]string, len(argv.items))
	for i, v := range argv.items {
		if i == 0 && program != nil {
			v = *program
		}
		s, ok := v.text()
		if !ok {
			return
		}
		words[i] = strings.ReplaceAll(s, pyHome, "~")
	}
	if words[0] != "" {
		p.op(n, ctx, effects.CodeOp{Kind: effects.CodeOpExec, Argv: words})
	}
}

// process is subprocess.run and its siblings.
func (p *pyProgram) process(n *gotreesitter.Node, ctx pyCtx, args pyArgs) {
	cmd, _ := args.at(0, "args")
	var program *pyValue
	if exe, has := args.at(2, "executable"); has && exe.kind != pyNone && !args.more && !args.others {
		program = &exe
	}
	shell, known := false, true
	if v, has := args.at(8, "shell"); has {
		shell, known = v.truth()
	}
	s, isText := cmd.text()
	switch {
	case !known && isText && strings.ContainsAny(s, " \t\n;|&"):
		// No program has such a name, so the call works only with a shell.
		p.shell(n, ctx.branch(), cmd)
	case !known && !isText:
		p.exec(n, ctx.branch(), program, cmd)
	case !known:
	case shell && cmd.kind == pySeq:
		if len(cmd.items) > 0 { // sh -c items[0], and the others are $0, $1, ...
			p.shell(n, ctx, cmd.items[0])
		}
	case shell:
		p.shell(n, ctx, cmd)
	case isText:
		p.exec(n, ctx, program, pyValue{kind: pySeq, items: []pyValue{cmd}})
	default:
		p.exec(n, ctx, program, cmd)
	}
}

// connect records a connection to the (host, port) tuple v.
func (p *pyProgram) connect(n *gotreesitter.Node, ctx pyCtx, v pyValue) {
	if v.kind == pySeq && len(v.items) >= 2 {
		p.connectTo(n, ctx, v.items[0], v.items[1])
	}
}

func (p *pyProgram) connectTo(n *gotreesitter.Node, ctx pyCtx, host, port pyValue) {
	s, ok := host.text()
	if !ok || s == "" {
		return
	}
	switch {
	case port.kind == pyInt:
		s = net.JoinHostPort(s, strconv.FormatInt(port.n, 10))
	case port.kind == pyStr && port.s != "":
		s = net.JoinHostPort(s, port.s)
	}
	p.op(n, ctx, effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: s})
}

// http records a request. Of a URL that ends in an unknown part, the scheme, the
// host and the known part of the path are still proved.
func (p *pyProgram) http(n *gotreesitter.Node, ctx pyCtx, base string, v pyValue) {
	if v.kind == pyReq {
		v = *v.v
	}
	s, ok := v.text()
	if !ok {
		if v.kind != pyPrefix {
			return
		}
		s = v.s
	}
	if s = strings.TrimSpace(s); base != "" && !strings.Contains(s, "://") {
		s = strings.TrimSuffix(base, "/") + "/" + strings.TrimPrefix(s, "/")
	}
	_, rest, found := strings.Cut(s, "://")
	if !found {
		return
	}
	if v.kind == pyPrefix {
		if !strings.ContainsAny(rest, "/?#") {
			return // the host itself may go on
		}
		if i := strings.IndexAny(s, "?#"); i >= 0 {
			s = s[:i]
		}
	}
	if p.spend(len(s)) {
		p.op(n, ctx, effects.CodeOp{Kind: effects.CodeOpHTTP, URL: strings.ReplaceAll(s, pyHome, "~")})
	}
}

// urlopen also opens file: URLs, which read a local file.
func (p *pyProgram) urlopen(n *gotreesitter.Node, ctx pyCtx, v pyValue) {
	u := v
	if u.kind == pyReq {
		u = *u.v
	}
	if s, ok := u.text(); ok && len(s) > 5 && strings.EqualFold(s[:5], "file:") {
		if parsed, err := url.Parse(strings.ReplaceAll(s, pyHome, "~")); err == nil {
			p.file(n, ctx, effects.CodeOpFileRead, pyString(parsed.Path))
		}
		return
	}
	p.http(n, ctx, "", v)
}

// run handles exec, eval and compile. A plain string constant is read as the
// program it is; any other text is a dynamic use, and is read too when it folds.
func (p *pyProgram) run(n *gotreesitter.Node, ctx pyCtx, name string, args pyArgs) pyValue {
	v, present := args.at(0, "source")
	if !present {
		return pyValue{}
	}
	if name != "compile" && v.kind == pyCode {
		v = *v.v
	}
	plain := args.first != nil && p.isPlain(args.first) && v.kind != pyUnknown
	if !plain {
		p.dyn(n, effects.DynamicEval, name)
	}
	if name == "compile" {
		if v.kind != pyStr {
			return pyValue{}
		}
		return pyValue{kind: pyCode, v: &v}
	}
	if v.kind != pyStr {
		return pyValue{}
	}
	code, read := v.s, false
	if name == "eval" {
		code = strings.TrimLeft(code, " \t")
	}
	if p.inner < pyMaxInner && p.level+1 < MaxDepth {
		p.inner++
		// exec honors the coding cookie of a bytes object.
		stop := p.read(code, v.raw, &pyCall{ctx, p.pos(n), p.line(n)}, p.level+1)
		p.cookieLine = 0
		read = stop == effects.CodeStopNone
	}
	if plain && !read {
		p.dyn(n, effects.DynamicEval, name)
	}
	return pyValue{}
}

// isPlain reports a literal constant: nothing in it is computed.
func (p *pyProgram) isPlain(n *gotreesitter.Node) bool {
	switch p.typ(n) {
	case "integer", "float", "true", "false", "none":
		return true
	case "string", "concatenated_string", "parenthesized_expression", "keyword_argument":
		for i, c := range p.kids(n) {
			switch p.typ(c) {
			case "interpolation":
				return false
			case "string_start", "string_content", "string_end":
			default:
				if c.IsNamed() && (i != 0 || p.typ(n) != "keyword_argument") && !p.isPlain(c) {
					return false
				}
			}
		}
		return true
	}
	return false
}

// callName is a call of a function or class known by name.
func (p *pyProgram) callName(n *gotreesitter.Node, name string, args pyArgs, ctx pyCtx) pyValue {
	a0, _ := args.at(0)
	text0, isText0 := a0.text()
	module, member := "", name
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		module, member = name[:i], name[i+1:]
	}
	switch module {
	case "subprocess":
		switch member {
		case "run", "Popen", "call", "check_call", "check_output":
			p.process(n, ctx, args)
		case "getoutput", "getstatusoutput":
			v, _ := args.at(0, "cmd")
			p.shell(n, ctx, v)
		}
		return pyValue{}
	case "os.environ":
		if member == "get" && a0.kind == pyStr {
			return p.env(a0.s)
		}
		return pyValue{}
	case "os":
		return p.osCall(n, member, args, ctx)
	case "os.path":
		if v, ok := args.at(0, "path"); ok {
			text0, isText0 = v.text()
		}
		if member == "join" {
			if args.more || args.others || len(args.pos) == 0 {
				return pyValue{}
			}
			return p.joined(pyStr, args.pos)
		}
		if !isText0 {
			return pyValue{}
		}
		var ok bool
		switch member {
		case "expanduser":
			text0, ok = p.expandUser(text0)
		case "expandvars":
			text0, ok = p.expandVars(text0)
		case "normpath", "abspath", "realpath":
			return p.joined(pyStr, []pyValue{pyString(text0)})
		case "dirname":
			if !strings.Contains(text0, "/") {
				return pyString("")
			}
			return p.dir(pyString(text0))
		case "basename":
			if text0 == pyHome {
				return pyValue{}
			}
			return pyString(text0[strings.LastIndexByte(text0, '/')+1:])
		default:
			ok = false
		}
		if ok {
			return pyString(text0)
		}
		return pyValue{}
	case "shutil":
		from, _ := args.at(0, "src", "path")
		to, _ := args.at(1, "dst")
		switch member {
		case "rmtree":
			p.file(n, ctx, effects.CodeOpFileDelete, from)
		case "move":
			p.moved(n, ctx, from, to)
		case "copy", "copy2", "copyfile", "copytree":
			p.file(n, ctx, effects.CodeOpFileRead, from)
			p.file(n, ctx, effects.CodeOpFileWrite, to)
		}
		return pyValue{}
	case "requests", "httpx":
		switch {
		case pyHTTPVerbs[member]:
			v, _ := args.at(0, "url")
			p.http(n, ctx, "", v)
		case member == "request" || member == "stream":
			v, _ := args.at(1, "url")
			p.http(n, ctx, "", v)
		case member == "Session" || member == "Client" || member == "AsyncClient":
			base, _ := args.at(-1, "base_url")
			return pyClientOf(base)
		}
		return pyValue{}
	}

	switch name {
	case "builtins.open":
		file, _ := args.at(0, "file", "name", "filename")
		mode, has := args.at(1, "mode")
		p.opened(n, ctx, file, mode, has)
	case "builtins.exec", "builtins.eval", "builtins.compile":
		return p.run(n, ctx, member, args)
	case "builtins.getattr":
		v, _ := args.at(1)
		if args.more || !p.isPlainArg(n, 1) {
			p.dyn(n, effects.DynamicComputedCall, "getattr")
		}
		if v.kind == pyStr && !v.raw {
			return p.attr(a0, v.s)
		}
	case "builtins.vars":
		if a0.kind == pyRef {
			return p.attr(a0, "__dict__")
		}
	case "builtins.globals":
		return pyName("builtins.globals()")
	case "builtins.str":
		if a0.kind == pyStr && a0.raw && len(args.pos) > 1 {
			return pyString(text0)
		}
		return pyFormatted(a0)
	case "builtins.bytes":
		if a0.kind == pyStr {
			a0.raw = true
			return a0
		}
	case "builtins.list", "builtins.tuple":
		if a0.kind == pySeq {
			return a0
		}
	case "importlib.__import__", "importlib.import_module":
		p.dyn(n, effects.DynamicComputedCall, member)
		v, _ := args.at(0, "name")
		if v.kind != pyStr {
			return pyValue{}
		}
		module := v.s
		from, _ := args.at(3, "fromlist")
		if some, known := from.truth(); member == "__import__" && (!some || !known) {
			module, _, _ = strings.Cut(module, ".")
		}
		if module == "ctypes" {
			p.dyn(n, effects.DynamicComputedCall, "ctypes")
		}
		return pyName(pyCanonical(module))
	case "pathlib.Path":
		if args.more {
			return pyValue{}
		}
		return p.joined(pyPath, args.pos)
	case "pathlib.Path.home":
		return pyValue{kind: pyPath, s: p.home()}
	case "pathlib.Path.cwd":
		return pyValue{kind: pyPath, s: "."}
	case "pty.spawn":
		if isText0 {
			a0 = pyValue{kind: pySeq, items: []pyValue{a0}}
		}
		p.exec(n, ctx, nil, a0)
	case "asyncio.create_subprocess_shell":
		v, _ := args.at(0, "cmd")
		p.shell(n, ctx, v)
	case "asyncio.create_subprocess_exec":
		p.exec(n, ctx, nil, pyValue{kind: pySeq, items: args.pos, open: args.more})
	case "asyncio.open_connection", "ftplib.FTP", "ftplib.FTP_TLS", "smtplib.SMTP", "smtplib.SMTP_SSL", "telnetlib.Telnet":
		host, _ := args.at(0, "host")
		var port pyValue
		if !strings.HasPrefix(name, "ftplib.") { // the second argument of FTP is the user
			port, _ = args.at(1, "port")
		}
		p.connectTo(n, ctx, host, port)
	case "socket.socket":
		return pyValue{kind: pySocket}
	case "socket.create_connection":
		v, _ := args.at(0, "address")
		p.connect(n, ctx, v)
		return pyValue{kind: pySocket}
	case "ssl.wrap_socket":
		if a0.kind == pySocket {
			return a0
		}
	case "urllib.request.urlopen":
		v, _ := args.at(0, "url")
		p.urlopen(n, ctx, v)
	case "urllib.request.urlretrieve":
		v, _ := args.at(0, "url")
		p.urlopen(n, ctx, v)
		to, _ := args.at(1, "filename")
		p.file(n, ctx, effects.CodeOpFileWrite, to)
	case "urllib.request.Request":
		v, _ := args.at(0, "url")
		return pyValue{kind: pyReq, v: &v}
	case "urllib.request.build_opener", "urllib3.PoolManager":
		return pyValue{kind: pyClient}
	case "http.client.HTTPConnection", "http.client.HTTPSConnection":
		host, _ := args.at(0, "host")
		s, ok := host.text()
		if !ok || s == "" {
			return pyValue{}
		}
		if port, has := args.at(1, "port"); has && port.kind == pyInt {
			s = net.JoinHostPort(s, strconv.FormatInt(port.n, 10))
		}
		if member == "HTTPSConnection" {
			return pyValue{kind: pyConn, s: "https://" + s}
		}
		return pyValue{kind: pyConn, s: "http://" + s}
	case "aiohttp.ClientSession":
		base, _ := args.at(0, "base_url")
		return pyClientOf(base)
	case "aiohttp.request", "urllib3.request":
		v, _ := args.at(1, "url")
		p.http(n, ctx, "", v)
	case "base64.b64decode", "base64.standard_b64decode", "base64.urlsafe_b64decode", "base64.decodebytes":
		enc := base64.StdEncoding
		if member == "urlsafe_b64decode" {
			enc = base64.URLEncoding
		}
		if a0.kind == pyStr && p.spend(len(a0.s)) {
			if b, err := enc.DecodeString(a0.s); err == nil {
				return pyValue{kind: pyStr, raw: true, s: string(b)}
			}
		}
	case "builtins.bytes.fromhex", "binascii.unhexlify":
		if a0.kind == pyStr && p.spend(len(a0.s)) {
			if b, err := hex.DecodeString(strings.ReplaceAll(a0.s, " ", "")); err == nil {
				return pyValue{kind: pyStr, raw: true, s: string(b)}
			}
		}
	}
	return pyValue{}
}

func pyClientOf(base pyValue) pyValue {
	v := pyValue{kind: pyClient}
	if base.kind == pyStr {
		v.s = base.s
	}
	return v
}

// isPlainArg reports that positional argument i of the call n is a constant.
func (p *pyProgram) isPlainArg(n *gotreesitter.Node, i int) bool {
	kids := p.kids(n)
	for _, c := range p.kids(kids[len(kids)-1]) {
		if !c.IsNamed() {
			continue
		}
		if i == 0 {
			return p.isPlain(c)
		}
		i--
	}
	return true // not passed
}

func (p *pyProgram) osCall(n *gotreesitter.Node, member string, args pyArgs, ctx pyCtx) pyValue {
	file, _ := args.at(0, "path", "src", "name", "filepath", "fd")
	switch member {
	case "system", "popen":
		v, _ := args.at(0, "command", "cmd")
		p.shell(n, ctx, v)
	case "startfile":
		p.exec(n, ctx, nil, pyValue{kind: pySeq, items: []pyValue{file}})
	case "remove", "unlink", "rmdir", "removedirs":
		p.file(n, ctx, effects.CodeOpFileDelete, file)
	case "rename", "replace", "renames":
		if member == "renames" {
			file, _ = args.at(0, "old")
		}
		to, _ := args.at(1, "dst", "new")
		p.moved(n, ctx, file, to)
	case "open":
		flags, has := args.at(1, "flags")
		switch {
		case has && flags.kind != pyInt:
		case flags.n&pyOpenFlags["O_APPEND"] != 0:
			p.file(n, ctx, effects.CodeOpFileAppend, file)
		case flags.n&(3|pyOpenFlags["O_CREAT"]|pyOpenFlags["O_TRUNC"]) != 0:
			p.file(n, ctx, effects.CodeOpFileWrite, file)
		default:
			p.file(n, ctx, effects.CodeOpFileRead, file)
		}
	case "execv", "execve", "execvp", "execvpe", "posix_spawn", "posix_spawnp":
		v, _ := args.at(1, "args", "argv")
		p.exec(n, ctx, &file, v)
	case "spawnv", "spawnve", "spawnvp", "spawnvpe":
		program, _ := args.at(1, "file", "path")
		v, _ := args.at(2, "args")
		p.exec(n, ctx, &program, v)
	case "execl", "execle", "execlp", "execlpe", "spawnl", "spawnle", "spawnlp", "spawnlpe":
		words := args.pos
		if strings.HasPrefix(member, "spawn") && len(words) > 0 {
			words = words[1:] // the mode
		}
		if strings.HasSuffix(member, "e") && len(words) > 0 {
			words = words[:len(words)-1] // the environment
		}
		if len(words) > 1 {
			p.exec(n, ctx, &words[0], pyValue{kind: pySeq, items: words[1:], open: args.more})
		}
	case "getenv":
		if v, _ := args.at(0, "key"); v.kind == pyStr {
			return p.env(v.s)
		}
	case "getcwd":
		return pyString(".")
	case "fspath", "fsencode", "fsdecode":
		if s, ok := file.text(); ok {
			return pyString(s)
		}
	case "chdir":
		s, ok := file.text()
		absolute := strings.HasPrefix(s, "/") || strings.HasPrefix(s, pyHome)
		p.chdirKnown = ok && !ctx.cond && (absolute || !p.chdirSeen || p.chdirKnown)
		if !absolute && p.chdirSeen {
			s = joinPathParts([]string{p.chdir, s})
		}
		p.chdir, p.chdirSeen = s, true
	}
	return pyValue{}
}

// method is a call of obj.name(args).
func (p *pyProgram) method(n *gotreesitter.Node, obj pyValue, name string, args pyArgs, ctx pyCtx) pyValue {
	a0, _ := args.at(0)
	switch obj.kind {
	case pyPath:
		to, _ := args.at(0, "target")
		switch name {
		case "read_text", "read_bytes":
			p.file(n, ctx, effects.CodeOpFileRead, obj)
		case "write_text", "write_bytes":
			p.file(n, ctx, effects.CodeOpFileWrite, obj)
		case "open":
			mode, has := args.at(0, "mode")
			p.opened(n, ctx, obj, mode, has)
		case "unlink", "rmdir":
			p.file(n, ctx, effects.CodeOpFileDelete, obj)
		case "rename", "replace":
			p.moved(n, ctx, obj, to)
			if s, ok := to.text(); ok {
				return pyValue{kind: pyPath, s: s}
			}
		case "joinpath":
			if !args.more {
				return p.joined(pyPath, append([]pyValue{obj}, args.pos...))
			}
		case "resolve", "absolute":
			return obj
		case "expanduser":
			if s, ok := p.expandUser(obj.s); ok {
				return pyValue{kind: pyPath, s: s}
			}
		case "as_posix", "__str__", "__fspath__":
			return pyString(obj.s)
		case "with_name":
			if dir := p.dir(obj); dir.kind == pyPath {
				return p.joined(pyPath, []pyValue{dir, a0})
			}
		}
	case pyStr:
		switch name {
		case "join":
			return p.join(obj, a0)
		case "format":
			if !obj.raw {
				return p.format(obj.s, args)
			}
		case "encode", "decode":
			if (name == "decode") != obj.raw {
				return pyValue{}
			}
			if enc, has := args.at(0, "encoding"); has {
				if _, ok := pyEncoding(enc.s); enc.kind != pyStr || !ok {
					return pyValue{}
				}
			}
			if s, ok := obj.text(); ok {
				return pyValue{kind: pyStr, raw: !obj.raw, s: s}
			}
		}
	case pySocket:
		switch name {
		case "connect", "connect_ex":
			v, _ := args.at(0, "address")
			p.connect(n, ctx, v)
		case "sendto":
			if len(args.pos) > 1 && !args.more {
				p.connect(n, ctx, args.pos[len(args.pos)-1])
			}
		}
	case pyConn:
		switch name {
		case "request", "putrequest":
			v, _ := args.at(1, "url")
			if _, ok := v.text(); !ok && v.kind != pyPrefix {
				v = pyValue{kind: pyPrefix} // the host is proved all the same
			}
			p.http(n, ctx, obj.s, v)
		case "connect":
			_, host, _ := strings.Cut(obj.s, "://")
			p.op(n, ctx, effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: host})
		}
	case pyClient:
		switch {
		case name == "open":
			p.urlopen(n, ctx, a0)
		case pyHTTPVerbs[name], name == "ws_connect":
			v, _ := args.at(0, "url")
			p.http(n, ctx, obj.s, v)
		case name == "request", name == "stream", name == "urlopen":
			v, _ := args.at(1, "url")
			p.http(n, ctx, obj.s, v)
		}
	}
	return pyValue{}
}

// join is sep.join(items).
func (p *pyProgram) join(sep, items pyValue) pyValue {
	if items.kind != pySeq {
		return pyValue{}
	}
	out := []pyValue{{kind: pyStr, raw: sep.raw}}
	for i, v := range items.items {
		if v.kind != pyStr {
			v = pyValue{}
		}
		if i > 0 {
			out = append(out, sep)
		}
		out = append(out, v)
	}
	if items.open {
		out = append(out, pyValue{})
	}
	return p.concat(out...)
}
