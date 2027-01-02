// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"regexp"
	"slices"
	"sort"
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

func extractPython(src effects.CodeSource, timeoutMicros uint64) effects.CodeReading {
	return extractPythonDepth(src, timeoutMicros, 0)
}

func extractPythonDepth(src effects.CodeSource, timeoutMicros uint64, depth int) (reading effects.CodeReading) {
	stopped := func(stop effects.CodeStop) effects.CodeReading {
		return effects.CodeReading{Language: LangPython.String(), Stop: stop}
	}
	// As in parse: a panic over an untrusted body must not take the gateway down.
	defer func() {
		if recover() != nil {
			reading = stopped(effects.CodeStopUnread)
		}
	}()
	x := &pyReader{src: src, deadline: time.Now().Add(time.Duration(timeoutMicros) * time.Microsecond), decodeDepth: depth}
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
	pyFile   // open() write/append handle; n is op index in pyReader.ops
)

type pyValue struct {
	kind    pyKind
	raw     bool // pyStr: bytes
	open    bool // pySeq, pyDict: not all items are known
	decoded bool // pyStr: produced by static base64/hex decode
	checked bool // pyStr/pyCode: decoded eval pass already merged
	n       int64
	s       string
	v       *pyValue
	items   []pyValue
	keys    []string // pyDict, parallel to items
}

func pyString(s string) pyValue { return pyValue{kind: pyStr, s: s} }
func pyName(s string) pyValue   { return pyValue{kind: pyRef, s: s} }

func (v pyValue) same(o pyValue) bool {
	switch v.kind {
	case pyBool, pyInt, pyStr, pyPrefix, pyRef, pyPath, pySocket, pyConn, pyClient, pyFile:
		return v.kind == o.kind && v.raw == o.raw && v.decoded == o.decoded && v.n == o.n && v.s == o.s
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
	escaped     bool     // bound from another scope via global/nonlocal
	cur         *pyValue // latest straight-line value in curBlock
	curBlock    *pyBlock // block where cur was assigned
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
	src         effects.CodeSource
	deadline    time.Time
	decodeDepth int
	ops         []pyFoundOp
	dynamic     []pyFoundDynamic
	folded      int
	inner       int
	cookieLine  int
	stop        effects.CodeStop // set when the walk itself gives up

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
