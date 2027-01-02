// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

func jsModuleOf(source *jsNode) string {
	if spec, ok := jsLiteralKey(source); ok {
		return jsModule(spec)
	}
	return ""
}

// jsModule is the ref of a module this reader knows, or "".
func jsModule(spec string) string {
	switch spec = strings.TrimPrefix(spec, "node:"); spec {
	case "fs", "child_process", "http", "https", "net", "tls", "vm", "path", "os", "module", "util", "buffer":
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
	"Bun": "Bun", "Deno": "Deno", "URL": "URL", "Request": "Request", "atob": "atob", "Buffer": "Buffer",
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
	s                  string
	num, home, decoded bool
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
		out.decoded = out.decoded || v.decoded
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
	if ref == "atob" {
		if len(args) > 0 {
			if v, ok := j.fold(args[0]); ok && !v.num {
				if dec, ok := decodeBase64Literal(v.s); ok && j.spend(1+len(dec)/64) {
					return jsValue{s: dec, decoded: true}, true
				}
			}
		}
		return jsValue{}, false
	}
	if fn := e.child("function"); fn != nil && (fn.n.typ == "member_expression" || fn.n.typ == "subscript_expression") {
		if key, ok := j.key(fn); ok && key == "toString" {
			if obj := j.deref(fn.child("object")); obj != nil && obj.n.typ == "call_expression" && j.ref(obj.child("function")) == "Buffer.from" {
				if len(args) > 0 {
					enc, ok := j.fold(args[0])
					if !ok || enc.num {
						return jsValue{}, false
					}
					switch strings.ToLower(strings.TrimSpace(enc.s)) {
					case "utf8", "utf-8", "ascii", "latin1":
					default:
						return jsValue{}, false
					}
				}
				bArgs := j.args(obj)
				if len(bArgs) >= 2 {
					lit, ok1 := j.fold(bArgs[0])
					enc, ok2 := j.fold(bArgs[1])
					if ok1 && ok2 && !lit.num && !enc.num {
						var dec string
						var ok bool
						switch strings.ToLower(strings.TrimSpace(enc.s)) {
						case "base64", "base64url":
							dec, ok = decodeBase64Literal(lit.s)
						case "hex":
							dec, ok = decodeHexLiteral(lit.s)
						}
						if ok && j.spend(1+len(dec)/64) {
							return jsValue{s: dec, decoded: true}, true
						}
					}
				}
				return jsValue{}, false
			}
		}
	}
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
