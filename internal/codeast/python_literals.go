// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/odvcencio/gotreesitter"
)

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
		"base64":         "b64decode standard_b64decode urlsafe_b64decode decodebytes",
		"codecs":         "decode",
		"binascii":       "unhexlify",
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
		if v.decoded {
			out.decoded = true
		}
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
	var hasStart, hasStop bool
	var step pyValue
	for _, c := range p.kids(n) {
		if !c.IsNamed() {
			colons++
			continue
		}
		v := p.visit(c, ctx)
		switch colons {
		case 0:
			hasStart = true
		case 1:
			hasStop = true
		case 2:
			step = v
		}
		if v.kind != pyInt || v.n < 0 || colons > 1 || colons == 1 && obj.open {
			known = false
			continue
		}
		bounds[colons] = min(v.n, int64(len(obj.items)))
	}
	if obj.kind == pyStr && colons == 2 && !hasStart && !hasStop && step.kind == pyInt && step.n == -1 {
		if strings.Contains(obj.s, pyHome) || !p.spend(len(obj.s)) {
			return pyValue{}
		}
		if obj.raw {
			b := []byte(obj.s)
			slices.Reverse(b)
			return pyValue{kind: pyStr, raw: true, decoded: obj.decoded, s: string(b)}
		}
		r := []rune(obj.s)
		slices.Reverse(r)
		return pyValue{kind: pyStr, decoded: obj.decoded, s: string(r)}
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
