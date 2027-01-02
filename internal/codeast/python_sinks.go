// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/odvcencio/gotreesitter"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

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
	p.fileData(n, ctx, kind, v, "")
}

func (p *pyProgram) fileData(n *gotreesitter.Node, ctx pyCtx, kind effects.CodeOpKind, v pyValue, data string) int {
	s, ok := v.text()
	if !ok || s == "" {
		return -1
	}
	absolute := func() bool {
		return strings.HasPrefix(s, pyHome) || strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) || len(s) > 1 && s[1] == ':'
	}
	if p.chdirSeen && !absolute() {
		if !p.chdirKnown || ctx.scope.inFunction() {
			return -1 // a function may run before or after the chdir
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
		return -1 // ValueError: embedded null byte
	}
	op := effects.CodeOp{Kind: kind, Path: s}
	if kind == effects.CodeOpFileWrite || kind == effects.CodeOpFileAppend {
		op.Data = sanitizeWriteData(data)
	}
	p.op(n, ctx, op)
	return len(p.ops) - 1
}

// opened records open(path, mode); a mode that is not known proves nothing.
func (p *pyProgram) opened(n *gotreesitter.Node, ctx pyCtx, file, mode pyValue, hasMode bool) pyValue {
	kind := effects.CodeOpFileRead
	if hasMode {
		if mode.kind != pyStr {
			return pyValue{}
		}
		switch {
		case strings.Contains(mode.s, "a"):
			kind = effects.CodeOpFileAppend
		case strings.ContainsAny(mode.s, "wx+"):
			kind = effects.CodeOpFileWrite
		}
	}
	idx := p.fileData(n, ctx, kind, file, "")
	if idx >= 0 && (kind == effects.CodeOpFileWrite || kind == effects.CodeOpFileAppend) {
		return pyValue{kind: pyFile, n: int64(idx)}
	}
	return pyValue{}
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
	if v.kind != pyStr {
		return pyValue{}
	}
	code := v.s
	if name == "eval" {
		code = strings.TrimLeft(code, " \t")
	}
	if v.decoded {
		if !v.checked {
			if left := time.Until(p.deadline).Microseconds(); left > 0 {
				var subOps []effects.CodeOp
				var subDyn []effects.DynamicUse
				mergeDecodedEvalPass(LangPython, p.src, code, ctx.cond, p.decodeDepth, uint64(left), &subOps, &subDyn)
				pos, ln := p.pos(n), p.line(n)
				for _, op := range subOps {
					p.ops = append(p.ops, pyFoundOp{pos, op})
				}
				for _, d := range subDyn {
					p.dynamic = append(p.dynamic, pyFoundDynamic{pos, d.Kind, d.Primitive, ln})
				}
			}
		}
		if name == "compile" {
			inner := v
			inner.checked = true
			return pyValue{kind: pyCode, v: &inner}
		}
		return pyValue{}
	}
	if name == "compile" {
		return pyValue{kind: pyCode, v: &v}
	}
	read := false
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
		return p.opened(n, ctx, file, mode, has)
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
			return pyValue{kind: pyStr, decoded: a0.decoded, s: text0}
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
	case "base64.b64decode", "base64.standard_b64decode", "base64.urlsafe_b64decode", "base64.decodebytes",
		"builtins.b64decode", "builtins.urlsafe_b64decode", "builtins.bytes.fromhex", "binascii.unhexlify", "codecs.decode":
		if v, ok := pyDecodeCall(name, args, p.spend); ok {
			return v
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
			dataVal, _ := args.at(0, "data")
			dataStr, _ := dataVal.text()
			p.fileData(n, ctx, effects.CodeOpFileWrite, obj, dataStr)
		case "open":
			mode, has := args.at(0, "mode")
			return p.opened(n, ctx, obj, mode, has)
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
		case "replace":
			if args.more || args.others || len(args.pos) < 2 || len(args.pos) > 3 {
				return pyValue{}
			}
			if len(args.named) > 1 || (len(args.named) == 1 && (args.named[0].name != "count" || len(args.pos) == 3)) {
				return pyValue{}
			}
			old, _ := args.at(0)
			rep, _ := args.at(1)
			if old.kind != pyStr || rep.kind != pyStr || old.raw != obj.raw || rep.raw != obj.raw || old.s == "" {
				return pyValue{}
			}
			if strings.Contains(obj.s, pyHome) || strings.Contains(old.s, pyHome) || strings.Contains(rep.s, pyHome) {
				return pyValue{}
			}
			n := -1
			if cntVal, hasCnt := args.at(2, "count"); hasCnt {
				if cntVal.kind != pyInt {
					return pyValue{}
				}
				if cntVal.n == 0 {
					return obj
				}
				if cntVal.n > 0 {
					n = int(min(cntVal.n, int64(len(obj.s))))
				}
			}
			cnt := strings.Count(obj.s, old.s)
			if n >= 0 && cnt > n {
				cnt = n
			}
			diff := len(rep.s) - len(old.s)
			avail := pyMaxFolded - len(obj.s)
			if avail < 0 || (diff > 0 && cnt > avail/diff) {
				p.spend(pyMaxFolded + 1)
				return pyValue{}
			}
			outLen := len(obj.s) + cnt*diff
			if !p.spend(max(outLen, len(obj.s))) {
				return pyValue{}
			}
			return pyValue{kind: pyStr, raw: obj.raw, decoded: obj.decoded || rep.decoded, s: strings.Replace(obj.s, old.s, rep.s, n)}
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
				return pyValue{kind: pyStr, raw: !obj.raw, decoded: obj.decoded, s: s}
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
	case pyFile:
		if name == "write" {
			idx := int(obj.n)
			if idx >= 0 && idx < len(p.ops) {
				if s, ok := a0.text(); ok {
					if clean := sanitizeWriteData(s); clean != "" {
						if p.ops[idx].op.Data == "" {
							p.ops[idx].op.Data = clean
						} else if len(p.ops[idx].op.Data)+len(clean) <= MaxBodyBytes {
							p.ops[idx].op.Data += clean
						}
					}
				}
			}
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
