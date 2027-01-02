// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/odvcencio/gotreesitter"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// Files.

// path is the spelling of a path the walker of the call places. A leading ~/
// is the home folder there and a folder called ~ for Ruby.
func (w *rubyWalker) path(v string) (string, bool) {
	if v == "" || !rubyPlain(v) {
		return "", false
	}
	if !rubyAbsolute(v) {
		if w.cwd.unknown {
			return "", false
		}
		if w.cwd.dir != "" {
			v = w.cwd.dir + "/" + v
		}
	}
	v = rubyClean(v)
	if rest, ok := strings.CutPrefix(v, rbHome); ok {
		if rest != "" && rest[0] != '/' || strings.ContainsRune(rest, 0) {
			return "", false
		}
		return "~" + rest, true
	}
	if strings.ContainsRune(v, 0) {
		return "", false
	}
	if v[0] == '~' {
		v = "./" + v
	}
	return v, true
}

// emit adds an operation at line. It is conditional in every construct that may
// skip it, and after code that leaves the program.
func (w *rubyWalker) emit(op effects.CodeOp, line int) {
	op.Line, op.Cond = line, w.cond > 0 || w.dead
	w.out.addOp(op)
}

// file adds one operation for each path of item: a string, or an array.
func (w *rubyWalker) file(kind effects.CodeOpKind, item rubyItem, data string, line int) {
	if !item.ok {
		if w.kind(item.node) == "array" {
			for _, it := range w.elements(item.node) {
				if it.ok && rubyPlain(it.v) {
					w.file(kind, it, data, line)
				}
			}
		}
		return
	}
	paths, isList := rubyItems(item.v)
	if !isList {
		paths = []string{item.v}
	}
	for _, v := range paths {
		if p, ok := w.path(v); ok {
			w.emit(effects.CodeOp{Kind: kind, Path: p, Data: data}, line)
		}
	}
}

// openMode is the operation of a mode: "r", "w", "a", File::WRONLY. ok is false
// when it is not static.
func (w *rubyWalker) openMode(args rubyArgs, at int) (effects.CodeOpKind, bool) {
	var node *gotreesitter.Node
	switch {
	case len(args.items) > at:
		node = args.items[at].node
	case args.options["mode"] != nil:
		node = args.options["mode"]
	case args.options["flags"] != nil:
		node = args.options["flags"]
	default:
		return effects.CodeOpFileRead, true
	}
	if mode, ok := w.str(node); ok && mode != "" && strings.ContainsRune("rwa", rune(mode[0])) {
		access, _, _ := strings.Cut(mode, ":")
		switch {
		case mode[0] == 'a':
			return effects.CodeOpFileAppend, true
		case mode[0] == 'w' || strings.Contains(access, "+"):
			return effects.CodeOpFileWrite, true
		}
		return effects.CodeOpFileRead, true
	}
	switch flags := w.text(node); w.kind(node) {
	case "nil":
		return effects.CodeOpFileRead, true
	case "integer":
		return effects.CodeOpFileRead, flags == "0"
	case "binary", "scope_resolution":
		switch {
		case strings.Contains(flags, "APPEND"):
			return effects.CodeOpFileAppend, true
		case strings.Contains(flags, "WRONLY") || strings.Contains(flags, "RDWR") || strings.Contains(flags, "CREAT") || strings.Contains(flags, "TRUNC"):
			return effects.CodeOpFileWrite, true
		case strings.Contains(flags, "RDONLY"):
			return effects.CodeOpFileRead, true
		}
	}
	return "", false
}

// operation adds the operations of one call. It reports true when it has walked
// the block.
func (w *rubyWalker) operation(n *gotreesitter.Node, class, method string, bare bool, args rubyArgs, block *gotreesitter.Node, kind rubyScopeKind) bool {
	line := w.line(n)
	first := rubyItem{}
	if len(args.items) > 0 {
		first = args.items[0]
	}
	if class == "" || class == "Kernel" {
		switch {
		case bare && w.included["FileUtils"] && (rubyDeletes[method] || rubyCopies[method] || method == "mv" || method == "move" || method == "cd" || method == "chdir"):
			class = "FileUtils"
		case bare && w.included["Open3"] && (rubyOpen3[method] || strings.HasPrefix(method, "pipeline")):
			class = "Open3"
		}
	}
	switch class {
	case "File", "IO":
		pipe, _ := args.at(0)
		if command, ok := strings.CutPrefix(pipe, "|"); ok && class == "IO" && (rubyReads[method] || method == "write" || method == "binwrite") {
			w.shell(command, args.options, line)
			return false
		}
		switch {
		case rubyReads[method]:
			w.file(effects.CodeOpFileRead, first, "", line)
		case method == "write" || method == "binwrite":
			op := effects.CodeOpFileWrite
			if args.options["mode"] != nil {
				if mode, ok := w.openMode(rubyArgs{options: args.options}, 0); ok && mode == effects.CodeOpFileAppend {
					op = mode
				}
			}
			data, _ := args.at(1)
			if strings.ContainsRune(data, 0) {
				data = ""
			}
			w.file(op, first, data, line)
		case method == "open" && class == "File", method == "new" && class == "File", method == "sysopen":
			if op, ok := w.openMode(args, 1); ok {
				w.file(op, first, "", line)
			}
		case method == "delete" || method == "unlink":
			for _, it := range args.items {
				w.file(effects.CodeOpFileDelete, it, "", line)
			}
		case method == "truncate":
			w.file(effects.CodeOpFileWrite, first, "", line)
		case method == "rename":
			w.copyCall(args, effects.CodeOpFileDelete, line)
		case method == "copy_stream":
			w.copyCall(args, effects.CodeOpFileRead, line)
		case method == "popen":
			w.popen(args, line)
		}
	case "Dir":
		switch method {
		case "delete", "rmdir", "unlink":
			w.file(effects.CodeOpFileDelete, first, "", line)
		case "chdir":
			return w.chdir(args, block, kind)
		}
	case "FileUtils":
		if v := args.options["noop"]; v != nil && w.text(v) != "false" && w.text(v) != "nil" {
			return false
		}
		switch {
		case rubyDeletes[method]:
			for _, it := range args.items {
				w.file(effects.CodeOpFileDelete, it, "", line)
			}
		case rubyCopies[method]:
			w.copyCall(args, effects.CodeOpFileRead, line)
		case method == "mv" || method == "move":
			w.copyCall(args, effects.CodeOpFileDelete, line)
		case method == "cd" || method == "chdir":
			return w.chdir(args, block, kind)
		}
	case "Open3":
		switch {
		case rubyOpen3[method]:
			w.command(args, line)
		case strings.HasPrefix(method, "pipeline"):
			for _, it := range args.items {
				w.command(rubyArgs{items: []rubyItem{it}, options: args.options}, line)
			}
		}
	case "Process", "PTY":
		if method == "spawn" || method == "exec" {
			w.command(args, line)
		}
	default:
		if bare {
			switch method {
			case "system", "exec", "spawn":
				w.command(args, line)
			case "`":
				if v, ok := args.at(0); ok {
					w.shell(v, nil, line)
				}
			case "open":
				w.openCall(args, w.openURI, line)
			}
		}
		w.netCall(n, class, method, args, line)
	}
	return false
}

// copyCall adds src and dst of a copy or a move.
func (w *rubyWalker) copyCall(args rubyArgs, src effects.CodeOpKind, line int) {
	if len(args.items) < 2 {
		return
	}
	w.file(src, args.items[0], "", line)
	w.file(effects.CodeOpFileWrite, args.items[1], "", line)
}

// openCall is Kernel#open and URI.open: a command, a URL or a file.
func (w *rubyWalker) openCall(args rubyArgs, remote bool, line int) {
	if len(args.items) == 0 {
		return
	}
	first := args.items[0]
	v, ok := args.at(0)
	if command, isPipe := strings.CutPrefix(v, "|"); ok && isPipe {
		if command != "-" {
			w.shell(command, args.options, line)
		}
		return
	}
	if u, ok := rubyURLValue(first); ok {
		if remote {
			w.http(u, line)
		}
		return
	}
	if op, modeOK := w.openMode(args, 1); ok && modeOK {
		w.file(op, first, "", line)
	}
}

// chdir moves the program to another folder, for its block when it has one.
func (w *rubyWalker) chdir(args rubyArgs, block *gotreesitter.Node, kind rubyScopeKind) bool {
	saved := w.cwd
	next := rubyCWD{unknown: true}
	if len(args.items) == 0 {
		if home, ok := w.home(); ok {
			next = rubyCWD{dir: home}
		}
	} else if v, ok := args.at(0); ok && v != "" {
		if rubyAbsolute(v) {
			next = rubyCWD{dir: rubyClean(v)}
		} else if !saved.unknown {
			if saved.dir != "" {
				v = saved.dir + "/" + v
			}
			next = rubyCWD{dir: rubyClean(v)}
		}
	}
	w.cwd = next
	if block != nil {
		w.block(block, kind)
		w.cwd = saved
		return true
	}
	if args.block {
		w.cwd = saved
	}
	return false
}

// Commands.

// rubyQuote is one shell word.
func rubyQuote(s string) string {
	if rest, ok := strings.CutPrefix(s, rbHome); ok && (rest == "" || rest[0] == '/') {
		if rest = strings.TrimLeft(rest, "/"); rest == "" {
			return "~"
		}
		return "~/" + rubyQuote(rest)
	}
	parts := strings.Split(s, rbHome)
	for i, p := range parts {
		if p != "" {
			parts[i] = "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
		}
	}
	return strings.Join(parts, `"$HOME"`)
}

// inFolder is the folder a child starts in, as a cd in front of its command.
func (w *rubyWalker) inFolder(options map[string]*gotreesitter.Node) string {
	cwd := w.cwd
	if node := options["chdir"]; node != nil {
		v, ok := w.str(node)
		switch {
		case !ok || v == "" || !rubyAbsolute(v) && cwd.unknown:
			cwd = rubyCWD{unknown: true}
		case rubyAbsolute(v) || cwd.dir == "":
			cwd = rubyCWD{dir: v}
		default:
			cwd = rubyCWD{dir: cwd.dir + "/" + v}
		}
	}
	switch {
	case cwd.unknown:
		return `cd "$ruby_chdir" && `
	case cwd.dir == "":
		return ""
	}
	return "cd " + rubyQuote(rubyClean(cwd.dir)) + " && "
}

// shell adds a command line sh runs.
func (w *rubyWalker) shell(command string, options map[string]*gotreesitter.Node, line int) {
	if strings.Trim(command, asciiSpace) == "" || !rubyPlain(command) {
		return
	}
	for _, blank := range []string{" ", "\t", "\n"} {
		command = strings.ReplaceAll(command, blank+rbHome, blank+"~")
	}
	if rest, ok := strings.CutPrefix(command, rbHome); ok {
		command = "~" + rest
	}
	command = w.inFolder(options) + strings.ReplaceAll(command, rbHome, "$HOME")
	if !strings.ContainsRune(command, 0) {
		w.emit(effects.CodeOp{Kind: effects.CodeOpShell, Shell: command}, line)
	}
}

// exec adds a program started without a shell. Its folder, or a home folder
// with no known path, has no place in an argv: a command line holds it then.
func (w *rubyWalker) exec(argv []string, options map[string]*gotreesitter.Node, line int) {
	if len(argv) == 0 || argv[0] == "" {
		return
	}
	words := strings.Join(argv, "\n")
	folder := w.inFolder(options)
	if folder == "" && !strings.ContainsRune(words, 0) {
		w.emit(effects.CodeOp{Kind: effects.CodeOpExec, Argv: argv}, line)
		return
	}
	quoted := make([]string, len(argv))
	for i, a := range argv {
		if quoted[i] = rubyQuote(a); a == "" {
			quoted[i] = "''"
		}
	}
	w.emit(effects.CodeOp{Kind: effects.CodeOpShell, Shell: folder + strings.Join(quoted, " ")}, line)
}

// command is system, exec, spawn and Open3: one string is for the shell, more
// are an argv, and [program, argv0] may come first.
func (w *rubyWalker) command(args rubyArgs, line int) {
	if len(args.items) == 0 || !args.items[0].ok {
		return
	}
	argv, isList := rubyItems(args.items[0].v)
	if !isList {
		v, ok := args.at(0)
		if !ok {
			return
		}
		if len(args.items) == 1 {
			w.shell(v, args.options, line)
			return
		}
		argv = []string{v}
	} else if len(argv) == 2 {
		argv = argv[:1]
	}
	// Ruby refuses an array of another length here; it is read as the argv it
	// was meant to be.
	argv = slices.Clone(argv)
	for i := range args.items[1:] {
		v, ok := args.at(i + 1)
		if !ok {
			return
		}
		argv = append(argv, v)
	}
	w.exec(argv, args.options, line)
}

// popen is IO.popen: a string is for the shell, an array is an argv.
func (w *rubyWalker) popen(args rubyArgs, line int) {
	if len(args.items) == 0 || !args.items[0].ok {
		return
	}
	if argv, isList := rubyItems(args.items[0].v); isList {
		w.exec(argv, args.options, line)
	} else if v, ok := args.at(0); ok && v != "-" {
		w.shell(v, args.options, line)
	}
}

// Network.

func rubyURL(s string) bool {
	scheme, rest, ok := strings.Cut(s, "://")
	return ok && rest != "" && (strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https"))
}

// uri is the URI object of a string.
func (w *rubyWalker) uri(n *gotreesitter.Node) (string, bool) {
	v, ok := w.value(n)
	if strings.HasPrefix(v, rbURI) {
		return v, ok
	}
	if !ok || !rubyPlain(v) && !strings.HasPrefix(v, rbPrefix) {
		return "", false
	}
	return rbURI + v, true
}

// rubyURLValue is the URL an argument holds: a URI object or a string. It may
// start with rbPrefix.
func rubyURLValue(it rubyItem) (string, bool) {
	v := strings.TrimPrefix(it.v, rbURI)
	return v, it.ok && rubyURL(strings.TrimPrefix(v, rbPrefix))
}

// rubyURIPart is a part of a URI, as its methods give it.
func rubyURIPart(raw, part string) (string, bool) {
	known, partial := strings.CutPrefix(raw, rbPrefix)
	if partial {
		_, rest, ok := strings.Cut(known, "://")
		if !ok || !strings.ContainsAny(rest, "/?#") || part == "path" || part == "request_uri" {
			return "", false
		}
	}
	u, err := url.Parse(known)
	if err != nil || u.Host == "" {
		return "", false
	}
	switch part {
	case "host", "hostname":
		return u.Hostname(), true
	case "port":
		if u.Port() != "" {
			return u.Port(), true
		}
		switch strings.ToLower(u.Scheme) {
		case "https":
			return "443", true
		case "http":
			return "80", true
		}
		return "", false
	case "path":
		return u.Path, true
	}
	return u.RequestURI(), true
}

// http adds a request. Of a URL with an unknown end only the host is proved.
func (w *rubyWalker) http(raw string, line int) {
	if !strings.HasPrefix(raw, rbPrefix) {
		w.emit(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: raw}, line)
		return
	}
	host, ok := rubyURIPart(raw, "host")
	port, portOK := rubyURIPart(raw, "port")
	if ok && portOK {
		w.emit(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: net.JoinHostPort(host, port)}, line)
	}
}

// rubyHostPort joins a host and port given as arguments. A port that is not
// static is left out.
func rubyHostPort(items []rubyItem, port string) (string, bool) {
	if len(items) == 0 || !items[0].ok || !rubyPlain(items[0].v) || items[0].v == "" || strings.ContainsAny(items[0].v, "\x00/ ") {
		return "", false
	}
	if len(items) > 1 {
		port = ""
		if _, err := strconv.Atoi(items[1].v); err == nil && items[1].ok {
			port = items[1].v
		}
	}
	if port == "" {
		return items[0].v, true
	}
	return net.JoinHostPort(items[0].v, port), true
}

func (w *rubyWalker) connect(items []rubyItem, port string, line int) {
	if host, ok := rubyHostPort(items, port); ok {
		w.emit(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: host}, line)
	}
}

func (w *rubyWalker) netCall(n *gotreesitter.Node, class, method string, args rubyArgs, line int) {
	switch class {
	case "Net::HTTP":
		switch {
		case (rubyHTTPGets[method] || rubyHTTPPosts[method]) && len(args.items) > 0:
			if u, ok := rubyURLValue(args.items[0]); ok {
				w.http(u, line)
				return
			}
			if !rubyHTTPGets[method] {
				return
			}
			// get(host, path, port)
			host := []rubyItem{args.items[0], {v: "80", ok: true}}
			if len(args.items) > 2 {
				host[1] = args.items[2]
			}
			address, hostOK := rubyHostPort(host, "")
			target, pathOK := args.at(1)
			if hostOK && pathOK && strings.HasPrefix(target, "/") && !strings.ContainsRune(target, 0) {
				w.http("http://"+strings.TrimSuffix(address, ":80")+target, line)
			} else if len(args.items) > 1 {
				w.connect(host, "", line)
			}
		case method == "start":
			w.connect(args.items, "80", line)
		}
	case "URI", "OpenURI":
		if method == "open" || method == "open_uri" {
			w.openCall(args, true, line)
		}
	case "TCPSocket", "Socket":
		if len(args.items) > 1 && (method == "tcp" || class == "TCPSocket" && (method == "new" || method == "open")) {
			w.connect(args.items, "", line)
		}
	case "":
		if method != "open" && method != "read" && !rubyHTTPSends[method] {
			return
		}
		v, ok := w.value(w.field(n, "receiver"))
		if address, isHTTP := strings.CutPrefix(v, rbHTTP); ok && isHTTP && rubyHTTPSends[method] {
			w.emit(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: address}, line)
		} else if ok && strings.HasPrefix(v, rbURI) && (method == "open" || method == "read") {
			if u, ok := rubyURLValue(rubyItem{v: v, ok: true}); ok {
				w.http(u, line)
			}
		}
	}
}
