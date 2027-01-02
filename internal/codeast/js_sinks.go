// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"net"
	"net/url"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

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

func (c *jsCall) fileData(kind effects.CodeOpKind, pathExpr, dataExpr *jsExpr) {
	p, ok := c.path(pathExpr)
	if !ok {
		return
	}
	var data string
	if dataExpr != nil {
		savedMaybe := c.maybe
		c.maybe = false
		if v, ok := c.fold(dataExpr); ok && !v.num && !c.maybe {
			data = sanitizeWriteData(v.s)
		}
		c.maybe = savedMaybe
	}
	c.emit(effects.CodeOp{Kind: kind, Path: p, Data: data})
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
	case "writeFile":
		kind := effects.CodeOpFileWrite
		for _, key := range []string{"flag", "flags"} {
			if v, ok := c.fold(c.option(rest, key)); ok && strings.Contains(v.s, "a") {
				kind = effects.CodeOpFileAppend
			}
		}
		var dataExpr *jsExpr
		if len(args) > 1 {
			dataExpr = args[1]
		}
		c.fileData(kind, args[0], dataExpr)
	case "createWriteStream", "truncate":
		kind := effects.CodeOpFileWrite
		for _, key := range []string{"flag", "flags"} {
			if v, ok := c.fold(c.option(rest, key)); ok && strings.Contains(v.s, "a") {
				kind = effects.CodeOpFileAppend
			}
		}
		c.file(kind, args[0])
	case "appendFile":
		var dataExpr *jsExpr
		if len(args) > 1 {
			dataExpr = args[1]
		}
		c.fileData(effects.CodeOpFileAppend, args[0], dataExpr)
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
				if method == "write" && len(args) > 0 {
					c.fileData(kind, p, args[0])
				} else {
					c.file(kind, p)
				}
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
		var dataExpr *jsExpr
		if len(args) > 1 {
			dataExpr = args[1]
		}
		if p := c.bunFile(args[0]); p != nil {
			c.fileData(effects.CodeOpFileWrite, p, dataExpr)
		} else {
			c.fileData(effects.CodeOpFileWrite, args[0], dataExpr)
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
		var dataExpr *jsExpr
		if len(args) > 1 {
			dataExpr = args[1]
		}
		c.fileData(kind, args[0], dataExpr)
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
