// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"path"
	"slices"
	"strings"
)

const maxRelativeImportCandidates = 8

// ExtractRelativeImports scans code (<= 64 KiB) for local relative sibling
// imports of a script at scriptPath and returns at most 8 cleaned candidate
// paths strictly within scriptPath's directory. Pure Go, zero Tree-sitter.
func ExtractRelativeImports(lang, scriptPath, code string) []string {
	if scriptPath == "" || code == "" || len(code) > maxCodeBody || strings.IndexByte(scriptPath, 0) >= 0 {
		return nil
	}
	lastSlash := strings.LastIndexAny(scriptPath, `/\`)
	if lastSlash < 0 || lastSlash == len(scriptPath)-1 {
		return nil
	}
	winSep := strings.Contains(scriptPath, `\`) && !strings.Contains(scriptPath, "/")
	norm := strings.ReplaceAll(scriptPath, `\`, "/")
	dir := "/"
	if s := strings.LastIndexByte(norm, '/'); s > 0 {
		dir = path.Clean(norm[:s])
	}
	b := importBuilder{dir: dir, selfClean: path.Clean(norm), winSep: winSep}
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "python":
		extractPythonImports(code, &b)
	case "javascript", "typescript", "tsx":
		extractJSImports(code, &b)
	case "ruby":
		extractKeywordImports(code, &b, []string{"require_relative", "require"}, []bool{false, true}, ".rb", ".rb")
	case "perl":
		extractKeywordImports(code, &b, []string{"do", "require"}, []bool{true, true}, ".pl", ".pm")
	case "powershell":
		extractPowerShellImports(code, &b)
	}
	return b.finish()
}

type importBuilder struct {
	dir, selfClean string
	winSep         bool
	out            []string
	bare           []string
	late           []string
}

func (b *importBuilder) full() bool { return len(b.out) >= maxRelativeImportCandidates }

func (b *importBuilder) addBare(spec string) {
	if len(b.bare) < maxRelativeImportCandidates && !slices.Contains(b.bare, spec) {
		b.bare = append(b.bare, spec)
	}
}

func (b *importBuilder) addLate(rel string) {
	if len(b.late) < maxRelativeImportCandidates && !slices.Contains(b.late, rel) {
		b.late = append(b.late, rel)
	}
}

func (b *importBuilder) finish() []string {
	for _, suf := range [...]string{".js", ".ts", "/index.js", ".mjs", ".cjs"} {
		for _, spec := range b.bare {
			if b.full() {
				return b.out
			}
			b.add(spec + suf)
		}
	}
	for _, rel := range b.late {
		if b.full() {
			return b.out
		}
		b.add(rel)
	}
	return b.out
}

func (b *importBuilder) add(rel string) {
	rel = strings.ReplaceAll(strings.TrimSpace(rel), `\`, "/")
	if b.full() || rel == "" || strings.HasPrefix(rel, "/") || strings.IndexByte(rel, 0) >= 0 || strings.ContainsRune(rel, ':') {
		return
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".." || strings.EqualFold(seg, "node_modules") {
			return
		}
	}
	clean := path.Clean(rel)
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return
	}
	joined := "/" + clean
	if b.dir != "/" {
		if joined = path.Join(b.dir, clean); !strings.HasPrefix(joined, b.dir+"/") {
			return
		}
	}
	if joined == b.selfClean {
		return
	}
	if b.winSep {
		joined = strings.ReplaceAll(joined, "/", `\`)
	}
	if !slices.Contains(b.out, joined) {
		b.out = append(b.out, joined)
	}
}

func forEachImportLine(code, lineComment, blockOpen, blockClose string, b *importBuilder, fn func(string)) {
	inBlock := false
	for code != "" && !b.full() {
		var line string
		line, code, _ = strings.Cut(code, "\n")
		t := strings.TrimSpace(line)
		if inBlock {
			end := strings.Index(t, blockClose)
			if end < 0 {
				continue
			}
			inBlock, t = false, strings.TrimSpace(t[end+len(blockClose):])
		}
		if blockOpen != "" && strings.HasPrefix(t, blockOpen) {
			end := strings.Index(t[len(blockOpen):], blockClose)
			if end < 0 {
				inBlock = true
				continue
			}
			t = strings.TrimSpace(t[len(blockOpen)+end+len(blockClose):])
		}
		if t != "" && !strings.HasPrefix(t, lineComment) {
			fn(t)
		}
	}
}

func extractPythonImports(code string, b *importBuilder) {
	forEachImportLine(code, "#", "", "", b, func(t string) {
		if idx := strings.IndexByte(t, '#'); idx >= 0 {
			t = strings.TrimSpace(t[:idx])
		}
		for _, stmt := range strings.Split(t, ";") {
			if b.full() {
				return
			}
			stmt = strings.TrimSpace(stmt)
			switch {
			case strings.HasPrefix(stmt, "from "):
				mod, after, ok := cutPyImport(strings.TrimSpace(stmt[5:]))
				if !ok || mod == "" || strings.HasPrefix(mod, "..") {
					continue
				}
				if mod == "." {
					for _, item := range strings.Split(strings.Trim(strings.TrimSpace(after), "()"), ",") {
						if name := firstPyToken(item, false); isPyIdent(name) {
							b.add(name + ".py")
						}
					}
				} else if strings.HasPrefix(mod, ".") {
					addPyMod(mod[1:], b, false)
				} else if top, _, _ := strings.Cut(mod, "."); isPyIdent(top) {
					addPyMod(mod, b, isPythonIgnoredModule(top))
				}
			case strings.HasPrefix(stmt, "import "):
				for _, item := range strings.Split(strings.TrimSpace(stmt[7:]), ",") {
					mod := firstPyToken(item, true)
					if top, _, _ := strings.Cut(mod, "."); mod != "" && !strings.HasPrefix(mod, ".") && isPyIdent(top) {
						addPyMod(mod, b, isPythonIgnoredModule(top))
					}
				}
			}
		}
	})
}

func cutPyImport(s string) (before, after string, ok bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			if rest := strings.TrimLeft(s[i:], " \t"); strings.HasPrefix(rest, "import") && len(rest) > 6 && (rest[6] == ' ' || rest[6] == '\t' || rest[6] == '(') {
				return strings.TrimSpace(s[:i]), strings.TrimSpace(rest[6:]), true
			}
		}
	}
	return "", "", false
}

func addPyMod(mod string, b *importBuilder, late bool) {
	parts := strings.Split(mod, ".")
	for _, p := range parts {
		if !isPyIdent(p) {
			return
		}
	}
	rel := strings.Join(parts, "/") + ".py"
	if late {
		b.addLate(rel)
		return
	}
	b.add(rel)
}

func firstPyToken(s string, allowDot bool) string {
	s, end := strings.TrimSpace(s), 0
	for end < len(s) && (isIdentByte(s[end]) || (allowDot && s[end] == '.')) {
		end++
	}
	return s[:end]
}

func isIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func isPyIdent(s string) bool {
	if s == "" || (s[0] >= '0' && s[0] <= '9') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isIdentByte(s[i]) {
			return false
		}
	}
	return true
}

func extractJSImports(code string, b *importBuilder) {
	forEachImportLine(code, "//", "/*", "*/", b, func(line string) {
		for i := 0; i < len(line) && !b.full(); i++ {
			if line[i] == '\'' || line[i] == '"' {
				if _, n, ok := scanQuoted(line[i:]); ok {
					i += n - 1
					continue
				}
			}
			if line[i] == '/' && i+1 < len(line) && line[i+1] == '/' {
				return
			}
			spec, adv := "", 0
			switch {
			case hasWordAt(line, i, "require"):
				spec, adv = callSpec(line[i+7:], 7, true, false)
			case hasWordAt(line, i, "import"):
				spec, adv = callSpec(line[i+6:], 6, true, true)
			case hasWordAt(line, i, "from"):
				spec, adv = callSpec(line[i+4:], 4, false, true)
			}
			if !strings.HasPrefix(spec, "./") {
				continue
			}
			switch strings.ToLower(path.Ext(spec)) {
			case ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx":
				b.add(spec)
			case ".json", ".css", ".scss", ".less", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".wasm", ".node", ".html", ".md", ".txt", ".yaml", ".yml":
			default:
				if strings.TrimPrefix(spec, "./") != "" {
					b.addBare(spec)
				}
			}
			i += adv - 1
		}
	})
}

func extractKeywordImports(code string, b *importBuilder, kws []string, needDotSlash []bool, defExt, altExt string) {
	forEachImportLine(code, "#", "", "", b, func(t string) {
		for i := 0; i < len(t) && !b.full(); i++ {
			for k, kw := range kws {
				if hasWordAt(t, i, kw) {
					if spec, adv := callSpec(t[i+len(kw):], len(kw), true, true); spec != "" && (!needDotSlash[k] || strings.HasPrefix(spec, "./")) {
						addExtCandidate(spec, defExt, altExt, b)
						i += adv - 1
					}
					break
				}
			}
		}
	})
}

func extractPowerShellImports(code string, b *importBuilder) {
	forEachImportLine(code, "#", "<#", "#>", b, func(t string) {
		for _, stmt := range strings.Split(t, ";") {
			stmt = strings.TrimSpace(stmt)
			if b.full() || len(stmt) < 3 || (stmt[0] != '.' && stmt[0] != '&') || (stmt[1] != ' ' && stmt[1] != '\t') {
				continue
			}
			rest := strings.TrimSpace(stmt[2:])
			target := rest
			if len(rest) > 0 && (rest[0] == '\'' || rest[0] == '"') {
				if s, _, ok := scanQuoted(rest); ok {
					target = s
				} else {
					continue
				}
			} else if end := strings.IndexAny(rest, " \t\r"); end >= 0 {
				target = rest[:end]
			}
			norm := strings.ReplaceAll(target, `\`, "/")
			low := strings.ToLower(norm)
			switch {
			case strings.HasPrefix(low, "$psscriptroot/"):
				addExtCandidate(norm[14:], ".ps1", ".psm1", b)
			case strings.HasPrefix(low, "${psscriptroot}/"):
				addExtCandidate(norm[16:], ".ps1", ".psm1", b)
			case strings.HasPrefix(norm, "./"):
				addExtCandidate(norm[2:], ".ps1", ".psm1", b)
			}
		}
	})
}

func addExtCandidate(spec, defExt, altExt string, b *importBuilder) {
	switch strings.ToLower(path.Ext(strings.ReplaceAll(spec, `\`, "/"))) {
	case defExt, altExt:
		b.add(spec)
	case "":
		b.add(spec + defExt)
	}
}

func hasWordAt(s string, i int, kw string) bool {
	return strings.HasPrefix(s[i:], kw) && (i == 0 || (!isIdentByte(s[i-1]) && s[i-1] != '.')) && (i+len(kw) >= len(s) || !isIdentByte(s[i+len(kw)]))
}

func callSpec(s string, kwLen int, allowParen, allowSpace bool) (string, int) {
	i := len(s) - len(strings.TrimLeft(s, " \t"))
	if allowParen && i < len(s) && s[i] == '(' {
		i += 1 + len(s[i+1:]) - len(strings.TrimLeft(s[i+1:], " \t"))
		if val, n, ok := scanQuoted(s[i:]); ok {
			return val, kwLen + i + n
		}
	} else if allowSpace && i > 0 && i < len(s) {
		if val, n, ok := scanQuoted(s[i:]); ok {
			return val, kwLen + i + n
		}
	}
	return "", 0
}

func scanQuoted(s string) (string, int, bool) {
	if len(s) < 2 || (s[0] != '\'' && s[0] != '"') {
		return "", 0, false
	}
	for i := 1; i < len(s); i++ {
		if s[i] == s[0] {
			return s[1:i], i + 1, true
		}
		if s[i] == '\\' && s[0] == '"' && i+1 < len(s) && s[i+1] == '"' {
			i++
		}
	}
	return "", 0, false
}

func isPythonIgnoredModule(name string) bool {
	switch name {
	case "__future__", "abc", "argparse", "array", "ast", "asyncio", "atexit", "base64", "bdb", "binascii", "bisect", "builtins", "bz2", "calendar", "cgi", "cgitb", "chunk", "cmath", "cmd", "code", "codecs", "codeop", "collections", "colorsys", "compileall", "concurrent",
		"configparser", "contextlib", "contextvars", "copy", "copyreg", "crypt", "csv", "ctypes", "curses", "dataclasses", "datetime", "dbm", "decimal", "difflib", "dis", "doctest", "email", "encodings", "enum", "errno", "faulthandler", "fcntl", "filecmp", "fileinput",
		"fnmatch", "fractions", "ftplib", "functools", "gc", "getopt", "getpass", "gettext", "glob", "graphlib", "grp", "gzip", "hashlib", "heapq", "hmac", "html", "http", "idlelib", "imaplib", "imghdr", "imp", "importlib", "inspect", "io", "ipaddress", "itertools",
		"json", "keyword", "linecache", "locale", "logging", "lzma", "mailbox", "mailcap", "marshal", "math", "mimetypes", "mmap", "modulefinder", "multiprocessing", "netrc", "nntplib", "numbers", "operator", "optparse", "os", "pathlib", "pdb", "pickle",
		"pickletools", "pipes", "pkgutil", "platform", "plistlib", "poplib", "posix", "posixpath", "pprint", "profile", "pstats", "pty", "pwd", "py_compile", "pyclbr", "pydoc", "queue", "quopri", "random", "re", "readline", "reprlib", "resource", "rlcompleter", "runpy",
		"sched", "secrets", "select", "selectors", "shelve", "shlex", "shutil", "signal", "site", "smtpd", "smtplib", "sndhdr", "socket", "socketserver", "sqlite3", "ssl", "stat", "statistics", "string", "stringprep", "struct", "subprocess", "sunau", "symtable", "sys",
		"sysconfig", "syslog", "tabnanny", "tarfile", "telnetlib", "tempfile", "termios", "test", "textwrap", "threading", "time", "timeit", "tkinter", "token", "tokenize", "tomllib", "trace", "traceback", "tracemalloc", "tty", "turtle", "types", "typing", "unicodedata",
		"unittest", "urllib", "uu", "uuid", "venv", "warnings", "wave", "weakref", "webbrowser", "winreg", "winsound", "wsgiref", "xdrlib", "xml", "xmlrpc", "zipapp", "zipfile", "zipimport", "zlib", "zoneinfo",
		"requests", "urllib3", "httpx", "aiohttp", "numpy", "pandas", "scipy", "matplotlib", "sklearn", "torch", "tensorflow", "keras", "flask", "django", "fastapi", "uvicorn", "starlette", "pydantic", "sqlalchemy", "pytest", "yaml", "toml", "tomli", "dotenv",
		"boto3", "botocore", "click", "typer", "rich", "tqdm", "jinja2", "bs4", "lxml", "PIL", "cv2", "redis", "celery", "cryptography", "paramiko", "psutil", "jwt", "openai", "anthropic", "google", "azure", "pkg_resources", "setuptools", "pip", "six", "attr", "attrs",
		"dateutil", "pytz", "certifi", "charset_normalizer", "idna", "packaging", "pluggy", "colorama", "tabulate", "grpc", "aiofiles", "websockets", "playwright", "selenium", "mcp", "werkzeug":
		return true
	}
	return false
}
