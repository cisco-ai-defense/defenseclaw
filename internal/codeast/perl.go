// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strings"
	"time"

	"github.com/odvcencio/gotreesitter"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// perlShellMetachars matches Perl's do_exec3 metacharacter table that causes
// single-argument system/exec/3-arg-pipe-open to invoke /bin/sh -c.
const perlShellMetachars = ";&|><$`*?[](){}~\n'\"\\"

const maxPerlWalkDepth = 256

// perlKnownBuiltins holds Perl's built-in functions and keywords whose parse
// before '/', '?', '<', or '{' is fixed by the Perl compiler rather than by a
// runtime declaration or prototype.
var perlKnownBuiltins = map[string]struct{}{
	"abs": {}, "accept": {}, "alarm": {}, "and": {}, "atan2": {},
	"bind": {}, "binmode": {}, "bless": {}, "break": {},
	"caller": {}, "catch": {}, "chdir": {}, "chmod": {}, "chomp": {},
	"chop": {}, "chown": {}, "chr": {}, "chroot": {}, "close": {},
	"closedir": {}, "cmp": {}, "connect": {}, "continue": {}, "cos": {},
	"crypt": {}, "dbmclose": {}, "dbmopen": {}, "default": {}, "defined": {},
	"delete": {}, "die": {}, "do": {}, "dump": {},
	"each": {}, "else": {}, "elsif": {}, "endgrent": {}, "endhostent": {},
	"endnetent": {}, "endprotoent": {}, "endpwent": {}, "endservent": {},
	"eof": {}, "eq": {}, "eval": {}, "evalbytes": {}, "exec": {},
	"exists": {}, "exit": {}, "exp": {},
	"fc": {}, "fcntl": {}, "fileno": {}, "finally": {}, "flock": {},
	"for": {}, "foreach": {}, "fork": {}, "format": {}, "formline": {},
	"ge": {}, "getc": {}, "getgrent": {}, "getgrgid": {}, "getgrnam": {},
	"gethostbyaddr": {}, "gethostbyname": {}, "gethostent": {}, "getlogin": {},
	"getnetbyaddr": {}, "getnetbyname": {}, "getnetent": {}, "getpeername": {},
	"getpgrp": {}, "getppid": {}, "getpriority": {}, "getprotobyname": {},
	"getprotobynumber": {}, "getprotoent": {}, "getpwent": {}, "getpwnam": {},
	"getpwuid": {}, "getservbyname": {}, "getservbyport": {}, "getservent": {},
	"getsockname": {}, "getsockopt": {}, "given": {}, "glob": {}, "gmtime": {},
	"goto": {}, "grep": {}, "gt": {},
	"hex": {}, "if": {}, "import": {}, "index": {}, "int": {}, "ioctl": {},
	"join": {}, "keys": {}, "kill": {},
	"last": {}, "lc": {}, "lcfirst": {}, "le": {}, "length": {}, "link": {},
	"listen": {}, "local": {}, "localtime": {}, "lock": {}, "log": {},
	"lstat": {}, "lt": {},
	"m": {}, "map": {}, "mkdir": {}, "msgctl": {}, "msgget": {}, "msgrcv": {},
	"msgsnd": {}, "my": {},
	"ne": {}, "next": {}, "no": {}, "not": {},
	"oct": {}, "open": {}, "opendir": {}, "or": {}, "ord": {}, "our": {},
	"pack": {}, "package": {}, "pipe": {}, "pop": {}, "pos": {}, "print": {},
	"printf": {}, "prototype": {}, "push": {},
	"q": {}, "qq": {}, "qr": {}, "quotemeta": {}, "qw": {}, "qx": {},
	"rand": {}, "read": {}, "readdir": {}, "readline": {}, "readlink": {},
	"readpipe": {}, "recv": {}, "redo": {}, "ref": {}, "rename": {},
	"require": {}, "reset": {}, "return": {}, "reverse": {}, "rewinddir": {},
	"rindex": {}, "rmdir": {},
	"s": {}, "say": {}, "scalar": {}, "seek": {}, "seekdir": {}, "select": {},
	"semctl": {}, "semget": {}, "semop": {}, "send": {}, "setgrent": {},
	"sethostent": {}, "setnetent": {}, "setpgrp": {}, "setpriority": {},
	"setprotoent": {}, "setpwent": {}, "setservent": {}, "setsockopt": {},
	"shift": {}, "shmctl": {}, "shmget": {}, "shmread": {}, "shmwrite": {},
	"shutdown": {}, "sin": {}, "sleep": {}, "socket": {}, "socketpair": {},
	"sort": {}, "splice": {}, "split": {}, "sprintf": {}, "sqrt": {},
	"srand": {}, "stat": {}, "state": {}, "study": {}, "sub": {}, "substr": {},
	"symlink": {}, "syscall": {}, "sysopen": {}, "sysread": {}, "sysseek": {},
	"system": {}, "syswrite": {},
	"tell": {}, "telldir": {}, "tie": {}, "tied": {}, "time": {}, "times": {},
	"tr": {}, "truncate": {}, "try": {},
	"uc": {}, "ucfirst": {}, "umask": {}, "undef": {}, "unless": {},
	"unlink": {}, "unpack": {}, "unshift": {}, "untie": {}, "until": {},
	"use": {}, "utime": {},
	"values": {}, "vec": {},
	"wait": {}, "waitpid": {}, "wantarray": {}, "warn": {}, "when": {},
	"while": {}, "write": {},
	"x": {}, "xor": {}, "y": {},
}

func extractPerlDepth(src effects.CodeSource, timeoutMicros uint64, depth int) (reading effects.CodeReading) {
	defer func() {
		if recover() != nil {
			reading = effects.CodeReading{Language: LangPerl.String(), Stop: effects.CodeStopUnread}
		}
	}()
	srcBytes := []byte(src.Code)
	tree, stop := parse(LangPerl, srcBytes, timeoutMicros)
	if tree != nil {
		defer tree.Release()
	}
	if stop != StopNone || tree == nil {
		st := mapStop(stop)
		if st == effects.CodeStopNone {
			st = effects.CodeStopUnread
		}
		return effects.CodeReading{
			Language: LangPerl.String(),
			Complete: false,
			Stop:     st,
		}
	}

	lang := perlGrammar().lang
	root := tree.RootNode()
	if root == nil || lang == nil {
		return effects.CodeReading{
			Language: LangPerl.String(),
			Complete: false,
			Stop:     effects.CodeStopUnread,
		}
	}

	ex := &perlExtractor{
		src:         src,
		srcBytes:    srcBytes,
		lang:        lang,
		deadline:    time.Now().Add(time.Duration(timeoutMicros) * time.Microsecond),
		decodeDepth: depth,
		localSubs:   make(map[string]struct{}),
	}

	// Pass 1: hard bailout scan + collect local sub declarations and module imports.
	if ex.shouldBailOut(root) {
		return effects.CodeReading{
			Language: LangPerl.String(),
			Complete: false,
			Stop:     effects.CodeStopUnread,
		}
	}

	// Pass 2: walk AST with conservative single-assignment scope tracking.
	rootScope := newConstScope(nil)
	ex.walk(root, rootScope, false, false, 0)
	if ex.aborted {
		return effects.CodeReading{
			Language: LangPerl.String(),
			Complete: false,
			Stop:     effects.CodeStopUnread,
		}
	}

	return effects.CodeReading{
		Language: LangPerl.String(),
		Ops:      ex.col.ops,
		Dynamic:  ex.col.dynamic,
		Complete: true,
		Stop:     effects.CodeStopNone,
	}
}

type perlExtractor struct {
	src         effects.CodeSource
	srcBytes    []byte
	lang        *gotreesitter.Language
	deadline    time.Time
	decodeDepth int
	col         opCollector
	localSubs   map[string]struct{}
	hasLWPSimp  bool
	aborted     bool
}

func (e *perlExtractor) mergeDecodedPass(decoded string, cond bool) {
	if decoded == "" {
		return
	}
	left := time.Until(e.deadline).Microseconds()
	if left <= 0 {
		return
	}
	mergeDecodedEvalCollector(LangPerl, e.src, decoded, cond, e.decodeDepth, uint64(left), &e.col)
}

func (e *perlExtractor) nodeLine(n *gotreesitter.Node) int {
	if n == nil {
		return 0
	}
	return int(n.StartPoint().Row) + 1
}

// shouldBailOut performs a non-recursive full-AST scan for Perl constructs
// outside our conservative static proof boundary. It also records local sub
// definitions and module imports discovered in the file.
func (e *perlExtractor) shouldBailOut(root *gotreesitter.Node) bool {
	stack := []*gotreesitter.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == nil {
			continue
		}

		children := n.Children()
		t := n.Type(e.lang)

		switch t {
		case "use_statement":
			if e.checkUseStatementBailout(n, children) {
				return true
			}

		case "phaser_statement":
			if e.checkPhaserBailout(children) {
				return true
			}

		case "prototype":
			// Subroutine prototype: e.g. sub foo ($) { ... } or sub foo () { ... }.
			return true

		case "subroutine_declaration_statement":
			if e.checkSubDecl(n, children) {
				return true
			}

		case "scalar", "array", "hash", "glob", "function":
			if e.checkSymbolicDerefBailout(children) {
				return true
			}

		case "ambiguous_function_call_expression":
			if e.checkAmbiguousCallBailout(n, children) {
				return true
			}

		case "conditional_expression":
			if e.checkConditionalBarewordBailout(n, children) {
				return true
			}

		case "binary_expression", "relational_expression":
			if e.checkBinaryBarewordBailout(n, children) {
				return true
			}
		}

		for i := len(children) - 1; i >= 0; i-- {
			if children[i] != nil {
				stack = append(stack, children[i])
			}
		}
	}
	return false
}

func (e *perlExtractor) checkUseStatementBailout(n *gotreesitter.Node, children []*gotreesitter.Node) bool {
	var keyword string
	var module string
	var argNodes []*gotreesitter.Node

	for i, c := range children {
		if c == nil {
			continue
		}
		ct := c.Type(e.lang)
		if !c.IsNamed() {
			if ct == "use" || ct == "no" {
				keyword = ct
			}
			continue
		}
		if n.FieldNameForChild(i, e.lang) == "module" || ct == "package" {
			module = nodeText(c, e.srcBytes)
			continue
		}
		argNodes = append(argNodes, c)
	}

	if keyword == "use" {
		if module == "Filter" || strings.HasPrefix(module, "Filter::") || module == "Switch" {
			return true
		}
		if module == "LWP::Simple" {
			e.hasLWPSimp = true
		}
		return false
	}

	if keyword == "no" && module == "strict" {
		// Bare `no strict;` disables refs, vars, and subs.
		if len(argNodes) == 0 {
			return true
		}
		// Inspect static arguments for "refs". Bail conservatively if any arg
		// is non-static or resolves to "refs".
		for _, arg := range argNodes {
			words, ok := e.evalListArg(arg, nil)
			if !ok {
				return true
			}
			for _, w := range words {
				if w == "refs" {
					return true
				}
			}
		}
	}
	return false
}

func (e *perlExtractor) checkPhaserBailout(children []*gotreesitter.Node) bool {
	for _, c := range children {
		if c == nil {
			continue
		}
		switch c.Type(e.lang) {
		case "BEGIN", "UNITCHECK", "CHECK":
			return true
		}
	}
	return false
}

func (e *perlExtractor) checkSubDecl(n *gotreesitter.Node, children []*gotreesitter.Node) bool {
	for i, c := range children {
		if c == nil {
			continue
		}
		if c.Type(e.lang) == "prototype" {
			return true
		}
		if n.FieldNameForChild(i, e.lang) == "name" {
			name := nodeText(c, e.srcBytes)
			// `sub BEGIN { ... }`, `sub UNITCHECK { ... }`, `sub CHECK { ... }`
			// execute at compile time identically to phaser blocks.
			if name == "BEGIN" || name == "UNITCHECK" || name == "CHECK" {
				return true
			}
			if name != "" {
				e.localSubs[name] = struct{}{}
			}
		}
	}
	return false
}

func (e *perlExtractor) checkSymbolicDerefBailout(children []*gotreesitter.Node) bool {
	for _, c := range children {
		if c == nil {
			continue
		}
		ct := c.Type(e.lang)
		if ct == "varname" {
			// Normal variables ($x, ${foo}) have leaf varnames with no named children.
			// Symbolic derefs (@{$name}, ${$name}, &{$name}, $$name, @$arr, &$fn)
			// contain a nested block or scalar inside varname.
			vChildren := c.Children()
			for _, vc := range vChildren {
				if vc == nil || !vc.IsNamed() {
					continue
				}
				vct := vc.Type(e.lang)
				if vct == "block" {
					if e.isBabyCartBlock(vc) {
						continue
					}
					return true
				}
				if vct == "scalar" {
					return true
				}
			}
		} else if ct == "block" {
			// E.g. @{ ... } inside heredoc/string interpolation.
			if !e.isBabyCartBlock(c) {
				return true
			}
		}
	}
	return false
}

// isBabyCartBlock recognizes the Perl @{[ expr ]} idiom, which dereferences an
// anonymous arrayref literal and can never be a symbolic reference.
func (e *perlExtractor) isBabyCartBlock(block *gotreesitter.Node) bool {
	bChildren := block.Children()
	var named []*gotreesitter.Node
	for _, c := range bChildren {
		if c != nil && c.IsNamed() {
			named = append(named, c)
		}
	}
	if len(named) != 1 {
		return false
	}
	stmt := named[0]
	if stmt.Type(e.lang) != "expression_statement" {
		return false
	}
	sChildren := stmt.Children()
	for _, sc := range sChildren {
		if sc != nil && sc.IsNamed() {
			return sc.Type(e.lang) == "anonymous_array_expression"
		}
	}
	return false
}

// nextNonSpaceByte returns the first non-whitespace byte at or after offset pos
// (skipping Perl # line comments), or 0 if none exists.
func (e *perlExtractor) nextNonSpaceByte(pos uint32) byte {
	i := int(pos)
	for i < len(e.srcBytes) {
		b := e.srcBytes[i]
		switch b {
		case ' ', '\t', '\r', '\n', '\f', '\v':
			i++
		case '#':
			for i < len(e.srcBytes) && e.srcBytes[i] != '\n' {
				i++
			}
		default:
			return b
		}
	}
	return 0
}

func isKnownPerlBuiltin(name string) bool {
	clean := strings.TrimPrefix(name, "CORE::")
	_, ok := perlKnownBuiltins[clean]
	return ok
}

func (e *perlExtractor) checkAmbiguousCallBailout(n *gotreesitter.Node, children []*gotreesitter.Node) bool {
	var fnNode *gotreesitter.Node
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		if n.FieldNameForChild(i, e.lang) == "function" || c.Type(e.lang) == "function" {
			fnNode = c
			break
		}
	}
	if fnNode == nil {
		return false
	}
	fnName := nodeText(fnNode, e.srcBytes)
	if isKnownPerlBuiltin(fnName) {
		return false
	}
	next := e.nextNonSpaceByte(fnNode.EndByte())
	switch next {
	case '/', '?', '<', '{':
		return true
	}
	return false
}

func (e *perlExtractor) checkConditionalBarewordBailout(n *gotreesitter.Node, children []*gotreesitter.Node) bool {
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		if n.FieldNameForChild(i, e.lang) == "condition" {
			if c.Type(e.lang) == "bareword" && !isKnownPerlBuiltin(nodeText(c, e.srcBytes)) {
				if e.nextNonSpaceByte(c.EndByte()) == '?' {
					return true
				}
			}
			break
		}
	}
	return false
}

func (e *perlExtractor) checkBinaryBarewordBailout(n *gotreesitter.Node, children []*gotreesitter.Node) bool {
	var left *gotreesitter.Node
	var op string
	for i, c := range children {
		if c == nil {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		if field == "left" && c.IsNamed() {
			left = c
		} else if field == "operator" {
			op = nodeText(c, e.srcBytes)
		}
	}
	if left != nil && left.Type(e.lang) == "bareword" && (op == "/" || op == "<") {
		if !isKnownPerlBuiltin(nodeText(left, e.srcBytes)) {
			return true
		}
	}
	return false
}
