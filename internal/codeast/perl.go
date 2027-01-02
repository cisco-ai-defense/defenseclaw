// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strconv"
	"strings"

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

func extractPerl(src effects.CodeSource, timeoutMicros uint64) effects.CodeReading {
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
		src:       src,
		srcBytes:  srcBytes,
		lang:      lang,
		localSubs: make(map[string]struct{}),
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
	src        effects.CodeSource
	srcBytes   []byte
	lang       *gotreesitter.Language
	col        opCollector
	localSubs  map[string]struct{}
	hasLWPSimp bool
	aborted    bool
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

// walk traverses the AST, tracking lexical constScope and conditional context.
// cond is true when the current code may not execute unconditionally (for CodeOp.Cond).
// inScopeCond is true when an assignment inside the current lexical scope is
// conditional relative to that scope (e.g. postfix `if`, ternary, `&&`/`||`).
func (e *perlExtractor) walk(n *gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	if n == nil || e.aborted {
		return
	}
	if depth > maxPerlWalkDepth {
		e.aborted = true
		return
	}

	children := n.Children()
	t := n.Type(e.lang)

	switch t {
	case "block", "block_statement":
		childScope := newConstScope(scope)
		for _, c := range children {
			if c != nil && c.IsNamed() {
				e.walk(c, childScope, cond, false, depth+1)
			}
		}
		return

	case "conditional_statement":
		e.walkConditionalStatement(n, children, scope, cond, inScopeCond, depth)
		return

	case "elsif":
		e.walkElsif(n, children, scope, depth)
		return

	case "else":
		for _, c := range children {
			if c != nil && c.IsNamed() {
				e.walk(c, scope, true, false, depth+1)
			}
		}
		return

	case "loop_statement":
		e.walkLoopStatement(n, children, scope, cond, inScopeCond, depth)
		return

	case "for_statement":
		e.walkForStatement(n, children, scope, cond, inScopeCond, depth)
		return

	case "cstyle_for_statement":
		e.walkCStyleFor(n, children, scope, cond, inScopeCond, depth)
		return

	case "try_statement":
		e.walkTryStatement(n, children, scope, depth)
		return

	case "subroutine_declaration_statement", "anonymous_subroutine_expression":
		for i, c := range children {
			if c != nil && c.IsNamed() && (n.FieldNameForChild(i, e.lang) == "body" || c.Type(e.lang) == "block") {
				e.walk(c, scope, true, false, depth+1)
			}
		}
		return

	case "phaser_statement":
		// BEGIN/UNITCHECK/CHECK already bailed out; INIT/END run conditionally.
		for _, c := range children {
			if c != nil && c.IsNamed() && c.Type(e.lang) == "block" {
				e.walk(c, scope, true, false, depth+1)
			}
		}
		return

	case "postfix_conditional_expression", "postfix_loop_expression":
		e.walkPostfixMod(n, children, scope, cond, inScopeCond, depth)
		return

	case "postfix_for_expression":
		e.walkPostfixFor(n, children, scope, cond, inScopeCond, depth)
		return

	case "conditional_expression":
		e.walkTernary(n, children, scope, cond, inScopeCond, depth)
		return

	case "binary_expression", "lowprec_logical_expression":
		e.walkBinaryExpr(n, children, scope, cond, inScopeCond, depth)
		return

	case "map_grep_expression", "sort_expression":
		e.walkMapGrepSort(n, children, scope, cond, inScopeCond, depth)
		return

	case "eval_expression":
		e.walkEvalOrDoFile(children, scope, cond, inScopeCond, depth)
		return

	case "do_expression":
		// `do { ... }` block: normal Perl block, no dynamic alert.
		for _, c := range children {
			if c != nil && c.IsNamed() {
				e.walk(c, scope, cond, inScopeCond, depth+1)
			}
		}
		return

	case "substitution_regexp":
		e.handleSubstitutionRegexp(n, children)
		for _, c := range children {
			if c != nil && c.IsNamed() {
				e.walk(c, scope, cond, inScopeCond, depth+1)
			}
		}
		return

	case "assignment_expression":
		e.walkAssignment(n, children, scope, cond, inScopeCond, depth)
		return

	case "variable_declaration":
		// Bare `my $x;` without initializer: if shadowing an outer variable,
		// prevent stale lookups from the outer scope.
		e.handleBareVarDecl(children, scope, inScopeCond)
		return

	case "command_string":
		e.handleCommandString(n, children, scope, cond)
		for _, c := range children {
			if c != nil && c.IsNamed() {
				e.walk(c, scope, cond, inScopeCond, depth+1)
			}
		}
		return

	case "function_call_expression", "ambiguous_function_call_expression", "func1op_call_expression":
		e.walkFunctionCall(n, children, scope, cond, inScopeCond, depth)
		return

	case "method_call_expression":
		e.walkMethodCall(n, children, scope, cond, inScopeCond, depth)
		return
	}

	for _, c := range children {
		if c != nil && c.IsNamed() {
			e.walk(c, scope, cond, inScopeCond, depth+1)
		}
	}
}

func (e *perlExtractor) walkConditionalStatement(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	// Perl allows `if (my $x = expr) { ... }` where $x is scoped to the statement.
	stmtScope := newConstScope(scope)
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		switch field {
		case "condition":
			e.walk(c, stmtScope, cond, inScopeCond, depth+1)
		case "block":
			e.walk(c, stmtScope, true, false, depth+1)
		default:
			// elsif / else clauses
			e.walk(c, stmtScope, true, false, depth+1)
		}
	}
}

func (e *perlExtractor) walkElsif(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, depth int) {
	stmtScope := newConstScope(scope)
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		if field == "condition" {
			e.walk(c, stmtScope, true, true, depth+1)
		} else {
			e.walk(c, stmtScope, true, false, depth+1)
		}
	}
}

func (e *perlExtractor) walkLoopStatement(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	stmtScope := newConstScope(scope)
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		if field == "condition" {
			e.walk(c, stmtScope, cond, inScopeCond, depth+1)
		} else {
			e.walk(c, stmtScope, true, false, depth+1)
		}
	}
}

func (e *perlExtractor) walkForStatement(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	stmtScope := newConstScope(scope)
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		switch field {
		case "variable":
			if name, ok := e.scalarVarName(c); ok {
				stmtScope.setVar(name, "", false, true)
			}
		case "list":
			e.walk(c, stmtScope, cond, inScopeCond, depth+1)
		default:
			e.walk(c, stmtScope, true, false, depth+1)
		}
	}
}

func (e *perlExtractor) walkCStyleFor(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	stmtScope := newConstScope(scope)
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		switch field {
		case "initialiser", "condition":
			e.walk(c, stmtScope, cond, inScopeCond, depth+1)
		default:
			e.walk(c, stmtScope, true, true, depth+1)
		}
	}
}

func (e *perlExtractor) walkTryStatement(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, depth int) {
	for _, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		e.walk(c, scope, true, false, depth+1)
	}
}

func (e *perlExtractor) walkPostfixMod(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var condNode, exprNode *gotreesitter.Node
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		if n.FieldNameForChild(i, e.lang) == "condition" {
			condNode = c
		} else if exprNode == nil {
			exprNode = c
		}
	}
	if condNode != nil {
		e.walk(condNode, scope, cond, inScopeCond, depth+1)
	}
	if exprNode != nil {
		e.walk(exprNode, scope, true, true, depth+1)
	}
}

func (e *perlExtractor) walkPostfixFor(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var listNode, exprNode *gotreesitter.Node
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		if n.FieldNameForChild(i, e.lang) == "list" {
			listNode = c
		} else if exprNode == nil {
			exprNode = c
		}
	}
	if listNode != nil {
		e.walk(listNode, scope, cond, inScopeCond, depth+1)
	}
	if exprNode != nil {
		e.walk(exprNode, scope, true, true, depth+1)
	}
}

func (e *perlExtractor) walkTernary(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		if n.FieldNameForChild(i, e.lang) == "condition" {
			e.walk(c, scope, cond, inScopeCond, depth+1)
		} else {
			e.walk(c, scope, true, true, depth+1)
		}
	}
}

func (e *perlExtractor) walkBinaryExpr(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var left, right *gotreesitter.Node
	var op string
	for i, c := range children {
		if c == nil {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		switch field {
		case "left":
			if c.IsNamed() {
				left = c
			}
		case "right":
			if c.IsNamed() {
				right = c
			}
		case "operator":
			op = nodeText(c, e.srcBytes)
		}
	}

	if left != nil {
		e.walk(left, scope, cond, inScopeCond, depth+1)
	}

	// `$x =~ s/.../.../` or `$x =~ tr/.../.../` mutates $x in place: drop any
	// proved constant value for $x.
	if op == "=~" && left != nil && right != nil {
		rt := right.Type(e.lang)
		if rt == "substitution_regexp" || rt == "transliteration_expression" {
			if name, ok := e.scalarVarName(left); ok {
				e.invalidateVar(scope, name, cond || inScopeCond)
			}
		}
	}

	if right != nil {
		rightCond := cond
		rightInScopeCond := inScopeCond
		switch op {
		case "&&", "||", "//", "and", "or":
			rightCond = true
			rightInScopeCond = true
		}
		e.walk(right, scope, rightCond, rightInScopeCond, depth+1)
	}
}

func (e *perlExtractor) walkMapGrepSort(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var listNode, cbNode *gotreesitter.Node
	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, e.lang) {
		case "list":
			listNode = c
		case "callback":
			cbNode = c
		}
	}
	if listNode != nil {
		e.walk(listNode, scope, cond, inScopeCond, depth+1)
	}
	if cbNode != nil {
		e.walk(cbNode, scope, true, false, depth+1)
	}
}

func (e *perlExtractor) walkEvalOrDoFile(children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var keyword string
	var blockNode *gotreesitter.Node
	var argNodes []*gotreesitter.Node

	for _, c := range children {
		if c == nil {
			continue
		}
		ct := c.Type(e.lang)
		if !c.IsNamed() {
			if ct == "eval" || ct == "do" {
				keyword = ct
			}
			continue
		}
		if ct == "block" {
			blockNode = c
			continue
		}
		argNodes = append(argNodes, c)
	}

	if keyword == "eval" {
		if blockNode != nil {
			// Block `eval { ... }` is standard Perl exception handling: walk its
			// body with Cond=true and do NOT emit a DynamicEval alert.
			e.walk(blockNode, scope, true, false, depth+1)
			return
		}
		// String `eval $str` / `eval($expr)` / `eval "..."` / bare `eval`.
		line := 0
		if len(children) > 0 && children[0] != nil {
			line = e.nodeLine(children[0])
		}
		e.col.addDynamic(effects.DynamicEval, "eval", line)
		for _, a := range argNodes {
			e.walk(a, scope, cond, inScopeCond, depth+1)
		}
		return
	}

	if keyword == "do" {
		// `do $var` / `do($var)` vs literal `do "file.pl"`.
		// Note `do { ... }` is parsed as `do_expression`, not `eval_expression`.
		line := 0
		if len(children) > 0 && children[0] != nil {
			line = e.nodeLine(children[0])
		}
		var target *gotreesitter.Node
		for _, a := range argNodes {
			if a.Type(e.lang) == "filename" {
				target = e.unwrapSingleNamedChild(a)
			} else {
				target = a
			}
		}
		if target == nil || !e.isPureLiteralString(target, 0) {
			e.col.addDynamic(effects.DynamicEval, "do_dynamic", line)
		}
		for _, a := range argNodes {
			e.walk(a, scope, cond, inScopeCond, depth+1)
		}
	}
}

func (e *perlExtractor) handleSubstitutionRegexp(n *gotreesitter.Node, children []*gotreesitter.Node) {
	for _, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		if c.Type(e.lang) == "substitution_regexp_modifiers" {
			mods := nodeText(c, e.srcBytes)
			if strings.Count(mods, "e") >= 2 {
				e.col.addDynamic(effects.DynamicEval, "regex_eval_ee", e.nodeLine(n))
			}
			return
		}
	}
}

func (e *perlExtractor) handleBareVarDecl(children []*gotreesitter.Node, scope *constScope, inScopeCond bool) {
	for _, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		if name, ok := e.scalarVarName(c); ok {
			// Only shadow when an enclosing scope already holds a binding for name,
			// so `my $x; $x = "/etc/passwd";` inside the same scope stays single-assigned.
			if scope.parent != nil {
				if _, exists := scope.parent.lookupSingle(name); exists {
					scope.setVar(name, "", false, inScopeCond)
				}
			}
		}
	}
}

func (e *perlExtractor) walkAssignment(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var left *gotreesitter.Node
	var rightNodes []*gotreesitter.Node
	var op string

	for i, c := range children {
		if c == nil {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		switch field {
		case "left":
			if c.IsNamed() {
				left = c
			}
		case "operator":
			op = nodeText(c, e.srcBytes)
		case "right":
			if c.IsNamed() {
				rightNodes = append(rightNodes, c)
			}
		}
	}

	var right *gotreesitter.Node
	if len(rightNodes) == 1 {
		right = rightNodes[0]
	}

	// Walk RHS expressions first so sinks on the right-hand side are recorded.
	for _, r := range rightNodes {
		e.walk(r, scope, cond, inScopeCond, depth+1)
	}

	if left == nil {
		return
	}

	// Compound assignments (.=, +=, ||=, etc.) always drop single-assignment proof.
	if op != "=" {
		e.invalidateLHS(left, scope, cond || inScopeCond)
		return
	}

	// Handle single scalar declaration or assignment.
	switch left.Type(e.lang) {
	case "variable_declaration":
		lhsVars, isList := e.extractVarDeclScalars(left)
		if isList {
			e.assignList(lhsVars, right, scope, true, inScopeCond)
			return
		}
		if len(lhsVars) == 1 {
			e.assignSingle(lhsVars[0], right, scope, true, cond, inScopeCond)
		}

	case "localization_expression":
		// `local $x = ...`
		var target string
		for _, lc := range left.Children() {
			if lc != nil && lc.IsNamed() {
				if name, ok := e.scalarVarName(lc); ok {
					target = name
					break
				}
			}
		}
		if target != "" {
			e.assignSingle(target, right, scope, true, cond, inScopeCond)
		}

	case "scalar":
		if name, ok := e.scalarVarName(left); ok {
			e.assignSingle(name, right, scope, false, cond, inScopeCond)
		}

	case "list_expression":
		lhsVars := e.extractScalarList(left)
		if len(lhsVars) > 0 {
			e.assignList(lhsVars, right, scope, false, cond || inScopeCond)
		}
	}
}

func (e *perlExtractor) assignSingle(varName string, right *gotreesitter.Node, scope *constScope, isDecl bool, cond bool, inScopeCond bool) {
	targetScope := scope
	assignCond := inScopeCond
	if !isDecl {
		if owner := findOwningScope(scope, varName); owner != nil {
			targetScope = owner
			if owner != scope {
				// Reassigning an outer variable from inside a conditional/block.
				assignCond = cond || inScopeCond
			}
		} else {
			assignCond = cond || inScopeCond
		}
	}

	// Track HTTP client instances (`my $ua = LWP::UserAgent->new` / `HTTP::Tiny->new`)
	// and `HTTP::Request->new(METHOD => $url)`.
	if right != nil && right.Type(e.lang) == "method_call_expression" {
		if cls, ok := e.httpClientConstructor(right); ok {
			targetScope.setAlias(varName, cls)
			targetScope.setVar(varName, "", false, assignCond)
			return
		}
		if reqURL, ok := e.httpRequestConstructorURL(right, scope); ok {
			targetScope.setAlias(varName, "HTTP::Request:"+reqURL)
			targetScope.setVar(varName, "", false, assignCond)
			return
		}
	}

	val, ok := e.evalString(right, scope, 0)
	targetScope.setVar(varName, val, ok, assignCond)
}

func (e *perlExtractor) assignList(lhsVars []string, right *gotreesitter.Node, scope *constScope, isDecl bool, assignCond bool) {
	if right == nil {
		for _, v := range lhsVars {
			e.setVarScoped(scope, v, "", false, isDecl, assignCond)
		}
		return
	}
	var rhsItems []*gotreesitter.Node
	if right.Type(e.lang) == "list_expression" {
		rhsItems = e.listItems(right)
	} else {
		rhsItems = []*gotreesitter.Node{right}
	}
	for i, v := range lhsVars {
		if v == "" {
			continue
		}
		if i < len(rhsItems) {
			val, ok := e.evalString(rhsItems[i], scope, 0)
			e.setVarScoped(scope, v, val, ok, isDecl, assignCond)
		} else {
			e.setVarScoped(scope, v, "", false, isDecl, assignCond)
		}
	}
}

func (e *perlExtractor) setVarScoped(scope *constScope, varName, val string, ok, isDecl, assignCond bool) {
	targetScope := scope
	if !isDecl {
		if owner := findOwningScope(scope, varName); owner != nil {
			targetScope = owner
		}
	}
	targetScope.setVar(varName, val, ok, assignCond)
}

func (e *perlExtractor) invalidateLHS(left *gotreesitter.Node, scope *constScope, assignCond bool) {
	if left == nil {
		return
	}
	switch left.Type(e.lang) {
	case "scalar":
		if name, ok := e.scalarVarName(left); ok {
			e.invalidateVar(scope, name, assignCond)
		}
	case "variable_declaration":
		vars, _ := e.extractVarDeclScalars(left)
		for _, v := range vars {
			if v != "" {
				scope.setVar(v, "", false, assignCond)
			}
		}
	case "list_expression":
		for _, v := range e.extractScalarList(left) {
			if v != "" {
				e.invalidateVar(scope, v, assignCond)
			}
		}
	}
}

func (e *perlExtractor) invalidateVar(scope *constScope, name string, assignCond bool) {
	if owner := findOwningScope(scope, name); owner != nil {
		owner.setVar(name, "", false, assignCond)
		return
	}
	scope.setVar(name, "", false, assignCond)
}

func findOwningScope(scope *constScope, name string) *constScope {
	for cur := scope; cur != nil; cur = cur.parent {
		if cur.vars != nil {
			if _, ok := cur.vars[name]; ok {
				return cur
			}
		}
	}
	return nil
}

func (e *perlExtractor) extractVarDeclScalars(n *gotreesitter.Node) ([]string, bool) {
	var vars []string
	isList := false
	for i, c := range n.Children() {
		if c == nil {
			continue
		}
		if n.FieldNameForChild(i, e.lang) == "variables" {
			isList = true
		}
		if !c.IsNamed() {
			continue
		}
		if name, ok := e.scalarVarName(c); ok {
			vars = append(vars, name)
		} else if isList {
			// Placeholder to preserve positional alignment in `my ($a, @b, $c)`.
			vars = append(vars, "")
		}
	}
	return vars, isList
}

func (e *perlExtractor) extractScalarList(n *gotreesitter.Node) []string {
	var vars []string
	for _, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		if name, ok := e.scalarVarName(c); ok {
			vars = append(vars, name)
		} else {
			vars = append(vars, "")
		}
	}
	return vars
}

func (e *perlExtractor) handleCommandString(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool) {
	cmd, ok := e.evalCommandString(children, scope, 0)
	if !ok {
		return
	}
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return
	}
	e.col.addOp(effects.CodeOp{
		Kind:  effects.CodeOpShell,
		Shell: cmd,
		Cond:  cond,
		Line:  e.nodeLine(n),
	})
}

func (e *perlExtractor) walkFunctionCall(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var fnNode *gotreesitter.Node
	var indirectNode *gotreesitter.Node
	var argContainer []*gotreesitter.Node

	for i, c := range children {
		if c == nil {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		ct := c.Type(e.lang)
		if field == "function" || (fnNode == nil && ct == "function") {
			fnNode = c
			continue
		}
		if !c.IsNamed() {
			continue
		}
		if ct == "indirect_object" {
			indirectNode = c
			continue
		}
		argContainer = append(argContainer, c)
	}

	// Flatten arguments from list_expression (if present).
	args := e.flattenCallArgs(argContainer)

	// Walk argument sub-expressions first (e.g. `system(get("..."))` or `open($fh, "<", `cmd`)`).
	if indirectNode != nil {
		e.walk(indirectNode, scope, cond, inScopeCond, depth+1)
	}
	for _, a := range args {
		e.walk(a, scope, cond, inScopeCond, depth+1)
	}

	if fnNode == nil {
		return
	}
	rawFn := nodeText(fnNode, e.srcBytes)
	fn := strings.TrimPrefix(rawFn, "CORE::")
	line := e.nodeLine(n)

	switch fn {
	case "open":
		e.handleOpen(args, scope, cond, line)

	case "sysopen":
		e.handleSysopen(args, scope, cond, line)

	case "unlink":
		e.handleUnlink(args, scope, cond, line)

	case "rename":
		e.handleRename(args, scope, cond, line)

	case "system", "exec":
		e.handleSystemExec(indirectNode, args, scope, cond, line)

	case "readpipe":
		if len(args) == 1 {
			if cmd, ok := e.evalString(args[0], scope, 0); ok {
				cmd = strings.TrimSpace(cmd)
				if cmd != "" {
					e.col.addOp(effects.CodeOp{
						Kind:  effects.CodeOpShell,
						Shell: cmd,
						Cond:  cond,
						Line:  line,
					})
				}
			}
		}

	case "eval", "evalbytes":
		e.col.addDynamic(effects.DynamicEval, "eval", line)

	case "File::Copy::copy", "File::Copy::cp":
		e.handleCopy(args, scope, cond, line)

	case "File::Copy::move", "File::Copy::mv":
		e.handleMove(args, scope, cond, line)

	case "copy", "cp":
		if _, local := e.localSubs[fn]; !local {
			e.handleCopy(args, scope, cond, line)
		}

	case "move", "mv":
		if _, local := e.localSubs[fn]; !local {
			e.handleMove(args, scope, cond, line)
		}

	case "File::Path::rmtree", "File::Path::remove_tree":
		e.handleRmtree(args, scope, cond, line)

	case "rmtree", "remove_tree":
		if _, local := e.localSubs[fn]; !local {
			e.handleRmtree(args, scope, cond, line)
		}

	case "LWP::Simple::get", "LWP::Simple::getprint", "LWP::Simple::head":
		e.handleLWPSimpleGet(args, scope, cond, line, true)

	case "LWP::Simple::getstore", "LWP::Simple::mirror":
		e.handleLWPSimpleStore(args, scope, cond, line, true)

	case "get", "getprint":
		if _, local := e.localSubs[fn]; !local {
			e.handleLWPSimpleGet(args, scope, cond, line, e.hasLWPSimp)
		}

	case "head":
		if e.hasLWPSimp {
			if _, local := e.localSubs[fn]; !local {
				e.handleLWPSimpleGet(args, scope, cond, line, true)
			}
		}

	case "getstore", "mirror":
		if _, local := e.localSubs[fn]; !local {
			e.handleLWPSimpleStore(args, scope, cond, line, e.hasLWPSimp)
		}
	}
}

func (e *perlExtractor) handleOpen(args []*gotreesitter.Node, scope *constScope, cond bool, line int) {
	if len(args) < 2 {
		return
	}

	// 2-argument open: open($fh, $expr)
	if len(args) == 2 {
		expr, ok := e.evalString(args[1], scope, 0)
		if !ok {
			return
		}
		e.emitTwoArgOpen(expr, cond, line)
		return
	}

	// 3+-argument open: open($fh, $mode, $path_or_cmd, @rest)
	mode, ok := e.evalString(args[1], scope, 0)
	if !ok {
		return
	}
	baseMode := mode
	if idx := strings.IndexByte(baseMode, ':'); idx >= 0 {
		baseMode = baseMode[:idx]
	}
	baseMode = strings.TrimSpace(baseMode)

	switch baseMode {
	case "|-", "-|":
		e.emitExecOrShell(args[2:], scope, cond, line)

	case ">>", "+>>":
		if len(args) == 3 {
			if p, ok := e.evalString(args[2], scope, 0); ok && p != "" {
				e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileAppend, Path: p, Cond: cond, Line: line})
			}
		}

	case ">", "+>", "+<":
		if len(args) == 3 {
			if p, ok := e.evalString(args[2], scope, 0); ok && p != "" {
				e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: p, Cond: cond, Line: line})
			}
		}

	case "<", "":
		if len(args) == 3 {
			if p, ok := e.evalString(args[2], scope, 0); ok && p != "" {
				e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileRead, Path: p, Cond: cond, Line: line})
			}
		}
	}
}

func (e *perlExtractor) emitTwoArgOpen(expr string, cond bool, line int) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" || trimmed == "-" || trimmed == "|-" || trimmed == "-|" {
		return
	}
	// Ignore file descriptor dup forms (<&FD, >&FD, <=FD, >=FD).
	if strings.HasPrefix(trimmed, "<&") || strings.HasPrefix(trimmed, ">&") ||
		strings.HasPrefix(trimmed, "<=") || strings.HasPrefix(trimmed, ">=") {
		return
	}

	if strings.HasPrefix(trimmed, "|") {
		cmd := strings.TrimSpace(strings.TrimPrefix(trimmed, "|"))
		if cmd != "" {
			e.col.addOp(effects.CodeOp{Kind: effects.CodeOpShell, Shell: cmd, Cond: cond, Line: line})
		}
		return
	}
	if strings.HasSuffix(trimmed, "|") {
		cmd := strings.TrimSpace(strings.TrimSuffix(trimmed, "|"))
		if cmd != "" {
			e.col.addOp(effects.CodeOp{Kind: effects.CodeOpShell, Shell: cmd, Cond: cond, Line: line})
		}
		return
	}

	switch {
	case strings.HasPrefix(trimmed, "+>>"):
		if p := strings.TrimSpace(strings.TrimPrefix(trimmed, "+>>")); p != "" {
			e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileAppend, Path: p, Cond: cond, Line: line})
		}
	case strings.HasPrefix(trimmed, ">>"):
		if p := strings.TrimSpace(strings.TrimPrefix(trimmed, ">>")); p != "" {
			e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileAppend, Path: p, Cond: cond, Line: line})
		}
	case strings.HasPrefix(trimmed, "+>"):
		if p := strings.TrimSpace(strings.TrimPrefix(trimmed, "+>")); p != "" {
			e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: p, Cond: cond, Line: line})
		}
	case strings.HasPrefix(trimmed, "+<"):
		if p := strings.TrimSpace(strings.TrimPrefix(trimmed, "+<")); p != "" {
			e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: p, Cond: cond, Line: line})
		}
	case strings.HasPrefix(trimmed, ">"):
		if p := strings.TrimSpace(strings.TrimPrefix(trimmed, ">")); p != "" {
			e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: p, Cond: cond, Line: line})
		}
	case strings.HasPrefix(trimmed, "<"):
		if p := strings.TrimSpace(strings.TrimPrefix(trimmed, "<")); p != "" {
			e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileRead, Path: p, Cond: cond, Line: line})
		}
	default:
		e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileRead, Path: trimmed, Cond: cond, Line: line})
	}
}

func (e *perlExtractor) handleSysopen(args []*gotreesitter.Node, scope *constScope, cond bool, line int) {
	if len(args) < 3 {
		return
	}
	p, ok := e.evalString(args[1], scope, 0)
	if !ok || p == "" {
		return
	}
	flags := e.collectSysopenFlags(args[2], 0)
	if !flags.known {
		return
	}
	kind := effects.CodeOpFileRead
	switch {
	case flags.trunc:
		kind = effects.CodeOpFileWrite
	case flags.append:
		kind = effects.CodeOpFileAppend
	case flags.wronly || flags.rdwr || flags.creat:
		kind = effects.CodeOpFileWrite
	}
	e.col.addOp(effects.CodeOp{Kind: kind, Path: p, Cond: cond, Line: line})
}

type sysopenFlags struct {
	known  bool
	wronly bool
	rdwr   bool
	creat  bool
	trunc  bool
	append bool
}

func (e *perlExtractor) collectSysopenFlags(n *gotreesitter.Node, depth int) sysopenFlags {
	if n == nil || depth > maxPerlWalkDepth {
		return sysopenFlags{}
	}
	switch n.Type(e.lang) {
	case "bareword", "function", "func0op_call_expression", "function_call_expression":
		text := strings.TrimSuffix(strings.TrimSpace(nodeText(n, e.srcBytes)), "()")
		if idx := strings.LastIndex(text, "::"); idx >= 0 {
			text = text[idx+2:]
		}
		f := sysopenFlags{known: true}
		switch text {
		case "O_WRONLY":
			f.wronly = true
		case "O_RDWR":
			f.rdwr = true
		case "O_CREAT":
			f.creat = true
		case "O_TRUNC":
			f.trunc = true
		case "O_APPEND":
			f.append = true
		case "O_RDONLY", "O_EXCL", "O_NONBLOCK", "O_NDELAY", "O_NOCTTY", "O_SYNC", "O_BINARY", "O_CLOEXEC":
			// recognized constant; does not imply write/append by itself
		default:
			return sysopenFlags{}
		}
		return f

	case "number":
		if strings.TrimSpace(nodeText(n, e.srcBytes)) == "0" {
			return sysopenFlags{known: true}
		}
		return sysopenFlags{}

	case "binary_expression":
		var left, right *gotreesitter.Node
		var op string
		for i, c := range n.Children() {
			if c == nil {
				continue
			}
			switch n.FieldNameForChild(i, e.lang) {
			case "left":
				if c.IsNamed() {
					left = c
				}
			case "right":
				if c.IsNamed() {
					right = c
				}
			case "operator":
				op = nodeText(c, e.srcBytes)
			}
		}
		if op != "|" && op != "+" {
			return sysopenFlags{}
		}
		lf := e.collectSysopenFlags(left, depth+1)
		rf := e.collectSysopenFlags(right, depth+1)
		if !lf.known || !rf.known {
			return sysopenFlags{}
		}
		return sysopenFlags{
			known:  true,
			wronly: lf.wronly || rf.wronly,
			rdwr:   lf.rdwr || rf.rdwr,
			creat:  lf.creat || rf.creat,
			trunc:  lf.trunc || rf.trunc,
			append: lf.append || rf.append,
		}
	}
	return sysopenFlags{}
}

func (e *perlExtractor) handleUnlink(args []*gotreesitter.Node, scope *constScope, cond bool, line int) {
	for _, a := range args {
		vals, ok := e.evalListArg(a, scope)
		if !ok {
			continue
		}
		for _, p := range vals {
			if p != "" {
				e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileDelete, Path: p, Cond: cond, Line: line})
			}
		}
	}
}

func (e *perlExtractor) handleRename(args []*gotreesitter.Node, scope *constScope, cond bool, line int) {
	if len(args) < 2 {
		return
	}
	if src, ok := e.evalString(args[0], scope, 0); ok && src != "" {
		e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileDelete, Path: src, Cond: cond, Line: line})
	}
	if dst, ok := e.evalString(args[1], scope, 0); ok && dst != "" {
		e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: dst, Cond: cond, Line: line})
	}
}

func (e *perlExtractor) handleCopy(args []*gotreesitter.Node, scope *constScope, cond bool, line int) {
	if len(args) < 2 {
		return
	}
	if src, ok := e.evalString(args[0], scope, 0); ok && src != "" {
		e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileRead, Path: src, Cond: cond, Line: line})
	}
	if dst, ok := e.evalString(args[1], scope, 0); ok && dst != "" {
		e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: dst, Cond: cond, Line: line})
	}
}

func (e *perlExtractor) handleMove(args []*gotreesitter.Node, scope *constScope, cond bool, line int) {
	if len(args) < 2 {
		return
	}
	if src, ok := e.evalString(args[0], scope, 0); ok && src != "" {
		e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileDelete, Path: src, Cond: cond, Line: line})
	}
	if dst, ok := e.evalString(args[1], scope, 0); ok && dst != "" {
		e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: dst, Cond: cond, Line: line})
	}
}

func (e *perlExtractor) handleRmtree(args []*gotreesitter.Node, scope *constScope, cond bool, line int) {
	for _, a := range args {
		if a == nil {
			continue
		}
		switch a.Type(e.lang) {
		case "anonymous_array_expression":
			// rmtree(["/tmp/a", "/tmp/b"])
			items := e.flattenCallArgs(namedChildren(a))
			for _, item := range items {
				if p, ok := e.evalString(item, scope, 0); ok && p != "" {
					e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileDelete, Path: p, Cond: cond, Line: line})
				}
			}
		case "anonymous_hash_expression", "number":
			// Trailing options hashref or legacy numeric verbosity/safe flags.
			continue
		default:
			vals, ok := e.evalListArg(a, scope)
			if !ok {
				continue
			}
			for _, p := range vals {
				if p != "" {
					e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileDelete, Path: p, Cond: cond, Line: line})
				}
			}
		}
	}
}

func (e *perlExtractor) handleSystemExec(indirect *gotreesitter.Node, args []*gotreesitter.Node, scope *constScope, cond bool, line int) {
	if indirect != nil {
		// `system { $prog } @args`: always direct execvp with $prog as the executable.
		progNode := e.extractIndirectObjectExpr(indirect)
		prog, ok := e.evalString(progNode, scope, 0)
		if !ok || prog == "" {
			return
		}
		argv := []string{prog}
		// In Perl `system { $prog } $argv0, $arg1, ...`, args[0] overrides argv[0]
		// and args[1:] are the actual child arguments.
		var expanded []string
		for _, a := range args {
			vals, ok := e.evalListArg(a, scope)
			if !ok {
				return
			}
			expanded = append(expanded, vals...)
		}
		if len(expanded) > 1 {
			argv = append(argv, expanded[1:]...)
		}
		e.col.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: argv, Cond: cond, Line: line})
		return
	}

	e.emitExecOrShell(args, scope, cond, line)
}

func (e *perlExtractor) extractIndirectObjectExpr(indirect *gotreesitter.Node) *gotreesitter.Node {
	if indirect == nil {
		return nil
	}
	for _, c := range indirect.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		if c.Type(e.lang) == "block" {
			var stmts []*gotreesitter.Node
			for _, bc := range c.Children() {
				if bc != nil && bc.IsNamed() {
					stmts = append(stmts, bc)
				}
			}
			if len(stmts) == 1 && stmts[0].Type(e.lang) == "expression_statement" {
				return e.unwrapSingleNamedChild(stmts[0])
			}
			return nil
		}
		return c
	}
	return nil
}

func (e *perlExtractor) emitExecOrShell(args []*gotreesitter.Node, scope *constScope, cond bool, line int) {
	if len(args) == 0 {
		return
	}
	var items []string
	for _, a := range args {
		vals, ok := e.evalListArg(a, scope)
		if !ok {
			return
		}
		items = append(items, vals...)
	}
	if len(items) == 0 {
		return
	}
	if len(items) >= 2 {
		if items[0] == "" {
			return
		}
		e.col.addOp(effects.CodeOp{
			Kind: effects.CodeOpExec,
			Argv: items,
			Cond: cond,
			Line: line,
		})
		return
	}

	// Single string argument: Perl invokes /bin/sh -c iff shell metacharacters
	// (or a leading FOO=bar env assignment) are present; otherwise splits
	// whitespace for direct execvp.
	cmd := strings.TrimSpace(items[0])
	if cmd == "" {
		return
	}
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return
	}
	if strings.ContainsAny(cmd, perlShellMetachars) || strings.ContainsRune(fields[0], '=') {
		e.col.addOp(effects.CodeOp{
			Kind:  effects.CodeOpShell,
			Shell: cmd,
			Cond:  cond,
			Line:  line,
		})
		return
	}
	e.col.addOp(effects.CodeOp{
		Kind: effects.CodeOpExec,
		Argv: fields,
		Cond: cond,
		Line: line,
	})
}

func (e *perlExtractor) handleLWPSimpleGet(args []*gotreesitter.Node, scope *constScope, cond bool, line int, trustedModule bool) {
	if len(args) < 1 {
		return
	}
	u, ok := e.evalString(args[0], scope, 0)
	if !ok || u == "" {
		return
	}
	if !trustedModule && !isHTTPURL(u) {
		return
	}
	e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
}

func (e *perlExtractor) handleLWPSimpleStore(args []*gotreesitter.Node, scope *constScope, cond bool, line int, trustedModule bool) {
	if len(args) < 2 {
		return
	}
	u, uOK := e.evalString(args[0], scope, 0)
	if uOK && u != "" && (trustedModule || isHTTPURL(u)) {
		e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
	} else if !trustedModule {
		return
	}
	if f, fOK := e.evalString(args[1], scope, 0); fOK && f != "" {
		e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: f, Cond: cond, Line: line})
	}
}

func (e *perlExtractor) walkMethodCall(n *gotreesitter.Node, children []*gotreesitter.Node, scope *constScope, cond bool, inScopeCond bool, depth int) {
	var invocant, methodNode *gotreesitter.Node
	var argContainer []*gotreesitter.Node

	for i, c := range children {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, e.lang) {
		case "invocant":
			invocant = c
		case "method":
			methodNode = c
		case "arguments":
			argContainer = append(argContainer, c)
		}
	}

	args := e.flattenCallArgs(argContainer)

	// Walk invocant and arguments for nested sinks.
	if invocant != nil {
		e.walk(invocant, scope, cond, inScopeCond, depth+1)
	}
	for _, a := range args {
		e.walk(a, scope, cond, inScopeCond, depth+1)
	}

	if invocant == nil || methodNode == nil {
		return
	}
	method := nodeText(methodNode, e.srcBytes)
	line := e.nodeLine(n)

	// IO::Socket::INET->new(...) (and IO::Socket::IP / IO::Socket::SSL).
	if method == "new" && e.isSocketClass(invocant) {
		e.handleSocketNew(args, scope, cond, line)
		return
	}

	// LWP::UserAgent / HTTP::Tiny method calls.
	clientKind := e.identifyHTTPClient(invocant, scope)
	switch method {
	case "get", "post", "put", "delete", "head", "patch", "post_form":
		if len(args) >= 1 {
			if u, ok := e.evalString(args[0], scope, 0); ok && u != "" {
				if clientKind != "" || isHTTPURL(u) {
					e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
				}
			}
		}

	case "mirror":
		if len(args) >= 2 {
			u, uOK := e.evalString(args[0], scope, 0)
			if uOK && u != "" && (clientKind != "" || isHTTPURL(u)) {
				e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
				if f, fOK := e.evalString(args[1], scope, 0); fOK && f != "" {
					e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: f, Cond: cond, Line: line})
				}
			} else if clientKind != "" {
				if f, fOK := e.evalString(args[1], scope, 0); fOK && f != "" {
					e.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: f, Cond: cond, Line: line})
				}
			}
		}

	case "request":
		e.handleHTTPRequest(clientKind, args, scope, cond, line)
	}
}

func (e *perlExtractor) isSocketClass(n *gotreesitter.Node) bool {
	if n == nil {
		return false
	}
	t := n.Type(e.lang)
	if t != "bareword" && t != "package" {
		return false
	}
	switch nodeText(n, e.srcBytes) {
	case "IO::Socket::INET", "IO::Socket::IP", "IO::Socket::SSL":
		return true
	}
	return false
}

func (e *perlExtractor) handleSocketNew(args []*gotreesitter.Node, scope *constScope, cond bool, line int) {
	if len(args) == 0 {
		return
	}
	// Single positional arg: IO::Socket::INET->new("evil.com:4444") or hashref.
	if len(args) == 1 {
		if args[0].Type(e.lang) == "anonymous_hash_expression" {
			args = e.flattenCallArgs(namedChildren(args[0]))
		} else {
			if host, ok := e.evalString(args[0], scope, 0); ok && host != "" {
				e.col.addOp(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: host, Cond: cond, Line: line})
			}
			return
		}
	}

	var peerHost, peerPort string
	for i := 0; i+1 < len(args); i += 2 {
		key, ok := e.evalString(args[i], scope, 0)
		if !ok {
			continue
		}
		switch key {
		case "PeerAddr", "PeerHost":
			if v, ok := e.evalString(args[i+1], scope, 0); ok && v != "" {
				peerHost = v
			}
		case "PeerPort":
			if v, ok := e.evalStringOrNumber(args[i+1], scope, 0); ok && v != "" {
				peerPort = v
			}
		}
	}
	if peerHost == "" {
		return
	}
	host := peerHost
	if peerPort != "" && !hostHasPort(peerHost) {
		if strings.Contains(peerHost, ":") && !strings.HasPrefix(peerHost, "[") {
			host = "[" + peerHost + "]:" + peerPort
		} else {
			host = peerHost + ":" + peerPort
		}
	}
	e.col.addOp(effects.CodeOp{
		Kind: effects.CodeOpNetConnect,
		Host: host,
		Cond: cond,
		Line: line,
	})
}

func hostHasPort(h string) bool {
	if strings.HasPrefix(h, "[") {
		return strings.Contains(h, "]:")
	}
	// Single colon indicates host:port; multiple colons without brackets is bare IPv6.
	return strings.Count(h, ":") == 1
}

func (e *perlExtractor) httpClientConstructor(n *gotreesitter.Node) (string, bool) {
	if n == nil || n.Type(e.lang) != "method_call_expression" {
		return "", false
	}
	var invocant, methodNode *gotreesitter.Node
	for i, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, e.lang) {
		case "invocant":
			invocant = c
		case "method":
			methodNode = c
		}
	}
	if invocant == nil || methodNode == nil || nodeText(methodNode, e.srcBytes) != "new" {
		return "", false
	}
	switch nodeText(invocant, e.srcBytes) {
	case "LWP::UserAgent", "HTTP::Tiny":
		return nodeText(invocant, e.srcBytes), true
	}
	return "", false
}

func (e *perlExtractor) httpRequestConstructorURL(n *gotreesitter.Node, scope *constScope) (string, bool) {
	if n == nil || n.Type(e.lang) != "method_call_expression" {
		return "", false
	}
	var invocant, methodNode *gotreesitter.Node
	var argContainer []*gotreesitter.Node
	for i, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, e.lang) {
		case "invocant":
			invocant = c
		case "method":
			methodNode = c
		case "arguments":
			argContainer = append(argContainer, c)
		}
	}
	if invocant == nil || methodNode == nil {
		return "", false
	}
	if nodeText(invocant, e.srcBytes) != "HTTP::Request" || nodeText(methodNode, e.srcBytes) != "new" {
		return "", false
	}
	args := e.flattenCallArgs(argContainer)
	if len(args) < 2 {
		return "", false
	}
	return e.evalString(args[1], scope, 0)
}

func (e *perlExtractor) identifyHTTPClient(invocant *gotreesitter.Node, scope *constScope) string {
	if invocant == nil {
		return ""
	}
	switch invocant.Type(e.lang) {
	case "method_call_expression":
		if cls, ok := e.httpClientConstructor(invocant); ok {
			return cls
		}
	case "scalar":
		if name, ok := e.scalarVarName(invocant); ok {
			if target, ok := scope.lookupAlias(name); ok {
				if target == "LWP::UserAgent" || target == "HTTP::Tiny" {
					return target
				}
			}
		}
	}
	return ""
}

func (e *perlExtractor) handleHTTPRequest(clientKind string, args []*gotreesitter.Node, scope *constScope, cond bool, line int) {
	if len(args) == 0 {
		return
	}
	// HTTP::Tiny style: $http->request("GET", "https://...", ...)
	if len(args) >= 2 {
		if u, ok := e.evalString(args[1], scope, 0); ok && u != "" {
			if clientKind == "HTTP::Tiny" || isHTTPURL(u) {
				e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
				return
			}
		}
	}

	// LWP::UserAgent style: $ua->request(HTTP::Request->new(GET => "https://..."))
	arg0 := args[0]
	switch arg0.Type(e.lang) {
	case "method_call_expression":
		if u, ok := e.httpRequestConstructorURL(arg0, scope); ok && u != "" {
			e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
		}
	case "scalar":
		if name, ok := e.scalarVarName(arg0); ok {
			if target, ok := scope.lookupAlias(name); ok && strings.HasPrefix(target, "HTTP::Request:") {
				u := strings.TrimPrefix(target, "HTTP::Request:")
				if u != "" {
					e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
				}
			}
		}
	case "function_call_expression", "ambiguous_function_call_expression":
		// HTTP::Request::Common helpers: GET("https://..."), POST("https://...")
		var fn string
		var subArgs []*gotreesitter.Node
		for i, c := range arg0.Children() {
			if c == nil || !c.IsNamed() {
				continue
			}
			if arg0.FieldNameForChild(i, e.lang) == "function" || c.Type(e.lang) == "function" {
				fn = nodeText(c, e.srcBytes)
			} else {
				subArgs = append(subArgs, c)
			}
		}
		switch fn {
		case "GET", "POST", "PUT", "DELETE", "HEAD", "PATCH":
			flat := e.flattenCallArgs(subArgs)
			if len(flat) >= 1 {
				if u, ok := e.evalString(flat[0], scope, 0); ok && u != "" {
					if clientKind != "" || isHTTPURL(u) {
						e.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
					}
				}
			}
		}
	}
}

func isHTTPURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// flattenCallArgs unwraps list_expression nodes into a flat slice of argument expressions.
func (e *perlExtractor) flattenCallArgs(nodes []*gotreesitter.Node) []*gotreesitter.Node {
	var out []*gotreesitter.Node
	for _, n := range nodes {
		if n == nil || !n.IsNamed() {
			continue
		}
		if n.Type(e.lang) == "list_expression" {
			out = append(out, e.listItems(n)...)
		} else {
			out = append(out, n)
		}
	}
	return out
}

func (e *perlExtractor) listItems(list *gotreesitter.Node) []*gotreesitter.Node {
	var out []*gotreesitter.Node
	for _, c := range list.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		if c.Type(e.lang) == "list_expression" {
			out = append(out, e.listItems(c)...)
		} else {
			out = append(out, c)
		}
	}
	return out
}

func (e *perlExtractor) unwrapSingleNamedChild(n *gotreesitter.Node) *gotreesitter.Node {
	if n == nil {
		return nil
	}
	var found *gotreesitter.Node
	for _, c := range n.Children() {
		if c != nil && c.IsNamed() {
			if found != nil {
				return nil
			}
			found = c
		}
	}
	return found
}

// evalListArg evaluates an argument node into 1+ static strings (handling qw(...)).
func (e *perlExtractor) evalListArg(n *gotreesitter.Node, scope *constScope) ([]string, bool) {
	if n == nil {
		return nil, false
	}
	switch n.Type(e.lang) {
	case "quoted_word_list":
		return e.evalQuotedWordList(n)
	case "list_expression":
		var out []string
		for _, item := range e.listItems(n) {
			vals, ok := e.evalListArg(item, scope)
			if !ok {
				return nil, false
			}
			out = append(out, vals...)
		}
		return out, true
	}
	s, ok := e.evalString(n, scope, 0)
	if !ok {
		return nil, false
	}
	return []string{s}, true
}

func (e *perlExtractor) evalQuotedWordList(n *gotreesitter.Node) ([]string, bool) {
	content, ok := e.evalSingleQuotedContent(n.Children())
	if !ok {
		return nil, false
	}
	return strings.Fields(content), true
}

// isPureLiteralString reports whether n is a pure compile-time literal string
// (single-quoted, q(), non-interpolated double-quoted/qq(), or literal `.`
// concatenation of pure literals — no variable references).
func (e *perlExtractor) isPureLiteralString(n *gotreesitter.Node, depth int) bool {
	if n == nil || depth > maxPerlWalkDepth {
		return false
	}
	switch n.Type(e.lang) {
	case "string_literal":
		return true
	case "interpolated_string_literal":
		_, ok := e.evalInterpolatedContent(n.Children(), nil, depth+1, false)
		return ok
	case "binary_expression":
		var left, right *gotreesitter.Node
		var op string
		for i, c := range n.Children() {
			if c == nil {
				continue
			}
			switch n.FieldNameForChild(i, e.lang) {
			case "left":
				if c.IsNamed() {
					left = c
				}
			case "right":
				if c.IsNamed() {
					right = c
				}
			case "operator":
				op = nodeText(c, e.srcBytes)
			}
		}
		return op == "." && e.isPureLiteralString(left, depth+1) && e.isPureLiteralString(right, depth+1)
	}
	return false
}

func (e *perlExtractor) evalStringOrNumber(n *gotreesitter.Node, scope *constScope, depth int) (string, bool) {
	if n == nil || depth > maxPerlWalkDepth {
		return "", false
	}
	if n.Type(e.lang) == "number" {
		s := strings.ReplaceAll(strings.TrimSpace(nodeText(n, e.srcBytes)), "_", "")
		if s == "" {
			return "", false
		}
		return s, true
	}
	return e.evalString(n, scope, depth)
}

// evalString conservatively evaluates n to a static string.
func (e *perlExtractor) evalString(n *gotreesitter.Node, scope *constScope, depth int) (string, bool) {
	if n == nil || depth > maxPerlWalkDepth {
		return "", false
	}
	switch n.Type(e.lang) {
	case "string_literal":
		return e.evalSingleQuotedContent(n.Children())

	case "interpolated_string_literal":
		return e.evalInterpolatedContent(n.Children(), scope, depth+1, true)

	case "autoquoted_bareword":
		return nodeText(n, e.srcBytes), true

	case "binary_expression":
		var left, right *gotreesitter.Node
		var op string
		for i, c := range n.Children() {
			if c == nil {
				continue
			}
			switch n.FieldNameForChild(i, e.lang) {
			case "left":
				if c.IsNamed() {
					left = c
				}
			case "right":
				if c.IsNamed() {
					right = c
				}
			case "operator":
				op = nodeText(c, e.srcBytes)
			}
		}
		if op != "." {
			return "", false
		}
		lv, lok := e.evalString(left, scope, depth+1)
		if !lok {
			return "", false
		}
		rv, rok := e.evalString(right, scope, depth+1)
		if !rok {
			return "", false
		}
		return lv + rv, true

	case "scalar":
		if scope == nil {
			return "", false
		}
		name, ok := e.scalarVarName(n)
		if !ok {
			return "", false
		}
		return scope.lookupSingle(name)

	case "hash_element_expression":
		return e.evalEnvHashElement(n, scope, depth+1)

	case "array_element_expression":
		return e.evalArgvElement(n, depth+1)
	}
	return "", false
}

func (e *perlExtractor) evalSingleQuotedContent(children []*gotreesitter.Node) (string, bool) {
	var contentNode *gotreesitter.Node
	for _, c := range children {
		if c != nil && c.IsNamed() && c.Type(e.lang) == "string_content" {
			contentNode = c
			break
		}
	}
	if contentNode == nil {
		return "", true
	}
	start, end := contentNode.StartByte(), contentNode.EndByte()
	if int(end) > len(e.srcBytes) || start > end {
		return "", false
	}
	cChildren := contentNode.Children()
	if len(cChildren) == 0 {
		return string(e.srcBytes[start:end]), true
	}

	var sb strings.Builder
	cursor := start
	for _, ch := range cChildren {
		if ch == nil {
			continue
		}
		cs, ce := ch.StartByte(), ch.EndByte()
		if cs < cursor || ce > end {
			return "", false
		}
		if cs > cursor {
			sb.Write(e.srcBytes[cursor:cs])
		}
		raw := string(e.srcBytes[cs:ce])
		switch ch.Type(e.lang) {
		case "escaped_delimiter":
			if len(raw) >= 2 && raw[0] == '\\' {
				sb.WriteString(raw[1:])
			} else {
				sb.WriteString(raw)
			}
		case "escape_sequence":
			if raw == `\\` {
				sb.WriteByte('\\')
			} else {
				sb.WriteString(raw)
			}
		default:
			sb.WriteString(raw)
		}
		cursor = ce
	}
	if cursor < end {
		sb.Write(e.srcBytes[cursor:end])
	}
	return sb.String(), true
}

func (e *perlExtractor) evalInterpolatedContent(children []*gotreesitter.Node, scope *constScope, depth int, allowVarInterp bool) (string, bool) {
	var contentNode *gotreesitter.Node
	for _, c := range children {
		if c != nil && c.IsNamed() && c.Type(e.lang) == "string_content" {
			contentNode = c
			break
		}
	}
	if contentNode == nil {
		return "", true
	}
	start, end := contentNode.StartByte(), contentNode.EndByte()
	if int(end) > len(e.srcBytes) || start > end {
		return "", false
	}
	cChildren := contentNode.Children()
	if len(cChildren) == 0 {
		return string(e.srcBytes[start:end]), true
	}

	var sb strings.Builder
	cursor := start
	for _, ch := range cChildren {
		if ch == nil {
			continue
		}
		cs, ce := ch.StartByte(), ch.EndByte()
		if cs < cursor || ce > end {
			return "", false
		}
		if cs > cursor {
			sb.Write(e.srcBytes[cursor:cs])
		}
		ct := ch.Type(e.lang)
		switch ct {
		case "not-interpolated":
			sb.Write(e.srcBytes[cs:ce])
		case "escaped_delimiter":
			raw := string(e.srcBytes[cs:ce])
			if len(raw) >= 2 && raw[0] == '\\' {
				sb.WriteString(raw[1:])
			} else {
				sb.WriteString(raw)
			}
		case "escape_sequence":
			unesc, ok := unescapePerlDoubleQuote(string(e.srcBytes[cs:ce]))
			if !ok {
				return "", false
			}
			sb.WriteString(unesc)
		case "scalar", "hash_element_expression", "array_element_expression":
			if !allowVarInterp {
				return "", false
			}
			v, ok := e.evalString(ch, scope, depth+1)
			if !ok {
				return "", false
			}
			sb.WriteString(v)
		default:
			// Unresolved interpolation (e.g. @arr, slices, method calls).
			return "", false
		}
		cursor = ce
	}
	if cursor < end {
		sb.Write(e.srcBytes[cursor:end])
	}
	return sb.String(), true
}

func (e *perlExtractor) evalCommandString(children []*gotreesitter.Node, scope *constScope, depth int) (string, bool) {
	// Single-quoted `qx'...'` does NOT interpolate variables.
	isQX := false
	singleQuoted := false
	for _, c := range children {
		if c == nil || c.IsNamed() {
			continue
		}
		ct := c.Type(e.lang)
		if ct == "qx" {
			isQX = true
			continue
		}
		if isQX && nodeText(c, e.srcBytes) == "'" {
			singleQuoted = true
			break
		}
		if ct == "'" && isQX {
			// Opening delimiter wasn't single quote.
			break
		}
	}
	if singleQuoted {
		return e.evalSingleQuotedContent(children)
	}
	return e.evalInterpolatedContent(children, scope, depth+1, true)
}

func unescapePerlDoubleQuote(raw string) (string, bool) {
	if len(raw) < 2 || raw[0] != '\\' {
		return raw, true
	}
	switch raw[1] {
	case 'n':
		return "\n", true
	case 'r':
		return "\r", true
	case 't':
		return "\t", true
	case 'f':
		return "\f", true
	case 'b':
		return "\b", true
	case 'a':
		return "\a", true
	case 'e':
		return "\x1b", true
	case '\\', '"', '\'', '$', '@', '%', '/', '{', '}', '[', ']', '(', ')', '`', '-':
		return raw[1:], true
	case 'x':
		if len(raw) == 4 {
			v, err := strconv.ParseUint(raw[2:], 16, 8)
			if err == nil {
				return string([]byte{byte(v)}), true
			}
		}
		return "", false
	case 'U', 'L', 'Q', 'u', 'l', 'E', 'F', 'N', 'c', 'o':
		// Case-folding / Unicode named / control escapes: bail conservatively.
		return "", false
	default:
		if len(raw) == 2 && (raw[1] < '0' || raw[1] > '9') &&
			!(raw[1] >= 'a' && raw[1] <= 'z') && !(raw[1] >= 'A' && raw[1] <= 'Z') {
			return raw[1:], true
		}
		return "", false
	}
}

func (e *perlExtractor) evalEnvHashElement(n *gotreesitter.Node, scope *constScope, depth int) (string, bool) {
	var hashNode, keyNode *gotreesitter.Node
	for i, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, e.lang) {
		case "hash":
			hashNode = c
		case "key":
			keyNode = c
		}
	}
	if hashNode == nil || keyNode == nil || nodeText(hashNode, e.srcBytes) != "$ENV" {
		return "", false
	}
	key, ok := e.evalString(keyNode, scope, depth+1)
	if !ok || key != "HOME" {
		return "", false
	}
	if e.src.Foreign {
		return "", false
	}
	if e.src.Home != "" {
		home := e.src.Home
		if len(home) > 1 {
			home = strings.TrimRight(home, `/\`)
		}
		return home, true
	}
	return "~", true
}

func (e *perlExtractor) evalArgvElement(n *gotreesitter.Node, depth int) (string, bool) {
	var arrNode, idxNode *gotreesitter.Node
	for i, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, e.lang) {
		case "array":
			arrNode = c
		case "index":
			idxNode = c
		}
	}
	if arrNode == nil || idxNode == nil || nodeText(arrNode, e.srcBytes) != "$ARGV" {
		return "", false
	}
	idx, ok := e.evalIntLiteral(idxNode)
	if !ok {
		return "", false
	}
	if idx < 0 {
		idx = len(e.src.Args) + idx
	}
	return argWordStatic(e.src.Args, idx)
}

func (e *perlExtractor) evalIntLiteral(n *gotreesitter.Node) (int, bool) {
	if n == nil {
		return 0, false
	}
	switch n.Type(e.lang) {
	case "number":
		raw := strings.ReplaceAll(strings.TrimSpace(nodeText(n, e.srcBytes)), "_", "")
		v, err := strconv.Atoi(raw)
		if err != nil {
			return 0, false
		}
		return v, true
	case "unary_expression":
		var op string
		var operand *gotreesitter.Node
		for i, c := range n.Children() {
			if c == nil {
				continue
			}
			switch n.FieldNameForChild(i, e.lang) {
			case "operator":
				op = nodeText(c, e.srcBytes)
			case "operand":
				if c.IsNamed() {
					operand = c
				}
			}
		}
		v, ok := e.evalIntLiteral(operand)
		if !ok {
			return 0, false
		}
		switch op {
		case "-":
			return -v, true
		case "+":
			return v, true
		}
	}
	return 0, false
}

// scalarVarName returns "$name" for a simple identifier scalar ($x or ${x}).
func (e *perlExtractor) scalarVarName(n *gotreesitter.Node) (string, bool) {
	if n == nil || n.Type(e.lang) != "scalar" {
		return "", false
	}
	for _, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		if c.Type(e.lang) == "varname" {
			if len(c.Children()) != 0 {
				return "", false
			}
			name := nodeText(c, e.srcBytes)
			if !isSimplePerlIdent(name) {
				return "", false
			}
			return "$" + name, true
		}
	}
	return "", false
}

func isSimplePerlIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if i == 0 {
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_') {
				return false
			}
			continue
		}
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_') {
			return false
		}
	}
	// Special variable $_ should never be tracked as a constant across statements.
	return s != "_"
}
