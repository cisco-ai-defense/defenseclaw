// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strconv"
	"strings"

	"github.com/odvcencio/gotreesitter"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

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
		if len(args) == 1 {
			if decoded, ok := e.evalString(args[0], scope, 0); ok && decoded != "" {
				e.mergeDecodedPass(decoded, cond)
			}
		}

	case "print", "say":
		e.handlePrint(fn, indirectNode, args, scope)

	case "close":
		if len(args) >= 1 {
			if fh := e.extractFileHandleName(args[0]); fh != "" {
				scope.setAlias("fh:"+fh, "-1")
			}
		}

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
	fhName := e.extractFileHandleName(args[0])
	beforeLen := len(e.col.ops)
	defer func() {
		if fhName == "" {
			return
		}
		if len(e.col.ops) == beforeLen+1 && (e.col.ops[beforeLen].Kind == effects.CodeOpFileWrite || e.col.ops[beforeLen].Kind == effects.CodeOpFileAppend) {
			scope.setAlias("fh:"+fhName, strconv.Itoa(beforeLen))
		} else {
			scope.setAlias("fh:"+fhName, "-1")
		}
	}()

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

func (e *perlExtractor) extractFileHandleName(n *gotreesitter.Node) string {
	if n == nil {
		return ""
	}
	switch n.Type(e.lang) {
	case "variable_declaration":
		vars, _ := e.extractVarDeclScalars(n)
		if len(vars) == 1 {
			return vars[0]
		}
	case "scalar":
		if name, ok := e.scalarVarName(n); ok {
			return name
		}
	case "bareword":
		return nodeText(n, e.srcBytes)
	}
	return ""
}

func (e *perlExtractor) extractIndirectFH(n *gotreesitter.Node) string {
	if n == nil {
		return ""
	}
	for _, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch c.Type(e.lang) {
		case "scalar":
			if name, ok := e.scalarVarName(c); ok {
				return name
			}
		case "bareword":
			return nodeText(c, e.srcBytes)
		case "block":
			if stmt := e.unwrapSingleNamedChild(c); stmt != nil {
				if inner := e.unwrapSingleNamedChild(stmt); inner != nil {
					if name := e.extractFileHandleName(inner); name != "" {
						return name
					}
				}
			}
		}
	}
	return ""
}

func (e *perlExtractor) handlePrint(fn string, indirect *gotreesitter.Node, args []*gotreesitter.Node, scope *constScope) {
	if indirect == nil || len(args) == 0 {
		return
	}
	fhName := e.extractIndirectFH(indirect)
	if fhName == "" {
		return
	}
	idxStr, ok := scope.lookupAlias("fh:" + fhName)
	if !ok {
		return
	}
	idx, err := strconv.Atoi(idxStr)
	if err != nil || idx < 0 || idx >= len(e.col.ops) {
		return
	}
	var sb strings.Builder
	for _, a := range args {
		s, ok := e.evalString(a, scope, 0)
		if !ok {
			return
		}
		sb.WriteString(s)
	}
	if fn == "say" {
		sb.WriteByte('\n')
	}
	clean := sanitizeWriteData(sb.String())
	if clean == "" {
		return
	}
	if e.col.ops[idx].Data == "" {
		e.col.ops[idx].Data = clean
	} else if len(e.col.ops[idx].Data)+len(clean) <= MaxBodyBytes {
		e.col.ops[idx].Data += clean
	}
}
