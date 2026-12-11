// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// cmdTextSpansGitBashAST extracts top-level quoted words, comments, and
// here-document bodies from a Git Bash command using the shared single-parse
// shellparse AST (reusing the per-call CallScope instead of running a separate
// hand-rolled quote/heredoc/substitution lexer).
//
// When command fails to parse (syntax error, unterminated quote/heredoc, or
// over reading budget), it returns nil so no text is hidden as benign prose
// (fail-safe: over-read, never under-read).
func cmdTextSpansGitBashAST(command string) []cmdTextSpan {
	file, ok := shellparse.ParseWithComments(command)
	if !ok || file == nil {
		return nil
	}
	redefines := cmdGitBashASTRedefines(file)

	var spans []cmdTextSpan
	addSpan := func(sp cmdTextSpan) {
		if sp.start < 0 || sp.end <= sp.start || sp.end > len(command) {
			return
		}
		spans = append(spans, sp)
	}

	var stack []syntax.Node
	var dblDepth int
	var hdocDepth int

	syntax.Walk(file, func(node syntax.Node) bool {
		if node == nil {
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				switch t := top.(type) {
				case *syntax.DblQuoted:
					dblDepth--
				case *syntax.Redirect:
					if (t.Op == syntax.Hdoc || t.Op == syntax.DashHdoc) && t.Hdoc != nil {
						hdocDepth--
					}
				}
			}
			return true
		}

		switch n := node.(type) {
		case *syntax.Comment:
			if dblDepth == 0 && hdocDepth == 0 && n.Pos().IsValid() && n.End().IsValid() {
				s, e := int(n.Pos().Offset()), int(n.End().Offset())
				if s >= 0 && e > s && e <= len(command) {
					addSpan(cmdTextSpan{start: s, end: e, inner: command[s:e]})
				}
			}
		case *syntax.SglQuoted:
			if dblDepth == 0 && hdocDepth == 0 && n.Pos().IsValid() && n.End().IsValid() {
				s, e := int(n.Pos().Offset()), int(n.End().Offset())
				inner := n.Value
				if n.Dollar && s+2 < e && e <= len(command) {
					inner = command[s+2 : e-1]
				}
				addSpan(cmdTextSpan{start: s, end: e, inner: inner, expands: false})
			}
		case *syntax.DblQuoted:
			if dblDepth == 0 && hdocDepth == 0 && n.Pos().IsValid() && n.End().IsValid() {
				s, e := int(n.Pos().Offset()), int(n.End().Offset())
				inner := ""
				if s+1 < e && e <= len(command) {
					inner = command[s+1 : e-1]
				}
				subs, hasHdoc := cmdASTDblQuotedSubs(command, n)
				argvRuns := false
				if hasHdoc {
					argvRuns = redefines || cmdASTArgvHeredocRuns(stack, n)
				}
				addSpan(cmdTextSpan{
					start:    s,
					end:      e,
					inner:    inner,
					expands:  true,
					argvRuns: argvRuns,
					subs:     subs,
					hasSubs:  true,
				})
			}
			dblDepth++
		case *syntax.Redirect:
			if (n.Op == syntax.Hdoc || n.Op == syntax.DashHdoc) && n.Hdoc != nil {
				if dblDepth == 0 && hdocDepth == 0 && n.Hdoc.Pos().IsValid() && n.Hdoc.End().IsValid() {
					bodyStart := int(n.Hdoc.Pos().Offset())
					bodyEnd := int(n.Hdoc.End().Offset())
					spanEnd := cmdASTHeredocSpanEnd(command, bodyEnd)
					quoted := cmdASTWordQuoted(n.Word)
					runs, cmdFeed := false, false
					if redefines {
						runs, cmdFeed = true, true
					} else {
						runs, cmdFeed = cmdASTHeredocFeeds(stack)
					}
					inner := ""
					if bodyStart >= 0 && bodyEnd >= bodyStart && bodyEnd <= len(command) {
						inner = command[bodyStart:bodyEnd]
					}
					addSpan(cmdTextSpan{
						start:   bodyStart,
						end:     spanEnd,
						inner:   inner,
						expands: !quoted,
						heredoc: true,
						runs:    runs,
						cmdFeed: cmdFeed,
					})
				}
				hdocDepth++
			}
		}

		stack = append(stack, node)
		return true
	})

	slices.SortFunc(spans, func(a, b cmdTextSpan) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return b.end - a.end
	})
	kept := spans[:0]
	for _, sp := range spans {
		if len(kept) > 0 && sp.start < kept[len(kept)-1].end {
			continue
		}
		kept = append(kept, sp)
	}
	spans = kept
	cmdMarkRunStrings(command, spans)
	return spans
}

func cmdASTHeredocSpanEnd(command string, bodyEnd int) int {
	if bodyEnd >= len(command) {
		return len(command)
	}
	if nl := strings.IndexByte(command[bodyEnd:], '\n'); nl >= 0 {
		return bodyEnd + nl
	}
	return len(command)
}

func cmdASTWordQuoted(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			return true
		case *syntax.Lit:
			if strings.ContainsRune(p.Value, '\\') {
				return true
			}
		}
	}
	return false
}

func cmdASTDblQuotedSubs(command string, dq *syntax.DblQuoted) (subs []string, hasHdoc bool) {
	syntax.Walk(dq, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Redirect:
			if n.Op == syntax.Hdoc || n.Op == syntax.DashHdoc {
				hasHdoc = true
			}
		case *syntax.CmdSubst:
			if n.Pos().IsValid() && n.End().IsValid() {
				s, e := int(n.Pos().Offset()), int(n.End().Offset())
				if s >= 0 && e > s && e <= len(command) {
					body := command[s:e]
					if strings.HasPrefix(body, "$(") && strings.HasSuffix(body, ")") {
						subs = append(subs, body[2:len(body)-1])
					} else if len(body) >= 2 && body[0] == '`' && body[len(body)-1] == '`' {
						subs = append(subs, body[1:len(body)-1])
					}
				}
			}
		}
		return true
	})
	return subs, hasHdoc
}

func cmdASTStaticWord(w *syntax.Word) (text string, static bool) {
	if w == nil {
		return "", true
	}
	var b strings.Builder
	static = true
	var walkParts func(parts []syntax.WordPart, inDbl bool)
	walkParts = func(parts []syntax.WordPart, inDbl bool) {
		for _, p := range parts {
			switch t := p.(type) {
			case *syntax.Lit:
				if inDbl {
					// Inside double quotes, backslash only escapes $, `, ", \, or newline;
					// Windows paths like "C:\Windows\System32\cmd.exe" keep their separators.
					v := t.Value
					for i := 0; i < len(v); i++ {
						if v[i] == 0x5c && i+1 < len(v) {
							switch v[i+1] {
							case 0x24, 0x60, 0x22, 0x5c, 0x0a:
								i++
								b.WriteByte(v[i])
								continue
							}
						}
						b.WriteByte(v[i])
					}
				} else {
					v := t.Value
					for i := 0; i < len(v); i++ {
						if v[i] == 0x5c && i+1 < len(v) {
							i++
							b.WriteByte(v[i])
							continue
						}
						b.WriteByte(v[i])
					}
				}
			case *syntax.SglQuoted:
				if t.Dollar {
					static = false
				}
				b.WriteString(t.Value)
			case *syntax.DblQuoted:
				walkParts(t.Parts, true)
			default:
				static = false
			}
		}
	}
	walkParts(w.Parts, false)
	return b.String(), static
}

func cmdGitBashASTRedefines(file *syntax.File) bool {
	redefines := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if redefines {
			return false
		}
		switch n := node.(type) {
		case *syntax.FuncDecl:
			redefines = true
			return false
		case *syntax.Assign:
			if n.Name != nil && n.Name.Value == "PATH" {
				redefines = true
				return false
			}
		case *syntax.DeclClause:
			for _, as := range n.Args {
				if as.Name != nil && as.Name.Value == "PATH" {
					redefines = true
					return false
				}
			}
		case *syntax.CallExpr:
			for _, as := range n.Assigns {
				if as.Name != nil && as.Name.Value == "PATH" {
					redefines = true
					return false
				}
			}
			idx := 0
			for idx < len(n.Args) {
				w, static := cmdASTStaticWord(n.Args[idx])
				if !static {
					redefines = true
					return false
				}
				if cmdRedefiningCommands[w] {
					redefines = true
					return false
				}
				if w == "export" || w == "declare" || w == "typeset" || w == "local" || w == "readonly" {
					for _, arg := range n.Args[idx+1:] {
						aw, _ := cmdASTStaticWord(arg)
						if strings.HasPrefix(aw, "PATH=") || strings.HasPrefix(aw, "PATH+=") {
							redefines = true
							return false
						}
					}
				}
				if w == "builtin" || w == "command" || (strings.HasPrefix(w, "-") && idx > 0) {
					idx++
					continue
				}
				break
			}
		}
		return true
	})
	return redefines
}

func cmdASTCallArgs(call *syntax.CallExpr, target syntax.Node) (args []string, cmdStatic, anyExp, targetInCmdWord, targetInArgs bool) {
	if call == nil || len(call.Args) == 0 {
		return nil, true, false, false, false
	}
	idx := 0
	for idx < len(call.Args) {
		w, st := cmdASTStaticWord(call.Args[idx])
		if st && (w == "builtin" || w == "command") {
			idx++
			for idx < len(call.Args) {
				fw, fst := cmdASTStaticWord(call.Args[idx])
				if fst && strings.HasPrefix(fw, "-") && fw != "-" {
					idx++
					if fw == "--" {
						break
					}
					continue
				}
				break
			}
			continue
		}
		break
	}
	if idx >= len(call.Args) {
		return nil, true, false, false, false
	}
	args = make([]string, 0, len(call.Args)-idx)
	cmdStatic = true
	for i := idx; i < len(call.Args); i++ {
		w, st := cmdASTStaticWord(call.Args[i])
		args = append(args, w)
		if i == idx {
			cmdStatic = st
		}
		hasTarget := target != nil && cmdASTContainsNode(call.Args[i], target)
		if !st && !hasTarget {
			anyExp = true
		}
		if hasTarget {
			if i == idx {
				targetInCmdWord = true
			} else {
				targetInArgs = true
			}
		}
	}
	return args, cmdStatic, anyExp, targetInCmdWord, targetInArgs
}

func cmdASTContainsNode(root, target syntax.Node) bool {
	if root == nil || target == nil {
		return false
	}
	found := false
	syntax.Walk(root, func(n syntax.Node) bool {
		if found {
			return false
		}
		if n == target {
			found = true
			return false
		}
		return true
	})
	return found
}

func cmdASTClassifyReceiver(call *syntax.CallExpr) (runs, cmdFeed bool) {
	if call == nil || len(call.Args) == 0 {
		return false, false
	}
	args, cmdStatic, anyExp, _, _ := cmdASTCallArgs(call, nil)
	if len(args) == 0 {
		return false, false
	}
	if !cmdStatic {
		return true, true
	}
	for _, arg := range call.Args {
		syntax.Walk(arg, func(n syntax.Node) bool {
			if ps, ok := n.(*syntax.ProcSubst); ok && ps.Op == syntax.CmdOut {
				for _, s := range ps.Stmts {
					r, f := cmdASTCheckStmtReceivers(s)
					runs, cmdFeed = runs || r, cmdFeed || f
				}
			}
			return true
		})
	}
	if runs || cmdFeed {
		return runs, cmdFeed
	}
	prog := args[0]
	if cmdTextConsumerStatement(args) || cmdGitMessageStatement(args) {
		return false, false
	}
	if cmdExpansionInertCommands[prog] {
		return false, false
	}
	if anyExp {
		return true, true
	}
	for _, word := range args {
		if cmdShellWord(word) != "" {
			runs = true
		}
		w := cmdSpanBraceReplacer.Replace(strings.ToLower(strings.Trim(word, `"'`)))
		if k := strings.LastIndexAny(w, "\\/"); k >= 0 {
			w = w[k+1:]
		}
		switch strings.TrimSuffix(w, ".exe") {
		case "cmd", "%comspec%", "$env:comspec":
			runs, cmdFeed = true, true
		}
	}
	return runs, cmdFeed
}

func cmdASTCheckStmtReceivers(stmt *syntax.Stmt) (runs, cmdFeed bool) {
	if stmt == nil || stmt.Cmd == nil {
		return false, false
	}
	switch c := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		return cmdASTClassifyReceiver(c)
	case *syntax.BinaryCmd:
		if c.Op == syntax.Pipe || c.Op == syntax.PipeAll {
			r1, f1 := cmdASTCheckStmtReceivers(c.X)
			r2, f2 := cmdASTCheckStmtReceivers(c.Y)
			return r1 || r2, f1 || f2
		}
	case *syntax.TimeClause:
		return cmdASTCheckStmtReceivers(c.Stmt)
	case *syntax.Block:
		for _, s := range c.Stmts {
			r, f := cmdASTCheckStmtReceivers(s)
			runs, cmdFeed = runs || r, cmdFeed || f
		}
	case *syntax.Subshell:
		for _, s := range c.Stmts {
			r, f := cmdASTCheckStmtReceivers(s)
			runs, cmdFeed = runs || r, cmdFeed || f
		}
	default:
		syntax.Walk(stmt.Cmd, func(n syntax.Node) bool {
			if call, ok := n.(*syntax.CallExpr); ok {
				r, f := cmdASTClassifyReceiver(call)
				runs, cmdFeed = runs || r, cmdFeed || f
			}
			return true
		})
	}
	return runs, cmdFeed
}

func cmdASTArgvHeredocRuns(stack []syntax.Node, dq *syntax.DblQuoted) bool {
	runs, cmdFeed := cmdASTFlowUpStack(stack, dq, true)
	return runs || cmdFeed
}

func cmdASTHeredocFeeds(stack []syntax.Node) (runs, cmdFeed bool) {
	ownerIdx := -1
	for i := len(stack) - 1; i >= 0; i-- {
		if _, ok := stack[i].(*syntax.Stmt); ok {
			ownerIdx = i
			break
		}
	}
	if ownerIdx >= 0 {
		stmt := stack[ownerIdx].(*syntax.Stmt)
		r, f := cmdASTCheckStmtReceivers(stmt)
		runs, cmdFeed = runs || r, cmdFeed || f
	}
	r2, f2 := cmdASTFlowUpStack(stack, nil, false)
	return runs || r2, cmdFeed || f2
}

func cmdASTFlowUpStack(stack []syntax.Node, dqTarget syntax.Node, fromDblQuoted bool) (runs, cmdFeed bool) {
	substNode := dqTarget
	inSubst := fromDblQuoted

	for i := len(stack) - 1; i >= 0; i-- {
		switch n := stack[i].(type) {
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				var child syntax.Node
				if i+1 < len(stack) {
					child = stack[i+1]
				}
				if child == n.X {
					r, f := cmdASTCheckStmtReceivers(n.Y)
					runs, cmdFeed = runs || r, cmdFeed || f
				}
			}
		case *syntax.CmdSubst:
			substNode = n
			inSubst = true
		case *syntax.Assign:
			if inSubst && (substNode == nil || cmdASTContainsNode(n, substNode)) {
				inSubst = false
				substNode = nil
			}
		case *syntax.CallExpr:
			if inSubst {
				args, cmdStatic, _, targetInCmd, targetInArgs := cmdASTCallArgs(n, substNode)
				if targetInCmd || !cmdStatic {
					return true, true
				}
				if targetInArgs && len(args) > 0 {
					if !cmdExpansionInertCommands[args[0]] &&
						!cmdTextConsumerStatement(args) &&
						!cmdGitMessageStatement(args) {
						return true, true
					}
				}
				inSubst = false
				substNode = nil
			}
		}
	}
	return runs, cmdFeed
}

var cmdSpanBraceReplacer = strings.NewReplacer("{", "", "}", "")
