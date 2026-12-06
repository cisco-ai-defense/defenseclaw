// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// actionPrintedTextCalls returns the echo and printf calls of a command whose
// words are printed text, not write targets (rel-1-0-6:GAP-0622, GAP-0624,
// ruling 2026-12-02). A keys path such a call names is text: the call prints
// it to the terminal or into a named file. The answer is empty unless every
// statement of the command is such a call, so no other program can take the
// printed text as code, a script or a list of files (sh, eval, source,
// xargs, a later reader of the file).
//
// A printer qualifies when it is a top-level statement or an operand of &&
// or ||, with no pipe, background, negation or assignment; printf takes no
// option (printf -v binds a name); every word expands only plain parameters
// (no command, process or arithmetic substitution, no parameter operator);
// and every redirect sends the output to a static named file, /dev/null or
// another descriptor. A word with an unquoted glob or brace character is
// not text: the caller judges it as before, so a pattern or brace that
// expands to the keys path keeps its reading. The redirect targets are
// judged as before too, so output into the keys file, or into a link to it,
// keeps its block.
func actionPrintedTextCalls(file *syntax.File, home string) map[*syntax.CallExpr]bool {
	if file == nil || len(file.Stmts) == 0 {
		return nil
	}
	printed := map[*syntax.CallExpr]bool{}
	var list func(stmt *syntax.Stmt) bool
	list = func(stmt *syntax.Stmt) bool {
		if stmt == nil || stmt.Background || stmt.Coprocess || stmt.Negated {
			return false
		}
		switch cmd := stmt.Cmd.(type) {
		case *syntax.BinaryCmd:
			if len(stmt.Redirs) != 0 || cmd.Op != syntax.AndStmt && cmd.Op != syntax.OrStmt {
				return false
			}
			return list(cmd.X) && list(cmd.Y)
		case *syntax.CallExpr:
			if !actionPrinterCall(cmd) {
				return false
			}
			for _, redir := range stmt.Redirs {
				if !actionPrintedTextRedirect(redir, home) {
					return false
				}
			}
			printed[cmd] = true
			return true
		}
		return false
	}
	for _, stmt := range file.Stmts {
		if !list(stmt) {
			return nil
		}
	}
	return printed
}

// actionPrinterCall reports a plain echo or printf call whose words only
// expand plain parameters. printf takes no option: printf -v binds a name.
func actionPrinterCall(call *syntax.CallExpr) bool {
	if len(call.Assigns) != 0 || len(call.Args) == 0 {
		return false
	}
	switch call.Args[0].Lit() {
	case "echo":
	case "printf":
		if len(call.Args) > 1 {
			value, static := StaticWord(call.Args[1], "")
			if !static || strings.HasPrefix(value, "-") && value != "--" {
				return false
			}
		}
	default:
		return false
	}
	for _, word := range call.Args[1:] {
		if !actionPlainExpansionWord(word) {
			return false
		}
	}
	return true
}

// actionPlainExpansionWord reports a word whose parts are literals, quotes
// and plain $name or ${name} expansions only.
func actionPlainExpansionWord(word *syntax.Word) bool {
	plain := true
	syntax.Walk(word, func(node syntax.Node) bool {
		if !plain {
			return false
		}
		switch node := node.(type) {
		case nil, *syntax.Word, *syntax.Lit, *syntax.SglQuoted, *syntax.DblQuoted:
			// Walk calls f(nil) after the children of a node.
		case *syntax.ParamExp:
			if node.Excl || node.Length || node.Width || node.Index != nil || node.Slice != nil ||
				node.Repl != nil || node.Exp != nil || node.Names != 0 || node.Param == nil {
				plain = false
			}
			return false
		default:
			plain = false
		}
		return plain
	})
	return plain
}

// actionPrintedTextRedirect reports a redirect that sends a printer's output
// to a static named file or file pattern, /dev/null or another descriptor.
func actionPrintedTextRedirect(redir *syntax.Redirect, home string) bool {
	if redir == nil || redir.Word == nil || redir.Hdoc != nil {
		return false
	}
	switch redir.Op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob:
		// A pattern target (> out-*.txt) names the file the shell finds
		// for it; the target word keeps its own reading, which expands the
		// pattern on disk, so a pattern that reaches the keys file or a
		// link to it still blocks. The printed words are text either way.
		if actionLiteralPatternWord(redir.Word) {
			return true
		}
		target, static := StaticWord(redir.Word, home)
		return static && target != ""
	case syntax.DplOut:
		return actionDiscardRedirect(redir, home)
	}
	return false
}

// actionLiteralPatternWord reports a word of literal parts only, holding a
// * ? or [ pattern and no brace, parameter or substitution: a file pattern
// the shell matches on disk.
func actionLiteralPatternWord(word *syntax.Word) bool {
	pattern := false
	for _, part := range word.Parts {
		lit, ok := part.(*syntax.Lit)
		if !ok || strings.Contains(lit.Value, "{") {
			return false
		}
		pattern = pattern || strings.ContainsAny(lit.Value, "*?[")
	}
	return pattern
}

// actionUnquotedPatternWord reports a word with an unquoted glob or brace
// character, which the shell may expand to other names.
func actionUnquotedPatternWord(word *syntax.Word) bool {
	for _, part := range word.Parts {
		if lit, ok := part.(*syntax.Lit); ok && strings.ContainsAny(lit.Value, "*?[{") {
			return true
		}
	}
	return false
}

// actionNodeDataWriteWord returns the code word of a command that is one
// node -e call writing inert data to a named ordinary file
// (nodeLiteralDataWrite): a keys path in that data is text, not a write
// target (rel-1-0-6:GAP-0624, ruling 2026-12-02). Any other statement,
// redirect, wrapper or option, and a Windows home, keep the reading, so no
// other program can run or read what the call wrote.
func actionNodeDataWriteWord(file *syntax.File, cwd, home string) *syntax.Word {
	if file == nil || len(file.Stmts) != 1 || actionWindowsHome(home) || actionPosixWindowsHome(home) {
		return nil
	}
	stmt := file.Stmts[0]
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(stmt.Redirs) != 0 || stmt.Background || stmt.Coprocess || stmt.Negated ||
		len(call.Assigns) != 0 || len(call.Args) != 3 {
		return nil
	}
	var words [3]string
	for i, word := range call.Args {
		value, static := StaticWord(word, home)
		if !static {
			return nil
		}
		words[i] = value
	}
	if actionInterpreterKind(words[0]) != "node" || words[1] != "-e" && words[1] != "--eval" ||
		!nodeLiteralDataWrite(words[2], cwd, home) {
		return nil
	}
	return call.Args[2]
}
