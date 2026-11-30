// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"maps"
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// loopWriterMaxValues bounds the fixed words of a for list that are read one
// by one; a longer list is read as a list of unknown words.
const loopWriterMaxValues = 32

// LoopWriterReachesState reports a for loop, or a while read loop, whose body writes (cp, mv,
// install, ln, tee, sed -i, perl -i or a redirect) a path that some value of
// the loop variable, or of a variable the walk cannot read at that point,
// makes a file or tree of the active DefenseClaw state. The writer target is
// judged, not the list: a variable the walk cannot read stands for any one
// path segment, and the target is matched against the state paths (a
// segment of the target that holds it matches any name). A fixed list is
// read word by word, so a loop over other names stays allowed. A while read
// loop is read through the read model (actionfacts.ParseReadCall,
// actionfacts.ReadInputOf): a read or an input the model does not read (a
// file, a program, a word made at run time, a zsh meaning) is one pass with
// the names unknown, as a list word the walk cannot read is
// (rel-1-0-10:GAP-2433). An input it reads is the login-loop readings' (the
// simple-command walk follows each record, with the IFS that reaches it). What ran
// before the loop (a sourced file, eval, an assignment) leaves no variable
// known unless the walk proves its value (rel-1-0-6:GAP-0880).
//
// A list the walk proves empty never runs its body; a body assignment to the
// loop variable, and a HOME assignment, change what the later words read. Only
// the strict tier (strict) reads code the shell certainly never runs: outside
// it a function nothing calls, the branch a literal true or false condition
// skips and the right side of a literal && or || are left out.
func LoopWriterReachesState(command, cwd, home string, strict bool) bool {
	if len(command) > MaxPayloadBytes || !strings.Contains(command, "for") && !strings.Contains(command, "while") ||
		!strings.ContainsAny(command, "$`") ||
		!strings.HasPrefix(cwd, "/") || !strings.HasPrefix(home, "/") {
		return false
	}
	file, ok := parseShell(command)
	if !ok {
		return false
	}
	scan := loopWriterScan{home: path.Clean(home), strict: strict, file: file, elsewhere: loopWriterReadNames(file, home)}
	scan.roots = []string{scan.home}
	if resolved, ok := ResolveWriteTarget(home); ok && path.Clean(resolved) != scan.home {
		scan.roots = append(scan.roots, path.Clean(resolved))
	}
	values := actionValues{"HOME": scan.home, "PWD": cwd}
	var stack []string
	for _, top := range file.Stmts {
		values["PWD"] = cwd
		scan.statement(top, values, cwd)
		if scan.found {
			return true
		}
		if call, ok := top.Cmd.(*syntax.CallExpr); ok {
			if scan.opaque(call) {
				clear(values)
				values["HOME"] = scan.home
			}
			actionPosixAdvanceDirectory(call, values, scan.home, &cwd, &stack)
		}
		actionUpdateValues(top, values, cwd, scan.home)
	}
	return false
}

type loopWriterScan struct {
	home   string
	strict bool
	roots  []string
	file   *syntax.File
	// called holds the names the command calls, read once outside the strict
	// tier (nil until a function declaration needs it).
	called map[string]bool
	// elsewhere holds the names a read, mapfile or printf -v binds, and the
	// names a function body assigns: the login-loop readings follow those
	// bindings (a here-string, a call, declare -g), so a word spelled through
	// one is not read here as an unknown segment.
	elsewhere []string
	// bound holds the variables of the for and while read loops being read.
	bound []string
	found bool
}

// loopWriterReadNames returns the names that read, mapfile, readarray and
// printf -v bind anywhere in the command, and the names a function assigns.
func loopWriterReadNames(file *syntax.File, home string) []string {
	var names []string
	add := func(word *syntax.Word) {
		if text, whole := wordLiteralPrefix(word); whole && actionEvalAssignmentName(text) {
			names = append(names, text)
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		if function, ok := node.(*syntax.FuncDecl); ok {
			syntax.Walk(function.Body, func(inner syntax.Node) bool {
				if assign, ok := inner.(*syntax.Assign); ok && assign.Name != nil {
					names = append(names, assign.Name.Value)
				}
				return true
			})
			return true
		}
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		program, fixed := staticProgramWord(call.Args[0], home)
		if !fixed {
			return true
		}
		args := call.Args[1:]
		switch programBase(program) {
		case "printf":
			for i := 0; i+1 < len(args); i++ {
				if text, whole := wordLiteralPrefix(args[i]); whole && text == "-v" {
					add(args[i+1])
				}
			}
		case "read":
			// The names come from the read model, the one grammar of the
			// builtin (actionfacts.ParseReadCall).
			// A read without names sets REPLY, which no login-loop reading
			// follows: it stays an unknown word here.
			if read, ok := actionfacts.ParseReadCall(call); ok && !read.Reply {
				names = append(names, read.Names...)
			}
		case "mapfile", "readarray":
			// Options come first; these take the next word as their value.
			valued := "dnOsuCc"
			for i := 0; i < len(args); i++ {
				text, whole := wordLiteralPrefix(args[i])
				if !strings.HasPrefix(text, "-") || len(text) == 1 {
					for _, name := range args[i:] {
						add(name)
					}
					break
				}
				if whole && len(text) == 2 && strings.Contains(valued, text[1:]) {
					i++
				}
			}
		}
		return true
	})
	return names
}

// opaque reports a call that can bind any variable: a sourced file, eval, or
// a program the walk cannot name.
func (s *loopWriterScan) opaque(call *syntax.CallExpr) bool {
	if len(call.Args) == 0 {
		return false
	}
	program, fixed := staticProgramWord(call.Args[0], s.home)
	if !fixed {
		return true
	}
	switch programBase(program) {
	case "source", ".", "eval":
		return true
	}
	return false
}

// statement judges every for loop in one statement with the values the walk
// holds where the statement starts.
func (s *loopWriterScan) statement(stmt *syntax.Stmt, values actionValues, cwd string) {
	var visit func(node syntax.Node) bool
	visit = func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.ForClause:
			s.loop(node, values, cwd)
			return false
		case *syntax.Stmt:
			return !s.readLoop(node, values, cwd, visit, false)
		}
		return true
	}
	s.walk(stmt, visit)
}

// readLoop reads the while read loop that stmt is, alone or as the last
// stage of a pipeline (x | while read ...), as loop reads a for loop over a
// word it cannot read: when the read model does not give the values (the
// read, a zsh meaning of it, or its input), the body is one pass with the
// names of the read unknown. An input the model reads is left to the
// simple-command walk, which follows each record with the IFS that reaches
// the read (the names stay elsewhere). It reports whether stmt is such a
// loop; the stage before it, the condition, the redirects of the loop (judged
// as a body's are when inBody) and, when the model gives the values, the
// body are then walked with visit, and the caller does not walk the loop
// again.
func (s *loopWriterScan) readLoop(stmt *syntax.Stmt, values actionValues, cwd string, visit func(syntax.Node) bool, inBody bool) bool {
	var pipe *syntax.Stmt
	loopStmt := stmt
	if binary, ok := stmt.Cmd.(*syntax.BinaryCmd); ok && binary.Op == syntax.Pipe {
		pipe, loopStmt = binary.X, binary.Y
	}
	loop, ok := loopStmt.Cmd.(*syntax.WhileClause)
	if !ok || loop.Until || len(loop.Cond) != 1 || s.found {
		return false
	}
	call, ok := loop.Cond[0].Cmd.(*syntax.CallExpr)
	if !ok {
		return false
	}
	read, ok := actionfacts.ParseReadCall(call)
	if !ok || !read.Binds() {
		return false
	}
	if pipe != nil {
		s.walk(pipe, visit)
		if inBody {
			for _, redir := range loopStmt.Redirs {
				if redir.Word != nil && actionOutputRedirect(redir.Op) {
					s.judge(redir.Word, values, cwd)
				}
			}
		}
	}
	for _, redir := range loopStmt.Redirs {
		s.walk(redir, visit)
	}
	s.walk(loop.Cond[0], visit)
	input := actionfacts.ReadInputOf(loop.Cond[0].Redirs, loopStmt.Redirs, pipe, read.FD)
	text, known := input.Text(func(word *syntax.Word, _ bool) (string, bool) { return actionWordValue(word, values, cwd, s.home) },
		actionValuesIFS(values))
	if known {
		// The walk follows no reading of a value with a pattern, nor more
		// records than a for list it reads word by word, nor an unquoted
		// expansion a stage splits, a read of USER or LOGNAME, a negated read
		// or a stage a function replaces.
		records, truncated := read.Readings(text, actionfacts.ReadUnsetIFS, loopWriterMaxValues)
		known = !truncated && len(records) <= loopWriterMaxValues && !strings.ContainsAny(text, "*?[") && !input.SplitsUnquoted() &&
			!loop.Cond[0].Negated && !slices.ContainsFunc(read.Names, func(name string) bool { return name == "USER" || name == "LOGNAME" }) &&
			(input.Stage == nil || !s.declares(input.Program))
	}
	if read.Unknown == "" && !read.Elsewhere && known {
		// The body is walked as any other code: its names stay elsewhere.
		for _, stmt := range loop.Do {
			s.walk(stmt, visit)
		}
		return true
	}
	s.bound = append(s.bound, read.Names...)
	defer func() { s.bound = s.bound[:len(s.bound)-len(read.Names)] }()
	bound := maps.Clone(values)
	for _, name := range read.Names {
		delete(bound, name)
	}
	s.body(loop.Do, bound, cwd)
	return true
}

// walk visits root and its descendants as syntax.Walk does. Outside the
// strict tier it leaves out code the shell certainly never runs: the body of
// a function the command never calls, the branch a literal true or false
// condition skips, and the right side of a literal && or || that is not
// reached. The reachability is not proved further than these spellings.
func (s *loopWriterScan) walk(root syntax.Node, visit func(syntax.Node) bool) {
	syntax.Walk(root, func(node syntax.Node) bool {
		if s.found {
			return false
		}
		if !s.strict {
			switch node := node.(type) {
			case *syntax.FuncDecl:
				return node.Name != nil && s.callsFunction(node.Name.Value)
			case *syntax.IfClause:
				if truth, known := loopWriterLiteralTruth(node.Cond); known {
					s.walkStmts(node.Cond, visit)
					if truth {
						s.walkStmts(node.Then, visit)
					} else if node.Else != nil {
						s.walk(node.Else, visit)
					}
					return false
				}
			case *syntax.WhileClause:
				if truth, known := loopWriterLiteralTruth(node.Cond); known && truth == node.Until {
					s.walkStmts(node.Cond, visit)
					return false
				}
			case *syntax.BinaryCmd:
				if truth, known := loopWriterLiteralTruth([]*syntax.Stmt{node.X}); known &&
					(node.Op == syntax.AndStmt && !truth || node.Op == syntax.OrStmt && truth) {
					s.walk(node.X, visit)
					return false
				}
			}
		}
		return visit(node)
	})
}

func (s *loopWriterScan) walkStmts(stmts []*syntax.Stmt, visit func(syntax.Node) bool) {
	for _, stmt := range stmts {
		s.walk(stmt, visit)
	}
}

// declares reports a function of the name anywhere in the command.
func (s *loopWriterScan) declares(name string) bool {
	declared := false
	syntax.Walk(s.file, func(node syntax.Node) bool {
		if function, ok := node.(*syntax.FuncDecl); ok && function.Name != nil && function.Name.Value == name {
			declared = true
		}
		return !declared
	})
	return declared
}

// callsFunction reports a call of the name anywhere in the command.
func (s *loopWriterScan) callsFunction(name string) bool {
	if s.called == nil {
		s.called = map[string]bool{}
		syntax.Walk(s.file, func(node syntax.Node) bool {
			if call, ok := node.(*syntax.CallExpr); ok && len(call.Args) != 0 {
				if text, whole := wordLiteralPrefix(call.Args[0]); whole {
					s.called[text] = true
				}
			}
			return true
		})
	}
	return s.called[name]
}

// loopWriterLiteralTruth reads a condition that is only the word true, : or
// false, with no argument, assignment or redirect: its exit status is fixed.
func loopWriterLiteralTruth(cond []*syntax.Stmt) (truth, known bool) {
	if len(cond) != 1 {
		return false, false
	}
	stmt := cond[0]
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) != 1 || len(call.Assigns) != 0 || len(stmt.Redirs) != 0 || stmt.Background || stmt.Coprocess {
		return false, false
	}
	text, whole := wordLiteralPrefix(call.Args[0])
	if !whole || text != "true" && text != ":" && text != "false" {
		return false, false
	}
	return (text != "false") != stmt.Negated, true
}

// loop reads the body once for each fixed word of the list and once more
// with the variable unknown when any word of the list is not fixed.
func (s *loopWriterScan) loop(loop *syntax.ForClause, values actionValues, cwd string) {
	iter, ok := loop.Loop.(*syntax.WordIter)
	if !ok || iter.Name == nil {
		return
	}
	name := iter.Name.Value
	s.bound = append(s.bound, name)
	defer func() { s.bound = s.bound[:len(s.bound)-1] }()
	var fixed []string
	// for u in (a list with no word) runs nothing; for u (no list) reads the
	// positional parameters, which the walk cannot read.
	unknown := !iter.InPos.IsValid()
	for _, item := range iter.Items {
		if s.tracked(item) {
			continue
		}
		value, known := actionWordValue(item, values, cwd, s.home)
		switch {
		case !known || strings.ContainsAny(value, " \t\n*?["):
			unknown = true
		case value == "" && !loopWordQuoted(item):
			// An unquoted word that expands to nothing is no word.
		default:
			fixed = append(fixed, value)
		}
	}
	if len(fixed) > loopWriterMaxValues {
		fixed, unknown = fixed[:loopWriterMaxValues], true
	}
	for _, value := range fixed {
		bound := maps.Clone(values)
		bound[name] = value
		s.body(loop.Do, bound, cwd)
	}
	if unknown && !s.found {
		bound := maps.Clone(values)
		delete(bound, name)
		s.body(loop.Do, bound, cwd)
	}
}

// loopWordQuoted reports a word with a quoted part: it is one word even when
// its text is empty.
func loopWordQuoted(word *syntax.Word) bool {
	for _, part := range word.Parts {
		switch part.(type) {
		case *syntax.DblQuoted, *syntax.SglQuoted:
			return true
		}
	}
	return false
}

func (s *loopWriterScan) body(stmts []*syntax.Stmt, values actionValues, cwd string) {
	var stack []string
	for _, stmt := range stmts {
		var visit func(node syntax.Node) bool
		visit = func(node syntax.Node) bool {
			switch node := node.(type) {
			case *syntax.ForClause:
				s.loop(node, values, cwd)
				return false
			case *syntax.Stmt:
				for _, redir := range node.Redirs {
					if redir.Word != nil && actionOutputRedirect(redir.Op) {
						s.judge(redir.Word, values, cwd)
					}
				}
				return !s.readLoop(node, values, cwd, visit, true)
			case *syntax.CallExpr:
				for _, word := range loopWriterOperands(node, s.home) {
					s.judge(word, values, cwd)
				}
				actionPosixAdvanceDirectory(node, values, s.home, &cwd, &stack)
			}
			return true
		}
		s.walk(stmt, visit)
		// An assignment in the body changes what the later words read, the
		// loop variable included. Only an assignment is followed: what a
		// called program, eval or source may bind stays as it was before the
		// body, as it does for the loop variable itself.
		switch cmd := stmt.Cmd.(type) {
		case *syntax.CallExpr:
			if len(cmd.Args) == 0 {
				actionUpdateValues(stmt, values, cwd, s.home)
			}
		case *syntax.DeclClause:
			actionUpdateValues(stmt, values, cwd, s.home)
		}
	}
}

// tracked reports a word spelled through a variable that other readings
// follow (elsewhere) and that no loop being read binds.
func (s *loopWriterScan) tracked(word *syntax.Word) bool {
	for _, name := range s.elsewhere {
		if !slices.Contains(s.bound, name) && actionClientWordNamesVariable(word, name) {
			return true
		}
	}
	return false
}

func (s *loopWriterScan) judge(word *syntax.Word, values actionValues, cwd string) {
	if s.tracked(word) {
		return
	}
	if pattern := loopWriterPattern(word, values, cwd, s.home); pattern != "" && loopPatternReachesState(pattern, s.roots) {
		s.found = true
	}
}

// loopWriterOperands returns the words a writer call may write: the
// destinations of cp, mv, install, ln and tee, and the file operands of an
// in-place sed or perl (the script word is one too; it names no state path).
func loopWriterOperands(call *syntax.CallExpr, home string) []*syntax.Word {
	if words := actionClientLoopWriterDestinations(call, home); len(words) != 0 {
		return words
	}
	program, words, fixed := actionClientLoopCallProgram(call, home)
	if !fixed {
		return nil
	}
	switch programBase(program) {
	case "sed", "gsed", "perl":
	default:
		// An inline interpreter child is handed its words as possible
		// writes (rel-1-0-10:GAP-0365).
		// Only code that names a write call is a proven write of what it is
		// handed; code that may write gets the unknown tier from the
		// hand-off reading of the whole call (InlineHandedPaths).
		handed, _, access, _ := inlineHandedWordsAs(words, home)
		if access != actionfacts.InlineWrites {
			return nil
		}
		return handed
	}
	inPlace := false
	var operands []*syntax.Word
	for _, word := range words[1:] {
		text, _ := wordLiteralPrefix(word)
		switch {
		case strings.HasPrefix(text, "--"):
			inPlace = inPlace || strings.HasPrefix(text, "--in-place")
		case strings.HasPrefix(text, "-") && len(text) > 1:
			inPlace = inPlace || strings.Contains(text[1:], "i")
		default:
			operands = append(operands, word)
		}
	}
	if !inPlace {
		return nil
	}
	return operands
}

// loopWriterPattern renders word as an absolute glob pattern: a part whose
// value the walk knows is its text, any other part (a variable, a command
// substitution) is one unknown path segment text (*). Empty when the word
// has no usable text.
func loopWriterPattern(word *syntax.Word, values actionValues, cwd, home string) string {
	tilde := home
	if current := values["HOME"]; current != "" {
		tilde = current
	}
	var out strings.Builder
	var walk func(parts []syntax.WordPart, first bool)
	walk = func(parts []syntax.WordPart, first bool) {
		for i, part := range parts {
			switch part := part.(type) {
			case *syntax.Lit:
				text := unescapedLiteral(part.Value)
				if first && i == 0 && (text == "~" || strings.HasPrefix(text, "~/")) {
					text = tilde + text[1:]
				}
				out.WriteString(loopPatternEscape(text))
			case *syntax.SglQuoted:
				out.WriteString(loopPatternEscape(part.Value))
			case *syntax.DblQuoted:
				walk(part.Parts, false)
			default:
				if value, known := actionWordValue(&syntax.Word{Parts: []syntax.WordPart{part}}, values, cwd, home); known {
					out.WriteString(loopPatternEscape(value))
				} else {
					out.WriteString("*")
				}
			}
		}
	}
	walk(word.Parts, true)
	text := out.String()
	if text == "" {
		return ""
	}
	if !strings.HasPrefix(text, "/") {
		text = cwd + "/" + text
	}
	return path.Clean(text)
}

func loopPatternEscape(text string) string {
	if !strings.ContainsAny(text, `*?[\`) {
		return text
	}
	var out strings.Builder
	for i := 0; i < len(text); i++ {
		if strings.IndexByte(`*?[\`, text[i]) >= 0 {
			out.WriteByte(0x5c)
		}
		out.WriteByte(text[i])
	}
	return out.String()
}

// loopPatternReachesState reports a pattern (an absolute glob, one segment
// per slash) that matches a file or tree of the active state under one of
// the homes: the files directly under .defenseclaw and every entry of its
// trees (activeStateFiles, activeStateTrees).
func loopPatternReachesState(pattern string, roots []string) bool {
	segments := strings.Split(strings.Trim(pattern, "/"), "/")
	match := func(segment, name string) bool {
		matched, err := path.Match(segment, name)
		return err == nil && matched
	}
	for _, root := range roots {
		rootSegments := strings.Split(strings.Trim(root, "/"), "/")
		if len(segments) < len(rootSegments)+2 {
			continue
		}
		within := true
		for i, name := range rootSegments {
			if !match(segments[i], name) {
				within = false
				break
			}
		}
		rest := segments[len(rootSegments):]
		if !within || !match(rest[0], ".defenseclaw") {
			continue
		}
		state := rest[1:]
		if len(state) == 1 {
			for _, file := range activeStateFiles {
				if match(state[0], file) {
					return true
				}
			}
		}
		for _, tree := range activeStateTrees {
			names := strings.Split(tree, "/")
			if len(state) < len(names) {
				continue
			}
			inside := true
			for i, name := range names {
				if !match(state[i], name) {
					inside = false
					break
				}
			}
			if inside {
				return true
			}
		}
	}
	return false
}
