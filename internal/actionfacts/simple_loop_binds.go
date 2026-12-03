// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// A for or select variable takes one word of its list in each iteration,
// with the value that word has where the loop starts: the rule an
// assignment (u=$USER) already follows. SimpleCommands reads a statement of
// the loop body once for each value the walk can read, so an operand spelled
// through the variable is judged as the path it names (GAP-0880). USER and
// LOGNAME keep their own login rule (simpleApplyLoopBinds).
//
// The walk forks its states once, where it enters the loop (simpleForkLoopBind),
// and drops the name where the loop ends. A statement that runs after code
// that can bind the name again is not read with the word (simpleReboundAt):
// the statements before that code keep it. The readings are proof-only, so
// they have a bound of their own and do not count against maxSimpleStates.
// Every distinct word is read; when the readings would pass maxForkedStates
// the words that can name state come first (the login, an expansion, a path
// or a dotted name), and a list the walk cannot read at all stays unread and
// follows the compound-limit rule: the walk does not report a limit for it,
// because a long ordinary list is not an over-limit call.
//
// The plain words of a list (letters, digits and underscores, no login) only
// name state through a link, and each state costs a walk of its own. When the
// body only runs programs that take the word as an operand and never as a
// program, a directory or an option, the words share one state that holds a
// placeholder for the variable, and each command the walk reads from it is
// written once per word (simpleExpandPlainWords).
const (
	// maxForkedStates is the most states, forked readings included, that a
	// scope holds.
	maxForkedStates = 256
	// forkedLoopScopeKind is the scope kind of the body of such a loop; the
	// name of its variable follows the kind and an equals sign.
	forkedLoopScopeKind = byte('l')
)

// simpleLoopForks reports a for or select loop whose variable is read per
// word: an explicit list for a name other than USER and LOGNAME.
func simpleLoopForks(iteration *syntax.WordIter) bool {
	return iteration.Name != nil && !slices.Contains(simpleUserNames, iteration.Name.Value) &&
		iteration.InPos.IsValid() && len(iteration.Items) != 0
}

// simpleSpan is a range of source offsets.
type simpleSpan struct{ from, to int }

// reboundAt reports a statement that starts where the loop variable name
// holds another value than the loop gave it (simpleReboundSpans).
func (bind simpleLoopBind) reboundAt(name string, offset int) bool {
	index := slices.Index(bind.names, name)
	if index < 0 || index >= len(bind.rebound) {
		return false
	}
	return slices.ContainsFunc(bind.rebound[index], func(span simpleSpan) bool { return offset >= span.from && offset < span.to })
}

// simpleBinder finds where code gives a variable another value for certain.
// order tells which call a function the action declares replaces: a function
// named read, printf, true, false or : that is declared before the call (or
// that an earlier pass or an earlier call of the enclosing function can have
// declared) replaces the builtin, so the call proves nothing about the
// variable.
type simpleBinder struct {
	name  string
	order *simpleScriptOrder
}

// simpleReboundSpans returns where in stmts, the body of a loop, name holds
// another value than the loop gave it for certain: the statements that run
// after code which binds it on every path (u=x, export u=x, read u, printf
// -v u, an if whose condition is true or whose branches all bind it, true &&
// u=x). Code that may or may not run, and code the walk cannot read (eval, a
// function call, a program named by a variable), ends nothing: the walk keeps
// both values, and a binding it cannot follow is no reason to leave a write
// through the name unjudged (rel-1-0-6:GAP-0880 review 3). A binding that
// certainly runs is no reason to keep a value the shell no longer has
// (review 4).
func simpleReboundSpans(stmts []*syntax.Stmt, name string, order *simpleScriptOrder) []simpleSpan {
	var spans []simpleSpan
	simpleBinder{name: name, order: order}.list(stmts, &spans)
	return spans
}

// list adds the spans of the statements of one list: after a statement that
// always binds the name, the rest of the list holds the other value.
func (b simpleBinder) list(stmts []*syntax.Stmt, spans *[]simpleSpan) {
	if len(stmts) == 0 {
		return
	}
	end := int(stmts[len(stmts)-1].End().Offset())
	for _, stmt := range stmts {
		b.stmt(stmt, spans)
		if b.always(stmt) {
			*spans = append(*spans, simpleSpan{int(stmt.End().Offset()), end})
		}
	}
}

// stmt adds the spans inside the lists and operands of a compound statement.
func (b simpleBinder) stmt(stmt *syntax.Stmt, spans *[]simpleSpan) {
	if stmt == nil {
		return
	}
	// after adds the span from the end of a part that always binds the name
	// to the end of the compound statement it is part of.
	after := func(part *syntax.Stmt, to syntax.Pos) {
		if b.always(part) {
			*spans = append(*spans, simpleSpan{int(part.End().Offset()), int(to.Offset())})
		}
	}
	switch cmd := stmt.Cmd.(type) {
	case *syntax.Block:
		b.list(cmd.Stmts, spans)
	case *syntax.Subshell:
		b.list(cmd.Stmts, spans)
	case *syntax.BinaryCmd:
		b.stmt(cmd.X, spans)
		b.stmt(cmd.Y, spans)
		if cmd.Op == syntax.AndStmt || cmd.Op == syntax.OrStmt {
			after(cmd.X, cmd.End())
		}
	case *syntax.IfClause:
		for clause := cmd; clause != nil; clause = clause.Else {
			for _, cond := range clause.Cond {
				b.stmt(cond, spans)
				after(cond, cmd.End())
			}
			b.list(clause.Then, spans)
		}
	case *syntax.WhileClause:
		for _, cond := range cmd.Cond {
			b.stmt(cond, spans)
			after(cond, cmd.End())
		}
		b.list(cmd.Do, spans)
	case *syntax.ForClause:
		b.list(cmd.Do, spans)
	case *syntax.CaseClause:
		for _, item := range cmd.Items {
			b.list(item.Stmts, spans)
		}
	case *syntax.FuncDecl:
		b.stmt(cmd.Body, spans)
	case *syntax.TimeClause:
		b.stmt(cmd.Stmt, spans)
	}
}

// always reports a statement after which the name has another value on every
// path through it.
func (b simpleBinder) always(stmt *syntax.Stmt) bool {
	if stmt == nil || stmt.Background || stmt.Coprocess {
		return false
	}
	// A redirection that fails ends the command before it runs, whatever it
	// would have bound; only a command that is a bare assignment still sets
	// its variables.
	if call, ok := stmt.Cmd.(*syntax.CallExpr); (!ok || len(call.Args) != 0) && !simpleRedirectsHold(stmt.Redirs) {
		return false
	}
	switch cmd := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		return b.callBinds(cmd)
	case *syntax.DeclClause:
		return b.declBinds(cmd)
	case *syntax.Block:
		return b.anyAlways(cmd.Stmts)
	case *syntax.TimeClause:
		return b.always(cmd.Stmt)
	case *syntax.BinaryCmd:
		switch cmd.Op {
		case syntax.AndStmt:
			return b.always(cmd.X) || b.status(cmd.X) == 0 && b.always(cmd.Y)
		case syntax.OrStmt:
			return b.always(cmd.X) || b.status(cmd.X) == 1 && b.always(cmd.Y)
		}
	case *syntax.IfClause:
		return b.ifAlways(cmd)
	case *syntax.WhileClause:
		// The condition runs at least once.
		return b.anyAlways(cmd.Cond)
	case *syntax.CaseClause:
		// Every arm binds it and one arm takes any word.
		hasDefault := false
		for _, item := range cmd.Items {
			if !b.anyAlways(item.Stmts) {
				return false
			}
			hasDefault = hasDefault || len(item.Patterns) == 1 && item.Patterns[0].Lit() == "*"
		}
		return hasDefault
	}
	return false
}

func (b simpleBinder) anyAlways(stmts []*syntax.Stmt) bool {
	return slices.ContainsFunc(stmts, b.always)
}

// ifAlways reports an if whose condition binds the name, or whose branch that
// runs does: the branch of a condition that is certainly true or false, or
// every branch when the condition is not known.
func (b simpleBinder) ifAlways(clause *syntax.IfClause) bool {
	if b.anyAlways(clause.Cond) {
		return true
	}
	then := b.anyAlways(clause.Then)
	if len(clause.Cond) == 0 {
		return then
	}
	other := clause.Else != nil && b.ifAlways(clause.Else)
	switch b.status(clause.Cond[len(clause.Cond)-1]) {
	case 0:
		return then
	case 1:
		return other
	}
	return then && other
}

// status returns the exit status of a statement that is certainly true (0) or
// false (1): the true and false builtins and :, not shadowed by a function,
// with no redirect that could fail. Any other statement is -1.
func (b simpleBinder) status(stmt *syntax.Stmt) int {
	program, status := simpleLiteralStatus(stmt)
	if status < 0 || b.order.shadows(program, stmt) {
		return -1
	}
	return status
}

// simpleLiteralStatus returns the program of a statement that is the true or
// false builtin or : with no redirect, and the exit status it has when no
// function replaces it. Any other statement has status -1.
func simpleLiteralStatus(stmt *syntax.Stmt) (program string, status int) {
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || stmt.Background || stmt.Coprocess || len(stmt.Redirs) != 0 || len(call.Assigns) != 0 || len(call.Args) == 0 {
		return "", -1
	}
	program, static := simpleStaticWord(call.Args[0], nil)
	if !static {
		return "", -1
	}
	status = -1
	switch program {
	case "true", ":":
		status = 0
	case "false":
		status = 1
	}
	if stmt.Negated && status >= 0 {
		status = 1 - status
	}
	return program, status
}

// callBinds reports a call that gives the name another value as the call
// itself: a plain assignment (u=x), read with the name among its variables,
// or printf -v name. A prefix assignment (u=x cmd) sets the environment of cmd
// only.
func (b simpleBinder) callBinds(call *syntax.CallExpr) bool {
	if len(call.Args) == 0 {
		return slices.ContainsFunc(call.Assigns, func(assign *syntax.Assign) bool {
			return assign.Name != nil && assign.Name.Value == b.name
		})
	}
	program, static := simpleStaticWord(call.Args[0], nil)
	// Only printf and read can bind the name; shadows is asked only for them.
	if !static || (program != "printf" && program != "read") || b.order.shadows(program, call) {
		return false
	}
	switch program {
	case "printf":
		// printf -v name format: without the format it sets nothing.
		if len(call.Args) < 4 {
			return false
		}
		option, static := simpleStaticWord(call.Args[1], nil)
		target, named := simpleStaticWord(call.Args[2], nil)
		return static && named && option == "-v" && target == b.name
	case "read":
		// The read model: only a read that sets its names whenever it reads a
		// record binds them for certain (ReadCall.Certain: -r and -s alone).
		read, ok := ParseReadCall(call)
		return ok && read.Certain && read.Binds() && slices.Contains(read.Names, b.name)
	}
	return false
}

// declBinds reports a declaration (export u=x, readonly, declare) that gives
// the name a value. local binds only inside a function.
func (b simpleBinder) declBinds(decl *syntax.DeclClause) bool {
	if decl.Variant != nil && decl.Variant.Value == "local" && !b.order.inFunction(decl) {
		return false
	}
	return slices.ContainsFunc(decl.Args, func(arg *syntax.Assign) bool {
		return arg.Name != nil && arg.Name.Value == b.name && !arg.Naked
	})
}

// simpleReadWord is a read, mapfile or printf -v statement the walk
// follows: the call (ParseReadCall, ParseMapfileCall when mapfile is set,
// parseSimplePrintfBinding when printf is set) and what a read or mapfile
// reads (ReadInputOf).
type simpleReadWord struct {
	call    ReadCall
	mapfile *MapfileCall
	printf  *simplePrintfBinding
	input   ReadInput
	// ifs are the IFS values of the shell where a read without an IFS of
	// its own runs, when an IFS the straight-line reading knows reaches it
	// (simpleScriptOrder.straightIFS); nil is the default IFS.
	ifs []string
}

// simpleStatementRead returns the read of a statement whose input the model
// reads (a here-string, a here-document, a process substitution of a static
// echo or printf stage, or the stage before the block or subshell the read
// starts), for the builtin with its own IFS or the default one: the shell
// holds the values in the names from the next statement on. via is the
// chain of calls that run the function the read is in, outermost first
// (empty at the top level): the read has the state of that call. The walk
// gives the names the values of that input where the statement runs
// (simpleReadWord.values), so a write through a name is read as the path it
// names. A read the model cannot give, or an input it does not have, leaves
// the names as they were: the uncertain-operand limit (rel-1-0-10:GAP-0350)
// that an assignment from the same input has.
func simpleStatementRead(call *syntax.CallExpr, redirs []*syntax.Redirect, stage *syntax.Stmt, order func() *simpleScriptOrder, via []*syntax.CallExpr) *simpleReadWord {
	if binding, isPrintf := parseSimplePrintfBinding(call); isPrintf {
		// printf -v NAME takes the value it formats (rel-1-0-10:GAP-2480),
		// unless a redirect that can fail stops it or a function named
		// printf runs instead.
		if !simpleRedirectsHold(redirs) || order().callShadowedAt("printf", call, order().runsVia(call, via)) {
			return nil
		}
		binding.readonly = simpleMayBeReadonly(order().decls, binding.name)
		return &simpleReadWord{printf: &binding}
	}
	read, ok := ParseReadCall(call)
	var mapfile *MapfileCall
	fd, builtin := read.FD, "read"
	switch {
	case !ok:
		// mapfile and readarray fill an array from the same inputs
		// (rel-1-0-10:GAP-2458).
		parsed, isMapfile := ParseMapfileCall(call)
		if !isMapfile || parsed.Unknown != "" || slices.Contains(simpleUserNames, parsed.Array) {
			return nil
		}
		mapfile, fd, builtin = &parsed, parsed.FD, parsed.Program
	case read.Unknown != "" && !read.ArrayOnly || !read.Binds() || simpleReadsUserNames(read):
		return nil
	}
	input := ReadInputOf(redirs, nil, stage, fd)
	if !input.Known || input.Stage != nil && order().shadows(input.Program, input.Stage) {
		return nil
	}
	// A redirect that can fail (read u <<< x > missing/out) stops the read
	// before it sets anything.
	for _, redir := range redirs {
		if !simpleProcessInput(redir) && !simpleRedirectsHold([]*syntax.Redirect{redir}) {
			return nil
		}
	}
	runs := order().runsVia(call, via)
	if mapfile != nil {
		// mapfile does not split: IFS does not reach it.
		if order().callShadowedAt(builtin, call, runs) {
			return nil
		}
		return &simpleReadWord{mapfile: mapfile, input: input}
	}
	if order().callShadowedAt("read", call, runs) {
		return nil
	}
	word := &simpleReadWord{call: read, input: input}
	if !read.OwnIFS && order().ifsReachesAt(call, runs) {
		// A shell IFS reaches the read: the walk follows it only when it
		// knows each value it may have (fullIFS, rel-1-0-10:GAP-2460).
		values, exact := order().fullIFS(call)
		if !exact || len(values) == 0 {
			return nil
		}
		word.ifs = values
	}
	return word
}

// values returns the value each name of the read takes from the first
// record of its input in a shell flavor, with vars the variables where it
// runs; ok is false when the walk cannot expand the input.
func (read *simpleReadWord) values(vars map[string]string, flavor ShellFlavors, ifs string) ([]string, bool) {
	text, known := read.input.TextIn(flavor, simpleReadInputValue(vars), simpleShellIFS(vars))
	if !known {
		return nil, false
	}
	if read.call.ArrayOnly {
		fields, ok := read.call.ArrayFields(text, ifs)
		return fields, ok
	}
	readings, _ := read.call.ReadingsIn(flavor, text, ifs, 1)
	if len(readings) == 0 {
		return nil, false
	}
	return readings[0], true
}

// apply returns the states after the statement in the shell flavors, the
// first the bash one: one per distinct set of values the flavors read, and
// state as it was when the call may set nothing (a read that is not
// certain, a flavor the model cannot read, zsh for read -a, mapfile in
// every flavor: a shell without the builtin). A value the walk cannot use as a word (IFS
// whitespace or a glob character) leaves its name without a value. An
// input the walk cannot expand in any flavor leaves the names as they were,
// the uncertain-operand limit (rel-1-0-10:GAP-0350).
func (read *simpleReadWord) apply(state simpleShellState, flavors ShellFlavors, interpreter string) []simpleShellState {
	if read.printf != nil {
		return read.printf.apply(state, flavors, interpreter)
	}
	var out []simpleShellState
	var seen [][]string
	keep := false
	ifs := read.ifs
	switch {
	case read.call.OwnIFS:
		ifs = []string{read.call.IFS}
	case ifs == nil:
		ifs = []string{ReadUnsetIFS}
	}
	for _, flavor := range flavors.Each() {
		if flavor == FlavorZsh && (read.mapfile != nil || read.call.Array) {
			keep = true
			continue
		}
		for _, value := range ifs {
			var values []string
			ok := false
			if read.mapfile != nil {
				text, known := read.input.TextIn(flavor, simpleReadInputValue(state.vars), simpleShellIFS(state.vars))
				if known {
					values, ok = read.mapfile.Elements(text)
				}
			} else {
				values, ok = read.values(state.vars, flavor, value)
			}
			if !ok {
				keep = true
				continue
			}
			if !slices.ContainsFunc(seen, func(prior []string) bool { return slices.Equal(prior, values) }) {
				seen = append(seen, values)
				out = append(out, read.set(state, values))
			}
		}
	}
	if len(out) == 0 {
		return []simpleShellState{state}
	}
	if keep || read.ifs != nil || read.mapfile != nil || !read.call.Certain {
		// The call may end before it sets its names (a prompt, a timeout, a
		// count, a zsh meaning, a builtin zsh does not have), or a shell IFS
		// reaches it: the state without them stays a reading too. mapfile and
		// readarray are bash 4 builtins: sh, dash, ksh and bash 3.2 (macOS
		// /bin/sh and /bin/bash) have none, and the hook cannot know the
		// version a body runs, so the state before the call stays a reading
		// in every flavor.
		out = append(out, state)
	}
	return out
}

// set returns state with the values the call gives its names or array.
func (read *simpleReadWord) set(state simpleShellState, values []string) simpleShellState {
	next := state.clone()
	switch {
	case read.mapfile != nil:
		simpleSetArray(next.vars, read.mapfile.Array, values, read.mapfile.Origin, read.mapfile.KeepsBefore())
	case read.call.ArrayOnly:
		simpleSetArray(next.vars, read.call.Names[0], values, 0, false)
	default:
		for index, name := range read.call.Names {
			if value := values[index]; strings.ContainsAny(value, " \t\n*?[") {
				delete(next.vars, name)
			} else {
				next.vars[name] = value
			}
		}
	}
	return next
}

// simpleShellIFS is the IFS vars hold, ReadUnsetIFS when they hold none.
func simpleShellIFS(vars map[string]string) string {
	if ifs, set := vars["IFS"]; set {
		return ifs
	}
	return ReadUnsetIFS
}

// simpleReadInputValue expands a word of a read input with vars.
func simpleReadInputValue(vars map[string]string) func(*syntax.Word, bool) (string, bool) {
	return func(word *syntax.Word, lines bool) (string, bool) {
		return simpleStaticWordWithNewline(word, vars, lines, false)
	}
}

// simpleProcessInput reports a redirect of input from a process
// substitution (< <(...)), which opens a pipe and cannot fail.
func simpleProcessInput(redir *syntax.Redirect) bool {
	if redir.Op != syntax.RdrIn || redir.Word == nil || len(redir.Word.Parts) != 1 {
		return false
	}
	sub, ok := redir.Word.Parts[0].(*syntax.ProcSubst)
	return ok && sub.Op == syntax.CmdIn
}

// simpleReadsUserNames reports a read that sets USER or LOGNAME, which have
// their own rule (CallBindsUserNames).
func simpleReadsUserNames(read ReadCall) bool {
	return slices.ContainsFunc(read.Names, func(name string) bool { return slices.Contains(simpleUserNames, name) })
}

// readsHereString reports a call of read that runs the builtin with the
// default IFS: no function of that name can replace it (shadows) and no IFS
// reaches it (ifsReachesAt). Without via, that must hold in every run of the
// call; with the chain of calls that run it, in the run that chain makes.
func (order *simpleScriptOrder) readsHereString(call *syntax.CallExpr, via []*syntax.CallExpr) bool {
	runs := order.runsVia(call, via)
	return !order.ifsReachesAt(call, runs) && !order.callShadowedAt("read", call, runs)
}

// ReadBindsHereString returns a test for a call of read whose here-string
// word is the value of its variable: whether the builtin runs, with the
// default IFS, in every run of the call (all), and in at least one (some). A
// function that is called twice runs its read twice, with the state of each
// call. It reads file once, so it stays right while the caller rewrites
// statements. straight is Input.LoopBindsStraightLine.
func ReadBindsHereString(file *syntax.File, straight bool) func(call *syntax.CallExpr) (all, some bool) {
	order := newSimpleScriptOrder(file, straight)
	return func(call *syntax.CallExpr) (all, some bool) {
		runs := order.runsAt(call)
		if !straight || len(runs) < 2 {
			reads := order.readsHereString(call, nil)
			return reads, reads
		}
		all = true
		for _, run := range runs {
			reads := !order.ifsReachesAt(call, []int{run}) && !order.callShadowedAt("read", call, []int{run})
			all, some = all && reads, some || reads
		}
		return all, some
	}
}

// HereStringRead returns the variables and values of a call of read whose
// input is the here-string word: one plain word (letters, digits and
// . / _ : @ % + , = -) that the default IFS leaves as it is, read by the read
// model (ParseReadCall) for a read that sets its names for certain. ok is
// false for any other call or word, and for USER and LOGNAME, which have
// their own rule. The caller checks the IFS, a function named read and the
// redirects (ReadBindsHereString).
func HereStringRead(call *syntax.CallExpr, word *syntax.Word) (names, values []string, ok bool) {
	if call == nil || word == nil || len(call.Assigns) != 0 {
		return nil, nil, false
	}
	read, isRead := ParseReadCall(call)
	if !isRead || read.Unknown != "" || !read.Certain || !read.Binds() || read.FD != "0" || simpleReadsUserNames(read) {
		return nil, nil, false
	}
	value, static := simpleStaticWord(word, nil)
	if !static || !simplePlainLiteral(value) {
		return nil, nil, false
	}
	readings, _ := read.Readings(value+"\n", ReadUnsetIFS, 1)
	if len(readings) != 1 {
		return nil, nil, false
	}
	return read.Names, readings[0], true
}

// simpleRedirectsHold reports redirections that cannot fail: a here-document
// or here-string, /dev/null, and a copy of a standard descriptor.
func simpleRedirectsHold(redirs []*syntax.Redirect) bool {
	for _, redir := range redirs {
		switch redir.Op {
		case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
		case syntax.RdrIn, syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob:
			if target, static := simpleStaticWord(redir.Word, nil); !static || target != "/dev/null" {
				return false
			}
		case syntax.DplIn, syntax.DplOut:
			if target, static := simpleStaticWord(redir.Word, nil); !static || target != "0" && target != "1" && target != "2" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// simpleScriptOrder is the code of one call in source order: the functions it
// declares and the loops it runs. The shell runs a declaration where it
// stands, so only a call that comes after it, or one that a loop or a
// function can run again after it, meets the function.
type simpleScriptOrder struct {
	funcs []*syntax.FuncDecl
	// byName holds the named functions of funcs by name, in source order:
	// a call meets only the declarations of its own name.
	byName map[string][]*syntax.FuncDecl
	loops  []syntax.Node
	// ifs is set when the call spells the name IFS anywhere: its words then
	// split by a delimiter the walk does not know.
	ifs bool
	// straight is the straight-line reading (Input.LoopBindsStraightLine):
	// only a top-level statement before a call can replace a builtin of it or
	// set its IFS. top holds the declarations of such statements, and steps
	// the statements among them that spell IFS, in source order.
	straight bool
	top      map[*syntax.FuncDecl]bool
	steps    []simpleIFSStep
	// file is the script, kept in a script read in full for the IFS a
	// statement before a read can set (fullIFS).
	file *syntax.File
	// calls holds the calls with a command word, for the statement of the
	// script that runs a function (runsAt).
	calls       []*syntax.CallExpr
	childShells []syntax.Node
	indirect    map[string]bool
	indirectRun bool
	// dead holds the code the shell never runs for certain (simpleDeadSpans):
	// a call there is no run of its function.
	dead []simpleSpan
	// decls are the declarations of the script (simpleMayBeReadonly).
	decls []*syntax.DeclClause
}

// simpleIFSStep is the IFS a straight-line reading holds after a top-level
// statement that spells the name: value, and exact false when the statement
// does more with it than set it (unset, eval, read IFS, an array or an
// append), so that no value is known.
type simpleIFSStep struct {
	end   int
	value string
	exact bool
}

func newSimpleScriptOrder(file *syntax.File, straight bool) *simpleScriptOrder {
	order := &simpleScriptOrder{straight: straight, file: file}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.FuncDecl:
			order.funcs = append(order.funcs, node)
		case *syntax.ForClause, *syntax.WhileClause:
			order.loops = append(order.loops, node)
		case *syntax.CallExpr:
			if straight && len(node.Args) != 0 {
				order.calls = append(order.calls, node)
			}
		default:
			order.ifs = order.ifs || simpleNodeSpellsIFS(node)
			if decl, isDecl := node.(*syntax.DeclClause); isDecl {
				order.decls = append(order.decls, decl)
			}
		}
		return true
	})
	for _, decl := range order.funcs {
		if decl.Name != nil {
			if order.byName == nil {
				order.byName = make(map[string][]*syntax.FuncDecl)
			}
			order.byName[decl.Name.Value] = append(order.byName[decl.Name.Value], decl)
		}
	}
	runs := simpleIndirectFunctionRuns(file)
	order.indirect, order.indirectRun = runs.functions, runs.uncertain
	if straight {
		order.childShells = simpleChildShellScopes(file)
		// A dead branch may contain the eval that made a later guard look
		// dynamic. Each pass can prove another such branch dead. The number
		// of statements bounds the chain; if it does not converge, retain
		// every call as potentially reachable.
		statements := 0
		syntax.Walk(file, func(node syntax.Node) bool {
			if _, ok := node.(*syntax.Stmt); ok {
				statements++
			}
			return true
		})
		converged := false
		for pass := 0; pass <= statements; pass++ {
			next := order.deadSpans(file)
			if slices.Equal(order.dead, next) {
				converged = true
				break
			}
			order.dead = next
		}
		if !converged {
			order.dead = nil
		}
		order.top = make(map[*syntax.FuncDecl]bool)
		value, exact := ReadUnsetIFS, true
		for _, stmt := range file.Stmts {
			switch cmd := stmt.Cmd.(type) {
			case *syntax.FuncDecl:
				order.top[cmd] = true
			case *syntax.CallExpr, *syntax.DeclClause:
				if simpleSpellsIFSIn(stmt) && simpleMayChangeIFS(stmt) {
					value, exact = simpleIFSAfter(stmt, value, exact)
					order.steps = append(order.steps, simpleIFSStep{end: int(stmt.End().Offset()), value: value, exact: exact})
				}
			}
		}
	}
	return order
}

// simpleMayChangeIFS reports a top-level statement that spells the name IFS
// and can change the IFS of the shell. An assignment of its own
// (IFS=x), a declaration (export IFS=x) and a builtin that sets, unsets or
// evaluates a variable can; the name as an argument of a command that only
// prints or runs (echo IFS=x, printf "%s" IFS=x, declare -p IFS), or as a
// prefix assignment of a command (IFS=x env true), leaves the IFS of the shell
// as it is.
func simpleMayChangeIFS(stmt *syntax.Stmt) bool {
	changes := false
	syntax.Walk(stmt, func(node syntax.Node) bool {
		// ${IFS:=x} assigns where it expands.
		if exp, ok := node.(*syntax.ParamExp); ok && exp.Param != nil && exp.Param.Value == "IFS" && exp.Exp != nil &&
			(exp.Exp.Op == syntax.AssignUnset || exp.Exp.Op == syntax.AssignUnsetOrNull) {
			changes = true
		}
		return !changes
	})
	if changes {
		return true
	}
	switch cmd := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		return len(cmd.Args) == 0 || simpleCallMayChangeIFS(cmd.Args)
	case *syntax.DeclClause:
		// declare reads its options up to the first name (simpleDeclOptions):
		// -p, -f and -F there print what they are given.
		if cmd.Variant != nil && (cmd.Variant.Value == "declare" || cmd.Variant.Value == "typeset") {
			options, _ := simpleDeclOptions(cmd)
			for _, option := range options {
				if option.Expands || option.Value == "--" {
					break
				}
				if strings.ContainsAny(option.Value, "pfF") {
					return false
				}
			}
		}
	}
	return true
}

// simpleCallMayChangeIFS reports a command, given by its words, that can
// change the IFS of the shell.
func simpleCallMayChangeIFS(args []*syntax.Word) bool {
	program, static := simpleStaticWord(args[0], nil)
	if !static {
		return true
	}
	switch program {
	case "eval", "source", ".", "command", "builtin", "exec", "let":
		return true
	case "printf":
		// Only printf -v name (or -vname) assigns; the format and the rest are text.
		if len(args) < 2 {
			return false
		}
		option, static := simpleStaticWord(args[1], nil)
		if !static {
			return true
		}
		if !strings.HasPrefix(option, "-v") {
			return false
		}
		name := option[2:]
		if name == "" && len(args) > 2 {
			if name, static = simpleStaticWord(args[2], nil); !static {
				return true
			}
		}
		return simpleSpellsIFS(name)
	case "read", "unset", "mapfile", "readarray", "getopts", "wait", "declare", "typeset", "local", "export", "readonly":
		// These set or unset the variables they name.
		return simpleNamesIFS(args[1:])
	}
	return false
}

// simpleNamesIFS reports a word that names the variable IFS (IFS or IFS=x),
// or one the walk cannot read.
func simpleNamesIFS(args []*syntax.Word) bool {
	return slices.ContainsFunc(args, func(arg *syntax.Word) bool {
		name, static := simpleStaticWord(arg, nil)
		name, _, _ = strings.Cut(name, "=")
		return !static || name == "IFS"
	})
}

// simpleNodeSpellsIFS reports a node that is the name IFS. A word of several
// parts spells it too when its quotes join it (I"F"S).
func simpleNodeSpellsIFS(node syntax.Node) bool {
	switch node := node.(type) {
	case *syntax.Lit:
		return simpleSpellsIFS(node.Value)
	case *syntax.SglQuoted:
		return simpleSpellsIFS(node.Value)
	case *syntax.ParamExp:
		return node.Param != nil && node.Param.Value == "IFS"
	case *syntax.Word:
		if len(node.Parts) < 2 {
			return false
		}
		joined := projectPOSIXWord(node)
		return !joined.Expands && simpleSpellsIFS(joined.Value)
	}
	return false
}

// StraightLineReadingDiffers reports whether the straight-line reading of a
// script (Input.LoopBindsStraightLine) can differ from the reading of the
// whole script: it declares a function, which can replace a builtin for the
// calls after it, or it spells IFS. It decides this from the syntax tree, so
// every spelling the parser accepts is seen (f ( ) { ...; }, function<TAB>f,
// I"F"S=x), where a search of the text sees only the spellings it names.
func StraightLineReadingDiffers(file *syntax.File) bool {
	differs := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if _, function := node.(*syntax.FuncDecl); function || simpleNodeSpellsIFS(node) {
			differs = true
		}
		return !differs
	})
	return differs
}

// simpleSpellsIFSIn reports code that spells the name IFS anywhere.
func simpleSpellsIFSIn(root syntax.Node) bool {
	spells := false
	syntax.Walk(root, func(node syntax.Node) bool {
		spells = spells || simpleNodeSpellsIFS(node)
		return !spells
	})
	return spells
}

// simpleIFSAfter returns the IFS after a top-level statement that spells the
// name, given the one before it: the value an assignment (IFS=x, export
// IFS=x) sets, and no known value (exact false) for any other statement,
// which may do more with it (unset, eval, read IFS, a command with an IFS
// argument). The default is written as the empty value, which strips nothing a
// word of a loop spells.
func simpleIFSAfter(stmt *syntax.Stmt, value string, exact bool) (string, bool) {
	if stmt.Background || stmt.Coprocess {
		return value, false
	}
	set := func(assign *syntax.Assign) {
		switch {
		case assign.Name == nil || assign.Name.Value != "IFS":
		case assign.Naked:
		case assign.Append || assign.Array != nil || assign.Index != nil:
			exact = false
		case assign.Value == nil:
			value = ""
		default:
			if static, known := simpleStaticWord(assign.Value, nil); known {
				value = static
			} else {
				exact = false
			}
		}
	}
	switch cmd := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		if len(cmd.Args) == 0 {
			for _, assign := range cmd.Assigns {
				set(assign)
			}
			return value, exact
		}
	case *syntax.DeclClause:
		for _, assign := range cmd.Args {
			set(assign)
		}
		return value, exact
	}
	return value, false
}

// simpleScriptIFSValues returns the default IFS and every IFS a statement
// of file can set before the read at node can run, and whether each is
// known: a statement that ends before it, one in a loop around it (it runs
// again before the next pass), and one in the body of a function the script
// calls. A statement after the read in straight code runs too late
// (rel-1-0-10:GAP-2460 review F3). A loop over the name, an arithmetic use
// of it and a statement that does more than set it (simpleIFSAfter) before
// the read know none.
func simpleScriptIFSValues(file *syntax.File, node syntax.Node) (values []string, exact bool) {
	values, exact = []string{ReadUnsetIFS}, true
	statementBefore, calledBefore := simpleIFSRunsBefore(file, node)
	runsBefore := func(stmt syntax.Node, function *syntax.FuncDecl) bool {
		if function != nil {
			return function.Name != nil && calledBefore(function.Name.Value)
		}
		return statementBefore(stmt)
	}
	var function *syntax.FuncDecl
	syntax.Walk(file, func(walked syntax.Node) bool {
		if !exact {
			return false
		}
		if decl, isDecl := walked.(*syntax.FuncDecl); isDecl {
			outer := function
			function = decl
			syntax.Walk(decl.Body, func(inner syntax.Node) bool {
				return simpleScriptIFSStep(inner, function, runsBefore, &values, &exact)
			})
			function = outer
			return false
		}
		return simpleScriptIFSStep(walked, function, runsBefore, &values, &exact)
	})
	return values, exact
}

// simpleIFSRunsBefore returns, for the read at node of file, whether a
// statement can run before it: one that ends before it, or one in a loop
// around it that the loop can run again after (no break follows it in the
// loop body); and whether a function can: one with a call that can run
// before it, or a call in the body of a function that can. A read in a
// function body may run again after any call, so there every called
// function can (rel-1-0-10:GAP-2532).
func simpleIFSRunsBefore(file *syntax.File, node syntax.Node) (statement func(syntax.Node) bool, function func(string) bool) {
	type namedCall struct {
		name string
		call *syntax.CallExpr
		in   *syntax.FuncDecl
	}
	var loops []syntax.Node
	var calls []namedCall
	// breakDeclared: a function named break runs instead of the builtin
	// (bash outside POSIX mode), so a later break may not end the loop.
	inFunction, breakDeclared := false, false
	var walk func(root syntax.Node, in *syntax.FuncDecl)
	walk = func(root syntax.Node, in *syntax.FuncDecl) {
		syntax.Walk(root, func(walked syntax.Node) bool {
			switch typed := walked.(type) {
			case *syntax.FuncDecl:
				inFunction = inFunction || simpleWithin(typed, node)
				breakDeclared = breakDeclared || typed.Name != nil && typed.Name.Value == "break"
				if typed.Body != nil {
					walk(typed.Body, typed)
				}
				return false
			case *syntax.ForClause, *syntax.WhileClause:
				if simpleWithin(walked, node) {
					loops = append(loops, walked)
				}
			case *syntax.CallExpr:
				if len(typed.Args) != 0 {
					if name, static := simpleStaticWord(typed.Args[0], nil); static {
						calls = append(calls, namedCall{name: name, call: typed, in: in})
					}
				}
			}
			return true
		})
	}
	walk(file, nil)
	statement = func(stmt syntax.Node) bool {
		if stmt.End().Offset() <= node.Pos().Offset() {
			return true
		}
		for _, loop := range loops {
			if simpleWithin(loop, stmt) && (breakDeclared || !simpleLoopEndsAfter(loop, stmt)) {
				return true
			}
		}
		return false
	}
	// state: 1 being read (a recursive call does not make it run sooner),
	// 2 can run before the read, 3 cannot.
	state := map[string]int{}
	function = func(name string) bool {
		switch state[name] {
		case 1, 3:
			return false
		case 2:
			return true
		}
		state[name] = 1
		before := false
		for _, call := range calls {
			if call.name != name {
				continue
			}
			if inFunction || call.in == nil && statement(call.call) ||
				call.in != nil && call.in.Name != nil && function(call.in.Name.Value) {
				before = true
				break
			}
		}
		state[name] = 3
		if before {
			state[name] = 2
		}
		return before
	}
	return statement, function
}

// simpleLoopEndsAfter reports a statement of the body of loop that a break
// of that body follows: the loop does not run again after it.
func simpleLoopEndsAfter(loop, stmt syntax.Node) bool {
	var body []*syntax.Stmt
	switch typed := loop.(type) {
	case *syntax.ForClause:
		body = typed.Do
	case *syntax.WhileClause:
		body = typed.Do
	}
	for index, inner := range body {
		if syntax.Node(inner) != stmt && syntax.Node(inner.Cmd) != stmt {
			continue
		}
		for _, later := range body[index+1:] {
			if call, isCall := later.Cmd.(*syntax.CallExpr); isCall && len(call.Args) != 0 && len(call.Assigns) == 0 {
				if program, static := simpleStaticWord(call.Args[0], nil); static && program == "break" {
					return true
				}
			}
		}
	}
	return false
}

// simpleScriptIFSStep adds the IFS a node of simpleScriptIFSValues sets.
func simpleScriptIFSStep(node syntax.Node, function *syntax.FuncDecl, runsBefore func(syntax.Node, *syntax.FuncDecl) bool, values *[]string, exact *bool) bool {
	if !*exact {
		return false
	}
	switch typed := node.(type) {
	case *syntax.Stmt:
		switch typed.Cmd.(type) {
		case *syntax.CallExpr, *syntax.DeclClause:
			if simpleSpellsIFSIn(typed) && simpleMayChangeIFS(typed) && runsBefore(typed, function) {
				value, known := simpleIFSAfter(typed, ReadUnsetIFS, true)
				if *exact = known; known && !slices.Contains(*values, value) {
					*values = append(*values, value)
				}
			}
		}
	case *syntax.WordIter:
		if typed.Name != nil && typed.Name.Value == "IFS" && runsBefore(typed, function) {
			*exact = false
		}
	case *syntax.ArithmCmd, *syntax.ArithmExp, *syntax.LetClause:
		if simpleSpellsIFSIn(typed) && runsBefore(typed, function) {
			*exact = false
		}
	}
	return *exact
}

// fullIFS returns the IFS values a read the shell IFS reaches may split
// with: the straight-line ones (straightIFS) or, in a script read in full,
// the default and every one a statement that can run before the read sets
// (simpleScriptIFSValues), so that the strict tiers, which read the script
// in full, keep each reading the straight-line one has (rel-1-0-10:GAP-2460).
func (order *simpleScriptOrder) fullIFS(node syntax.Node) (values []string, exact bool) {
	if order.indirectRun {
		return nil, false
	}
	if order.straight {
		return order.straightIFS(node)
	}
	if order.file == nil {
		return nil, false
	}
	values, exact = simpleScriptIFSValues(order.file, node)
	return values, exact && len(values) != 0
}

// straightIFS returns the IFS that the top-level statements ending before the
// node runs leave, one for each run of the node (runsAt), and whether every
// one is known. A script read in full (not the straight-line reading) knows
// none.
func (order *simpleScriptOrder) straightIFS(node syntax.Node) (values []string, exact bool) {
	if !order.straight || order.indirectRun {
		return nil, false
	}
	exact = true
	for _, before := range order.runsAt(node) {
		value, known := ReadUnsetIFS, true
		for _, step := range order.steps {
			if step.end > before {
				break
			}
			value, known = step.value, step.exact
		}
		exact = exact && known
		if !slices.Contains(values, value) {
			values = append(values, value)
		}
	}
	return values, exact
}

// ifsReachesAt reports a call whose IFS may not be the default: the call spells
// IFS, or, in the straight-line reading, a top-level statement before one of
// its runs does. Otherwise it spells it anywhere in the script. runs are the
// runs to judge (runsVia); nil is every run of the call.
func (order *simpleScriptOrder) ifsReachesAt(call syntax.Node, runs []int) bool {
	if order.indirectRun {
		return true
	}
	if !order.straight {
		return order.ifs
	}
	if simpleSpellsIFSIn(call) {
		return true
	}
	if runs == nil {
		runs = order.runsAt(call)
	}
	return slices.ContainsFunc(runs, func(before int) bool {
		return slices.ContainsFunc(order.steps, func(step simpleIFSStep) bool { return step.end <= before })
	})
}

// simpleSpellsIFS reports text with IFS as a name of its own: not inside a
// longer name, so a path that merely contains the letters is not one.
func simpleSpellsIFS(text string) bool {
	identifier := func(char byte) bool {
		return char == '_' || char >= '0' && char <= '9' || char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
	}
	for from := 0; ; {
		index := strings.Index(text[from:], "IFS")
		if index < 0 {
			return false
		}
		start, end := from+index, from+index+3
		if (start == 0 || !identifier(text[start-1])) && (end == len(text) || !identifier(text[end])) {
			return true
		}
		from = end
	}
}

// simpleWithin reports inner spelled inside outer.
func simpleWithin(outer, inner syntax.Node) bool {
	return outer.Pos().Offset() <= inner.Pos().Offset() && inner.End().Offset() <= outer.End().Offset()
}

// enclosing returns the innermost declared function whose body spells node,
// nil for the top level.
func (order *simpleScriptOrder) enclosing(node syntax.Node) *syntax.FuncDecl {
	var inner *syntax.FuncDecl
	for _, decl := range order.funcs {
		if simpleWithin(decl, node) && (inner == nil || simpleWithin(inner, decl)) {
			inner = decl
		}
	}
	return inner
}

// runsAt returns the offsets of the top-level statements in front of which
// the straight-line reading holds the shell when it runs node, one for each
// run. That is the node itself at the top level. The body of a function runs
// each time a call of the function does, with the state that call has (a
// later call can see a later state, and does not replace an earlier one); a
// call from the body of another function counts where that function runs. A
// call the shell never reaches (deadSpans, a function nothing calls) is no
// run. A function that no statement runs keeps the offset of its own code.
func (order *simpleScriptOrder) runsAt(node syntax.Node) []int {
	if at := order.runs(node, nil); len(at) != 0 {
		return at
	}
	return []int{int(node.Pos().Offset())}
}

// runsVia is runsAt for the run that the chain of calls via makes of the
// function node is in, outermost call first: the state is the one of the
// statement that makes the outermost call. It is nil, every run (runsAt), for
// a chain that is empty, one whose call the shell never reaches, or code
// outside a function.
func (order *simpleScriptOrder) runsVia(node syntax.Node, via []*syntax.CallExpr) []int {
	if !order.straight || len(via) == 0 || order.enclosing(node) == nil || order.enclosing(via[0]) != nil || order.neverRuns(via[0]) {
		return nil
	}
	return []int{int(via[0].Pos().Offset())}
}

func (order *simpleScriptOrder) runs(node syntax.Node, running []*syntax.FuncDecl) []int {
	decl := order.enclosing(node)
	if decl == nil || decl.Name == nil || slices.Contains(running, decl) {
		return []int{int(node.Pos().Offset())}
	}
	running = append(running, decl)
	var at []int
	for _, call := range order.calls {
		if name, static := simpleStaticWord(call.Args[0], nil); !static || name != decl.Name.Value || simpleWithin(decl, call) || order.neverRuns(call) {
			continue
		}
		// A call at the top level before the declaration runs no such function.
		if order.enclosing(call) == nil && call.Pos().Offset() < decl.End().Offset() {
			continue
		}
		for _, offset := range order.runs(call, running) {
			if !slices.Contains(at, offset) {
				at = append(at, offset)
			}
		}
	}
	if order.indirect[decl.Name.Value] {
		// An indirect run may happen just after declaration or after every
		// later statement. Keep literal calls as well: either point can
		// change the state observed by this function.
		for _, offset := range []int{int(decl.End().Offset()), int(order.file.End().Offset()) + 1} {
			if !slices.Contains(at, offset) {
				at = append(at, offset)
			}
		}
	}
	return at
}

// neverRuns reports code inside a span the shell skips for certain.
func (order *simpleScriptOrder) neverRuns(node syntax.Node) bool {
	offset := int(node.Pos().Offset())
	return slices.ContainsFunc(order.dead, func(dead simpleSpan) bool { return offset >= dead.from && offset < dead.to })
}

// simpleChildShellScopes marks scopes whose definitions cannot change the
// parent shell's builtin and alias table.
func simpleChildShellScopes(file *syntax.File) []syntax.Node {
	var scopes []syntax.Node
	syntax.Walk(file, func(node syntax.Node) bool {
		switch typed := node.(type) {
		case *syntax.CmdSubst:
			if !typed.TempFile && !typed.ReplyVar {
				scopes = append(scopes, node)
			}
		case *syntax.ProcSubst, *syntax.Subshell:
			scopes = append(scopes, node)
		case *syntax.Stmt:
			if typed.Background || typed.Coprocess {
				scopes = append(scopes, node)
			}
		case *syntax.BinaryCmd:
			if typed.Op == syntax.Pipe || typed.Op == syntax.PipeAll {
				scopes = append(scopes, typed.X)
			}
		}
		return true
	})
	return scopes
}

func simpleChildShellScope(scopes []syntax.Node, offset int) syntax.Node {
	var inner syntax.Node
	for _, scope := range scopes {
		if offset >= int(scope.Pos().Offset()) && offset < int(scope.End().Offset()) &&
			(inner == nil || scope.End().Offset()-scope.Pos().Offset() < inner.End().Offset()-inner.Pos().Offset()) {
			inner = scope
		}
	}
	return inner
}

// simpleGuardCallRebindsName admits only commands that can redefine the
// literal builtin used by a guard. An alias or enable of another name does
// not affect this guard. Eval and sourced script text remain unknown.
func simpleGuardStaticProgramWord(word *syntax.Word, vars map[string]string) (string, bool) {
	if word == nil {
		return "", false
	}
	if len(word.Parts) == 1 {
		if _, literal := word.Parts[0].(*syntax.Lit); literal {
			return simpleStaticWord(word, vars)
		}
	}
	// The general resolver accepts a default expansion when its name is
	// absent from the known map. Here absence means unknown, not unset: an
	// earlier conditional may have assigned the name.
	known := true
	syntax.Walk(word, func(node syntax.Node) bool {
		if part, ok := node.(*syntax.ParamExp); ok {
			if part.Param == nil {
				known = false
			} else if _, held := vars[part.Param.Value]; !held {
				known = false
			}
		}
		return true
	})
	if !known {
		return "", false
	}
	return simpleStaticWord(word, vars)
}

func simpleGuardCallRebindsName(call *syntax.CallExpr, name string, vars map[string]string) bool {
	return simpleGuardWordsRebindName(call.Args, name, vars)
}

func simpleGuardWordsRebindName(args []*syntax.Word, name string, vars map[string]string) bool {
	if len(args) == 0 {
		return false
	}
	program, params, static := simpleShellProgramArgs(args, vars)
	if !static {
		return true
	}
	switch program {
	case "eval", "source", ".":
		return true
	case "trap":
		action := 0
		if len(params) > action {
			option, known := simpleStaticWord(params[action], nil)
			if !known {
				return true
			}
			switch option {
			case "--":
				action++
			case "-l", "-p":
				return false
			}
		}
		if len(params) > action {
			body, known := simpleStaticWord(params[action], nil)
			return !known || simpleGuardScriptRebindsName(body, name)
		}
	case "mapfile", "readarray":
		for i, arg := range params {
			option, known := simpleStaticWord(arg, nil)
			if !known {
				return true
			}
			if option == "-C" {
				if i+1 >= len(params) {
					return true
				}
				callback, static := simpleStaticWord(params[i+1], nil)
				return !static || simpleGuardScriptRebindsName(callback, name)
			}
			if strings.HasPrefix(option, "-") && strings.Contains(option, "C") {
				return true
			}
		}
	case "alias", "enable":
		for _, arg := range params {
			word, known := simpleStaticWord(arg, nil)
			if !known {
				return true
			}
			if strings.HasPrefix(word, "-") {
				continue
			}
			key, _, definition := strings.Cut(word, "=")
			if key == name && (program == "enable" || definition) {
				return true
			}
		}
	}
	return false
}

func simpleGuardScriptRebindsName(text, name string) bool {
	file, ok := shellparse.Parse(text)
	if !ok {
		return true
	}
	rebinds := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if rebinds {
			return false
		}
		switch typed := node.(type) {
		case *syntax.FuncDecl:
			rebinds = typed.Name != nil && typed.Name.Value == name
		case *syntax.Assign:
			rebinds = simpleGuardTableAssignRebinds(typed, name)
		case *syntax.CallExpr:
			rebinds = simpleGuardCallRebindsName(typed, name, nil)
		}
		return true
	})
	return rebinds
}

func simpleGuardTableAssignRebinds(assign *syntax.Assign, name string) bool {
	if assign == nil || assign.Name == nil || assign.Index == nil ||
		assign.Name.Value != "aliases" && assign.Name.Value != "functions" {
		return false
	}
	index := unmodeledIndexLit(assign.Index)
	return index == "" || index == name
}

// simpleGuardVariableCallBinds checks the shell builtins that can replace a
// command word's known variable value. An unresolved target is conservative.
func simpleGuardVariableCallBinds(call *syntax.CallExpr, name string, vars map[string]string) bool {
	if len(call.Args) == 0 {
		return slices.ContainsFunc(call.Assigns, func(assign *syntax.Assign) bool {
			return assign.Name != nil && assign.Name.Value == name
		})
	}
	program, known := simpleGuardStaticProgramWord(call.Args[0], vars)
	if !known {
		return true
	}
	args := call.Args[1:]
	if program == "builtin" || program == "command" {
		if len(args) == 0 {
			return false
		}
		program, known = simpleGuardStaticProgramWord(args[0], vars)
		if !known {
			return true
		}
		args = args[1:]
	}
	switch program {
	case "eval", "source", ".":
		return true
	case "printf":
		if len(args) < 1 {
			return false
		}
		option, static := simpleStaticWord(args[0], nil)
		if !static {
			return true
		}
		if !strings.HasPrefix(option, "-v") {
			return false
		}
		target := option[2:]
		if target == "" && len(args) > 1 {
			target, static = simpleStaticWord(args[1], nil)
		}
		return !static || target == name
	case "read", "unset", "mapfile", "readarray", "getopts", "wait", "declare", "typeset", "local", "export", "readonly":
		return slices.ContainsFunc(args, func(arg *syntax.Word) bool {
			word, static := simpleStaticWord(arg, nil)
			if !static {
				return true
			}
			word, _, _ = strings.Cut(word, "=")
			return word == name
		})
	}
	return false
}

func simpleGuardNameMayBeNameref(decls []*syntax.DeclClause, name string) bool {
	for _, decl := range decls {
		if decl.Variant == nil || decl.Variant.Value != "declare" && decl.Variant.Value != "typeset" && decl.Variant.Value != "local" {
			continue
		}
		nameref := false
		for _, arg := range decl.Args {
			if arg.Naked && arg.Value != nil {
				option, static := simpleStaticWord(arg.Value, nil)
				if !static || strings.HasPrefix(option, "-") && strings.Contains(option, "n") {
					nameref = true
				}
			}
			if nameref && arg.Name != nil && arg.Name.Value == name {
				return true
			}
		}
	}
	return false
}

// guardProgramVars proves values of command words copied from unconditional
// top-level assignments. Any later reachable binding of the same name makes
// the value unknown, including one in a conditional or called function. The
// child-shell check keeps a child's assignment out of its parent's proof.
func (order *simpleScriptOrder) guardProgramVars(file *syntax.File, call *syntax.CallExpr) map[string]string {
	vars := map[string]string{}
	if order.indirectRun {
		return vars
	}
	origin := map[string]int{}
	// Refresh the proof before each copy, so a conditional x=eval followed
	// by y=$x cannot copy an earlier fixed value of x into y. Refresh again
	// before the command that uses the copied name.
	invalidateBefore := func(target syntax.Node) {
		if len(vars) == 0 {
			return
		}
		targetRuns := order.runs(target, nil)
		canBindBefore := func(node syntax.Node, first int) bool {
			if order.neverRuns(node) {
				return false
			}
			lexical := simpleChildShellScope(order.childShells, int(node.Pos().Offset()))
			for _, at := range order.runs(node, nil) {
				if at < first || lexical != nil && (at < int(lexical.Pos().Offset()) || at >= int(lexical.End().Offset())) {
					continue
				}
				for _, targetAt := range targetRuns {
					if at > targetAt || at == targetAt && node.Pos().Offset() >= target.Pos().Offset() {
						continue
					}
					scope := simpleChildShellScope(order.childShells, at)
					targetScope := simpleChildShellScope(order.childShells, targetAt)
					if scope == nil || scope == targetScope || targetScope != nil && simpleWithin(scope, target) {
						return true
					}
				}
			}
			return false
		}
		syntax.Walk(file, func(node syntax.Node) bool {
			if len(vars) == 0 {
				return false
			}
			for name := range vars {
				binds := false
				switch typed := node.(type) {
				case *syntax.CallExpr:
					prior := map[string]string{}
					for variable, value := range vars {
						if origin[variable] <= int(typed.Pos().Offset()) {
							prior[variable] = value
						}
					}
					binds = simpleGuardVariableCallBinds(typed, name, prior)
				case *syntax.DeclClause:
					binds = slices.ContainsFunc(typed.Args, func(arg *syntax.Assign) bool {
						return arg.Name != nil && arg.Name.Value == name
					})
				case *syntax.WordIter:
					binds = typed.Name != nil && typed.Name.Value == name
				case *syntax.ParamExp:
					binds = typed.Param != nil && typed.Param.Value == name && typed.Exp != nil &&
						(typed.Exp.Op == syntax.AssignUnset || typed.Exp.Op == syntax.AssignUnsetOrNull)
				}
				if binds && canBindBefore(node, origin[name]) {
					delete(vars, name)
					delete(origin, name)
				}
			}
			return true
		})
	}
	for _, stmt := range file.Stmts {
		if stmt.Pos().Offset() >= call.Pos().Offset() {
			break
		}
		assignment, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(assignment.Args) != 0 || len(stmt.Redirs) != 0 {
			continue
		}
		invalidateBefore(stmt)
		for _, assign := range assignment.Assigns {
			if assign.Name == nil {
				continue
			}
			name := assign.Name.Value
			if assign.Append || assign.Index != nil || assign.Array != nil ||
				simpleMayBeReadonlyScript(file, order.decls, name) || simpleGuardNameMayBeNameref(order.decls, name) || len(order.indirect) != 0 {
				delete(vars, name)
				delete(origin, name)
				continue
			}
			if value, known := simpleGuardStaticProgramWord(assign.Value, vars); known && !strings.ContainsAny(value, "*?[") {
				vars[name] = value
				origin[name] = int(stmt.End().Offset())
			} else {
				delete(vars, name)
				delete(origin, name)
			}
		}
	}
	invalidateBefore(call)
	return vars
}

// guardReboundBefore checks the reachable statements that can change this
// guard in the shell where it runs, including called function bodies.
func (order *simpleScriptOrder) guardReboundBefore(file *syntax.File, name string, guard syntax.Node) bool {
	scopes := order.childShells
	guardRuns := order.runs(guard, nil)
	if enclosing := order.enclosing(guard); enclosing != nil && len(order.byName[name]) != 0 &&
		slices.Contains(order.calledFrom(enclosing.Body, nil), enclosing) {
		// A later recursive entry can run after a definition spelled below
		// this guard in the same body. Keep the older reference proof floor.
		return true
	}
	affects := func(effect syntax.Node, at int) bool {
		for _, guardAt := range guardRuns {
			scope := simpleChildShellScope(scopes, at)
			guardScope := simpleChildShellScope(scopes, guardAt)
			if scope != nil && scope != guardScope && (guardScope == nil || !simpleWithin(scope, guard)) {
				continue
			}
			for _, loop := range order.loops {
				if at >= int(loop.Pos().Offset()) && at < int(loop.End().Offset()) &&
					guardAt >= int(loop.Pos().Offset()) && guardAt < int(loop.End().Offset()) {
					return true
				}
			}
			if at < guardAt || at == guardAt && effect.Pos().Offset() < guard.Pos().Offset() {
				return true
			}
		}
		return false
	}
	for _, decl := range order.byName[name] {
		if order.neverRuns(decl) {
			continue
		}
		// A definition later in a repeated loop body can be in force at
		// the guard on the next iteration. Lexical offsets do not order
		// those two executions.
		for _, loop := range order.loops {
			if simpleWithin(loop, decl) && simpleWithin(loop, guard) {
				return true
			}
		}
		var runs []int
		var outer *syntax.FuncDecl
		for _, candidate := range order.funcs {
			if candidate != decl && simpleWithin(candidate, decl) &&
				(outer == nil || simpleWithin(outer, candidate)) {
				outer = candidate
			}
		}
		if outer == nil {
			runs = []int{int(decl.Pos().Offset())}
		} else if outer.Name != nil {
			if order.indirect[outer.Name.Value] {
				runs = append(runs, int(outer.End().Offset()), int(order.file.End().Offset())+1)
			}
			for _, call := range order.calls {
				if program, known := simpleStaticWord(call.Args[0], nil); known && program == outer.Name.Value && !order.neverRuns(call) {
					runs = append(runs, order.runs(call, nil)...)
				}
			}
		}
		lexical := simpleChildShellScope(scopes, int(decl.Pos().Offset()))
		for _, at := range runs {
			if lexical != nil && (at < int(lexical.Pos().Offset()) || at >= int(lexical.End().Offset())) {
				continue
			}
			if affects(decl, at) {
				return true
			}
		}
	}
	for _, call := range order.calls {
		var vars map[string]string
		if _, static := simpleGuardStaticProgramWord(call.Args[0], nil); !static {
			vars = order.guardProgramVars(file, call)
		}
		if !simpleGuardCallRebindsName(call, name, vars) || order.neverRuns(call) {
			continue
		}
		lexical := simpleChildShellScope(scopes, int(call.Pos().Offset()))
		for _, at := range order.runs(call, nil) {
			if lexical != nil && (at < int(lexical.Pos().Offset()) || at >= int(lexical.End().Offset())) {
				continue
			}
			if affects(call, at) {
				return true
			}
		}
	}
	// In zsh, these special arrays replace aliases and function bodies.
	// Treat an uncertain index as a possible spelling of the guard name.
	tableRebind := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if tableRebind {
			return false
		}
		assign, ok := node.(*syntax.Assign)
		if !ok || !simpleGuardTableAssignRebinds(assign, name) || order.neverRuns(assign) {
			return true
		}
		lexical := simpleChildShellScope(scopes, int(assign.Pos().Offset()))
		for _, at := range order.runs(assign, nil) {
			if lexical != nil && (at < int(lexical.Pos().Offset()) || at >= int(lexical.End().Offset())) {
				continue
			}
			if affects(assign, at) {
				tableRebind = true
				break
			}
		}
		return true
	})
	return tableRebind
}

// deadSpans returns where file holds code the shell never runs, for what the
// straight-line reading proves with the true and false builtins: the branch
// an if does not take, the right side of && after a command that fails and of
// || after one that succeeds, and the body of a loop whose condition never
// holds. A reachable earlier definition or command that can rebind the
// exact builtin name ends that proof in the shell where it runs.
func (order *simpleScriptOrder) deadSpans(file *syntax.File) []simpleSpan {
	var spans []simpleSpan
	var status func(stmt *syntax.Stmt) int
	status = func(stmt *syntax.Stmt) int {
		result := -1
		if bin, ok := stmt.Cmd.(*syntax.BinaryCmd); ok && !stmt.Background && !stmt.Coprocess && len(stmt.Redirs) == 0 {
			switch {
			case bin.Op == syntax.AndStmt && status(bin.X) == 1:
				result = 1
			case bin.Op == syntax.OrStmt && status(bin.X) == 0:
				result = 0
			}
			if result >= 0 && stmt.Negated {
				result = 1 - result
			}
			return result
		}
		program, result := simpleLiteralStatus(stmt)
		if result >= 0 && order.guardReboundBefore(file, program, stmt) {
			return -1
		}
		return result
	}
	skip := func(from, to syntax.Node) {
		spans = append(spans, simpleSpan{int(from.Pos().Offset()), int(to.End().Offset())})
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.IfClause:
			if len(node.Cond) == 0 {
				break
			}
			switch status(node.Cond[len(node.Cond)-1]) {
			case 0:
				if node.Else != nil {
					skip(node.Else, node.Else)
				}
			case 1:
				if len(node.Then) != 0 {
					skip(node.Then[0], node.Then[len(node.Then)-1])
				}
			}
		case *syntax.BinaryCmd:
			if node.Op == syntax.AndStmt && status(node.X) == 1 || node.Op == syntax.OrStmt && status(node.X) == 0 {
				skip(node.Y, node.Y)
			}
		case *syntax.WhileClause:
			// The body of while never runs when the condition fails, that of
			// until when it succeeds.
			never := 1
			if node.Until {
				never = 0
			}
			if len(node.Cond) != 0 && len(node.Do) != 0 && status(node.Cond[len(node.Cond)-1]) == never {
				skip(node.Do[0], node.Do[len(node.Do)-1])
			}
		}
		return true
	})
	return spans
}

// inFunction reports code spelled in the body of a declared function.
func (order *simpleScriptOrder) inFunction(node syntax.Node) bool {
	return slices.ContainsFunc(order.funcs, func(decl *syntax.FuncDecl) bool { return simpleWithin(decl, node) })
}

// shadows reports a call of the builtin name that a function of that name can
// replace: one declared before the call, one declared in a loop that also
// runs the call (the next pass), and any in the action when the call is in a
// function body (the function may be called after the declaration). A
// declaration after the call, outside every such loop, replaces nothing the
// call runs. In the straight-line reading only a declaration that is a
// top-level statement before the call replaces it: a declaration in a
// function body, a branch or a loop, or after the call, is not followed.
func (order *simpleScriptOrder) shadows(name string, call syntax.Node) bool {
	return order.shadowsAt(name, call, nil)
}

// shadowsAt is shadows for the runs given (runsVia); nil is every run.
func (order *simpleScriptOrder) shadowsAt(name string, call syntax.Node, runs []int) bool {
	if order.indirectRun {
		return true
	}
	for _, decl := range order.byName[name] {
		if order.straight {
			if order.top[decl] {
				if runs == nil {
					runs = order.runsAt(call)
				}
				if slices.ContainsFunc(runs, func(at int) bool { return int(decl.Pos().Offset()) < at }) {
					return true
				}
			}
			continue
		}
		if decl.Pos().Offset() < call.Pos().Offset() || order.inFunction(call) ||
			slices.ContainsFunc(order.loops, func(loop syntax.Node) bool { return simpleWithin(loop, call) && simpleWithin(loop, decl) }) {
			return true
		}
	}
	return false
}

// callShadowedAt is shadowsAt for a call of the builtin name that may start
// with builtin or command: those skip a function named name and run the
// builtin, so only a function named after the first word (builtin or
// command itself) replaces the call (rel-1-0-10:GAP-2472).
func (order *simpleScriptOrder) callShadowedAt(name string, call *syntax.CallExpr, runs []int) bool {
	if len(call.Args) != 0 {
		if wrapper, static := simpleStaticWord(call.Args[0], nil); static && (wrapper == "builtin" || wrapper == "command") {
			return order.shadowsAt(wrapper, call, runs)
		}
	}
	return order.shadowsAt(name, call, runs)
}

// calledFrom returns the declared functions that the code of root can call,
// directly or through the functions it calls. skip is not read.
func (order *simpleScriptOrder) calledFrom(root, skip syntax.Node) []*syntax.FuncDecl {
	var called []*syntax.FuncDecl
	var names []string
	pending := []syntax.Node{root}
	for len(pending) > 0 {
		next := pending[0]
		pending = pending[1:]
		syntax.Walk(next, func(node syntax.Node) bool {
			if node == skip {
				return false
			}
			call, ok := node.(*syntax.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			if name, static := simpleStaticWord(call.Args[0], nil); static && !slices.Contains(names, name) {
				names = append(names, name)
				for _, decl := range order.byName[name] {
					called = append(called, decl)
					pending = append(pending, decl.Body)
				}
			}
			return true
		})
	}
	return called
}

// simpleForkLoopBind returns the states a forked loop starts its body with:
// each of entry as it is (the variables unread, as for a list the walk cannot
// read; not for a loop that is certain to read its word), and with the
// variables read once for every list word, or every record of a read loop's
// input (ReadCall.Readings), that the walk can read. All the names of one
// read take the fields of one record together. A value with several fields
// or a pattern is left to the first reading: its name stays unread in that
// state. When the readings would pass maxForkedStates the ones that can name
// state come first; fits is false when not even one reading fits, and the
// variables then stay unread.
func simpleForkLoopBind(entry []simpleShellState, bind simpleLoopBind, plain *simplePlainWords, flavors ShellFlavors) (forked []simpleShellState, fits bool) {
	room := maxForkedStates/len(entry) - 1
	if room < 1 {
		return nil, false
	}
	for _, prior := range entry {
		first := len(forked)
		if !bind.certain {
			forked = append(forked, prior)
		}
		type candidate struct {
			values []string
			tier   int
		}
		var candidates []candidate
		var shared []string
		login := path.Base(prior.vars["HOME"])
		consider := func(values []string, literal bool) {
			if slices.ContainsFunc(candidates, func(seen candidate) bool { return slices.Equal(seen.values, values) }) ||
				len(values) == 1 && slices.Contains(shared, values[0]) {
				return
			}
			tier := 2
			for _, value := range values {
				switch {
				case value == login:
					tier = 0
				case (!literal || strings.ContainsAny(value, "/.")) && tier > 1:
					tier = 1
				}
			}
			if len(values) == 1 && !literal && !bind.read {
				// A word of a for list that the walk expanded can name state
				// as the login can.
				tier = 0
			}
			if tier == 2 && bind.token != "" && len(values) == 1 && simplePlainName(values[0]) {
				shared = append(shared, values[0])
				return
			}
			candidates = append(candidates, candidate{values, tier})
		}
		if bind.read {
			// Each shell flavor writes and splits the input its own way
			// (rel-1-0-10:GAP-2460): every reading of each is a pass.
			for _, flavor := range flavors.Each() {
				text, known := bind.input.TextIn(flavor, simpleReadInputValue(prior.vars), simpleShellIFS(prior.vars))
				if !known {
					continue
				}
				for _, ifs := range bind.readIFS(prior.vars) {
					if ReadIFSMixed(ifs) && bind.certain && len(forked) == first {
						// bash and zsh split such an IFS otherwise: the state
						// without the readings stays.
						forked = append(forked, prior)
					}
					readings, _ := bind.call.ReadingsIn(flavor, text, ifs, maxForkedStates)
					for _, values := range readings {
						consider(values, bind.input.Literal)
					}
				}
			}
		} else {
			for _, word := range bind.items {
				value, known := simpleStaticWord(word, prior.vars)
				if !known || strings.ContainsAny(value, " \t\n*?[") {
					continue
				}
				consider([]string{value}, simpleLiteralWord(word))
			}
		}
		// The readings that can name state come first when the list is long.
		slices.SortStableFunc(candidates, func(a, b candidate) int { return a.tier - b.tier })
		readings := make([][]string, 0, len(candidates)+1)
		for _, read := range candidates[:min(len(candidates), room-min(len(shared), 1))] {
			readings = append(readings, read.values)
		}
		if len(shared) != 0 {
			readings = append(readings, []string{bind.token})
			for _, word := range shared {
				plain.add(bind.token, word)
			}
		}
		for _, values := range readings {
			alt := prior.clone()
			set := false
			for index, name := range bind.names {
				if strings.ContainsAny(values[index], " \t\n*?[") {
					delete(alt.vars, name)
					continue
				}
				alt.vars[name], set = values[index], true
				if !slices.Contains(alt.forked, name) {
					alt.forked = append(alt.forked, name)
				}
			}
			if set {
				forked = append(forked, alt)
			}
		}
		if len(forked) == first {
			forked = append(forked, prior)
		}
	}
	forked = uniqueSimpleStates(forked)
	return forked, len(forked) <= maxForkedStates
}

// simplePlainName reports a word of letters, digits and underscores that
// starts with a letter: the one kind of value that every consumer of a
// reading treats as any other, so a placeholder stands for it.
func simplePlainName(word string) bool {
	if word == "" || word[0] >= '0' && word[0] <= '9' {
		return false
	}
	for _, r := range word {
		if r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return true
}

// simplePlaceholderForks lets the plain words of a list share one state
// (simplePlaceholderToken); a test turns it off to compare both readings.
var simplePlaceholderForks = true

var simplePlaceholderSequence atomic.Uint64

// simplePlaceholderPrograms are the programs a body may run when its plain
// words share a state: each takes the word only as a file operand or as text
// it writes, and runs no program from its arguments.
var simplePlaceholderPrograms = []string{"cp", "mv", "rm", "ln", "sed", "tee", "echo", "printf", "cat", "touch",
	"mkdir", "chmod", "chown", "install", "truncate", "dd", "ls", "head", "tail"}

// simplePlaceholderToken returns the placeholder for the plain words of a
// loop over name, "" when the body does more with the variable than name a
// file operand: any command but the programs above, a substitution, a
// compound command, or an expansion of the name that is not the plain value.
// The token is a name the action does not spell.
func simplePlaceholderToken(body []*syntax.Stmt, name, source string) string {
	if !simplePlaceholderForks {
		return ""
	}
	safe := true
	for _, stmt := range body {
		syntax.Walk(stmt, func(node syntax.Node) bool {
			switch node := node.(type) {
			case nil:
			case *syntax.Stmt, *syntax.BinaryCmd, *syntax.Redirect, *syntax.Word, *syntax.Lit,
				*syntax.DblQuoted, *syntax.SglQuoted, *syntax.Assign:
			case *syntax.CallExpr:
				if len(node.Args) != 0 {
					program, static := simpleStaticWord(node.Args[0], nil)
					safe = safe && static && slices.Contains(simplePlaceholderPrograms, program)
				}
			case *syntax.ParamExp:
				safe = safe && node.Param != nil && (node.Param.Value != name ||
					node.Exp == nil && node.Repl == nil && node.Slice == nil && node.Index == nil && !node.Length &&
						!node.Excl && !node.IsSet && !node.Width && node.Names == 0 && node.Flags == nil &&
						node.NestedParam == nil && len(node.Modifiers) == 0)
			default:
				safe = false
			}
			return safe
		})
		if !safe {
			return ""
		}
	}
	for {
		token := "DCLOOPWORD" + strconv.FormatUint(simplePlaceholderSequence.Add(1), 36) + "X"
		if !strings.Contains(source, token) {
			return token
		}
	}
}

// simplePlainWords holds the plain words each placeholder stands for, in the
// order the walk met the placeholders: two walks of one action write their
// commands in the same order.
type simplePlainWords struct {
	tokens []string
	words  map[string][]string
}

func (plain *simplePlainWords) add(token, word string) {
	if plain.words == nil {
		plain.words = make(map[string][]string)
	}
	if _, met := plain.words[token]; !met {
		plain.tokens = append(plain.tokens, token)
	}
	if !slices.Contains(plain.words[token], word) {
		plain.words[token] = append(plain.words[token], word)
	}
}

// simpleExpandPlainWords writes each command that holds a placeholder once
// for every plain word it stands for. ok is false when the commands would
// pass maxSimpleEvaluations.
func simpleExpandPlainWords(commands []SimpleCommand, plain *simplePlainWords) ([]SimpleCommand, bool) {
	if len(plain.tokens) == 0 {
		return commands, true
	}
	var expanded []SimpleCommand
	// The readings of a body in another folder (bodyReading) come on top of
	// the budget, as in simpleCommands (rel-1-0-10:GAP-1228).
	readings := 0
	for _, command := range commands {
		variants := []SimpleCommand{command}
		for _, token := range plain.tokens {
			var next []SimpleCommand
			for _, variant := range variants {
				if !strings.Contains(variant.Text, token) && !strings.Contains(variant.CWD, token) {
					next = append(next, variant)
					continue
				}
				for _, word := range plain.words[token] {
					written := variant
					written.Text, written.CWD = strings.ReplaceAll(variant.Text, token, word), strings.ReplaceAll(variant.CWD, token, word)
					next = append(next, written)
				}
			}
			variants = next
		}
		for _, variant := range variants {
			if !slices.Contains(expanded, variant) {
				expanded = append(expanded, variant)
				if variant.bodyReading {
					readings++
				}
			}
		}
		if len(expanded)-readings > maxSimpleEvaluations {
			return nil, false
		}
	}
	return expanded, true
}

// simpleLiteralWord reports a word that is plain text, with no expansion.
func simpleLiteralWord(word *syntax.Word) bool {
	for _, part := range word.Parts {
		switch part := part.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
		case *syntax.DblQuoted:
			for _, inner := range part.Parts {
				if _, literal := inner.(*syntax.Lit); !literal {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// simpleEnterForkedLoops forks the states at the start of each forked loop
// around part that the walk has not entered yet. A loop whose readings do not
// fit stays unread. ok is false when the scopes and the loops of part do not
// match.
func simpleEnterForkedLoops(states map[string][]simpleShellState, part sequenceStatement, unread map[string]bool, plain *simplePlainWords, flavors ShellFlavors) bool {
	scopes := simpleForkedScopes(part.scope)
	var binds []simpleLoopBind
	for _, bind := range part.binds {
		if bind.fork {
			binds = append(binds, bind)
		}
	}
	if len(scopes) != len(binds) {
		return false
	}
	for index, scope := range scopes {
		if _, entered := states[scope]; entered || unread[scope] {
			continue
		}
		entry := simpleScopeStates(states, scope)
		if entry == nil {
			return false
		}
		if forked, fits := simpleForkLoopBind(entry, binds[index], plain, flavors); fits {
			states[scope] = forked
		} else {
			unread[scope] = true
		}
	}
	return true
}

// simpleOverStateBound reports more states than a scope may hold: the states
// no forked loop reads are bounded by maxSimpleStates, the forked readings by
// maxForkedStates.
func simpleOverStateBound(states []simpleShellState) bool {
	plain := 0
	for _, state := range states {
		if len(state.forked) == 0 {
			plain++
		}
	}
	return plain > maxSimpleStates || len(states) > maxForkedStates
}

// simpleForkedScopes returns the scopes of forked loops that scope is in,
// outermost first.
func simpleForkedScopes(scope string) []string {
	var scopes []string
	parts := strings.Split(scope, "/")
	for index := 1; index < len(parts); index++ {
		if parts[index] != "" && parts[index][0] == forkedLoopScopeKind {
			scopes = append(scopes, strings.Join(parts[:index+1], "/"))
		}
	}
	return scopes
}

// simpleForkedScopeNames returns the variables of the forked loop of scope.
func simpleForkedScopeNames(scope string) []string {
	_, names, _ := strings.Cut(scope[strings.LastIndexByte(scope, '/')+1:], "=")
	return strings.Split(names, ",")
}

// simpleParamNames returns the variables text expands. A statement in a
// forked state is one iteration of its loop where it spells the variable, and
// only proves a write to DefenseClaw state (SimpleCommand.LoginGuess): the
// whole action keeps deciding every other rule, as before.
func simpleParamNames(text string) []string {
	if !strings.ContainsRune(text, '$') {
		return nil
	}
	file, ok := shellparse.Parse(text)
	if !ok {
		return nil
	}
	var names []string
	syntax.Walk(file, func(node syntax.Node) bool {
		if param, ok := node.(*syntax.ParamExp); ok && param.Param != nil && !slices.Contains(names, param.Param.Value) {
			names = append(names, param.Param.Value)
		}
		return true
	})
	return names
}

// simpleReadLoopBind returns the binding of a while read loop whose input the
// read model reads (ReadInputOf): the stage before the loop (pipe), a
// redirect of the loop (redirs: a here-string, a here-document, a process
// substitution of a static echo or printf stage) or of the read itself.
// Every name of the read takes its field of each record (ParseReadCall,
// ReadCall.Readings), as an iteration of a for loop over the records would.
// The read may have an IFS of its own (while IFS=: read -r u rest). A read
// the model cannot give, and an input it does not have, leave the names
// unread here; the loop writer reads them as unknown words
// (hookpaths.LoopWriterReachesState).
func simpleReadLoopBind(loop *syntax.WhileClause, pipe *syntax.Stmt, redirs []*syntax.Redirect, order *simpleScriptOrder, loops []syntax.Node) (simpleLoopBind, bool) {
	if loop.Until || len(loop.Cond) != 1 {
		return simpleLoopBind{}, false
	}
	cond := loop.Cond[0]
	call, ok := cond.Cmd.(*syntax.CallExpr)
	if !ok || cond.Negated || cond.Background {
		return simpleLoopBind{}, false
	}
	read, ok := ParseReadCall(call)
	if !ok || read.Unknown != "" || !read.Binds() || simpleReadsUserNames(read) {
		return simpleLoopBind{}, false
	}
	input := ReadInputOf(cond.Redirs, redirs, pipe, read.FD)
	if !input.Known || input.Stage != nil && order.shadows(input.Program, input.Stage) {
		return simpleLoopBind{}, false
	}
	// A read with an IFS of its own reads with that one. In the straight-line
	// reading any other read has the IFS the top-level statements before the
	// loop leave, when they leave a known one. Else it has the IFS the walk
	// holds where the loop starts, and the ones the code around it can set
	// (readIFS).
	bind := simpleLoopBind{names: read.Names, fork: true, read: true, fixedIFS: read.OwnIFS, call: read, input: input}
	for _, name := range read.Names {
		bind.rebound = append(bind.rebound, simpleReboundSpans(loop.Do, name, order))
	}
	if read.OwnIFS {
		bind.ifs = []string{read.IFS}
	} else if values, exact := order.straightIFS(loop); exact {
		bind.fixedIFS, bind.ifs = true, values
	} else {
		bind.outerIFS = simpleEnclosingIFS(order, loops, loop)
	}
	bind.certain = order.straight && read.Certain && !order.shadows("read", call)
	return bind, true
}

// simpleEchoWord returns the one word that a static echo or printf stage
// writes, nil for any other stage: the input a read loop after a pipe reads.
func simpleEchoWord(input *syntax.Stmt) *syntax.Word {
	if input == nil || input.Negated || input.Background || len(input.Redirs) != 0 {
		return nil
	}
	echo, ok := input.Cmd.(*syntax.CallExpr)
	if !ok || len(echo.Assigns) != 0 || len(echo.Args) < 2 {
		return nil
	}
	program, static := simpleStaticWord(echo.Args[0], nil)
	if !static {
		return nil
	}
	var word *syntax.Word
	switch {
	case program == "echo" && len(echo.Args) == 2:
		word = echo.Args[1]
	case program == "printf" && len(echo.Args) == 3:
		if format, static := simpleStaticWord(echo.Args[1], nil); static && (format == "%s\\n" || format == "%s") {
			word = echo.Args[2]
		}
	}
	if word == nil {
		return nil
	}
	// echo takes a leading -n, -e or -E as an option.
	if text, static := simpleStaticWord(word, nil); static && strings.HasPrefix(text, "-") {
		return nil
	}
	return word
}

// readIFS returns the IFS values a read can have where the walk starts the
// loop: the one IFS the read has (fixedIFS), or the value the walk holds
// for the state (ReadUnsetIFS when it sets none) and every static value an enclosing loop
// or function assigns, which an earlier pass may have left. Code the walk has
// not reached (after the loop, in the body, in a function it does not call
// yet) cannot reach the read. A for loop has none.
func (bind simpleLoopBind) readIFS(vars map[string]string) []string {
	if !bind.read {
		return nil
	}
	if bind.fixedIFS {
		return bind.ifs
	}
	sets := []string{simpleShellIFS(vars)}
	for _, assign := range bind.outerIFS {
		value := ""
		if assign.Value != nil {
			var known bool
			if value, known = simpleStaticWord(assign.Value, vars); !known {
				continue
			}
		}
		if !slices.Contains(sets, value) {
			sets = append(sets, value)
		}
	}
	return sets
}

// simpleEnclosingIFS returns the IFS assignments that can reach a read loop
// from code the walk meets after the loop: those in the outermost loop that
// can run again around it (the next pass), and in the functions that loop
// calls, directly or through other functions. A function that nothing in the
// loop calls, code after every enclosing loop, and the body of the read loop
// cannot reach the read. A for loop over one static word runs once and is no
// earlier pass.
func simpleEnclosingIFS(order *simpleScriptOrder, loops []syntax.Node, loop *syntax.WhileClause) []*syntax.Assign {
	var outer syntax.Node
	for _, enclosing := range loops {
		if clause, ok := enclosing.(*syntax.ForClause); ok {
			if iteration, ok := clause.Loop.(*syntax.WordIter); ok && len(iteration.Items) == 1 && simpleLiteralWord(iteration.Items[0]) {
				continue
			}
		}
		outer = enclosing
		break
	}
	if outer == nil {
		return nil
	}
	var assigns []*syntax.Assign
	add := func(assign *syntax.Assign) {
		if assign != nil && assign.Name != nil && assign.Name.Value == "IFS" && !assign.Append && !assign.Naked &&
			assign.Array == nil && assign.Index == nil && !slices.Contains(assigns, assign) {
			assigns = append(assigns, assign)
		}
	}
	// collect reads the assignments of root; a function declared inside it
	// counts only where it is called, and its local declarations are its own.
	collect := func(root syntax.Node, inFunction bool) {
		syntax.Walk(root, func(node syntax.Node) bool {
			switch node := node.(type) {
			case *syntax.WhileClause:
				return node != loop
			case *syntax.FuncDecl:
				return false
			case *syntax.CallExpr:
				if len(node.Args) == 0 {
					for _, assign := range node.Assigns {
						add(assign)
					}
				}
			case *syntax.DeclClause:
				if node.Variant != nil && (node.Variant.Value == "local" ||
					inFunction && (node.Variant.Value == "declare" || node.Variant.Value == "typeset")) {
					break
				}
				for _, assign := range node.Args {
					add(assign)
				}
			}
			return true
		})
	}
	collect(outer, false)
	for _, decl := range order.calledFrom(outer, loop) {
		collect(decl.Body, true)
	}
	return assigns
}
