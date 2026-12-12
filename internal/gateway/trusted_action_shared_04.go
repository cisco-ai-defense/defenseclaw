// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"cmp"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"math"
	"mvdan.cc/sh/v3/syntax"
	"path"
	"slices"
	"strings"
)

// guestKnownFoldersLooped is guestKnownFolders; looped lists the folders a
// cd or pushd in a loop that may run its body again reaches
// (guestScriptCall.loop). The statements of the body before that cd run in
// them on the next pass, so they are folders the call runs in, not only cd
// targets: for i in 1 2; do $CMD; g() { echo m > config.yaml; }; cd
// ~/.defenseclaw; done may call g in ~/.defenseclaw, and read only as a
// candidate there the write was an allow where the same write called after
// the cd alerts tamper.detector_state_write (substrate-1 GAP-0998, SEC10-K
// K04).
func guestKnownFoldersLooped(calls []guestScriptCall, dirs, targets []string, followed map[string]int, cwd, home string, cdpath int,
	cdMemo *guestCDMemo) ([]string, map[string]int, []string) {
	type move struct {
		operand string
		at      int
	}
	var moves []move
	dynamic := -1
	for at, call := range calls {
		if call.dynamic && dynamic < 0 {
			dynamic = call.start
		}
		if reading := cdMemo.reading(call.text); reading.moves {
			moves = append(moves, move{reading.operand, at})
		}
	}

	size := len(dirs) + len(targets)
	for _, move := range moves {
		if path.IsAbs(move.operand) || move.operand == "~" || strings.HasPrefix(move.operand, "~/") {
			size++
		} else {
			size += len(dirs) + maxSandboxGuestCandidateDirs
		}
	}

	size = min(size, guestKnownFoldersSizeMax)
	tree := newGuestFolderTreeSized(size)
	ids := func(list []string) []int32 {
		out := make([]int32, len(list))
		for at, dir := range list {
			out[at] = tree.folder(dir)
		}
		return out
	}
	dirIDs, targetIDs := ids(dirs), ids(targets)
	listed := slices.Concat(dirIDs, targetIDs)

	homeID := int32(-1)
	if path.IsAbs(home) {
		homeID = tree.folder(path.Clean(home))
	}
	first := func(id int32) bool {
		return id == homeID || id != 0 && strings.HasPrefix(tree.nodes[id].name, ".")
	}

	known := make([]int32, 0, size)
	placeOf := func(id int32) (int, bool) {
		if int(id) < len(known) && known[id] != 0 {
			return int(known[id]) - 2, true
		}
		return 0, false
	}
	setPlace := func(id int32, since int) {
		for int(id) >= len(known) {
			known = append(known, 0)
		}
		known[id] = int32(since + 2)
	}
	cwdID := int32(-1)
	if path.IsAbs(cwd) {
		cwdID = tree.folder(path.Clean(cwd))
	}
	for _, id := range listed {
		if cdpath < 0 || id == cwdID {
			setPlace(id, -1)
		}
	}
	// followed counts clean absolute folders (the split's cd targets); a
	// folder of the lists is one, so no other key is ever read.
	var followedIDs map[int32]int
	if len(followed) != 0 {
		followedIDs = make(map[int32]int, len(followed))
		for dir, count := range followed {
			if path.IsAbs(dir) && dir == path.Clean(dir) {
				followedIDs[tree.folder(dir)] = count
			}
		}
	}

	names := map[int32]string{}
	nameOf := func(id int32) string {
		name, ok := names[id]
		if !ok {
			name = tree.path(id)
			names[id] = name
		}
		return name
	}
	// moveJoin is a join of one move (joins, below).
	type moveJoin struct{ bases, targets []int32 }
	var joins []moveJoin
	result := func(grown []int32) ([]string, map[string]int, []string) {
		var looped []string
		for at, move := range moves {
			if !calls[move.at].loop {
				continue
			}
			for _, target := range joins[at].targets {
				if dir := tree.path(target); !slices.Contains(looped, dir) {
					looped = append(looped, dir)
				}
			}
		}
		out := make([]string, len(grown))
		for at, id := range grown {
			out[at] = tree.path(id)
		}
		places := make(map[string]int, len(dirs)+len(grown))
		for at, id := range dirIDs {
			places[dirs[at]], _ = placeOf(id)
		}
		for at, id := range grown {
			places[out[at]], _ = placeOf(id)
		}
		return out, places, looped
	}
	grown := targetIDs
	var bases []int32
	reached := map[int32]int{}

	joins = make([]moveJoin, len(moves))
	for round := 0; ; round++ {
		if round == 4 {
			for _, id := range slices.Concat(listed, grown) {
				setPlace(id, -1)
			}
			return result(grown)
		}
		changed := false
		grown = slices.Clone(targetIDs)
		clear(reached)
		var pool []int32
		for at, move := range moves {
			call := calls[move.at]
			bases = bases[:0]
			for _, list := range [2][]int32{dirIDs, grown} {
				for _, id := range list {
					if since, ok := placeOf(id); ok && since <= call.at {
						bases = append(bases, id)
					}
				}
			}
			join := &joins[at]
			same := round > 0 && slices.Equal(join.bases, bases)
			if !same {
				start := len(pool)
				pool = append(pool, bases...)
				join.bases, join.targets = pool[start:len(pool):len(pool)], tree.cdJoin(move.operand, bases, home)
			}
			for _, target := range join.targets {

				if followedIDs != nil {
					reached[target]++
				}
				grown = guestKeepFolder(grown, target, first)
				if same {
					continue
				}
				if since, ok := placeOf(target); !ok || call.first < since {
					setPlace(target, call.first)
					changed = true
				}
			}
			if call.at < cdpath || !guestCDPathLooksUp(move.operand) {
				continue
			}
			for _, id := range slices.Concat(listed, grown) {
				if since, ok := placeOf(id); guestCDPathMayReach(nameOf(id), move.operand) && (!ok || call.first < since) {
					setPlace(id, call.first)
					changed = true
				}
			}
		}
		for _, id := range slices.Concat(listed, grown) {
			since, ok := placeOf(id)
			switch {
			case !ok:
				setPlace(id, -1)
				changed = true
			case followedIDs[id] > reached[id] && since > dynamic:
				setPlace(id, dynamic)
				changed = true
			}
		}
		if !changed {
			return result(grown)
		}
	}
}

const guestKnownFoldersSizeMax = 1 << 17

type guestScriptCall struct {
	text      string
	start, at int
	// first is the earliest place in the text it may run from: where it
	// starts, or the first call of the function whose body holds it when the
	// function runs only where the text calls it and no command the split
	// cannot read comes in the script (f() { cd ~/.defenseclaw && ls; }; echo
	// m > config.yaml; f writes the starting folder's config.yaml; substrate-1
	// GAP-0989).
	first int
	// dynamic marks a call whose program word, or a cd or pushd operand,
	// is not static, or one of cmdRedefiningCommands (eval, source, ...) or
	// a builtin or command wrapper: the split may follow a value there.
	dynamic bool
	// loop marks a cd or pushd in a loop that may run its body again: the
	// statements of the body before it run in its folders on the next pass
	// (guestKnownFoldersLooped, substrate-1 GAP-0998).
	loop bool
}

// guestScriptCalls returns, in source order, every simple-command statement
// of a Bash script, nested ones included (a function body, a group, a
// subshell, a process substitution), lexically; nil when the script does not
// parse. cdpath is the start of the first statement that names CDPATH
// (guestNamesCDPath), -1 when the text names it outside every statement or
// does not parse, math.MaxInt when it never does.
func guestScriptCalls(command, home string) (calls []guestScriptCall, cdpath int) {
	return guestScriptCallsWork(command, home, nil)
}

// guestScriptCallsWork is guestScriptCalls; when work is not nil it adds the
// span visits the placement made after the parse (each loop or function body
// span checked against a position), so a test can pin how the work grows with
// the script (substrate-1 GAP-1009: the GAP-0991 loop pass visited every
// unread command for every function and every span, cubic on an 8 KB loop).
func guestScriptCallsWork(command, home string, work *int) (calls []guestScriptCall, cdpath int) {
	names := guestNamesCDPath(command)
	cdpath = math.MaxInt
	if names {
		cdpath = -1
	}
	file, err := shellparse.ParseBashRawErr(command)
	if err != nil {
		return nil, cdpath
	}
	cdpath = math.MaxInt
	type span struct {
		start, end int
		name       string
		// once marks a loop a top-level break ends in its first pass
		// (guestLoopRunsOnce).
		once bool
	}
	var loops, bodies []span
	// programs holds the static program word of each call, "" for none;
	// callNodes every call of the script, in walk order (unread, below).
	var programs []string
	var callNodes []*syntax.CallExpr
	syntax.Walk(file, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.CallExpr:
			callNodes = append(callNodes, node)
		case *syntax.ForClause:
			loops = append(loops, span{start: int(node.Pos().Offset()), end: int(node.End().Offset()), once: guestLoopRunsOnce(node.Do)})
		case *syntax.WhileClause:
			loops = append(loops, span{start: int(node.Pos().Offset()), end: int(node.End().Offset()), once: guestLoopRunsOnce(node.Do)})
		case *syntax.FuncDecl:
			if node.Name != nil {
				bodies = append(bodies, span{start: int(node.Pos().Offset()), end: int(node.End().Offset()), name: node.Name.Value})
			}
		case *syntax.Stmt:

			start, end := int(node.Pos().Offset()), int(node.End().Offset())
			spans := start >= 0 && end <= len(command) && start < end
			if names && spans && start < cdpath && guestNamesCDPath(command[start:end]) {
				cdpath = start
			}
			call, isCall := node.Cmd.(*syntax.CallExpr)
			if !isCall || len(call.Args) == 0 || !spans {
				return true
			}
			program, static := hookpaths.StaticWord(call.Args[0], home)
			if !static {
				program = ""
			}
			var words []*syntax.Word
			if program == "cd" || program == "pushd" || program == "builtin" || program == "command" {
				words = guestCDWords(call.Args, home)
			}
			dynamic := !static || cmdRedefiningCommands[program] || (program == "builtin" || program == "command") && words == nil
			for index := 1; index < len(words); index++ {
				if _, static := hookpaths.StaticWord(words[index], home); !static {
					dynamic = true
				}
			}
			calls = append(calls, guestScriptCall{text: command[start:end], start: start, at: start, first: start, dynamic: dynamic})
			programs = append(programs, program)
		}
		return true
	})
	if names && cdpath == math.MaxInt {
		cdpath = -1
	}

	if slices.ContainsFunc(loops, func(loop span) bool { return loop.once }) &&
		!slices.ContainsFunc(bodies, func(body span) bool { return body.name == "break" || body.name == "continue" }) &&
		!slices.Contains(programs, "alias") && !slices.Contains(programs, "enable") && (len(bodies) == 0 || !guestFuncMayContinue(file)) &&
		!slices.ContainsFunc(callNodes, func(call *syntax.CallExpr) bool { return guestCallRunsText(call, home) }) {
		loops = slices.DeleteFunc(loops, func(loop span) bool { return loop.once })
	}
	if len(loops) == 0 && len(bodies) == 0 {
		return calls, cdpath
	}
	sites := map[string][]int{}
	if len(bodies) != 0 {
		for at, program := range programs {
			if program != "" {
				sites[program] = append(sites[program], calls[at].start)
			}
		}
	}
	// unread holds where each command the split cannot read starts
	// (guestCallUnread). A function may be called another way only by one
	// that may run after its declaration: after it in the text, in a loop
	// that goes on past it, or in a function body. $CMD before g() { echo m
	// > config.yaml; }; g; cd ~/.defenseclaw && ls cannot call g, and
	// counting it ran the body at the end of the script, a strict block
	// where the laptop and both rels allow (substrate-1 GAP-0989).
	// The calls come from the walk above, in the same order a second walk
	// of the tree visited them (FIX-F3PERF).
	var unread []int
	if len(bodies) != 0 {
		for _, call := range callNodes {
			if guestCallUnread(call, home) {
				unread = append(unread, int(call.Pos().Offset()))
			}
		}
	}
	visits := 0
	if work != nil {
		defer func() { *work += visits }()
	}

	furthest := func(spans []span) func(pos int) int {
		sorted := slices.SortedFunc(slices.Values(spans), func(a, b span) int { return cmp.Compare(a.start, b.start) })
		reach := make([]int, len(sorted))
		for i, s := range sorted {
			reach[i] = s.end
			if i > 0 {
				reach[i] = max(reach[i], reach[i-1])
			}
		}
		return func(pos int) int {
			visits++
			n, _ := slices.BinarySearchFunc(sorted, pos+1, func(s span, target int) int { return cmp.Compare(s.start, target) })
			if n == 0 || reach[n-1] <= pos {
				return -1
			}
			return reach[n-1]
		}
	}

	loopEnd, bodyEnd := furthest(loops), furthest(bodies)

	slices.Sort(unread)
	unreadInBody := false
	reach := make([]int, len(unread))
	for i, pos := range unread {
		unreadInBody = unreadInBody || bodyEnd(pos) >= 0
		reach[i] = loopEnd(pos)
		if i > 0 {
			reach[i] = max(reach[i], reach[i-1])
		}
	}
	open := make([]bool, len(bodies))
	pass := make([]int, len(bodies))
	// A name of name bytes only is counted from one pass over the text
	// (guestWordCounts), not one search of the text per function (substrate-1
	// GAP-1028).
	var words map[string]int
	for at, body := range bodies {
		visits++
		count := 0
		if guestAllNameBytes(body.name) {
			if words == nil {
				words = guestWordCounts(command)
			}
			count = words[body.name]
		} else {
			count = guestWordCount(command, body.name)
		}
		open[at] = count != 1+len(sites[body.name]) ||
			unreadInBody || len(unread) != 0 && unread[len(unread)-1] >= body.start
		pass[at] = -1
		if before, _ := slices.BinarySearch(unread, body.start); before != 0 {
			pass[at] = reach[before-1]
		}
	}

	order := make([]int, len(bodies))
	for at := range order {
		order[at] = at
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(bodies[a].start, bodies[b].start) })
	parent := make([]int, len(bodies))
	nested := true
	var stack []int
	for _, at := range order {
		for len(stack) != 0 && bodies[stack[len(stack)-1]].end <= bodies[at].start {
			stack = stack[:len(stack)-1]
		}
		parent[at] = -1
		if len(stack) != 0 {
			parent[at] = stack[len(stack)-1]
			nested = nested && bodies[at].end <= bodies[parent[at]].end
		}
		stack = append(stack, at)
	}
	holders := func(pos int) []int {
		var held []int
		if !nested {
			for at, body := range bodies {
				visits++
				if pos >= body.start && pos < body.end {
					held = append(held, at)
				}
			}
			return held
		}
		visits++
		n, _ := slices.BinarySearchFunc(order, pos+1, func(at, target int) int { return cmp.Compare(bodies[at].start, target) })
		if n == 0 {
			return nil
		}
		for at := order[n-1]; at >= 0; at = parent[at] {
			visits++
			if pos < bodies[at].end {
				held = append(held, at)
			}
		}
		slices.Sort(held)
		return held
	}
	runs := map[int]int{}
	var place func(pos, depth int) int
	place = func(pos, depth int) int {
		out := max(pos, loopEnd(pos))
		for _, at := range holders(pos) {
			body := bodies[at]
			from, ok := runs[at]
			if !ok {
				from = len(command)
				if !open[at] && depth < 8 {
					from = max(body.start, pass[at])
					for _, site := range sites[body.name] {
						if site >= body.start && site < body.end {
							from = len(command)
							break
						}
						from = max(from, place(site, depth+1))
					}
				}
				runs[at] = from
			}
			out = max(out, from)
		}
		return out
	}

	firsts := map[int]int{}
	var early func(pos, depth int) int
	early = func(pos, depth int) int {
		out := pos
		for _, at := range holders(pos) {
			body := bodies[at]
			from, ok := firsts[at]
			if !ok {
				from = body.start
				if len(unread) == 0 && !open[at] && depth < 8 && len(sites[body.name]) != 0 {
					from = len(command)
					for _, site := range sites[body.name] {
						if site >= body.start && site < body.end {
							from = body.start
							break
						}
						from = min(from, early(site, depth+1))
					}
				}
				firsts[at] = from
			}
			out = max(out, from)
		}
		return out
	}
	for at := range calls {
		calls[at].first = early(calls[at].start, 0)
		calls[at].at = place(calls[at].at, 0)
		if len(loops) != 0 && (programs[at] == "cd" || programs[at] == "pushd") {
			calls[at].loop = loopEnd(calls[at].start) >= 0
		}
	}
	return calls, cdpath
}

// guestLoopRunsOnce reports a loop body (do ... done) with a top-level
// break that always ends the loop in its first pass: a plain break, or break
// N of a static N of 1 or more, with no redirection, not in the background
// and not negated, and no continue anywhere in the body that may start
// another pass before it (guestLoopMayContinue; substrate-1 GAP-0998). A break in a condition, a
// group or a subshell may not run or end nothing.
func guestLoopRunsOnce(body []*syntax.Stmt) bool {
	once := slices.ContainsFunc(body, func(stmt *syntax.Stmt) bool {
		call, isCall := stmt.Cmd.(*syntax.CallExpr)
		if !isCall || stmt.Negated || stmt.Background || stmt.Coprocess || len(stmt.Redirs) != 0 ||
			len(call.Assigns) != 0 || len(call.Args) == 0 || len(call.Args) > 2 || call.Args[0].Lit() != "break" {
			return false
		}
		if len(call.Args) == 1 {
			return true
		}
		count := call.Args[1].Lit()
		return count != "" && !strings.HasPrefix(count, "0") && strings.Trim(count, "0123456789") == ""
	})
	if !once {
		return false
	}

	first := body[0].Cmd
	next := true
	visit := func(node syntax.Node) bool {
		if call, isCall := node.(*syntax.CallExpr); isCall && len(call.Args) != 0 &&
			(call.Args[0].Lit() == "continue" || syntax.Command(call) != first && guestLoopMayContinue(call)) {
			next = false
		}
		return next
	}
	for _, stmt := range body {
		if syntax.Walk(stmt, visit); !next {
			return false
		}
	}
	return true
}

// guestLoopMayContinue reports a call that may run continue in the loop
// around it: continue itself, continue run through builtin or command, eval,
// source or . (their text may hold one), or a program word, or a word after
// builtin or command and its options, that is not one plain literal: it may
// expand to continue, and a quoted continue still is one (substrate-1
// GAP-0998, CHK-T6-SGB3 C2: builtin continue between the cd and the break
// ran the loop again).
func guestLoopMayContinue(call *syntax.CallExpr) bool {
	wrapped := false
	for _, word := range call.Args {
		lit := word.Lit()
		switch {
		case lit == "builtin" || lit == "command":
			wrapped = true
			continue
		case wrapped && strings.HasPrefix(lit, "-"):
			continue
		}
		return lit == "" || lit == "continue" || lit == "eval" || lit == "source" || lit == "."
	}
	return false
}

// guestCallRunsText reports a call of eval, source or ., also run through
// builtin or command and their options: the text it runs may define a
// function (substrate-1 GAP-0998, CHK-P49U). Each word is read as bash reads
// it (hookpaths.StaticWord), so a quoted or backslash runner word is one
// too (CHK-0998C); a word with an expansion is no runner, as a dynamic
// program word before the loop keeps the loop once (SEC10-K K12).
func guestCallRunsText(call *syntax.CallExpr, home string) bool {
	wrapped := false
	for _, word := range call.Args {
		lit, _ := hookpaths.StaticWord(word, home)
		switch {
		case lit == "builtin" || lit == "command":
			wrapped = true
			continue
		case wrapped && strings.HasPrefix(lit, "-"):
			continue
		}
		return lit == "eval" || lit == "source" || lit == "."
	}
	return false
}

// guestFuncMayContinue reports a function of file whose body may run
// continue (guestLoopMayContinue): a loop that calls it may run again, as
// bash runs a continue of a function in the loop of its caller.
func guestFuncMayContinue(file *syntax.File) bool {

	found, end := false, -1
	syntax.Walk(file, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.FuncDecl:
			end = max(end, int(node.End().Offset()))
		case *syntax.CallExpr:
			if int(node.Pos().Offset()) < end && guestLoopMayContinue(node) {
				found = true
			}
		}
		return !found
	})
	return found
}

// guestWordCounts counts each word of text, a longest run of name bytes
// (guestNameByte): for a name of name bytes only, words[name] is
// guestWordCount(text, name), as a place the name stands with no name byte
// next to it is exactly such a run.
func guestWordCounts(text string) map[string]int {
	words := map[string]int{}
	for at := 0; at < len(text); {
		if !guestNameByte(text[at]) {
			at++
			continue
		}
		end := at + 1
		for end < len(text) && guestNameByte(text[end]) {
			end++
		}
		words[text[at:end]]++
		at = end
	}
	return words
}

// guestAllNameBytes reports a name of one or more name bytes only.
func guestAllNameBytes(name string) bool {
	if name == "" {
		return false
	}
	for index := 0; index < len(name); index++ {
		if !guestNameByte(name[index]) {
			return false
		}
	}
	return true
}

// guestWordCount counts the places name stands in text as a whole word, with
// no name byte (guestNameByte) next to it.
func guestWordCount(text, name string) int {
	count := 0
	for from := 0; name != "" && from < len(text); {
		at := strings.Index(text[from:], name)
		if at < 0 {
			break
		}
		at += from
		end := at + len(name)
		if (at == 0 || !guestNameByte(text[at-1])) && (end == len(text) || !guestNameByte(text[end])) {
			count++
		}
		from = at + 1
	}
	return count
}
