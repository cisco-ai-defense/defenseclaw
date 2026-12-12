// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// is reports folder id's string is dir.
func (tree *guestFolderTree) is(id int32, dir string) bool {
	if id == 0 {
		return dir == "/"
	}
	for ; id != 0; id = tree.nodes[id].parent {
		rest, ok := strings.CutSuffix(dir, tree.nodes[id].name)
		if !ok {
			return false
		}
		if dir, ok = strings.CutSuffix(rest, "/"); !ok {
			return false
		}
	}
	return dir == ""
}

// lookup is the id of folder dir, false when the tree has no such folder.
func (tree *guestFolderTree) lookup(dir string) (int32, bool) {
	hash := guestFolderHashOffset
	for at := 0; at < len(dir); at++ {
		hash = (hash ^ uint64(dir[at])) * guestFolderHashPrime
	}
	if id, ok := tree.byHash[hash]; ok && tree.is(id, dir) {
		return id, true
	}
	for _, id := range tree.more[hash] {
		if tree.is(id, dir) {
			return id, true
		}
	}
	return 0, false
}

// cdTargets is, as ids, the folders a cd or pushd command text moves to from
// each of bases: a static operand joined to each base, an absolute or ~
// operand as it is, the home for a bare cd (guestCDJoin). A dynamic operand,
// cd - and popd add none (they return to a folder already a candidate, or to
// one no static word names). A plain name (cd d5) is the child of each base
// in the tree, the base's string, a slash and the name; any other operand is
// joined to the bases' strings, and every target is clean and absolute.
func (tree *guestFolderTree) cdTargets(text string, bases []int32, home string) []int32 {
	operand, ok := guestCDOperand(text, home)
	if !ok {
		return nil
	}
	return tree.cdJoin(operand, bases, home)
}

// cdJoin is guestCDJoin(operand, bases, home) as ids, for bases that are
// folders of the tree: a plain name is the child of each base, any other
// operand is joined to the bases' strings (cdTargets).
func (tree *guestFolderTree) cdJoin(operand string, bases []int32, home string) []int32 {
	if guestCDPlainOperand(operand) {
		if len(bases) == 0 {
			return nil
		}
		targets := make([]int32, len(bases))
		for at, base := range bases {
			targets[at] = tree.child(base, operand, false)
		}
		return targets
	}
	var names []string
	if guestCDJoinReadsBases(operand, home) {
		names = make([]string, len(bases))
		for at, base := range bases {
			names[at] = tree.path(base)
		}
	}
	joined := guestCDJoin(operand, names, home)
	if len(joined) == 0 {
		return nil
	}
	targets := make([]int32, len(joined))
	for at, dir := range joined {
		targets[at] = tree.folder(dir)
	}
	return targets
}

// done drops what only the walk that makes folders reads.
func (tree *guestFolderTree) done() {
	tree.hashes = nil
}

// guestOwnShellWalk is guestOwnShellFolders with, for each simple command
// text, whether the walk placed it at every place it comes: true when each
// is a statement of the call shell, read where the walk knew the folders the
// shell may stand in (at top level, or on the path an && or a cd X || exit
// runs, or in a { ... } group stepped the same way); false when one sits
// inside another command (a subshell, an if, a loop, a function body, a
// pipeline, an || list, a group with a redirection) or comes after a
// directory change the walk cannot follow. A text missing from it was not
// read by the walk. The sandbox hook-config guard reads a candidate folder
// of a placed text only where the walk says the shell may stand in it, and
// keeps every candidate folder of a text the walk did not place
// (agent_hook_config_guard.go, substrate-1 GAP-0888, B43).
func guestOwnShellWalk(command, cwd, home string) (*guestShellReadings, map[string]bool) {
	if len(command) > agentHookConfigMaxPlacedBytes {
		return guestOwnShellWalkText(command, cwd, home)
	}
	guestWalks.Lock()
	for _, walk := range guestWalks.last {
		if walk.command == command && walk.cwd == cwd && walk.home == home {
			guestWalks.Unlock()
			return walk.readings, walk.placed
		}
	}
	guestWalks.Unlock()
	readings, placed := guestOwnShellWalkText(command, cwd, home)
	guestWalks.Lock()
	guestWalks.last[guestWalks.next] = guestWalk{command: command, cwd: cwd, home: home, readings: readings, placed: placed}
	guestWalks.next = (guestWalks.next + 1) % len(guestWalks.last)
	guestWalks.Unlock()
	return readings, placed
}

var guestOwnShellWork atomic.Pointer[func(probes, unreadBytes int)]

var guestWalks struct {
	sync.Mutex
	last [4]guestWalk
	next int
}

type guestWalk struct {
	command, cwd, home string
	readings           *guestShellReadings
	placed             map[string]bool
}

// guestOwnShellWalkText walks the script (guestOwnShellWalk).
func guestOwnShellWalkText(command, cwd, home string) (*guestShellReadings, map[string]bool) {
	file, err := shellparse.ParseBashRawErr(command)
	if err != nil || !path.IsAbs(cwd) {
		return nil, nil
	}
	cdpath := strings.Contains(command, "CDPATH")

	moving := map[string]bool{}
	syntax.Walk(file, func(node syntax.Node) bool {
		if decl, ok := node.(*syntax.FuncDecl); ok && decl.Name != nil && guestNodeChangesDirectory(decl.Body, home, nil) {
			moving[decl.Name.Value] = true
		}
		return true
	})
	text := func(node syntax.Node) string {
		start, end := int(node.Pos().Offset()), int(node.End().Offset())
		if start < 0 || end > len(command) || start >= end {
			return ""
		}
		return command[start:end]
	}

	folders := newGuestFolderTree()
	homeID := int32(-1)
	if clean := path.Clean(home); path.IsAbs(clean) {
		homeID = folders.folder(clean)
	}
	dirFirst := func(id int32) bool {
		return id == homeID || id != 0 && strings.HasPrefix(folders.nodes[id].name, ".")
	}
	// seen is join's, a mark per folder that each join moves on: a fresh map
	// for each statement was most of the walk's allocations on a long call
	// (rel-1-0-10:GAP-2226).
	var seen []uint32
	mark := uint32(0)
	join := func(sets ...[]int32) []int32 {
		if count := guestOwnShellWork.Load(); count != nil {
			probes := 0
			for _, set := range sets {
				probes += len(set)
			}
			(*count)(probes, 0)
		}
		var out []int32
		if mark++; mark == 0 {
			clear(seen)
			mark = 1
		}
		if size := len(folders.nodes); size > len(seen) {
			seen = slices.Grow(seen, size-len(seen))[:size]
		}
		for _, set := range sets {
			for _, id := range set {
				if seen[id] != mark {
					seen[id] = mark
					out = append(out, id)
				}
			}
		}
		if len(out) > maxSandboxGuestOwnShellFolders {

			kept := make([]int32, 0, maxSandboxGuestOwnShellFolders)
			for _, first := range [2]bool{true, false} {
				for _, id := range out {
					if len(kept) == maxSandboxGuestOwnShellFolders {
						break
					}
					if dirFirst(id) == first {
						kept = append(kept, id)
					}
				}
			}
			out = kept
		}
		return out
	}
	unread := false
	var readings *guestShellReadings
	placed := map[string]bool{}

	read := func(node syntax.Node, in []int32) {
		syntax.Walk(node, func(inner syntax.Node) bool {
			stmt, ok := inner.(*syntax.Stmt)
			if !ok {
				return true
			}
			if call, isCall := stmt.Cmd.(*syntax.CallExpr); !isCall || len(call.Args) == 0 {
				return true
			}
			span := text(stmt)
			if span == "" {
				return true
			}
			if inner != node || len(in) == 0 {
				placed[span] = false
			} else if _, seen := placed[span]; !seen {
				placed[span] = true
			}
			if unread && len(in) != 0 {
				if readings == nil {
					readings = &guestShellReadings{texts: map[string][]int{}, folders: folders}
				}
				readings.add(span, in)
			}
			return true
		})
	}
	// step runs one statement from the folders in: the folders the shell
	// stands in where it succeeded and where it failed.
	var step func(*syntax.Stmt, []int32) (succeeded, failed []int32)
	step = func(stmt *syntax.Stmt, in []int32) (succeeded, failed []int32) {
		if pair, ok := stmt.Cmd.(*syntax.BinaryCmd); ok && !stmt.Background && len(stmt.Redirs) == 0 {
			switch {
			case pair.Op == syntax.AndStmt:
				leftOK, leftFailed := step(pair.X, in)
				rightOK, rightFailed := step(pair.Y, leftOK)
				return rightOK, join(leftFailed, rightFailed)
			case pair.Op == syntax.OrStmt && guestStmtLeaves(pair.Y, home):
				leftOK, _ := step(pair.X, in)
				return leftOK, nil
			}
		}
		if group, ok := stmt.Cmd.(*syntax.Block); ok && !stmt.Background && !stmt.Negated && len(stmt.Redirs) == 0 && len(group.Stmts) != 0 {

			current := in
			for at, inner := range group.Stmts {
				succeeded, failed = step(inner, current)
				if at < len(group.Stmts)-1 {
					current = join(succeeded, failed)
				}
			}
			return succeeded, failed
		}
		read(stmt, in)
		defer func() {
			if count := guestOwnShellWork.Load(); count != nil && !unread {
				(*count)(0, int(stmt.End().Offset()-stmt.Pos().Offset()))
			}
			unread = unread || guestNodeRunsUnreadCommand(stmt, home)
		}()
		if stmt.Background {
			return in, in
		}
		switch cmd := stmt.Cmd.(type) {
		case *syntax.CallExpr:
			if len(cmd.Args) == 0 {
				return in, in
			}
			program, static := hookpaths.StaticWord(cmd.Args[0], home)
			switch {
			case !static:
			case moving[program] || program == "popd":
				return nil, nil
			case program == "cd" || program == "pushd":
				if cdpath || len(cmd.Assigns) != 0 {
					return nil, nil
				}
				moved := folders.cdTargets(text(stmt), in, home)
				if len(moved) == 0 {
					return nil, nil
				}
				return join(moved), in
			}
			return in, in
		case *syntax.Subshell, *syntax.FuncDecl:
			return in, in
		}
		if guestNodeChangesDirectory(stmt.Cmd, home, moving) {
			return nil, nil
		}
		return in, in
	}
	current := []int32{folders.folder(path.Clean(cwd))}
	for _, stmt := range file.Stmts {
		succeeded, failed := step(stmt, current)
		current = join(succeeded, failed)
	}
	folders.done()
	return readings, placed
}

// guestStmtLeaves reports, lexically, a statement that is a plain exit or
// return: the shell does not go on past it.
func guestStmtLeaves(stmt *syntax.Stmt, home string) bool {
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || stmt.Background || stmt.Negated || len(call.Args) == 0 {
		return false
	}
	program, static := hookpaths.StaticWord(call.Args[0], home)
	return static && (program == "exit" || program == "return")
}

// guestNodeChangesDirectory reports, lexically, a cd, pushd or popd, or a
// call of one of moving (functions that change the folder), anywhere in node
// outside a ( ... ) subshell.
func guestNodeChangesDirectory(node syntax.Node, home string, moving map[string]bool) bool {
	found := false
	syntax.Walk(node, func(inner syntax.Node) bool {
		if found {
			return false
		}
		switch inner := inner.(type) {
		case *syntax.Subshell:
			return false
		case *syntax.CallExpr:
			if len(inner.Args) != 0 {
				program, static := hookpaths.StaticWord(inner.Args[0], home)
				found = static && (program == "cd" || program == "pushd" || program == "popd" || moving[program])
			}
		}
		return !found
	})
	return found
}

// guestCall parses a command text that is one simple command.
func guestCall(text string) (*syntax.CallExpr, bool) {
	parser := guestParsers.Get().(*syntax.Parser)
	file, err := parser.Parse(strings.NewReader(text), "")

	guestParsers.Put(parser)
	if err != nil || len(file.Stmts) != 1 {
		return nil, false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	return call, ok && len(call.Args) != 0
}

var guestParsers = sync.Pool{New: func() any { return syntax.NewParser(syntax.Variant(syntax.LangBash)) }}

// guestCDOperand returns, lexically, the static operand of a cd or pushd
// command text ("" for a bare cd), behind builtin or command too
// (guestCDWords); false for any other text, a dynamic operand and cd -.
func guestCDOperand(text, home string) (string, bool) {
	call, ok := guestCall(text)
	if !ok {
		return "", false
	}
	return guestCallCDOperand(call, home)
}

// guestCallCDOperand is guestCDOperand of a parsed call.
func guestCallCDOperand(call *syntax.CallExpr, home string) (string, bool) {
	words := guestCDWords(call.Args, home)
	if words == nil {
		return "", false
	}
	operand := ""
	for _, word := range words[1:] {
		value, static := hookpaths.StaticWord(word, home)
		if !static {
			return "", false
		}
		if value == "--" || operand == "" && strings.HasPrefix(value, "-") && value != "-" {
			continue
		}
		operand = value
		break
	}
	return operand, operand != "-"
}

type guestCDReading struct {
	changes, moves bool
	operand        string
}

// guestOtherProgramText reports, without a parse, a command text whose cd
// reading (guestCDReading) is the zero one: it starts with a word of plain
// name bytes (letters, digits, _ . / -) ended by a blank, a ; & or | or the
// end of the text, and that word is none of cd, pushd, popd, builtin or
// command. Such a word is static as it is (hookpaths.StaticWord) and is no
// assignment, so the text parses as a call of that program, as no simple
// call at all (a keyword, a pipeline) or not at all, and none of these
// changes or moves the folder. A guest call of thousands of commands parsed
// each command text again only to learn that, some 2 MB a hook on an 8 KB
// call (substrate-1 GAP-1028).
func guestOtherProgramText(text string) bool {
	end := 0
	for end < len(text) && guestPlainProgramByte(text[end]) {
		end++
	}
	if end == 0 {
		return false
	}
	if end < len(text) {
		switch text[end] {
		case ' ', '\t', '\n', ';', '&', '|':
		default:
			return false
		}
	}
	switch text[:end] {
	case "cd", "pushd", "popd", "builtin", "command":
		return false
	}
	return true
}

// guestPlainProgramByte reports a byte of a plain program word
// (guestOtherProgramText).
func guestPlainProgramByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '/' || c == '-'
}

type guestCDMemo struct {
	home  string
	texts map[string]guestCDReading
}

func newGuestCDMemo(home string) *guestCDMemo {
	return &guestCDMemo{home: home, texts: map[string]guestCDReading{}}
}

func (memo *guestCDMemo) reading(text string) guestCDReading {
	if guestOtherProgramText(text) {
		return guestCDReading{}
	}
	if reading, ok := memo.texts[text]; ok {
		return reading
	}
	var reading guestCDReading
	if call, ok := guestCall(text); ok {
		program, static := hookpaths.StaticWord(call.Args[0], memo.home)
		reading.changes = static && (program == "cd" || program == "pushd" || program == "popd")
		reading.operand, reading.moves = guestCallCDOperand(call, memo.home)
	}
	memo.texts[text] = reading
	return reading
}

// guestCDWords returns the words of a cd or pushd call from its program word
// on, past a builtin or command wrapper with no option: builtin cd
// ~/.defenseclaw moves the shell as cd does, and read as a command that may
// go anywhere it made every earlier write a strict block in ~/.defenseclaw
// where the laptop and both rels allow (substrate-1 GAP-0989). nil for any
// other call (a wrapper option, command -v cd).
func guestCDWords(args []*syntax.Word, home string) []*syntax.Word {
	program, static := hookpaths.StaticWord(args[0], home)
	if static && (program == "builtin" || program == "command") && len(args) > 1 {
		args = args[1:]
		program, static = hookpaths.StaticWord(args[0], home)
	}
	if !static || program != "cd" && program != "pushd" {
		return nil
	}
	return args
}

// guestCDPathLooksUp reports a cd or pushd operand Bash may look up in
// CDPATH: a relative one that does not start with . or .. (as
// hookpaths.pushdBypassesCDPath).
func guestCDPathLooksUp(operand string) bool {
	return operand != "" && operand != "~" && !strings.HasPrefix(operand, "~/") && !path.IsAbs(operand) &&
		operand != "." && operand != ".." && !strings.HasPrefix(operand, "./") && !strings.HasPrefix(operand, "../")
}

// guestCDPathMayReach reports a folder a cd to operand may reach through a
// CDPATH entry the text does not name: one that ends in the operand, or any
// folder for an operand that climbs out of its entry (a/.., ../x).
func guestCDPathMayReach(dir, operand string) bool {
	operand = path.Clean(operand)
	if operand == "." || operand == ".." || strings.HasPrefix(operand, "../") {
		return true
	}
	return strings.HasSuffix(dir, "/"+operand)
}

// guestNamesCDPath reports, lexically, a text that spells CDPATH once its
// quotes and backslashes are removed (export CD""PATH=$HOME). It allocates
// nothing.
func guestNamesCDPath(text string) bool {
	const name = "CDPATH"
	matched := 0
	for index := 0; index < len(text); index++ {
		switch text[index] {
		case '"', '\'', '\\':
		case name[matched]:
			matched++
			if matched == len(name) {
				return true
			}
		case name[0]:
			matched = 1
		default:
			matched = 0
		}
	}
	return false
}

// guestCDJoin returns the directories a cd to operand (guestCDOperand) moves
// to from each of bases: an absolute or ~ operand as it is, the home for a
// bare cd, a relative one joined to each base.
func guestCDJoin(operand string, bases []string, home string) []string {
	switch {
	case operand == "" || operand == "~":
		if path.IsAbs(home) {
			return []string{path.Clean(home)}
		}
		return nil
	case strings.HasPrefix(operand, "~/") && path.IsAbs(home):
		return []string{path.Join(home, operand[2:])}
	case path.IsAbs(operand):
		return []string{path.Clean(operand)}
	}
	var targets []string
	for _, base := range bases {
		if path.IsAbs(base) {
			targets = append(targets, path.Join(base, operand))
		}
	}
	return targets
}

// guestCDPlainOperand reports a cd operand that is a plain name: not empty,
// ~, . or .., and with no slash. guestCDJoin joins it to each absolute base.
func guestCDPlainOperand(operand string) bool {
	return operand != "" && operand != "~" && operand != "." && operand != ".." && !strings.ContainsRune(operand, '/')
}

// guestCDJoinReadsBases reports an operand guestCDJoin joins to the bases:
// one it does not take as it is (an absolute one, or ~ with an absolute
// home) or answer with the home (a bare cd, ~).
func guestCDJoinReadsBases(operand, home string) bool {
	return operand != "" && operand != "~" && (!strings.HasPrefix(operand, "~/") || !path.IsAbs(home)) && !path.IsAbs(operand)
}
