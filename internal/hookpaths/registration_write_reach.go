// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// registrationWriteReachedAs is RegistrationWriteReached in one reading of
// the command: it runs the shared concrete shell mutation reader against a caller-supplied registration set and returns the members of that
// set the command provably writes, in the order given. It uses the same
// value, directory and link resolution as the protected state decision,
// including ordered shell assignments and cd-relative operands. The command
// is parsed and every member is stat-ed once; the set is then narrowed by
// halves, so a command that reaches k members costs about k*log(n) reads of
// the command rather than one per member. A write proof concerns one member,
// so a half reaches exactly when one of its members does.
func registrationWriteReachedAs(command, cwd, home string, names []string, spellings *RegistrationSpellings) []string {
	file, protected, origin, _, ok := registrationReachSet(command, cwd, home, names, spellings)
	if !ok {
		return nil
	}
	writes := &registrationWrites{command: command, cwd: cwd, home: home}
	var reached []string
	var narrow func(lo, hi int)
	narrow = func(lo, hi int) {
		if lo >= hi || !registrationWriteReach(file, command, cwd, home, protected[lo:hi], protected, writes) {
			return
		}
		if hi-lo == 1 {
			reached = append(reached, origin[lo])
			return
		}
		mid := lo + (hi-lo)/2
		narrow(lo, mid)
		narrow(mid, hi)
	}
	narrow(0, len(protected))
	// A write-capable command that holds a flow construct and names a
	// registered file is a reach, whatever the exact reading made of it.
	flow := registrationFlowMembers(file, command, cwd, home, protected)
	if !slices.Contains(flow, true) {
		return reached
	}
	var merged []string
	for index, name := range origin {
		if flow[index] || slices.Contains(reached, name) {
			merged = append(merged, name)
		}
	}
	return merged
}

// registrationWrites holds, for one reading of a command, the resolved write
// targets registrationWriteReach reads in the whole command and in each of
// its placed statements (TopLevelStatements). They do not depend on the
// registration set, so the narrowing by halves reads, parses and resolves
// them once for the command, not once for every half it tries: a dynamic
// copy-mode call of 1,500 statements after a cd parsed every statement
// again for each half (rel-1-0-10:GAP-2271). The statements are read in
// order and only as far as a half needs them.
type registrationWrites struct {
	command, cwd, home string
	whole              []string
	wholeRead          bool
	statements         []PlacedStatement
	listed             bool
	each               [][]string
}

// targets are the write operands one reading of body in dir names, resolved
// as protectedReachPath resolves them (resolveWriteTarget); an operand that
// does not resolve is left out, as protectedReachPath answers it false.
func (w *registrationWrites) targets(body, dir string, user KnownUser) []string {
	writes := LiteralWriteOperands(body, dir, w.home)
	writes = append(writes, InPlaceEditOperands(body, dir, w.home, user)...)
	if strings.Contains(body, ">") {
		redirects, _, _ := ShellWriteOperands(body, dir, w.home)
		writes = append(writes, redirects...)
		bounded, _ := BoundedShellWriteOperands(body, dir, w.home)
		writes = append(writes, bounded...)
	}
	var memo *TargetMemo
	resolved := make([]string, 0, len(writes))
	for _, path := range writes {
		if target, ok := memo.resolveWriteTarget(OperandPath(path, dir)); ok {
			resolved = append(resolved, target)
		}
	}
	return resolved
}

// wholeTargets are the targets of the whole command in cwd.
func (w *registrationWrites) wholeTargets() []string {
	if !w.wholeRead {
		w.whole = w.targets(w.command, w.cwd, KnownUser{Name: ActionKnownUser(w.command, w.home)})
		w.wholeRead = true
	}
	return w.whole
}

// statementTargets are the targets of placed statement i, and false past the
// last one or when the command changes no directory or its statements
// cannot be placed.
func (w *registrationWrites) statementTargets(i int) ([]string, bool) {
	if !w.listed {
		w.listed = true
		if ChangesDirectory(w.command) {
			if statements, ok := TopLevelStatements(w.command, w.cwd, w.home); ok {
				w.statements = statements
			}
		}
	}
	if i >= len(w.statements) {
		return nil, false
	}
	for len(w.each) <= i {
		statement := w.statements[len(w.each)]
		w.each = append(w.each, w.targets(statement.Command, statement.Dir, statement.User))
	}
	return w.each[i], true
}

// registrationTargetsReach reports a resolved target that is a member of
// protected (protectedReachResolved).
func registrationTargetsReach(targets []string, protected protectedFiles) bool {
	return slices.ContainsFunc(targets, func(target string) bool { return protectedReachResolved(target, protected, "") })
}

// registrationReachSet parses the command and stats every absolute member of
// names once: protected and origin are those members in order, at their
// indexes in names. ok is false when no reading can reach a member.
func registrationReachSet(command, cwd, home string, names []string, spellings *RegistrationSpellings) (file *syntax.File, protected protectedFiles, origin []string, at []int, ok bool) {
	if command == "" || !filepath.IsAbs(cwd) || len(names) == 0 {
		return nil, nil, nil, nil, false
	}
	if !RegistrationWriteCandidate(command) {
		return nil, nil, nil, nil, false
	}
	file, ok = parseShell(command)
	if !ok {
		return nil, nil, nil, nil, false
	}
	protected = make(protectedFiles, 0, len(names))
	origin = make([]string, 0, len(names))
	at = make([]int, 0, len(names))
	call := memoHookCall() // once for the names (rel-1-0-10:GAP-1293)
	if spellings == nil {
		spellings = NewRegistrationSpellings()
	}
	finds := newFindReads(spellings) // once for every half the narrowing reads
	for index, name := range names {
		if !filepath.IsAbs(name) {
			continue
		}
		entry := protectedFile{path: filepath.Clean(name), call: call, finds: finds}
		if info, err := call.stat(entry.path); err == nil {
			entry.info = info
		} else if !os.IsNotExist(err) {
			entry.unknown = true
		}
		if physical := spellings.physical(entry.path); physical != "" && physical != entry.path {
			entry.physical = physical
		}
		protected = append(protected, entry)
		origin = append(origin, name)
		at = append(at, index)
	}
	return file, protected, origin, at, true
}

// registrationFirstWriteReachedAs is the index in names of the first member
// registrationWriteReachedAs returns, or len(names) when it returns none or
// none before limit. It reads the same halves in the same order and stops at
// the first member a half narrows to: that is the first one the full
// narrowing appends, which appends in the order of names. A half that starts
// at limit or past the first flow member cannot hold an earlier member and
// is not read (rel-1-0-10:GAP-2271).
func registrationFirstWriteReachedAs(command, cwd, home string, names []string, limit int) int {
	file, protected, _, at, ok := registrationReachSet(command, cwd, home, names, nil)
	if !ok {
		return len(names)
	}
	first := len(names)
	for index, member := range registrationFlowMembers(file, command, cwd, home, protected) {
		if member {
			first = at[index]
			break
		}
	}
	limit = min(limit, first)
	writes := &registrationWrites{command: command, cwd: cwd, home: home}
	found := false
	var narrow func(lo, hi int)
	narrow = func(lo, hi int) {
		if found || lo >= hi || at[lo] >= limit || !registrationWriteReach(file, command, cwd, home, protected[lo:hi], protected, writes) {
			return
		}
		if hi-lo == 1 {
			found = true
			first = at[lo]
			return
		}
		mid := lo + (hi-lo)/2
		narrow(lo, mid)
		narrow(mid, hi)
	}
	narrow(0, len(protected))
	return first
}

// registrationWriteReach reports whether the command writes a member of
// protected, one part of the registration set all the narrowing reads.
// writes holds the command's set-free write targets across the narrowing.
func registrationWriteReach(file *syntax.File, command, cwd, home string, protected, all protectedFiles, writes *registrationWrites) bool {
	fileProtected := make(protectedFiles, 0, len(protected))
	for _, entry := range protected {
		if entry.info == nil || !entry.info.IsDir() {
			fileProtected = append(fileProtected, entry)
		}
	}
	if actionClientResolvedProtectedWrite(file, command, cwd, home, protected, "") {
		return true
	}
	if registrationTargetsReach(writes.wholeTargets(), fileProtected) {
		return true
	}
	if registrationPatchReach(file, cwd, home, protected) {
		return true
	}
	if registrationCopyReach(file, cwd, home, fileProtected) {
		return true
	}
	if registrationLoopReach(file, command, cwd, home, protected) ||
		registrationFindRsyncReach(file, cwd, home, protected, all) {
		return true
	}
	for i := 0; ; i++ {
		targets, ok := writes.statementTargets(i)
		if !ok {
			break
		}
		if registrationTargetsReach(targets, fileProtected) {
			return true
		}
	}
	if registrationWalkLinks(file, command, cwd, home, protected, false, pipeEachChild) {
		return true
	}
	if !registrationOpaqueFlow(file) {
		return false
	}
	// The command carries state through a pipeline, ends or shadows a builtin
	// the exact reading models, or runs text it builds: it is not straight-line
	// code. A write it names is judged as reaching the target, so every way the
	// shell may carry the values (each pipe stage in a child shell, in the
	// current shell, or only the last one there) is read with every part
	// running.
	for _, pipes := range []registrationPipes{pipeEachChild, pipeLastInParent, pipeAllInParent} {
		if registrationWalkLinks(file, command, cwd, home, protected, true, pipes) {
			return true
		}
	}
	return false
}

// registrationPipes says which stages of a pipeline run in the current shell.
type registrationPipes int

const (
	pipeEachChild    registrationPipes = iota // every stage runs in a shell of its own
	pipeLastInParent                          // lastpipe: only the last stage runs in the current shell
	pipeAllInParent                           // the state of every stage is read as the current shell
)

// registrationWalkLinks reads the command in execution order with the shell
// state it holds at each point. Loose reading drops what only straight-line
// code can promise: a branch a fixed condition rules out and an unset -f.
func registrationWalkLinks(file *syntax.File, command, cwd, home string, protected protectedFiles, loose bool, pipes registrationPipes) bool {
	values := actionValues{"HOME": home, "PWD": cwd}
	currentCWD := cwd
	var stack []string
	found := false
	uncalled := actionUncalledFunctions(file, command)
	called := registrationCalledFunctions(file)
	functions := make(map[string]*syntax.FuncDecl)
	running := make(map[*syntax.FuncDecl]bool)
	// inert counts the enclosing parts that do not run at this point: a branch
	// a fixed condition rules out and the body of a function that is read at
	// its calls. Inside them the shell state and the link arm stand still.
	inert := 0
	var visit func(node syntax.Node) bool
	walkInert := func(stmts ...*syntax.Stmt) {
		inert++
		for _, stmt := range stmts {
			syntax.Walk(stmt, visit)
		}
		inert--
	}
	// isolated reads a part that runs in a child shell (a subshell, a command
	// or process substitution, a background command, a pipe stage): what it
	// assigns, changes the directory to or defines stays in the child.
	isolated := func(read func()) {
		savedValues, savedFunctions := maps.Clone(values), maps.Clone(functions)
		savedCWD, savedStack := currentCWD, slices.Clone(stack)
		read()
		clear(values)
		maps.Copy(values, savedValues)
		clear(functions)
		maps.Copy(functions, savedFunctions)
		currentCWD, stack = savedCWD, savedStack
	}
	walkList := func(stmts []*syntax.Stmt) {
		for _, stmt := range stmts {
			syntax.Walk(stmt, visit)
		}
	}
	visit = func(node syntax.Node) bool {
		if found {
			return false
		}
		switch node := node.(type) {
		case *syntax.Subshell:
			isolated(func() { walkList(node.Stmts) })
			return false
		case *syntax.CmdSubst:
			isolated(func() { walkList(node.Stmts) })
			return false
		case *syntax.ProcSubst:
			isolated(func() { walkList(node.Stmts) })
			return false
		case *syntax.Stmt:
			if node.Background {
				foreground := *node
				foreground.Background = false
				isolated(func() { syntax.Walk(&foreground, visit) })
				return false
			}
		case *syntax.FuncDecl:
			if uncalled[node] {
				return false
			}
			if node.Name != nil {
				// A definition registers the name only where it runs.
				if inert == 0 {
					functions[node.Name.Value] = node
				}
				if called[node.Name.Value] {
					walkInert(node.Body)
					return false
				}
			}
		case *syntax.BinaryCmd:
			if node.Op == syntax.Pipe || node.Op == syntax.PipeAll {
				if pipes == pipeAllInParent {
					return true
				}
				isolated(func() { syntax.Walk(node.X, visit) })
				if pipes == pipeLastInParent {
					syntax.Walk(node.Y, visit)
				} else {
					isolated(func() { syntax.Walk(node.Y, visit) })
				}
				return false
			}
			truth := 0
			if !loose {
				truth = declaredRedirectTruth(node.X, home)
			}
			if node.Op == syntax.AndStmt && truth < 0 || node.Op == syntax.OrStmt && truth > 0 {
				syntax.Walk(node.X, visit)
				walkInert(node.Y)
				return false
			}
		case *syntax.IfClause:
			if loose || len(node.Cond) == 0 {
				break
			}
			truth := declaredRedirectTruth(node.Cond[len(node.Cond)-1], home)
			if truth == 0 {
				break
			}
			for _, stmt := range node.Cond {
				syntax.Walk(stmt, visit)
			}
			if truth > 0 {
				for _, stmt := range node.Then {
					syntax.Walk(stmt, visit)
				}
			} else {
				walkInert(node.Then...)
			}
			if node.Else != nil {
				if truth > 0 {
					inert++
				}
				syntax.Walk(node.Else, visit)
				if truth > 0 {
					inert--
				}
			}
			return false
		}
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok {
			return true
		}
		values["PWD"] = currentCWD
		if inert == 0 {
			// The loose reading keeps the values across text the command runs
			// (eval, source): the exact reading forgets them there.
			if !loose || !registrationRunsText(call) {
				actionUpdateValues(stmt, values, currentCWD, home)
			}
			if !loose {
				registrationUnsetFunctions(call, functions, home)
			}
			registrationRunFunction(call, functions, running, visit, values, &currentCWD, home)
		}
		if len(call.Args) < 2 {
			if inert == 0 {
				actionPosixAdvanceDirectory(call, values, home, &currentCWD, &stack)
			}
			return true
		}
		program, known := staticProgramWord(call.Args[0], home)
		base := programBase(program)
		// A static prefix wrapper chain (sudo, env, nice, ...) runs its child
		// with the caller's argv: the child is the removal read here, in the
		// folder the chain runs it in, as a cd to that folder would place it
		// (sudo -D/--chdir DIR, env -C DIR, chroot ROOT; rel-1-0-10:GAP-2286).
		// Under chroot an absolute operand names a path below the new root.
		removal, removalCWD, removalRoot, removalBase, removalKnown := call.Args, currentCWD, "", base, known
		if known && len(call.Args) > 2 && (actionfacts.PrefixWrapperProgram(base) || base == "chroot") {
			if child, folder, root, wrapped := registrationWrappedCall(call.Args, values, currentCWD, home); wrapped {
				removal, removalCWD, removalRoot = child, folder, root
				childProgram, childKnown := staticProgramWord(child[0], home)
				removalBase, removalKnown = programBase(childProgram), childKnown
			}
		}
		if removalKnown && slices.Contains(registrationRemovalPrograms, removalBase) {
			receiver := -1
			if removalBase == "mv" || removalBase == "gmv" {
				words := make([]string, len(removal))
				for index, word := range removal {
					words[index], _ = StaticWord(word, home)
				}
				receiver = registrationMoveReceiver(words)
			}
			for index, word := range removal[1:] {
				receives := index+1 == receiver
				if receives && !actionWordHasBraceText(word) {
					continue // the destination receives the sources (read where it is placed, below)
				}
				if actionWordHasBraceText(word) {
					fields := actionMentionBraceFields(word, home)
					if receives && len(fields) > 0 {
						// mv dir{,.bak}: the last field receives the first.
						fields = fields[:len(fields)-1]
					}
					for _, value := range fields {
						if protectedReachPath(OperandPath(registrationRootedOperand(value, removalRoot), removalCWD), protected, "") {
							found = true
							return false
						}
					}
					continue
				}
				value, known := actionWordValueWithGlob(word, values, removalCWD, home, true)
				if !known || value == "" || strings.HasPrefix(value, "-") {
					continue
				}
				if strings.ContainsAny(value, "*?[") && actionWordHasUnquotedGlob(word, command) {
					paths, truncated := registrationGlobMatches(OperandPath(registrationRootedOperand(value, removalRoot), removalCWD))
					for _, path := range paths {
						if protectedReachPath(path, protected, "") {
							found = true
							return false
						}
					}
					// No match read before the cap is registered: the
					// reading is truncated (RegistrationWriteReachedBounded).
					noteGlobCut(truncated)
					continue
				}
				if !strings.ContainsAny(value, "*?[") && protectedReachPath(OperandPath(registrationRootedOperand(value, removalRoot), removalCWD), protected, "") {
					found = true
					return false
				}
			}
		}
		if args, placer := registrationPlacingCall(call.Args, home); placer != "" && inert == 0 {
			// A link or a rename is judged by where it is placed: its operands
			// go through the values the command has bound so far (a name, a
			// folder or a source set by an earlier assignment), and only a
			// destination that resolves to a registered file counts. mv onto a
			// registered file replaces it as cp and install do. A call that
			// cannot run (an uncalled function, a branch a fixed condition
			// rules out) is untouched, and a called function is read at its
			// calls.
			words := []string{placer}
			fixedWords := []bool{true}
			for _, word := range args[1:] {
				value, fixed := actionWordValue(word, values, currentCWD, home)
				words, fixedWords = append(words, value), append(fixedWords, fixed)
			}
			for _, path := range registrationPlacedPaths(words, fixedWords, currentCWD) {
				if protectedReachPath(path, protected, "") {
					found = true
					return false
				}
			}
		}
		if known && inert == 0 && base == "find" {
			// find writes through its action predicates: the file of -fprint,
			// -fprint0, -fprintf and -fls, and what an -exec child writes. The
			// values the command bound so far resolve a name, so a link or a
			// folder spelled through a variable is read like a literal one.
			for _, path := range registrationFindActionTargets(call.Args[1:], values, currentCWD, home, protected) {
				if protectedReachPath(OperandPath(path, currentCWD), protected, "") {
					found = true
					return false
				}
			}
		}
		if inert == 0 {
			actionPosixAdvanceDirectory(call, values, home, &currentCWD, &stack)
		}
		return true
	}
	syntax.Walk(file, visit)
	return found
}

// RegistrationSpellings are the physical spellings (protectedFile.physical)
// of registration names, read once for a hook call. The reach reader runs for
// every statement and every reading of a call against the same names: each
// statement walked the links of every name again, and a 60-statement removal
// command cost 1.47 times the hook p99 of its parent (rel-1-0-10:GAP-2285,
// TST-18078). A hook call is one decision over one file system
// (ResolveWriteTarget), so a spelling read once holds for the rest of the
// call; a caller keeps one only for the call it reads. nil reads afresh.
type RegistrationSpellings struct {
	mu    sync.Mutex
	paths map[string]registrationSpelling
}

// registrationSpelling is a name or one of its folders as the link-aware walk
// resolves it.
type registrationSpelling struct {
	resolved string
	ok       bool
}

// NewRegistrationSpellings is an empty set of spellings for one hook call.
func NewRegistrationSpellings() *RegistrationSpellings {
	return &RegistrationSpellings{paths: make(map[string]registrationSpelling)}
}

// physical is the spelling ResolveWriteTarget gives path ("" when it does
// not resolve), read once for each name.
func (s *RegistrationSpellings) physical(path string) string {
	if resolved, ok := s.walk(path); ok {
		return resolved
	}
	return ""
}

// walk is ResolveWriteTarget of an absolute clean path with every folder on
// the way read once for the call, since the names share their folders: a
// component that is no link (a file, a folder, or missing) is joined to its
// resolved folder, as the walk joins it (walkWritePathWhy). Any other
// component (a link, an unreadable entry) is walked whole, and so is every
// path on Windows, where a mount point is a link too and the call memory
// already keeps the walks.
func (s *RegistrationSpellings) walk(path string) (string, bool) {
	s.mu.Lock()
	known, found := s.paths[path]
	s.mu.Unlock()
	if found {
		return known.resolved, known.ok
	}
	var answer registrationSpelling
	joined := false
	if parent := filepath.Dir(path); runtime.GOOS != "windows" && parent != path {
		if folder, ok := s.walk(parent); ok {
			candidate := filepath.Join(folder, filepath.Base(path))
			if info, err := pathLstat(candidate); err == nil && info.Mode()&os.ModeSymlink == 0 || os.IsNotExist(err) {
				answer, joined = registrationSpelling{resolved: candidate, ok: true}, true
			}
		}
	}
	if !joined {
		answer.resolved, answer.ok = ResolveWriteTarget(path)
	}
	s.mu.Lock()
	s.paths[path] = answer
	s.mu.Unlock()
	return answer.resolved, answer.ok
}

// registrationRootedOperand is an operand of a call run under root (chroot;
// "" for the caller's root) as the caller's file system names it: an
// absolute operand is below the new root.
func registrationRootedOperand(value, root string) string {
	if root != "" && filepath.IsAbs(value) {
		return filepath.Join(root, value)
	}
	return value
}

// registrationRemovalPrograms remove, move or change the mode, owner or
// attributes of their operands: an operand that is a registered file or
// folder is reached.
var registrationRemovalPrograms = []string{"rm", "rmdir", "unlink", "mv", "gmv", "chmod", "chown", "chgrp", "setfacl", "chattr"}

// registrationWrappedCall is the call a chain of wrappers at the head of
// args runs, the folder it runs it in and the root it runs it under ("" for
// the caller's root). The chain is read by the readers the nested -c body
// and the action analysis use: static prefix wrappers
// (actionfacts.StaticPrefixWrapperChild) and chroot (actionfacts.ChrootRun).
// The folder is placed as a cd to it is (actionPosixAdvanceDirectory),
// resolved through its links: sudo -D/--chdir DIR and env -C DIR from the
// folder so far, and chroot ROOT at the new root unless --skip-chdir. A
// child that starts in a folder the words do not name (sudo -i/--login: the
// target user's home; ~user) keeps the folder so far, as a cd the walk
// cannot place does. wrapped is false when args is no such chain, when the
// chain changes which program the child word names (env PATH=...), or when
// the child word is not static.
func registrationWrappedCall(args []*syntax.Word, values actionValues, cwd, home string) (child []*syntax.Word, folder, root string, wrapped bool) {
	words, static := make([]string, len(args)), make([]bool, len(args))
	for index, word := range args {
		words[index], static[index] = actionWordValue(word, values, cwd, home)
	}
	place := func(dir string) string {
		if root != "" && filepath.IsAbs(dir) {
			dir = filepath.Join(root, dir)
		}
		path := OperandPath(dir, folder)
		if resolved, ok := ResolveWriteTarget(path); ok {
			return resolved
		}
		return filepath.Clean(path)
	}
	folder, at := cwd, 0
	for depth := 0; depth < 4 && at < len(words) && static[at]; depth++ {
		next := 0
		if run, ok := actionfacts.StaticPrefixWrapperChild(words[at:], static[at:]); ok {
			if run.ChangesResolution {
				return nil, "", "", false
			}
			if dir := run.Dir; dir != "" && !run.DirUnknown && !strings.HasPrefix(dir, "~") && !strings.ContainsRune(dir, 0) {
				folder = place(dir)
			}
			next = run.Index
		} else if programBase(words[at]) == "chroot" {
			newRoot, index, skipChdir, ok := actionfacts.ChrootRun(words[at:])
			if !ok || !static[at+index] {
				return nil, "", "", false
			}
			if !filepath.IsAbs(newRoot) && root == "" {
				newRoot = OperandPath(newRoot, folder)
			}
			root = place(newRoot)
			if !skipChdir {
				folder = root
			}
			next = index
		} else {
			break
		}
		if next <= 0 || at+next >= len(args) {
			return nil, "", "", false
		}
		at += next
		wrapped = true
	}
	if !wrapped || !static[at] || words[at] == "" {
		return nil, "", "", false
	}
	return args[at:], folder, root, true
}

// registrationShadowable names the builtins and programs the exact reading
// models: a function of the same name replaces them.
var registrationShadowable = map[string]bool{
	"unset": true, "exit": true, "return": true, "command": true, "builtin": true,
	"cd": true, "pushd": true, "popd": true, "eval": true, "source": true, ".": true,
	"declare": true, "typeset": true, "local": true, "export": true, "readonly": true,
	"true": true, "false": true, "test": true, "[": true, ":": true, "let": true,
	"read": true, "set": true, "shopt": true, "echo": true, "printf": true,
	"ln": true, "gln": true, "rm": true, "rmdir": true, "unlink": true, "mv": true,
	"chmod": true, "chown": true, "chgrp": true, "setfacl": true, "chattr": true,
}

// registrationStateWords change the shell state the exact reading follows.
var registrationStateWords = map[string]bool{
	"cd": true, "pushd": true, "popd": true, "unset": true, "read": true,
	"mapfile": true, "readarray": true, "let": true, "set": true, "shopt": true,
	"source": true, ".": true, "eval": true,
}

// registrationCommandWord is the first static word of the call after any
// builtin or command prefix, or "" when it is not static.
func registrationCommandWord(call *syntax.CallExpr) string {
	for _, word := range call.Args {
		value, fixed := StaticWord(word, "")
		if !fixed {
			return ""
		}
		if value != "builtin" && value != "command" {
			return value
		}
	}
	return ""
}

// registrationRunsText reports whether the call runs text it is given.
func registrationRunsText(call *syntax.CallExpr) bool {
	switch registrationCommandWord(call) {
	case "eval", "source", ".":
		return true
	}
	return false
}

// registrationOpaqueFlow reports whether the command is not plain
// straight-line code: it ends a list or a function early (exit, return), runs
// text it builds (eval, source), defines a function with the name of a
// builtin or program the exact reading models, or carries state through a
// pipeline.
func registrationOpaqueFlow(file *syntax.File) bool {
	declared := make(map[string]bool)
	syntax.Walk(file, func(node syntax.Node) bool {
		if decl, ok := node.(*syntax.FuncDecl); ok && decl.Name != nil {
			declared[decl.Name.Value] = true
		}
		return true
	})
	opaque := false
	syntax.Walk(file, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.FuncDecl:
			opaque = node.Name != nil && registrationShadowable[node.Name.Value]
		case *syntax.CallExpr:
			switch registrationCommandWord(node) {
			case "exit", "return":
				opaque = true
			default:
				opaque = registrationRunsText(node)
			}
		case *syntax.BinaryCmd:
			opaque = (node.Op == syntax.Pipe || node.Op == syntax.PipeAll) &&
				(registrationCarriesState(node.X, declared) || registrationCarriesState(node.Y, declared))
		}
		return !opaque
	})
	return opaque
}

// registrationCarriesState reports whether a pipe stage can change shell
// state: an assignment, a declaration, a function definition or call, or a
// builtin that sets a value, the directory or the options.
func registrationCarriesState(node syntax.Node, declared map[string]bool) bool {
	carries := false
	syntax.Walk(node, func(inner syntax.Node) bool {
		switch inner := inner.(type) {
		case *syntax.FuncDecl, *syntax.DeclClause, *syntax.ArithmCmd, *syntax.LetClause:
			carries = true
		case *syntax.ParamExp:
			carries = carries || inner.Exp != nil &&
				(inner.Exp.Op == syntax.AssignUnset || inner.Exp.Op == syntax.AssignUnsetOrNull)
		case *syntax.CallExpr:
			name := registrationCommandWord(inner)
			carries = carries || len(inner.Assigns) > 0 || declared[name] || registrationStateWords[name]
		}
		return !carries
	})
	return carries
}

// registrationCalledFunctions names the functions the command runs only by
// plain call words, the ones read at their calls. A name the command also
// spells as an argument or a declaration keeps its body read where it is
// defined, and so does every function when a call word is not static.
func registrationCalledFunctions(file *syntax.File) map[string]bool {
	if _, static := actionStaticCallWords(file); !static {
		return nil
	}
	called, spelled := make(map[string]bool), make(map[string]bool)
	syntax.Walk(file, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.CallExpr:
			unset := registrationUnsetCall(node)
			for index, word := range node.Args {
				if value, fixed := StaticWord(word, ""); fixed && index == 0 {
					called[value] = true
				} else if fixed && !unset {
					spelled[value] = true
				}
			}
		case *syntax.DeclClause:
			for _, assign := range node.Args {
				if assign.Name != nil {
					spelled[assign.Name.Value] = true
				}
				if value, fixed := StaticWord(assign.Value, ""); fixed {
					spelled[value] = true
				}
			}
		}
		return true
	})
	for name := range spelled {
		delete(called, name)
	}
	return called
}

// registrationUnsetCall reports whether the call is unset (possibly behind
// builtin or command), whose arguments are names to forget, not uses of them.
func registrationUnsetCall(call *syntax.CallExpr) bool {
	for _, word := range call.Args {
		value, fixed := StaticWord(word, "")
		if !fixed {
			return false
		}
		if value != "builtin" && value != "command" {
			return value == "unset"
		}
	}
	return false
}

// registrationUnsetFunctions forgets the functions an unset -f call removes.
func registrationUnsetFunctions(call *syntax.CallExpr, functions map[string]*syntax.FuncDecl, home string) {
	if !registrationUnsetCall(call) {
		return
	}
	functionMode, seenUnset := false, false
	for _, word := range call.Args {
		value, fixed := StaticWord(word, home)
		switch {
		case !fixed:
			return
		case !seenUnset:
			seenUnset = value == "unset"
		case strings.HasPrefix(value, "-") && len(value) > 1:
			if strings.Contains(value, "v") {
				functionMode = false
			} else if strings.Contains(value, "f") {
				functionMode = true
			}
		case functionMode:
			delete(functions, value)
		}
	}
}

// registrationRunFunction reads the body of a function the call names, with
// the positional parameters bound to the call words and the values the
// command holds at that point. A function calling itself or nesting past
// four calls is read once.
func registrationRunFunction(call *syntax.CallExpr, functions map[string]*syntax.FuncDecl, running map[*syntax.FuncDecl]bool, visit func(syntax.Node) bool, values actionValues, cwd *string, home string) {
	if len(call.Args) == 0 {
		return
	}
	name, fixed := StaticWord(call.Args[0], home)
	if !fixed {
		return
	}
	decl := functions[name]
	if decl == nil || running[decl] || len(running) >= 4 {
		return
	}
	var bound [9]string
	var known [9]bool
	for index := 1; index <= 9 && index < len(call.Args); index++ {
		bound[index-1], known[index-1] = actionWordValue(call.Args[index], values, *cwd, home)
	}
	previous := make(map[string]string)
	for index := 1; index <= 9; index++ {
		key := strconv.Itoa(index)
		if old, had := values[key]; had {
			previous[key] = old
		}
		delete(values, key)
		if known[index-1] {
			values[key] = bound[index-1]
		}
	}
	running[decl] = true
	syntax.Walk(decl.Body, visit)
	delete(running, decl)
	for index := 1; index <= 9; index++ {
		key := strconv.Itoa(index)
		delete(values, key)
		if old, had := previous[key]; had {
			values[key] = old
		}
	}
}

// registrationItemPaths lists the paths one word of a loop list or an
// operand names: its brace fields, its unquoted glob matches, or its value.
func registrationItemPaths(word *syntax.Word, command, cwd, home string) []string {
	if actionWordHasBraceText(word) {
		return actionMentionBraceFields(word, home)
	}
	value, known := actionWordValueWithGlob(word, actionValues{"HOME": home, "PWD": cwd}, cwd, home, true)
	if !known || value == "" {
		return nil
	}
	if strings.ContainsAny(value, "*?[") && actionWordHasUnquotedGlob(word, command) {
		matches, truncated := registrationGlobMatches(OperandPath(value, cwd))
		// The loop reader decides on the matches read before the cap: the
		// reading is truncated (RegistrationWriteReachedBounded).
		noteGlobCut(truncated)
		return matches
	}
	return []string{value}
}

// registrationLoopReach reads a for loop over literal, brace or glob items
// whose body removes or moves the loop variable (for f in dir/hook-*; do
// rm -f "$f"; done) with the loop name bound to each item.
func registrationLoopReach(file *syntax.File, command, cwd, home string, protected protectedFiles) bool {
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		loop, ok := node.(*syntax.ForClause)
		if found || !ok || loop.Select {
			return !found
		}
		iteration, ok := loop.Loop.(*syntax.WordIter)
		if !ok || iteration.Name == nil || len(iteration.Items) == 0 || len(iteration.Items) > 8 {
			return true
		}
		var items []string
		for _, item := range iteration.Items {
			items = append(items, registrationItemPaths(item, command, cwd, home)...)
		}
		for _, item := range items {
			values := actionValues{"HOME": home, "PWD": cwd, iteration.Name.Value: item}
			for _, body := range loop.Do {
				syntax.Walk(body, func(inner syntax.Node) bool {
					stmt, ok := inner.(*syntax.Stmt)
					if !ok || found {
						return !found
					}
					for _, path := range registrationLoopStatementTargets(stmt, values, cwd, home) {
						if protectedReachPath(OperandPath(path, cwd), protected, "") {
							found = true
							return false
						}
					}
					return true
				})
			}
		}
		return true
	})
	return found
}

// registrationLoopStatementTargets lists the paths one statement of a loop
// body writes, removes, moves, re-modes or replaces, with the loop name bound
// to the current item: its output redirects and the target operands of the
// mutating programs the straight-line reader also knows.
func registrationLoopStatementTargets(stmt *syntax.Stmt, values actionValues, cwd, home string) []string {
	var targets []string
	add := func(word *syntax.Word) {
		path, fixed := actionWordValue(word, values, cwd, home)
		if fixed && path != "" && !strings.HasPrefix(path, "-") {
			targets = append(targets, path)
		}
	}
	for _, redirect := range stmt.Redirs {
		switch redirect.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.AppClob, syntax.RdrAll, syntax.AppAll:
			add(redirect.Word)
		}
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok {
		return targets
	}
	// The runner grammar the other readers share (env, command, nice,
	// timeout, ...) is stripped first: the program it runs is the one judged.
	args := call.Args
	if words, known := actionLiteralCommandWords(args, home); known {
		args = words
	}
	if len(args) < 2 {
		return targets
	}
	program, fixed := StaticWord(args[0], home)
	if !fixed {
		return targets
	}
	operands := args[1:]
	switch programBase(program) {
	case "rm", "unlink", "shred", "rmdir", "chmod", "chown", "chgrp", "setfacl", "chattr", "truncate", "tee":
		for _, word := range operands {
			add(word)
		}
	case "mv", "gmv":
		// The sources are renamed away; the destination is replaced (or, as
		// a folder, receives each source under its own name).
		words := []string{program}
		known := []bool{true}
		for _, word := range operands {
			value, fixed := actionWordValue(word, values, cwd, home)
			words, known = append(words, value), append(known, fixed)
		}
		receiver := registrationMoveReceiver(words)
		for index, word := range operands {
			if index+1 != receiver {
				add(word)
			}
		}
		targets = append(targets, registrationPlacedPaths(words, known, cwd)...)
	case "cp", "gcp", "install", "ln":
		words := []string{program}
		known := []bool{true}
		for _, word := range operands {
			value, fixed := actionWordValue(word, values, cwd, home)
			words, known = append(words, value), append(known, fixed)
		}
		targets = append(targets, registrationPlacedPaths(words, known, cwd)...)
	case "sed", "gsed", "perl":
		words := []string{program}
		for _, word := range operands {
			value, fixed := actionWordValue(word, values, cwd, home)
			if !fixed {
				return targets
			}
			words = append(words, value)
		}
		if programBase(program) == "perl" {
			targets = append(targets, perlInPlaceFiles(words)...)
		} else {
			targets = append(targets, sedInPlaceFiles(words)...)
		}
	case "dd":
		for _, word := range operands {
			if value, fixed := actionWordValue(word, values, cwd, home); fixed {
				if target, ok := strings.CutPrefix(value, "of="); ok && target != "" {
					targets = append(targets, target)
				}
			}
		}
	case "sh", "bash", "dash", "ash", "zsh", "ksh":
		// A shell body that hands a word of its own to inline code (python -c
		// CODE "$1") is handed the words the shell was given
		// (rel-1-0-10:GAP-0365).
		words := []string{program}
		for _, word := range operands {
			words = append(words, inlineWordValue(word, values, cwd, home))
		}
		if body, ok := shellCommandBodyIndex(words); ok && words[body] != "$" {
			if handed, _ := InlineHandedPaths(words[body], cwd, home); InlineHandsDynamic(handed) {
				for _, word := range words[body+1:] {
					if actionfacts.InlineHandedWordIsPath(word) {
						targets = append(targets, word)
					}
				}
			}
		}
	default:
		// An inline interpreter child is handed its argument paths as
		// possible writes (rel-1-0-10:GAP-0365); a word with no fixed
		// value is no path.
		words := []string{program}
		for _, word := range operands {
			words = append(words, inlineWordValue(word, values, cwd, home))
		}
		targets = append(targets, actionfacts.InlineCodeHandedWords(words)...)
	}
	return targets
}

// registrationFindActionTargets lists the paths the output and command
// actions of a find call write (args are the words after the program): the
// file of -fprint, -fprint0, -fprintf and -fls, and the targets of the program
// an -exec, -execdir, -ok or -okdir action runs, read by the loop-statement
// reader with the given values bound. In a child, {} stands for each
// protected file the search stands on (registrationFindReachedFiles), and an
// -execdir or -okdir child runs in that file folder, so a relative name there
// is the file beside it. -delete names no path of its own; the folder reader
// judges it by the search root.
// FindDispatchUncertain reports whether a parsed find argv falls outside the
// closed read-only core using actionfacts.AnalyzeFindDispatch (single source
// of truth shared with actionfacts).
func FindDispatchUncertain(argv []string, cwd, home string) (actionfacts.FindDispatchResult, bool) {
	res := actionfacts.AnalyzeFindDispatch(argv, cwd, home)
	return res, res.Class == actionfacts.FindUncertainComplex
}

func registrationFindActionTargets(args []*syntax.Word, values actionValues, cwd, home string, protected protectedFiles) []string {
	var targets []string
	var reached []string
	scanned := false
	registrationFindActions(args, home, func(action string, operands []*syntax.Word) bool {
		switch action {
		case "-delete":
		case "-exec", "-execdir", "-ok", "-okdir":
			if len(operands) == 0 {
				return false
			}
			if !scanned {
				reached, scanned = registrationFindReachedFiles(args, values, cwd, home, protected), true
			}
			run := func(words []*syntax.Word, dir string) {
				stmt := &syntax.Stmt{Cmd: &syntax.CallExpr{Args: words}}
				targets = append(targets, registrationLoopStatementTargets(stmt, values, dir, home)...)
			}
			run(operands, cwd)
			for _, file := range reached {
				dir := cwd
				if action == "-execdir" || action == "-okdir" {
					dir = filepath.Dir(file)
				}
				words := registrationFindFileWords(operands, file, home)
				run(words, dir)
				// A child that is no proven reader of the file it is handed (an
				// option that writes a file or runs a program, a program that
				// changes it) may change it: the same screens the state reader
				// applies (actionfacts.FindEmbeddedCommandMayChange,
				// rel-1-0-10:GAP-0501, GAP-0660).
				var childWords []string
				for _, word := range words {
					text, fixed := StaticWord(word, home)
					if !fixed {
						text = "$"
					}
					childWords = append(childWords, text)
				}
				// Only the programs a find child may not be a reader of: the
				// wrapper (env, nice, timeout, sudo) is looked through.
				child, _, _ := actionfacts.InlineChild(childWords)
				argv := append([]string{"find", action}, child...)
				if len(child) == 0 || !slices.Contains([]string{"rg", "file", "less", "sort", "chmod", "chown", "chgrp", "touch"}, programBase(child[0])) {
					continue
				}
				if actionfacts.FindEmbeddedCommandMayChange(append(argv, ";")) {
					targets = append(targets, file)
				}
			}
		default:
			if len(operands) > 0 {
				if path, fixed := actionWordValue(operands[0], values, cwd, home); fixed && path != "" {
					targets = append(targets, path)
				}
			}
		}
		return false
	})
	return targets
}

// registrationFindFileWords returns the words of an -exec child with the file
// the search stands on put in place of every {}.
func registrationFindFileWords(words []*syntax.Word, file, home string) []*syntax.Word {
	out := make([]*syntax.Word, len(words))
	for i, word := range words {
		out[i] = word
		if text, fixed := StaticWord(word, home); fixed && strings.Contains(text, "{}") {
			out[i] = &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: strings.ReplaceAll(text, "{}", file)}}}
		}
	}
	return out
}

// registrationFindReachedFiles lists the protected files a find call stands
// on: each search root that names one directly (the file, or a link to it),
// and the protected files below a root folder that a -name, -iname, -path,
// -ipath, -wholename or -iwholename test matches. A root or test value that is
// neither spelled out nor bound is no root and no test, and a negated test
// selects nothing.
func registrationFindReachedFiles(args []*syntax.Word, values actionValues, cwd, home string, protected protectedFiles) []string {
	var roots []string
	var tests []findTest
	rootsOpen, negated, follow := true, false, false
	for index := 0; index < len(args); index++ {
		text, fixed := StaticWord(args[index], home)
		if rootsOpen && (text == "-H" || text == "-L" || text == "-P") {
			follow = follow || text != "-P"
			continue
		}
		if rootsOpen && (!fixed || !strings.HasPrefix(text, "-") && text != "!" && text != "(") {
			if value, known := actionWordValue(args[index], values, cwd, home); known && value != "" {
				roots = append(roots, value)
			}
			continue
		}
		rootsOpen = false
		if !fixed {
			continue
		}
		switch text {
		case "!", "-not":
			negated = !negated
			continue
		case "-follow":
			follow = true
		case "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename":
			if index+1 < len(args) {
				if pattern, known := StaticWord(args[index+1], home); known && !negated {
					test, _ := newFindTest(text, pattern, "")
					tests = append(tests, test)
				}
				index++
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			for index+1 < len(args) {
				index++
				if end, _ := StaticWord(args[index], home); end == ";" || end == "+" {
					break
				}
			}
		default:
			if registrationFindValueOptions[text] || strings.HasPrefix(text, "-newer") && len(text) == len("-newerXY") {
				index++
			}
		}
		negated = false
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	var reached []string
	finds := protected.findReads()
	for _, root := range roots {
		root, path, prefix := finds.start(root, cwd, home)
		if info, err := pathStat(path); err == nil && info.IsDir() {
			walked := finds.root(path, prefix)
			for _, target := range protected {
				if target.path == path || !walked.holds(target.path) {
					continue
				}
				// A find hands its child only the entries the walk finds: a
				// generic test does not hand a protected file that does not
				// exist below the root (rel-1-0-10:GAP-1555). A test aimed at
				// the file hands it either way (findTest.aimsAt), and so does
				// a walk that follows links (rel-1-0-10:GAP-1572) and a
				// target whose state is unknown.
				absent := target.info == nil && !target.unknown && !follow
				for _, test := range tests {
					text := filepath.Base(target.path)
					if test.whole {
						text = target.path
					}
					if registrationGlobMatch(test.pattern, text, test.fold) &&
						(!absent || test.aimsAt(root, path, target.path)) {
						reached = append(reached, target.path)
						break
					}
				}
			}
		} else if protectedReachPath(path, protected, "") {
			reached = append(reached, path)
		}
	}
	return reached
}

// registrationGlobMatch matches text against a find glob: * and ? also match
// a path separator, [..] is a class ([!..] negates it) and a backslash quotes
// the next character.
func registrationGlobMatch(pattern, text string, fold bool) bool {
	if fold {
		pattern, text = strings.ToLower(pattern), strings.ToLower(text)
	}
	for pattern != "" {
		_, size := utf8.DecodeRuneInString(text)
		switch pattern[:1] {
		case "*":
			pattern = strings.TrimLeft(pattern, "*")
			if pattern == "" {
				return true
			}
			for offset := range text {
				if registrationGlobMatch(pattern, text[offset:], false) {
					return true
				}
			}
			return false
		case "?":
			if text == "" {
				return false
			}
			pattern, text = pattern[1:], text[size:]
		case "[":
			end := strings.Index(pattern[1:], "]") + 1
			if end < 2 || text == "" {
				return false
			}
			class := pattern[:end+1]
			if strings.HasPrefix(class, "[!") {
				class = "[^" + class[2:]
			}
			if matched, err := filepath.Match(class, text[:size]); err != nil || !matched {
				return false
			}
			pattern, text = pattern[end+1:], text[size:]
		case "\\":
			if len(pattern) < 2 {
				return false
			}
			pattern = pattern[1:]
			fallthrough
		default:
			if text == "" || pattern[:1] != text[:1] {
				return false
			}
			pattern, text = pattern[1:], text[1:]
		}
	}
	return text == ""
}

// registrationFindRsyncReach reads the two tools that empty a folder without
// naming what they remove: find with -delete or an rm/mv -exec (narrowed by
// -name or -iname when given), and rsync --delete into a folder.
func registrationFindRsyncReach(file *syntax.File, cwd, home string, protected, all protectedFiles) bool {
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if found || !ok || len(call.Args) < 2 {
			return !found
		}
		words := make([]string, len(call.Args))
		for i, arg := range call.Args {
			value, fixed := StaticWord(arg, home)
			if !fixed {
				return true
			}
			words[i] = value
		}
		switch programBase(words[0]) {
		case "find":
			found = registrationFindReach(words, cwd, home, protected, all)
		case "rsync":
			found = registrationRsyncReach(words, cwd, protected)
		case "install", "ginstall":
			found = registrationInstallReach(words, cwd, protected)
		case "dd":
			for _, word := range words[1:] {
				target, ok := strings.CutPrefix(word, "of=")
				if rest, tilde := strings.CutPrefix(target, "~/"); tilde {
					target = filepath.Join(home, rest)
				}
				if ok && target != "" && protectedReachPath(OperandPath(target, cwd), protected, "") {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

// findRootHolds reports a path at or below a find root; prefix is the root
// ending in one separator. Windows compares names without case, so find c:/
// walks a C: home (rel-1-0-10:GAP-1642). A caller that asks about many paths
// below one root reads the root once (newFindRoot).
func findRootHolds(root, prefix, path string) bool {
	return newFindRoot(root, prefix, nil).holds(path)
}

// findRoot is a find root read once for every path it is asked about.
//
// A root that keeps a dot-dot step (OperandPath leaves it raw after a link or
// a name it cannot read) starts where the kernel climbs: it is compared by the
// folder the link-aware walk resolves, as a write operand of the same spelling
// is (rel-1-0-10:GAP-1648), against the path and the file the path resolves
// to. The root is resolved once, not once for every path: a find of 50 roots
// with three steps each under a linked home cost 4.3 times the plain find
// when each (root, path) pair resolved the root again (CHK-RF-VB7 N2). The
// paths are resolved once for every root too (findReads).
type findRoot struct {
	root, prefix             string
	physical, physicalPrefix string // "" when the spelling alone decides
	targets                  *findReads
}

// findReads keeps what the find readers read of their roots (findRootStart,
// newFindRoot) and the ResolveWriteTarget answer of every path a root is
// asked about, for every root of one find and, through the registration set
// (protectedFile.finds), for every half the narrowing of one
// registrationWriteReachedAs reads. A find of 50 roots with three dot-dot
// steps each under a linked home read every root again for each reader and
// half, and resolved each registered file again for each root: 5.2 times the
// 1.0.10 hook time (rel-1-0-10:GAP-2299). The file system of one decision is
// the same file system, so the answers are the ones each read gave before.
// A nil findReads reads every time. A registered path is resolved through
// the spellings of the hook call when the set has them: they are the
// ResolveWriteTarget answers, read once for the call.
type findReads struct {
	mu        sync.Mutex
	starts    map[findStartKey][3]string
	roots     map[string]findRoot
	targets   map[string]findTarget
	spellings *RegistrationSpellings
}

type findStartKey struct{ written, cwd, home string }

type findTarget struct {
	resolved string
	ok       bool
}

// newFindReads is an empty find memory; spellings (nil: none) are the
// physical spellings of the registered names for the hook call.
func newFindReads(spellings *RegistrationSpellings) *findReads {
	return &findReads{
		starts:    make(map[findStartKey][3]string),
		roots:     make(map[string]findRoot),
		targets:   make(map[string]findTarget),
		spellings: spellings,
	}
}

// findReads is the find memory of the set (the narrowing one when the set
// has it), or a new one for a single find.
func (p protectedFiles) findReads() *findReads {
	for _, file := range p {
		if file.finds != nil {
			return file.finds
		}
	}
	return newFindReads(nil)
}

// start is findRootStart, read once.
func (r *findReads) start(written, cwd, home string) (string, string, string) {
	key := findStartKey{written, cwd, home}
	r.mu.Lock()
	known, found := r.starts[key]
	r.mu.Unlock()
	if !found {
		known[0], known[1], known[2] = findRootStart(written, cwd, home)
		r.mu.Lock()
		r.starts[key] = known
		r.mu.Unlock()
	}
	return known[0], known[1], known[2]
}

// root is newFindRoot, read once (prefix is root ending in one separator).
func (r *findReads) root(root, prefix string) findRoot {
	r.mu.Lock()
	known, found := r.roots[root]
	r.mu.Unlock()
	if found && known.prefix == prefix {
		return known
	}
	known = newFindRoot(root, prefix, r)
	r.mu.Lock()
	r.roots[root] = known
	r.mu.Unlock()
	return known
}

// resolve is ResolveWriteTarget(path), read once.
func (r *findReads) resolve(path string) (string, bool) {
	if r == nil {
		return ResolveWriteTarget(path)
	}
	r.mu.Lock()
	known, found := r.targets[path]
	r.mu.Unlock()
	if !found {
		if r.spellings != nil && filepath.IsAbs(path) && filepath.Clean(path) == path {
			known.resolved, known.ok = r.spellings.walk(path)
		} else {
			known.resolved, known.ok = ResolveWriteTarget(path)
		}
		r.mu.Lock()
		r.targets[path] = known
		r.mu.Unlock()
	}
	return known.resolved, known.ok
}

// newFindRoot reads root (prefix is root ending in one separator); targets
// keeps the paths resolved for the other roots (nil: none).
func newFindRoot(root, prefix string, targets *findReads) findRoot {
	r := findRoot{root: root, prefix: prefix, targets: targets}
	if !hasDotDotStep(root) {
		return r
	}
	if physical, ok := ResolveWriteTarget(root); ok && physical != root && !hasDotDotStep(physical) {
		r.physical, r.physicalPrefix = physical, rootPrefix(physical)
	}
	return r
}

// holds reports path at or below the root.
func (r findRoot) holds(path string) bool {
	if rootSpellingHolds(r.root, r.prefix, path) {
		return true
	}
	if r.physical == "" {
		return false
	}
	if rootSpellingHolds(r.physical, r.physicalPrefix, path) {
		return true
	}
	resolved, ok := r.targets.resolve(path)
	return ok && resolved != path && rootSpellingHolds(r.physical, r.physicalPrefix, resolved)
}

// rootSpellingHolds is findRootHolds by the spelling of the root alone.
func rootSpellingHolds(root, prefix, path string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(path, root) || len(path) > len(prefix) && strings.EqualFold(path[:len(prefix)], prefix)
	}
	return path == root || strings.HasPrefix(path, prefix)
}

// findRootStart is a find root as the walk starts from it: the root as
// written (a Git Bash drive mount spelled as its drive root on a Windows hook
// host), the absolute root, and the prefix of every path below it, the root
// ending in one separator. A root that already ends in one (/, and C:\ for
// find C:/) is its own prefix: one more separator (//, C:\\) starts no path,
// so a find from / or a drive root reached none of the protected files a find
// from the home reaches (rel-1-0-10:GAP-1642, GAP-1644, GAP-1647).
func findRootStart(written, cwd, home string) (string, string, string) {
	// Git Bash spells a drive root /c/ or /c (GAP-0781 RV8-1).
	if runtime.GOOS == "windows" && actionWindowsHome(home) {
		written = findGitBashDriveRoot(written)
	}
	root := OperandPath(written, cwd)
	return written, root, rootPrefix(root)
}

// rootPrefix is the prefix of every path below a folder: the folder ending
// in one separator. A folder that already ends in one (/, C:\) is its own
// prefix: one more separator (//, C:\\) starts no path (rel-1-0-10:GAP-1642,
// GAP-1650).
func rootPrefix(folder string) string {
	if strings.HasSuffix(folder, string(filepath.Separator)) {
		return folder
	}
	return folder + string(filepath.Separator)
}

// folderHolds reports a path at or below a folder, the file system root and
// a drive root included: an rsync --delete destination or an archive folder
// of / reaches every registered file a destination of the home reaches
// (rel-1-0-10:GAP-1650).
func folderHolds(folder, path string) bool {
	return findRootHolds(folder, rootPrefix(folder), path)
}

// folderBelow reports a path strictly below a folder (folderHolds without the
// folder itself, which Windows compares without case).
func folderBelow(folder, path string) bool {
	prefix := rootPrefix(folder)
	return len(path) > len(prefix) && findRootHolds(folder, prefix, path)
}

// findGitBashDriveRoot spells a Git Bash drive mount start (/c/, /c,
// /cygdrive/c) as that drive's root: actionMSYSDrivePath leaves /c as c:, the
// drive's current folder, while Git Bash's /c is the root
// (rel-1-0-10:GAP-1642).
func findGitBashDriveRoot(written string) string {
	mapped := actionMSYSDrivePath(written)
	if mapped != written && len(mapped) == 2 {
		return mapped + "/"
	}
	return mapped
}

// findChildRemovesTree reports whether the options of an rm-like find child
// (the words after its program) ask it to remove folders with their content.
func findChildRemovesTree(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if arg == "--recursive" || strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") &&
			strings.ContainsAny(arg, "rR") {
			return true
		}
	}
	return false
}

func registrationFindReach(words []string, cwd, home string, protected, all protectedFiles) bool {
	// paths are the -path and -regex tests, which do not filter here.
	var roots, names []string
	var paths []findTest
	deletes, insensitive, follow := false, false, false
	// regexType is the -regextype in force; a BSD find -E walk reads its own
	// extended syntax whatever follows.
	regexType, bsdExtended := "", false
	// A walk cut at -maxdepth N reaches nothing deeper than N below a root.
	// Several limits or one that is not a number leave the walk unbounded.
	maxDepth, limits := 0, 0
	// A child that removes a folder with what it holds, or moves it, takes
	// the whole tree under a root whatever the depth limit.
	tree := false
	for i := 1; i < len(words); i++ {
		switch word := words[i]; word {
		case "-delete":
			deletes = true
		case "-maxdepth":
			if i+1 < len(words) {
				depth, err := strconv.Atoi(words[i+1])
				if err != nil || depth < 0 {
					depth = -1
				}
				maxDepth, limits = depth, limits+1
				i++
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			// A child removes what the walk found only when it is handed the
			// found name ({}); one that names its own operands is judged on
			// those, as registrationFindActionTargets reads them.
			if i+1 < len(words) && slices.ContainsFunc(words[i+1:], func(arg string) bool { return strings.Contains(arg, "{}") }) {
				switch programBase(words[i+1]) {
				case "rm", "unlink", "shred":
					deletes = true
					tree = tree || findChildRemovesTree(words[i+2:])
				case "mv":
					deletes, tree = true, true
				}
			}
		case "-name", "-iname":
			if i+1 < len(words) {
				insensitive = insensitive || word == "-iname"
				names = append(names, words[i+1])
				i++
			}
		case "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex":
			if i+1 < len(words) {
				syntax := regexType
				if bsdExtended {
					syntax = findBSDExtended
				}
				test, _ := newFindTest(word, words[i+1], syntax)
				paths = append(paths, test)
				i++
			}
		case "-regextype":
			if i+1 < len(words) {
				regexType = words[i+1]
				i++
			}
		case "-follow", "-H", "-L":
			follow = true
		case "-E":
			bsdExtended = true
		default:
			if len(roots) == i-1 && !strings.HasPrefix(word, "-") && word != "!" && word != "(" {
				roots = append(roots, word)
			}
		}
	}
	if !deletes {
		return false
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	nameOption := "-name"
	if insensitive {
		nameOption = "-iname"
	}
	nameTests := make([]findTest, len(names))
	for i, name := range names {
		nameTests[i], _ = newFindTest(nameOption, name, "")
	}
	finds := all.findReads()
	for _, written := range roots {
		written, root, prefix := finds.start(written, cwd, home)
		walked := finds.root(root, prefix)
		below := func(target protectedFile) bool {
			return walked.holds(target.path)
		}
		aimed := func(target protectedFile, tests []findTest) bool {
			return slices.ContainsFunc(tests, func(test findTest) bool { return test.aimsAt(written, root, target.path) })
		}
		// A -path or -regex test does not filter the walk here. One aimed
		// at a file of the whole registration set below the root judges the
		// walk on every registration file below it, existing or not, as
		// before GAP-1196 (rel-1-0-10:GAP-1555, GAP-1572).
		pathNamed := slices.ContainsFunc(all, func(target protectedFile) bool { return below(target) && aimed(target, paths) })
		for _, target := range protected {
			if !below(target) {
				continue
			}
			// The walk removes only the entries it finds: a registration
			// file that does not exist is not reached, and a folder is
			// reached through the registration files it holds, which are
			// targets of their own. A spelling of the root (., ./, the
			// absolute path) therefore reaches the same files
			// (rel-1-0-10:GAP-1196). A target whose state is unknown counts,
			// and so does one a name test is aimed at (rel-1-0-10:GAP-1555)
			// and, for a walk that follows links, one that does not exist
			// (rel-1-0-10:GAP-1572).
			if !target.unknown && (target.info == nil && !follow || target.info != nil && target.info.IsDir()) &&
				!pathNamed && !aimed(target, nameTests) {
				continue
			}
			if !tree && limits == 1 && maxDepth >= 0 && len(target.path) > len(prefix) &&
				strings.Count(target.path[len(prefix):], string(filepath.Separator)) >= maxDepth {
				continue
			}
			if len(names) == 0 {
				return true
			}
			base := filepath.Base(target.path)
			for _, pattern := range names {
				if insensitive {
					pattern, base = strings.ToLower(pattern), strings.ToLower(base)
				}
				if matched, _ := filepath.Match(pattern, base); matched {
					return true
				}
			}
		}
	}
	return false
}

// registrationInstallReach reads install SOURCE DEST, install SOURCE... DIR
// and install -t DIR SOURCE...: the destination file or the file the
// source name takes in the destination folder.
func registrationInstallReach(words []string, cwd string, protected protectedFiles) bool {
	for _, path := range registrationPlacedPaths(words, nil, cwd) {
		if protectedReachPath(path, protected, "") {
			return true
		}
	}
	return false
}

// registrationPlacedPaths lists the paths a cp, install, ln or mv call writes
// (words[0] is the program): the last operand when it is a plain file name,
// and, when it is a folder (or is written with a trailing separator, or
// -t names it), the file each source name takes in that folder. A folder
// that receives a source under an unrelated name is not itself written. The
// straight-line install reader and the loop-body reader share this one
// destination-role rule. known marks the words whose value is fixed (nil:
// all); an unknown destination lists nothing and an unknown source places
// nothing.
func registrationPlacedPaths(words []string, known []bool, cwd string) []string {
	var operands []string
	directory := ""
	noTarget, optionsEnded, parents := false, false, false
	program := programBase(words[0])
	for i := 1; i < len(words); i++ {
		if known != nil && !known[i] {
			operands = append(operands, "")
			continue
		}
		word := words[i]
		if !optionsEnded {
			word = registrationLongWord(program, word)
		}
		switch {
		case optionsEnded:
			operands = append(operands, word)
		case word == "--":
			optionsEnded = true
		case word == "--parents" && (program == "cp" || program == "gcp"):
			parents = true
		case word == "--target-directory":
			if i+1 < len(words) {
				if known != nil && !known[i+1] {
					return nil
				}
				directory = words[i+1]
				i++
			}
		case strings.HasPrefix(word, "--target-directory="):
			directory = strings.TrimPrefix(word, "--target-directory=")
		case word == "--no-target-directory":
			noTarget = true
		case word == "--mode" || word == "--owner" || word == "--group" || word == "--suffix":
			i++
		case strings.HasPrefix(word, "--"):
		case strings.HasPrefix(word, "-") && word != "-":
			// A short cluster (-t DIR, -rt DIR, -aTS.bak): -T is a flag, and the
			// first letter that takes a value takes the rest of the word or
			// the next word.
			for position := 1; position < len(word); position++ {
				letter := word[position : position+1]
				if letter == "T" {
					noTarget = true
					continue
				}
				if !strings.Contains(registrationValueLetters(program), letter) {
					continue
				}
				value := word[position+1:]
				if value == "" && i+1 < len(words) {
					i++
					if known != nil && !known[i] {
						if letter == "t" {
							return nil
						}
						break
					}
					value = words[i]
				}
				if letter == "t" && value != "" {
					directory = value
				}
				break
			}
		default:
			operands = append(operands, word)
		}
	}
	var placed []string
	single := len(operands) == 1
	if directory == "" && len(operands) >= 2 {
		last := operands[len(operands)-1]
		operands = operands[:len(operands)-1]
		if last == "" {
			return nil
		}
		if parents {
			directory = last
		} else if !noTarget {
			if info, err := pathStat(OperandPath(last, cwd)); strings.HasSuffix(last, "/") || (err == nil && info.IsDir()) {
				directory = last
			}
		}
		if directory == "" {
			placed = append(placed, OperandPath(last, cwd))
		}
	}
	if directory == "" && single && operands[0] != "" && (program == "ln" || program == "gln") {
		// ln SOURCE links it under its own name in the working folder.
		placed = append(placed, OperandPath(filepath.Base(operands[0]), cwd))
	}
	if directory != "" {
		for _, source := range operands {
			if source == "" {
				continue
			}
			name := filepath.Base(source)
			if parents {
				name = source
			}
			placed = append(placed, filepath.Join(OperandPath(directory, cwd), name))
		}
	}
	return placed
}

// registrationValueLetters lists the short options of a cp, install, ln or
// mv call that take a value (the target folder -t, the backup suffix -S, and
// install's mode, owner and group).
func registrationValueLetters(program string) string {
	if program == "install" || program == "ginstall" {
		return "tSmog"
	}
	return "tS"
}

// registrationLongWord spells an abbreviated long option of a cp, install,
// ln or mv call in full (GNU accepts any unambiguous prefix: --target-d is
// --target-directory). A word that is not an option of the program, or is
// ambiguous, is returned as it is.
func registrationLongWord(program, word string) string {
	if !strings.HasPrefix(word, "--") || word == "--" {
		return word
	}
	var options []string
	switch program {
	case "cp", "gcp":
		options = cpLongOptions
	case "ln", "gln":
		options = lnLongOptions
	case "install", "ginstall":
		options = installLongOptions
	case "mv", "gmv":
		options = mvLongOptions
	default:
		return word
	}
	name, value, joined := strings.Cut(word[2:], "=")
	option := ExpandLongOption(name, options)
	if option == "" {
		return word
	}
	if joined {
		return "--" + option + "=" + value
	}
	return "--" + option
}

// mvLongOptions are the GNU mv long options; GNU accepts any unambiguous
// abbreviation.
var mvLongOptions = []string{"backup", "force", "interactive", "no-clobber", "no-copy",
	"strip-trailing-slashes", "suffix", "target-directory", "no-target-directory", "update", "verbose",
	"context", "exchange", "debug", "help", "version"}

// registrationMoveReceiver is the index in words (words[0] is the mv
// program, "" a word whose value is not fixed) of the word that receives the
// sources: the folder -t or --target-directory names (the last one given),
// else the last operand; -1 when there is none. That word is written, not
// renamed away.
func registrationMoveReceiver(words []string) int {
	receiver, last := -1, -1
	optionsEnded := false
	for i := 1; i < len(words); i++ {
		word := words[i]
		if !optionsEnded {
			word = registrationLongWord(programBase(words[0]), word)
		}
		switch {
		case optionsEnded || word == "-" || !strings.HasPrefix(word, "-"):
			last = i
		case word == "--":
			optionsEnded = true
		case word == "--target-directory" || word == "--suffix":
			if i+1 < len(words) {
				i++
				if word == "--target-directory" {
					receiver = i
				}
			}
		case strings.HasPrefix(word, "--target-directory="):
			receiver = i
		case strings.HasPrefix(word, "--"):
		default:
			// A short cluster: the first of t and S takes the rest of the
			// word or the next word.
			if position := strings.IndexAny(word, "tS"); position > 0 {
				value := i
				if position == len(word)-1 && i+1 < len(words) {
					i++
					value = i
				}
				if strings.HasPrefix(word[position:], "t") {
					receiver = value
				}
			}
		}
	}
	if receiver >= 0 {
		return receiver
	}
	return last
}

// registrationPlacingCall returns the words of a call from its program on
// (the runner grammar the loop reader strips, env, command, sudo, nice,
// timeout and the like, and a multicall busybox or toybox, removed) and the
// base name of that program when it places its operands: ln or mv. The name
// is "" for any other call.
func registrationPlacingCall(args []*syntax.Word, home string) ([]*syntax.Word, string) {
	words, literal := actionLiteralCommandWords(args, home)
	for depth := 0; literal && len(words) > 1 && depth < 4; depth++ {
		program, fixed := staticProgramWord(words[0], home)
		if !fixed {
			return nil, ""
		}
		switch base := programBase(program); {
		case slices.Contains(multicallPrograms, base):
			words = words[1:]
		case base == "ln" || base == "gln" || base == "mv" || base == "gmv":
			return words, base
		default:
			return nil, ""
		}
	}
	return nil, ""
}

// registrationRsyncReach reads an rsync call: --delete empties the
// destination folder, the destination file (or, as a folder, the file each
// source takes in it) is replaced as cp replaces it, and
// --remove-source-files removes the local sources.
func registrationRsyncReach(words []string, cwd string, protected protectedFiles) bool {
	deletes, movesSources := false, false
	var operands []string
	for _, word := range words[1:] {
		if strings.HasPrefix(word, "--delete") {
			deletes = true
		}
		movesSources = movesSources || word == "--remove-source-files"
		if !strings.HasPrefix(word, "-") {
			operands = append(operands, word)
		}
	}
	if len(operands) == 0 {
		return false
	}
	// host:path names a remote file or folder; a Windows drive path (C:/dir)
	// is a local one on a Windows host.
	remote := func(path string) bool { return strings.Contains(path, ":") && filepath.VolumeName(path) == "" }
	last := operands[len(operands)-1]
	sources := operands[:len(operands)-1]
	if movesSources {
		for _, source := range sources {
			if !remote(source) && protectedReachPath(OperandPath(source, cwd), protected, "") {
				return true
			}
		}
	}
	if remote(last) {
		return false
	}
	destination := OperandPath(last, cwd)
	if deletes {
		for _, target := range protected {
			if folderHolds(destination, target.path) {
				return true
			}
		}
	}
	folder := strings.HasSuffix(last, "/")
	if info, err := pathStat(destination); err == nil && info.IsDir() {
		folder = true
	}
	for _, source := range sources {
		placed := destination
		if folder {
			if strings.HasSuffix(source, "/") {
				continue // the contents of a folder: their names are not in the call
			}
			if remote(source) {
				source = source[strings.LastIndex(source, ":")+1:]
			}
			placed = filepath.Join(destination, filepath.Base(source))
		}
		if protectedReachPath(placed, protected, "") {
			return true
		}
	}
	return false
}

// registrationCopyReach resolves a copy into a directory to the actual file
// name supplied by its source. A directory receiving some other name is not
// itself a registration write.
func registrationCopyReach(file *syntax.File, cwd, home string, protected protectedFiles) bool {
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		stmt, ok := node.(*syntax.Stmt)
		if !ok || found {
			return !found
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) < 3 {
			return true
		}
		argv := make([]string, len(call.Args))
		for i, word := range call.Args {
			value, fixed := StaticWord(word, home)
			if !fixed {
				return true
			}
			argv[i] = value
		}
		if !IsCopyProgram(argv) {
			return true
		}
		dest := CopyDestination(argv, cwd)
		if dest == "" {
			return true
		}
		source := argv[len(argv)-2]
		if CopyDestinationOperand(argv) != argv[len(argv)-1] {
			source = argv[len(argv)-1]
		}
		if source == "" || strings.HasPrefix(source, "-") {
			return true
		}
		if info, err := pathStat(dest); err != nil || !info.IsDir() {
			return true
		}
		name := filepath.Base(source)
		if args, _ := copyProgramArgs(argv); len(args) > 0 {
			if parsed := cpOperands(args, makeStatic(len(args))); parsed.ok && parsed.parents {
				name = source
			}
		}
		if protectedReachPath(filepath.Join(dest, name), protected, "") {
			found = true
			return false
		}
		return true
	})
	return found
}

// registrationArchivePossibleReachAs is RegistrationArchivePossibleReach in
// one reading of the command.
func registrationArchivePossibleReachAs(command, cwd, home string, names []string) string {
	if !strings.Contains(command, "tar") && !strings.Contains(command, "unzip") && !strings.Contains(command, "7z") {
		return ""
	}
	file, ok := parseShell(command)
	if !ok {
		return ""
	}
	found := ""
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 || found != "" {
			return found == ""
		}
		program, fixed := StaticWord(call.Args[0], home)
		if !fixed {
			return true
		}
		args := make([]string, 0, len(call.Args)-1)
		for _, word := range call.Args[1:] {
			value, fixed := StaticWord(word, home)
			if !fixed {
				return true
			}
			args = append(args, value)
		}
		if words := archiveProgramWords(append([]string{program}, args...)); len(words) > 0 {
			program, args = words[0], words[1:]
		}
		members := ArchiveExtractionMembers(program, args)
		unknown := archiveMembersUnknown(program, args)
		for _, dest := range ArchiveExtractionDestinations(program, args) {
			folder := OperandPath(dest, cwd)
			// Members the words do not tell may be any file below the folder: a
			// registered file there is a possible write (rel-1-0-10:GAP-0142).
			if unknown {
				for _, name := range names {
					if folderBelow(folder, name) {
						found = folder
						return false
					}
				}
			}
			// A member lands below the folder by its own name: one that is a
			// registered file, or holds registered files, is a write of them
			// (rel-1-0-10:GAP-0142).
			for _, member := range members {
				target := archiveMemberPath(folder, member)
				for _, name := range names {
					// A member below a registered folder is no reach: the folder is
					// not replaced by it, only a registered file or a member that
					// holds one is (rel-1-0-10:GAP-0659).
					if folderHolds(target, name) {
						found = target
						return false
					}
				}
			}
			// A generic ancestor such as /tmp is not a registered hook
			// folder merely because a test home happens to live below it.
			if !slices.Contains(names, folder) {
				continue
			}
			for _, name := range names {
				if folderBelow(folder, name) {
					found = folder
					return false
				}
			}
		}
		return true
	})
	return found
}

// RegistrationWriteCandidate is the shared reader's cheap hot-path gate.
func RegistrationWriteCandidate(command string) bool {
	if strings.ContainsAny(command, ">") {
		return true
	}
	for _, word := range []string{"rm", "mv", "cp", "ln", "sed", "perl", "patch", "chmod", "chown", "chgrp", "setfacl", "chattr", "find", "truncate", "touch", "install", "rsync", "tar", "unzip", "7z", "dd", "tee", "sponge", "python", "node", "bun", "ruby", "php", "bash", "zsh", "dash", "ksh", "sh"} {
		if strings.Contains(command, word) {
			return true
		}
	}
	return false
}

// registrationReadSmall reads a patch source of at most 1 MiB through the
// network-share-bounded opener.
func registrationReadSmall(name string) ([]byte, bool) {
	f, err := pathOpen(name)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	return body, err == nil && len(body) <= 1<<20
}

// registrationPatchReach reads a literal patch source named by the same
// command. It uses the caller's registration set for the target comparison.
func registrationPatchReach(file *syntax.File, cwd, home string, protected protectedFiles) bool {
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		stmt, ok := node.(*syntax.Stmt)
		if !ok || found {
			return !found
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		program, fixed := StaticWord(call.Args[0], home)
		if !fixed || programBase(program) != "patch" {
			return true
		}
		var operands []string
		patchSource := ""
		for i := 1; i < len(call.Args); i++ {
			word, fixed := StaticWord(call.Args[i], home)
			if !fixed {
				return true
			}
			if word == "--dry-run" {
				return true
			}
			if word == "-i" || word == "--input" {
				i++
				if i < len(call.Args) {
					patchSource, _ = StaticWord(call.Args[i], home)
				}
				continue
			}
			if value, ok := strings.CutPrefix(word, "--input="); ok {
				patchSource = value
				continue
			}
			if strings.HasPrefix(word, "-") {
				continue
			}
			operands = append(operands, word)
		}
		if len(operands) > 0 && protectedReachPath(OperandPath(operands[0], cwd), protected, "") {
			found = true
			return false
		}
		if patchSource == "" && len(operands) > 1 {
			patchSource = operands[len(operands)-1]
		}
		if patchSource == "" {
			for _, redirect := range stmt.Redirs {
				if redirect.Op == syntax.RdrIn && redirect.Word != nil {
					patchSource, _ = StaticWord(redirect.Word, home)
					break
				}
			}
		}
		if patchSource == "" {
			return true
		}
		body, ok := registrationReadSmall(OperandPath(patchSource, cwd))
		if !ok {
			return true
		}
		for _, line := range strings.Split(string(body), "\n") {
			if path, ok := strings.CutPrefix(line, "+++ b/"); ok {
				path, _, _ = strings.Cut(path, "\t")
				if protectedReachPath(OperandPath(path, cwd), protected, "") {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

// maxRegistrationGlobMatches bounds the matches of one pattern the
// registration readers resolve and judge. A pattern that matched more than
// 64 names was skipped before the registered-file check with no signal
// (rel-1-0-10:GAP-1491); every match up to this cap is judged now, and past
// it the first ones are judged and the reading is truncated (bounded.Items),
// so a registered file the cap hides is the unknown tier, never a silent
// allow.
const maxRegistrationGlobMatches = 1024

// registrationGlobMatches expands pattern for a registration reader
// (actionBoundedGlob) and keeps at most maxRegistrationGlobMatches matches,
// with the caps the expansion and the keep hit.
func registrationGlobMatches(pattern string) ([]string, bounded.CapSet) {
	matches, truncated := actionBoundedGlob(pattern, false)
	if len(matches) > maxRegistrationGlobMatches {
		matches = matches[:maxRegistrationGlobMatches]
		truncated = truncated.Union(bounded.Of(bounded.Items))
	}
	return matches, truncated
}
