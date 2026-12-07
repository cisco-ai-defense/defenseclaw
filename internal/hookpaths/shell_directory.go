// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"mvdan.cc/sh/v3/syntax"
)

// DirectoryFactPrefix carries the physical directory observed by the hook
// for a logical shell directory. A question mark means it was not readable.
const DirectoryFactPrefix = "\x00directory:"

type shellDirectoryState struct {
	logical, physical string
	known             bool
	changed           bool
	stack             []string // top of the directory stack is last
}

func (s shellDirectoryState) clone() shellDirectoryState {
	s.stack = slices.Clone(s.stack)
	return s
}

// merge joins the state after a branch that may or may not have run. A
// directory or stack the branch changed is no longer known.
func (s *shellDirectoryState) merge(branch shellDirectoryState) {
	if branch.logical != s.logical || branch.known != s.known {
		s.known, s.changed = false, true
	}
	if !slices.Equal(branch.stack, s.stack) {
		s.stack, s.changed = nil, true
	}
}

// ShellDirectoryWriteOperands follows shell directory changes through statement
// bodies. A branch or subshell gets its own directory state. unknown reports a
// write that may name authorized_keys after an unresolved directory change.
func ShellDirectoryWriteOperands(command, cwd, home string, directoryFacts map[string]string, record, strict bool) (operands []RedirectOccurrence, unknown bool) {
	return shellDirectoryWriteOperandsWithFile(command, cwd, home, directoryFacts, record, strict, false, nil, nil)
}

// GuestShellDirectoryWriteOperands is the strict ShellDirectoryWriteOperands
// of a call that runs in a Linux sandbox guest (a Substrate actor) whose
// files this gateway cannot open. The walk places the guest's folders by the
// Linux guest layout on every gateway OS: the guest's home, /home, /tmp and
// /var/tmp need a directory fact, and no folder is resolved on a gateway host
// that is not Linux (nor Windows, which spells no POSIX folder), whose own
// /tmp, /etc and /var (links into /private on macOS) say nothing of the
// guest's. A macOS gateway read the guest's
// cd /tmp && eval '... > $x' as an ordinary write where a Linux gateway fails
// it closed (rel-1-0-10:GAP-2203).
func GuestShellDirectoryWriteOperands(command, cwd, home string, directoryFacts map[string]string) (operands []RedirectOccurrence, unknown bool) {
	return shellDirectoryWriteOperandsWithFile(command, cwd, home, directoryFacts, false, true, true, nil, nil)
}

// GuestStaticDirectoryWriteOperands places concrete writes in the guest
// namespace without requiring a directory fact. Only exact protected names
// from this result may confirm a finding; its unknown result is deliberately
// ignored because the host-side strict walk owns that decision.
func GuestStaticDirectoryWriteOperands(command, cwd, home string) []RedirectOccurrence {
	operands, _ := shellDirectoryWriteOperandsWithFile(command, cwd, home, nil, false, false, true, nil, nil)
	return operands
}

// shellDirectoryWriteOperandsWithFile reuses a previously parsed command
// while preserving the same directory and literal-writer walk. parsedOut
// reports whether the shared shell parser accepted the command, so a client
// describing the same call can reuse that result when the command has no
// output redirect. linuxGuest places folders by the Linux guest layout
// (GuestShellDirectoryWriteOperands).
func shellDirectoryWriteOperandsWithFile(command, cwd, home string, directoryFacts map[string]string, record, strict, linuxGuest bool, parsedOut *bool, file *syntax.File) (operands []RedirectOccurrence, unknown bool) {
	parsed := file != nil
	if !parsed {
		file, parsed = parseShell(command)
	}
	if parsedOut != nil {
		*parsedOut = parsed
	}
	if !parsed || !filepath.IsAbs(cwd) {
		return nil, false
	}
	physical := func(logical string) (string, bool) {
		key := DirectoryFactPrefix + logical
		// A guest's /proc/self/root/tmp is its /tmp and needs the same
		// directory fact on every gateway OS (rel-1-0-10:GAP-2228).
		named := logical
		if linuxGuest {
			named = GuestOwnRootPath(logical)
		}
		if !record && directoryFacts != nil {
			if value, present := directoryFacts[key]; present {
				return value, filepath.IsAbs(value)
			}
		}
		if !record && strict && directoryFactRequired(named, home, linuxGuest) {
			return "", false
		}
		if linuxGuest && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
			// The guest's folder, not this POSIX host's of the same name
			// (on macOS /etc and /var are links into /private): placed as
			// written, as a Linux gateway, whose same-named system folders
			// are no links, places it (rel-1-0-10:GAP-2203). A Windows host
			// spells no POSIX folder, so its walk is left as it was.
			// The guest's own root link (/proc/self/root) is its /, as a
			// Linux gateway reads its own (rel-1-0-10:GAP-2223).
			placed := GuestOwnRootPath(logical)
			if guestOtherProcessFolder(placed) {
				return "", false
			}
			return placed, true
		}
		value, ok := ResolveWriteTarget(logical)
		if record && directoryFacts != nil {
			if ok {
				directoryFacts[key] = value
			} else {
				directoryFacts[key] = "?"
			}
		}
		return value, ok
	}
	// directory is expanded: StaticWord already read an unquoted ~ or ~/
	// from home, so a ~ left here was quoted and names a directory called ~
	// (RV-c7-1); env --chdir=~/x does not expand it either.
	setDirectory := func(s *shellDirectoryState, directory string, physicalMode bool) {
		absolute := filepath.IsAbs(directory)
		if linuxGuest {
			// Retain link-boundary dot steps until the guest path is folded.
			if absolute {
				s.logical = directory
			} else {
				s.logical = s.logical + string(filepath.Separator) + directory
			}
		} else if absolute {
			s.logical = filepath.Clean(directory)
		} else if directory != "" && os.IsPathSeparator(directory[0]) && filepath.IsAbs(s.logical) {
			// A rooted Windows name with no drive (cd /tmp) is on the
			// volume of the folder, as OperandPath places it for every
			// other reader of the command (the link walk and its copy
			// scopes, the directory stack). Joined below the folder, a
			// write after such a cd missed the copy scope the link walk
			// keyed on the volume and an unread link was allowed
			// (rel-1-0-10:GAP-2303).
			s.logical = filepath.Clean(OperandPath(directory, s.logical))
		} else {
			s.logical = filepath.Join(s.logical, directory)
		}
		wasKnown := s.known
		s.physical, s.known = physical(s.logical)
		s.known = s.known && (absolute || wasKnown)
		if physicalMode && s.known {
			s.logical = s.physical
		}
		s.changed = true
	}
	state := shellDirectoryState{logical: filepath.Clean(cwd)}
	state.physical, state.known = physical(state.logical)
	var safety []RedirectOccurrence
	if strings.Contains(command, ">") {
		// This list is consulted only for output redirects. Literal writers
		// still need the directory walk when the command has no redirect.
		safety = SafeShellRedirectOccurrencesWithFacts(command, cwd, home, directoryFacts)
	}
	redirectIndex := 0
	functions := map[string]*syntax.Stmt{}
	// Function calls are expanded at each call site with the caller's
	// directory. The depth and the statements read inside bodies are bounded,
	// so nested fan-out stays linear; past either bound a body that may write
	// or change directory is unknown.
	functionDepth, functionStatements := 0, 0
	// The statement readings of the walk (write): the same statement text
	// read in the same folder, while the hook call's state is as it was, has
	// the same literal writes and facts. After a program word that is not
	// static ($C), every later statement is read anew; an 8 KB loop of $C and
	// : statements parsed and analyzed each again (FIX-F3PERF).
	readings := map[shellDirectoryReadingKey]shellDirectoryReading{}
	// The walk runs in one goroutine, so in one hook call (none: a fixed
	// state): it looks the call up once, not twice per statement.
	call := currentHookCall()
	callState := func() CallState {
		if call == nil {
			return CallState{}
		}
		return call.state()
	}
	var walkList func([]*syntax.Stmt, *shellDirectoryState)
	var walk func(*syntax.Stmt, *shellDirectoryState)
	write := func(stmt *syntax.Stmt, s *shellDirectoryState) {
		if !s.changed && len(stmt.Redirs) == 0 {
			// Before a directory change, this walk can contribute only
			// output redirects to the later safety index.
			return
		}
		// The command substitution of a word runs in another shell. Only the
		// statement's own redirects belong to this directory state.
		var rendered bytes.Buffer
		if syntax.NewPrinter().Print(&rendered, stmt) != nil {
			unknown = true
			return
		}
		statement := rendered.String()
		redirects := make([]string, 0, len(stmt.Redirs))
		// The redirect safety list is keyed in the starting directory.
		keys := make([]string, 0, len(stmt.Redirs))
		for _, redirect := range stmt.Redirs {
			switch redirect.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
			default:
				continue
			}
			name, ok := StaticWord(redirect.Word, home)
			if !ok {
				// After a directory change the walk cannot follow, a target
				// built at run time may be authorized_keys in whatever folder
				// the shell reached. One whose last element is fixed text
				// naming another file ("$LOCK_DIR/pid") names that file
				// wherever it lies: like a static relative name below, it is
				// unknown only when that name is an authorized-keys file (or,
				// for a run-time target, an SSH control file)
				// (rel-1-0-10:GAP-1050: a lock script after a dynamic eval).
				// A target spelled from the root (/tmp/check.$$) opens the
				// same file in every directory: the directory change does not
				// make it unknown. The readers of dynamic targets judge it as
				// they do with no directory change (rel-1-0-10:GAP-0839).
				if s.changed && (!s.known && !shellWordFixedOrdinaryBase(redirect.Word) ||
					sameShellDirectory(s.physical, filepath.Join(home, ".ssh"))) &&
					!rootLiteralWord(redirect.Word) {
					unknown = true
				}
				continue
			}
			if s.changed && !s.known && !filepath.IsAbs(name) &&
				!strings.HasPrefix(name, "~/") && shellAuthorizedKeysBase(name) {
				unknown = true
			}
			placed := OperandPath(name, s.logical)
			if linuxGuest && !filepath.IsAbs(name) && strings.Contains(s.logical, "/proc/") {
				// OperandPath cleans dot-dot before the guest root link is
				// folded. Keep this relative write raw through that link.
				placed = s.logical + string(filepath.Separator) + name
			}
			redirects = append(redirects, placed)
			keys = append(keys, OperandPath(name, cwd))
		}
		if !s.changed {
			redirectIndex += len(redirects)
			return
		}
		key := shellDirectoryReadingKey{statement: statement, logical: s.logical, call: callState()}
		reading, read := readings[key]
		if !read {
			reading.literals, reading.copies = LiteralWriteOperandsWithCopies(statement, s.logical, home)
			reading.facts = analyzeAtHookFolder(actionfacts.Input{Tool: "Bash", Command: statement, CWD: s.logical, ActiveHome: home})
			if callState() == key.call {
				readings[key] = reading
			}
		}
		literals, literalCopies, facts := reading.literals, reading.copies, reading.facts
		ownCopies := make(map[string]int, len(literalCopies))
		for _, literal := range literalCopies {
			ownCopies[literal]++
		}
		writes := make([]RedirectOccurrence, 0, len(redirects)+len(literals))
		for i, redirect := range redirects {
			occurrence := RedirectOccurrence{Path: redirect}
			// A function body or eval text can list a redirect the plain
			// walk does not; only the same operand inherits its safety.
			if redirectIndex < len(safety) && safety[redirectIndex].Path == keys[i] {
				occurrence.Safe = safety[redirectIndex].Safe
				occurrence.Absolute = safety[redirectIndex].Absolute
			}
			redirectIndex++
			writes = append(writes, occurrence)
		}
		for _, literal := range literals {
			own := ownCopies[literal] > 0
			if own {
				ownCopies[literal]--
			}
			writes = append(writes, RedirectOccurrence{Path: literal, OwnCopy: own})
		}
		// A plain mv onto an existing link to a file replaces the link entry
		// and writes neither file, as without the directory change: judge
		// that destination by its entry (GAP-2559, actionPlainMoveOntoLink).
		// The hook client (record) still lists it: its map describes the
		// entry for a gateway that cannot read the link (GAP-2558).
		var movedOntoLinks map[string]bool
		if s.known && !record {
			movedOntoLinks = movedOntoLinkEntries(facts)
		}
		for _, candidate := range facts.Paths {
			if candidate.Access != actionfacts.PathAccessWrite && candidate.Access != actionfacts.PathAccessAppend {
				continue
			}
			if directoryCreationFact(facts, candidate) {
				// mkdir makes a directory entry: it writes no file and
				// follows no link at its operand to one, and the same call
				// without a directory change is no write operand
				// (rel-1-0-6:GAP-0260).
				continue
			}
			target := candidate.Resolved
			if target == "" {
				target = candidate.Normalized
			}
			// The facts spell a Windows path with slashes (C:/...), the file
			// system and the gateway with backslashes: a copy destination
			// after a directory change listed as C:\h/proj-bak never matched
			// the link list of the copy and blocked (rel-1-0-4:GAP-2579).
			target = filepath.FromSlash(target)
			// The facts spell a Windows path with slashes (and Git Bash a
			// drive /c/...); the entry list keys the file system name.
			if moved := PlainMovePath(target); movedOntoLinks[moved] {
				if parent, ok := ResolveWriteTarget(filepath.Dir(moved)); ok &&
					!protectedEntry(filepath.Join(parent, filepath.Base(moved)), newProtectedFiles(home), filepath.Join(home, ".ssh")) {
					continue
				}
			}
			if raw, ok := RawDotDotOperandForFact(candidate, s.logical); ok {
				target = raw
			}
			if !filepath.IsAbs(target) && candidate.Value != "" &&
				!strings.HasPrefix(candidate.Value, "/") &&
				!strings.ContainsAny(candidate.Value, "*?[]$`~\x00\r\n") {
				target = OperandPath(candidate.Value, s.logical)
			}
			if target != "" && filepath.IsAbs(target) {
				if slices.Contains(redirects, target) && pathFactIsRedirect(candidate, facts.Commands) {
					continue
				}
				// A copy call writing its own destination, as the gateway reads
				// the path facts of the whole command (GAP-2579). The facts
				// spell a Windows drive path with slashes, the destination
				// with backslashes (rel-1-0-4:GAP-2579 Windows leg).
				own := false
				for _, command := range facts.Commands {
					if command.ID == candidate.CommandID {
						own = IsCopyProgram(command.Argv) &&
							linksDrivePath(target) == linksDrivePath(CopyDestination(command.Argv, s.logical))
						break
					}
				}
				writes = append(writes, RedirectOccurrence{Path: target, OwnCopy: own})
			}
		}
		if s.known {
			for i, item := range writes {
				if strings.HasPrefix(item.Path, s.logical+string(filepath.Separator)) {
					writes[i].Path = OperandPath(strings.TrimPrefix(item.Path, s.logical+string(filepath.Separator)), s.physical)
				}
			}
		} else {
			for _, item := range writes {
				if strings.HasPrefix(item.Path, s.logical+string(filepath.Separator)) &&
					shellAuthorizedKeysBase(item.Path) {
					unknown = true
				}
			}
		}
		operands = append(operands, writes...)
	}
	change := func(call *syntax.CallExpr, s *shellDirectoryState) bool {
		program, arg, ok := shellCommandWord(call, home)
		if !ok {
			// A program word that is not static may be cd.
			if len(call.Args) > 0 {
				s.known, s.changed, s.stack = false, true, nil
			}
			return false
		}
		if program == "eval" || program == "source" || program == "." {
			s.changed = true
			script, static := "", program == "eval"
			for _, word := range call.Args[arg:] {
				value, ok := StaticWord(word, home)
				static = static && ok
				script += " " + value
			}
			if file, parsed := parseShell(script); static && parsed {
				walkList(file.Stmts, s)
			} else {
				s.known, s.stack = false, nil
			}
			return false
		}
		if program != "cd" && program != "pushd" && program != "popd" {
			return false
		}
		s.changed = true
		unmodeled := func() { s.known = false; s.stack = nil }
		physicalMode, noChange, endOptions := false, false, false
		for arg < len(call.Args) {
			option, static := StaticWord(call.Args[arg], home)
			if !static {
				break
			}
			if option == "--" {
				arg++
				endOptions = true
				break
			}
			if program == "pushd" && option == "-n" || program == "popd" && option == "-n" {
				noChange = true
				arg++
				continue
			}
			if program == "cd" && len(option) > 1 && option[0] == '-' && strings.Trim(option[1:], "PLe@") == "" {
				for _, flag := range option[1:] {
					if flag == 'P' {
						physicalMode = true
					} else if flag == 'L' {
						physicalMode = false
					}
				}
				arg++
				continue
			}
			break
		}
		if program == "popd" {
			if arg < len(call.Args) {
				option, static := StaticWord(call.Args[arg], home)
				index, valid := shellStackIndex(option, len(s.stack))
				if !static || !valid || arg+1 != len(call.Args) {
					unmodeled()
					return true
				}
				if index == 0 {
					index = 1
				}
				at := len(s.stack) - index
				if at < 0 {
					unmodeled()
					return true
				}
				if !noChange && index == 1 {
					setDirectory(s, s.stack[at], false)
				}
				s.stack = append(s.stack[:at], s.stack[at+1:]...)
				return true
			}
			if len(s.stack) == 0 {
				unmodeled()
				return true
			}
			next := s.stack[len(s.stack)-1]
			s.stack = s.stack[:len(s.stack)-1]
			if !noChange {
				setDirectory(s, next, false)
			}
			return true
		}
		if program == "pushd" && arg == len(call.Args) {
			if len(s.stack) == 0 {
				unmodeled()
				return true
			}
			top := len(s.stack) - 1
			next := s.stack[top]
			s.stack[top] = s.logical
			if !noChange {
				setDirectory(s, next, false)
			}
			return true
		}
		if program == "cd" && arg == len(call.Args) {
			if home == "" {
				unmodeled()
			} else {
				setDirectory(s, home, physicalMode)
			}
			return true
		}
		if arg+1 != len(call.Args) {
			unmodeled()
			return true
		}
		directory, static := StaticWord(call.Args[arg], home)
		if !static {
			unmodeled()
			return true
		}
		if !endOptions && len(directory) > 1 && directory[0] == '-' {
			_, stackIndex := shellStackIndex(directory, len(s.stack))
			if program != "pushd" || !stackIndex {
				unmodeled()
				return true
			}
		}
		if program == "pushd" {
			if index, valid := shellStackIndex(directory, len(s.stack)); valid {
				if index == 0 {
					return true
				}
				at := len(s.stack) - index
				if at < 0 {
					unmodeled()
					return true
				}
				next := s.stack[at]
				if !noChange {
					s.stack = append(s.stack[:at], s.stack[at+1:]...)
					s.stack = append(s.stack, s.logical)
					setDirectory(s, next, false)
				}
				return true
			}
			previous, previousPhysical, previousKnown := s.logical, s.physical, s.known
			setDirectory(s, directory, false)
			if noChange {
				stackEntry := s.logical
				s.logical = previous
				s.physical, s.known = previousPhysical, previousKnown
				s.stack = append(s.stack, stackEntry)
			} else {
				s.stack = append(s.stack, previous)
			}
			return true
		}
		if directory == "-" {
			unmodeled()
			return true
		}
		setDirectory(s, directory, physicalMode)
		return true
	}
	walkList = func(stmts []*syntax.Stmt, s *shellDirectoryState) {
		for _, stmt := range stmts {
			walk(stmt, s)
		}
	}
	walk = func(stmt *syntax.Stmt, s *shellDirectoryState) {
		if stmt == nil {
			return
		}
		if functionDepth > 0 {
			functionStatements++
		}
		if stmt.Background {
			child := s.clone()
			copyStmt := *stmt
			copyStmt.Background = false
			walk(&copyStmt, &child)
			return
		}
		switch cmd := stmt.Cmd.(type) {
		case *syntax.BinaryCmd:
			if cmd.Op == syntax.Pipe || cmd.Op == syntax.PipeAll {
				left, right := s.clone(), s.clone()
				walk(cmd.X, &left)
				walk(cmd.Y, &right)
			} else {
				walk(cmd.X, s)
				walk(cmd.Y, s)
			}
		case *syntax.Subshell:
			child := s.clone()
			walkList(cmd.Stmts, &child)
		case *syntax.Block:
			walkList(cmd.Stmts, s)
		case *syntax.IfClause:
			walkList(cmd.Cond, s)
			thenState := s.clone()
			walkList(cmd.Then, &thenState)
			if cmd.Else != nil {
				elseState := s.clone()
				walk(&syntax.Stmt{Cmd: cmd.Else}, &elseState)
				s.merge(elseState)
			}
			s.merge(thenState)
		case *syntax.WhileClause:
			walkList(cmd.Cond, s)
			body := s.clone()
			walkList(cmd.Do, &body)
			s.merge(body)
		case *syntax.ForClause:
			body := s.clone()
			walkList(cmd.Do, &body)
			s.merge(body)
		case *syntax.CaseClause:
			for _, item := range cmd.Items {
				branch := s.clone()
				walkList(item.Stmts, &branch)
				s.merge(branch)
			}
		case *syntax.TimeClause:
			walk(cmd.Stmt, s)
		case *syntax.CoprocClause:
			child := s.clone()
			walk(cmd.Stmt, &child)
		case *syntax.FuncDecl:
			if cmd.Name != nil && cmd.Body != nil {
				functions[cmd.Name.Value] = cmd.Body
			}
		case *syntax.CallExpr:
			// Resolve the invoked word before unwrapping builtin or command:
			// either name may itself be a shell function, while a real
			// wrapper does not invoke a function of its wrapped name.
			name, static := "", false
			if len(cmd.Args) > 0 {
				name, static = staticProgramWord(cmd.Args[0], home)
			}
			if static && functions[name] != nil {
				if functionDepth < 8 && functionStatements < maxFunctionStatements {
					functionDepth++
					walk(functions[name], s)
					functionDepth--
				} else if !recursiveSelfCallsOnly(functions[name], name, home) {
					s.known, s.changed = false, true
					unknown = true
				}
				write(stmt, s)
				break
			}
			if change(cmd, s) {
				break
			}
			if directory, inner, tail, recognized := shellEnvChdir(cmd, home); recognized {
				child := s.clone()
				if directory == "" {
					child.known = false
					child.changed = true
				} else {
					setDirectory(&child, directory, false)
				}
				if inner != "" {
					if file, ok := parseShell(inner); ok {
						walkList(file.Stmts, &child)
					}
				} else if tail != nil {
					walk(&syntax.Stmt{Cmd: tail}, &child)
				}
			} else if body := literalShellCallBody(cmd, home); body != "" {
				// A literal sh -c body runs in a subshell: its directory
				// changes end with it and its writes are read in the
				// directories it stands in (GAP-2602).
				if file, ok := parseShell(body); ok {
					child := s.clone()
					walkList(file.Stmts, &child)
				}
			}
			write(stmt, s)
		default:
			// An unmodeled command, such as a function definition, may change
			// the directory later. Its redirects are still inspected using the
			// state at this point.
			if cmd != nil {
				syntax.Walk(cmd, func(node syntax.Node) bool {
					if call, ok := node.(*syntax.CallExpr); ok {
						if program, _, static := shellCommandWord(call, home); !static ||
							program == "cd" || program == "pushd" || program == "popd" ||
							program == "eval" || program == "source" || program == "." {
							s.known, s.changed, s.stack = false, true, nil
						}
					}
					return true
				})
			}
			write(stmt, s)
		}
	}
	walkList(file.Stmts, &state)
	return operands, unknown
}

// shellDirectoryReadingKey is one statement reading of the directory walk:
// the statement's text, the folder it is read in, and the hook call's state
// when it was read (a reading that changed that state is not kept).
type shellDirectoryReadingKey struct {
	statement, logical string
	call               CallState
}

// shellDirectoryReading is what the walk reads of one statement: its literal
// writes, the copies among them, and its facts. The walk only reads them.
type shellDirectoryReading struct {
	literals, copies []string
	facts            actionfacts.Facts
}

// maxFunctionStatements bounds the statements read inside function bodies
// for one command.
const maxFunctionStatements = 4096

// A body made only of calls to itself cannot produce a file write or change
// the working directory when the bounded walk reaches its limit.
func recursiveSelfCallsOnly(body *syntax.Stmt, name, home string) bool {
	if body == nil {
		return false
	}
	safe := true
	syntax.Walk(body, func(node syntax.Node) bool {
		if !safe {
			return false
		}
		switch item := node.(type) {
		case *syntax.CallExpr:
			program, _, static := shellCommandWord(item, home)
			safe = static && program == name && len(item.Assigns) == 0
		case *syntax.Redirect, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.FuncDecl:
			safe = false
		}
		return safe
	})
	return safe
}

// shellCommandWord returns the program a call runs in this shell after builtin
// and command prefixes, and the index of its first argument. ok is false when
// the program word is not static. command -v and -V only describe a program.
func shellCommandWord(call *syntax.CallExpr, home string) (program string, arg int, ok bool) {
	for arg < len(call.Args) {
		program, ok = staticProgramWord(call.Args[arg], home)
		if !ok {
			return "", arg, false
		}
		arg++
		if program == "builtin" {
			continue
		}
		if program != "command" {
			return program, arg, true
		}
		for arg < len(call.Args) {
			option, static := StaticWord(call.Args[arg], home)
			if !static || len(option) < 2 || option[0] != '-' {
				break
			}
			if strings.ContainsAny(option, "vV") {
				return "command", arg, true
			}
			arg++
		}
	}
	return program, arg, ok
}

// literalShellCallBody is the literal command body of a static sh -c call
// (bash -lc BODY too), or "" for any other call.
func literalShellCallBody(call *syntax.CallExpr, home string) string {
	words := make([]string, len(call.Args))
	static := make([]bool, len(call.Args))
	for i, arg := range call.Args {
		words[i], static[i] = StaticWord(arg, home)
	}
	if len(words) == 0 || !static[0] {
		return ""
	}
	return literalShellBody(programBase(words[0]), words, static)
}

// shellAuthorizedKeysBase reports a name whose last element is an
// authorized-keys file (AuthorizedKeysFiles, or sshd's Windows
// administrators_authorized_keys), compared without case and without the
// trailing dots and spaces Windows drops: a case-insensitive file system
// (macOS, Windows) opens Authorized_Keys as authorized_keys, and Windows
// opens "authorized_keys." as it too.
func shellAuthorizedKeysBase(name string) bool {
	base := strings.ToLower(strings.TrimRight(filepath.Base(name), ". "))
	return base == "administrators_authorized_keys" || slices.Contains(AuthorizedKeysFiles[:], base)
}

// shellWordFixedOrdinaryBase reports a word whose last path element is
// fixed text naming no authorized-keys file: the word's last part is literal
// text (unquoted, single- or double-quoted) holding a slash, and what follows
// the last slash is a plain ASCII file name (letters, digits, '.', '_', '-';
// not "." or ".."), with no expansion, pattern, escape or quote in it. What
// the parts before that slash expand to, the word names a file of that name.
// An authorized-keys name (shellAuthorizedKeysBase) or an SSH control file
// name (SSHControlFiles), in any case and with trailing dots or spaces, is
// never such a name.
func shellWordFixedOrdinaryBase(word *syntax.Word) bool {
	if word == nil || len(word.Parts) == 0 {
		return false
	}
	var text string
	switch part := word.Parts[len(word.Parts)-1].(type) {
	case *syntax.Lit:
		text = part.Value
	case *syntax.SglQuoted:
		if part.Dollar {
			return false
		}
		text = part.Value
	case *syntax.DblQuoted:
		// $"..." is translated through the message catalog at run time.
		if part.Dollar || len(part.Parts) == 0 {
			return false
		}
		lit, ok := part.Parts[len(part.Parts)-1].(*syntax.Lit)
		if !ok {
			return false
		}
		text = lit.Value
	default:
		return false
	}
	slash := strings.LastIndexByte(text, '/')
	if slash < 0 {
		return false
	}
	base := text[slash+1:]
	if base == "" || base == "." || base == ".." {
		return false
	}
	for _, r := range base {
		ordinary := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-'
		if !ordinary {
			return false
		}
	}
	return !shellAuthorizedKeysBase(base) &&
		!slices.Contains(SSHControlFiles[:], strings.ToLower(strings.TrimRight(base, ". ")))
}

func sameShellDirectory(a, b string) bool { return a != "" && filepath.Clean(a) == filepath.Clean(b) }

func shellStackIndex(option string, size int) (int, bool) {
	if len(option) < 2 || option[0] != '+' && option[0] != '-' {
		return 0, false
	}
	n, err := strconv.Atoi(option[1:])
	if err != nil || n < 0 || n > size {
		return 0, false
	}
	if option[0] == '-' {
		n = size - n
	}
	return n, true
}

// shellEnvChdir recognizes env's directory option. The invoked command runs
// in the child directory; redirects on env itself run in the parent's.
func shellEnvChdir(call *syntax.CallExpr, home string) (directory, inner string, tail *syntax.CallExpr, recognized bool) {
	if len(call.Args) < 3 {
		return "", "", nil, false
	}
	program, ok := StaticWord(call.Args[0], home)
	if !ok || program != "env" {
		return "", "", nil, false
	}
	arg := 1
	option, ok := StaticWord(call.Args[arg], home)
	switch {
	case ok && (option == "-C" || option == "--chdir"):
		arg++
		if arg >= len(call.Args) {
			return "", "", nil, true
		}
		directory, _ = StaticWord(call.Args[arg], home)
		arg++
	case ok && strings.HasPrefix(option, "--chdir="):
		directory = strings.TrimPrefix(option, "--chdir=")
		arg++
	case ok && strings.HasPrefix(option, "-C"):
		directory = strings.TrimPrefix(option, "-C")
		arg++
	default:
		return "", "", nil, false
	}
	if arg >= len(call.Args) {
		return directory, "", nil, true
	}
	tail = &syntax.CallExpr{Args: call.Args[arg:]}
	if arg+2 >= len(call.Args) {
		return directory, "", tail, true
	}
	shell, shellOK := StaticWord(call.Args[arg], home)
	flag, flagOK := StaticWord(call.Args[arg+1], home)
	inner, ok = StaticWord(call.Args[arg+2], home)
	if !shellOK || !flagOK || !ok || arg+3 != len(call.Args) ||
		(shell != "sh" && shell != "bash") || flag != "-c" {
		return directory, "", tail, true
	}
	return directory, inner, tail, true
}

// directoryFactRequired reports a folder a strict walk places only by a
// directory fact: on a Linux gateway, and for a Linux sandbox guest on every
// gateway (rel-1-0-10:GAP-2203), the home, /home, /tmp and /var/tmp.
func directoryFactRequired(directory, home string, linuxGuest bool) bool {
	if runtime.GOOS != "linux" && !linuxGuest {
		return false
	}
	for _, root := range []string{home, "/home", "/tmp", "/var/tmp"} {
		if root != "" && (directory == root || strings.HasPrefix(directory, root+string(filepath.Separator))) {
			return true
		}
	}
	return false
}

// guestOtherProcessFolder reports a guest folder below /proc/<pid> (or its
// task/<tid>) that is another process's private entry: the root, cwd and exe
// links and anything below its fd, fdinfo, map_files and ns folders. An
// unprivileged Linux gateway cannot read those (EACCES), so its walk leaves
// the directory unknown and a later write fails closed; the guest walk on a
// gateway host that is not Linux gives the same answer instead of placing
// the folder as written (RV-2203 P2-1, rel-1-0-10:GAP-2203). /proc/<pid>
// itself, its other entries, /proc/self and /proc/thread-self are placed as
// written: a Linux gateway reads them.
func guestOtherProcessFolder(directory string) bool {
	rest, ok := strings.CutPrefix(directory, "/proc/")
	if !ok {
		return false
	}
	parts := strings.Split(rest, "/")
	for len(parts) >= 2 && allDigits(parts[0]) {
		switch parts[1] {
		case "root", "cwd", "exe":
			return true
		case "fd", "fdinfo", "map_files", "ns":
			return len(parts) > 2
		case "task":
			parts = parts[2:]
			continue
		}
		return false
	}
	return false
}

// GuestOwnRootPath folds guest-owned root links while walking the raw path.
// A dot-dot after root stays at the guest root. The suffix after any other
// process link stays raw for the process-link proof.
// (GAP-2223, GAP-2227).
func GuestOwnRootPath(path string) string {
	if !strings.HasPrefix(path, "/") || !strings.Contains(path, "proc") {
		return path
	}
	input := strings.Split(path, "/")
	parts := make([]string, 0, len(input))
	folded := false
	for i := 1; i < len(input); i++ {
		switch input[i] {
		case "", ".":
			continue
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
		default:
			parts = append(parts, input[i])
		}
		if len(parts) == 3 && parts[0] == "proc" &&
			(parts[1] == "self" || parts[1] == "thread-self") && parts[2] == "root" {
			// A dot-dot following this link stays at the guest root.
			parts = parts[:0]
			folded = true
			continue
		}
		if processLinkHead(parts) {
			// A process link owns its raw suffix even before any root fold.
			prefix := "/" + strings.Join(parts, "/")
			if i+1 < len(input) {
				return prefix + "/" + strings.Join(input[i+1:], "/")
			}
			return prefix
		}
	}
	if !folded {
		return path
	}
	return "/" + strings.Join(parts, "/")
}

// directoryCreationFact reports a path fact of a POSIX mkdir call.
func directoryCreationFact(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	for _, command := range facts.Commands {
		if command.ID == candidate.CommandID {
			return command.Program == "mkdir" && command.Dialect == actionfacts.DialectPOSIX
		}
	}
	return false
}

// rootLiteralWord reports a word whose first part is unquoted plain text
// starting at the root (/), so its expansion names a path from the root
// whatever the working directory.
func rootLiteralWord(word *syntax.Word) bool {
	if word == nil || len(word.Parts) == 0 {
		return false
	}
	lit, ok := word.Parts[0].(*syntax.Lit)
	return ok && strings.HasPrefix(lit.Value, "/")
}
