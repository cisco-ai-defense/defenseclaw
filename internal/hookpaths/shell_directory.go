// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"bytes"
	"maps"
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

// ShellDirectoryUnknownCause is why the directory walk reports an unknown
// write. Causes are ordered: the stronger one wins when two meet.
type ShellDirectoryUnknownCause uint8

const (
	// ShellDirectoryUnknownNone: no write is unknown.
	ShellDirectoryUnknownNone ShellDirectoryUnknownCause = iota
	// ShellDirectoryUnknownDynamicProgram: the only thing that may have
	// changed the directory is a program word built at run time ($TOOL run),
	// which is a directory builtin only if its value says so.
	ShellDirectoryUnknownDynamicProgram
	// ShellDirectoryUnknownDirectoryChange: a directory change, or code that
	// may hold one (cd, pushd, popd, eval, source, env -C, a function past the
	// walk's bounds), could not be followed, or the write names an
	// authorized-keys file or stands in ~/.ssh.
	ShellDirectoryUnknownDirectoryChange
)

type shellDirectoryState struct {
	logical, physical string
	known             bool
	changed           bool
	stack             []string // top of the directory stack is last
	// unknownCause is why known is false (none while it is true).
	unknownCause ShellDirectoryUnknownCause
	// assigned holds the variables a plain assignment has certainly set at
	// this point, and programs what the assignments of the text being walked
	// give them (shellProgramNames).
	assigned map[string]bool
	programs *shellProgramNames
}

func (s shellDirectoryState) clone() shellDirectoryState {
	s.stack = slices.Clone(s.stack)
	s.assigned = maps.Clone(s.assigned)
	return s
}

// lose marks the directory and its stack unknown.
func (s *shellDirectoryState) lose(cause ShellDirectoryUnknownCause) {
	s.known, s.changed, s.stack = false, true, nil
	s.unknownCause = max(s.unknownCause, cause)
}

// assign records the variables that assigns certainly sets.
func (s *shellDirectoryState) assign(assigns []*syntax.Assign) {
	for _, assign := range assigns {
		if assign.Name == nil || assign.Naked {
			continue
		}
		if s.assigned == nil {
			s.assigned = map[string]bool{}
		}
		s.assigned[assign.Name.Value] = true
	}
}

// merge joins the state after a branch that may or may not have run. A
// directory or stack the branch changed is no longer known.
func (s *shellDirectoryState) merge(branch shellDirectoryState) {
	cause := max(s.unknownCause, branch.unknownCause)
	if branch.logical != s.logical {
		cause = ShellDirectoryUnknownDirectoryChange
	}
	if branch.logical != s.logical || branch.known != s.known {
		s.known, s.changed = false, true
	}
	if !s.known {
		s.unknownCause = cause
	}
	if !slices.Equal(branch.stack, s.stack) {
		s.stack, s.changed = nil, true
	}
}

// ShellDirectoryWriteOperands follows shell directory changes through statement
// bodies. A branch or subshell gets its own directory state. unknown reports a
// write that may name authorized_keys after an unresolved directory change.
func ShellDirectoryWriteOperands(command, cwd, home string, directoryFacts map[string]string, record, strict bool) (operands []RedirectOccurrence, unknown bool) {
	operands, unknown, _ = ShellDirectoryWriteOperandsWithCause(command, cwd, home, directoryFacts, record, strict)
	return operands, unknown
}

// ShellDirectoryWriteOperandsWithCause is ShellDirectoryWriteOperands with
// the strongest cause of an unknown write.
func ShellDirectoryWriteOperandsWithCause(command, cwd, home string, directoryFacts map[string]string, record, strict bool) (operands []RedirectOccurrence, unknown bool, cause ShellDirectoryUnknownCause) {
	return shellDirectoryWriteOperandsWithFile(command, cwd, home, directoryFacts, record, strict, false, nil, nil)
}

// clientShellDirectoryWrites is the directory walk of the hook client, which
// records the directories it reads in sourceFacts. incomplete reports a walk
// that leaves the client's write map incomplete. A write that is unknown only
// because a program word is built at run time does not: the gateway reads
// that cause itself and grades it (an alert, a block in strict), where an
// incomplete map blocks in every tier. A command that names a protected file
// keeps the incomplete map.
func clientShellDirectoryWrites(command, cwd, home string, sourceFacts map[string]string) (operands []RedirectOccurrence, incomplete bool) {
	operands, unknown, cause := ShellDirectoryWriteOperandsWithCause(command, cwd, home, sourceFacts, true, false)
	return operands, unknown && (cause != ShellDirectoryUnknownDynamicProgram || CommandNamesProtectedFolder(command))
}

// CommandNamesProtectedFolder reports a command whose text, without its
// quotes and backslashes, names the SSH folder, an authorized-keys file or
// the DefenseClaw state folder.
func CommandNamesProtectedFolder(command string) bool {
	text := strings.ToLower(strings.NewReplacer(`"`, "", "'", "", `\`, "").Replace(command))
	return strings.Contains(text, ".ssh") || strings.Contains(text, "authorized_k") ||
		strings.Contains(text, ".defenseclaw")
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
	operands, unknown, _ = shellDirectoryWriteOperandsWithFile(command, cwd, home, directoryFacts, false, true, true, nil, nil)
	return operands, unknown
}

// GuestStaticDirectoryWriteOperands places concrete writes in the guest
// namespace without requiring a directory fact. Only exact protected names
// from this result may confirm a finding; its unknown result is deliberately
// ignored because the host-side strict walk owns that decision.
func GuestStaticDirectoryWriteOperands(command, cwd, home string) []RedirectOccurrence {
	operands, _, _ := shellDirectoryWriteOperandsWithFile(command, cwd, home, nil, false, false, true, nil, nil)
	return operands
}

// shellDirectoryWriteOperandsWithFile reuses a previously parsed command
// while preserving the same directory and literal-writer walk. parsedOut
// reports whether the shared shell parser accepted the command, so a client
// describing the same call can reuse that result when the command has no
// output redirect. linuxGuest places folders by the Linux guest layout
// (GuestShellDirectoryWriteOperands).
func shellDirectoryWriteOperandsWithFile(command, cwd, home string, directoryFacts map[string]string, record, strict, linuxGuest bool, parsedOut *bool, file *syntax.File) (operands []RedirectOccurrence, unknown bool, cause ShellDirectoryUnknownCause) {
	parsed := file != nil
	if !parsed {
		file, parsed = parseShell(command)
	}
	if parsedOut != nil {
		*parsedOut = parsed
	}
	if !parsed || !filepath.IsAbs(cwd) {
		return nil, false, ShellDirectoryUnknownNone
	}
	setUnknown := func(why ShellDirectoryUnknownCause) {
		unknown, cause = true, max(cause, why)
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
		if s.known {
			s.unknownCause = ShellDirectoryUnknownNone
		} else {
			s.unknownCause = ShellDirectoryUnknownDirectoryChange
		}
		if physicalMode && s.known {
			s.logical = s.physical
		}
		s.changed = true
	}
	state := shellDirectoryState{logical: filepath.Clean(cwd), programs: &shellProgramNames{file: file}}
	state.physical, state.known = physical(state.logical)
	if !state.known {
		// The starting folder itself is not placed.
		state.unknownCause = ShellDirectoryUnknownDirectoryChange
	}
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
	// loops counts the loops around the statement. The walk reads a loop body
	// once, but a later turn opens a statement's redirects after the command
	// of the turn before ran: in a loop they are read in the state after the
	// command.
	loops := 0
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
	// write reads the writes of one statement. The shell opens a statement's
	// own redirects before it runs the command, so they belong to opened, the
	// state before it; what the command writes is read in s.
	write := func(stmt *syntax.Stmt, opened, s *shellDirectoryState) {
		if !s.changed && len(stmt.Redirs) == 0 {
			// Before a directory change, this walk can contribute only
			// output redirects to the later safety index.
			return
		}
		// The command substitution of a word runs in another shell. Only the
		// statement's own redirects belong to this directory state.
		var rendered bytes.Buffer
		if syntax.NewPrinter().Print(&rendered, stmt) != nil {
			setUnknown(ShellDirectoryUnknownDirectoryChange)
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
				if opened.changed && !rootLiteralWord(redirect.Word) {
					if sameShellDirectory(opened.physical, filepath.Join(home, ".ssh")) {
						setUnknown(ShellDirectoryUnknownDirectoryChange)
					} else if !opened.known && !shellWordFixedOrdinaryBase(redirect.Word) {
						setUnknown(opened.unknownCause)
					}
				}
				continue
			}
			if opened.changed && !opened.known && !filepath.IsAbs(name) &&
				!strings.HasPrefix(name, "~/") && shellAuthorizedKeysBase(name) {
				setUnknown(ShellDirectoryUnknownDirectoryChange)
			}
			placed := OperandPath(name, opened.logical)
			if linuxGuest && !filepath.IsAbs(name) && strings.Contains(opened.logical, "/proc/") {
				// OperandPath cleans dot-dot before the guest root link is
				// folded. Keep this relative write raw through that link.
				placed = opened.logical + string(filepath.Separator) + name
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
			if opened.logical != s.logical && pathFactIsRedirect(candidate, facts.Commands) {
				// The facts place the statement's redirect in the folder the
				// command left; it was opened in the one before (redirects).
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
		for i, item := range writes {
			at := s
			if i < len(redirects) {
				at = opened
			}
			rest, below := strings.CutPrefix(item.Path, at.logical+string(filepath.Separator))
			if !below {
				continue
			}
			if at.known {
				writes[i].Path = OperandPath(rest, at.physical)
			} else if shellAuthorizedKeysBase(item.Path) {
				setUnknown(ShellDirectoryUnknownDirectoryChange)
			}
		}
		operands = append(operands, writes...)
	}
	change := func(call *syntax.CallExpr, s *shellDirectoryState) bool {
		program, arg, ok := shellCommandWord(call, home)
		if !ok {
			// A program word that is not static may be cd.
			if len(call.Args) > 0 {
				if why := s.runTimeProgram(call.Args[arg:], home); why != ShellDirectoryUnknownNone {
					s.lose(why)
				}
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
				s.lose(ShellDirectoryUnknownDirectoryChange)
			}
			return false
		}
		if program != "cd" && program != "pushd" && program != "popd" {
			return false
		}
		s.changed = true
		unmodeled := func() { s.lose(ShellDirectoryUnknownDirectoryChange) }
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
			previous, previousPhysical, previousKnown, previousCause := s.logical, s.physical, s.known, s.unknownCause
			setDirectory(s, directory, false)
			if noChange {
				stackEntry := s.logical
				s.logical = previous
				s.physical, s.known, s.unknownCause = previousPhysical, previousKnown, previousCause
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
	// walkAnd walks an && list and returns the variables assigned once it
	// ends, whether or not it succeeded: those of its first command. A later
	// command of the list still reads what the ones before it assigned.
	var walkAnd func(*syntax.BinaryCmd, *shellDirectoryState) map[string]bool
	walkAnd = func(list *syntax.BinaryCmd, s *shellDirectoryState) map[string]bool {
		var certain map[string]bool
		if inner, ok := list.X.Cmd.(*syntax.BinaryCmd); ok && inner.Op == syntax.AndStmt &&
			!list.X.Negated && !list.X.Background && len(list.X.Redirs) == 0 {
			if functionDepth > 0 {
				functionStatements++
			}
			certain = walkAnd(inner, s)
		} else {
			walk(list.X, s)
			certain = maps.Clone(s.assigned)
		}
		walk(list.Y, s)
		return certain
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
			} else if cmd.Op == syntax.AndStmt {
				s.assigned = walkAnd(cmd, s)
			} else {
				// The right side runs only after the left one failed, at any
				// of its commands.
				before := maps.Clone(s.assigned)
				walk(cmd.X, s)
				s.assigned = maps.Clone(before)
				walk(cmd.Y, s)
				s.assigned = before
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
				// One of the two branches ran.
				for name := range thenState.assigned {
					if elseState.assigned[name] && !s.assigned[name] {
						if s.assigned == nil {
							s.assigned = map[string]bool{}
						}
						s.assigned[name] = true
					}
				}
			} else if len(cmd.Cond) == 0 {
				// A plain else branch: the caller's state is its own.
				s.assigned = maps.Clone(thenState.assigned)
			}
			s.merge(thenState)
		case *syntax.WhileClause:
			loops++
			walkList(cmd.Cond, s)
			body := s.clone()
			walkList(cmd.Do, &body)
			loops--
			s.merge(body)
		case *syntax.ForClause:
			loops++
			body := s.clone()
			walkList(cmd.Do, &body)
			loops--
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
			if len(cmd.Args) == 0 && len(stmt.Redirs) == 0 {
				// A redirect that fails leaves the variable as it was.
				s.assign(cmd.Assigns)
			}
			opened := s
			if len(stmt.Redirs) > 0 && loops == 0 {
				before := s.clone()
				opened = &before
			}
			if static && functions[name] != nil {
				if functionDepth < 8 && functionStatements < maxFunctionStatements {
					functionDepth++
					before := maps.Clone(s.assigned)
					walk(functions[name], s)
					if len(s.assigned) != len(before) && returnsEarly(functions[name], home) {
						// An assignment after the return may not have run.
						s.assigned = before
					}
					functionDepth--
				} else if !recursiveSelfCallsOnly(functions[name], name, home) {
					s.lose(ShellDirectoryUnknownDirectoryChange)
					setUnknown(ShellDirectoryUnknownDirectoryChange)
				}
				write(stmt, opened, s)
				break
			}
			if change(cmd, s) {
				break
			}
			if directory, inner, tail, recognized := shellEnvChdir(cmd, home); recognized {
				child := s.clone()
				if directory == "" {
					child.lose(ShellDirectoryUnknownDirectoryChange)
				} else {
					setDirectory(&child, directory, false)
				}
				if inner != "" {
					if file, ok := parseShell(inner); ok {
						child.assigned, child.programs = nil, &shellProgramNames{file: file}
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
					child.assigned, child.programs = nil, &shellProgramNames{file: file}
					walkList(file.Stmts, &child)
				}
			}
			write(stmt, opened, s)
		default:
			// An unmodeled command, such as a test or a declaration, may change
			// the directory later. Its redirects are opened before it.
			opened := s
			if len(stmt.Redirs) > 0 && loops == 0 {
				before := s.clone()
				opened = &before
			}
			if declaration, ok := cmd.(*syntax.DeclClause); ok {
				s.assign(declaration.Args)
			}
			if cmd != nil {
				syntax.Walk(cmd, func(node syntax.Node) bool {
					call, ok := node.(*syntax.CallExpr)
					if !ok {
						return true
					}
					program, arg, static := shellCommandWord(call, home)
					if static {
						if shellDirectoryProgram(program) {
							s.lose(ShellDirectoryUnknownDirectoryChange)
						}
					} else if len(call.Args) > 0 {
						// A call of assignments alone runs no program.
						if why := s.runTimeProgram(call.Args[arg:], home); why != ShellDirectoryUnknownNone {
							s.lose(why)
						}
					}
					return true
				})
			}
			write(stmt, opened, s)
		}
	}
	walkList(file.Stmts, &state)
	return operands, unknown, cause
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

// shellProgramNames is what the assignments of one shell text say of the
// variables that name its programs. It is read on the first program word
// built at run time.
type shellProgramNames struct {
	file *syntax.File
	read bool
	// ordinary holds the variables that only ever get the plain name of a
	// program that is no shell builtin of interest, in a text where nothing
	// else can set a variable. directory holds those an assignment or a loop
	// list may give the name of a directory builtin, eval, or a function of a
	// text whose functions change the directory.
	ordinary, directory map[string]bool
	// single is the value of an ordinary variable that gets only one.
	single map[string]string
	// computed holds the variables that get a value that is no plain program
	// name, and bound reports a text that may set a variable in a way the
	// assignments do not show (read, printf -v, eval).
	computed map[string]bool
	bound    bool
	// passed reports a text that hands the name of a directory builtin to a
	// command (run cd "$D" with run() { "$@"; }), or whose functions change
	// the directory: a program word of unknown origin may run it.
	passed bool
}

// runTimeProgram is what a command whose program word (the first of words)
// is not static does to what is known of the directory: nothing when the word
// is a variable this point of the text has certainly set to an ordinary
// program ($TOOL after TOOL=pytest), a directory change when the text itself
// holds the directory builtin the word may name, else a program named at run
// time.
func (s *shellDirectoryState) runTimeProgram(words []*syntax.Word, home string) ShellDirectoryUnknownCause {
	// $TOOL cd "$D" changes the directory when TOOL is builtin or command.
	if namesShellDirectoryProgram(words[0]) ||
		slices.ContainsFunc(words[1:], func(word *syntax.Word) bool { return leadsWithDirectoryProgram(word, home) }) {
		return ShellDirectoryUnknownDirectoryChange
	}
	names := s.programs
	if !names.read {
		names.collect(home)
	}
	name, simple := actionSimpleProgramParameter(words[0])
	if simple && names.ordinary[name] && s.assigned[name] {
		return ShellDirectoryUnknownNone
	}
	// A positional parameter, an array or a computed value takes its text
	// from elsewhere in the command.
	elsewhere := !simple || names.bound || names.computed[name] || name[0] >= '0' && name[0] <= '9'
	if names.directory[name] || elsewhere && (names.passed || len(names.directory) > 0) {
		return ShellDirectoryUnknownDirectoryChange
	}
	return ShellDirectoryUnknownDynamicProgram
}

// value is the one program name the text gives an ordinary variable, or "".
func (p *shellProgramNames) value(name, home string) string {
	if !p.read {
		p.collect(home)
	}
	if !p.ordinary[name] {
		return ""
	}
	return p.single[name]
}

// collect reads the assignments of the text. The order of two assignments is
// not followed: a variable is ordinary only when every value it gets is, so
// the answer holds in a loop and through a function too.
func (p *shellProgramNames) collect(home string) {
	p.read = true
	p.ordinary, p.directory = map[string]bool{}, map[string]bool{}
	p.computed, p.single = map[string]bool{}, map[string]string{}
	values := map[string][]string{}
	functions := map[string]bool{} // names a program value must not have
	var words []*syntax.Word       // program words that are not static
	// fixed: only the assignments read here set a variable.
	fixed := true
	var read func(syntax.Node, int)
	read = func(root syntax.Node, depth int) {
		syntax.Walk(root, func(node syntax.Node) bool {
			switch node := node.(type) {
			case *syntax.FuncDecl:
				if node.Name == nil {
					fixed = false
					break
				}
				functions[node.Name.Value] = true
				p.passed = p.passed || callsDirectoryProgram(node.Body, home)
			case *syntax.CoprocClause:
				fixed = false
			case *syntax.DeclClause:
				fixed = fixed && node.Variant != nil && node.Variant.Value == "export"
				for _, assign := range node.Args {
					// An option, or a name built at run time.
					fixed = fixed && assign.Name != nil
				}
			case *syntax.ForClause:
				if node.Select {
					p.computed["REPLY"] = true
				}
				if list, ok := node.Loop.(*syntax.WordIter); ok && list.Name != nil {
					p.computed[list.Name.Value] = true
					fixed = fixed && list.Name.Value != "IFS"
					for _, item := range list.Items {
						if namesShellDirectoryProgram(item) {
							p.directory[list.Name.Value] = true
						}
					}
				}
			case *syntax.Redirect:
				if node.Op == syntax.WordHdoc && leadsWithDirectoryProgram(node.Word, home) {
					p.passed = true
				}
			case *syntax.ParamExp:
				if node.Param != nil && node.Exp != nil &&
					(node.Exp.Op == syntax.AssignUnset || node.Exp.Op == syntax.AssignUnsetOrNull) {
					p.computed[node.Param.Value] = true
					if namesShellDirectoryProgram(node.Exp.Word) {
						p.directory[node.Param.Value] = true
					}
				}
			case *syntax.Assign:
				if node.Name == nil || node.Naked {
					break
				}
				name := node.Name.Value
				fixed = fixed && name != "IFS"
				if namesShellDirectoryProgram(node) {
					p.directory[name] = true
				}
				value, static := "", false
				if !node.Append && node.Index == nil && node.Array == nil && node.Value != nil {
					value, static = StaticWord(node.Value, home)
				}
				if static && ordinaryProgramName(value) {
					values[name] = append(values[name], value)
				} else {
					p.computed[name] = true
				}
			case *syntax.CallExpr:
				if len(node.Args) == 0 {
					break
				}
				program, arg, ok := shellCommandWord(node, home)
				p.passed = p.passed || ok && slices.ContainsFunc(node.Args[min(arg, len(node.Args)):],
					func(word *syntax.Word) bool { return leadsWithDirectoryProgram(word, home) })
				if !ok {
					words = append(words, node.Args[arg])
					break
				}
				fixed = fixed && !bindsShellVariables(program, node.Args[min(arg, len(node.Args)):], home)
				if program == "eval" && depth < maxEvalAssignmentDepth {
					script, static := "", true
					for _, word := range node.Args[arg:] {
						value, ok := StaticWord(word, home)
						static = static && ok
						script += " " + value
					}
					if file, parsed := parseShell(script); static && parsed {
						read(file, depth+1)
					}
				}
			}
			return true
		})
	}
	read(p.file, 0)
	for name, programs := range values {
		named := slices.ContainsFunc(programs, func(program string) bool { return functions[program] })
		if named && p.passed {
			p.directory[name] = true
		}
		if p.computed[name] || name == "_" || name == "FUNCNAME" || strings.HasPrefix(name, "BASH") {
			continue
		}
		p.ordinary[name] = !named
		if !named && len(slices.Compact(programs)) == 1 {
			p.single[name] = programs[0]
		}
	}
	p.bound = !fixed
	for _, word := range words {
		// A program that is not known may itself be read or declare.
		name, simple := actionSimpleProgramParameter(word)
		fixed = fixed && simple && p.ordinary[name]
	}
	if !fixed {
		p.ordinary = nil
	}
}

// maxEvalAssignmentDepth bounds the static eval texts inside one another
// whose assignments are read.
const maxEvalAssignmentDepth = 4

// shellDirectoryProgram reports a builtin that changes the directory, or
// runs code in this shell that may.
func shellDirectoryProgram(program string) bool {
	switch program {
	case "cd", "pushd", "popd", "eval", "source", ".":
		return true
	}
	return false
}

// callsDirectoryProgram reports a command below node whose static program is
// a directory builtin (shellDirectoryProgram).
func callsDirectoryProgram(node *syntax.Stmt, home string) bool {
	return callsProgram(node, home, shellDirectoryProgram)
}

// returnsEarly reports a function body that holds a return.
func returnsEarly(body *syntax.Stmt, home string) bool {
	return callsProgram(body, home, func(program string) bool { return program == "return" })
}

func callsProgram(node *syntax.Stmt, home string, wanted func(string) bool) bool {
	found := false
	if node == nil {
		return false
	}
	syntax.Walk(node, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok {
			program, _, static := shellCommandWord(call, home)
			found = found || static && wanted(program)
		}
		return !found
	})
	return found
}

// leadsWithDirectoryProgram reports an argument whose text starts with the
// name of a directory builtin ("cd", "cd $D"). A dot alone is the current
// folder far more often than the builtin and is not read as one.
func leadsWithDirectoryProgram(word *syntax.Word, home string) bool {
	text, static := StaticWord(word, home)
	if !static && word != nil && len(word.Parts) > 0 {
		part := word.Parts[0]
		if quoted, ok := part.(*syntax.DblQuoted); ok && len(quoted.Parts) > 0 {
			part = quoted.Parts[0]
		}
		if literal, ok := part.(*syntax.Lit); ok {
			text = literal.Value
		}
	}
	fields := strings.Fields(text)
	return len(fields) > 0 && fields[0] != "." && (fields[0] == "chdir" || shellDirectoryProgram(fields[0]))
}

// namesShellDirectoryProgram reports a word or an assignment whose own text
// holds the name of a directory builtin (shellDirectoryProgram, or chdir of
// zsh) as a word. The text of a command substitution is not its value.
func namesShellDirectoryProgram(node syntax.Node) bool {
	if word, ok := node.(*syntax.Word); ok && word == nil {
		return false
	}
	found := false
	named := func(text string) {
		for _, field := range strings.Fields(strings.ReplaceAll(text, `\`, "")) {
			found = found || field == "chdir" || shellDirectoryProgram(field)
		}
	}
	syntax.Walk(node, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
			return false
		case *syntax.ParamExp:
			// The name of a parameter is not its value; a default is.
			if node.Exp != nil && namesShellDirectoryProgram(node.Exp.Word) {
				found = true
			}
			return false
		case *syntax.Assign:
			if namesShellDirectoryProgram(node.Value) {
				found = true
			}
			if node.Array != nil {
				for _, element := range node.Array.Elems {
					if namesShellDirectoryProgram(element.Value) {
						found = true
					}
				}
			}
			return false
		case *syntax.Word:
			if value, static := StaticWord(node, ""); static {
				named(value)
			}
		case *syntax.Lit:
			named(node.Value)
		case *syntax.SglQuoted:
			named(node.Value)
		}
		return !found
	})
	return found
}

// ordinaryProgramName reports a value that, as a program word, is one plain
// word naming no builtin that changes the directory, sets a variable or runs
// another word as its program in this shell. rsync is not ordinary: the
// gateway reads its write options only from a literal rsync call.
func ordinaryProgramName(value string) bool {
	if value == "" || value[0] == '-' {
		return false
	}
	for _, r := range value {
		plain := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./+-", r)
		if !plain {
			return false
		}
	}
	if filepath.Base(value) == "rsync" {
		return false
	}
	switch value {
	case "chdir", "command", "builtin", "exec", "env", "noglob", "nocorrect", "set", "print", "printf", "wait":
		return false
	}
	return !shellDirectoryProgram(value) && !bindsShellVariables(value, nil, "")
}

// bindsShellVariables reports a builtin call that may set or unset a
// variable, or change how a later word or program is read, other than by an
// assignment the parser shows.
func bindsShellVariables(program string, args []*syntax.Word, home string) bool {
	switch program {
	case "eval", "source", ".", "alias", "autoload", "declare", "emulate", "enable", "export", "float", "functions",
		"getln", "getopts", "integer", "let", "local", "mapfile", "nameref", "read", "readarray", "readonly", "sysread",
		"trap", "typeset", "unset", "vared", "zmodload", "zparseopts", "zstyle":
		return true
	case "print", "printf", "wait", "set":
		// printf -v NAME, wait -p NAME and set -A NAME of zsh.
		if len(args) == 0 {
			return false
		}
		option, static := StaticWord(args[0], home)
		if program == "set" {
			return !static || len(option) > 1 && (option[0] == '-' || option[0] == '+') && option[1] != '-' && strings.Contains(option, "A")
		}
		return !static || strings.HasPrefix(option, "-")
	}
	return false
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
