// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"path/filepath"
	"runtime"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"mvdan.cc/sh/v3/syntax"
)

// actionReadOperands answers, for the POSIX mention scan, which words of a
// call the one program table (internal/effects, DET111 D2) proves are only
// read. The scan used to hold every word of a program that has no read-only
// row of its own (cat, grep, ls ...): the source of cp KEYS backup/, both
// operands of diff KEYS b and a remote cat KEYS were protected write targets
// in every pack (rel-1-0-10:GAP-2401). The roles now come from the program
// table, which every reader shares, not from a list of whole programs.
//
// A word is a read operand only when the reading of the call is complete:
// no structure-level unknown in the command, every effect of the call has a
// known role and a known kind, the call sends nothing over the network and
// runs no code it is handed, and no effect other than a read names the same
// path (cp -l and cp -s link the source; mv deletes it; sed -i writes it).
// Every other word of the call (the destination, a redirect, -t DIR) is
// judged as before, so a write into ~/.ssh or through a link to it keeps
// its block. The rest of the command must keep the read plain too
// (readOperandContextIsPlain): a read beside a program the table cannot
// read, or beside a write into the SSH folder, keeps its reading
// (rel-1-0-10:GAP-0843).
type actionReadOperands struct {
	command, cwd, home string
	file               *syntax.File
	read               bool
	whole              effects.Result
	wholeKnown         bool
	// contextPlain: every other statement of the command keeps the read a
	// plain read (readOperandContextIsPlain).
	contextRead, contextPlain bool
}

func newActionReadOperands(file *syntax.File, command, cwd, home string) *actionReadOperands {
	return &actionReadOperands{command: command, cwd: cwd, home: home, file: file}
}

// extract reads command with the program table. A POSIX shell on a native
// Windows host (Git Bash) runs on the Windows file system: its paths are
// placed there, with the Windows home and cwd (rel-1-0-10:GAP-2637); the
// POSIX flavor read that cwd as an unknown folder, so no word was a read.
func (r *actionReadOperands) extract(command string) effects.Result {
	options := effects.Options{Flavor: effects.FlavorPOSIX, Dialect: effects.DialectPOSIX, Home: r.home, CWD: r.cwd}
	if runtime.GOOS == "windows" && actionWindowsHome(r.home) {
		options.Flavor, options.CaseInsensitive = effects.FlavorWindows, true
		if len(r.cwd) >= 2 && r.cwd[1] == ':' {
			options.Drive = strings.ToUpper(r.cwd[:1])
		}
	}
	return effects.Extract(effects.Call{Surface: effects.SurfaceShell, Command: command}, options)
}

// wordIsRead reports whether value, the static value of a word of the call
// stmt that runs in cwd, is a path the call only reads.
func (r *actionReadOperands) wordIsRead(stmt *syntax.Stmt, value, cwd string) bool {
	if r == nil || stmt == nil || value == "" {
		return false
	}
	if !r.read {
		r.read = true
		r.whole = r.extract(r.command)
		r.wholeKnown = len(r.whole.Unknowns) == 0
	}
	if !r.wholeKnown {
		return false
	}
	start, end := int(stmt.Pos().Offset()), int(stmt.End().Offset())
	if start < 0 || end > len(r.command) || start >= end {
		return false
	}
	if r.remoteReadOnly(start, end, value) {
		return true
	}
	if !r.contextRead {
		r.contextRead = true
		r.contextPlain = readOperandContextIsPlain(r.whole, r.home)
	}
	if !r.contextPlain || r.contentLeavesInFile(stmt, start, end) || actionExecRebindsOutput(r.file, r.home) {
		return false
	}
	var own []effects.Effect
	for _, effect := range r.whole.Effects {
		span := effect.Origin.Span
		if effect.Origin.Depth == 0 && span[0] >= start && span[1] <= end {
			own = append(own, effect)
		}
	}
	if len(own) == 0 {
		return false
	}
	// The read is plain only when nothing else in the command writes: a
	// redirect on an enclosing group, loop or if ({ cat KEYS; } > f), an
	// exec that rebinds the output for the rest (exec > f; cp KEYS
	// /dev/stdout) or any other write of the command may hold what the
	// read prints (rel-1-0-10:GAP-2633, GAP-2634, GAP-2636).
	for _, effect := range r.whole.Effects {
		if effect.Kind != effects.KindWrite && effect.Kind != effects.KindAppend {
			continue
		}
		if path := effect.Target.Path; effect.Target.Type == effects.TargetPath && filepath.ToSlash(filepath.Clean(path)) == "/dev/null" {
			continue
		}
		span := effect.Origin.Span
		if effect.Origin.Depth != 0 || span[0] < start || span[1] > end {
			return false
		}
	}
	// A program of the call that writes may write what it read: only a
	// copy (cp, dd of=) of the keys file to a plain file is the read-only
	// use the owner ruled (A1). sort -o, uniq IN OUT, install, rsync, split
	// and tar cf keep the reading, and so does a copy onto a device or a
	// descriptor (/dev/stdout), which may be a file (rel-1-0-10:GAP-2634,
	// GAP-2635).
	copyProgram := false
	if call, isCall := stmt.Cmd.(*syntax.CallExpr); isCall && len(call.Args) > 0 {
		if program, static := StaticWord(call.Args[0], r.home); static {
			base := programBase(program)
			copyProgram = base == "cp" || base == "dd"
		}
	}
	// dd names its input as one word, if=FILE: the file is the operand the
	// table reads (a dd of the keys file is judged as the cp of it,
	// rel-1-0-4:GAP-2590).
	if rest, ok := strings.CutPrefix(value, "if="); ok && rest != "" {
		value = rest
		// bash expands a tilde after the = of an assignment-shaped word.
		if tail, home := strings.CutPrefix(value, "~/"); home && filepath.IsAbs(r.home) {
			value = filepath.Join(r.home, tail)
		}
	}
	if !filepath.IsAbs(value) {
		if !filepath.IsAbs(cwd) {
			return false
		}
		value = filepath.Join(cwd, value)
	}
	// A path through the command's own working-directory link names the
	// file below the folder the command runs in (rel-1-0-10:GAP-2265).
	canon := func(path string) string {
		path = filepath.Clean(path)
		if placed, ok := actionfacts.ProcessCWDLinkSpelling(path, cwd); ok {
			return filepath.Clean(placed)
		}
		return path
	}
	value = canon(value)
	// The Windows file system matches a name in any case, and the program
	// table gives a Windows path in lower case.
	windows := runtime.GOOS == "windows" && actionWindowsHome(r.home)
	same := func(path string) bool {
		if windows {
			return strings.EqualFold(canon(path), value)
		}
		return canon(path) == value
	}
	if !readOperandIsPlainFile(value, r.home) {
		return false
	}
	read := false
	for _, effect := range own {
		if effect.Kind == effects.KindOpaque || effect.RoleState != effects.RoleStateKnown || len(effect.Reasons) > 0 && effect.Kind != effects.KindWrite && effect.Kind != effects.KindAppend {
			return false
		}
		switch effect.Kind {
		case effects.KindNetworkSend, effects.KindNetworkFetch:
			return false
		case effects.KindExec:
			if effect.Target.Type != effects.TargetProcess {
				return false
			}
			continue
		}
		if effect.Target.Type != effects.TargetPath {
			return false
		}
		path := effect.Target.Path
		if path == "" {
			path = effect.Target.Lexical
		}
		if path == "" || !same(path) {
			if effect.Kind == effects.KindWrite || effect.Kind == effects.KindAppend {
				clean := filepath.ToSlash(filepath.Clean(path))
				if !copyProgram || strings.HasPrefix(clean, "/dev/") || strings.HasPrefix(clean, "/proc/") {
					return false
				}
			}
			continue
		}
		if effect.Kind != effects.KindRead || effect.TargetState != effects.TargetStateKnown {
			return false
		}
		read = true
	}
	return read
}

// remoteReadOnly reports a word of a remote command (ssh HOST cat KEYS)
// that the program table reads on the remote host only: the call starts a
// remote command, every effect of the statement other than the local start
// of the client is in that foreign context, none of them writes, and the
// word is the operand of one of the remote reads. Such a word names no file
// of this host; a remote write (ssh HOST 'cat >> KEYS') and every local
// option of the client (-E LOG, -o ...) keep the reading as before.
//
// The effects of a nested body carry spans of that body's own text, so the
// statement must be the only one of the call with effects: then every
// nested effect is its own.
func (r *actionReadOperands) remoteReadOnly(start, end int, value string) bool {
	remote, named := false, false
	for _, effect := range r.whole.Effects {
		span := effect.Origin.Span
		if effect.Origin.Depth == 0 && (span[0] < start || span[1] > end) {
			return false
		}
		foreign := false
		for _, reason := range effect.Reasons {
			if reason.Code == effects.ReasonForeignContext {
				foreign = true
			}
		}
		switch {
		case effect.Kind == effects.KindExec && effect.Origin.Depth == 0:
			if !foreign || effect.Target.Type != effects.TargetRemote && effect.Target.Type != effects.TargetProcess {
				return false
			}
			remote = remote || effect.Target.Type == effects.TargetRemote
		case !foreign || effect.Origin.Depth == 0:
			return false
		case effect.Kind == effects.KindExec:
		case effect.Kind == effects.KindRead:
			if effect.Target.Type == effects.TargetPath && strings.TrimPrefix(effect.Target.Spelling, "$?") == value {
				named = true
			}
		default:
			return false
		}
	}
	return remote && named
}

// actionEffectsNoPathPattern reports a PowerShell call on a Windows home
// whose reading by the program table is complete (no structure unknown,
// every effect of a known kind and role with no reason) and holds no path
// pattern: no effect has a glob or an unplaced target. Its glob words are
// then not path operands of any program it runs: Format-List *,
// Select-Object -Property *, Stop-Job -Name *, curl --noproxy "*". The text
// match of such a word against the home's SSH folder made every one of them
// an authorized-keys block when the agent ran in the profile folder
// (rel-1-0-10:GAP-2368). A program the table does not read, a pattern
// operand (Remove-Item *, Copy-Item k *), a script block or a variable keep
// the reading as before.
func actionEffectsNoPathPattern(command, cwd, home string) bool {
	if command == "" || len(command) > MaxPayloadBytes {
		return false
	}
	options := effects.Options{
		Flavor: effects.FlavorWindows, Dialect: effects.DialectPowerShell, Home: home, CWD: cwd, CaseInsensitive: true,
	}
	if len(cwd) >= 2 && cwd[1] == ':' {
		options.Drive = strings.ToUpper(cwd[:1])
	}
	r := effects.Extract(effects.Call{Surface: effects.SurfaceShell, Command: command}, options)
	if len(r.Unknowns) > 0 || len(r.Effects) == 0 {
		return false
	}
	for _, effect := range r.Effects {
		if effect.Kind == effects.KindOpaque || effect.RoleState != effects.RoleStateKnown || len(effect.Reasons) > 0 ||
			effect.Target.Glob != "" || effect.Target.Type == effects.TargetPath && effect.TargetState != effects.TargetStateKnown {
			return false
		}
	}
	return true
}

// readOperandIsPlainFile reports a word path that is a read of one file:
// not a link (cp -P, cp -a and tar copy a link as a link, and the link may
// then be written through: cp -P keylink c.txt; cp a.txt c.txt), not a
// folder (cp -r ~/.ssh and tar of the folder copy the private keys beside
// the keys file), and neither the home's SSH folder nor a folder above it.
// The read-only reading covers the keys file itself (rel-1-0-10:GAP-2401);
// every other word keeps its reading. A path the process cannot read is not
// proven plain.
func readOperandIsPlainFile(path, home string) bool {
	ssh := filepath.Join(home, ".ssh")
	if path == ssh || strings.HasPrefix(ssh, path+string(filepath.Separator)) {
		return false
	}
	info, err := pathLstat(path)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular()
}

// contentLeavesInFile reports a statement whose output, which holds what it
// read, goes into a file: an output redirect of the statement onto anything
// but /dev/null or a descriptor (cat KEYS > /tmp/keys.bak, sha256sum KEYS >
// keys.sum), or a pipe into a later statement of the same pipeline that
// writes or appends (cat KEYS | tee x). The key content then lands in a new
// file, which is no read-only use: the word keeps its reading. A copy
// program names its destination as an operand (cp KEYS b, dd if=KEYS of=b),
// which the owner's read-only ruling covers; a pipe into a reader that only
// prints (diff KEYS b | head) writes nothing (rel-1-0-10:GAP-2401, GAP-0843).
func (r *actionReadOperands) contentLeavesInFile(stmt *syntax.Stmt, start, end int) bool {
	if r.outputIntoFile(stmt.Redirs) {
		return true
	}
	if r.file == nil {
		return true
	}
	leaves := false
	syntax.Walk(r.file, func(node syntax.Node) bool {
		if leaves {
			return false
		}
		// A redirect on a group, loop or if around the statement sends its
		// output on ({ cat KEYS; } > f): it holds what the statement reads
		// (rel-1-0-10:GAP-2633).
		if outer, isStmt := node.(*syntax.Stmt); isStmt && outer != stmt {
			if int(outer.Pos().Offset()) <= start && int(outer.End().Offset()) >= end && r.outputIntoFile(outer.Redirs) {
				leaves = true
				return false
			}
		}
		pipe, ok := node.(*syntax.BinaryCmd)
		if !ok || pipe.Op != syntax.Pipe && pipe.Op != syntax.PipeAll || pipe.X == nil || pipe.Y == nil {
			return true
		}
		if int(pipe.X.Pos().Offset()) > start || int(pipe.X.End().Offset()) < end {
			return true
		}
		from, to := int(pipe.Y.Pos().Offset()), int(pipe.Y.End().Offset())
		for _, effect := range r.whole.Effects {
			span := effect.Origin.Span
			if effect.Origin.Depth == 0 && span[0] >= from && span[1] <= to &&
				(effect.Kind == effects.KindWrite || effect.Kind == effects.KindAppend) {
				leaves = true
				return false
			}
		}
		return true
	})
	return leaves
}

// actionExecRebindsOutput reports an exec with no program whose output
// redirect sends a descriptor of the rest of the script into a file (exec >
// f; cat KEYS, exec 3> f; cat KEYS >&3): what a later reader prints lands in
// that file, as with cat KEYS > f (rel-1-0-10:GAP-2634).
func actionExecRebindsOutput(file *syntax.File, home string) bool {
	if file == nil {
		return false
	}
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if found {
			return false
		}
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, isCall := stmt.Cmd.(*syntax.CallExpr)
		if !isCall || len(call.Args) != 1 || len(call.Assigns) != 0 {
			return true
		}
		if program, static := StaticWord(call.Args[0], home); !static || program != "exec" {
			return true
		}
		for _, redirect := range stmt.Redirs {
			switch redirect.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob, syntax.DplOut:
				if !actionDiscardRedirect(redirect, home) {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

// outputIntoFile reports an output redirect onto anything but /dev/null or
// a descriptor.
func (r *actionReadOperands) outputIntoFile(redirects []*syntax.Redirect) bool {
	for _, redirect := range redirects {
		switch redirect.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob, syntax.DplOut:
			if !actionDiscardRedirect(redirect, r.home) {
				return true
			}
		}
	}
	return false
}

// readOperandContextIsPlain reports a command every statement of which the
// program table reads completely, so that a read of the keys file in one
// statement stays a plain read: no effect is opaque or of an unknown role,
// nothing goes over the network, every program run is a known process with
// no reason attached, no read is a pattern or a dynamic name, a write or
// append is placed (a copy destination that may be a folder is), nothing
// makes a link, and no effect other than a read changes the home's SSH
// folder, a name inside it or a folder above it. The read excuse is only
// for such a command: cat KEYS | python3 -c "$CODE" > OUT runs code no
// reader saw beside the read, and cat KEYS > ~/.ssh/NEW writes the copy
// back into the SSH folder (rel-1-0-10:GAP-0843, GAP-2401).
func readOperandContextIsPlain(result effects.Result, home string) bool {
	ssh := filepath.Join(home, ".ssh")
	// A Windows host matches names in any case; the program table gives its
	// paths in lower case (rel-1-0-10:GAP-2637).
	fold := runtime.GOOS == "windows" && actionWindowsHome(home)
	if fold {
		ssh = strings.ToLower(ssh)
	}
	touchesSSH := func(path string) bool {
		path = filepath.Clean(path)
		if fold {
			path = strings.ToLower(path)
		}
		return path == ssh || strings.HasPrefix(path, ssh+string(filepath.Separator)) ||
			strings.HasPrefix(ssh, path+string(filepath.Separator))
	}
	for _, effect := range result.Effects {
		if effect.Kind == effects.KindOpaque || effect.RoleState != effects.RoleStateKnown {
			return false
		}
		switch effect.Kind {
		case effects.KindNetworkSend, effects.KindNetworkFetch, effects.KindLink:
			return false
		case effects.KindExec:
			if effect.Target.Type != effects.TargetProcess || len(effect.Reasons) > 0 {
				return false
			}
			continue
		case effects.KindRead:
			if len(effect.Reasons) > 0 {
				return false
			}
			continue
		}
		for _, reason := range effect.Reasons {
			if reason.Code != effects.ReasonDestMayBeDir || effect.Kind != effects.KindWrite && effect.Kind != effects.KindAppend {
				return false
			}
		}
		if effect.Target.Type != effects.TargetPath {
			return false
		}
		path := effect.Target.Path
		if path == "" {
			path = effect.Target.Lexical
		}
		if path == "" || !filepath.IsAbs(path) || touchesSSH(path) {
			return false
		}
	}
	return true
}
