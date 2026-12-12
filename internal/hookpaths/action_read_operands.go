// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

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
	// An exec that rebinds the output for the rest (exec > f; cat KEYS) is
	// a write of the command outside the statement: the write loop below
	// keeps the reading.
	if !r.contextPlain || r.contentLeavesInFile(stmt, start, end) {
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
		// The effects table resolves /dev/null redirects to TargetNone: they
		// cannot retain the later read. Keep unresolved and file writes.
		if effect.Origin.Dialect == effects.DialectPOSIX && effect.Target.Type == effects.TargetNone &&
			effect.TargetState == effects.TargetStateKnown {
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
	// descriptor (/dev/stdout), which may be a file, or onto a file a login,
	// a scheduler or the system runs (readCopyDestinationIsPlain,
	// rel-1-0-10:GAP-2634, GAP-2635, GAP-2824).
	// A cp --parents copy lands under the source's own folders
	// (out/<source path>/.ssh/authorized_keys), not at the name the
	// destination check judges: it is no plain copy (rel-1-0-10:GAP-2937).
	copyProgram := false
	if call, isCall := stmt.Cmd.(*syntax.CallExpr); isCall && len(call.Args) > 0 {
		if program, static := StaticWord(call.Args[0], r.home); static {
			base := programBase(program)
			copyProgram = base == "dd" || base == "cp" && !actionCopyKeepsSourceParents(call.Args[1:], r.home)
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
			if (effect.Kind == effects.KindWrite || effect.Kind == effects.KindAppend) &&
				(!copyProgram || !readCopyDestinationIsPlain(path, cwd, value)) {
				return false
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

// readCopyDestinationIsPlain reports a destination of a cp or dd copy of
// the keys file (source) that is a plain file: on disk a regular file or a
// new name in a real folder, the folder followed through its links (a fifo,
// a socket, a device, a link or a second hard link keeps the reading), and, as written and as
// the links place it, no file a login, a scheduler, the desktop or the
// system runs or reads settings from (readCopyDestinationPersists). A copy
// into a folder is judged by the file it writes there
// (rel-1-0-10:GAP-2824).
func readCopyDestinationIsPlain(target, cwd, source string) bool {
	if target == "" {
		return false
	}
	if !filepath.IsAbs(target) {
		if !filepath.IsAbs(cwd) {
			return false
		}
		target = filepath.Join(cwd, target)
	}
	target = filepath.Clean(target)
	info, err := pathLstat(target)
	if err == nil && info.IsDir() {
		target = filepath.Join(target, filepath.Base(source))
		info, err = pathLstat(target)
	}
	// A destination with a second hard link writes that other name too, a
	// startup file among them (rel-1-0-10:GAP-2957).
	if err == nil && (!info.Mode().IsRegular() || linkCount(target, info) > 1) || err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	parent, err := pathEvalSymlinks(filepath.Dir(target))
	if err != nil {
		return false
	}
	if folder, err := pathLstat(parent); err != nil || !folder.IsDir() {
		return false
	}
	return !readCopyDestinationPersists(target) && !readCopyDestinationPersists(filepath.Join(parent, filepath.Base(target)))
}

// readCopyDestinationPersists reports a path in a system folder (/etc, /var
// outside its temporary folders, /usr, /lib, /bin, /sbin, /boot, /opt,
// /root, /run, macOS /Library, /System, /private/etc and /private/var, the
// Windows, Program Files and ProgramData folders), a path with a dot name on
// the way (~/.bashrc, ~/.profile, ~/.config/autostart, ~/.config/systemd, a
// repository's .git/hooks), or one in a folder a login, a scheduler or the
// desktop runs programs from (Library, LaunchAgents, autostart, systemd,
// cron, AppData outside Local\Temp, Start Menu, Startup, the PowerShell
// profile folders).
func readCopyDestinationPersists(path string) bool {
	slashed := strings.ToLower(filepath.ToSlash(path))
	if len(slashed) >= 2 && slashed[1] == ':' {
		slashed = slashed[2:]
	}
	parts := strings.Split(strings.Trim(slashed, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		return true
	}
	temporary := func(rest []string) bool { return len(rest) > 0 && (rest[0] == "tmp" || rest[0] == "folders") }
	switch parts[0] {
	case "etc", "usr", "lib", "lib32", "lib64", "libx32", "bin", "sbin", "boot", "opt", "root", "run", "sys", "proc", "dev",
		"snap", "system", "library", "windows", "program files", "program files (x86)", "programdata":
		return true
	case "var":
		if !temporary(parts[1:]) {
			return true
		}
	case "private":
		if len(parts) > 1 && (parts[1] == "etc" || parts[1] == "var" && !temporary(parts[2:])) {
			return true
		}
	}
	privateTempParent := privateHomeTempHiddenParent(path)
	for i, part := range parts {
		if strings.HasPrefix(part, ".") {
			// The hook process's private home temp root is not a startup
			// folder. Every other hidden ancestor keeps the conservative
			// persistence reading, including one inside that temp root.
			if i != 2 || part != privateTempParent {
				return true
			}
		}
		switch part {
		case "library", "launchagents", "launchdaemons", "autostart", "systemd", "cron", "crontabs", "start menu", "startup",
			"powershell", "windowspowershell":
			return true
		case "appdata":
			if i+2 >= len(parts) || parts[i+1] != "local" || parts[i+2] != "temp" {
				return true
			}
		}
	}
	return false
}

// privateHomeTempHiddenParent names the single hidden directory immediately
// below a user home that contains this process's private TMPDIR. The path
// must sit inside that root, which is a real owner-private directory rather
// than a link. This exception does not apply to another hidden directory
// along the destination path or to a different user's temp root.
func privateHomeTempHiddenParent(target string) string {
	if runtime.GOOS == "windows" {
		return ""
	}
	temp := filepath.Clean(os.TempDir())
	if !filepath.IsAbs(temp) || !strings.HasPrefix(filepath.Clean(target), temp+string(filepath.Separator)) {
		return ""
	}
	resolved, err := pathEvalSymlinks(temp)
	if err != nil || resolved != temp {
		return ""
	}
	parts := strings.Split(strings.Trim(filepath.ToSlash(temp), "/"), "/")
	if len(parts) < 4 || parts[0] != "home" && parts[0] != "Users" || parts[1] == "" ||
		!strings.HasPrefix(parts[2], ".b-") && !strings.HasPrefix(parts[2], ".tmp-") &&
			!strings.HasPrefix(parts[2], ".temp-") {
		return ""
	}
	parent := filepath.Join("/", parts[0], parts[1], parts[2])
	info, err := pathLstat(parent)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return ""
	}
	return strings.ToLower(parts[2])
}

// actionExecLiteralTruth reads only side-effect-free, fixed shell truth
// commands. command and builtin may invoke the same truth builtins through
// transparent wrappers; status-query options and any extra operand are not
// a fixed condition. The caller also checks for truth-name rebinding.
func actionExecLiteralTruth(cond []*syntax.Stmt, home string) (truth, known bool) {
	if truth, known := loopWriterLiteralTruth(cond); known {
		return truth, true
	}
	if len(cond) != 1 {
		return false, false
	}
	stmt := cond[0]
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(stmt.Redirs) != 0 || stmt.Background || stmt.Coprocess {
		return false, false
	}
	words, static := actionStaticWords(call.Args, home)
	if !static {
		return false, false
	}
	at := 0
	for at < len(words) {
		switch words[at] {
		case "command":
			at++
			if at < len(words) && words[at] == "-p" {
				at++
			}
			if at < len(words) && words[at] == "--" {
				at++
			}
		case "builtin":
			at++
			if at < len(words) && words[at] == "--" {
				at++
			}
		default:
			if at != len(words)-1 {
				return false, false
			}
			switch words[at] {
			case "true", ":":
				return !stmt.Negated, true
			case "false":
				return stmt.Negated, true
			default:
				return false, false
			}
		}
	}
	return false, false
}

// actionExecTruthMayRebindCall asks whether a preceding call can change the
// meaning of a fixed true/false condition. Query-only builtin forms merely
// print shell state; mutating or uncertain forms keep both branches live.
func actionExecTruthMayRebindCall(call *syntax.CallExpr, home string) bool {
	if len(call.Args) == 0 {
		// The here-string reading can turn `read -r ordinary <<< word` into
		// `ordinary=word`. A plain scalar assignment cannot redefine true or
		// false. Keep assignments to shell state, indirect lvalues, arrays,
		// and append forms uncertain; their evaluation may change lookup.
		for _, assign := range call.Assigns {
			if assign.Name == nil || assign.Naked || assign.Append || assign.Index != nil ||
				assign.Array != nil || !actionExecPlainScalarAssignName(assign.Name.Value) {
				return true
			}
		}
		return false
	}
	if len(call.Assigns) != 0 {
		return true
	}
	words, static := actionStaticWords(call.Args, home)
	if !static {
		return true
	}
	for len(words) > 0 {
		switch words[0] {
		case "command":
			words = words[1:]
			if len(words) > 0 && words[0] == "-p" {
				words = words[1:]
			}
			if len(words) > 0 && (words[0] == "-v" || words[0] == "-V") {
				return false
			}
			if len(words) > 0 && words[0] == "--" {
				words = words[1:]
			}
		case "builtin":
			words = words[1:]
			if len(words) > 0 && words[0] == "--" {
				words = words[1:]
			}
		default:
			switch programBase(words[0]) {
			case "true", "false", ":":
				return false
			case "read", "mapfile", "readarray":
				return actionExecTruthAssignmentMayRebind(words)
			case "shopt", "set":
				if len(words) == 1 {
					return false
				}
				return !actionInertShellOptions(programBase(words[0]), words[1:])
			case "exec":
				// A descriptor change cannot replace a builtin name.
				return false
			case "eval", "source", ".":
				return true
			case "trap":
				args := words[1:]
				if len(args) == 0 || args[0] == "-p" || len(args) == 1 && args[0] == "-l" {
					return false
				}
				return true
			case "alias":
				args := words[1:]
				if len(args) > 0 && args[0] == "-p" {
					args = args[1:]
				}
				for _, arg := range args {
					if strings.Contains(arg, "=") || strings.HasPrefix(arg, "-") {
						return true
					}
				}
				return false
			case "enable":
				args := words[1:]
				if len(args) == 0 || len(args) == 1 &&
					(args[0] == "-a" || args[0] == "-p" || args[0] == "-s" || args[0] == "-n") {
					return false
				}
				return true
			case "hash", "disable", "autoload", "functions", "zmodload", "unset", "export", "readonly", "declare", "typeset":
				// With no operands these forms only list state or do nothing.
				return len(words) != 1
			case "echo":
				return !actionFixedTextEcho(call)
			case "print":
				if actionCallEvaluatesNames(call.Args) {
					return true
				}
				for _, arg := range words[1:] {
					if strings.HasPrefix(arg, "-") {
						return true
					}
				}
				return false
			case "emulate":
				// Without -c, zsh changes only its option set. The -c form
				// evaluates a command body in the current shell.
				for _, arg := range words[1:] {
					if strings.Contains(strings.TrimPrefix(arg, "-"), "c") && strings.HasPrefix(arg, "-") {
						return true
					}
				}
				return false
			default:
				// Only the existing plain-reader proof is state inert. An
				// unfamiliar builtin, function or evaluator may change the
				// meaning of a later fixed condition.
				return actionCallEvaluatesNames(call.Args) ||
					!actionKnownReadOnlyShell(&syntax.File{Stmts: []*syntax.Stmt{{Cmd: call}}}, home)
			}
		}
	}
	return false
}

// A fixed condition is safe to fold only across arithmetic whose operands
// are literal numbers, or a simple scalar assignment of such a number.
// Arithmetic variable values can themselves be evaluated as expressions by
// the shell, and subscripts can assign through its alias/function tables.
func actionExecTruthPlainArithmetic(expr syntax.ArithmExpr) bool {
	switch expr := expr.(type) {
	case *syntax.Word:
		value, fixed := StaticWord(expr, "")
		return fixed && value != "" && strings.Trim(value, "0123456789") == ""
	case *syntax.ParenArithm:
		return actionExecTruthPlainArithmetic(expr.X)
	case *syntax.UnaryArithm:
		return (expr.Op == syntax.Plus || expr.Op == syntax.Minus || expr.Op == syntax.Not || expr.Op == syntax.BitNegation) &&
			actionExecTruthPlainArithmetic(expr.X)
	case *syntax.BinaryArithm:
		if expr.Op == syntax.Assgn {
			name, ok := expr.X.(*syntax.Word)
			if !ok {
				return false
			}
			value, fixed := StaticWord(name, "")
			return fixed && !actionExecTruthAssignmentMayRebind([]string{"read", value}) && actionExecTruthPlainArithmetic(expr.Y)
		}
		switch expr.Op {
		case syntax.Add, syntax.Sub, syntax.Mul, syntax.Quo, syntax.Rem, syntax.Pow,
			syntax.Eql, syntax.Gtr, syntax.Lss, syntax.Neq, syntax.Leq, syntax.Geq,
			syntax.And, syntax.Or, syntax.Xor, syntax.Shr, syntax.Shl,
			syntax.AndArit, syntax.OrArit, syntax.XorBool:
			return actionExecTruthPlainArithmetic(expr.X) && actionExecTruthPlainArithmetic(expr.Y)
		}
	}
	return false
}

func actionExecTruthPlainTestNumber(expr syntax.TestExpr) bool {
	word, ok := expr.(*syntax.Word)
	return ok && actionExecTruthPlainArithmetic(word)
}

func actionExecCurrentShellSubst(subst *syntax.CmdSubst) bool {
	return subst.TempFile || subst.ReplyVar
}

// These shell calls can execute code that the parser sees only as a word,
// either now or before the next call. Their descriptor effects are unknown.
// Keep query forms out of the unknown-effect path.
func actionExecCallMayRunHiddenCode(call *syntax.CallExpr, home string) bool {
	args := call.Args
	wrapped := false
	for len(args) > 0 {
		word, fixed := StaticWord(args[0], home)
		if !fixed {
			return wrapped
		}
		switch word {
		case "command":
			wrapped = true
			args = args[1:]
			if len(args) == 0 {
				return false
			}
			option, ok := StaticWord(args[0], home)
			if !ok {
				return true
			}
			switch option {
			case "-v", "-V", "-pv", "-pV", "-vp", "-Vp":
				return false
			case "-p":
				args = args[1:]
				if len(args) == 0 {
					return false
				}
				next, ok := StaticWord(args[0], home)
				if !ok {
					return true
				}
				if next == "-v" || next == "-V" {
					return false
				}
				if next == "--" {
					args = args[1:]
				} else if strings.HasPrefix(next, "-") {
					return true
				}
			case "--":
				args = args[1:]
			default:
				if strings.HasPrefix(option, "-") {
					return true
				}
			}
		case "builtin":
			wrapped = true
			args = args[1:]
			if len(args) > 0 {
				option, ok := StaticWord(args[0], home)
				if !ok {
					return true
				}
				if option == "--" {
					args = args[1:]
				} else if strings.HasPrefix(option, "-") {
					return true
				}
			}
		default:
			if wrapped && strings.HasPrefix(word, "-") {
				return true
			}
			args = args[1:]
			switch programBase(word) {
			case "eval":
				return len(args) > 0
			case "source", ".":
				return len(args) > 0
			case "trap":
				if len(args) == 0 {
					return false
				}
				first, ok := StaticWord(args[0], home)
				return !ok || first != "-p" && (first != "-l" || len(args) != 1)
			case "alias":
				for _, arg := range args {
					value, ok := StaticWord(arg, home)
					if !ok || strings.Contains(value, "=") || strings.HasPrefix(value, "-") && value != "-p" {
						return true
					}
				}
			case "mapfile", "readarray":
				for _, arg := range args {
					value, ok := StaticWord(arg, home)
					if !ok || strings.HasPrefix(value, "-") && value != "-t" && value != "--" {
						return true
					}
				}
			case "enable":
				// A loadable builtin runs its shared object's constructors in
				// this shell. Only the query-only forms are inert.
				if len(args) == 0 {
					return false
				}
				if len(args) == 1 {
					value, ok := StaticWord(args[0], home)
					if ok && (value == "-a" || value == "-p" || value == "-s" || value == "-n") {
						return false
					}
				}
				return true
			case "emulate":
				for _, arg := range args {
					value, ok := StaticWord(arg, home)
					if !ok || strings.HasPrefix(value, "-") && strings.Contains(value, "c") {
						return true
					}
				}
			}
			return false
		}
	}
	return false
}

func actionExecTruthMayRebindNode(node syntax.Node) bool {
	switch node := node.(type) {
	case *syntax.CmdSubst:
		// These substitutions execute in the current shell and can change
		// command lookup. Ordinary $(...) executes in a child shell.
		return actionExecCurrentShellSubst(node)
	case *syntax.ArithmCmd:
		return !actionExecTruthPlainArithmetic(node.X)
	case *syntax.ArithmExp:
		return !actionExecTruthPlainArithmetic(node.X)
	case *syntax.LetClause:
		for _, expr := range node.Exprs {
			if !actionExecTruthPlainArithmetic(expr) {
				return true
			}
		}
	case *syntax.CStyleLoop, *syntax.ExtGlob:
		return true
	case *syntax.BinaryTest:
		switch node.Op {
		case syntax.TsEql, syntax.TsNeq, syntax.TsLeq, syntax.TsGeq, syntax.TsLss, syntax.TsGtr:
			return !actionExecTruthPlainTestNumber(node.X) || !actionExecTruthPlainTestNumber(node.Y)
		}
	case *syntax.UnaryTest:
		return node.Op == syntax.TsVarSet || node.Op == syntax.TsRefVar
	case *syntax.ParamExp:
		return node.Excl || node.Slice != nil || node.NestedParam != nil || !actionPlainSubscript(node.Index) ||
			(node.Exp != nil && node.Exp.Op == syntax.OtherParamOps)
	case *syntax.Assign:
		return !actionPlainSubscript(node.Index)
	}
	return false
}

// read/mapfile can assign through an indirect lvalue or execute a callback.
// A simple literal destination with only options that do not evaluate code
// cannot replace a command name; retain the plain-read answer for that form.
func actionExecTruthAssignmentMayRebind(words []string) bool {
	mapLines := words[0] == "mapfile" || words[0] == "readarray"
	for _, word := range words[1:] {
		if word == "--" || word == "-r" && !mapLines || word == "-t" && mapLines {
			continue
		}
		if strings.HasPrefix(word, "-") {
			return true
		}
		if strings.HasPrefix(word, "BASH_") || strings.HasPrefix(word, "ZSH_") || word == "" || actionExecTruthShellStateName()[word] {
			return true
		}
		for i, r := range word {
			if r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (i == 0 || r < '0' || r > '9') {
				return true
			}
		}
	}
	return false
}

// actionExecPlainScalarAssignName admits only ordinary lowercase names in
// the read-only and fixed-truth proofs. Uppercase environment controls may
// affect a later reader even when the assigned value is a literal.
func actionExecPlainScalarAssignName(name string) bool {
	if name == "" || name[0] < 'a' || name[0] > 'z' ||
		actionExecTruthAssignmentMayRebind([]string{"read", name}) {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// These names can change command lookup or shell option state when assigned
// as a scalar or through a shell-specific array interface.
var actionExecTruthShellStateName = sync.OnceValue(func() map[string]bool {
	return map[string]bool{
		"aliases": true, "commands": true, "functions": true, "builtins": true,
		"modules": true, "options": true, "reswords": true, "path": true,
		"fpath": true, "PATH": true, "FPATH": true, "ENV": true,
	}
})

// actionExecRebindsOutput reports an exec with no program whose output
// redirect sends a descriptor of the rest of the script into a file (exec >
// f; cat KEYS, exec 3> f; cat KEYS >&3, exec 1<> f): what a later reader
// prints lands in that file, as with cat KEYS > f (rel-1-0-10:GAP-2634). The
// exec may come through command or builtin and carry its options (-c, -l,
// -a NAME, --) (GAP-2825). Only an exec of the shell itself counts, not one
// in a subshell, a substitution, an earlier pipeline stage or a background
// job. The last pipeline stage may run in this shell (bash lastpipe, zsh,
// ksh), so it remains in scope.
func actionExecRebindsOutput(file *syntax.File, home string, read *syntax.Stmt) bool {
	return actionExecRebindsOutputMode(file, home, read, false)
}

// actionExecPersistentlyRebindsOutput requires an earlier exec to carry the
// reader's output into a file. A file redirect on the reader itself is not
// this proof: the unknown-role tier gives that direct copy its own verdict.
func actionExecPersistentlyRebindsOutput(file *syntax.File, home string, read *syntax.Stmt) bool {
	return actionExecRebindsOutputMode(file, home, read, true)
}

// A current-shell substitution can run exec without the usual CallExpr
// descriptor trace seeing it. Its effects are unmodeled, so an earlier one
// keeps the protected read on the conservative output path. A child shell's
// substitution or process substitution cannot change this shell's output.
func actionExecUnknownOutputBeforeRead(file *syntax.File, home string, readStart int) bool {
	unknown := false
	truthMayBeRebound := false
	functionBodies := make(map[string]*syntax.Stmt)
	activeFunctions := make(map[string]bool)
	var scan func(syntax.Node, bool)
	scan = func(root syntax.Node, cutoff bool) {
		syntax.Walk(root, func(node syntax.Node) bool {
			if node == nil {
				return true
			}
			if unknown || cutoff && int(node.Pos().Offset()) >= readStart {
				return false
			}
			switch node := node.(type) {
			case *syntax.ForClause:
				// If one iteration can redefine a truth name, rescan with
				// both paths live for the next iteration. A loop with no such
				// redefinition retains its plain dead-branch answer.
				previouslyRebound := truthMayBeRebound
				visit := func() {
					scan(node.Loop, cutoff)
					for _, stmt := range node.Do {
						scan(stmt, cutoff)
					}
				}
				visit()
				if !previouslyRebound && truthMayBeRebound && !unknown {
					visit()
				}
				return false
			case *syntax.WhileClause:
				previouslyRebound := truthMayBeRebound
				visit := func() {
					for _, stmt := range node.Cond {
						scan(stmt, cutoff)
					}
					for _, stmt := range node.Do {
						scan(stmt, cutoff)
					}
				}
				visit()
				if !previouslyRebound && truthMayBeRebound && !unknown {
					visit()
				}
				return false
			case *syntax.IfClause:
				if !truthMayBeRebound {
					if truth, known := actionExecLiteralTruth(node.Cond, home); known {
						for _, stmt := range node.Cond {
							scan(stmt, cutoff)
						}
						if truth {
							for _, stmt := range node.Then {
								scan(stmt, cutoff)
							}
						} else if node.Else != nil {
							scan(node.Else, cutoff)
						}
						return false
					}
				}
			case *syntax.BinaryCmd:
				if node.Op == syntax.Pipe || node.Op == syntax.PipeAll {
					scan(node.Y, cutoff)
					return false
				}
				if !truthMayBeRebound {
					if truth, known := actionExecLiteralTruth([]*syntax.Stmt{node.X}, home); known &&
						(node.Op == syntax.AndStmt && !truth || node.Op == syntax.OrStmt && truth) {
						scan(node.X, cutoff)
						return false
					}
				}
			case *syntax.Redirect:
				// The body expands with the earlier redirect, even when its
				// source text follows the protected read.
				if node.Hdoc != nil {
					scan(node.Hdoc, false)
				}
			case *syntax.Subshell, *syntax.ProcSubst:
				return false
			case *syntax.FuncDecl:
				for _, name := range append([]*syntax.Lit{node.Name}, node.Names...) {
					if name == nil {
						continue
					}
					functionBodies[name.Value] = node.Body
					if name.Value == "true" || name.Value == "false" || name.Value == ":" ||
						name.Value == "command" || name.Value == "builtin" || name.Value == "trap" ||
						name.Value == "alias" || name.Value == "enable" || name.Value == "eval" ||
						name.Value == "source" {
						truthMayBeRebound = true
					}
				}
				return false
			case *syntax.Stmt:
				if node.Background || node.Coprocess {
					return false
				}
			case *syntax.CmdSubst:
				if actionExecCurrentShellSubst(node) {
					unknown = true
				}
				return false
			case *syntax.CallExpr:
				if actionExecCallMayRunHiddenCode(node, home) {
					unknown = true
				}
				if actionExecTruthMayRebindCall(node, home) {
					truthMayBeRebound = true
				}
				if len(node.Args) > 0 {
					if name, fixed := StaticWord(node.Args[0], home); fixed {
						if body := functionBodies[name]; body != nil {
							if activeFunctions[name] {
								unknown = true
							} else {
								activeFunctions[name] = true
								scan(body, false)
								delete(activeFunctions, name)
							}
						}
					}
				}
			default:
				if actionExecTruthMayRebindNode(node) {
					truthMayBeRebound = true
				}
			}
			return !unknown
		})
	}
	scan(file, true)
	return unknown
}

func actionExecRebindsOutputMode(file *syntax.File, home string, read *syntax.Stmt, persistentOnly bool) bool {
	if file == nil || read == nil {
		return false
	}
	readStart := int(read.Pos().Offset())
	// A literal false/true shell condition is safe to fold only while the
	// command has not changed what those builtin names mean. If it might
	// have, keep both branches in the conservative descriptor trace.
	truthMayBeRebound := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if node == nil {
			return true
		}
		if truthMayBeRebound || int(node.Pos().Offset()) >= readStart {
			return false
		}
		switch node := node.(type) {
		case *syntax.FuncDecl:
			if node.Name != nil && (node.Name.Value == "true" || node.Name.Value == "false" || node.Name.Value == ":" ||
				node.Name.Value == "command" || node.Name.Value == "builtin" || node.Name.Value == "trap" ||
				node.Name.Value == "alias" || node.Name.Value == "enable" || node.Name.Value == "eval" ||
				node.Name.Value == "source") {
				truthMayBeRebound = true
			}
		case *syntax.CallExpr:
			truthMayBeRebound = actionExecTruthMayRebindCall(node, home)
		case *syntax.Redirect:
			// A heredoc body appears later in the source, sometimes after
			// the protected read on the operator's line. Its expansions run
			// with this earlier redirect, before the condition. Classify it
			// by the redirect's position rather than the body's offset.
			if node.Hdoc != nil {
				syntax.Walk(node.Hdoc, func(part syntax.Node) bool {
					if part != nil && actionExecTruthMayRebindNode(part) {
						truthMayBeRebound = true
					}
					return !truthMayBeRebound
				})
			}
		default:
			truthMayBeRebound = actionExecTruthMayRebindNode(node)
		}
		return !truthMayBeRebound
	})
	if actionExecUnknownOutputBeforeRead(file, home, readStart) {
		return true
	}
	// Shell descriptor spellings are decimal numbers: 03 and 3 refer to
	// the same descriptor. Leave dynamic and named descriptors unchanged.
	canonicalFD := func(fd string) string {
		if fd == "" || strings.Trim(fd, "0123456789") != "" {
			return fd
		}
		fd = strings.TrimLeft(fd, "0")
		if fd == "" {
			return "0"
		}
		return fd
	}
	// Work backward from the read's output. A redirect on another command
	// is temporary; only an earlier exec in this shell can change where the
	// read writes. Reverse order also handles exec 3>f; exec 1>&3; cat KEYS.
	live := map[string]bool{"1": true}
	unknown := false
	outputFD := func(redirect *syntax.Redirect) string {
		fd := "1"
		if redirect.Op == syntax.RdrInOut || redirect.Op == syntax.DplIn {
			fd = "0"
		}
		if redirect.N != nil {
			fd = redirect.N.Value
		}
		return canonicalFD(fd)
	}
	trace := func(redirect *syntax.Redirect) bool {
		switch redirect.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob, syntax.DplOut, syntax.DplIn, syntax.RdrInOut:
		default:
			return false
		}
		fd := outputFD(redirect)
		dupAll := false
		if redirect.Op == syntax.DplOut && redirect.N == nil && redirect.Word != nil {
			// >&word without n redirects both stdout and stderr when
			// word names a file. A dynamic word may name one too.
			target, static := StaticWord(redirect.Word, home)
			dupAll = !static || target != "-" && strings.Trim(target, "0123456789") != ""
		}
		all := redirect.Op == syntax.RdrAll || redirect.Op == syntax.AppAll || dupAll
		needed := live[fd] || all && (live["1"] || live["2"])
		if redirect.Op == syntax.DplOut || redirect.Op == syntax.DplIn {
			if !needed || redirect.Word == nil {
				return false
			}
			if all {
				delete(live, "1")
				delete(live, "2")
			} else {
				delete(live, fd)
			}
			if target, static := StaticWord(redirect.Word, home); static {
				target = canonicalFD(target)
				if target != "-" && strings.Trim(target, "0123456789") == "" {
					live[target] = true
				} else if redirect.Op == syntax.DplOut && target != "-" {
					// Bash opens a non-descriptor >&word as an output file
					// for both stdout and stderr.
					return !actionDiscardRedirect(redirect, home)
				}
			} else {
				unknown = true
				// A dynamic >&word can name a file, not just an fd.
				if redirect.Op == syntax.DplOut {
					return true
				}
			}
			return false
		}
		if !needed && !unknown && fd != "" && strings.Trim(fd, "0123456789") == "" {
			return false
		}
		if all {
			delete(live, "1")
			delete(live, "2")
		} else {
			delete(live, fd)
		}
		return !actionDiscardRedirect(redirect, home)
	}
	for i := len(read.Redirs) - 1; i >= 0; i-- {
		if trace(read.Redirs[i]) {
			return !persistentOnly
		}
	}
	var execs []*syntax.Stmt
	var visit func(syntax.Node) bool
	visit = func(node syntax.Node) bool {
		switch scope := node.(type) {
		case *syntax.Subshell, *syntax.CmdSubst, *syntax.ProcSubst:
			// Its exec cannot rebind this shell's later output.
			return false
		case *syntax.IfClause:
			if !truthMayBeRebound {
				if truth, known := actionExecLiteralTruth(scope.Cond, home); known {
					if truth {
						for _, stmt := range scope.Then {
							syntax.Walk(stmt, visit)
						}
					} else if scope.Else != nil {
						syntax.Walk(scope.Else, visit)
					}
					return false
				}
			}
		case *syntax.BinaryCmd:
			if scope.Op == syntax.Pipe || scope.Op == syntax.PipeAll {
				// The first stages run in child shells. The last may run
				// here (bash lastpipe, zsh and ksh), so follow only Y.
				syntax.Walk(scope.Y, visit)
				return false
			}
			if !truthMayBeRebound {
				if truth, known := actionExecLiteralTruth([]*syntax.Stmt{scope.X}, home); known &&
					(scope.Op == syntax.AndStmt && !truth || scope.Op == syntax.OrStmt && truth) {
					// The right side cannot execute, so its exec cannot
					// change the later reader's descriptors.
					syntax.Walk(scope.X, visit)
					return false
				}
			}
		}
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		if stmt.Background || stmt.Coprocess || int(stmt.Pos().Offset()) >= readStart {
			return false
		}
		if int(stmt.End().Offset()) > readStart {
			// An enclosing and-or list can contain an earlier exec
			// followed by the read; descend without recording the list.
			return true
		}
		call, isCall := stmt.Cmd.(*syntax.CallExpr)
		if isCall && actionExecWithNoProgram(call.Args, home) {
			execs = append(execs, stmt)
		}
		return true
	}
	syntax.Walk(file, visit)
	for i := len(execs) - 1; i >= 0; i-- {
		for j := len(execs[i].Redirs) - 1; j >= 0; j-- {
			if trace(execs[i].Redirs[j]) {
				return true
			}
		}
	}
	return false
}

// actionCopyKeepsSourceParents reports a cp option word that keeps the
// source's folders under the destination: --parents or an abbreviation of
// it (GNU cp takes --pa and longer), or a word that is not static.
func actionCopyKeepsSourceParents(args []*syntax.Word, home string) bool {
	for _, arg := range args {
		word, static := StaticWord(arg, home)
		if !static {
			return true
		}
		if word == "--" {
			return false
		}
		if len(word) >= 4 && strings.HasPrefix("--parents", word) {
			return true
		}
	}
	return false
}

// actionExecWithNoProgram reports an exec that may run no program: exec,
// through command [-p] and builtin, followed only by its options (-c, -l,
// -a NAME or -aNAME, in any cluster, and --) or a word that may expand away.
func actionExecWithNoProgram(args []*syntax.Word, home string) bool {
	at := 0
	commandWrapper := false
	afterTerminator := false
	for at < len(args) {
		word, static := StaticWord(args[at], home)
		if !static {
			return false
		}
		if word == "command" {
			commandWrapper = true
			afterTerminator = false
			at++
			continue
		}
		if word == "builtin" {
			commandWrapper = false
			at++
			continue
		}
		if at > 0 && word == "-p" && !afterTerminator {
			at++
			continue
		}
		if word == "--" && commandWrapper {
			// command accepts -- before its program; builtin -- does
			// not invoke exec in the current shell.
			commandWrapper = false
			afterTerminator = true
			at++
			continue
		}
		break
	}
	if at >= len(args) {
		return false
	}
	program, static := StaticWord(args[at], home)
	if !static || program != "exec" {
		return false
	}
	for at++; at < len(args); at++ {
		word, static := StaticWord(args[at], home)
		if !static {
			// An expansion can leave exec with only redirects. Keep the
			// statement in the descriptor trace until a program is known.
			return true
		}
		if word == "--" {
			if at == len(args)-1 {
				return true
			}
			_, static := StaticWord(args[at+1], home)
			return !static
		}
		if len(word) < 2 || word[0] != '-' {
			return false
		}
		// A flag cluster: -c, -l, and -a NAME, the name attached (-aName,
		// -caName) or the next word (rel-1-0-10:GAP-2950).
		for i := 1; i < len(word); i++ {
			switch word[i] {
			case 'c', 'l':
			case 'a':
				if i == len(word)-1 {
					at++
				}
				i = len(word)
			default:
				return false
			}
		}
	}
	return at <= len(args)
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
		if (effect.Kind == effects.KindWrite || effect.Kind == effects.KindAppend) &&
			effect.Origin.Dialect == effects.DialectPOSIX && effect.Target.Type == effects.TargetNone &&
			effect.TargetState == effects.TargetStateKnown {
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
