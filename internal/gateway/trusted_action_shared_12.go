// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"path"
	"strconv"
	"strings"
)

// stateTreeEntryChanged judges an operand that names the state root or a
// protected tree itself, not a file in it (GAP-1774, GAP-2045). Removing
// the tree (a delete operand or a move source; a find -delete only when no
// test narrows it to some entries) changes it, and so does a copy or move
// onto a tree name, which replaces the tree or lands in it. A copy or move
// into the root is judged by the name it lands on. Every other access
// (mkdir -p, touch, chown -R, a read or a list) reaches the directory, not
// a protected file, so the result never depends on how a destination
// directory is spelled.
func stateTreeEntryChanged(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
	state string,
) bool {
	command, ok := integrityCommandByID(facts, candidate.CommandID)
	if !ok {
		return false
	}
	switch candidate.Access {
	case actionfacts.PathAccessDelete:
		return !findDeletesOnlyUnprotectedNames(command, state)
	case actionfacts.PathAccessMetadata:

		return strings.EqualFold(command.Program, "chmod") && chmodAddsGroupOrOtherWrite(command)
	case actionfacts.PathAccessRead:

		if findPipedToWriter(facts, command) {
			acted := command
			acted.Argv = append(append([]string(nil), command.Argv...), "-delete")
			return !findDeletesOnlyUnprotectedNames(acted, state)
		}
	case actionfacts.PathAccessWrite:
		if findHandsEntriesToWriter(command) {

			return !findDeletesOnlyUnprotectedNames(command, state)
		}
		if findCopiesOutTo(command, candidate) {

			return true
		}

		link := strings.EqualFold(command.Program, "ln")
		if !link && !hasAnyOperation(command, actionfacts.OperationCopy, actionfacts.OperationMove) {
			return false
		}
		if state != "" {
			return true
		}
		destination := strings.TrimRight(strings.ReplaceAll(exactSemanticPathValue(candidate), `\`, "/"), "/")
		var sources []string
		if link {

			sources = actionfacts.LinkTargets(command.Argv)
		}
		for _, source := range facts.Paths {
			if !link && source.CommandID == candidate.CommandID && source.Access != actionfacts.PathAccessWrite {
				sources = append(sources, exactSemanticPathValue(source))
			}
		}
		for _, source := range sources {
			base := path.Base(strings.TrimRight(strings.ReplaceAll(source, `\`, "/"), "/"))
			if base == "." || base == ".." || base == "/" || destination == "" {
				continue
			}
			landing := candidate
			landing.Value = destination + "/" + base
			landing.Normalized, landing.Resolved = landing.Value, landing.Value
			if matchesActiveDefenseClawState(facts, landing) {
				return true
			}
		}
	}
	return false
}

// findDeletesOnlyUnprotectedNames reports a find -delete that removes only
// entries no protected state name can be (log cleanup such as
// `find ~/.defenseclaw -name '*.log' -mtime +7 -delete`), not the tree it
// starts from (GAP-2075). It holds only for a find from the state root
// (state ""), whose tests are all joined by AND, with every -name or -iname
// pattern a cleanup pattern (findPatternIsCleanupOnly) and one of them before
// the first action. find evaluates its expression left to right, so an
// action placed before the name test (`find ~/.defenseclaw -delete -name
// '*.log'`) runs on every entry (GAP-2075). A start at a protected tree, a
// time, size or path test alone, and an OR or a negation never exempt,
// because each can still reach config.yaml, a hook, a rule pack file or the
// saved installer.
func findDeletesOnlyUnprotectedNames(command actionfacts.CommandFact, state string) bool {
	if state != "" {
		return false
	}
	return findDeletesOnlyNames(command, findPatternIsCleanupOnly, findCommandActsOnEntryOnly)
}

// findDeletesOnlyNames is findDeletesOnlyUnprotectedNames with the name
// test judged by cleanup and each -exec/-execdir/-ok/-okdir command by
// command (GAP-2305).
func findDeletesOnlyNames(
	command actionfacts.CommandFact,
	cleanup func(pattern string, fold bool) bool,
	commandOK func(words []string, inEntryDir bool) bool,
) bool {
	if !strings.EqualFold(command.Program, "find") || len(command.Argv) < 2 {
		return false
	}
	named, acted := false, false
	index := findExpressionStart(command.Argv)
	for ; index < len(command.Argv); index++ {
		argument := strings.ToLower(command.Argv[index])
		switch argument {
		case "-o", "-or", "!", "-not", ",":
			return false
		case "-name", "-iname":
			if index+1 >= len(command.Argv) {
				return false
			}
			index++
			pat := command.Argv[index]
			if pat == "" && index < len(command.Arguments) {
				pat = command.Arguments[index].StaticGlob
			}
			if !cleanup(pat, argument == "-iname") {
				return false
			}
			named = named || !acted
		case "-delete":
			if !named {
				return false
			}
			acted = true
		case "-exec", "-execdir", "-ok", "-okdir":
			if !named {
				return false
			}
			acted = true

			end := index + 1
			for end < len(command.Argv) && command.Argv[end] != ";" && command.Argv[end] != "+" {
				end++
			}

			if !commandOK(command.Argv[index+1:end], argument == "-execdir" || argument == "-okdir") {
				return false
			}
			index = end
		default:

			arity, known := findPrimaryArity[argument]
			if !known && !strings.HasPrefix(argument, "-newer") {
				return false
			}
			if !known {
				arity = 1
			}

			if (argument == "-depth" || argument == "-d") && index+1 < len(command.Argv) &&
				findNumericArgument(command.Argv[index+1]) {
				arity = 1
			}
			if index+arity >= len(command.Argv) {
				return false
			}
			index += arity
		}
	}
	return named && acted
}

// findCommandActsOnEntryOnly reports an -exec/-execdir/-ok/-okdir command
// that reaches only the entry find hands it (GAP-2305): a program that only
// reads or copies out what it is handed (a copy-out output is judged on its
// own), or rm, unlink, rmdir, shred, gzip, bzip2 or xz with only plain
// options and the entry itself ({}, or ./{} where -execdir runs it).
// {} inside a longer word, any other operand and a shell or wrapper reach
// past the entry.
func findCommandActsOnEntryOnly(words []string, inEntryDir bool) bool {
	if len(words) == 0 {
		return false
	}
	argv := append(append([]string{"find", "-exec"}, words...), ";")
	if !actionfacts.FindHandedEntries(argv).MayChange {
		return true
	}
	program := findProgramName(words[0])
	if _, shell := findShellPrograms[program]; shell {
		return findShellScriptActsOnEntryOnly(words)
	}
	if program == "mv" {
		return findMoveActsOnEntryOnly(words[1:], inEntryDir)
	}
	if _, entryOnly := findEntryOnlyChangers[program]; !entryOnly {
		return false
	}
	entries := 0
	for _, word := range words[1:] {
		switch {
		case word == "{}" || inEntryDir && word == "./{}":
			entries++
		case findPlainOption(word):
		default:
			return false
		}
	}
	return entries > 0
}

// findMoveActsOnEntryOnly reads `mv [options] {} /absolute/dest`: the
// entry moves out to one literal absolute destination, which the move
// facts judge on its own (log rotation out of the state root).
func findMoveActsOnEntryOnly(args []string, inEntryDir bool) bool {
	var operands []string
	for _, word := range args {
		switch {
		case findPlainOption(word):
			if strings.HasPrefix(word, "-t") || strings.HasPrefix(word, "--t") {
				return false
			}
		default:
			operands = append(operands, word)
		}
	}
	if len(operands) != 2 || operands[0] != "{}" && (!inEntryDir || operands[0] != "./{}") {
		return false
	}
	destination := operands[1]

	if operands[0] == "./{}" && strings.Contains(strings.ToLower(destination), ".defenseclaw") {
		return false
	}
	return strings.HasPrefix(destination, "/") && !strings.ContainsAny(destination, "{}$`*?[~\\") &&
		!strings.Contains("/"+destination+"/", "/../")
}

var findEntryOnlyChangers = map[string]struct{}{
	"rm": {}, "unlink": {}, "rmdir": {}, "shred": {}, "gzip": {}, "bzip2": {}, "xz": {},
}

var findShellPrograms = map[string]struct{}{
	"sh": {}, "bash": {}, "dash": {}, "zsh": {}, "ksh": {}, "mksh": {}, "ash": {}, "fish": {}, "csh": {}, "tcsh": {},
}

var findInlineInterpreters = map[string]struct{}{
	"perl": {}, "ruby": {}, "node": {}, "php": {}, "python": {}, "python3": {}, "pwsh": {}, "osascript": {},

	"awk": {}, "gawk": {}, "mawk": {}, "nawk": {}, "busybox": {}, "lua": {}, "tclsh": {}, "expect": {},
	"deno": {}, "bun": {},
}

func findProgramName(word string) string {
	return strings.ToLower(word[strings.LastIndex(word, "/")+1:])
}

// findPlainOption is an option word with no path, value or expansion in it
// (-f, -rf, --force, -9, --).
func findPlainOption(word string) bool {
	return len(word) > 1 && word[0] == '-' && !strings.ContainsAny(word, "/={}$`~*?[\\'\";&|<>() ")
}

// findShellScriptActsOnEntryOnly reads `sh -c 'rm -f "$1"' _ {}`: a script
// that is one simple command of an entry-only changer with plain options
// and only "$1" or "$@" as operands, handed only {}. Any other script
// (a $(dirname ...), ${1%/*}, a redirect, a second command) may reach past
// the entry.
func findShellScriptActsOnEntryOnly(words []string) bool {
	if len(words) < 5 || words[1] != "-c" || strings.Contains(words[3], "{}") {
		return false
	}
	for _, word := range words[4:] {
		if word != "{}" {
			return false
		}
	}
	fields := strings.Fields(words[2])
	if len(fields) < 2 {
		return false
	}
	if _, entryOnly := findEntryOnlyChangers[findProgramName(fields[0])]; !entryOnly ||
		strings.ContainsAny(fields[0], "$`\\'\";&|<>(){}*?[~=") {
		return false
	}
	operands := 0
	for _, field := range fields[1:] {
		switch field {
		case `"$1"`, `"$@"`, "$1", "$@":
			operands++
		default:
			if !findPlainOption(field) {
				return false
			}
		}
	}
	return operands > 0
}

// findCommandStaysOffStateOf judges an -exec/-execdir/-ok/-okdir command
// that is handed only entries outside the state (its name test matches no
// state name, or it runs from an unprotected state subtree such as logs/):
// it stays off the state when it acts on the entry only or when none of
// its words can reach the state on its own (findWordReachesState). So
// normal work with plain words and {}.ext stays allowed (`-execdir git
// pull`, `-execdir make clean`, `ffmpeg -i {} {}.mp3`, `bash -c 'wc -l
// "$1"' _ {}`, pod check11), and `-execdir rm -rf .defenseclaw`, `rm {}
// ~/.defenseclaw/config.yaml`, `rm -rf {}/..`, `-execdir rm -rf ../hooks`
// and a script with $(dirname ...) or ${1%/*} do not (GAP-2305). Inline
// code and commands read from stdin (xargs, parallel) are not read here,
// so they never stay off.
func findCommandStaysOffStateOf(home, root string, stripDirs bool) func(words []string, inEntryDir bool) bool {
	return func(words []string, inEntryDir bool) bool {
		if findCommandActsOnEntryOnly(words, inEntryDir) {
			return true
		}
		if len(words) == 0 {
			return false
		}
		for index, word := range words {
			program := findProgramName(word)
			if _, commandString := findCommandStringPrograms[program]; commandString &&
				findWordMayRunAsProgram(words, index) {
				return false
			}
			if _, shell := findShellPrograms[program]; shell && findShellOnlyParses(words, index) {

				continue
			}
			if _, shell := findShellPrograms[program]; shell {

				if index == 0 {
					return findShellInvocationStaysOff(words, home, root, inEntryDir, stripDirs)
				}
				if findShellRunsAScript(words, index) {
					return false
				}
			}
			if findSedRunsOrWrites(words[index:]) {
				return false
			}
			pythonModule := strings.HasPrefix(program, "python") && index+1 < len(words) && words[index+1] == "-m"
			if _, inline := findInlineInterpreters[program]; inline && !pythonModule {
				return false
			}
			if program == "xargs" || program == "parallel" {
				return false
			}
			if findWordReachesState(word, home, root, inEntryDir) {
				return false
			}
		}
		return true
	}
}

// findShellRunsAScript reports a shell word after the first that runs a
// script: a runner stands before it (`env sh -c`, `sudo bash x.sh`,
// `nice -n 5 bash x.sh`) or a -c option follows it.
func findShellRunsAScript(words []string, index int) bool {
	if findWordMayRunAsProgram(words, index) {
		return true
	}
	for _, word := range words[index+1:] {
		if findPlainOption(word) && !strings.HasPrefix(word, "--") && strings.ContainsRune(word, 'c') {
			return true
		}
	}
	return false
}

// findWordReachesState reports a command word, or a rendered word of a
// shell script (findShellScriptStaysOff), that can name DefenseClaw state on its own: the
// state root name, {} followed by '/', a '..' component, '.', a command or
// parameter substitution, dirname, a dot-name glob, another user's home or
// an unknown variable, a path that is the state root, inside it or above
// it, and (where the command runs in the find's working directory, which
// may be the root) a relative path that starts with a state name.
func findWordReachesState(word, home, root string, inEntryDir bool) bool {
	if strings.Contains(strings.ToLower(word), ".defenseclaw") || strings.Contains(word, "{}/") ||
		strings.Contains(word, "$(") || strings.Contains(word, "${") || strings.Contains(word, "`") {
		return true
	}
	lowerRoot := strings.ToLower(path.Clean(root))
	tokens := strings.FieldsFunc(word, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || strings.ContainsRune("\"';&|<>()=,", r)
	})
	for _, token := range tokens {
		if findProgramName(token) == "dirname" || token == "." || token == "./" ||
			strings.HasPrefix(token, ".") && strings.ContainsAny(token, "*?[") {
			return true
		}
		for _, part := range strings.Split(token, "/") {
			if part == ".." {
				return true
			}
		}
		resolved := token
		switch {
		case token == "~" || strings.HasPrefix(token, "~/"):
			if home == "" {
				return true
			}
			resolved = home + token[1:]
		case token == "$HOME" || strings.HasPrefix(token, "$HOME/"):
			if home == "" {
				return true
			}
			resolved = home + strings.TrimPrefix(token, "$HOME")
		case strings.HasPrefix(token, "~"):
			return true
		case strings.HasPrefix(token, "$"):

			if len(token) < 2 || !strings.ContainsRune("0123456789@*#", rune(token[1])) {
				return true
			}
			continue
		}
		if strings.HasPrefix(resolved, "/") {
			clean := strings.ToLower(path.Clean(resolved))
			if clean == "/" || clean == lowerRoot || strings.HasPrefix(clean, lowerRoot+"/") ||
				strings.HasPrefix(lowerRoot, clean+"/") {
				return true
			}
			continue
		}
		if inEntryDir {
			continue
		}
		first := strings.ToLower(strings.SplitN(strings.TrimPrefix(token, "./"), "/", 2)[0])
		for _, name := range protectedStateNameSamples {
			if first == strings.ToLower(name) {
				return true
			}
		}
	}
	return false
}

// findReachesPastItsEntries reports a written find starting point whose
// -exec/-execdir/-ok/-okdir command may change more than the entry it is
// handed: from anywhere in the state tree, logs/ included,
// `-execdir rm -rf ../hooks` or a shell script reaches the protected
// trees beside it (GAP-2305).
func findReachesPastItsEntries(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	if candidate.Access != actionfacts.PathAccessWrite {
		return false
	}
	command, ok := integrityCommandByID(facts, candidate.CommandID)
	if !ok || !strings.EqualFold(command.Program, "find") {
		return false
	}

	staysOff := findCommandStaysOffStateOf(facts.ActiveHome, path.Join(path.Clean(facts.ActiveHome), ".defenseclaw"), false)
	argv := command.Argv
	for index := 1; index < len(argv); index++ {
		action := argv[index]
		switch action {
		case "-exec", "-execdir", "-ok", "-okdir":
		default:
			continue
		}
		end := index + 1
		for end < len(argv) && argv[end] != ";" && argv[end] != "+" {
			end++
		}
		if !staysOff(argv[index+1:end], action == "-execdir" || action == "-okdir") {
			return true
		}
		index = end
	}
	return false
}

// findExpressionStart returns the index of the first expression word of a
// find argv: after the options (GNU -H/-L/-P/-D/-O, BSD option letters
// E/H/L/P/X/d/s/x and -f path, GAP-2135) and the starting points.
func findExpressionStart(argv []string) int {
	index := 1
	for index < len(argv) {
		argument := argv[index]
		switch {
		case argument == "-D":
			index += 2
		case strings.HasPrefix(argument, "-O") && len(argument) > 2:
			index++
		case findOptionLetters(argument):
			index++
			if strings.HasSuffix(argument, "f") {

				index++
			}
		case findAttachedPathOption(argument):

			index++
		case argument == "--":

			index++
		default:
			for index < len(argv) && !strings.HasPrefix(argv[index], "-") &&
				argv[index] != "(" && argv[index] != ")" && argv[index] != "!" && argv[index] != "," {
				index++
			}
			return index
		}
	}
	return index
}

// findOptionLetters reports a word of GNU or BSD find option letters before
// the starting points (-H, -L, -P, -E, -X, -d, -s, -x, combined as BSD getopt
// allows, ending in an optional f that takes a path).
func findOptionLetters(word string) bool {
	if len(word) < 2 || word[0] != '-' {
		return false
	}
	return strings.Trim(strings.TrimSuffix(word[1:], "f"), "EHLPXdsx") == ""
}

// findAttachedPathOption reports BSD find option letters ending in an f
// with its path attached (`-f/path`, `-xf/path`, GAP-2135).
func findAttachedPathOption(word string) bool {
	at := strings.IndexByte(word, 'f')
	return len(word) > 2 && word[0] == '-' && at > 0 && at < len(word)-1 &&
		strings.Trim(word[1:at], "EHLPXdsx") == ""
}

// findAncestorStartChangesState judges a find starting point that contains
// the active state root (find ~, find /home, find /, or '.' in such a
// working directory; GAP-2267): it reaches the state tree as a start at
// the root does, so -delete, an embedded rm, a hand-off to a writer or a
// pipe into xargs rm changes it, unless the tests before the action keep
// to names that are never protected (find ~ -name '*.tmp' -delete) or
// -maxdepth stops above the root's entries (find ~ -maxdepth 1 -type f).
func findAncestorStartChangesState(facts actionfacts.Facts, candidate actionfacts.PathFact, lineStaysOff func() bool, clientTargets map[string]string) bool {
	command, ok := integrityCommandByID(facts, candidate.CommandID)
	if !ok || !strings.EqualFold(command.Program, "find") ||
		candidate.Flavor != "" && candidate.Flavor != actionfacts.PathFlavorPOSIX || facts.ActiveHome == "" ||
		!findStartingPoint(command, candidate) {
		return false
	}
	acted := command
	switch candidate.Access {
	case actionfacts.PathAccessDelete:
	case actionfacts.PathAccessWrite:
		if !findHandsEntriesToWriter(command) {
			return false
		}
	case actionfacts.PathAccessRead:
		if !findPipedToWriter(facts, command) {
			return false
		}
		acted.Argv = append(append([]string(nil), command.Argv...), "-delete")
	default:
		return false
	}
	value := v2NormalizeMSYSDrivePrefix(exactSemanticPathValue(candidate))
	start := path.Clean(value)
	root := path.Join(path.Clean(facts.ActiveHome), ".defenseclaw")
	prefix := strings.TrimRight(start, "/") + "/"

	under := strings.HasPrefix(root, prefix)
	if actionfacts.DriveSlashPath(root) && actionfacts.DriveSlashPath(prefix) {
		under = len(root) >= len(prefix) && strings.EqualFold(root[:len(prefix)], prefix)
	}
	if !path.IsAbs(start) && !actionfacts.DriveSlashPath(value) || !under {
		return false
	}

	noStateName := func(pattern string, fold bool) bool {
		return findPatternMatchesNoStateName(pattern, fold) && !activeStateTreeHasNameFor(clientTargets, root, pattern, fold)
	}
	if findDeletesOnlyNames(acted, func(pattern string, fold bool) bool {
		return findPatternIsCleanupOnly(pattern, fold) || findPatternIsRegenerableBytecode(pattern, fold) || noStateName(pattern, fold)
	}, findCommandActsOnEntryOnly) || findDeletesOnlyNames(acted, noStateName,
		findCommandStaysOffStateOf(facts.ActiveHome, root, findStripDirectoriesStayOff(facts, command, root, lineStaysOff))) {
		return false
	}

	depth := strings.Count(root[len(prefix):], "/") + 1
	if maxDepth, ok := findMaxDepth(command.Argv); ok &&
		(maxDepth < depth || maxDepth == depth && findTypeSkipsDirectories(command.Argv)) {
		return false
	}
	return true
}

// findStartingPoint reports a path fact that names one of the starting points
// of the find: a word before its first expression primary. A path of an
// -exec program (the folder find -exec mv {} / moves into) is no starting
// point, so it cannot make the find reach the state root from above
// (rel-1-0-10:GAP-0018).
func findStartingPoint(command actionfacts.CommandFact, candidate actionfacts.PathFact) bool {
	if len(command.Argv) < 2 {
		return false
	}
	end := min(findExpressionStart(command.Argv), len(command.Argv))
	for _, word := range command.Argv[1:end] {

		if word != "" && (word == candidate.Value || word == candidate.Normalized || word == candidate.Resolved) {
			return true
		}
	}
	return false
}

// findPatternMatchesNoStateName reports a -name/-iname pattern that
// matches no DefenseClaw state file or tree name (and not .defenseclaw).
func findPatternMatchesNoStateName(pattern string, fold bool) bool {
	if pattern == "" || strings.Contains(pattern, "/") {
		return false
	}
	if fold {
		pattern = strings.ToLower(pattern)
	}
	for _, name := range append([]string{".defenseclaw"}, protectedStateNameSamples...) {
		if fold {
			name = strings.ToLower(name)
		}
		if matched, err := path.Match(pattern, name); err != nil || matched {
			return false
		}
	}
	return true
}

// findMaxDepth returns the -maxdepth (BSD -depth n is not a limit) of a
// find argv.
func findMaxDepth(argv []string) (int, bool) {
	for index := findExpressionStart(argv); index+1 < len(argv); index++ {
		if strings.EqualFold(argv[index], "-maxdepth") {
			value, err := strconv.Atoi(argv[index+1])
			return value, err == nil && value >= 0
		}
	}
	return 0, false
}

// findTypeSkipsDirectories reports a find whose expression is one AND
// chain with a -type test that excludes directories (-type f, -type l,
// GNU -type f,l).
func findTypeSkipsDirectories(argv []string) bool {
	skips := false
	for index := findExpressionStart(argv); index < len(argv); index++ {
		switch strings.ToLower(argv[index]) {
		case "-o", "-or", "!", "-not", ",":
			return false
		case "-type":
			if index+1 < len(argv) && !strings.Contains(argv[index+1], "d") {
				skips = true
			}
		}
	}
	return skips
}

// findHandsEntriesToWriter reports a find whose -exec/-execdir/-ok/-okdir
// program may change the entries it is handed (GAP-2122): its starting
// points carry a written path fact with no proven operation.
func findHandsEntriesToWriter(command actionfacts.CommandFact) bool {
	return strings.EqualFold(command.Program, "find") &&
		actionfacts.FindEmbeddedCommandMayChange(command.Argv)
}

// findCopiesOutTo reports a written candidate that is the output of a
// find's copy-out (-exec cp {} DEST, tar -cf ARCHIVE {}, ...): the found
// entries are only read and the output is written (pod check8).
func findCopiesOutTo(command actionfacts.CommandFact, candidate actionfacts.PathFact) bool {
	if !strings.EqualFold(command.Program, "find") || candidate.Access != actionfacts.PathAccessWrite {
		return false
	}
	for _, output := range actionfacts.FindHandedEntries(command.Argv).Outputs {
		if output == candidate.Value {
			return true
		}
	}
	return false
}

// provenPartialFindHandOff proves a state change by a find that hands what
// it finds to a program that may write or remove it (sh -c, a sudo or env
// wrapper, truncate, cp, ...; GAP-2122). The embedded program is not read,
// so the action stays partial, but the starting points are exact: the
// shell expands them before find runs. The cleanup exemption of -delete
// still applies (stateTreeEntryChanged).
func provenPartialFindHandOff(
	facts actionfacts.Facts,
	projected actionfacts.CommandFact,
	candidate actionfacts.PathFact,
) bool {
	handsOff := candidate.Access == actionfacts.PathAccessWrite &&
		(findHandsEntriesToWriter(projected) || findCopiesOutTo(projected, candidate)) ||
		candidate.Access == actionfacts.PathAccessRead && findPipedToWriter(facts, projected) ||
		candidate.Access == actionfacts.PathAccessDelete && findDeletesBesideItsExec(projected) ||

		actionfacts.IsEmbeddedProgramCommand(projected) && stateCommandMutatesPath(projected, candidate)
	if !handsOff {
		return false
	}
	original, ok := integrityCommandByID(facts, projected.ID)
	return ok && original.Effect == actionfacts.EffectExecute && !original.ControlFlowUncertain
}
