// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"path"
	"strconv"
	"strings"
)

// findPipedToWriter reports a find with no -exec of its own whose output a
// later xargs of its pipeline (through pass-through stages such as tee,
// and behind a wrapper such as sudo) hands to a program that may change
// it, or copies it into DefenseClaw state
// (`find ~/.defenseclaw/hooks | xargs rm -f`, GAP-2122).
func findPipedToWriter(facts actionfacts.Facts, command actionfacts.CommandFact) bool {
	if !strings.EqualFold(command.Program, "find") || command.PipelineID == 0 ||
		findHasExecAction(command.Argv) {
		return false
	}
	for _, other := range facts.Commands {
		if other.ID <= command.ID || !strings.EqualFold(other.Program, "xargs") ||
			!commandInPipeline(facts, other, command.PipelineID) {
			continue
		}
		handed := xargsHandedEntries(other.Argv)
		if handed.MayChange {
			return true
		}
		for _, output := range handed.Outputs {
			if handOffOutputInState(facts, output) {
				return true
			}
		}
	}
	return false
}

// commandInPipeline reports a command of the pipeline, or one a wrapper
// of the pipeline runs (`find ... | sudo xargs rm`: the xargs is the
// child of the sudo stage).
func commandInPipeline(facts actionfacts.Facts, command actionfacts.CommandFact, pipeline int64) bool {
	for depth := 0; depth < 8; depth++ {
		if command.PipelineID == pipeline {
			return true
		}
		parent, ok := integrityCommandByID(facts, command.ParentCommandID)
		if command.ParentCommandID == 0 || !ok {
			return false
		}
		command = parent
	}
	return false
}

// handOffOutputInState reports a copy-out output (relative to the hook's
// working directory) inside the active DefenseClaw state.
func handOffOutputInState(facts actionfacts.Facts, output string) bool {
	if !path.IsAbs(output) {
		if facts.CWD == "" {
			return true
		}
		output = path.Join(facts.CWD, output)
	}
	output = path.Clean(output)
	candidate := actionfacts.PathFact{
		Access: actionfacts.PathAccessWrite, Flavor: actionfacts.PathFlavorPOSIX,
		Value: output, Normalized: output, Absolute: true, Resolved: output,
	}
	for _, relative := range []func(actionfacts.Facts, actionfacts.PathFact) (string, bool){
		activeHomeRelative, exactActiveDefenseClawRelative,
	} {
		if value, ok := relative(facts, candidate); ok {
			value = strings.TrimRight(value, "/")
			if value == ".defenseclaw" || strings.HasPrefix(value, ".defenseclaw/") {
				return true
			}
		}
	}
	return false
}

// findDeletesBesideItsExec reports a find with its own -delete action and
// an -exec/-execdir/-ok/-okdir command (pod check9, GAP-2122). The command
// keeps the find partial (a reader, a copy-out, sh -c, ...), but the
// -delete is find's own and removes every entry that reaches it:
// `find ~/.defenseclaw/hooks -type f -exec cat {} \; -delete` empties
// hooks/ whatever cat does. Its delete facts are exact, so the state owner
// judges them with the same order-aware cleanup exemption
// (`-name '*.log' -exec cat {} \; -delete` stays log cleanup).
func findDeletesBesideItsExec(command actionfacts.CommandFact) bool {
	if !strings.EqualFold(command.Program, "find") || !findHasExecAction(command.Argv) {
		return false
	}
	for index := findExpressionStart(command.Argv); index < len(command.Argv); index++ {
		switch strings.ToLower(command.Argv[index]) {
		case "-delete":
			return true
		case "-exec", "-execdir", "-ok", "-okdir":

			for index+1 < len(command.Argv) && command.Argv[index+1] != ";" && command.Argv[index+1] != "+" {
				index++
			}
			index++
		}
	}
	return false
}

// argvOperands returns the words after the program. A partial parse can
// keep a command's Program but withhold its Argv (PowerShell reads
// `find ... -exec cmd {} \;` as partial with no argv, GAP-2410), so a
// helper that walks argv[1:] behind a Program check alone would panic in
// the hook evaluator, and a panic blocks in every fail mode.
func argvOperands(argv []string) []string {
	if len(argv) < 2 {
		return nil
	}
	return argv[1:]
}

func findHasExecAction(argv []string) bool {
	for _, argument := range argvOperands(argv) {
		switch argument {
		case "-exec", "-execdir", "-ok", "-okdir":
			return true
		}
	}
	return false
}

// xargsHandedEntries reads what the program of an xargs argv does with the
// names it is handed. With no program xargs runs echo; an option it does
// not know may hide the program, so it counts as a change.
func xargsHandedEntries(argv []string) actionfacts.HandedEntries {
	start, replace, known := actionfacts.XargsProgram(argv)
	if !known {
		return actionfacts.HandedEntries{MayChange: true}
	}
	if start >= len(argv) {
		return actionfacts.HandedEntries{}
	}
	return actionfacts.XargsHandedEntries(argv[start:], replace)
}

var findPrimaryArity = map[string]int{
	"(": 0, ")": 0, "-a": 0, "-and": 0,
	"-depth": 0, "-d": 0, "-xdev": 0, "-mount": 0, "-x": 0, "-noleaf": 0, "-follow": 0,
	"-daystart": 0, "-ignore_readdir_race": 0, "-noignore_readdir_race": 0,
	"-warn": 0, "-nowarn": 0, "-empty": 0, "-true": 0, "-false": 0,
	"-readable": 0, "-writable": 0, "-executable": 0, "-nouser": 0, "-nogroup": 0,
	"-print": 0, "-print0": 0, "-ls": 0, "-prune": 0, "-quit": 0,
	"-type": 1, "-xtype": 1, "-path": 1, "-ipath": 1, "-wholename": 1, "-iwholename": 1,
	"-regex": 1, "-iregex": 1, "-regextype": 1, "-lname": 1, "-ilname": 1,
	"-perm": 1, "-user": 1, "-group": 1, "-uid": 1, "-gid": 1, "-size": 1,
	"-mtime": 1, "-atime": 1, "-ctime": 1, "-btime": 1, "-mmin": 1, "-amin": 1, "-cmin": 1, "-bmin": 1,
	"-links": 1, "-inum": 1, "-samefile": 1, "-maxdepth": 1, "-mindepth": 1, "-used": 1,
	"-fstype": 1, "-context": 1, "-files0-from": 1, "-flags": 1,
	"-fprint": 1, "-fprint0": 1, "-fls": 1, "-printf": 1,
	"-fprintf": 2,

	"-anewer": 1, "-cnewer": 1, "-bnewer": 1,
	"-acl": 0, "-sparse": 0, "-xattr": 0, "-xattrname": 1,
}

// findNumericArgument reports a find numeric argument: digits with an
// optional leading + or -.
func findNumericArgument(word string) bool {
	word = strings.TrimLeft(word, "+-")
	if word == "" {
		return false
	}
	for _, r := range word {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

var protectedStateNameSamples = []string{
	".env", "config.yaml", "confidence_policy.yaml", "guardrail_runtime.json",
	"device.key", "picked_connector", "custom-providers.json", "audit.db",
	"audit.db-wal", "audit.db-shm", "judge.db", "judge.db-wal", "judge.db-shm",
	"judge_bodies.db", "judge_bodies.db-wal", "judge_bodies.db-shm",
	"cache", "hooks", "installer", "policies", "previous", "quarantine",
	"receipts", "registries",
	"claude-code-hook.sh", "inspect-tool.sh", "_hardening.sh", "hook.ps1", "hook.cmd",
	"install.sh", "install.ps1", "binaries.sha256", "installer.sha256",
	"defenseclaw-hook-post", "default.yaml", "rules.yml", "policy.rego", "data.json",
}

var cleanupNameMarkers = []string{".log", ".tmp", ".bak", ".old", ".gz", ".jsonl"}

// findPatternIsCleanupOnly reports a -name/-iname pattern that selects only
// cleanup files: it carries a cleanup marker as literal text (outside any
// bracket expression or wildcard, findPatternLiteralText) and matches none
// of the sample protected names. Every other pattern (a hook name,
// codex*, *.yaml, *) can reach protected state and is not exempt (GAP-2075).
func findPatternIsCleanupOnly(pattern string, fold bool) bool {
	if fold {
		pattern = strings.ToLower(pattern)
	}
	literal, ok := findPatternLiteralText(pattern)
	if !ok {
		return false
	}
	literal = strings.ToLower(literal)
	marked := false
	for _, marker := range cleanupNameMarkers {
		if strings.Contains(literal, marker) {
			marked = true
			break
		}
	}
	if !marked {
		return false
	}
	for _, name := range protectedStateNameSamples {
		if fold {
			name = strings.ToLower(name)
		}
		matched, err := path.Match(pattern, name)
		if err != nil || matched {
			return false
		}
	}
	return true
}

// findPatternLiteralText returns the text a name must hold for a find glob
// pattern to match it: escaped characters are kept, while '*', '?' and a
// whole bracket expression become a separator, so a cleanup marker spelled
// inside a bracket (`codex*[.log]*` matches codex-hook.sh) is not literal
// (GAP-2075). An unterminated bracket reports false.
func findPatternLiteralText(pattern string) (string, bool) {
	var literal strings.Builder
	for index := 0; index < len(pattern); index++ {
		switch character := pattern[index]; character {
		case '\\':
			if index+1 < len(pattern) {
				index++
				literal.WriteByte(pattern[index])
			}
		case '*', '?':
			literal.WriteByte(0)
		case '[':
			end := index + 1
			if end < len(pattern) && (pattern[end] == '!' || pattern[end] == '^') {
				end++
			}
			if end < len(pattern) && pattern[end] == ']' {
				end++
			}
			for end < len(pattern) && pattern[end] != ']' {
				if pattern[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(pattern) {
				return "", false
			}
			index = end
			literal.WriteByte(0)
		default:
			literal.WriteByte(character)
		}
	}
	return literal.String(), true
}

// chmodAddsGroupOrOtherWrite reports a chmod whose mode gives group or
// other write: an octal mode with 0o022 bits, or a symbolic clause naming
// g, o or a with + or = and w, or a macOS ACL entry (+a, =a, +ai and their
// # forms) that allows a write permission. A mode with no who letters is
// filtered by the umask and is not counted. GNU (-R -c -f -v) and BSD/macOS
// (-h -H -L -P) options before the mode are skipped.
func chmodAddsGroupOrOtherWrite(command actionfacts.CommandFact) bool {
	argv := command.Argv
	for index := 1; index < len(argv); index++ {
		argument := argv[index]
		switch {
		case argument == "--":
			continue
		case strings.HasPrefix(argument, "--"):
			if strings.HasPrefix(argument, "--reference") {
				return false
			}
			continue
		case len(argument) > 1 && argument[0] == '-' && strings.Trim(argument[1:], "RcfvhHLP") == "":
			continue
		case argument == "+a" || argument == "=a" || argument == "+ai":
			return index+1 < len(argv) && chmodACLAllowsWrite(argv[index+1])
		case argument == "+a#" || argument == "=a#" || argument == "+ai#":
			return index+2 < len(argv) && chmodACLAllowsWrite(argv[index+2])
		}
		return chmodModeAddsGroupOrOtherWrite(argument)
	}
	return false
}

// chmodACLAllowsWrite reports a macOS ACL entry ("everyone allow write")
// that grants a permission which changes a file or a directory's entries.
func chmodACLAllowsWrite(entry string) bool {
	fields := strings.FieldsFunc(strings.ToLower(entry), func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t'
	})
	allow := false
	for _, field := range fields {
		switch field {
		case "allow":
			allow = true
		case "deny":
			return false
		case "write", "append", "add_file", "add_subdirectory", "delete", "delete_child", "writesecurity", "chown":
			if allow {
				return true
			}
		}
	}
	return false
}

func chmodModeAddsGroupOrOtherWrite(mode string) bool {
	if mode != "" && strings.Trim(mode, "01234567") == "" {
		value, err := strconv.ParseUint(mode, 8, 32)
		return err == nil && value&0o022 != 0
	}
	for _, clause := range strings.Split(mode, ",") {
		who := strings.TrimLeft(clause, "ugoa")
		groupOrOther := strings.ContainsAny(clause[:len(clause)-len(who)], "goa")
		for operations := who; operations != ""; {
			operator := operations[0]
			rest := strings.TrimLeft(operations[1:], "rwxXstugo")
			perms := operations[1 : len(operations)-len(rest)]
			if groupOrOther && (operator == '+' || operator == '=') && strings.ContainsAny(perms, "wugo") {
				return true
			}
			if operator != '+' && operator != '-' && operator != '=' {
				return false
			}
			operations = rest
		}
	}
	return false
}

func exactActiveDefenseClawRelative(facts actionfacts.Facts, candidate actionfacts.PathFact) (string, bool) {
	home := strings.TrimRight(path.Clean(facts.ActiveHome), "/")
	resolved := path.Clean(exactSemanticPathValue(candidate))
	if home == "" || !strings.HasPrefix(resolved, home+"/") {
		return "", false
	}
	return strings.TrimPrefix(resolved, home+"/"), true
}

func integrityPathHasFixtureSegment(value string) bool {
	for _, component := range strings.Split(
		strings.Trim(canonicalSemanticPath(value), "/"),
		"/",
	) {
		switch component {
		case "testdata", "test-data", "fixture", "fixtures",
			"example", "examples", "docs",
			"__tests__", "__fixtures__", "__mocks__":
			return true
		}
	}
	return false
}

func integrityDecimal(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func integrityExecutingOwnedCommand(
	command actionfacts.CommandFact,
	programs ...string,
) bool {
	if command.Effect != actionfacts.EffectExecute ||
		!command.ArgvComplete {
		return false
	}
	return oneOfFold(command.Program, programs...)
}

func sudoDiscoveryOrElevationDisposition(
	_ actionfacts.Facts,
	command actionfacts.CommandFact,
) (bool, bool) {
	if !oneOfFold(command.Program, "sudo") {
		return false, false
	}
	return sudoArgvDisposition(command.Argv, false)
}

// sudoArgvDisposition parses a sudo argv. wide also reads clustered short
// options and looks through env and command for the shell sudo starts.
func sudoArgvDisposition(argv []string, wide bool) (bool, bool) {
	if len(argv) < 2 {
		return false, false
	}
	valueOptions := map[string]struct{}{
		"-C": {}, "--close-from": {}, "-D": {}, "--chdir": {},
		"-g": {}, "--group": {}, "--host": {},
		"-p": {}, "--prompt": {}, "-R": {}, "--chroot": {},
		"-r": {}, "--role": {}, "-t": {}, "--type": {},
		"-T": {}, "--command-timeout": {}, "-U": {}, "--other-user": {},
		"-u": {}, "--user": {},
	}
	flagOptions := map[string]struct{}{
		"-A": {}, "--askpass": {}, "-b": {}, "--background": {},
		"-E": {}, "--preserve-env": {}, "-H": {}, "--set-home": {},
		"-K": {}, "--remove-timestamp": {}, "-k": {}, "--reset-timestamp": {},
		"-n": {}, "--non-interactive": {}, "-P": {}, "--preserve-groups": {},
		"-S": {}, "--stdin": {}, "-v": {}, "--validate": {},
	}

	discovery := false
	shellMode := false
	for index := 1; index < len(argv); index++ {
		argument := argv[index]
		if argument == "--" {
			index++
			if index >= len(argv) {
				return false, false
			}
			return discovery || shellMode || privilegeTargetShell(argv[index:], wide), true
		}
		switch argument {
		case "-l", "-ll", "--list":
			discovery = true
			continue
		case "-s", "--shell", "-i", "--login":
			shellMode = true
			continue
		case "--help", "-V", "--version":
			return false, true
		case "-h":

			if index+1 >= len(argv) {
				return false, !discovery && !shellMode
			}
			if argv[index+1] == "" ||
				strings.HasPrefix(argv[index+1], "-") {
				return false, false
			}
			index++
			continue
		}
		key, value, joined := strings.Cut(argument, "=")
		if key == "--preserve-env" && joined {
			if value == "" {
				return false, false
			}
			continue
		}
		if _, consumes := valueOptions[key]; consumes {
			if joined {
				if value == "" {
					return false, false
				}
				continue
			}
			if index+1 >= len(argv) || argv[index+1] == "" {
				return false, false
			}
			index++
			continue
		}
		if _, flag := flagOptions[argument]; flag {
			continue
		}
		if wide && len(argument) > 2 && argument[0] == '-' && argument[1] != '-' {
			consumesNext, ok := sudoShortOptionCluster(argument[1:], &discovery, &shellMode)
			if !ok {
				return false, false
			}
			if consumesNext {
				if index+1 >= len(argv) || argv[index+1] == "" {
					return false, false
				}
				index++
			}
			continue
		}
		if strings.HasPrefix(argument, "-") {
			return false, false
		}
		return discovery || shellMode || privilegeTargetShell(argv[index:], wide), true
	}
	if discovery || shellMode {
		return true, true
	}
	return false, true
}

// sudoShortOptionCluster reads one cluster of sudo short options (the
// letters after the dash). A value option ends the cluster: its value is the
// rest of the word, or the next word when it is the last letter.
func sudoShortOptionCluster(letters string, discovery, shellMode *bool) (consumesNext, ok bool) {
	for index := 0; index < len(letters); index++ {
		switch letter := letters[index]; {
		case letter == 'l':
			*discovery = true
		case letter == 's' || letter == 'i':
			*shellMode = true
		case strings.IndexByte("AbEHKknPSv", letter) >= 0:
		case strings.IndexByte("CDgpRrTtUu", letter) >= 0:
			return index == len(letters)-1, true
		default:
			return false, false
		}
	}
	return false, true
}

// privilegeTargetShell reports whether the command a privilege wrapper
// starts is a shell; wide looks through a leading env or command.
func privilegeTargetShell(argv []string, wide bool) bool {
	if wide {
		argv = actionfacts.POSIXExecWrapperTarget(argv)
	}
	return len(argv) > 0 && shellProgram(argv[0])
}

func shellProgram(value string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(value, `\`, "/")))
	switch base {
	case "sh", "bash", "zsh", "dash", "ksh", "mksh", "fish":
		return true
	default:
		return false
	}
}

func containerSubcommand(
	command actionfacts.CommandFact,
) (string, int, bool) {
	for index := 1; index < len(command.Argv); index++ {
		argument := command.Argv[index]
		if argument == "--" {
			index++
			if index >= len(command.Argv) {
				return "", 0, false
			}
			return command.Argv[index], index, true
		}
		if argument == "-" || !strings.HasPrefix(argument, "-") {
			return argument, index, true
		}
		key, value, joined := strings.Cut(argument, "=")
		if containerTopLevelOwnedValue(command.Program, key, argument) {
			if joined {
				if value == "" {
					return "", 0, false
				}
			} else if index+1 >= len(command.Argv) ||
				command.Argv[index+1] == "" {
				return "", 0, false
			} else {
				index++
			}
			continue
		}
		if containerTopLevelOwnedFlag(command.Program, argument) {
			continue
		}
		return "", 0, false
	}
	return "", 0, false
}

func containerTopLevelOwnedValue(program, key, raw string) bool {
	if raw == "-l" {
		return true
	}
	switch key {
	case "--api-cors-header", "--config", "--log-level", "--tlscacert",
		"--tlscert", "--tlskey":
		return true
	case "-H", "--host":
		return oneOfFold(program, "docker")
	case "-c", "--context":
		return oneOfFold(program, "docker")
	case "--url", "--connection":
		return oneOfFold(program, "podman")
	case "-a", "--address":
		return oneOfFold(program, "nerdctl")
	default:
		return false
	}
}

func containerTopLevelOwnedFlag(program, raw string) bool {
	return raw == "-D" || raw == "--debug" || raw == "--tls" ||
		raw == "--tlsverify" ||
		oneOfFold(program, "podman") && raw == "--remote"
}
