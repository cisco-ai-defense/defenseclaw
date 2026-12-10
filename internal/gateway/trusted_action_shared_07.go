// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// sedSkipLine returns the index after the next unescaped newline.
func sedSkipLine(script string, index int) int {
	for index < len(script) {
		switch script[index] {
		case '\\':
			index += 2
		case '\n':
			return index + 1
		default:
			index++
		}
	}
	return len(script)
}

var findStripSafeNeighbours = map[string]struct{}{
	"cd": {}, "pushd": {}, "popd": {}, "pwd": {}, "true": {}, ":": {}, "yes": {}, "echo": {},
	"printf": {}, "ls": {}, "mkdir": {}, "sleep": {}, "date": {}, "whoami": {},
}

// findStripDirectoriesStayOff reports that no entry of the find can strip
// to the state root, so a script word "${1%.zip}" may be read as the
// entry's sibling folder (findEntryDirectoryOperand). unzip takes its
// replace answer from stdin (`yes |`, `< answers`) and its options from
// UNZIP/UNZIPOPT, so an archive named ~/.defenseclaw.zip would unzip over
// the state root (GAP-2404 pod check19). It holds when nothing in the
// state root's parent directory but the root itself has a name that starts
// with the root's name, in any letter case (a directory that cannot be
// read counts as one), when every redirect and written path of the facts
// names a known path whose name does not, and when every command beside
// the find is one of findStripSafeNeighbours with a complete argv.
// lineStaysOff, when set, judges the other simple commands of the whole
// command line the same way (the hook judges each one on its own:
// `zip -r ~/.defenseclaw.zip . && yes | find ~ ...`).
func findStripDirectoriesStayOff(
	facts actionfacts.Facts,
	find actionfacts.CommandFact,
	root string,
	lineStaysOff func() bool,
) bool {
	rootName := findStripRootName(root)
	if rootName == "" || !findStripFactsStayOff(facts, find.ID, rootName) {
		return false
	}
	if lineStaysOff == nil {
		return hookpaths.StateRootSiblingsForFinds(root, facts) == "0"
	}
	return lineStaysOff()
}

// findStripSiblingsStayOff reports that no name beside the state root
// starts with its name (hookpaths.StateRootSiblings). The hook client's
// listing, read as the user, is used first: a managed gateway runs as
// _defenseclaw or behind ProtectHome and cannot list the home, so its own
// listing would refuse every home find (GAP-2404 pod check20). Without
// the client's fact only a gateway that may read the home lists it.
func findStripSiblingsStayOff(request trustedActionRequest, root string) bool {
	if runtime.GOOS == "windows" && strings.HasPrefix(root, "/") && actionfacts.DriveSlashPath(root[1:]) {
		root = root[1:]
	}
	for _, key := range []string{root, filepath.FromSlash(root)} {
		if value, present := request.ResolvedWriteTargets[hookpaths.StateRootSiblingsPrefix+key]; present {
			return value == "0"
		}
	}
	if request.SkipLocalFilesystemResolution || request.ProtectedHomeHook {
		return false
	}
	return hookpaths.StateRootSiblingsForFinds(root, actionfacts.Analyze(request.Input)) == "0"
}

var findStripStdinFilters = map[string]struct{}{
	"head": {}, "tail": {}, "wc": {}, "sort": {}, "uniq": {}, "grep": {}, "cat": {},
}

// findStripStdinFilterStaysOff reports a findStripStdinFilters command with
// a complete argv, no wrapper, no path fact and no word that names a file
// it would read or write: only options (and, for grep, one pattern), so it
// creates no file the find could hand on and answers no prompt from a file.
// sort -o/-T and a uniq output operand write; a long option is accepted
// only when spelled in full from findStripFilterLongOptions; a word with a
// path separator, a leading ~ or $, or a file option is refused.
func findStripStdinFilterStaysOff(facts actionfacts.Facts, command actionfacts.CommandFact) bool {
	program := strings.ToLower(command.Program)
	if _, filter := findStripStdinFilters[program]; !filter || len(command.Wrappers) != 0 ||
		command.Effect != actionfacts.EffectExecute || !command.ArgvComplete || len(command.Argv) == 0 ||
		strings.ToLower(path.Base(command.Argv[0])) != program {
		return false
	}
	for _, candidate := range facts.Paths {
		if candidate.CommandID == command.ID {
			return false
		}
	}
	patternSeen := false
	options := true
	for index := 1; index < len(command.Argv); index++ {
		word := command.Argv[index]
		if strings.ContainsAny(word, "/\\$`~") || strings.HasPrefix(word, "@") {
			return false
		}
		switch {
		case options && word == "--":
			options = false
		case options && strings.HasPrefix(word, "--"):

			name, _, attached := strings.Cut(strings.TrimPrefix(word, "--"), "=")
			takesValue, readOnly := findStripFilterLongOptions[program][name]
			if !readOnly {
				return false
			}
			if takesValue && !attached {
				if index+1 >= len(command.Argv) || strings.ContainsAny(command.Argv[index+1], "/\\$`~") {
					return false
				}
				index++
			}
			if program == "grep" && name == "regexp" {
				patternSeen = true
			}
		case options && len(word) > 1 && word[0] == '-':
			letters := word[1:]
			if program == "sort" && strings.ContainsAny(letters, "oT") ||
				program == "grep" && strings.ContainsAny(letters, "f") {
				return false
			}

			if index+1 < len(command.Argv) && findStripFilterOptionTakesValue(program, letters) {
				index++
				if program == "grep" && strings.HasSuffix(letters, "e") {
					patternSeen = true
				}
			}
		default:

			if program != "grep" || patternSeen {
				return false
			}
			patternSeen = true
		}
	}
	return true
}

var findStripFilterLongOptions = map[string]map[string]bool{
	"head": {"lines": true, "bytes": true, "quiet": false, "silent": false, "verbose": false,
		"zero-terminated": false, "help": false, "version": false},
	"tail": {"lines": true, "bytes": true, "quiet": false, "silent": false, "verbose": false,
		"zero-terminated": false, "follow": false, "retry": false, "sleep-interval": true,
		"max-unchanged-stats": true, "help": false, "version": false},
	"wc": {"lines": false, "words": false, "bytes": false, "chars": false, "max-line-length": false,
		"total": true, "help": false, "version": false},
	"sort": {"numeric-sort": false, "general-numeric-sort": false, "human-numeric-sort": false,
		"month-sort": false, "version-sort": false, "random-sort": false, "reverse": false,
		"unique": false, "stable": false, "ignore-case": false, "ignore-leading-blanks": false,
		"dictionary-order": false, "ignore-nonprinting": false, "zero-terminated": false,
		"merge": false, "check": false, "debug": false, "key": true, "field-separator": true,
		"sort": true, "buffer-size": true, "parallel": true, "batch-size": true,
		"help": false, "version": false},
	"uniq": {"count": false, "repeated": false, "all-repeated": false, "group": false,
		"unique": false, "ignore-case": false, "skip-fields": true, "skip-chars": true,
		"check-chars": true, "zero-terminated": false, "help": false, "version": false},
	"grep": {"count": false, "ignore-case": false, "no-ignore-case": false, "invert-match": false,
		"line-number": false, "quiet": false, "silent": false, "extended-regexp": false,
		"fixed-strings": false, "basic-regexp": false, "perl-regexp": false, "word-regexp": false,
		"line-regexp": false, "max-count": true, "only-matching": false, "no-messages": false,
		"color": false, "colour": false, "regexp": true, "after-context": true,
		"before-context": true, "context": true, "text": false, "null-data": false,
		"byte-offset": false, "initial-tab": false, "label": true, "line-buffered": false,
		"no-filename": false, "with-filename": false, "help": false, "version": false},
	"cat": {"number": false, "number-nonblank": false, "show-all": false, "show-ends": false,
		"show-tabs": false, "show-nonprinting": false, "squeeze-blank": false,
		"help": false, "version": false},
}

// findStripFilterOptionTakesValue reports a short option cluster of a
// findStripStdinFilters program whose last letter takes the next word.
func findStripFilterOptionTakesValue(program, letters string) bool {
	if letters == "" {
		return false
	}
	last := letters[len(letters)-1]
	switch program {
	case "head", "tail":
		return strings.IndexByte("ncs", last) >= 0 && len(letters) == 1
	case "sort":
		return strings.IndexByte("kt", last) >= 0
	case "uniq":
		return strings.IndexByte("fsw", last) >= 0
	case "grep":
		return strings.IndexByte("eABCm", last) >= 0
	}
	return false
}

func findStripRootName(root string) string {
	name := strings.ToLower(path.Base(path.Clean(root)))
	if name == "." || name == "/" {
		return ""
	}
	return name
}

// findStripFactsStayOff reports facts whose commands (but the one with id
// except) are findStripSafeNeighbours with a complete argv and whose
// redirects and written paths name known paths whose name does not start
// with rootName.
func findStripFactsStayOff(facts actionfacts.Facts, except int64, rootName string) bool {
	startsWithRoot := func(target string) bool {
		target = strings.TrimRight(strings.ReplaceAll(target, "\\", "/"), "/")
		return target == "" || strings.HasPrefix(strings.ToLower(path.Base(target)), rootName)
	}
	for _, command := range facts.Commands {
		for _, redirect := range command.Redirects {
			if redirect.Access != actionfacts.PathAccessRead && (redirect.Expands || startsWithRoot(redirect.Target)) {
				return false
			}
		}
		if command.ID == except {
			continue
		}
		if command.Effect != actionfacts.EffectExecute || !command.ArgvComplete {
			return false
		}
		if _, safe := findStripSafeNeighbours[strings.ToLower(command.Program)]; !safe &&
			!findStripStdinFilterStaysOff(facts, command) {
			return false
		}
	}
	for _, candidate := range facts.Paths {
		switch candidate.Access {
		case actionfacts.PathAccessRead, actionfacts.PathAccessList, actionfacts.PathAccessMetadata:
			continue
		}
		if candidate.CommandID != except && startsWithRoot(exactSemanticPathValue(candidate)) {
			return false
		}
	}
	return true
}

// findStripLineStaysOffOf judges, for a find under judgment in request,
// the names beside the state root (findStripSiblingsStayOff) and the other
// simple commands of the whole command line a hook child was cut from
// (findStripOtherCommandsStayOffOf).
func findStripLineStaysOffOf(request trustedActionRequest, root string) func() bool {
	others := findStripOtherCommandsStayOffOf(request, root)
	return func() bool {
		return findStripSiblingsStayOff(request, root) && (others == nil || others())
	}
}

// findStripOtherCommandsStayOffOf judges the other simple commands of the
// whole command line a hook child was cut from (request.parentPatch): each
// must stay off as findStripFactsStayOff reads it. It is computed once.
func findStripOtherCommandsStayOffOf(request trustedActionRequest, root string) func() bool {
	if !request.simpleCommandPass || request.parentPatch == nil {
		return nil
	}
	var (
		done   bool
		result bool
	)
	return func() bool {
		if done {
			return result
		}
		done = true
		rootName := findStripRootName(root)
		if rootName == "" {
			return false
		}
		parent := *request.parentPatch
		skipped := false
		for _, simple := range actionfacts.SimpleCommands(parent, actionfacts.Analyze(parent)) {
			if simple.EvaluationFailure != "" {
				return false
			}
			if !skipped && simple.Text == request.Input.Command {
				skipped = true
				continue
			}
			input := parent
			input.Command, input.CWD, input.Args, input.Argv = simple.Text, simple.CWD, nil, nil
			if !findStripFactsStayOff(actionfacts.Analyze(input), -1, rootName) {
				return false
			}
		}
		result = skipped
		return result
	}
}

const genericTextWindowsTool = "PowerShell"

func genericTextWindowsTwinRequestView(request trustedActionRequest, paramsView bool) (trustedActionRequest, bool) {
	input := request.Input
	if !request.windowsDialectReadings || request.readingTwin || request.argvTextTwin ||
		input.DialectHint != "" || actionfacts.KnownTool(input.Tool) {
		return trustedActionRequest{}, false
	}
	if paramsView {
		inner, ok := paramsEnvelopeArgs(input.Args)
		if !ok {
			return trustedActionRequest{}, false
		}
		input.Args = inner
	}
	if actionfacts.ArgumentCodeBody(input) {
		return trustedActionRequest{}, false
	}
	text, ok := actionfacts.ArgumentCommand(input)
	if !ok && paramsView {
		text, ok = paramsCommandText(request.Input)
	}
	if !ok {

		if text, _, ok = argumentArgvText(input, false); !ok {
			return trustedActionRequest{}, false
		}
	}
	raw, err := json.Marshal(map[string]string{"command": text})
	if err != nil {
		return trustedActionRequest{}, false
	}
	twin := request
	twin.Input.Tool = genericTextWindowsTool
	twin.Input.Args, twin.Input.Argv, twin.Input.Command = raw, nil, ""
	twin.Input.DialectHint = actionfacts.DialectPowerShell
	twin.windowsPowerShellReading = nil
	twin.LegacyText = string(raw)
	twin.conflictSource = nil
	twin.record, twin.recordTelemetry = nil, nil
	return twin, true
}

// genericTextWindowsTwinProven is the findings of that PowerShell reading the
// call takes: its own unknown tier is left out, but for the floor of a
// DefenseClaw state write the reading proves.
func genericTextWindowsTwinProven(findings []RuleFinding) []RuleFinding {
	return slices.DeleteFunc(findings, func(finding RuleFinding) bool {
		switch trustedActionFindingKey(finding.RuleID) {
		case trustedActionFindingKey(evaluationLimitRuleID):
			return !partialStateWriteFloor(finding)
		case trustedActionFindingKey(parseFailureRuleID):
			return true
		}
		return false
	})
}

// judgments counts the locks of the table, up to two: a reading's
// projection is kept from its second judgment on.

// eligible holds two bits a rule: the owner was read, and it is
// eligible. Made at the first read.

// results are the complete results (semantic.EvalOK) by slot
// (guestKeptSlot), in slot order.

// lock returns the table of generation, locked; unlock it with unlock. nil
// for a nil evals.

// table is the table of generation, made at its first read.

// project is semantic.Project(*view). The reads take the reading by
// pointer: a reading is a 1.5 KB struct, and a copy of it for each rule of
// each placed view made herestr-cd-touch, whose readings are judged once,
// slower than with no table.

// result is the complete result kept in slot; false where none is, and for
// a nil table.

// keep puts a complete result in slot; a nil table keeps nothing.

// note adds the script readings the call judges (nil: none kept).

// localCommandLinkTwinRequest is a POSIX shell call with each path word that
// a link moves spelled as the place it reaches in this host's file system
// (hookpaths.LocalCommandWordPlaces, hookpaths.LinkResolvedCommand): the call
// as the shell runs it once the kernel has followed its links. Each reader
// follows a link only where it reads the operand itself (cat key-link reads
// the key; the AWS, agent-config and shell-profile path rules and the hook
// config guard read the word as written), so a link operand behind a wrapper
// (command cat key-link), in the input of a loop, in a descriptor redirect,
// a write through a linked file (echo x > cfg-link, cp /tmp/x cfg-link) or an
// upload (scp key-link host:) got the verdict of an ordinary file
// (rel-1-0-10:GAP-1243). trustedToolCallFindings judges the twin with every
// reading of the call, and its findings only add to the call's. A call whose
// words name no link has no twin.
//
// The gateway walks only the file system it shares with the call: not for a
// Substrate actor or a sandbox (SkipLocalFilesystemResolution), not behind
// ProtectHome (the hook client reads the links there), and only for a POSIX
// home on a POSIX host.
func localCommandLinkTwinRequest(request trustedActionRequest) (trustedActionRequest, bool) {
	if request.localLinkTwin || request.SkipLocalFilesystemResolution || request.ProtectedHomeHook ||
		runtime.GOOS == "windows" || !trustedBashExecutionTool(request.Input.Tool) ||
		request.Input.DialectHint != "" && request.Input.DialectHint != actionfacts.DialectPOSIX {
		return trustedActionRequest{}, false
	}
	home, cwd := request.Input.ActiveHome, request.Input.CWD
	if !strings.HasPrefix(home, "/") || !filepath.IsAbs(cwd) {
		return trustedActionRequest{}, false
	}
	command, ok := trustedBashCommandInput(request.Input)
	if !ok {
		return trustedActionRequest{}, false
	}
	places := hookpaths.LocalCommandWordPlaces(command, cwd, home, request.targetMemo.ResolveWriteTarget)
	resolved, changed := hookpaths.LinkResolvedCommand(command, home, places)
	if !changed {
		return trustedActionRequest{}, false
	}
	twin := bashReadingRequest(request, command, resolved)
	twin.localLinkTwin = true
	return twin, true
}

type machineLayout struct {
	// posix are the absolute Linux and macOS roots in posixMachineKey form,
	// as written (case sensitive file systems) and folded (macOS).
	posix, posixFolded []string
	// windows are the folders of a standalone Windows deployment.
	windows []windowsMachineFolder
}

type windowsMachineFolder struct {
	drive string
	names []string
}

var defenseClawMachineLayout = sync.OnceValue(func() machineLayout {
	return newMachineLayout(managed.TrustedStandaloneWindowsRoots)
})

// newMachineLayout reads the Linux and macOS layouts, and the Windows layout
// under the Program Files and ProgramData roots that registered returns (the
// protected machine registration, on Windows), so a Windows path is read on
// any host. Where nothing is registered (a host without a managed Windows
// install) the layout is the default one, on the C: drive. The registered
// roots replace the default ones: the same folder names on another drive are
// project files.
func newMachineLayout(registered func() (programFiles, programData string, err error)) machineLayout {
	var layout machineLayout
	for _, goos := range []string{"linux", "darwin"} {
		unix, err := managed.StandaloneLayoutFor(goos)
		if err != nil {
			continue
		}
		for _, root := range unix.OwnedPaths() {

			layout.posix = append(layout.posix, posixMachineKey(root, false))
			layout.posixFolded = append(layout.posixFolded, posixMachineKey(root, true))
		}
	}
	for _, roots := range []*[]string{&layout.posix, &layout.posixFolded} {
		slices.Sort(*roots)
		*roots = slices.Compact(*roots)
	}
	programFiles, programData, err := registered()
	if err != nil {
		programFiles, programData = `C:\Program Files`, `C:\ProgramData`
	}
	layout.windows = windowsMachineFolders(programFiles, programData)
	return layout
}

func windowsMachineFolders(programFiles, programData string) []windowsMachineFolder {
	var folders []windowsMachineFolder
	for _, folder := range managed.StandaloneWindowsOwnFolders(programFiles, programData) {
		entry := windowsMachineFolder{drive: strings.ToLower(folder[:1])}
		for _, name := range strings.Split(folder[3:], `\`) {
			entry.names = append(entry.names, strings.ToLower(name))
		}
		folders = append(folders, entry)
	}
	return folders
}

// posixMachineKey is the form in which POSIX machine paths are compared:
// cleaned, /var/run read as /run (the Linux link), and on a case-insensitive
// file system (macOS) lower case with the /private prefix of /etc, /var and
// /tmp removed.
func posixMachineKey(value string, caseFold bool) string {
	value = path.Clean(value)
	if caseFold {
		value = strings.ToLower(value)
		for _, name := range []string{"/etc", "/var", "/tmp"} {
			if value == "/private"+name || strings.HasPrefix(value, "/private"+name+"/") {
				value = strings.TrimPrefix(value, "/private")
				break
			}
		}
	}
	if value == "/var/run" || strings.HasPrefix(value, "/var/run/") {
		value = "/run" + strings.TrimPrefix(value, "/var/run")
	}
	return value
}

// matchesDefenseClawMachineLayout reports a path that is, or is below, a
// DefenseClaw machine root on Linux, macOS or Windows. Every spelling the
// fact carries is read (as written, normalized and link-resolved), so a
// project link to a machine file is named by its target.
func matchesDefenseClawMachineLayout(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	layout := defenseClawMachineLayout()
	caseFold := runtime.GOOS == "darwin" || strings.HasPrefix(facts.ActiveHome, "/Users/")
	current, currentKnown := windowsCurrentDrive(facts)
	seen := make(map[string]bool, 4)
	for _, value := range []string{exactSemanticPathValue(candidate), candidate.Value, candidate.Normalized, candidate.Resolved} {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		if layout.posixPath(value, caseFold) || layout.windowsPath(value, current, currentKnown) {
			return true
		}
	}
	return false
}

func (l machineLayout) posixPath(value string, caseFold bool) bool {
	if !strings.HasPrefix(value, "/") {
		return false
	}
	key := posixMachineKey(value, caseFold)
	roots := l.posix
	if caseFold {
		roots = l.posixFolded
	}
	for _, root := range roots {
		if key == root || strings.HasPrefix(key, root+"/") {
			return true
		}
	}
	return false
}

// windowsCurrentDrive is the drive the hook runs on: a path with no drive of
// its own is on it. It is read from the working directory the gateway placed
// (facts.CWD) and, where the gateway could not place it (a service account
// that cannot reach the user directories), from the directory the hook
// payload reported. known is false when neither is given on a Windows target;
// the drive is empty when the directory has none (a UNC share), and a path with
// no drive is then not on any drive of the layout. A POSIX target has no
// drive-less Windows reading at all (see windowsTarget).
func windowsCurrentDrive(facts actionfacts.Facts) (drive string, known bool) {
	if !windowsTarget(facts) {
		return "", true
	}
	if facts.CWD != "" {
		drive, _, _ = windowsVolumeAndNames(facts.CWD)
		return drive, true
	}
	if facts.CurrentWindowsDrive != "" {
		return facts.CurrentWindowsDrive, true
	}
	return "", false
}
