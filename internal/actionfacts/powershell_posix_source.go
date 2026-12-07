// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"path"
	"strings"
)

// PowerShellPOSIXSource is one body a native bash/sh invocation will read.
// A BodyKnown source is the value PowerShell passes or writes, before bash
// parses it. A Path source must be read on the decision host. An Unread source
// cannot be reconstructed from the command and must retain the unknown tier.
type PowerShellPOSIXSource struct {
	Body      string
	Path      string
	BodyKnown bool
	// OptionalPath is the old file beside a proved write. The write may fail,
	// but an absent old file cannot be launched if it does.
	OptionalPath bool
	Stdin        bool
	Unread       bool
	// DirectProgram is an executed path without an explicit shell reader or
	// earlier write. Its bytes need the ordinary executable/shebang check.
	DirectProgram bool
	// PriorWrite distinguishes a source changed earlier in this call from an
	// ordinary script path whose old bytes may already be read in POSIX.
	PriorWrite bool
	// WSLCapable is true only when the native parent can interpret /mnt/<drive>.
	WSLCapable bool
}

// PowerShellPOSIXSources keeps sources independent: a literal pipe cannot
// certify another script launched in the same tool call. Values come from the
// PowerShell parse, so doubled quotes and expansion have PowerShell meaning.
func PowerShellPOSIXSources(facts Facts) []PowerShellPOSIXSource {
	if facts.Parse.Dialect != DialectPowerShell {
		return nil
	}
	var sources []PowerShellPOSIXSource
	for _, parent := range facts.Commands {
		if parent.ParentCommandID != 0 || parent.Dialect != DialectPowerShell {
			continue
		}
		program := strings.TrimSuffix(strings.ToLower(parent.Executable), ".exe")
		if program != "bash" && program != "sh" {
			continue
		}
		if !parent.ArgvComplete || len(parent.Argv) == 0 {
			sources = append(sources, PowerShellPOSIXSource{Unread: true})
			continue
		}
		invocation := parsePOSIXShellInvocation(program, parent.Argv)
		if (!invocation.valid && !invocation.startupInput) || invocation.noExec {
			sources = append(sources, PowerShellPOSIXSource{Unread: true})
			continue
		}
		switch invocation.mode {
		case posixShellModeCommand:
			// The native -c body is already an attached POSIX child fact.
			continue
		case posixShellModeStdin:
			if invocation.startupInput {
				sources = append(sources, PowerShellPOSIXSource{Stdin: true, Unread: true})
				continue
			}
			if body, ok := powerShellPOSIXLiteralPipe(facts, parent); ok {
				sources = append(sources, PowerShellPOSIXSource{Body: body, BodyKnown: true, Stdin: true,
					WSLCapable: powerShellPOSIXLauncherWSLCapable(parent)})
			} else {
				sources = append(sources, PowerShellPOSIXSource{Stdin: true, Unread: true})
			}
		case posixShellModeScript:
			if invocation.startupInput {
				sources = append(sources, PowerShellPOSIXSource{Unread: true})
				continue
			}
			if invocation.scriptIndex < 0 || invocation.scriptIndex >= len(parent.Argv) ||
				parent.Argv[invocation.scriptIndex] == "" {
				sources = append(sources, PowerShellPOSIXSource{Unread: true})
				continue
			}
			sources = append(sources, powerShellPOSIXScriptSource(facts, parent, nil, nil, parent.Argv[invocation.scriptIndex], false))
		default:
			sources = append(sources, PowerShellPOSIXSource{Unread: true})
		}
	}
	// A -c body is itself read by the existing POSIX twin, but a script it
	// launches is a second source. Its old disk bytes cannot discharge a prior
	// PowerShell write or a missing-file uncertainty.
	byID := make(map[int64]CommandFact, len(facts.Commands))
	for _, command := range facts.Commands {
		byID[command.ID] = command
	}
	for _, child := range facts.Commands {
		if child.ParentCommandID == 0 || child.Dialect != DialectPOSIX {
			continue
		}
		parent, ancestors, ok := powerShellPOSIXLaunchAncestors(byID, child)
		if !ok {
			continue
		}
		program := strings.TrimSuffix(strings.ToLower(parent.Executable), ".exe")
		if program != "bash" && program != "sh" {
			continue
		}
		invocation := parsePOSIXShellInvocation(program, parent.Argv)
		if invocation.mode != posixShellModeCommand || invocation.noExec {
			continue
		}
		access := PathAccessExecute
		childProgram := strings.TrimSuffix(strings.ToLower(child.Executable), ".exe")
		if childProgram == "env" {
			// The shared POSIX parser intentionally leaves an env assignment
			// opaque: variables can change the program's behavior. An explicit
			// script path is still a source even when its body is opaque there.
			attached := false
			for _, nested := range facts.Commands {
				if nested.ParentCommandID == child.ID {
					attached = true
					break
				}
			}
			if !attached {
				sources = append(sources, powerShellPOSIXEnvScriptSources(facts, parent, ancestors, child)...)
			}
			continue
		}
		directProgram := false
		switch {
		case childProgram == "." || childProgram == "source":
			access = PathAccessRead
		case childProgram == "bash" || childProgram == "sh":
			childInvocation := parsePOSIXShellInvocation(childProgram, child.Argv)
			if childInvocation.mode != posixShellModeScript {
				continue
			}
		case strings.ContainsAny(child.Executable, `/\`):
			// A direct executable path is a source only after a prior write
			// or when the file itself has a shell shebang.
			directProgram = true
		default:
			continue
		}
		found := false
		for _, fact := range facts.Paths {
			if fact.CommandID == child.ID && fact.Access == access {
				sources = append(sources, powerShellPOSIXScriptSource(facts, parent, ancestors, &child, fact.Value, directProgram))
				found = true
			}
		}
		if !found {
			sources = append(sources, PowerShellPOSIXSource{Unread: true})
		}
	}
	return sources
}

// PowerShellPOSIXNeedsWindowsReading identifies a native shell launch whose
// Windows interpretation adds a source or a WSL-mounted read to the ordinary
// POSIX reading. A native POSIX credential path may have been expanded from
// tilde into a Windows drive path; it remains in the complete POSIX reading.
func PowerShellPOSIXNeedsWindowsReading(facts Facts) bool {
	for _, source := range PowerShellPOSIXSources(facts) {
		// A direct program in a POSIX -c body is already part of the
		// complete POSIX reading. Its host-side path may be absent even when
		// the Git Bash call is valid, so that path alone does not select the
		// partial PowerShell reading. A shell script operand and a preceding
		// PowerShell write still need the Windows source reading.
		if source.PriorWrite || source.Path != "" && !source.DirectProgram {
			return true
		}
		if source.BodyKnown && source.WSLCapable && strings.Contains(source.Body, "/mnt/") &&
			len(WSLDriveBodyTwins(source.Body, facts.ActiveHome)) > 0 {
			return true
		}
	}
	home, validHome := normalizeActiveHome(facts.ActiveHome)
	windowsHome := validHome && posixShellHome(strings.TrimRight(home, "/")) && !strings.HasPrefix(home, "/")
	for _, candidate := range facts.Paths {
		if candidate.Access != PathAccessRead {
			continue
		}
		wslMountedRead := false
		if windowsHome {
			for _, path := range [...]string{candidate.Value, candidate.Normalized, candidate.Resolved} {
				if wslDrivePrefix.MatchString(strings.ReplaceAll(path, `\`, "/")) {
					wslMountedRead = true
					break
				}
			}
		}
		if !wslMountedRead {
			continue
		}
		for _, command := range facts.Commands {
			if command.ID == candidate.CommandID && command.ParentCommandID != 0 &&
				command.Dialect == DialectPOSIX {
				return true
			}
		}
	}
	return false
}

func powerShellPOSIXEnvScriptSources(facts Facts, launch CommandFact, ancestors []CommandFact, env CommandFact) []PowerShellPOSIXSource {
	if !env.ArgvComplete {
		return []PowerShellPOSIXSource{{Unread: true}}
	}
	words := env.Argv
	i := 1
	for i < len(words) {
		word := words[i]
		switch {
		case word == "--", word == "-i", word == "--ignore-environment":
			i++
		case word == "-C", word == "--chdir":
			i += 2
		case strings.HasPrefix(word, "-C") && len(word) > 2, strings.HasPrefix(word, "--chdir="):
			i++
		case isStaticEnvironmentAssignment(word):
			i++
		default:
			goto program
		}
	}
program:
	if i >= len(words) {
		return nil
	}
	tail := words[i:]
	for depth := 0; depth <= maxWrapperDepth && len(tail) > 0; depth++ {
		program := strings.TrimSuffix(strings.ToLower(tail[0]), ".exe")
		switch {
		case program == "bash" || program == "sh":
			invocation := parsePOSIXShellInvocation(program, tail)
			if invocation.mode == posixShellModeCommand && invocation.commandIndex >= 0 &&
				invocation.commandIndex < len(tail) {
				if powerShellPOSIXEnvChangesFolder(env) {
					return []PowerShellPOSIXSource{{Unread: true}}
				}
				body := tail[invocation.commandIndex]
				sources := []PowerShellPOSIXSource{{Body: body, BodyKnown: true,
					WSLCapable: powerShellPOSIXLauncherWSLCapable(launch)}}
				return append(sources, powerShellPOSIXBodyScriptSources(facts, launch, ancestors, env, body)...)
			}
			if invocation.mode == posixShellModeScript && invocation.scriptIndex >= 0 &&
				invocation.scriptIndex < len(tail) {
				return []PowerShellPOSIXSource{powerShellPOSIXScriptSource(facts, launch, ancestors, &env, tail[invocation.scriptIndex], false)}
			}
			return []PowerShellPOSIXSource{{Unread: true}}
		case strings.Contains(tail[0], "/") || strings.Contains(tail[0], "\\"):
			return []PowerShellPOSIXSource{powerShellPOSIXScriptSource(facts, launch, ancestors, &env, tail[0], true)}
		case posixStaticWrapperSwitchKey(program) == posixStaticWrapperKey:
			nested, ok, uncertain := staticPOSIXWrapperArgv(tail, program)
			if !ok {
				if uncertain {
					return []PowerShellPOSIXSource{{Unread: true}}
				}
				return nil
			}
			tail = nested
		default:
			if strings.HasPrefix(tail[0], "-") && tail[0] != "--help" && tail[0] != "--version" {
				return []PowerShellPOSIXSource{{Unread: true}}
			}
			return nil
		}
	}
	return []PowerShellPOSIXSource{{Unread: true}}
}

func powerShellPOSIXBodyScriptSources(facts Facts, launch CommandFact, ancestors []CommandFact, env CommandFact, body string) []PowerShellPOSIXSource {
	parsed := Analyze(Input{Tool: "Bash", Command: body, DialectHint: DialectPOSIX,
		WindowsHookHost: true, CWD: facts.CWD, ActiveHome: facts.ActiveHome})
	if parsed.Parse.Status == StatusInvalid {
		return []PowerShellPOSIXSource{{Unread: true}}
	}
	var sources []PowerShellPOSIXSource
	for _, command := range parsed.Commands {
		access := PathAccessExecute
		program := strings.TrimSuffix(strings.ToLower(command.Executable), ".exe")
		directProgram := false
		switch {
		case program == "." || program == "source":
			access = PathAccessRead
		case program == "bash" || program == "sh":
			if parsePOSIXShellInvocation(program, command.Argv).mode != posixShellModeScript {
				continue
			}
		case strings.Contains(command.Executable, "/") || strings.Contains(command.Executable, "\\"):
			directProgram = true
		default:
			continue
		}
		found := false
		for _, path := range parsed.Paths {
			if path.CommandID == command.ID && path.Access == access {
				if powerShellPOSIXRelativeScript(path.Value) && powerShellPOSIXEarlierFolderChange(parsed, command) {
					sources = append(sources, PowerShellPOSIXSource{Unread: true})
				} else {
					sources = append(sources, powerShellPOSIXScriptSource(facts, launch, append(ancestors, env), nil, path.Value, directProgram))
				}
				found = true
			}
		}
		if !found {
			sources = append(sources, PowerShellPOSIXSource{Unread: true})
		}
	}
	if len(sources) == 0 && parsed.Parse.Status != StatusComplete {
		return []PowerShellPOSIXSource{{Unread: true}}
	}
	return sources
}

// powerShellPOSIXLaunchAncestors follows a command through POSIX wrappers and
// nested shells to the PowerShell launcher whose -c body contains it.
func powerShellPOSIXLaunchAncestors(byID map[int64]CommandFact, child CommandFact) (CommandFact, []CommandFact, bool) {
	var ancestors []CommandFact
	seen := map[int64]bool{child.ID: true}
	for id := child.ParentCommandID; id != 0; {
		if seen[id] {
			return CommandFact{}, nil, false
		}
		seen[id] = true
		parent, ok := byID[id]
		if !ok {
			return CommandFact{}, nil, false
		}
		if parent.Dialect == DialectPowerShell {
			return parent, ancestors, parent.ParentCommandID == 0
		}
		ancestors = append(ancestors, parent)
		id = parent.ParentCommandID
	}
	return CommandFact{}, nil, false
}

func powerShellPOSIXScriptSource(facts Facts, launch CommandFact, ancestors []CommandFact, child *CommandFact, operand string, directProgram bool) PowerShellPOSIXSource {
	scopes := make([]CommandFact, 0, len(ancestors)+2)
	scopes = append(scopes, launch)
	scopes = append(scopes, ancestors...)
	if child != nil {
		scopes = append(scopes, *child)
	}
	if operand == "" {
		return PowerShellPOSIXSource{Unread: true}
	}
	if powerShellPOSIXRelativeScript(operand) {
		for _, scope := range scopes {
			if powerShellPOSIXEarlierFolderChange(facts, scope) || powerShellPOSIXEnvChangesFolder(scope) {
				return PowerShellPOSIXSource{Unread: true}
			}
		}
	}
	var body string
	written, known := false, false
	for _, scope := range scopes {
		nextBody, nextWritten, nextKnown := powerShellPOSIXPriorScriptWrite(facts, scope, operand)
		if nextWritten {
			if written {
				// Independent writes may fail independently; no single body
				// describes every execution of the later script.
				return PowerShellPOSIXSource{Unread: true}
			}
			body, written, known = nextBody, nextWritten, nextKnown
		}
	}
	switch {
	case written && known:
		return PowerShellPOSIXSource{Body: body, BodyKnown: true, Path: operand, OptionalPath: true, PriorWrite: true,
			WSLCapable: powerShellPOSIXLauncherWSLCapable(launch)}
	case written:
		return PowerShellPOSIXSource{Unread: true, PriorWrite: true}
	default:
		return PowerShellPOSIXSource{Path: operand, DirectProgram: directProgram,
			WSLCapable: powerShellPOSIXLauncherWSLCapable(launch)}
	}
}

func powerShellPOSIXEnvChangesFolder(command CommandFact) bool {
	if strings.TrimSuffix(strings.ToLower(command.Executable), ".exe") != "env" {
		return false
	}
	for _, arg := range command.Argv[1:] {
		if arg == "-C" || arg == "--chdir" || strings.HasPrefix(arg, "--chdir=") || strings.HasPrefix(arg, "-C") && len(arg) > 2 {
			return true
		}
	}
	return false
}

func powerShellPOSIXRelativeScript(operand string) bool {
	operand = strings.ReplaceAll(operand, `\`, "/")
	return !strings.HasPrefix(operand, "/") && (len(operand) < 2 || operand[1] != ':')
}

func powerShellPOSIXEarlierFolderChange(facts Facts, launch CommandFact) bool {
	for _, earlier := range facts.Commands {
		if earlier.ParentCommandID != launch.ParentCommandID || earlier.ID >= launch.ID {
			continue
		}
		switch strings.TrimSuffix(strings.ToLower(earlier.Executable), ".exe") {
		case "cd", "chdir", "sl", "set-location", "pushd", "popd", "push-location", "pop-location":
			return true
		}
	}
	return false
}

func powerShellPOSIXLiteralPipe(facts Facts, parent CommandFact) (string, bool) {
	if parent.PipelineID == 0 {
		return "", false
	}
	var producer *CommandFact
	for i := range facts.Commands {
		candidate := &facts.Commands[i]
		if candidate.PipelineID != parent.PipelineID || candidate.ParentCommandID != parent.ParentCommandID ||
			candidate.ID == parent.ID {
			continue
		}
		if producer != nil || candidate.ID >= parent.ID {
			return "", false
		}
		producer = candidate
	}
	if producer == nil {
		return "", false
	}
	return powerShellPOSIXLiteralOutput(*producer)
}

func powerShellPOSIXLiteralOutput(command CommandFact) (string, bool) {
	if !command.ArgvComplete || len(command.Argv) == 0 {
		return "", false
	}
	for _, argument := range command.Arguments {
		if argument.Expands {
			return "", false
		}
	}
	switch strings.TrimSuffix(strings.ToLower(command.Executable), ".exe") {
	case "echo", "write-output":
		if len(command.Argv) == 2 && !strings.HasPrefix(command.Argv[1], "-") {
			return command.Argv[1], true
		}
	case "printf":
		if len(command.Argv) == 3 {
			switch command.Argv[1] {
			case "%s":
				return command.Argv[2], true
			case `%s\n`:
				return command.Argv[2] + "\n", true
			}
		}
	}
	return "", false
}

// An earlier write to the launched script supplies current bytes only when
// one complete overwrite has a literal value. Append, dynamic values and
// multiple writes are unread; reading the old disk file would be unsound.
func powerShellPOSIXPriorScriptWrite(facts Facts, launch CommandFact, operand string) (string, bool, bool) {
	var body string
	count := 0
	known := false
	recognized := make(map[int64]bool)
	// A previewed or conditional content write does not prove that the file
	// bash will open contains the cmdlet's value. Redirects are handled above
	// independently of the cmdlet's file operand.
	conditionalCmdlet := make(map[int64]bool)
	commandsByID := make(map[int64]CommandFact, len(facts.Commands))
	for _, command := range facts.Commands {
		commandsByID[command.ID] = command
	}
	folders := windowsWorkFolders(facts.Commands)
	for _, earlier := range facts.Commands {
		if earlier.ParentCommandID != launch.ParentCommandID || earlier.ID >= launch.ID {
			continue
		}
		for _, redirect := range earlier.Redirects {
			if redirect.Access != PathAccessWrite && redirect.Access != PathAccessAppend {
				continue
			}
			match, certain := powerShellPOSIXWriteMatches(facts, earlier, redirect.Target, operand, folders)
			if !match {
				continue
			}
			if !certain {
				return "", true, false
			}
			if earlier.ControlFlowUncertain || earlier.Effect == EffectUncertain {
				return "", true, false
			}
			count++
			recognized[earlier.ID] = true
			if redirect.Access == PathAccessWrite {
				body, known = powerShellPOSIXLiteralOutput(earlier)
			} else {
				known = false
			}
		}
		program := strings.TrimSuffix(strings.ToLower(earlier.Executable), ".exe")
		if program != "set-content" && program != "out-file" && program != "add-content" {
			continue
		}
		if earlier.Effect == EffectPreview {
			conditionalCmdlet[earlier.ID] = true
			continue
		}
		target, value, complete := powerShellPOSIXCmdletWrite(earlier, program)
		if powerShellPOSIXHasPipelineInput(facts.Commands, earlier) {
			// Pipeline input may supply bytes the argv value does not describe.
			complete = false
		}
		conditional, conditionalUnknown := powerShellPOSIXWriteSwitch(earlier, program, "-noclobber")
		appendEnabled, appendUnknown := powerShellPOSIXWriteSwitch(earlier, program, "-append")
		confirm, confirmUnknown := powerShellPOSIXWriteSwitch(earlier, program, "-confirm")
		uncertain := earlier.Effect == EffectUncertain || earlier.ControlFlowUncertain ||
			conditionalUnknown || appendUnknown || confirm || confirmUnknown
		if appendEnabled && !uncertain {
			if target == "" {
				return "", true, false
			}
			match, certain := powerShellPOSIXWriteMatches(facts, earlier, target, operand, folders)
			if !match {
				conditionalCmdlet[earlier.ID] = true
				continue
			}
			if !certain {
				return "", true, false
			}
			count++
			recognized[earlier.ID] = true
			known = false
			continue
		}
		if conditional || uncertain {
			conditionalCmdlet[earlier.ID] = true
			if uncertain {
				if target == "" {
					return "", true, false
				}
				if match, _ := powerShellPOSIXWriteMatches(facts, earlier, target, operand, folders); match {
					return "", true, false
				}
			}
			continue
		}
		match, certain := powerShellPOSIXWriteMatches(facts, earlier, target, operand, folders)
		if !match {
			continue
		}
		if !certain {
			return "", true, false
		}
		count++
		recognized[earlier.ID] = true
		body, known = value, complete && program != "add-content"
	}
	for _, fact := range facts.Paths {
		if !powerShellPOSIXEarlierSibling(commandsByID, fact.CommandID, launch) ||
			recognized[fact.CommandID] || conditionalCmdlet[fact.CommandID] ||
			(fact.Access != PathAccessWrite && fact.Access != PathAccessAppend && fact.Access != PathAccessDelete) {
			continue
		}
		if command, ok := commandsByID[fact.CommandID]; ok {
			if command.ParentCommandID != launch.ParentCommandID {
				// A POSIX child's cd does not change PowerShell's folder.
				// Its write and the later launch have separate path bases;
				// a shared basename is possible, never a proved old body.
				if powerShellPOSIXSameBase(fact.Value, operand) ||
					powerShellPOSIXAmbiguousWriteTarget(facts, command, fact.Value, operand) {
					return "", true, false
				}
				continue
			}
			if match, _ := powerShellPOSIXWriteMatches(facts, command, fact.Value, operand, folders); match {
				return "", true, false
			}
		}
	}
	for _, earlier := range facts.Commands {
		if powerShellPOSIXEarlierSibling(commandsByID, earlier.ID, launch) &&
			(powerShellPOSIXCopiedFolderMayContainScript(facts, earlier, operand) ||
				powerShellPOSIXExtractedFolderMayContainScript(facts, earlier, operand)) {
			return "", true, false
		}
	}
	return body, count > 0, count == 1 && known
}

// A recursive folder copy can replace a script without a write fact naming
// that script. Native copy tools may have no path facts at all, so use their
// complete positional source and destination when available.
func powerShellPOSIXCopiedFolderMayContainScript(facts Facts, command CommandFact, operand string) bool {
	program := powerShellPOSIXProgram(command)
	switch program {
	case "copy-item", "move-item", "copy", "cp", "xcopy", "robocopy":
	default:
		return false
	}
	if command.Effect == EffectPreview {
		return false
	}
	if len(command.Argv) < 3 {
		return false
	}
	recursive := program == "xcopy" || program == "robocopy" || program == "move-item"
	contents := false
	var source, target string
	var sources, positional []string
	if program == "cp" {
		words := command.Argv[1:]
		destination, attached, option := CopyOperandRoles(program, words)
		target = attached
		if destination >= 0 {
			target = words[destination]
		}
		for index, word := range words {
			if option[index] {
				r, c := powerShellPOSIXNativeCopyFlags(word)
				recursive = recursive || r
				contents = contents || c
				continue
			}
			if index != destination {
				sources = append(sources, word)
			}
		}
	} else {
		for i := 1; i < len(command.Argv); i++ {
			arg := command.Argv[i]
			lower := strings.ToLower(arg)
			if program == "copy-item" || program == "move-item" {
				switch lower {
				case "-path", "-literalpath", "-destination":
					if i+1 < len(command.Argv) {
						i++
						if lower == "-destination" {
							target = command.Argv[i]
						} else {
							source = command.Argv[i]
						}
					}
					continue
				}
				if strings.HasPrefix(lower, "-") {
					flag := strings.TrimPrefix(strings.SplitN(lower, ":", 2)[0], "-")
					if flag != "" && strings.HasPrefix("recurse", flag) && !strings.HasSuffix(lower, ":$false") {
						recursive = true
					}
					continue
				}
			} else {
				if strings.HasPrefix(lower, "-") {
					continue
				}
				if (program == "xcopy" || program == "robocopy") && strings.HasPrefix(lower, "/") {
					continue
				}
			}
			positional = append(positional, arg)
		}
		if source == "" && len(positional) > 0 {
			source = positional[0]
			positional = positional[1:]
		}
		if target == "" && len(positional) > 0 {
			target = positional[0]
		}
	}
	if program == "copy-item" || program == "move-item" {
		for _, fact := range facts.Paths {
			if fact.CommandID != command.ID {
				continue
			}
			switch fact.Access {
			case PathAccessRead:
				source = fact.Value
			case PathAccessWrite:
				target = fact.Value
			}
		}
	}
	if source != "" {
		sources = append(sources, source)
	}
	if len(sources) == 0 || target == "" {
		return false
	}
	for _, child := range powerShellPOSIXTargetScriptChildren(facts, command, target, operand, recursive) {
		for _, source := range sources {
			if program == "robocopy" || program == "xcopy" ||
				recursive && (contents || powerShellPOSIXCopySourceContents(source)) ||
				powerShellPOSIXPatternMayName(source, child) {
				return true
			}
		}
	}
	return false
}

// A relative target can name the same folder from the hook's starting folder
// or a preceding PowerShell folder change. Children are path components below
// matched destination folders, in the order the launched path descends.
func powerShellPOSIXTargetScriptChildren(facts Facts, command CommandFact, target, operand string, recursive bool) []string {
	if command.ParentCommandID != 0 {
		target = MSYSDrivePath(target)
	}
	launch := path.Clean(strings.ReplaceAll(strings.ToLower(MSYSDrivePath(operand)), `\`, "/"))
	var children []string
	for folder := path.Dir(launch); folder != "/"; folder = path.Dir(folder) {
		if !recursive && folder != path.Dir(launch) {
			break
		}
		bases := []string{facts.CWD}
		if command.ParentCommandID == 0 {
			primary, others, _ := commandWorkFolderDirs(facts.CWD, facts.ActiveHome, &command, windowsWorkFolders(facts.Commands))
			bases = append(bases, primary)
			bases = append(bases, others...)
		}
		matched := false
		for _, base := range bases {
			matched = matched || powerShellPOSIXSameScript(target, folder, base)
		}
		if matched ||
			command.ParentCommandID != 0 && powerShellPOSIXSameBase(target, folder) {
			remainder := launch
			if folder != "." {
				remainder = strings.TrimPrefix(launch, folder+"/")
			}
			child := strings.SplitN(remainder, "/", 2)[0]
			children = append(children, child)
		}
		if folder == "." || path.Dir(folder) == folder {
			break
		}
	}
	return children
}

func powerShellPOSIXNativeCopyFlags(word string) (recursive, contents bool) {
	if strings.HasPrefix(word, "--") {
		return word == "--recursive" || word == "--archive", word == "--no-target-directory"
	}
	for index := 1; index < len(word); index++ {
		switch word[index] {
		case 'r', 'R', 'a':
			recursive = true
		case 'T':
			contents = true
		case 'S', 'm', 'o', 'g', 't':
			return recursive, contents // remaining bytes are this option's value
		}
	}
	return recursive, contents
}

// Archive extraction can replace any child of its destination folder. The
// archive's member list is unavailable at hook time, so a later script read
// beneath that folder cannot use stale bytes from the local filesystem.
func powerShellPOSIXExtractedFolderMayContainScript(facts Facts, command CommandFact, operand string) bool {
	program := powerShellPOSIXProgram(command)
	if command.Effect == EffectPreview {
		return false
	}
	target := "."
	extract := program == "expand-archive" || program == "unzip"
	switch program {
	case "expand-archive":
		for index := 1; index < len(command.Argv); index++ {
			arg := strings.ToLower(command.Argv[index])
			if strings.HasPrefix(arg, "-") {
				key := strings.TrimPrefix(arg, "-")
				if len(key) >= 4 && strings.HasPrefix("destinationpath", key) {
					if index+1 >= len(command.Argv) {
						return true
					}
					index++
					target = command.Argv[index]
				}
			}
		}
	case "tar", "bsdtar":
		for index := 1; index < len(command.Argv); index++ {
			arg := command.Argv[index]
			if index == 1 && arg != "" && !strings.HasPrefix(arg, "-") {
				bundle := true
				for _, letter := range arg {
					if (letter < 'a' || letter > 'z') && (letter < 'A' || letter > 'Z') {
						bundle = false
						break
					}
				}
				if bundle && strings.Contains(arg, "x") {
					if strings.Count(arg, "f")+strings.Count(arg, "C")+strings.Count(arg, "T") > 1 {
						return true // ambiguous value-bearing option bundle
					}
					extract = true
					continue
				}
			}
			switch {
			case arg == "-C" || arg == "--directory":
				if index+1 >= len(command.Argv) {
					return true
				}
				index++
				target = command.Argv[index]
			case strings.HasPrefix(arg, "--directory="):
				target = strings.TrimPrefix(arg, "--directory=")
			case strings.HasPrefix(arg, "-C") && len(arg) > 2:
				target = arg[2:]
			case arg == "--extract" || arg == "--get" ||
				strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg[1:], "x"):
				extract = true
			}
		}
	case "unzip":
		for index := 1; index < len(command.Argv); index++ {
			arg := command.Argv[index]
			switch {
			case arg == "-d":
				if index+1 >= len(command.Argv) {
					return true
				}
				index++
				target = command.Argv[index]
			case strings.HasPrefix(arg, "-d") && len(arg) > 2:
				target = arg[2:]
			case arg == "-l" || arg == "-t":
				extract = false
			}
		}
	default:
		return false
	}
	if !extract {
		return false
	}
	if !command.ArgvComplete || target == "" || strings.ContainsAny(target, "$`*?[]{}") {
		return true
	}
	return len(powerShellPOSIXTargetScriptChildren(facts, command, target, operand, true)) > 0
}

// Resolve only the shell's built-in aliases. The classifier uses the same
// cmdlets for their path facts, so later source checks must use that grammar.
func powerShellPOSIXProgram(command CommandFact) string {
	program := strings.TrimSuffix(strings.ToLower(command.Executable), ".exe")
	if command.Dialect != DialectPowerShell {
		return program
	}
	switch program {
	case "cp", "copy", "cpi":
		return "copy-item"
	case "mv", "move", "mi":
		return "move-item"
	case "rm", "rmdir", "rd", "ri", "del", "erase":
		return "remove-item"
	case "ren", "rni":
		return "rename-item"
	}
	return program
}

// POSIX cp SRC/. copies the entries beneath SRC into the destination.
// Cleaning the path first discards this distinction and can trust stale bytes.
func powerShellPOSIXCopySourceContents(source string) bool {
	spelled := strings.ReplaceAll(source, `\`, "/")
	return strings.HasSuffix(strings.TrimRight(spelled, "/"), "/.")
}

// Child facts are appended after the PowerShell parse, so their own IDs do
// not describe when they run. Compare the enclosing PowerShell statement.
func powerShellPOSIXEarlierSibling(commands map[int64]CommandFact, id int64, launch CommandFact) bool {
	for hops := 0; hops <= len(commands); hops++ {
		command, ok := commands[id]
		if !ok {
			return false
		}
		if command.ParentCommandID == launch.ParentCommandID {
			return command.ID < launch.ID
		}
		if command.ParentCommandID == 0 {
			return false
		}
		id = command.ParentCommandID
	}
	return false
}

func powerShellPOSIXHasPipelineInput(commands []CommandFact, command CommandFact) bool {
	if command.PipelineID == 0 {
		return false
	}
	for _, prior := range commands {
		if prior.ID < command.ID && prior.PipelineID == command.PipelineID &&
			prior.ParentCommandID == command.ParentCommandID {
			return true
		}
	}
	return false
}

// These switches change whether a content cmdlet replaces its target. A
// computed or repeated switch cannot certify either the old or new body.
func powerShellPOSIXWriteSwitch(command CommandFact, program, option string) (enabled, uncertain bool) {
	if program != "out-file" && option != "-confirm" {
		return false, false
	}
	if !command.ArgvComplete || len(command.Argv) == 0 {
		return false, true
	}
	seen := false
	for i := 1; i < len(command.Argv); i++ {
		arg := command.Argv[i]
		// PowerShell does not bind a quoted dash word as a parameter. The
		// same spelling may be the literal -InputObject value of this write.
		if i < len(command.Arguments) && command.Arguments[i].Quote != QuoteNone {
			continue
		}
		key, value, joined := powerShellParameter(arg)
		if !strings.HasPrefix(key, "-") || !strings.HasPrefix(option, key) {
			continue
		}
		// -Noc differs from -NoNewline; -App and -Conf are the reviewed
		// unambiguous prefixes of Append and Confirm.
		// A shorter possible spelling cannot prove a replacement.
		minLength := 4
		if option == "-confirm" {
			minLength = 5
		}
		if len(key) < minLength {
			return false, true
		}
		if seen {
			return false, true
		}
		seen = true
		if !joined {
			enabled = true
			continue
		}
		valueEnabled, known := structuredPowerShellBooleanValue(value)
		if !known {
			return false, true
		}
		enabled = valueEnabled
	}
	return enabled, false
}

// A Windows folder move may fail without stopping the next statement. The
// literal body of a relative write is proved only when every folder in which
// the write may run names the launched script.
func powerShellPOSIXWriteMatches(facts Facts, command CommandFact, target, operand string, folders map[int64]workFolders) (match, certain bool) {
	if target == "" || operand == "" {
		return false, false
	}
	if powerShellPOSIXAmbiguousWriteTarget(facts, command, target, operand) {
		return true, false
	}
	// A rooted path without a drive is interpreted by PowerShell on the
	// current Windows drive. Only the launched POSIX shell uses MSYS mounts.
	// An equal basename may still denote the launched file, but cannot
	// certify the bytes PowerShell wrote there.
	spelled := strings.ReplaceAll(target, `\`, "/")
	if strings.HasPrefix(spelled, "/") && !strings.HasPrefix(spelled, "//") {
		return powerShellPOSIXSameBase(target, operand), false
	}
	if !powerShellPOSIXRelativeScript(target) {
		match = powerShellPOSIXSameScript(target, operand, facts.CWD)
		return match, match
	}
	if facts.CWD == "" && powerShellPOSIXEarlierFolderChange(facts, command) {
		return powerShellPOSIXSameBase(target, operand), false
	}
	primary, others, unresolved := commandWorkFolderDirs(facts.CWD, facts.ActiveHome, &command, folders)
	dirs := append([]string{primary}, others...)
	matched := 0
	for _, dir := range dirs {
		if powerShellPOSIXSameScript(target, operand, dir) {
			matched++
		}
	}
	if unresolved {
		return matched > 0 || powerShellPOSIXSameBase(target, operand), false
	}
	if matched == 0 {
		return false, false
	}
	return true, matched == len(dirs)
}

// A copy/move into a folder may replace a script there, and a wildcard
// content target may select it. Neither spelling proves replacement bytes.
func powerShellPOSIXAmbiguousWriteTarget(facts Facts, command CommandFact, target, operand string) bool {
	spelled := strings.ReplaceAll(strings.ToLower(target), `\`, "/")
	if strings.ContainsAny(spelled, "*?[") {
		return powerShellPOSIXPatternMayName(target, operand)
	}
	program := powerShellPOSIXProgram(command)
	if powerShellPOSIXParentMutation(facts, command, target, operand, program) {
		return true
	}
	switch program {
	case "copy-item", "copy", "cp", "move-item", "move", "mv":
		clean := path.Clean(spelled)
		if clean == "." || clean == ".." || strings.HasSuffix(spelled, "/") {
			return true
		}
		launch := path.Clean(strings.ReplaceAll(strings.ToLower(operand), `\`, "/"))
		launchFolder := path.Dir(launch)
		folderMatch := clean == launchFolder || powerShellPOSIXSameScript(target, launchFolder, facts.CWD)
		if command.ParentCommandID != 0 {
			// The child may have changed its own folder without changing the
			// later PowerShell launch. Equal folder names remain uncertain.
			folderMatch = folderMatch || path.Base(clean) == path.Base(launchFolder)
		}
		if folderMatch {
			for _, source := range facts.Paths {
				if source.CommandID == command.ID && source.Access == PathAccessRead &&
					powerShellPOSIXPatternMayName(source.Value, operand) {
					return true
				}
			}
			// Some wildcard sources are represented as unresolved operands
			// rather than read path facts. Their argv pattern still bounds the
			// possible basename copied into this folder.
			for _, argument := range command.Argv {
				if strings.ContainsAny(argument, "*?[") && powerShellPOSIXPatternMayName(argument, operand) {
					return true
				}
			}
		}
	}
	return false
}

func powerShellPOSIXPatternMayName(pattern, operand string) bool {
	name := path.Base(path.Clean(strings.ReplaceAll(strings.ToLower(pattern), `\`, "/")))
	want := path.Base(path.Clean(strings.ReplaceAll(strings.ToLower(operand), `\`, "/")))
	if strings.ContainsAny(name, "*?[") {
		matched, err := path.Match(name, want)
		return matched || err != nil
	}
	return name == want
}

// Replacing a directory can replace every script beneath it. The child
// command's folder may differ from the later PowerShell launch folder, so
// nested mutations also use an uncertain basename comparison.
func powerShellPOSIXParentMutation(facts Facts, command CommandFact, target, operand, program string) bool {
	switch program {
	case "rename-item", "ren", "rni", "remove-item", "rm", "rmdir", "rd", "move-item", "move", "mv":
	default:
		return false
	}
	spelled := path.Clean(strings.ReplaceAll(strings.ToLower(target), `\`, "/"))
	if spelled == "." || spelled == ".." {
		return true
	}
	launch := path.Clean(strings.ReplaceAll(strings.ToLower(operand), `\`, "/"))
	for folder := path.Dir(launch); folder != "." && folder != "/"; folder = path.Dir(folder) {
		if powerShellPOSIXSameScript(target, folder, facts.CWD) ||
			command.ParentCommandID != 0 && path.Base(spelled) == path.Base(folder) {
			return true
		}
		if path.Dir(folder) == folder {
			break
		}
	}
	return false
}

func powerShellPOSIXSameBase(a, b string) bool {
	normalize := func(value string) string {
		return path.Base(path.Clean(strings.ReplaceAll(strings.ToLower(value), `\`, "/")))
	}
	return normalize(a) == normalize(b)
}

func powerShellPOSIXCmdletWrite(command CommandFact, program string) (target, value string, complete bool) {
	if !command.ArgvComplete {
		return "", "", false
	}
	for _, argument := range command.Arguments {
		if argument.Expands {
			return "", "", false
		}
	}
	if len(command.Arguments) != len(command.Argv) {
		return "", "", false
	}
	pathOption, valueOption := "-path", "-value"
	if program == "out-file" {
		pathOption, valueOption = "-filepath", "-inputobject"
	}
	if program == "out-file" && len(command.Argv) >= 2 && !strings.HasPrefix(command.Argv[1], "-") {
		// Out-File's second positional word is not its content. Its bytes
		// may instead come from pipeline input or a binding error.
		return command.Argv[1], "", false
	}
	if len(command.Argv) == 3 && !strings.HasPrefix(command.Argv[1], "-") &&
		(!strings.HasPrefix(command.Argv[2], "-") || len(command.Arguments) > 2 && command.Arguments[2].Quote != QuoteNone) {
		return command.Argv[1], command.Argv[2], true
	}
	seenPath, seenValue, modeled := false, false, true
	seenSwitch := make(map[string]bool)
	for i := 1; i < len(command.Argv); i++ {
		key, switchValue, joined := powerShellParameter(command.Argv[i])
		if command.Arguments[i].Quote != QuoteNone {
			modeled = false
		}
		switch key {
		case pathOption, "-literalpath":
			if joined || seenPath || i+1 >= len(command.Argv) {
				modeled = false
				continue
			}
			target = command.Argv[i+1]
			if strings.HasPrefix(target, "-") && command.Arguments[i+1].Quote == QuoteNone {
				modeled = false
			}
			seenPath = true
			i++
		case valueOption:
			if joined || seenValue || i+1 >= len(command.Argv) {
				modeled = false
				continue
			}
			value = command.Argv[i+1]
			if strings.HasPrefix(value, "-") && command.Arguments[i+1].Quote == QuoteNone {
				modeled = false
			}
			seenValue = true
			i++
		case "-whatif", "-confirm", "-conf", "-force":
			// The caller models confirmation; Force does not change bytes.
			canonical := key
			if canonical == "-conf" {
				canonical = "-confirm"
			}
			if seenSwitch[canonical] {
				modeled = false
			}
			seenSwitch[canonical] = true
			if joined {
				if _, known := structuredPowerShellBooleanValue(switchValue); !known {
					modeled = false
				}
			}
		case "-noclobber", "-noc", "-append", "-app":
			// These switches affect Out-File only and are modeled by the caller.
			if program != "out-file" {
				modeled = false
			}
			canonical := key
			switch canonical {
			case "-noc":
				canonical = "-noclobber"
			case "-app":
				canonical = "-append"
			}
			if seenSwitch[canonical] {
				modeled = false
			}
			seenSwitch[canonical] = true
			if joined {
				if _, known := structuredPowerShellBooleanValue(switchValue); !known {
					modeled = false
				}
			}
		default:
			// Other parameters may select a different file or change the bytes.
			// Keep the target so the caller can mark its source unread.
			modeled = false
		}
	}
	return target, value, seenPath && seenValue && modeled
}

func powerShellPOSIXSameScript(a, b, cwd string) bool {
	if a == "" || b == "" {
		return false
	}
	normalize := func(value string, posix bool) string {
		if posix {
			value = MSYSDrivePath(value)
		}
		value = strings.ReplaceAll(strings.ToLower(value), `\`, "/")
		if !strings.HasPrefix(value, "/") && (len(value) < 2 || value[1] != ':') {
			base := strings.ReplaceAll(strings.ToLower(cwd), `\`, "/")
			if strings.HasPrefix(base, "/") || len(base) >= 2 && base[1] == ':' {
				value = path.Join(base, value)
			}
		}
		return path.Clean(value)
	}
	return normalize(a, false) == normalize(b, true)
}
