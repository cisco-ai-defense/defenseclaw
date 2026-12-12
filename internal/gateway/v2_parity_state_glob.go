// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"io/fs"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

func v2TrustedPOSIXShellCall(input actionfacts.Input, facts actionfacts.Facts) bool {
	if !trustedBashExecutionTool(input.Tool) {
		return false
	}
	if input.DialectHint != "" && input.DialectHint != actionfacts.DialectPOSIX {
		if runtime.GOOS == "windows" && input.DialectHint == actionfacts.DialectPowerShell &&
			!trustedPowerShellExecutionTool(input.Tool) &&
			!v2LooksNativePowerShellCommand(input.Command) && !soleCMDInvocation(input.Command) {
			return true
		}
		return false
	}
	return facts.Parse.Dialect == actionfacts.DialectPOSIX || facts.Parse.Dialect == ""
}

// not a plain directory in the caller's home.
func managedLinkWalkView(request trustedActionRequest) (actionfacts.Facts, trustedActionRequest, bool) {
	cwd, ok := protectedHomeClientDirectory(request)
	if !ok {
		if request.ProtectedHomeHook && v2IsAbsPathAny(request.Input.CWD) {
			cwd = request.Input.CWD
			ok = true
		} else if c, placed := protectedHomeReportedDirectory(request); placed {
			cwd = c
			ok = true
		}
	}
	if !ok {
		return actionfacts.Facts{}, request, false
	}
	placed := request
	placed.Input.CWD = cwd
	// The link-walk facts are keyed by the client walk (the hook folder
	// reading of each path, Facts.AtHookFolder).
	return actionfacts.Analyze(placed.Input).AtHookFolder(), placed, true
}

// protectedHomeReportedDirectory is the directory a managed hook peer
// reported for its call, as protectedHomeClientDirectory reads it, without
// the bound of the caller home and its project root: a project may live
// anywhere the user can reach. It places a path only to look up the evidence
// the client keyed by that spelling, which can add a block and never walks
// the gateway into the directory. ok is false when the call is not a managed
// hook peer call, the gateway knows the cwd, or the directory is not an
// absolute path without ".." and NUL.
func protectedHomeReportedDirectory(request trustedActionRequest) (string, bool) {
	if !request.ProtectedHomeHook || v2IsAbsPathAny(request.Input.CWD) {
		return "", false
	}
	cwd := request.evidenceCWD
	if !v2IsAbsPathAny(cwd) {
		cwd = request.ResolvedWriteTargets[hookpaths.CWDKey]
	}
	if !v2IsAbsPathAny(cwd) || hasParentElement(cwd) || strings.ContainsRune(cwd, 0) {
		return "", false
	}
	return v2CleanPathForFlavor(cwd), true
}

func stateLinkResolver(request trustedActionRequest) func(string) (string, bool) {
	return func(value string) (string, bool) {
		if physical, found := request.ResolvedWriteTargets[value]; found && physical != "" {
			return physical, true
		}
		if request.SkipLocalFilesystemResolution {
			return "", false
		}
		if request.ProtectedHomeHook {
			// A managed gateway may not read the user's home: the hook
			// client's walk of the command's words places a link spelling
			// (GAP-2569).
			return hookpaths.WalkFactTarget(request.ResolvedWriteTargets, value)
		}
		physical, ok := request.targetMemo.ResolveWriteTarget(driveFSPath(request, value))
		return driveViewPath(request, physical), ok
	}
}

func stateRootOf(home string, resolve func(string) (string, bool)) (string, func(string) bool) {
	home = v2NormSlash(home)
	spelled := v2NormSlash(v2JoinPathForFlavor(home, ".defenseclaw"))
	fold := windowsShapedPath(home)
	root, ok := resolve(spelled)
	if !ok {
		root = spelled
	}
	root = v2NormSlash(root)
	return root, func(value string) bool {
		return v2HasPathPrefix(v2NormSlash(value), root, fold || windowsShapedPath(value))
	}
}

// globbedStateMutationThroughLink is globbedStateMutation for operands
// spelled through a link to the state (`rm -rf dclink/*`, `rm -rf
// ./dclink/hooks/*`, `cp -a /tmp/x/. dclink/` with dclink ->
// ~/.defenseclaw; pod check17 GAP-2047): the static directory part of each
// word (up to the first pattern component; the parent of a plain word, the
// word itself when it ends in / or /.) is resolved, and a word whose
// directory is physically in the state is judged by its ~/.defenseclaw
// spelling.
func globbedStateMutationThroughLink(facts actionfacts.Facts, request trustedActionRequest) bool {
	home := v2NormSlash(strings.TrimRight(facts.ActiveHome, `/\`))
	cwd := v2NormSlash(strings.TrimRight(facts.CWD, `/\`))
	if !v2IsAbsPathAny(home) {
		return false
	}
	resolve := stateLinkResolver(request)
	root, inState := stateRootOf(home, resolve)
	dirs := posixCommandDirectories(facts, home)
	for commandIndex, command := range facts.Commands {
		if command.Effect == actionfacts.EffectPreview || command.Dialect != actionfacts.DialectPOSIX {
			continue
		}
		words, ok := stateOperandWords(command)
		if !ok {
			continue
		}
		git := path.Base(command.Program) == "git"
		rewritten, changed := slices.Clone(words), false
		for index, word := range words {
			if git {
				if spelled, ok := gitDirectoryWordThroughLink(words, index, home, cwd, root, resolve, inState); ok {
					rewritten[index], changed = spelled, true
					continue
				}
			}
			if spelled, ok := stateWordThroughLink(word, home, cwd, root, resolve, inState); ok {
				rewritten[index], changed = spelled, true
			}
		}
		if spelled, moved := copyDestinationThroughLink(command, rewritten, home, cwd, root, resolve, inState); moved {
			rewritten, changed = spelled, true
		}
		if changed && (globbedStateCommandMutates(command, rewritten, home, cwd) || v2RewrittenLinkRemoveReachesState(command, rewritten, home, cwd)) {
			return true
		}
		if copyThroughLinkedChild(request, command, words, home, cwd, root, resolve, inState) {
			return true
		}
		if commandIndex >= len(dirs) {
			continue
		}
		program, programWords := unwrapStateWrapper(command, words)
		for _, dir := range dirs[commandIndex] {
			if !v2IsAbsPathAny(dir) {
				continue
			}
			spelled, ok := stateWordThroughLink(strings.TrimRight(v2NormSlash(dir), "/")+"/", home, cwd, root, resolve, inState)
			if ok && globbedStateCommandMutates(program, programWords, home, strings.TrimRight(spelled, "/")) {
				return true
			}
		}
	}
	return false
}

// copyDestinationThroughLink spells the destination of a cp, mv or ln, which
// the call treats as a directory when the target-directory option names it or
// the link it names points at one, under ~/.defenseclaw when it is a link to a
// directory of the state (`cp -t dclink /tmp/x/conf*.yaml`, `cp /tmp/x/conf*.yaml
// dclink`, GAP-1053). Its static directory part is the word itself, not the
// parent stateWordThroughLink reads for a plain word.
func copyDestinationThroughLink(
	command actionfacts.CommandFact, words []string, home, cwd, root string,
	resolve func(string) (string, bool),
	inState func(string) bool,
) ([]string, bool) {
	switch path.Base(command.Program) {
	case "cp", "mv", "ln":
	default:
		return words, false
	}
	index, attached, option := actionfacts.CopyOperandRoles(command.Program, words)
	prefix := ""
	if index < 0 && attached != "" {
		for position, word := range words {
			if option[position] && strings.HasSuffix(word, attached) {
				index, prefix = position, strings.TrimSuffix(word, attached)
				break
			}
		}
	}
	if index < 0 {
		return words, false
	}
	word := strings.TrimPrefix(words[index], prefix)
	if word == "" || stateWordExpands(word) {
		return words, false
	}
	spelled, ok := stateWordThroughLink(strings.TrimRight(word, "/")+"/", home, cwd, root, resolve, inState)
	if !ok {
		return words, false
	}
	moved := slices.Clone(words)
	moved[index] = prefix + strings.TrimRight(spelled, "/")
	return moved, true
}

// copyThroughLinkedChild reports a cp whose destination directory has a child
// that is a link to protected state and whose source words can name it:
// `cp /tmp/x/conf*.yaml dir/` with dir/config.yaml a link to
// ~/.defenseclaw/config.yaml. cp writes through the link; a move or a link
// replaces it. The children are the destination directory read locally, and,
// for a gateway that may not read it, the links the hook client walked
// (hookpaths.WalkFactChildren). GAP-1053.
func copyThroughLinkedChild(
	request trustedActionRequest, command actionfacts.CommandFact, words []string, home, cwd, root string,
	resolve func(string) (string, bool),
	inState func(string) bool,
) bool {
	if path.Base(command.Program) != "cp" {
		return false
	}
	index, directory, option := actionfacts.CopyOperandRoles(command.Program, words)
	if index >= 0 {
		directory = words[index]
	}
	if directory == "" || stateWordExpands(directory) {
		return false
	}
	placed, ok := stateHomePath(directory, home, cwd)
	if !ok {
		return false
	}
	placed = path.Clean(placed)
	var patterns []string
	for position, word := range words {
		if position != index && !option[position] && word != "" {
			patterns = append(patterns, expandStateBraces(path.Base(word))...)
		}
	}
	if len(patterns) == 0 {
		return false
	}
	children := hookpaths.WalkFactChildren(request.ResolvedWriteTargets, placed)
	if !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution {
		if entries, err := hookpaths.ReadDir(placed); err == nil && len(entries) <= 4096 {
			for _, entry := range entries {
				if entry.Type()&fs.ModeSymlink == 0 {
					continue
				}
				if physical, linked := resolve(placed + "/" + entry.Name()); linked {
					if children == nil {
						children = map[string]string{}
					}
					children[entry.Name()] = physical
				}
			}
		}
	}
	for name, physical := range children {
		if !inState(physical) || !statePatternReaches(home+"/.defenseclaw"+strings.TrimPrefix(physical, root), home, cwd) {
			continue
		}
		for _, pattern := range patterns {
			if shellComponentMatches(pattern, name) {
				return true
			}
		}
	}
	return false
}

// gitDirectoryWordThroughLink spells the value of a git -C or --work-tree
// option (its own word or attached with =) under ~/.defenseclaw when the
// directory it names is physically in the state.
func gitDirectoryWordThroughLink(
	words []string, index int, home, cwd, root string,
	resolve func(string) (string, bool),
	inState func(string) bool,
) (string, bool) {
	word, prefix := words[index], ""
	switch {
	case strings.HasPrefix(word, "--work-tree="):
		prefix, word = "--work-tree=", strings.TrimPrefix(word, "--work-tree=")
	case index > 0 && (words[index-1] == "-C" || words[index-1] == "--work-tree"):
	default:
		return "", false
	}
	if word == "" || strings.HasPrefix(word, "-") || stateWordExpands(word) {
		return "", false
	}
	spelled, ok := stateWordThroughLink(strings.TrimRight(word, "/")+"/", home, cwd, root, resolve, inState)
	if !ok {
		return "", false
	}
	return prefix + strings.TrimRight(spelled, "/"), true
}

// stateWordThroughLink returns word spelled under ~/.defenseclaw when its
// static directory part is physically in the state but not spelled there.
func stateWordThroughLink(
	word, home, cwd, root string,
	resolve func(string) (string, bool),
	inState func(string) bool,
) (string, bool) {
	if word == "" || strings.HasPrefix(word, "-") {
		return "", false
	}
	home = v2NormSlash(home)
	cwd = v2NormSlash(cwd)
	root = v2NormSlash(root)
	word = v2NormalizeMSYSDrivePrefix(word)
	full, ok := stateHomePath(word, home, cwd)
	if !ok {
		return "", false
	}
	components := strings.Split(full, "/")
	split := len(components) - 1
	if strings.HasSuffix(full, "/") || strings.HasSuffix(full, "/.") {
		split = len(components)
	}
	for index, component := range components {
		if stateWordExpands(component) {
			split = min(split, index)
			break
		}
	}
	leadingSlash := ""
	if strings.HasPrefix(full, "/") {
		leadingSlash = "/"
	}
	directory := path.Clean(leadingSlash + strings.Join(components[:split], "/"))
	// A `..` after a link ascends from the link's target, so the directory
	// part is resolved as the kernel walks it and its lexical spelling
	// proves nothing (`rm -rf dclink/../.defenseclaw/*`, GAP-2047 L5).
	walked := hasDotDotComponent(strings.Join(components[:split], "/"))
	spelledRoot := home + "/.defenseclaw"
	if !walked && (directory == "/" || directory == home ||
		directory == spelledRoot || strings.HasPrefix(directory, spelledRoot+"/") ||
		(windowsShapedPath(home) && (strings.EqualFold(directory, home) || strings.EqualFold(directory, spelledRoot) ||
			(len(directory) > len(spelledRoot) && strings.EqualFold(directory[:len(spelledRoot)+1], spelledRoot+"/"))))) {
		return "", false
	}
	walkSpelling := directory
	if walked {
		if leadingSlash != "" {
			walkSpelling = "/" + strings.TrimLeft(strings.Join(components[:split], "/"), "/")
		} else {
			walkSpelling = strings.Join(components[:split], "/")
		}
	}
	physical, ok := resolve(walkSpelling)
	if ok {
		physical = v2NormSlash(physical)
	}
	if (!ok || !inState(physical)) && runtime.GOOS == "windows" {
		got := fsres.NewOS(filepath.FromSlash(cwd)).Resolve(filepath.FromSlash(walkSpelling), effects.FlavorWindows)
		if !got.Unanswered && got.Physical != "" {
			cand := v2NormSlash(got.Physical)
			if inState(cand) {
				physical, ok = cand, true
			}
		}
	}
	if !ok || !inState(physical) {
		return "", false
	}
	rest := strings.Join(components[split:], "/")
	physTail := strings.TrimPrefix(physical, root)
	if windowsShapedPath(root) && len(physical) >= len(root) && strings.EqualFold(physical[:len(root)], root) {
		physTail = physical[len(root):]
	}
	spelled := spelledRoot + physTail
	if rest != "" {
		spelled += "/" + rest
	} else if strings.HasSuffix(word, "/") {
		spelled += "/"
	}
	return spelled, true
}
