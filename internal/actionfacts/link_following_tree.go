// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"runtime"
	"strings"
)

// FollowsLinks reports a command that reads a folder tree and follows the
// links it meets in it, so each link of the tree is read as the folder or file
// it leads to (rel-1-0-6:GAP-1055). It is the one table of that program
// semantics, beside ReadsFolderTree (which programs read a tree): grep -R,
// --dereference-recursive or -S with -r (BSD), rg -L or --follow, tar -h,
// --dereference or -L (bsdtar), cp -L (the last of -L, -H, -P and -a wins),
// rsync -L, -k, --copy-links, --copy-dirlinks and --copy-unsafe-links, zip -r
// without -y or --symlinks, and a find -L (or -follow) that runs a program on
// what it finds (-exec, or a pipe to xargs, see TreeWalkRoots). grep -r, rg,
// tar -c, cp -r, cp -a, rsync -a and zip -ry keep a link as a link. The table
// reads grep -R as GNU grep does on every host: a reach it finds is reported
// unmodeled, never as a named read, so a BSD grep that does not follow is at
// most judged as unproven.
func FollowsLinks(command CommandFact) bool {
	if len(command.Argv) < 2 {
		return false
	}
	program := strings.ToLower(command.Program)
	// A search whose operand is an expansion (grep -R x $PWD) is an uncertain
	// command with no tree facts, but its flags are static: it still walks a
	// tree and follows its links, so the call is read as it were certain.
	if command.Effect == EffectUncertain && contentSearchProgram(program) {
		switch program {
		case "rg", "ripgrep", "rg.exe":
			return rgFollowsLinks(command.Argv)
		}
		return grepFollowsLinks(command.Argv)
	}
	if command.Effect != EffectExecute {
		return false
	}
	if program == "find" {
		return findFollowsLinks(command.Argv) && findRunsAProgram(command.Argv)
	}
	if !ReadsFolderTree(command) {
		return false
	}
	switch program {
	case "grep", "egrep", "fgrep", "ggrep", "grep.exe":
		return grepFollowsLinks(command.Argv)
	case "rg", "ripgrep", "rg.exe":
		return rgFollowsLinks(command.Argv)
	case "tar", "gtar", "bsdtar", "tar.exe":
		return tarDereferences(program, command.Argv)
	case "cp":
		return cpDereferences(command.Argv)
	case "rsync":
		return rsyncCopiesLinks(command.Argv)
	case "zip", "zip.exe":
		return !zipStoresLinks(command.Argv)
	}
	return false
}

// grepFollowsLinks reads the options of a grep: -R and --dereference-recursive
// follow (GNU), -S follows with -r or -R (BSD). A letter after one that takes
// the rest of its word as a value is that value.
func grepFollowsLinks(argv []string) bool {
	recursive, bsdFollow := false, false
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--":
			return bsdFollow && recursive
		case arg == "--dereference-recursive":
			return true
		case arg == "--recursive":
			recursive = true
		case strings.HasPrefix(arg, "--"):
			if searchOptionConsumesValue("grep", arg) {
				i++
			}
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			for _, letter := range arg[1:] {
				switch letter {
				case 'R':
					return true
				case 'r':
					recursive = true
				case 'S':
					bsdFollow = true
				}
				if strings.ContainsRune("ABCDdefm", letter) {
					break
				}
			}
			if searchOptionConsumesValue("grep", arg) {
				i++
			}
		}
	}
	return bsdFollow && recursive
}

// rgFollowsLinks reads the options of an rg: -L and --follow follow links, a
// later --no-follow undoes it.
func rgFollowsLinks(argv []string) bool {
	follows := false
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--":
			return follows
		case arg == "--follow":
			follows = true
		case arg == "--no-follow":
			follows = false
		case strings.HasPrefix(arg, "--"):
			if searchOptionConsumesValue("rg", arg) {
				i++
			}
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			for _, letter := range arg[1:] {
				if letter == 'L' {
					follows = true
				}
				if strings.ContainsRune("ABCEMTdefgjmrt", letter) {
					break
				}
			}
			if searchOptionConsumesValue("rg", arg) {
				i++
			}
		}
	}
	return follows
}

// tarDereferences reads the options of a tar: -h, --dereference and -L
// (bsdtar) store what a link leads to. The first word without a dash is the
// old-style option bundle (tar chf x .), whose letters are options too. A
// letter that takes a value (f C T X I K V H b F g N) ends its bundle; so does
// -L for GNU tar (gtar, and the tar of a host whose tar is GNU tar), where it
// is the tape length.
func tarDereferences(program string, argv []string) bool {
	bsd := program == "bsdtar" || program != "gtar" && (runtime.GOOS == "darwin" || runtime.GOOS == "windows")
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--":
			return false
		case arg == "--dereference":
			return true
		case strings.HasPrefix(arg, "--"):
			continue
		case strings.HasPrefix(arg, "-") || i == 1:
			letters := strings.TrimPrefix(arg, "-")
			for _, letter := range letters {
				if letter == 'h' || letter == 'L' && bsd {
					return true
				}
				if strings.ContainsRune("fCTXIKVHbFgNL", letter) {
					break
				}
			}
		}
	}
	return false
}

// cpDereferences reads the options of a cp that copies a tree: the last of -L
// (--dereference), -H, -P (--no-dereference) and -a / -d decides; cp -r on its
// own keeps the links of the tree.
func cpDereferences(argv []string) bool {
	follows := false
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--":
			return follows
		case arg == "--dereference":
			follows = true
		case arg == "--no-dereference" || arg == "--archive":
			follows = false
		case strings.HasPrefix(arg, "--"):
			if arg == "--target-directory" || arg == "--suffix" {
				i++
			}
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			for offset, letter := range arg[1:] {
				switch letter {
				case 'L':
					follows = true
				case 'P', 'd', 'a', 'H':
					follows = false
				case 't', 'S':
					if offset+2 == len(arg) {
						i++
					}
				}
				if letter == 't' || letter == 'S' {
					break
				}
			}
		}
	}
	return follows
}

// findFollowsLinks reports a find that follows links (-L, -follow).
func findFollowsLinks(argv []string) bool {
	for _, arg := range argv[1:] {
		if arg == "-L" || arg == "-follow" {
			return true
		}
	}
	return false
}

// findRunsAProgram reports a find that runs a program on what it finds (-exec,
// -execdir, -ok, -okdir): each file the program is given may be one behind a
// link. find alone lists names.
func findRunsAProgram(argv []string) bool {
	for _, arg := range argv[1:] {
		switch arg {
		case "-exec", "-execdir", "-ok", "-okdir":
			return true
		}
	}
	return false
}

// rsyncCopiesLinks reads the options of an rsync: -L, -k, --copy-links,
// --copy-dirlinks and --copy-unsafe-links copy what a link leads to. A short
// bundle ends at a letter that takes a value (e f B T M).
func rsyncCopiesLinks(argv []string) bool {
	for _, arg := range argv[1:] {
		switch {
		case arg == "--":
			return false
		case arg == "--copy-links" || arg == "--copy-dirlinks" || arg == "--copy-unsafe-links":
			return true
		case strings.HasPrefix(arg, "--"):
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			for _, letter := range arg[1:] {
				if letter == 'L' || letter == 'k' {
					return true
				}
				if strings.ContainsRune("efBTM", letter) {
					break
				}
			}
		}
	}
	return false
}

// zipStoresLinks reports a zip with -y or --symlinks: it stores a link as a
// link instead of the file it leads to.
func zipStoresLinks(argv []string) bool {
	if _, ok := parseZipOptions(argv).seen["-y"]; ok {
		return true
	}
	for _, arg := range argv[1:] {
		if arg == "--" {
			break
		}
		if arg == "--symlinks" {
			return true
		}
	}
	return false
}

// TreeWalkRoots lists the folders a link-following tree read of the call
// walks: the place operands of each command FollowsLinks holds for, or the
// folder it runs in (cwd, moved by the cd calls before it) when it names none.
// A command that runs from a folder, or names a place, the call does not give
// (an expansion, a folder it cannot place) also walks cwd. found is false when
// no command of the call follows links in a tree.
func TreeWalkRoots(facts Facts, cwd, home string) (roots []string, found bool) {
	seen := map[string]bool{}
	add := func(root string) {
		if root != "" && !seen[root] {
			seen[root] = true
			roots = append(roots, root)
		}
	}
	// A find -L whose names go to xargs runs a program on what it finds, as
	// find -exec does.
	piped := false
	for _, command := range facts.Commands {
		if strings.EqualFold(command.Program, "xargs") {
			piped = true
		}
	}
	for _, command := range facts.Commands {
		pipedFind := piped && strings.EqualFold(command.Program, "find") && findFollowsLinks(command.Argv)
		if !FollowsLinks(command) && !pipedFind {
			continue
		}
		found = true
		named := false
		for _, path := range facts.Paths {
			if path.CommandID != command.ID || path.Access != PathAccessRead || path.Linked {
				continue
			}
			named = true
			switch {
			case path.Resolved != "":
				add(path.Resolved)
			case path.Absolute && path.Normalized != "":
				add(path.Normalized)
			default:
				add(cwd)
			}
		}
		if len(command.Argv) > 0 && !command.ArgvComplete {
			add(cwd)
		}
		if !named || command.workFolders.moved() {
			for _, folder := range command.workFolders.orHook() {
				if dir, ok := resolveWorkFolder(cwd, home, folder); ok {
					add(dir)
				} else {
					add(cwd)
				}
			}
		}
	}
	return roots, found
}
