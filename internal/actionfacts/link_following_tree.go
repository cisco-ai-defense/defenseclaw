// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"runtime"
	"strings"
)

// hostGrepFollowsOnlyWithS is true where grep is BSD grep (macOS): there -R and
// -r do not follow the links of the tree, -S does. Elsewhere grep is GNU grep:
// -R and --dereference-recursive follow, -r follows command-line links only.
// A variable so a test reads the table of the other host.
var hostGrepFollowsOnlyWithS = runtime.GOOS == "darwin"

// FollowsLinks reports a command that reads a folder tree and follows the
// links it meets in it, so each link of the tree is read as the folder or file
// it leads to (rel-1-0-6:GAP-1055). It is the one table of that program
// semantics, beside ReadsFolderTree (which programs read a tree) and
// ReadsFolderContent (which of them print content): grep -R, --dereference-
// recursive (BSD: -S), rg -L or --follow, tar -h or --dereference, cp -L (the
// last of -L, -H, -P and -a wins), rsync -L, -k and --copy-unsafe-links, zip
// without -y, and a find -L (or -follow) that runs a program on what it finds.
// grep -r, rg, tar -c, cp -r, cp -a, rsync -a and zip -y keep a link as a link.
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
		case "rg", "ripgrep":
			return rgFollowsLinks(command.Argv)
		}
		return grepFollowsLinks(command.Argv, hostGrepFollowsOnlyWithS)
	}
	if command.Effect != EffectExecute {
		return false
	}
	switch program {
	case "find":
		return findFollowsLinksAndRuns(command.Argv)
	}
	if !ReadsFolderTree(command) {
		return false
	}
	switch program {
	case "grep", "egrep", "fgrep":
		return grepFollowsLinks(command.Argv, hostGrepFollowsOnlyWithS)
	case "rg", "ripgrep":
		return rgFollowsLinks(command.Argv)
	case "tar", "gtar", "bsdtar", "tar.exe":
		return tarDereferences(command.Argv)
	case "cp":
		return cpDereferences(command.Argv)
	case "rsync":
		seen := parseRsyncOptions(command.Argv).seen
		for _, option := range []string{"-L", "-k", "--copy-links", "--copy-dirlinks", "--copy-unsafe-links"} {
			if _, ok := seen[option]; ok {
				return true
			}
		}
	case "zip", "zip.exe":
		_, keepsLinks := parseZipOptions(command.Argv).seen["-y"]
		return !keepsLinks
	}
	return false
}

// grepFollowsLinks reads the options of a grep: -R and --dereference-recursive
// follow (GNU), -S follows with -r or -R (BSD). A letter after one that takes
// the rest of its word as a value is that value.
func grepFollowsLinks(argv []string, bsd bool) bool {
	follow := "R"
	if bsd {
		follow = "S"
	}
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--":
			return false
		case arg == "--dereference-recursive":
			return !bsd
		case strings.HasPrefix(arg, "--"):
			if searchOptionConsumesValue("grep", arg) {
				i++
			}
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			for _, letter := range arg[1:] {
				if strings.ContainsRune(follow, letter) {
					return true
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
	return false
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
				if strings.ContainsRune("ABCEMTdgjmrt", letter) {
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

// tarDereferences reads the options of a tar: -h and --dereference store what
// a link leads to. The first word without a dash is the old-style option
// bundle (tar chf x .), whose letters are options too.
func tarDereferences(argv []string) bool {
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
				if letter == 'h' {
					return true
				}
				if strings.ContainsRune("fCTXLIKVHMbFgNPsWZ", letter) {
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

// findFollowsLinksAndRuns reports a find that follows links (-L, -follow) and
// runs a program on what it finds (-exec, -execdir, -ok, -okdir): each file
// the program is given may be one behind a link. find alone lists names.
func findFollowsLinksAndRuns(argv []string) bool {
	follows, runs := false, false
	for _, arg := range argv[1:] {
		switch arg {
		case "-L", "-follow":
			follows = true
		case "-exec", "-execdir", "-ok", "-okdir":
			runs = true
		}
	}
	return follows && runs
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
	for _, command := range facts.Commands {
		if !FollowsLinks(command) {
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
