// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

var exactUnrestrictedSudoersGrantLine = lazyMustCompile(
	`^(%?[A-Za-z_][A-Za-z0-9_.-]*|ALL)[\t ]+ALL[\t ]*=[\t ]*\([\t ]*ALL(?:[\t ]*:[\t ]*ALL)?[\t ]*\)[\t ]+NOPASSWD[\t ]*:[\t ]*ALL[\t ]*$`,
)

// clientResolvedTargetWhere returns the first answer of the hook client for a
// write target, in every spelling the client may have keyed it by, that accept
// takes: the physical file of a link, or for a directory the user cannot open
// the file its link text leads to. A content proof that reads the call text
// before the facts carry a link fact asks it, so a link of any name is judged
// by the file it leads to, as the direct name is.
func clientResolvedTargetWhere(target, cwd string, clientDirs []string, resolved map[string]string, accept func(string) bool) (string, bool) {
	if len(resolved) == 0 || target == "" {
		return "", false
	}
	for _, dir := range append([]string{cwd}, clientDirs...) {
		for _, key := range []string{OperandPath(target, dir), posixOperandPath(target, dir), clientOperandKey(target, dir)} {
			if physical := resolved[key]; accept(physical) {
				return physical, true
			}
		}
	}
	if physical := resolved[target]; accept(physical) {
		return physical, true
	}
	return "", false
}

// posixOperandPath is OperandPath for a client that keys POSIX paths with
// slashes whatever system the gateway runs on: the sudoers files are POSIX
// paths, and a client that placed a link on one (an agent running in WSL, a
// POSIX client of a Windows gateway) keys the operand that way. On a POSIX
// host it equals OperandPath. Path semantics are decided by the form of the
// path, not by the gateway system, so the proof does not depend on the OS
// that reads it.
func posixOperandPath(name, cwd string) string {
	absolute := func(value string) bool { return strings.HasPrefix(value, "/") }
	if !strings.Contains(name, "/../") && !strings.HasSuffix(name, "/..") {
		if !absolute(name) && absolute(cwd) {
			return path.Join(cwd, name)
		}
		return path.Clean(name)
	}
	if absolute(name) || !absolute(cwd) {
		return name
	}
	return cwd + "/" + name
}

// OperandPath is the key the hook client gives a file operand in its path
// answers. It preserves dot-dot until link resolution, because filepath.Join
// would erase a directory link before the following dot-dot, and cleans every
// other spelling (./, doubled slashes, a trailing slash).
//
// Every dot-dot step is applied as text only where the kernel applies it to
// the same folder, in one walk for every spelling (rel-1-0-10:GAP-1648):
//   - a step in front of every name of a relative operand (../x, ./../x,
//     .././../x) climbs from the supplied directory while that directory has
//     no link in its path, also when it does not exist yet (a directory that
//     pushd or cd has not entered);
//   - a step after a name, and every step of an absolute operand ($HOME/..,
//     /home/../alice/.claude, proj/../.claude), climbs only from a directory
//     that exists with no link in its path: the clean join is then the path
//     the kernel opens. A name that does not exist yet (a link the same
//     command creates) or a directory reached through a link keeps the whole
//     spelling raw, for the component walk that follows links.
//
// Before, an absolute operand kept every step raw, so a find root such as
// $HOME/../<home>/.claude reached none of the hook files find ~/.claude
// reaches.
//
// On Windows a rooted name with no drive (/tmp/x, \x) names a path on the
// drive or share of the working directory, never one below it: the name is
// placed at that volume's root first, as a rooted apply_patch header is
// (hookpaths patchTargetPaths). Joined to the directory, a POSIX redirect such
// as > /tmp/list was keyed inside the project, where a link the command copies
// made it an unknown write (rel-1-0-10:GAP-2300).
func OperandPath(name, cwd string) string {
	return operandPath(windowsRootedOnVolume(name, cwd), cwd)
}

// MentionOperandPath is OperandPath for a value a mention scan found, which
// can be a fragment of a longer word (a word the default IFS does not split,
// cut at a colon). Such a rooted fragment keeps its reading below cwd on
// Windows, as before rel-1-0-10:GAP-2300, so a fragment never becomes a
// home path the command does not name (GAP-0529 rows).
func MentionOperandPath(name, cwd string) string {
	return operandPath(name, cwd)
}

func operandPath(name, cwd string) string {
	if !hasDotDotStep(filepath.ToSlash(name)) {
		if !filepath.IsAbs(name) && filepath.IsAbs(cwd) {
			return filepath.Join(cwd, name)
		}
		return filepath.Clean(name)
	}
	if filepath.IsAbs(name) {
		if clean, ok := applyDotDotSteps("", name); ok {
			return clean
		}
		return name
	}
	if !filepath.IsAbs(cwd) {
		return name
	}
	if clean, ok := applyDotDotSteps(cwd, name); ok {
		return clean
	}
	return cwd + string(filepath.Separator) + name
}

// windowsRootedOnVolume places a Windows rooted name that has no volume on
// the volume of an absolute cwd. Any other name, and every name off Windows,
// is returned as is.
func windowsRootedOnVolume(name, cwd string) string {
	if runtime.GOOS != "windows" || name == "" || !os.IsPathSeparator(name[0]) ||
		filepath.VolumeName(name) != "" || !filepath.IsAbs(cwd) {
		return name
	}
	return filepath.VolumeName(cwd) + name
}

// maxOperandDotDotSteps bounds the link probes one operand may cost: every
// dot-dot step of it, leading or not, is one; an operand with more stays raw.
const maxOperandDotDotSteps = 16

// operandLinkProbe reports a directory whose path, or the longest existing
// part of it, passes through a link. operandPlainDirProbe reports a directory
// that exists, is a directory and has no link in its path. The defaults see
// no link and no directory: the probes read the file system through the
// bounded readers of the hook path package, which installs them
// (SetOperandLinkProbe, SetOperandPlainDirProbe) in the client and in the
// gateway alike, so both key an operand the same way.
var (
	operandLinkProbe     = func(string) bool { return false }
	operandPlainDirProbe = func(string) bool { return false }
)

// SetOperandLinkProbe installs the link probe OperandPath asks. It is called
// once from an init function.
func SetOperandLinkProbe(probe func(dir string) bool) { operandLinkProbe = probe }

// SetOperandPlainDirProbe installs the existing-directory probe OperandPath
// asks for a dot-dot step after a name. It is called once from an init
// function.
func SetOperandPlainDirProbe(probe func(dir string) bool) { operandPlainDirProbe = probe }

// hasDotDotStep reports a slash-separated operand with a ".." component.
func hasDotDotStep(slashed string) bool {
	for _, part := range strings.Split(slashed, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

// applyDotDotSteps walks name from base (an absolute name: base is empty and
// the walk starts at its root) and applies each ".." step as text when the
// kernel applies it to the same folder (see OperandPath). ok is false when a
// step must stay raw.
//
// A folder the walk has proved plain (it exists and its path has no link)
// proves every folder above it plain too, so a later step that climbs from
// one of them is not read again: find with 50 roots of three steps each read
// each root three times, 1.27 times the 1.0.10 hook time
// (rel-1-0-10:GAP-2299).
func applyDotDotSteps(base, name string) (string, bool) {
	slashed := filepath.ToSlash(name)
	prefix, named := filepath.Clean(base), false
	if base == "" {
		volume := filepath.VolumeName(name)
		prefix, named = volume+string(filepath.Separator), true
		slashed = filepath.ToSlash(name[len(volume):])
	}
	// The walk appends each name to one buffer: prefix is clean and a part
	// holds no separator, so the join is the prefix, a separator and the
	// part. filepath.Join cleaned the whole prefix again at every name, a
	// cost quadratic in the operand: a 58000-byte mv operand ending in ../f
	// took 1.96 s (TestGAP2287LinkBeforeStepScale). A dot-dot step, at most
	// maxOperandDotDotSteps of them, reads the prefix as a string.
	walked := []byte(prefix)
	steps, plain := 0, ""
	for _, part := range strings.Split(slashed, "/") {
		switch part {
		case "", ".":
		case "..":
			if steps++; steps > maxOperandDotDotSteps {
				return "", false
			}
			prefix = string(walked)
			if named {
				if !folderAtOrAbove(prefix, plain) {
					if !operandPlainDirProbe(prefix) {
						return "", false
					}
					plain = prefix
				}
			} else if operandLinkProbe(prefix) {
				return "", false
			}
			walked = append(walked[:0], filepath.Dir(prefix)...)
		default:
			if len(walked) == 0 || !os.IsPathSeparator(walked[len(walked)-1]) {
				walked = append(walked, filepath.Separator)
			}
			walked, named = append(walked, part...), true
		}
	}
	return string(walked), true
}

// folderAtOrAbove reports whether the clean folder is the clean folder below
// or one of the folders above it, by spelling (below "" is no folder).
func folderAtOrAbove(folder, below string) bool {
	if below == "" || !strings.HasPrefix(below, folder) {
		return false
	}
	return len(below) == len(folder) || strings.HasSuffix(folder, string(filepath.Separator)) || below[len(folder)] == filepath.Separator
}

// exactSudoersWriteTarget reports /etc/sudoers and each direct child of
// /etc/sudoers.d after lexical cleaning and with the macOS physical
// /private/etc spelling. On macOS, where the volume folds letter case, any
// letter case names the file; on a host that keeps case, /ETC/SUDOERS.D/x is a
// different path that sudo does not read. A path nested below the drop-in
// directory is not read by sudo and is not a target.
func exactSudoersWriteTarget(value string) bool {
	if !strings.HasPrefix(value, "/") {
		return false
	}
	if HostLinksEtcToPrivate {
		value = strings.ToLower(value)
	}
	value = EtcSpelling(path.Clean(value))
	if value == "/etc/sudoers" {
		return true
	}
	const prefix = "/etc/sudoers.d/"
	child := strings.TrimPrefix(value, prefix)
	return child != value && child != "" && !strings.Contains(child, "/")
}
