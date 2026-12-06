// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// CopySourceGlobFactPrefix carries the hook user's complete expansion of a
// plain cp source glob. The managed gateway cannot list that project folder.
const CopySourceGlobFactPrefix = "\x00copy-source-glob:"

func copySourceGlobFactKey(call *syntax.CallExpr, dir string) string {
	return CopySourceGlobFactPrefix + strconv.FormatUint(uint64(call.Pos().Offset()), 10) + ":" + dir
}

// copySourceGlobDestinations accepts only cp PATTERN DEST with no options or
// other operands. The pattern is one unquoted word whose folder part is
// fixed and whose last component holds the * or ? (*.txt, *.js, d/*.txt):
// every name it may expand to is listed. Every expanded source must be a
// non-option file name. The destination and every possible child name are
// then concrete write paths; a symlink at any of them is still checked as a
// protected write.
//
// dir is the folder the call runs in; base is the request cwd. A call that
// static cd statements placed below base (cd build && cp *.js ../out/,
// rel-1-0-10:GAP-2429) is read only when no folder between base and dir is
// a link, so the destination the call names relative to dir is the one it
// writes. A dir outside base keeps the old reading.
func copySourceGlobDestinations(call *syntax.CallExpr, dir, base, home string, facts map[string]string, record bool) ([]string, bool) {
	if call == nil || len(call.Assigns) != 0 || len(call.Args) != 3 || !filepath.IsAbs(dir) {
		return nil, false
	}
	program, fixed := StaticWord(call.Args[0], home)
	if !fixed || programBase(program) != "cp" && programBase(program) != "gcp" {
		return nil, false
	}
	folder, match, ok := copySourcePattern(call.Args[1])
	if !ok {
		return nil, false
	}
	destination, fixed := StaticWord(call.Args[2], home)
	if !fixed || destination == "" || strings.HasPrefix(destination, "-") ||
		strings.ContainsAny(destination, "*?[]$`\x00\r\n") {
		return nil, false
	}
	key := copySourceGlobFactKey(call, dir)
	if !record && facts != nil {
		if encoded := facts[key]; encoded != "" {
			if paths, ok := decodeCopySourceGlobFact(encoded); ok && paths[0] == OperandPath(destination, dir) {
				valid := true
				for _, path := range paths[1:] {
					name := filepath.Base(path)
					if filepath.Dir(path) != paths[0] || !match(name) || strings.HasPrefix(name, "-") {
						valid = false
						break
					}
				}
				if valid {
					return paths, true
				}
			}
		}
		return nil, false
	}
	if actionGlobViewHidden(dir, home) || !copyPlacedFolderUnlinked(dir, base) {
		return nil, false
	}
	listed := OperandPath(filepath.Join(folder, "*"), dir)
	// Include dot names and case variants. Shell startup files may enable
	// dotglob or nocaseglob before this call runs.
	entries, complete, _ := actionExpandGlob(listed, dir, false, actionProcessOwnsHome(home), func() bool { return true })
	if !complete {
		return nil, false
	}
	var candidates []string
	for _, entry := range entries {
		if match(filepath.Base(entry)) {
			candidates = append(candidates, entry)
		}
	}
	// No match leaves the pattern itself as the source, which names no
	// file: cp writes nothing, and the destination stays listed.
	if len(candidates) > 32 {
		return nil, false
	}
	paths := []string{OperandPath(destination, dir)}
	for _, source := range candidates {
		name := filepath.Base(source)
		if name == "" || strings.HasPrefix(name, "-") || strings.ContainsAny(name, "/\\\x00") {
			return nil, false
		}
		paths = append(paths, filepath.Join(paths[0], name))
	}
	slices.Sort(paths[1:])
	if record && facts != nil {
		if encoded, err := json.Marshal(paths); err == nil {
			facts[key] = string(encoded)
		}
	}
	return paths, true
}

// copySourcePattern reads a cp source word that is one unquoted literal: a
// fixed relative folder part and a last component with * or ? and no other
// pattern or expansion character. match answers a listed name without case
// (a superset of the names the shell may expand, nocaseglob included).
func copySourcePattern(word *syntax.Word) (folder string, match func(string) bool, ok bool) {
	if word == nil || len(word.Parts) != 1 {
		return "", nil, false
	}
	lit, plain := word.Parts[0].(*syntax.Lit)
	if !plain {
		return "", nil, false
	}
	value := lit.Value
	if value == "" || strings.HasPrefix(value, "-") || strings.HasPrefix(value, "/") || strings.HasPrefix(value, "~") ||
		strings.ContainsAny(value, "[]{}\\$`'\"\x00\r\n") {
		return "", nil, false
	}
	at := strings.LastIndexByte(value, '/')
	folder, name := value[:at+1], value[at+1:]
	if name == "" || !strings.ContainsAny(name, "*?") || strings.ContainsAny(folder, "*?") ||
		folder != "" && filepath.Clean(folder) != strings.TrimSuffix(folder, "/") {
		return "", nil, false
	}
	pattern := strings.ToLower(name)
	return strings.TrimSuffix(folder, "/"), func(entry string) bool {
		matched, err := filepath.Match(pattern, strings.ToLower(entry))
		return err == nil && matched
	}, true
}

// copyPlacedFolderUnlinked reports dir equal to base, or below base with no
// link at any folder between them.
func copyPlacedFolderUnlinked(dir, base string) bool {
	if dir == base {
		return true
	}
	rel, err := filepath.Rel(base, dir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	at := base
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		at = filepath.Join(at, part)
		info, err := pathLstat(at)
		if err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

func copyTextGlobName(name string) bool {
	return len(name) >= len(".txt") && strings.EqualFold(name[len(name)-len(".txt"):], ".txt")
}

func decodeCopySourceGlobFact(encoded string) ([]string, bool) {
	var paths []string
	if json.Unmarshal([]byte(encoded), &paths) != nil || len(paths) < 1 || len(paths) > 33 {
		return nil, false
	}
	for _, path := range paths {
		if !filepath.IsAbs(path) || len(path) > MaxWriteTargetPathBytes || strings.IndexByte(path, 0) >= 0 {
			return nil, false
		}
	}
	return paths, true
}

// copySourceGlobCall returns the one copy call of a command that is that
// call alone, or that call after static top-level cd statements, with every
// folder it may run in (topLevelStatementDirectories). Any other statement,
// a redirect, a background or negated call gives none.
func copySourceGlobCall(file *syntax.File, cwd, home string) (*syntax.CallExpr, []string) {
	if file == nil || len(file.Stmts) == 0 {
		return nil, nil
	}
	if len(file.Stmts) == 1 {
		if call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr); ok {
			if len(file.Stmts[0].Redirs) != 0 {
				return nil, nil
			}
			return call, []string{cwd}
		}
	}
	statements, dirs, known := topLevelStatementDirectories(file, cwd, home)
	if !known || len(statements) == 0 {
		return nil, nil
	}
	var call *syntax.CallExpr
	var places []string
	for i, stmt := range statements {
		next, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(stmt.Redirs) != 0 || stmt.Background || stmt.Coprocess || stmt.Negated || call != nil && next != call {
			return nil, nil
		}
		call = next
		if !slices.Contains(places, dirs[i]) {
			places = append(places, dirs[i])
		}
	}
	return call, places
}

// CopySourceGlobDestinations returns the bounded destinations of a plain
// copy call alone or after static cd statements (copySourceGlobCall),
// including children when the destination is a directory.
func CopySourceGlobDestinations(command, cwd, home string, facts map[string]string) []string {
	if !strings.ContainsAny(command, "*?[") || !strings.Contains(command, "cp") ||
		strings.HasPrefix(strings.TrimSpace(command), "for ") {
		return nil
	}
	file, ok := parseShell(command)
	if !ok {
		return nil
	}
	call, dirs := copySourceGlobCall(file, cwd, home)
	if call == nil {
		return nil
	}
	var all []string
	for _, dir := range dirs {
		paths, safe := copySourceGlobDestinations(call, dir, cwd, home, facts, false)
		if !safe {
			return nil
		}
		all = append(all, paths...)
	}
	return all
}
