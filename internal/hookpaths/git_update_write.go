// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// GitUpdateBeforeWriteInside reports a shell command that updates a Git work
// tree (clone, pull, checkout and the other materializing subcommands of
// gitMaterializationScope) and, in a later statement of the same command,
// writes a name inside that tree that is not on disk before the call. The
// update may make that name a link (a tracked symlink), so no reading of the
// command knows where the write lands: the call is not modeled, and the
// caller marks it so (rel-1-0-6:GAP-0626). A write in the update's own
// statement (its redirect opens first), a write outside the tree, and a
// write onto an entry that exists before the call (an existing link is
// judged by the link readers) are not marked. A tree the reading cannot
// place (an unknown option, no .git marker it can read) holds every later
// write to a name not on disk.
func GitUpdateBeforeWriteInside(command, cwd, home string) bool {
	if !strings.Contains(command, "git") || !filepath.IsAbs(cwd) {
		return false
	}
	file, ok := parseShell(command)
	if !ok {
		return false
	}
	type update struct {
		end  syntax.Pos
		root string
	}
	var updates []update
	held := func(at syntax.Pos, target string) bool {
		if target == "" || strings.HasPrefix(target, "/dev/") || strings.HasPrefix(target, "/proc/") {
			return false
		}
		if _, err := pathLstat(target); err == nil || !os.IsNotExist(err) && !os.IsPermission(err) {
			return false
		}
		physical := filepath.Clean(target)
		if dir, err := pathEvalSymlinks(filepath.Dir(physical)); err == nil {
			physical = filepath.Join(dir, filepath.Base(physical))
		}
		for _, u := range updates {
			if !at.After(u.end) {
				continue
			}
			if u.root == "" || pathAtOrUnder(physical, u.root) || pathAtOrUnder(filepath.Clean(target), u.root) {
				return true
			}
		}
		return false
	}
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if found {
			return false
		}
		switch n := node.(type) {
		case *syntax.Stmt:
			call, isCall := n.Cmd.(*syntax.CallExpr)
			if !isCall || len(call.Args) < 2 {
				return true
			}
			words := make([]string, len(call.Args))
			static := make([]bool, len(call.Args))
			for i, arg := range call.Args {
				words[i], static[i] = StaticWord(arg, home)
			}
			if !static[0] || programBase(words[0]) != "git" {
				return true
			}
			if root, materializes := gitMaterializationScope(words[1:], static[1:], cwd); materializes {
				updates = append(updates, update{end: n.End(), root: gitOutermostTree(root)})
			}
		case *syntax.Redirect:
			if len(updates) == 0 || n.Word == nil || !actionOutputRedirect(n.Op) {
				return true
			}
			if value, static := StaticWord(n.Word, home); static && held(n.Pos(), OperandPath(value, cwd)) {
				found = true
			}
		case *syntax.CallExpr:
			if len(updates) == 0 || len(n.Args) < 2 {
				return true
			}
			words := make([]string, len(n.Args))
			for i, arg := range n.Args {
				value, static := StaticWord(arg, home)
				if !static {
					return true
				}
				words[i] = value
			}
			for _, target := range literalProgramOperandsKnown(words, nil, cwd, home, 0, false, nil, nil, nil) {
				if held(n.Pos(), target) {
					found = true
					break
				}
			}
		}
		return !found
	})
	return found
}

// gitOutermostTree widens a work tree to the outermost work tree that holds
// it: a nested tree (a submodule, a repository checked out inside another)
// may be updated through the outer one, and git -C sub from the outer tree
// can install a link at its root (rel-1-0-4:GAP-0493). The marker check is
// gitWorktreeRoot's. "" stays "" (no tree the reading can place).
func gitOutermostTree(root string) string {
	if root == "" {
		return ""
	}
	outer := root
	for depth := 0; depth < 64; depth++ {
		parent := filepath.Dir(outer)
		if parent == outer {
			break
		}
		next := gitWorktreeRoot(parent)
		if next == "" || next == outer {
			break
		}
		outer = next
	}
	return outer
}
