// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package plane

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestFileDropWorktreeBackoffWithholdsEvidence(t *testing.T) {
	t.Parallel()
	uid := 1001
	dir := worktreeDirectory{path: t.TempDir(), uid: uint32(uid)}
	nextLookup := time.Now().Add(time.Minute)
	worktrees := FileDropWorktrees{retryAfter: nextLookup}
	event := Event{
		Path: filepath.Join(dir.path, "fixture"), UID: &uid,
		FileAccess: FileAccessRead, FileDevice: 1, FileInode: 2,
	}
	if !worktrees.Suppresses(event) {
		t.Fatal("an unfinished worktree lookup admitted file-drop evidence")
	}
	worktrees.directories = map[worktreeDirectory]worktreeCacheEntry{
		dir: {result: worktreeAbsent, expires: nextLookup},
	}
	if worktrees.Suppresses(event) {
		t.Fatal("backoff suppressed evidence with a fresh result outside a worktree")
	}
}

func TestFileDropWorktreeRequiresOwnedMetadata(t *testing.T) {
	t.Parallel()
	uid := os.Geteuid()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(root, &stat); err != nil {
		t.Fatal(err)
	}
	if uid <= 0 || uint32(uid) != stat.Uid {
		t.Skip("requires a native filesystem with a non-root fixture owner")
	}
	mkdir := func(parts ...string) string {
		t.Helper()
		path := filepath.Join(parts...)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := mkdir(root, "main", ".git")
	write(filepath.Join(git, "HEAD"), "ref: refs/heads/main\n")
	mkdir(git, "objects")
	mkdir(git, "refs")
	nested := mkdir(root, "main", "nested")
	linked := mkdir(root, "linked")
	admin := mkdir(git, "worktrees", "linked")
	write(filepath.Join(linked, ".git"), "gitdir: "+admin+"\n")
	write(filepath.Join(admin, "gitdir"), filepath.Join(linked, ".git")+"\n")
	write(filepath.Join(admin, "HEAD"), "ref: refs/heads/linked\n")
	spoof := mkdir(root, "spoof")
	write(filepath.Join(spoof, ".git"), "gitdir: "+admin+"\n")
	empty := mkdir(root, "empty")
	mkdir(empty, ".git")
	malformed := mkdir(root, "malformed")
	write(filepath.Join(malformed, ".git"), "broken\n")
	symlink := mkdir(root, "symlink")
	if err := os.Symlink(git, filepath.Join(symlink, ".git")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		directory string
		want      worktreeLookupResult
	}{
		{"enclosing repository", nested, worktreePresent},
		{"linked worktree", linked, worktreePresent},
		{"broken backlink", spoof, worktreeUnresolved},
		{"incomplete repository", empty, worktreeUnresolved},
		{"malformed marker", malformed, worktreeUnresolved},
		{"symbolic marker", symlink, worktreeUnresolved},
		{"missing event directory", filepath.Join(root, "missing"), worktreeUnresolved},
		{"depth limit", mkdir(root, strings.Repeat("dir/", worktreeDepth)), worktreeUnresolved},
		{"outside a worktree", root, worktreeAbsent},
	} {
		// Verify ownership and marker semantics independently of the
		// event-stream lookup deadline on a busy test host.
		dir := worktreeDirectory{path: tc.directory, uid: uint32(uid)}
		if got := enclosingWorktree(dir); got != tc.want {
			t.Errorf("%s worktree result = %v, want %v", tc.name, got, tc.want)
		}
	}
}
