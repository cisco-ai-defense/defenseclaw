// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package plane

import (
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	worktreeCacheCap    = 512
	worktreeCacheTTL    = time.Second
	worktreeLookupLimit = 20 * time.Millisecond
	worktreeDepth       = 32
	gitMarkerLimit      = 4096
	worktreeOpenDirMode = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
)

// A filesystem can stop responding even to a bounded, non-following lookup.
// Keep the stream's wait short and cap outstanding lookups across streams.
var worktreeLookupSlots = sync.OnceValue(func() chan struct{} { return make(chan struct{}, 8) })

type worktreeDirectory struct {
	path string
	uid  uint32
}

type worktreeLookupResult uint8

const (
	worktreeUnresolved worktreeLookupResult = iota
	worktreeAbsent
	worktreePresent
)

type worktreeCacheEntry struct {
	result  worktreeLookupResult
	expires time.Time
}

// FileDropWorktrees checks Git metadata for scoped file-drop observations.
// Call it from one event stream. The short cache is discarded with the stream.
type FileDropWorktrees struct {
	directories map[worktreeDirectory]worktreeCacheEntry
	retryAfter  time.Time
}

// Suppresses reports whether an enclosing same-account worktree or an
// incomplete lookup should withhold file-drop evidence. Path must come from
// the scoped event source. The lookup only inspects Git metadata.
func (w *FileDropWorktrees) Suppresses(event Event) bool {
	if event.FileAccess == "" || event.UID == nil || *event.UID <= 0 || event.FileDevice == 0 ||
		event.FileInode == 0 || len(event.Path) > 4096 ||
		!filepath.IsAbs(event.Path) || filepath.Clean(event.Path) != event.Path {
		return false
	}
	dir := worktreeDirectory{path: filepath.Dir(event.Path), uid: uint32(*event.UID)}
	now := time.Now()
	if entry, ok := w.directories[dir]; ok && now.Before(entry.expires) {
		return entry.result != worktreeAbsent
	}
	if now.Before(w.retryAfter) {
		return true
	}
	slots := worktreeLookupSlots()
	select {
	case slots <- struct{}{}:
	default:
		w.retryAfter = now.Add(worktreeCacheTTL)
		return true
	}
	lookup := make(chan worktreeLookupResult, 1)
	go func() {
		defer func() { <-slots }()
		lookup <- enclosingWorktree(dir)
	}()
	timer := time.NewTimer(worktreeLookupLimit)
	defer timer.Stop()
	var result worktreeLookupResult
	select {
	case result = <-lookup:
	case <-timer.C:
		w.retryAfter = now.Add(worktreeCacheTTL)
		return true
	}
	if w.directories == nil || len(w.directories) >= worktreeCacheCap {
		w.directories = make(map[worktreeDirectory]worktreeCacheEntry)
	}
	w.directories[dir] = worktreeCacheEntry{result: result, expires: now.Add(worktreeCacheTTL)}
	return result != worktreeAbsent
}

func enclosingWorktree(dir worktreeDirectory) worktreeLookupResult {
	fd, err := openWorktreeDirectory(dir.path)
	if err != nil {
		return worktreeUnresolved
	}
	defer func() { _ = unix.Close(fd) }()
	for depth := 0; depth < worktreeDepth && dir.path != "/"; depth++ {
		var info unix.Stat_t
		if unix.Fstat(fd, &info) != nil {
			return worktreeUnresolved
		}
		// The walk is limited to contiguous directories owned by the account.
		if info.Uid != dir.uid {
			return worktreeAbsent
		}
		if result := lookupGitWorktree(fd, dir); result != worktreeAbsent {
			return result
		}
		parent, err := unix.Openat(fd, "..", worktreeOpenDirMode, 0)
		if err != nil {
			return worktreeUnresolved
		}
		_ = unix.Close(fd)
		fd, dir.path = parent, filepath.Dir(dir.path)
	}
	if dir.path == "/" {
		return worktreeAbsent
	}
	return worktreeUnresolved
}

func openWorktreeDirectory(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.Count(path, "/") > worktreeDepth {
		return -1, unix.EINVAL
	}
	fd, err := unix.Open("/", worktreeOpenDirMode, 0)
	if err != nil {
		return -1, err
	}
	for component := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		if component == "" {
			continue
		}
		next, err := unix.Openat(fd, component, worktreeOpenDirMode, 0)
		_ = unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

func lookupGitWorktree(parent int, dir worktreeDirectory) worktreeLookupResult {
	var info unix.Stat_t
	if err := unix.Fstatat(parent, ".git", &info, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if err == unix.ENOENT {
			return worktreeAbsent
		}
		return worktreeUnresolved
	}
	if info.Mode&unix.S_IFMT == unix.S_IFDIR {
		git, err := unix.Openat(parent, ".git", worktreeOpenDirMode, 0)
		if err != nil {
			return worktreeUnresolved
		}
		defer unix.Close(git)
		if !gitStore(git, dir.uid) {
			return worktreeUnresolved
		}
		return worktreePresent
	}
	raw, ok := gitMarker(parent, ".git", dir.uid)
	target, valid := strings.CutPrefix(raw, "gitdir: ")
	if !ok || !valid || target == "" {
		return worktreeUnresolved
	}
	target = worktreeAbsolute(dir.path, target)
	adminParent := filepath.Dir(target)
	storePath := filepath.Dir(adminParent)
	// Linked worktrees store their per-tree records below .git/worktrees.
	// Ask for this fixed shape before examining any target metadata.
	if filepath.Base(adminParent) != "worktrees" || filepath.Base(storePath) != ".git" {
		return worktreeUnresolved
	}
	store, err := openWorktreeDirectory(storePath)
	if err != nil {
		return worktreeUnresolved
	}
	defer unix.Close(store)
	if !gitStore(store, dir.uid) || !ownedGitEntry(store, "worktrees", dir.uid, unix.S_IFDIR) {
		return worktreeUnresolved
	}
	entries, err := unix.Openat(store, "worktrees", worktreeOpenDirMode, 0)
	if err != nil {
		return worktreeUnresolved
	}
	defer unix.Close(entries)
	name := filepath.Base(target)
	if !ownedGitEntry(entries, name, dir.uid, unix.S_IFDIR) {
		return worktreeUnresolved
	}
	admin, err := unix.Openat(entries, name, worktreeOpenDirMode, 0)
	if err != nil {
		return worktreeUnresolved
	}
	defer unix.Close(admin)
	backlink, ok := gitMarker(admin, "gitdir", dir.uid)
	if !ok || worktreeAbsolute(target, backlink) != filepath.Join(dir.path, ".git") || !gitHead(admin, dir.uid) {
		return worktreeUnresolved
	}
	return worktreePresent
}

func worktreeAbsolute(base, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(base, path)
}

func gitStore(fd int, uid uint32) bool {
	var info unix.Stat_t
	return unix.Fstat(fd, &info) == nil && info.Uid == uid &&
		gitHead(fd, uid) &&
		ownedGitEntry(fd, "objects", uid, unix.S_IFDIR) &&
		ownedGitEntry(fd, "refs", uid, unix.S_IFDIR)
}

func gitHead(dir int, uid uint32) bool {
	head, ok := gitMarker(dir, "HEAD", uid)
	if !ok {
		return false
	}
	if ref, symbolic := strings.CutPrefix(head, "ref: "); symbolic {
		return ref != "refs/" && strings.HasPrefix(ref, "refs/") && filepath.Clean(ref) == ref
	}
	if len(head) != 40 && len(head) != 64 {
		return false
	}
	_, err := hex.DecodeString(head)
	return err == nil
}

func ownedGitEntry(dir int, name string, uid uint32, kind uint32) bool {
	var info unix.Stat_t
	return unix.Fstatat(dir, name, &info, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		info.Uid == uid && uint32(info.Mode)&unix.S_IFMT == kind
}

func gitMarker(dir int, name string, uid uint32) (string, bool) {
	if !ownedGitEntry(dir, name, uid, unix.S_IFREG) {
		return "", false
	}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", false
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil || info.Uid != uid || info.Mode&unix.S_IFMT != unix.S_IFREG || info.Size > gitMarkerLimit {
		return "", false
	}
	raw, err := io.ReadAll(io.LimitReader(file, gitMarkerLimit+1))
	line := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	return line, err == nil && len(raw) <= gitMarkerLimit && line != "" && !strings.ContainsAny(line, "\x00\r\n")
}
