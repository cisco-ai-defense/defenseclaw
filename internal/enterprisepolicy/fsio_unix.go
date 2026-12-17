//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/posixacl"
)

// trustedOwner reports whether uid may own machine policy files and their
// ancestors. Tests replace it to model root ownership inside a temp tree.
var trustedOwner = func(uid uint32) bool { return uid == 0 }

// trustedOwnerFor checks whether uid may own path. It delegates to
// trustedOwner; tests may replace it to model a non-root leaf inside trusted
// root-owned ancestors without requiring root privileges.
var trustedOwnerFor = func(_ string, uid uint32) bool { return trustedOwner(uid) }

// platformPath maps macOS's /etc, /var and /tmp compatibility symlinks to
// their /private targets so the no-symlink ancestor walk sees real
// directories. Other platforms and rooted test trees are unchanged.
func platformPath(opts Options, path string) string {
	if opts.goos() != "darwin" || opts.Root != "" {
		return path
	}
	for _, prefix := range []string{"/etc/", "/var/", "/tmp/"} {
		if strings.HasPrefix(path, prefix) {
			return "/private" + path
		}
	}
	return path
}

func validateTrustedElement(path string, wantDir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s: symlinks are not allowed in machine policy paths", path)
	}
	if wantDir && !info.IsDir() {
		return fmt.Errorf("%s: expected a directory", path)
	}
	if !wantDir && !info.Mode().IsRegular() {
		return fmt.Errorf("%s: expected a regular file", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: group/other-writable mode %04o is not trusted for machine policy; take group and other write away (chmod go-w), then run repair", path, info.Mode().Perm())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: cannot inspect owner", path)
	}
	if !trustedOwnerFor(path, st.Uid) {
		return fmt.Errorf("%s: owner uid %d is not root, so it is not trusted for machine policy; give it to root (chown root), then run repair", path, st.Uid)
	}
	return nil
}

// validateTrustedAncestors checks every existing ancestor of path.
func validateTrustedAncestors(opts Options, path string) error {
	stop := "/"
	if opts.Root != "" {
		stop = filepath.Clean(opts.Root)
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if _, err := os.Lstat(dir); err == nil {
			if err := validateTrustedElement(dir, true); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if dir == stop || dir == filepath.Dir(dir) {
			return nil
		}
	}
}

func validateTrustedPolicyFile(opts Options, path string) error {
	if err := validateTrustedElement(path, false); err != nil {
		return err
	}
	return validateTrustedAncestors(opts, path)
}

// restoreRecordedPolicyFileTrust repairs a mode-only drift on a recorded
// policy file, or an owner/mode drift on a DefenseClaw-owned Unix drop-in
// (allowNonRootOwned, GAP-2346), when its published bytes are still exactly
// the bytes in the root-owned record. It atomically replaces the untrusted
// inode with those verified bytes, so an account that owns or opened the old
// inode for writing cannot change the repaired policy afterward. Verify does
// not call this: it must report the drift.
func restoreRecordedPolicyFileTrust(opts Options, path, postimageSHA256 string, allowNonRootOwned bool) (bool, error) {
	if opts.SkipTrustChecks || postimageSHA256 == "" {
		return false, nil
	}
	path = platformPath(opts, path)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, nil
	}
	writable := info.Mode().Perm()&0o022 != 0
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false, nil
	}
	ownerUntrusted := !trustedOwnerFor(path, owner.Uid)
	if !writable && (!allowNonRootOwned || !ownerUntrusted) {
		return false, nil
	}
	if err := validateTrustedAncestors(opts, path); err != nil {
		return false, err
	}
	if ownerUntrusted && !allowNonRootOwned {
		return false, fmt.Errorf("%s: writable policy file is not administrator-owned", path)
	}
	file, err := openNoFollow(path)
	if err != nil {
		return false, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return false, fmt.Errorf("%s changed while opening it: %v", path, err)
	}
	openedOwner, ok := opened.Sys().(*syscall.Stat_t)
	if !ok || (!allowNonRootOwned && !trustedOwnerFor(path, openedOwner.Uid)) {
		return false, fmt.Errorf("%s: writable policy file is not administrator-owned", path)
	}
	data, err := readBounded(file, policyFileLimit)
	if err != nil {
		return false, err
	}
	if sha256Hex(data) != postimageSHA256 {
		return false, fmt.Errorf("%s: %w; restore a trusted copy before repair", path, errRecordedPolicyBytesChanged)
	}
	current, err := file.Stat()
	if err != nil || !os.SameFile(info, current) || info.Size() != current.Size() || !info.ModTime().Equal(current.ModTime()) {
		return false, fmt.Errorf("%s changed while inspecting it: %v", path, err)
	}
	if _, err := writePolicyFile(opts, path, data); err != nil {
		return false, fmt.Errorf("republish %s with mode 0644: %w", path, err)
	}
	return true, nil
}

// The managed OpenCode plugin is an ordinary public policy file here:
// OpenCode reads it with a read-only open.
func validateOpenCodePluginFile(opts Options, path string) error {
	return validateTrustedPolicyFile(opts, path)
}

func atomicWriteOpenCodePlugin(opts Options, path string, data []byte) error {
	return atomicWrite(opts, path, data, true)
}

func openCodePluginLoadable(Options, string) (bool, error) { return true, nil }

// The read-only attribute is a Windows file attribute.
func openCodePluginReadOnly(string) bool { return false }

// Standard accounts hold no write right on the plugin here.
func releaseOpenCodePluginName(Options, string) error { return nil }

// The Amp machine folder is held on Windows only; /etc/ampcode and
// /Library/Application Support/ampcode are already administrator-only.
func reserveWindowsAmpMachineDir(Options) (State, error) { return State{}, nil }

// InspectWindowsAmpMachineFolder reports nothing off Windows.
func InspectWindowsAmpMachineFolder(Options) []string { return nil }

func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

// openNoFollowOnce is openNoFollow, which has no retries here.
func openNoFollowOnce(path string) (*os.File, error) { return openNoFollow(path) }

// ensurePolicyDir creates missing directories 0755 and administrator-owned.
func ensurePolicyDir(opts Options, dir string) ([]string, error) {
	var missing []string
	for cur := dir; ; cur = filepath.Dir(cur) {
		if _, err := os.Lstat(cur); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		missing = append([]string{cur}, missing...)
		if cur == filepath.Dir(cur) || (opts.Root != "" && cur == filepath.Clean(opts.Root)) {
			break
		}
	}
	if !opts.SkipTrustChecks {
		if err := validateTrustedAncestors(opts, filepath.Join(dir, "x")); err != nil {
			return nil, err
		}
	}
	created := []string{}
	for _, cur := range missing {
		if err := os.Mkdir(cur, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			return created, err
		}
		if err := os.Chmod(cur, 0o755); err != nil {
			return created, err
		}
		if os.Geteuid() == 0 {
			if err := os.Lchown(cur, 0, 0); err != nil {
				return created, err
			}
		}
		created = append(created, cur)
	}
	return created, nil
}

// reclaimPolicyDirsFor, clearPolicyFileName, displaceUntrustedPolicyFiles and
// displaceUntrustedPolicyFile are Windows-only: every unix ancestor must already be root-owned and not
// group/other-writable, so no unprivileged user can create or occupy a
// vendor path and there is nothing to take back.
func reclaimPolicyDirsFor(Options, string, policyFolderUse) (policyTakeBack, error) {
	return policyTakeBack{}, nil
}

func clearPolicyFileName(Options, string) (string, error) { return "", nil }

// readUnprotectedRecordedFile is Windows-only: no unix removal finds an
// unprotected vendor folder.
func readUnprotectedRecordedFile(Options, string) ([]byte, bool, string) {
	return nil, false, "unprotected vendor folders are Windows-only"
}

func displaceUntrustedPolicyFiles(Options, string, string, *State) {}

func displaceUntrustedPolicyFile(Options, string, *State) bool { return false }

func displaceUntrustedEntries(Options, string, *State) {}

// validatePolicyLeafDir is covered on unix by the ancestor walk, which
// already applies the strict rules to every directory.
func validatePolicyLeafDir(Options, string) error { return nil }

// atomicWrite writes data to a same-directory temporary file and renames
// it over path. public selects 0644 (vendor policy) versus 0600 (records).
func atomicWrite(opts Options, path string, data []byte, public bool) error {
	return atomicWriteChecked(opts, path, data, public, nil)
}

// atomicWriteChecked is atomicWrite with check run just before the rename;
// its error stops the write with path as it is.
func atomicWriteChecked(_ Options, path string, data []byte, public bool, check func() error) error {
	dir := filepath.Dir(path)
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+filepath.Base(path)+".defenseclaw-"+hex.EncodeToString(suffix))
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	cleanup := func() { _ = os.Remove(tmp) }
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		cleanup()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		cleanup()
		return err
	}
	mode := os.FileMode(0o600)
	if public {
		mode = 0o644
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		cleanup()
		return err
	}
	if os.Geteuid() == 0 {
		if err := file.Chown(0, 0); err != nil {
			_ = file.Close()
			cleanup()
			return err
		}
	}
	if err := file.Close(); err != nil {
		cleanup()
		return err
	}
	if check != nil {
		if err := check(); err != nil {
			cleanup()
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		cleanup()
		return err
	}
	if handle, err := os.Open(dir); err == nil {
		_ = handle.Sync()
		_ = handle.Close()
	}
	return nil
}

// replacedPolicyDirName is the root-only folder beside a shared vendor
// policy file where a publish keeps the edited file it replaced, and
// replacedPolicyKept is how many copies of each file it keeps (GAP-1967).
const (
	replacedPolicyDirName = "defenseclaw-replaced"
	replacedPolicyKept    = 10
)

// saveReplacedPolicyFile keeps data, the file at path a publish is about to
// replace, as <dir>/defenseclaw-replaced/<name>.<UTC time>, root-only
// (folder 0700, file 0600), and removes all but the newest
// replacedPolicyKept copies of that file. It returns the copy's path.
func saveReplacedPolicyFile(opts Options, path string, data []byte) (string, error) {
	name := filepath.Base(path)
	dir := filepath.Join(filepath.Dir(platformPath(opts, path)), replacedPolicyDirName)
	if err := ensurePrivateDir(dir); err != nil {
		return "", err
	}
	if os.Geteuid() == 0 {
		if err := os.Lchown(dir, 0, 0); err != nil {
			return "", err
		}
	}
	stamp := name + "." + opts.now().UTC().Format("20060102T150405Z")
	// Copies made in the same second are numbered after the last one, so
	// the names keep sorting oldest first after a prune.
	first := 0
	if entries, err := os.ReadDir(dir); err == nil {
		for _, entry := range entries {
			if entry.Name() == stamp {
				first = max(first, 1)
			} else if n, err := strconv.Atoi(strings.TrimPrefix(entry.Name(), stamp+".")); err == nil && strings.HasPrefix(entry.Name(), stamp+".") {
				first = max(first, n+1)
			}
		}
	}
	for attempt := first; attempt < first+100; attempt++ {
		saved := stamp
		if attempt > 0 {
			saved += fmt.Sprintf(".%03d", attempt)
		}
		file, err := os.OpenFile(filepath.Join(dir, saved), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = file.Write(data)
		if err == nil {
			err = file.Sync()
		}
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(filepath.Join(dir, saved))
			return "", err
		}
		pruneReplacedPolicyFiles(dir, name)
		return filepath.Join(filepath.Dir(path), replacedPolicyDirName, saved), nil
	}
	return "", fmt.Errorf("%s: no free name for a copy %s", dir, stamp)
}

// pruneReplacedPolicyFiles removes all but the newest replacedPolicyKept
// copies of name in dir; the names sort by the time in them.
func pruneReplacedPolicyFiles(dir, name string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var copies []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasPrefix(entry.Name(), name+".") {
			copies = append(copies, entry.Name())
		}
	}
	sort.Strings(copies)
	for len(copies) > replacedPolicyKept {
		_ = os.Remove(filepath.Join(dir, copies[0]))
		copies = copies[1:]
	}
}

// ensurePrivateDir creates the root-only ownership-record directory.
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return os.Chmod(dir, 0o700)
}

// openGuardFile opens a user or project file for the foreign-hook guard.
// It never follows a final symlink and never blocks: a user can swap a
// FIFO in after the guard's Lstat, and a blocking open would stall the
// hook until the agent's timeout (which several agents treat as allow).
func openGuardFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// openGuardDir opens a user or project directory for listing with the same
// rules; a non-directory fails instead of blocking.
func openGuardDir(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_DIRECTORY, 0)
}

// openGuardFileFollow opens a file a hook command names, following links
// as the agent would, without blocking on a FIFO.
func openGuardFileFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// adminOwnedFile reports a root-owned file no group or other account can
// write: a user cannot change what it holds.
// guardPathCannotExist reports a stat error that means nothing can be at
// the path (a component is a file, or the name is too long).
func guardPathCannotExist(err error) bool {
	return errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ENAMETOOLONG)
}

func adminOwnedFile(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0 && info.Mode().Perm()&0o022 == 0
}

// systemBoundFile reports an administrator-owned file (adminOwnedFile) the
// guard may bind by kind only. Where the kernel lets a user hard-link a file
// they do not own (macOS always; Linux with fs.protected_hardlinks off), a
// user can hard-link root-owned programs into their own folder and swap one
// for another under the same name, so the file must also be named from a
// folder chain root owns that no one else can write; otherwise it is bound
// by content.
func systemBoundFile(path string, info os.FileInfo) bool {
	if !adminOwnedFile(info) {
		return false
	}
	if !userHardLinksAllowed() {
		return true
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	for dir := filepath.Dir(resolved); ; dir = filepath.Dir(dir) {
		folder, err := os.Lstat(dir)
		if err != nil || !folder.IsDir() {
			return false
		}
		stat, ok := folder.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || folder.Mode().Perm()&0o022 != 0 {
			return false
		}
		if dir == filepath.Dir(dir) {
			return true
		}
	}
}

// userHardLinksAllowed reports whether a user may hard-link a file another
// account owns. A seam for tests.
var userHardLinksAllowed = func() bool {
	if runtimeGOOS() == "darwin" {
		return true
	}
	data, err := os.ReadFile("/proc/sys/fs/protected_hardlinks")
	return err == nil && strings.TrimSpace(string(data)) == "0"
}

// publishedFileProblem describes how a policy file DefenseClaw published
// differs from the mode and owner atomicWrite gives it: 0644 (every user's
// agent must read machine policy), and root-owned when DefenseClaw runs as
// root. It returns "" when it does not, or when path is not a regular file.
func publishedFileProblem(opts Options, path string) string {
	info, err := os.Lstat(platformPath(opts, path))
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	var problems []string
	if perm := info.Mode().Perm(); perm != 0o644 {
		problems = append(problems, fmt.Sprintf("mode %04o", perm))
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 && stat.Uid != 0 {
		problems = append(problems, fmt.Sprintf("owned by uid %d", stat.Uid))
	}
	if opts.goos() == "linux" {
		acl, err := publishedACLReader.Read(platformPath(opts, path), info.Mode())
		if err != nil {
			problems = append(problems, fmt.Sprintf("cannot inspect POSIX ACL: %v", err))
		} else if denied := acl.Denied(0o4); denied != "" {
			problems = append(problems, "POSIX ACL entries without read (effective) "+denied)
		}
	}
	return strings.Join(problems, ", ")
}

// publishedDirs are the directories above a policy file, nearest first, up
// to the root of the host or of a rooted test tree.
func publishedDirs(opts Options, path string) []string {
	stop := "/"
	if opts.Root != "" {
		stop = filepath.Clean(opts.Root)
	}
	var dirs []string
	for dir := filepath.Dir(platformPath(opts, path)); dir != stop && dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		dirs = append(dirs, dir)
	}
	return dirs
}

// publishedDirAccess is the access every user needs on a directory above a
// published file: list, on the drop-in directory an agent reads every file
// of (listed), and search on every other one. A file the agent opens by
// name (Codex requirements.toml, Cursor hooks.json) needs no list on its
// own directory, which may hold an administrator's unrelated files
// (GAP-0924).
func publishedDirAccess(listed bool) os.FileMode {
	if listed {
		return 0o005
	}
	return 0o001
}

// listedPolicyDir reports whether the n-th directory above the published
// file path is one its agent lists: the file's own directory, when it is a
// drop-in of Claude Code managed-settings.d or Copilot CLI policy.d.
func listedPolicyDir(path string, index int) bool {
	if index != 0 {
		return false
	}
	switch filepath.Base(path) {
	case DefenseClawDropInName, ClaudeVersionFloorDropInName:
		return true
	}
	return false
}

// publishedDirModeAccess is publishedDirAccess in the mode bits of both the
// owning group and other: a member of the directory's group gets the group
// bits and never the other bits, so root:staff 0705 kept every staff member
// from loading the hooks while verify reported coverage (GAP-1407).
func publishedDirModeAccess(listed bool) os.FileMode {
	access := publishedDirAccess(listed)
	return access | access<<3
}

// The macOS ACL is independent of POSIX mode. Keep the reader and clearer
// replaceable so rooted tests on Linux can model a macOS deny entry.
var publishedDirACLEntries = func(path string) ([]managed.DarwinACLEntry, error) {
	if runtime.GOOS != "darwin" {
		return nil, nil
	}
	cmd := exec.Command("/bin/ls", "-lde", "--", path)
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("inspect macOS ACL of %s: %w", path, err)
	}
	entries, err := managed.ParseDarwinACLListing(string(output), []string{path})
	return entries[path], err
}

// linuxAccessACLXattr holds a Linux file's POSIX access ACL.
const linuxAccessACLXattr = "system.posix_acl_access"

var publishedACLReader posixacl.Reader = posixacl.System

// removeDarwinACLEntry removes the macOS ACL entry at index from path.
var removeDarwinACLEntry = func(path string, index int) error {
	return exec.Command("/bin/chmod", "-h", "-a#", strconv.Itoa(index), path).Run()
}

// writeLinuxAccessACL replaces the POSIX access ACL of path with acl.
var writeLinuxAccessACL = func(path string, acl posixacl.View) error {
	return unix.Setxattr(path, linuxAccessACLXattr, linuxAccessACLData(acl), 0)
}

// clearPublishedDirACL takes away only what keeps users from passing dir,
// the publishedDirs entry at index, and keeps every other ACL entry: an
// administrator's unrelated entries on a vendor directory survived no
// repair, since the whole ACL went (`chmod -N`, or the Linux access ACL
// removed; GAP-1323). On macOS it removes each entry that denies search
// (or list, on the drop-in directory), and each entry that grants write,
// highest index first so the lower indexes stay valid: write on a folder is
// usable only with search, so an allow-write entry the deny kept unusable
// would let its account add or replace machine policy once the deny is
// gone (status and verify name such an entry, and ensure clears it). On
// Linux it removes each named entry with write and the write of the owning
// group entry and the mask (withoutPublishedDirWrite), then adds the
// missing access to each entry without it and to the mask, with no
// group-class write (grantPublishedDirAccess).
var clearPublishedDirACL = func(opts Options, dir string, listed bool) error {
	want := uint16(publishedDirAccess(listed))
	if opts.goos() == "linux" {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		// A directory without an access ACL reads as none (the mode bits
		// are the whole ACL): the chmod of the repair gives the access.
		acl, err := publishedACLReader.Read(dir, info.Mode())
		if err != nil {
			return err
		}
		next, changed := withoutPublishedDirWrite(acl)
		if next.Denied(want) != "" {
			next, changed = grantPublishedDirAccess(next, want), true
		}
		if !changed {
			return nil
		}
		return writeLinuxAccessACL(dir, next)
	}
	entries, err := publishedDirACLEntries(dir)
	if err != nil {
		return err
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Index > entries[j].Index })
	for _, entry := range entries {
		if entry.DeniesDirectoryAccess(listed) || entry.GrantsWrite() {
			if err := removeDarwinACLEntry(dir, entry.Index); err != nil {
				return fmt.Errorf("remove ACL entry %d (%s): %w", entry.Index, entry.Text, err)
			}
		}
	}
	return nil
}

// linuxACLWriteEntries lists the entries of a Linux access ACL that give
// write to an account other than the owner: a named user or group, the
// owning group entry and the mask. An entry the mask holds back counts: the
// next ACL edit recalculates the mask (setfacl -m does by default) and
// makes that write usable.
func linuxACLWriteEntries(acl posixacl.View) []string {
	const write = 0o2
	if !acl.Present {
		return nil
	}
	var entries []string
	for _, entry := range append(append([]posixacl.Entry(nil), acl.Users...), acl.Groups...) {
		if entry.Perm&write != 0 {
			entries = append(entries, fmt.Sprintf("%s:%d:%s", entry.Kind, entry.ID, posixacl.RWX(entry.Perm)))
		}
	}
	if acl.Group&write != 0 {
		entries = append(entries, "group::"+posixacl.RWX(acl.Group))
	}
	if len(acl.Users)+len(acl.Groups) > 0 && acl.Mask&write != 0 {
		entries = append(entries, "mask::"+posixacl.RWX(acl.Mask))
	}
	return entries
}

// withoutPublishedDirWrite is acl without the named entries that grant write
// and without the write of the owning group entry and the mask; the owner,
// other and every read-only entry stay. It reports whether anything
// changed. Removing the whole entry, not only its write bit, matches the
// macOS repair (an allow entry with a write right goes) and leaves no named
// account with access the administrator did not give read-only.
func withoutPublishedDirWrite(acl posixacl.View) (posixacl.View, bool) {
	const write = 0o2
	if !acl.Present || len(linuxACLWriteEntries(acl)) == 0 {
		return acl, false
	}
	out := acl
	out.Users, out.Groups = nil, nil
	for _, entry := range acl.Users {
		if entry.Perm&write == 0 {
			out.Users = append(out.Users, entry)
		}
	}
	for _, entry := range acl.Groups {
		if entry.Perm&write == 0 {
			out.Groups = append(out.Groups, entry)
		}
	}
	out.Group &^= write
	out.Mask &^= write
	return out, true
}

// grantPublishedDirAccess is acl with want added to the owning group entry,
// each named entry and the mask; the owner, other and the rest of each
// entry's permissions stay. The group class comes out without write: the
// mask is written without it (and the owning group entry, when there is no
// mask), the way the mode repair drops group and other write (&^0o022) and
// validateTrustedElement refuses a group-writable folder. Write on a
// folder is usable only with search, so raising search on an entry that had
// write without it (user:x:rw-, group:g:-w-) under a mask with write let
// that account add or replace machine policy in the root-owned drop-in
// folder, and verify still reported the connector covered.
func grantPublishedDirAccess(acl posixacl.View, want uint16) posixacl.View {
	const write = 0o2
	out := acl
	out.Present = true
	out.Group |= want
	out.Mask = (acl.Mask | want) &^ write
	out.Users = append([]posixacl.Entry(nil), acl.Users...)
	out.Groups = append([]posixacl.Entry(nil), acl.Groups...)
	for i := range out.Users {
		out.Users[i].Perm |= want
	}
	for i := range out.Groups {
		out.Groups[i].Perm |= want
	}
	if len(out.Users)+len(out.Groups) == 0 {
		// linuxAccessACLData writes no mask here: the owning group entry is
		// the whole group class.
		out.Group &^= write
	}
	return out
}

// linuxAccessACLData encodes acl as the system.posix_acl_access value: the
// version, then the entries in the order the kernel requires (owner, named
// users by id, owning group, named groups by id, mask, other). A mask is
// written only with named entries; without them the kernel keeps the ACL
// as the mode bits.
func linuxAccessACLData(acl posixacl.View) []byte {
	const undefinedID = 0xffffffff
	data := binary.LittleEndian.AppendUint32(nil, 2)
	add := func(tag, perm uint16, id uint32) {
		data = binary.LittleEndian.AppendUint16(data, tag)
		data = binary.LittleEndian.AppendUint16(data, perm&7)
		data = binary.LittleEndian.AppendUint32(data, id)
	}
	byID := func(entries []posixacl.Entry) []posixacl.Entry {
		sorted := append([]posixacl.Entry(nil), entries...)
		sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
		return sorted
	}
	add(0x01, acl.Owner, undefinedID)
	for _, entry := range byID(acl.Users) {
		add(0x02, entry.Perm, uint32(entry.ID))
	}
	add(0x04, acl.Group, undefinedID)
	for _, entry := range byID(acl.Groups) {
		add(0x08, entry.Perm, uint32(entry.ID))
	}
	if len(acl.Users)+len(acl.Groups) > 0 {
		add(0x10, acl.Mask, undefinedID)
	}
	add(0x20, acl.Other, undefinedID)
	return data
}

func publishedDirACLProblem(opts Options, dir string, listed bool) (string, error) {
	if opts.goos() == "linux" {
		info, err := os.Lstat(dir)
		if err != nil {
			return "", err
		}
		acl, err := publishedACLReader.Read(dir, info.Mode())
		if err != nil {
			return "", err
		}
		denied := acl.Denied(uint16(publishedDirAccess(listed)))
		if denied == "" {
			return "", nil
		}
		return fmt.Sprintf("%s has POSIX ACL entries without access (effective) %s", dir, denied), nil
	}
	if opts.goos() != "darwin" {
		return "", nil
	}
	entries, err := publishedDirACLEntries(dir)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if entry.DeniesDirectoryAccess(listed) {
			return fmt.Sprintf("%s has macOS ACL entry %q", dir, entry.Text), nil
		}
	}
	return "", nil
}

// publishedDirProblem names the directories above a policy file DefenseClaw
// published that users cannot pass because of mode, a macOS deny ACL or a
// Linux POSIX ACL entry without access. After an administrator hardened
// /etc/claude-code/managed-settings.d to 0700, Claude Code skipped every
// managed setting (and offered to continue without them) while verify and
// status said the deployment was healthy (GAP-0913). "" when users can.
func publishedDirProblem(opts Options, path string) string {
	var problems []string
	for index, dir := range publishedDirs(opts, path) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		listed := listedPolicyDir(path, index)
		if want := publishedDirModeAccess(listed); info.Mode().Perm()&want != want {
			problems = append(problems, fmt.Sprintf("%s has mode %04o", dir, info.Mode().Perm()))
		}
		if problem, err := publishedDirACLProblem(opts, dir, listed); err != nil {
			problems = append(problems, fmt.Sprintf("cannot inspect the ACL of %s: %v", dir, err))
		} else if problem != "" {
			problems = append(problems, problem)
		}
	}
	return strings.Join(problems, ", ")
}

// publishedDirWriteACLProblem names the ACL entries of dir that give an
// account other than its owner write: on Linux a POSIX access ACL entry
// with write (linuxACLWriteEntries), on macOS an allow entry with a write
// right. "" when there is none.
func publishedDirWriteACLProblem(opts Options, dir string) (string, error) {
	switch opts.goos() {
	case "linux":
		info, err := os.Lstat(dir)
		if err != nil {
			return "", err
		}
		acl, err := publishedACLReader.Read(dir, info.Mode())
		if err != nil {
			return "", err
		}
		if entries := linuxACLWriteEntries(acl); len(entries) > 0 {
			return fmt.Sprintf("%s has POSIX ACL entries with write %s", dir, strings.Join(entries, ", ")), nil
		}
	case "darwin":
		entries, err := publishedDirACLEntries(dir)
		if err != nil {
			return "", err
		}
		var texts []string
		for _, entry := range entries {
			if entry.GrantsWrite() {
				texts = append(texts, strconv.Quote(entry.Text))
			}
		}
		if len(texts) > 0 {
			return fmt.Sprintf("%s has macOS ACL entries %s", dir, strings.Join(texts, ", ")), nil
		}
	}
	return "", nil
}

// publishedDirWriteProblem names the directories above a policy file
// DefenseClaw published that an account other than the administrator can
// write: group or other write in the mode, or an ACL entry with write
// (publishedDirWriteACLProblem). Such an account can add a drop-in that
// sorts after DefenseClaw's or replace the published file. A named user
// rwx with mask rwx on /etc/claude-code/managed-settings.d (mode 0775) was
// reported covered, and the repair only lowered the mask and kept the entry
// (GAP-0410). An ACL that cannot be read is publishedDirProblem's to
// report. "" when no other account can write.
func publishedDirWriteProblem(opts Options, path string) string {
	var problems []string
	for _, dir := range publishedDirs(opts, path) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		if perm := info.Mode().Perm(); perm&0o022 != 0 {
			problems = append(problems, fmt.Sprintf("%s has mode %04o", dir, perm))
		}
		if problem, err := publishedDirWriteACLProblem(opts, dir); err == nil && problem != "" {
			problems = append(problems, problem)
		}
	}
	return strings.Join(problems, ", ")
}

// restorePublishedDirs gives the administrator-owned directories above a
// published policy file the access users need, and nothing more: the mode
// bits publishedDirModeAccess names, and no macOS ACL entry or Linux POSIX
// access ACL entry denying list or search. The repair made every one 0755,
// so a vendor folder an administrator kept at 0700 listed its unrelated
// files to every account, where users need only search, also on the
// directory of a file the agent opens by name (GAP-0924). It also takes
// away the write of every other account: group and other write in the mode
// and the ACL entries that grant write (publishedDirWriteACLProblem;
// GAP-0410), keeping the read-only entries. Even search lets
// any account open a file it can name, so a directory whose other files
// grant access to the accounts it would let in is left as it is, and the
// error (errPublishedDirExposes) names those files. It returns the
// directories it changed.
func restorePublishedDirs(opts Options, path string) ([]string, error) {
	var restored []string
	dirs := publishedDirs(opts, path)
	for index, dir := range dirs {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		listed := listedPolicyDir(path, index)
		need := publishedDirModeAccess(listed)
		perm := info.Mode().Perm()
		needMode := perm&need != need || perm&0o022 != 0
		aclProblem, err := publishedDirACLProblem(opts, dir, listed)
		if err != nil {
			return restored, err
		}
		aclWrite, err := publishedDirWriteACLProblem(opts, dir)
		if err != nil {
			return restored, err
		}
		if !needMode && aclProblem == "" && aclWrite == "" {
			continue
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); !opts.SkipTrustChecks && (!ok || !trustedOwner(stat.Uid)) {
			continue
		}
		next := platformPath(opts, path)
		if index > 0 {
			next = dirs[index-1]
		}
		keep := map[string]bool{filepath.Base(next): true}
		if listed {
			keep[DefenseClawDropInName], keep[ClaudeVersionFloorDropInName] = true, true
		}
		// An ACL repair can let in named accounts and other: count both.
		exposed, err := exposedByBroadening(dir, keep, aclProblem != "" || perm&0o010 == 0, aclProblem != "" || perm&0o001 == 0)
		if err != nil {
			return restored, err
		}
		if len(exposed) > 0 {
			return restored, fmt.Errorf("%w: users cannot pass %s, and giving them access would also let them open %s; take the access of other accounts away from those files (chmod go-rwx) or move them out of %s, then run ensure",
				errPublishedDirExposes, dir, strings.Join(exposed, ", "), dir)
		}
		if aclProblem != "" || aclWrite != "" {
			if err := clearPublishedDirACL(opts, dir, listed); err != nil {
				return restored, fmt.Errorf("remove the ACL entries denying access to %s or giving other accounts write: %w", dir, err)
			}
			// A Linux ACL rewrite changes the group bits (the mask).
			if info, err = os.Lstat(dir); err != nil {
				return restored, err
			}
			perm = info.Mode().Perm()
			needMode = perm&need != need || perm&0o022 != 0
		}
		if needMode {
			if err := os.Chmod(dir, (perm|need)&^0o022); err != nil {
				return restored, err
			}
		}
		restored = append(restored, dir)
	}
	return restored, nil
}

// restoreWritablePublishedDirs is restorePublishedDirs for a published file
// with a group- or other-writable directory above it, the one fault that
// makes reading the file fail (validateTrustedElement). It changes nothing
// while no directory above path is writable by other accounts or path does
// not exist.
func restoreWritablePublishedDirs(opts Options, path string) ([]string, error) {
	if _, err := os.Lstat(platformPath(opts, path)); err != nil {
		return nil, nil
	}
	for _, dir := range publishedDirs(opts, path) {
		if info, err := os.Lstat(dir); err == nil && info.IsDir() && info.Mode().Perm()&0o022 != 0 {
			return restorePublishedDirs(opts, path)
		}
	}
	return nil, nil
}

// exposedByBroadening lists the entries of dir, other than the names in
// keep, that an account could open once dir gives search to a class that has
// none now: an entry with any permission bit for that class. group is the
// owning group, the named POSIX ACL entries and the mask (the group bits of
// an entry with an ACL); other is every other account. A symbolic link is
// not counted: the directories above its target decide who reaches it.
func exposedByBroadening(dir string, keep map[string]bool, group, other bool) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var exposed []string
	for _, entry := range entries {
		if keep[entry.Name()] || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		perm := info.Mode().Perm()
		if (other && perm&0o007 != 0) || (group && perm&0o070 != 0) {
			exposed = append(exposed, filepath.Join(dir, entry.Name()))
		}
	}
	return exposed, nil
}

// adminOwnedLink reports a root-owned symbolic link (a link's own mode
// bits do not matter): a user can replace it only with a link of their own.
func adminOwnedLink(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}

// openGuardAppend opens a user-owned record file for appending without
// following a final symlink or blocking.
func openGuardAppend(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
}

// A link on a vendor policy path is a Windows ProgramData matter: no unix
// ancestor is writable by an unprivileged user.
func linkedPolicyComponent(Options, string) string { return "" }

func clearOrKeepLinkedPolicyPath(Options, string, *State) (string, string) { return "", "" }

// VendorFolderProblem is the Windows vendor folder that does not protect a
// recorded file; no folder is judged off Windows.
type VendorFolderProblem struct {
	Connector     string
	Dir           string
	File          string
	Message       string
	Reprotectable bool
	Blocker       string
	// UnrecordedFile marks a problem that is a file, not a folder (windows).
	UnrecordedFile bool
	// PendingMoveAside: the next reconcile moves the file aside (windows).
	PendingMoveAside bool
	// Conflict marks a machine-policy verify conflict that is not a vendor
	// folder or file problem (windows).
	Conflict bool
}

// InspectRecordedVendorFolders reports nothing off Windows.
func InspectRecordedVendorFolders(Options, []string) []VendorFolderProblem { return nil }

// MachinePolicyProblems reports nothing off Windows.
func MachinePolicyProblems(Options, []string) []VendorFolderProblem { return nil }

// ReprotectRecordedVendorFolders does nothing off Windows.
func ReprotectRecordedVendorFolders(Options, []string) ([]ReprotectedFolder, []VendorFolderProblem) {
	return nil, nil
}

// reclaimRefusesContentDrift is the Windows standalone rule for vendor
// folders; no unix vendor folder is taken over or kept, so it is false.
var reclaimRefusesContentDrift = func() bool { return false }

// StaleHookKept is the reason of a KeptUntrustedPolicyFiles entry.
const StaleHookKept = "stale hook: "

// KeptUntrustedPolicyFiles lists nothing off Windows.
func KeptUntrustedPolicyFiles(Options) []string { return nil }
