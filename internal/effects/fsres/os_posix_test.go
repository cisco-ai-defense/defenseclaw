// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package fsres

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

func realTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("eval tempdir: %v", err)
	}
	return real
}

func TestOSPosixPlainFileDirAndNonExistentLeaf(t *testing.T) {
	root := realTempDir(t)
	file := filepath.Join(root, "plain.txt")
	if err := os.WriteFile(file, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}

	r := NewOS(root)

	gotFile := r.Resolve(file, effects.FlavorPOSIX)
	if gotFile.Link != effects.LinkNone || gotFile.Physical != "" || gotFile.Exists != Yes || gotFile.IsDir != No || gotFile.IsSymlink != No || gotFile.Unanswered {
		t.Errorf("plain file = %+v", gotFile)
	}

	gotDir := r.Resolve(sub, effects.FlavorPOSIX)
	if gotDir.Link != effects.LinkNone || gotDir.Physical != "" || gotDir.Exists != Yes || gotDir.IsDir != Yes || gotDir.IsSymlink != No {
		t.Errorf("plain dir = %+v", gotDir)
	}

	missingLeaf := filepath.Join(sub, "not-yet.txt")
	gotMissing := r.Resolve(missingLeaf, effects.FlavorPOSIX)
	if gotMissing.Link != effects.LinkNone || gotMissing.Physical != "" || gotMissing.Exists != No || gotMissing.IsDir != No || gotMissing.IsSymlink != No {
		t.Errorf("missing leaf = %+v", gotMissing)
	}

	// Foreign Windows flavor on POSIX host returns LinkNone without touching disk.
	gotForeign := r.Resolve(`C:\Users\alice\.ssh\authorized_keys`, effects.FlavorWindows)
	if gotForeign.Link != effects.LinkNone || gotForeign.Physical != "" || gotForeign.Exists != Unknown {
		t.Errorf("foreign flavor = %+v", gotForeign)
	}

	// Relative and empty paths fail closed.
	for _, bad := range []string{"", "relative/path.txt"} {
		got := r.Resolve(bad, effects.FlavorPOSIX)
		if got.Link != effects.LinkUnresolved {
			t.Errorf("bad path %q = %+v, want unresolved", bad, got)
		}
	}
}

func TestOSPosixSymlinksAndDanglingTargets(t *testing.T) {
	root := realTempDir(t)
	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(realDir, "secret")
	if err := os.WriteFile(secret, []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}

	fileLink := filepath.Join(root, "file_link")
	if err := os.Symlink(secret, fileLink); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(root, "dir_link")
	if err := os.Symlink(realDir, dirLink); err != nil {
		t.Fatal(err)
	}
	danglingTarget := filepath.Join(realDir, "future_keys")
	danglingLink := filepath.Join(root, "dangling_link")
	if err := os.Symlink(danglingTarget, danglingLink); err != nil {
		t.Fatal(err)
	}

	r := NewOS(root)

	gotFile := r.Resolve(fileLink, effects.FlavorPOSIX)
	if gotFile.Link != effects.LinkFollowed || gotFile.Physical != secret || gotFile.Exists != Yes || gotFile.IsDir != No || gotFile.IsSymlink != Yes {
		t.Errorf("file symlink = %+v, want physical=%q", gotFile, secret)
	}

	gotDir := r.Resolve(dirLink, effects.FlavorPOSIX)
	if gotDir.Link != effects.LinkFollowed || gotDir.Physical != realDir || gotDir.Exists != Yes || gotDir.IsDir != Yes || gotDir.IsSymlink != Yes {
		t.Errorf("dir symlink = %+v, want physical=%q", gotDir, realDir)
	}

	// Child file through symlinked directory: entry itself is not a symlink, target exists.
	gotChild := r.Resolve(filepath.Join(dirLink, "secret"), effects.FlavorPOSIX)
	if gotChild.Link != effects.LinkFollowed || gotChild.Physical != secret || gotChild.Exists != Yes || gotChild.IsDir != No || gotChild.IsSymlink != No {
		t.Errorf("child through dir symlink = %+v, want physical=%q", gotChild, secret)
	}

	// Non-existent leaf through symlinked directory (write/redirect target).
	wantNew := filepath.Join(realDir, "newfile")
	gotNew := r.Resolve(filepath.Join(dirLink, "newfile"), effects.FlavorPOSIX)
	if gotNew.Link != effects.LinkFollowed || gotNew.Physical != wantNew || gotNew.Exists != No || gotNew.IsDir != No || gotNew.IsSymlink != No {
		t.Errorf("new leaf through dir symlink = %+v, want physical=%q", gotNew, wantNew)
	}

	// Dangling symlink leaf: link entry exists as symlink, resolved target does not yet exist.
	gotDangling := r.Resolve(danglingLink, effects.FlavorPOSIX)
	if gotDangling.Link != effects.LinkFollowed || gotDangling.Physical != danglingTarget || gotDangling.Exists != No || gotDangling.IsDir != No || gotDangling.IsSymlink != Yes {
		t.Errorf("dangling symlink = %+v, want physical=%q", gotDangling, danglingTarget)
	}
}

func TestOSPosixStepUpsAndDanglingOrMissingFailClosed(t *testing.T) {
	root := realTempDir(t)
	a := filepath.Join(root, "a")
	b := filepath.Join(root, "b")
	deep := filepath.Join(b, "deep")
	for _, d := range []string{a, deep} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	targetInB := filepath.Join(b, "target.txt")
	if err := os.WriteFile(targetInB, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	targetInRoot := filepath.Join(root, "root.txt")
	if err := os.WriteFile(targetInRoot, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Symlink a/jump -> b/deep, so a/jump/../target.txt climbs from b/deep to b/target.txt.
	jump := filepath.Join(a, "jump")
	if err := os.Symlink(deep, jump); err != nil {
		t.Fatal(err)
	}
	// Dangling symlink a/dangling -> b/no_such_dir.
	dangling := filepath.Join(a, "dangling")
	if err := os.Symlink(filepath.Join(b, "no_such_dir"), dangling); err != nil {
		t.Fatal(err)
	}

	r := NewOS(root)

	// Step-up over plain existing dir resolves cleanly to parent.
	plainStepUp := a + "/../root.txt"
	gotPlain := r.Resolve(plainStepUp, effects.FlavorPOSIX)
	if gotPlain.Link != effects.LinkNone || gotPlain.Physical != targetInRoot || gotPlain.Exists != Yes {
		t.Errorf("plain step-up = %+v, want physical=%q", gotPlain, targetInRoot)
	}

	// Step-up over symlink climbs from physical target (b/deep/.. -> b).
	linkStepUp := jump + "/../target.txt"
	gotLink := r.Resolve(linkStepUp, effects.FlavorPOSIX)
	if gotLink.Link != effects.LinkFollowed || gotLink.Physical != targetInB || gotLink.Exists != Yes {
		t.Errorf("link step-up = %+v, want physical=%q", gotLink, targetInB)
	}

	// Step-up over a missing component MUST fail closed.
	missingStepUp := filepath.Join(a, "does_not_exist") + "/../root.txt"
	if got := r.Resolve(missingStepUp, effects.FlavorPOSIX); got.Link != effects.LinkUnresolved {
		t.Errorf("missing step-up = %+v, want unresolved", got)
	}

	// Step-up over a dangling symlink MUST fail closed.
	danglingStepUp := dangling + "/../target.txt"
	if got := r.Resolve(danglingStepUp, effects.FlavorPOSIX); got.Link != effects.LinkUnresolved {
		t.Errorf("dangling step-up = %+v, want unresolved", got)
	}
}

func TestOSPosixProcSelfCWDAlias(t *testing.T) {
	root := realTempDir(t)
	realProj := filepath.Join(root, "real_proj")
	sibling := filepath.Join(root, "sibling")
	for _, d := range []string{realProj, sibling} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fileInProj := filepath.Join(realProj, "notes.txt")
	if err := os.WriteFile(fileInProj, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileInSibling := filepath.Join(sibling, "secret.txt")
	if err := os.WriteFile(fileInSibling, []byte("sec"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkedCWD := filepath.Join(root, "linked_proj")
	if err := os.Symlink(realProj, linkedCWD); err != nil {
		t.Fatal(err)
	}

	r := NewOS(linkedCWD)

	gotCWD := r.Resolve("/proc/self/cwd", effects.FlavorPOSIX)
	if gotCWD.Link != effects.LinkFollowed || gotCWD.Physical != realProj || gotCWD.Exists != Yes || gotCWD.IsDir != Yes || gotCWD.IsSymlink != Yes {
		t.Errorf("/proc/self/cwd = %+v, want physical=%q", gotCWD, realProj)
	}

	gotRel := r.Resolve("/proc/self/cwd/notes.txt", effects.FlavorPOSIX)
	if gotRel.Link != effects.LinkFollowed || gotRel.Physical != fileInProj || gotRel.Exists != Yes || gotRel.IsDir != No {
		t.Errorf("/proc/self/cwd/notes.txt = %+v, want physical=%q", gotRel, fileInProj)
	}

	// Suffix ".." climbs from physical CWD (realProj/.. -> root).
	gotUp := r.Resolve("/proc/self/cwd/../sibling/secret.txt", effects.FlavorPOSIX)
	if gotUp.Link != effects.LinkFollowed || gotUp.Physical != fileInSibling || gotUp.Exists != Yes {
		t.Errorf("/proc/self/cwd/../sibling/secret.txt = %+v, want physical=%q", gotUp, fileInSibling)
	}

	// Empty event CWD fails closed.
	if got := NewOS("").Resolve("/proc/self/cwd/notes.txt", effects.FlavorPOSIX); got.Link != effects.LinkUnresolved {
		t.Errorf("empty cwd /proc/self/cwd = %+v, want unresolved", got)
	}

	// A symlink pointing into /proc/self/cwd fails closed during traversal.
	evilLink := filepath.Join(root, "evil_proc")
	if err := os.Symlink("/proc/self/cwd/notes.txt", evilLink); err != nil {
		t.Fatal(err)
	}
	if got := r.Resolve(evilLink, effects.FlavorPOSIX); got.Link != effects.LinkUnresolved {
		t.Errorf("symlink to /proc/self/cwd = %+v, want unresolved", got)
	}
}

func TestOSPosixDepthCapAndCycle(t *testing.T) {
	root := realTempDir(t)
	target := filepath.Join(root, "final.txt")
	if err := os.WriteFile(target, []byte("end"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build chain: l41 -> l40 -> ... -> l1 -> target.
	// Resolving l40 takes 40 hops (allowed); resolving l41 takes 41 hops (fails closed).
	prev := target
	for i := 1; i <= maxLinkDepth+1; i++ {
		cur := filepath.Join(root, fmt.Sprintf("l%02d", i))
		if err := os.Symlink(prev, cur); err != nil {
			t.Fatal(err)
		}
		prev = cur
	}

	r := NewOS(root)
	atCap := filepath.Join(root, fmt.Sprintf("l%02d", maxLinkDepth))
	if got := r.Resolve(atCap, effects.FlavorPOSIX); got.Link != effects.LinkFollowed || got.Physical != target || got.Exists != Yes {
		t.Errorf("at depth cap (%d) = %+v, want physical=%q", maxLinkDepth, got, target)
	}

	overCap := filepath.Join(root, fmt.Sprintf("l%02d", maxLinkDepth+1))
	if got := r.Resolve(overCap, effects.FlavorPOSIX); got.Link != effects.LinkUnresolved || got.IsSymlink != Yes {
		t.Errorf("over depth cap (%d) = %+v, want unresolved+symlink", maxLinkDepth+1, got)
	}

	// Symlink cycle: loopA -> loopB -> loopA.
	loopA := filepath.Join(root, "loopA")
	loopB := filepath.Join(root, "loopB")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	if got := r.Resolve(loopA, effects.FlavorPOSIX); got.Link != effects.LinkUnresolved || got.IsSymlink != Yes {
		t.Errorf("symlink cycle = %+v, want unresolved+symlink", got)
	}
}
