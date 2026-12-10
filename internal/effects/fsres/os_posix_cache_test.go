// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package fsres

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

func TestOSResolverComponentCacheIsolatedPerMemoWrapper(t *testing.T) {
	dir := t.TempDir()
	oneDir := filepath.Join(dir, "one")
	twoDir := filepath.Join(dir, "two")
	if err := os.MkdirAll(oneDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(twoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "link")
	if err := os.Symlink(oneDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oneDir, "a.txt"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oneDir, "b.txt"), []byte("1b"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(twoDir, "b.txt"), []byte("2b"), 0o600); err != nil {
		t.Fatal(err)
	}

	base := NewOS(dir)
	if res := base.Resolve(filepath.Join(linkDir, "a.txt"), effects.FlavorPOSIX); res.Link != effects.LinkFollowed {
		t.Fatalf("plain resolve link=%v, want LinkFollowed", res.Link)
	}
	base.mu.RLock()
	hasBaseCache := base.lstatC != nil || base.readlinkC != nil
	base.mu.RUnlock()
	if hasBaseCache {
		t.Fatal("standalone OSResolver unexpectedly enabled component cache")
	}

	memo1 := NewMemo(base)
	r1 := memo1.Resolve(filepath.Join(linkDir, "a.txt"), effects.FlavorPOSIX)
	if r1.Link != effects.LinkFollowed || r1.Physical != filepath.Join(oneDir, "a.txt") {
		t.Fatalf("memo1 resolve a.txt = %+v, want %s", r1, filepath.Join(oneDir, "a.txt"))
	}

	// Wrapping base must NEVER enable component caches on base itself.
	base.mu.RLock()
	hasBaseCacheAfterMemo := base.lstatC != nil || base.readlinkC != nil
	base.mu.RUnlock()
	if hasBaseCacheAfterMemo {
		t.Fatal("NewMemo mutated shared base OSResolver component cache")
	}

	// memo1 owns its own populated component cache.
	ml, ok := memo1.(*memoLstatResolver)
	if !ok {
		t.Fatalf("memo1 type = %T, want *memoLstatResolver", memo1)
	}
	inner1, ok := ml.base.(*OSResolver)
	if !ok || inner1 == base {
		t.Fatalf("memo1 must wrap an isolated *OSResolver clone")
	}
	inner1.mu.RLock()
	ls, rl := len(inner1.lstatC), len(inner1.readlinkC)
	inner1.mu.RUnlock()
	if ls == 0 || rl == 0 {
		t.Fatalf("expected populated component cache on memo1 clone, got lstat=%d readlink=%d", ls, rl)
	}

	// Retarget link from oneDir to twoDir.
	if err := os.Remove(linkDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(twoDir, linkDir); err != nil {
		t.Fatal(err)
	}

	// A new wrapper over the retained base must reread the retargeted symlink.
	memo2 := NewMemo(base)
	r2 := memo2.Resolve(filepath.Join(linkDir, "b.txt"), effects.FlavorPOSIX)
	if r2.Link != effects.LinkFollowed || r2.Physical != filepath.Join(twoDir, "b.txt") {
		t.Fatalf("memo2 resolve b.txt = %+v, want %s", r2, filepath.Join(twoDir, "b.txt"))
	}

	// Active memo1 must keep its own component cache intact (not cleared by memo2).
	r1b := memo1.Resolve(filepath.Join(linkDir, "b.txt"), effects.FlavorPOSIX)
	if r1b.Link != effects.LinkFollowed || r1b.Physical != filepath.Join(oneDir, "b.txt") {
		t.Fatalf("active memo1 cache was disturbed: got %+v, want %s", r1b, filepath.Join(oneDir, "b.txt"))
	}
}
