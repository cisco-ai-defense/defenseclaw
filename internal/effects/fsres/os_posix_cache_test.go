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

func TestOSResolverComponentCacheEnabledOnlyUnderNewMemo(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "a.txt"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "b.txt"), []byte("2"), 0o600); err != nil {
		t.Fatal(err)
	}
	plain := NewOS(dir)
	if res := plain.Resolve(filepath.Join(linkDir, "a.txt"), effects.FlavorPOSIX); res.Link != effects.LinkFollowed {
		t.Fatalf("plain resolve link=%v, want LinkFollowed", res.Link)
	}
	plain.mu.RLock()
	hasPlain := plain.lstatC != nil || plain.readlinkC != nil
	plain.mu.RUnlock()
	if hasPlain {
		t.Fatal("standalone OSResolver unexpectedly enabled component cache")
	}
	base := NewOS(dir)
	memo := NewMemo(base)
	r1 := memo.Resolve(filepath.Join(linkDir, "a.txt"), effects.FlavorPOSIX)
	r2 := memo.Resolve(filepath.Join(linkDir, "b.txt"), effects.FlavorPOSIX)
	if r1.Link != effects.LinkFollowed || r2.Link != effects.LinkFollowed {
		t.Fatalf("memo resolves: r1=%+v r2=%+v", r1, r2)
	}
	base.mu.RLock()
	ls, rl := len(base.lstatC), len(base.readlinkC)
	base.mu.RUnlock()
	if ls == 0 || rl == 0 {
		t.Fatalf("expected populated component cache under NewMemo, got lstat=%d readlink=%d", ls, rl)
	}
}
