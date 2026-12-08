// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package fsres

import (
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

type countingResolver struct {
	resolves atomic.Int32
	lstats   atomic.Int32
	shorts   atomic.Int32
}

func (c *countingResolver) Resolve(path string, flavor effects.Flavor) Resolution {
	c.resolves.Add(1)
	return Resolution{Physical: path + ".phys", Link: effects.LinkFollowed, Exists: Yes}
}

func (c *countingResolver) Lstat(path string) (os.FileInfo, error) {
	c.lstats.Add(1)
	return nil, os.ErrNotExist
}

func (c *countingResolver) ExpandShortPath(path string) (string, bool) {
	c.shorts.Add(1)
	return path + ".long", true
}

func TestMemoCachesResolveLstatShortPathAndPreservesCapabilities(t *testing.T) {
	if NewMemo(nil) != nil {
		t.Fatal("NewMemo(nil) must return nil")
	}

	base := &countingResolver{}
	memo := NewMemo(base)

	// Concurrent calls for the same key hit cache without race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := memo.Resolve("/a/b", effects.FlavorPOSIX)
			if got.Physical != "/a/b.phys" || got.Link != effects.LinkFollowed {
				t.Errorf("memo resolve = %+v", got)
			}
		}()
	}
	wg.Wait()

	// Sequential repeats must never re-invoke base.
	before := base.resolves.Load()
	for range 5 {
		_ = memo.Resolve("/a/b", effects.FlavorPOSIX)
	}
	if after := base.resolves.Load(); after != before {
		t.Errorf("memo re-invoked Resolve: before=%d after=%d", before, after)
	}

	// Different flavor gets its own cache entry.
	_ = memo.Resolve("/a/b", effects.FlavorWindows)
	if base.resolves.Load() != before+1 {
		t.Errorf("different flavor should miss cache once")
	}

	// Lstat is forwarded and cached when base implements Lstatter.
	if _, ok := memo.(Lstatter); !ok {
		t.Fatal("memo wrapping Lstatter must implement Lstatter")
	}
	for range 4 {
		_, _ = LstatFrom(memo, "/x")
	}
	if got := base.lstats.Load(); got != 1 {
		t.Errorf("memo Lstat calls = %d, want 1", got)
	}

	// ShortPathExpander is forwarded and cached.
	for range 4 {
		long, ok := ExpandShortPath(memo, `C:\SSH~1`)
		if !ok || long != `C:\SSH~1.long` {
			t.Fatalf("ExpandShortPath = %q, %v", long, ok)
		}
	}
	if got := base.shorts.Load(); got != 1 {
		t.Errorf("memo ExpandShortPath calls = %d, want 1", got)
	}

	// Memo wrapping Client must NOT implement Lstatter.
	memoClient := NewMemo(NewClient(nil, ""))
	if _, ok := memoClient.(Lstatter); ok {
		t.Fatal("NewMemo(Client) must NOT implement Lstatter")
	}
}
