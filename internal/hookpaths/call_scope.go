// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"slices"
	"sync"
	"sync/atomic"
)

type protectedFilesScopeEntry struct {
	home    string
	files   protectedFiles
	scopeID uint64
}

const protectedFilesScopeEntries = 16

var protectedFilesScope struct {
	active  atomic.Int64
	nextID  atomic.Uint64
	mu      sync.Mutex
	entries []protectedFilesScopeEntry
}

// BeginProtectedFilesScope opens a per-hook-call scope that caches
// newProtectedFiles(home) for the lifetime of one hook decision (avoiding
// 15-20x redundant stat walks of the same ~/.ssh authorized_keys paths on
// POSIX hosts without paying goroutineID stack-traceback cost). Calling end
// evicts this scope entries so nothing persists across hook calls.
func BeginProtectedFilesScope() (end func()) {
	id := protectedFilesScope.nextID.Add(1)
	protectedFilesScope.active.Add(1)
	var done atomic.Bool
	return func() {
		if !done.CompareAndSwap(false, true) {
			return
		}
		protectedFilesScope.mu.Lock()
		if protectedFilesScope.active.Add(-1) == 0 {
			clear(protectedFilesScope.entries)
			protectedFilesScope.entries = protectedFilesScope.entries[:0]
		} else {
			kept := protectedFilesScope.entries[:0]
			for _, e := range protectedFilesScope.entries {
				if e.scopeID != id {
					kept = append(kept, e)
				}
			}
			clear(protectedFilesScope.entries[len(kept):])
			protectedFilesScope.entries = kept
		}
		protectedFilesScope.mu.Unlock()
	}
}

func protectedFilesScopeLookup(home string) (protectedFiles, bool) {
	if protectedFilesScope.active.Load() <= 0 {
		return nil, false
	}
	protectedFilesScope.mu.Lock()
	defer protectedFilesScope.mu.Unlock()
	for i := len(protectedFilesScope.entries) - 1; i >= 0; i-- {
		e := &protectedFilesScope.entries[i]
		if e.home == home {
			return slices.Clone(e.files), true
		}
	}
	return nil, false
}

func protectedFilesScopeStore(home string, files protectedFiles) {
	if protectedFilesScope.active.Load() <= 0 {
		return
	}
	scopeID := protectedFilesScope.nextID.Load()
	cloned := slices.Clone(files)
	protectedFilesScope.mu.Lock()
	defer protectedFilesScope.mu.Unlock()
	if protectedFilesScope.active.Load() == 0 {
		return
	}
	for i := range protectedFilesScope.entries {
		if protectedFilesScope.entries[i].home == home {
			return
		}
	}
	if len(protectedFilesScope.entries) >= protectedFilesScopeEntries {
		copy(protectedFilesScope.entries, protectedFilesScope.entries[1:])
		protectedFilesScope.entries = protectedFilesScope.entries[:len(protectedFilesScope.entries)-1]
	}
	protectedFilesScope.entries = append(protectedFilesScope.entries, protectedFilesScopeEntry{
		home:    home,
		files:   cloned,
		scopeID: scopeID,
	})
}
