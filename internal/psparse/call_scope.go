// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package psparse

import (
	"sync"
	"sync/atomic"
)

type callScopeKey struct {
	src            string
	dialect        Dialect
	effects        bool
	legacyFrontend string
}

type callScopeEntry struct {
	key     callScopeKey
	script  *Script // immutable shared PowerShell AST during this hook call
	port    bool
	err     error
	scopeID uint64
}

const callScopeEntries = 64

var callScope struct {
	active  atomic.Int64
	nextID  atomic.Uint64
	mu      sync.Mutex
	entries []callScopeEntry
}

// BeginCallScope opens a per-hook-call single-parse PowerShell AST scope.
// While open, Parse and ParseEffects parse each distinct (src, opts) once and
// share the read-only *Script across actionfacts, hookpaths, effects, and
// gateway consumers. Calling end evicts entries created by this scope so
// nothing persists across hook calls.
func BeginCallScope() (end func()) {
	id := callScope.nextID.Add(1)
	callScope.active.Add(1)
	var done atomic.Bool
	return func() {
		if !done.CompareAndSwap(false, true) {
			return
		}
		callScope.mu.Lock()
		if callScope.active.Add(-1) == 0 {
			clear(callScope.entries)
			callScope.entries = callScope.entries[:0]
		} else {
			kept := callScope.entries[:0]
			for _, e := range callScope.entries {
				if e.scopeID != id {
					kept = append(kept, e)
				}
			}
			clear(callScope.entries[len(kept):])
			callScope.entries = kept
		}
		callScope.mu.Unlock()
	}
}

func callScopeLookup(key callScopeKey) (*Script, bool, error, bool) {
	if callScope.active.Load() <= 0 {
		return nil, false, nil, false
	}
	callScope.mu.Lock()
	defer callScope.mu.Unlock()
	for i := len(callScope.entries) - 1; i >= 0; i-- {
		e := &callScope.entries[i]
		if e.key.effects == key.effects &&
			e.key.dialect == key.dialect &&
			e.key.legacyFrontend == key.legacyFrontend &&
			len(e.key.src) == len(key.src) &&
			e.key.src == key.src {
			return e.script, e.port, e.err, true
		}
	}
	return nil, false, nil, false
}

func callScopeStore(key callScopeKey, sc *Script, port bool, err error) {
	if callScope.active.Load() <= 0 {
		return
	}
	scopeID := callScope.nextID.Load()
	callScope.mu.Lock()
	defer callScope.mu.Unlock()
	if callScope.active.Load() == 0 {
		return
	}
	for i := range callScope.entries {
		e := &callScope.entries[i]
		if e.key.effects == key.effects &&
			e.key.dialect == key.dialect &&
			e.key.legacyFrontend == key.legacyFrontend &&
			len(e.key.src) == len(key.src) &&
			e.key.src == key.src {
			return
		}
	}
	if len(callScope.entries) >= callScopeEntries {
		copy(callScope.entries, callScope.entries[1:])
		callScope.entries = callScope.entries[:len(callScope.entries)-1]
	}
	callScope.entries = append(callScope.entries, callScopeEntry{
		key:     key,
		script:  sc,
		port:    port,
		err:     err,
		scopeID: scopeID,
	})
}
