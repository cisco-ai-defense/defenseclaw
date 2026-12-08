// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package shellparse

import (
	"strings"
	"sync"
	"sync/atomic"

	"mvdan.cc/sh/v3/syntax"
)

// parseKind identifies a grammar and comment-retention combination cached
// within a single hook call scope.
type parseKind uint8

const (
	parseKindBashThenPOSIX parseKind = iota
	parseKindBashThenPOSIXComments
	parseKindBash
	parseKindPOSIX
	parseKindPOSIXComments
)

type callScopeKey struct {
	command string
	kind    parseKind
}

type callScopeParseEntry struct {
	key     callScopeKey
	file    *syntax.File // immutable shared AST for read-only callers during this hook call
	err     error
	ok      bool
	bash    bool
	scopeID uint64
}

type callScopeBudgetEntry struct {
	command string
	reason  string
	scopeID uint64
}

const (
	callScopeParseEntries  = 64
	callScopeBudgetEntries = 64
)

var callScope struct {
	active  atomic.Int64
	nextID  atomic.Uint64
	mu      sync.Mutex
	parses  []callScopeParseEntry
	budgets []callScopeBudgetEntry
}

// BeginCallScope opens a per-hook-call single-parse AST scope. While a scope
// is open, read-only shellparse calls (Parse, ParseWithComments, ParseBash,
// ParseBashErr, ParsePOSIX, ParsePOSIXErr, ParsePOSIXWithCommentsErr) and
// BudgetExceeded/TooDeep parse each distinct command at most once and share
// the immutable *syntax.File across actionfacts, hookpaths, effects, and
// gateway consumers. Callers that mutate the returned AST in place must use
// ParseMutable or ParseBashMutable.
//
// Calling end evicts entries created by this scope (and clears all per-call
// state when the last active scope closes), so nothing persists across hook
// calls. Nested calls are cheap and safe.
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
			clear(callScope.parses)
			callScope.parses = callScope.parses[:0]
			clear(callScope.budgets)
			callScope.budgets = callScope.budgets[:0]
		} else {
			keptP := callScope.parses[:0]
			for _, e := range callScope.parses {
				if e.scopeID != id {
					keptP = append(keptP, e)
				}
			}
			clear(callScope.parses[len(keptP):])
			callScope.parses = keptP

			keptB := callScope.budgets[:0]
			for _, e := range callScope.budgets {
				if e.scopeID != id {
					keptB = append(keptB, e)
				}
			}
			clear(callScope.budgets[len(keptB):])
			callScope.budgets = keptB
		}
		callScope.mu.Unlock()
	}
}

func callScopeActive() bool {
	return callScope.active.Load() > 0
}

func normalizeCallScopeKind(command string, kind parseKind) parseKind {
	// Without a # byte, KeepComments(true) produces the exact same syntax tree
	// as KeepComments(false), so both modes share a single parse.
	if strings.IndexByte(command, '#') < 0 {
		switch kind {
		case parseKindBashThenPOSIXComments:
			return parseKindBashThenPOSIX
		case parseKindPOSIXComments:
			return parseKindPOSIX
		}
	}
	return kind
}

func callScopeLookupParse(command string, kind parseKind) (file *syntax.File, ok, bash, hit bool, err error) {
	if !callScopeActive() {
		return nil, false, false, false, nil
	}
	kind = normalizeCallScopeKind(command, kind)
	callScope.mu.Lock()
	defer callScope.mu.Unlock()
	// Exact kind match first.
	for i := len(callScope.parses) - 1; i >= 0; i-- {
		e := &callScope.parses[i]
		if e.key.kind == kind && len(e.key.command) == len(command) && e.key.command == command {
			return e.file, e.ok, e.bash, true, e.err
		}
	}
	// Cross-kind sharing between BashThenPOSIX and Bash-only: Parse tries Bash
	// first, so a successful Bash parse satisfies both without a second parse.
	switch kind {
	case parseKindBash:
		for i := len(callScope.parses) - 1; i >= 0; i-- {
			e := &callScope.parses[i]
			if e.key.kind == parseKindBashThenPOSIX && e.ok && e.bash &&
				len(e.key.command) == len(command) && e.key.command == command {
				return e.file, true, true, true, nil
			}
		}
	case parseKindBashThenPOSIX:
		for i := len(callScope.parses) - 1; i >= 0; i-- {
			e := &callScope.parses[i]
			if e.key.kind == parseKindBash && e.ok &&
				len(e.key.command) == len(command) && e.key.command == command {
				return e.file, true, true, true, nil
			}
		}
	}
	return nil, false, false, false, nil
}

func callScopeStoreParse(command string, kind parseKind, file *syntax.File, err error, ok, bash bool) {
	if !callScopeActive() {
		return
	}
	kind = normalizeCallScopeKind(command, kind)
	scopeID := callScope.nextID.Load()
	callScope.mu.Lock()
	defer callScope.mu.Unlock()
	if callScope.active.Load() == 0 {
		return
	}
	for i := range callScope.parses {
		e := &callScope.parses[i]
		if e.key.kind == kind && len(e.key.command) == len(command) && e.key.command == command {
			return
		}
	}
	if len(callScope.parses) >= callScopeParseEntries {
		copy(callScope.parses, callScope.parses[1:])
		callScope.parses = callScope.parses[:len(callScope.parses)-1]
	}
	callScope.parses = append(callScope.parses, callScopeParseEntry{
		key:     callScopeKey{command: command, kind: kind},
		file:    file,
		err:     err,
		ok:      ok,
		bash:    bash,
		scopeID: scopeID,
	})
}

func callScopeLookupBudget(command string) (reason string, hit bool) {
	if !callScopeActive() {
		return "", false
	}
	callScope.mu.Lock()
	defer callScope.mu.Unlock()
	for i := len(callScope.budgets) - 1; i >= 0; i-- {
		e := &callScope.budgets[i]
		if len(e.command) == len(command) && e.command == command {
			return e.reason, true
		}
	}
	return "", false
}

func callScopeStoreBudget(command, reason string) {
	if !callScopeActive() {
		return
	}
	scopeID := callScope.nextID.Load()
	callScope.mu.Lock()
	defer callScope.mu.Unlock()
	if callScope.active.Load() == 0 {
		return
	}
	for i := range callScope.budgets {
		e := &callScope.budgets[i]
		if len(e.command) == len(command) && e.command == command {
			return
		}
	}
	if len(callScope.budgets) >= callScopeBudgetEntries {
		copy(callScope.budgets, callScope.budgets[1:])
		callScope.budgets = callScope.budgets[:len(callScope.budgets)-1]
	}
	callScope.budgets = append(callScope.budgets, callScopeBudgetEntry{
		command: command,
		reason:  reason,
		scopeID: scopeID,
	})
}
