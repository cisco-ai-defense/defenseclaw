// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package psparse

import (
	"sync"
	"testing"
)

func TestCallScopeSingleParseAndEviction(t *testing.T) {
	end := BeginCallScope()
	src := `Get-ChildItem -Path .\src | Select-String -Pattern "TODO"`
	opts := Options{Dialect: DialectUnknown}

	s1, err1 := Parse(src, opts)
	s2, err2 := Parse(src, opts)
	if err1 != nil || err2 != nil || s1 == nil || s1 != s2 {
		t.Fatalf("Parse did not reuse *Script inside CallScope: %p vs %p", s1, s2)
	}

	e1, p1, eerr1 := ParseEffects(src, opts)
	e2, p2, eerr2 := ParseEffects(src, opts)
	if eerr1 != nil || eerr2 != nil || e1 == nil || e1 != e2 || p1 != p2 {
		t.Fatalf("ParseEffects did not reuse *Script inside CallScope: %p vs %p", e1, e2)
	}

	end()
	end()

	callScope.mu.Lock()
	remaining := len(callScope.entries)
	callScope.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("CallScope leaked %d entries after end", remaining)
	}
}

func TestCallScopeConcurrentRaceFree(t *testing.T) {
	var wg sync.WaitGroup
	cmds := []string{
		`Get-Content .\a.txt`,
		`$x = 1; Write-Output $x`,
	}
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			end := BeginCallScope()
			defer end()
			src := cmds[id%len(cmds)]
			if s, err := Parse(src, Options{Dialect: DialectUnknown}); err != nil || s == nil {
				t.Errorf("Parse failed: %v", err)
			}
			if s, _, err := ParseEffects(src, Options{Dialect: DialectUnknown}); err != nil || s == nil {
				t.Errorf("ParseEffects failed: %v", err)
			}
		}(g)
	}
	wg.Wait()
	callScope.mu.Lock()
	remaining := len(callScope.entries)
	callScope.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("concurrent CallScopes leaked %d entries", remaining)
	}
}
