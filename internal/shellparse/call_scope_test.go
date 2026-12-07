// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package shellparse

import (
	"sync"
	"testing"
)

func TestCallScopeSingleParseAndEviction(t *testing.T) {
	end := BeginCallScope()
	cmd := "git status && go test ./..."

	f1, ok1 := Parse(cmd)
	if !ok1 || f1 == nil {
		t.Fatal("Parse failed")
	}
	f2, ok2 := Parse(cmd)
	if !ok2 || f2 != f1 {
		t.Fatal("second Parse inside CallScope did not reuse the same *syntax.File")
	}
	f3, ok3 := ParseWithComments(cmd)
	if !ok3 || f3 != f1 {
		t.Fatal("ParseWithComments without # did not reuse the same *syntax.File")
	}
	f4, ok4 := ParseBash(cmd)
	if !ok4 || f4 != f1 {
		t.Fatal("ParseBash did not reuse the Bash *syntax.File from Parse")
	}
	f5, err5 := ParseBashErr(cmd)
	if err5 != nil || f5 != f1 {
		t.Fatalf("ParseBashErr = (%p, %v), want (%p, nil)", f5, err5, f1)
	}
	fm, okm := ParseMutable(cmd)
	if !okm || fm == nil || fm == f1 {
		t.Fatal("ParseMutable must return a private *syntax.File distinct from shared scope AST")
	}
	p1, errp1 := ParsePOSIXErr(cmd)
	p2, errp2 := ParsePOSIXErr(cmd)
	if errp1 != nil || errp2 != nil || p1 == nil || p1 != p2 {
		t.Fatal("ParsePOSIXErr did not reuse its *syntax.File inside CallScope")
	}
	pc, errpc := ParsePOSIXWithCommentsErr(cmd)
	if errpc != nil || pc != p1 {
		t.Fatal("ParsePOSIXWithCommentsErr without # did not reuse ParsePOSIXErr AST")
	}

	end()
	end() // idempotent

	callScope.mu.Lock()
	remaining := len(callScope.parses) + len(callScope.budgets)
	callScope.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("CallScope leaked %d entries after end", remaining)
	}
}

func TestCallScopeConcurrentRaceFree(t *testing.T) {
	var wg sync.WaitGroup
	cmds := []string{
		"git status",
		"echo hello > out.txt",
		"for f in *.go; do grep TODO \"$f\"; done # comment",
		"cat <<'EOF'\nhi\nEOF",
	}
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			end := BeginCallScope()
			defer end()
			cmd := cmds[id%len(cmds)]
			f1, ok1 := Parse(cmd)
			f2, ok2 := ParseBash(cmd)
			_, _ = ParseWithComments(cmd)
			_, _ = ParsePOSIXErr(cmd)
			if !ok1 || !ok2 || f1 == nil || f2 == nil {
				t.Errorf("parse failed for %q", cmd)
			}
		}(g)
	}
	wg.Wait()
	callScope.mu.Lock()
	remaining := len(callScope.parses) + len(callScope.budgets)
	callScope.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("concurrent CallScopes leaked %d entries", remaining)
	}
}
