// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"reflect"
	"sync"
	"testing"
)

func TestAnalyzeCallScopeReuseAndEviction(t *testing.T) {
	end := BeginCallScope()
	in := Input{
		Tool:        "Bash",
		Command:     "echo hello > out.txt && cat ~/.ssh/id_rsa",
		CWD:         "/home/dev/project",
		ActiveHome:  "/home/dev",
		DialectHint: DialectPOSIX,
	}
	f1 := Analyze(in)
	f2 := Analyze(in)
	if f1.Parse.Status != f2.Parse.Status || len(f1.Commands) != len(f2.Commands) || len(f1.Paths) != len(f2.Paths) {
		t.Fatalf("cached Analyze output mismatch: %+v vs %+v", f1, f2)
	}
	// Mutating appended slice on f1 must not corrupt cached f2.
	f1.Paths = append(f1.Paths, PathFact{Value: "/tmp/mutated"})
	f3 := Analyze(in)
	if len(f3.Paths) != len(f2.Paths) {
		t.Fatalf("appending to caller Paths mutated cached slice: got %d, want %d", len(f3.Paths), len(f2.Paths))
	}
	// analyzeWithRedirectTargets must hit the same scope entry.
	f4, cap4 := analyzeWithRedirectTargets(in, "")
	if !reflect.DeepEqual(f4.Commands, f2.Commands) || cap4.source == "" {
		t.Fatalf("analyzeWithRedirectTargets mismatch: commands=%d source=%q", len(f4.Commands), cap4.source)
	}

	end()
	end()

	analyzeScope.mu.Lock()
	remaining := len(analyzeScope.entries)
	analyzeScope.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("analyzeScope leaked %d entries after end", remaining)
	}
}

func TestAnalyzeCallScopeConcurrentRaceFree(t *testing.T) {
	var wg sync.WaitGroup
	cmds := []string{
		"git status",
		"rm -rf ~/.defenseclaw/config.yaml",
		"for f in *.go; do echo \"$f\"; done",
	}
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			end := BeginCallScope()
			defer end()
			in := Input{
				Tool:        "Bash",
				Command:     cmds[id%len(cmds)],
				CWD:         "/home/dev/project",
				ActiveHome:  "/home/dev",
				DialectHint: DialectPOSIX,
			}
			_ = Analyze(in)
			_ = Analyze(in)
		}(g)
	}
	wg.Wait()
	analyzeScope.mu.Lock()
	remaining := len(analyzeScope.entries)
	analyzeScope.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("concurrent analyzeScopes leaked %d entries", remaining)
	}
}
