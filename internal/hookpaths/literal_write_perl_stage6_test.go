// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"fmt"
	"math/rand"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func perlSpecInvariantErr(code string) string {
	base := literalInterpreterWritesBase(code, "perl", "/tmp", "/tmp")
	head := literalInterpreterWrites(code, "perl", "/tmp", "/tmp")
	for _, path := range base {
		if !slices.Contains(head, path) {
			return fmt.Sprintf("rel operand %q missing from head %v", path, head)
		}
	}
	tokens, complete := perlLex(code)
	if complete {
		_, complete = perlBlockContexts(tokens)
	}
	if !complete && !slices.Equal(base, head) {
		return fmt.Sprintf("incomplete program changed rel operands: rel=%v head=%v", base, head)
	}
	return ""
}

func perlSpecInvariant(t *testing.T, code string) {
	t.Helper()
	if msg := perlSpecInvariantErr(code); msg != "" {
		t.Fatal(msg)
	}
}

func FuzzPerlSpecNeverBelowRel(f *testing.F) {
	for _, seed := range []string{
		`unlink(".claude/settings.json");`,
		`open(F,">.claude/settings.json");`,
		`sysopen(F,".claude/settings.json",1);`,
		`__END__
unlink(".claude/settings.json");`,
		`sub helper { $flags=1 }; sysopen(F,".claude/settings.json",$flags);`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, code string) {
		if len(code) > 16<<10 {
			return
		}
		perlSpecInvariant(t, code)
	})
}

func TestPerlSpecNeverBelowRelRandom300K(t *testing.T) {
	const total = 300000
	rng := rand.New(rand.NewSource(592))
	fragments := []string{
		`unlink(".claude/settings.json");`, `open(F,">.claude/settings.json");`,
		`sysopen(F,".claude/settings.json",1);`, `open(F,"<",".claude/settings.json");`,
		`sub helper { $flags=1 };`, `my $mode=">";`, `eval "x";`,
		`# comment
`, `print "data";`, `BEGIN { 1 };`, `{ `, ` }`, `;`,
	}
	cases := make([]string, total)
	for i := 0; i < total; i++ {
		var b strings.Builder
		n := 1 + rng.Intn(5)
		for j := 0; j < n; j++ {
			b.WriteString(fragments[rng.Intn(len(fragments))])
		}
		if i%4 == 0 {
			for j := 0; j < rng.Intn(15); j++ {
				b.WriteByte(byte(32 + rng.Intn(95)))
			}
		}
		cases[i] = b.String()
	}

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	var (
		next     atomic.Int64
		failOnce sync.Once
		failMsg  string
		wg       sync.WaitGroup
	)
	const batch = 256
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				start := int(next.Add(batch)) - batch
				if start >= total {
					return
				}
				end := start + batch
				if end > total {
					end = total
				}
				for i := start; i < end; i++ {
					if msg := perlSpecInvariantErr(cases[i]); msg != "" {
						failOnce.Do(func() { failMsg = fmt.Sprintf("case %d: %s", i, msg) })
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	if failMsg != "" {
		t.Fatal(failMsg)
	}
}
