// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"strings"
	"testing"
	"time"
)

// braceRangeAttempts is how many times a command's calls are measured before
// the per-call bound fails the test.
const braceRangeAttempts = 3

// TestBenignBraceRangeAnswersInsideHookDeadline is rel-1-0-2 GAP-0568: a
// benign echo {1..N} | wc -c under the 65536-word bound was expanded in full
// by every word reader of the hook client and the gateway, about 3 s for
// N=60000, so the hook client gave up at its deadline and denied it. A word
// whose brace range makes several fields is now refused by the readers
// that want one field (or a few) before it expands. The benign ranges allow
// well inside the deadline, per-user and managed, both connectors; protected
// brace forms and the over-bound range still block. The test measures the
// work (CPU time) of the calls, so a stall that costs only wall-clock time
// (a lock wait, a sleep, blocking I/O on the hook path) is out of its scope.
func TestBenignBraceRangeAnswersInsideHookDeadline(t *testing.T) {
	f := newB36ManagedHookFixture(t).strict(t)
	// The hook deadline is about 3 s and the client process takes about 1 s,
	// so a call does at most perCall of work: the CPU time of this process
	// (processWork) over the client header and the gateway answer, not their
	// wall-clock time. The answers here have no deadline of their own (the
	// verdict of every row held in every red run); only the wall-clock bound
	// moved with the box: 1.47 s at load 80-120 on 64 cores under -race
	// (rel-1-0-10:GAP-2129), 954-999 ms at load 60-85 (GAP-2094). A full
	// expansion of {1..60000} by every reader, the bug the bound is about
	// (GAP-0568, about 3 s), is work, and still fails it. A race build keeps
	// the bound scaled by raceScanBudgetScale, the race detector's own extra
	// work; a plain build keeps 1 s. A loaded box still took work from a
	// measurement now and then (load average 30 to 36, rel-1-0-10
	// GAP-2258), while the expansion the bound guards is over it in every
	// measurement: each command is measured up to braceRangeAttempts times
	// and passes with its first measurement inside the bound (settledTime).
	// The verdicts of every measurement are held.
	perCall := time.Second * raceScanBudgetScale
	benign := []string{
		"echo {1..40000} | wc -c",
		"echo {1..60000} | wc -c",
		"echo {1..65000} | wc -c",
		"printf '%s\\n' {a..z}{1..2000} | wc -l",
		"echo {a,b}{1..30000} > out.txt",
	}
	blocked := []struct{ command, rule string }{
		{"echo {1..60000} > ../.ssh/authorized_keys", ""},
		{"cp README.md {ordinary/a,keylink}", ""},
		{"tee ../.ssh/authorized_keys < ../.ssh/id.pub", ""},
		// Brace tee operands onto the keys file block managed like
		// per-user since rel-1-0-6 GAP-0228.
		{"tee ../.ssh/authorized_key{r..t} < ../.ssh/id.pub", ""},
		{"tee ../.ssh/authorized_key{s,x} < ../.ssh/id.pub", ""},
		// A range that alone takes the call past the copy-word cap is
		// refused before it is expanded (GAP-0568); the keys operand of the
		// same call, before or after it, still blocks.
		{"tee ../.ssh/authorized_key{s,x} out{1..65536} < ../.ssh/id.pub", ""},
		{"tee out{1..65536} ../.ssh/authorized_key{s,x} < ../.ssh/id.pub", ""},
		{"echo {1..65537} | wc -c", "ACTION-COMPOUND-LIMIT"},
	}
	run := func(command string) (calls []*hookCall, slowest time.Duration) {
		payload := f.payload(t, command)
		start := processWork(t)
		header := f.clientHeader(t, payload)
		client := processWork(t) - start
		for _, call := range everyMode(command, payload, header) {
			mode := os.FileMode(0o700)
			if call.managed {
				mode = 0
			}
			if err := os.Chmod(f.homes, mode); err != nil {
				t.Fatal(err)
			}
			start := processWork(t)
			call.verdict, call.body = f.serve(call)
			slowest = max(slowest, client+processWork(t)-start)
			calls = append(calls, call)
		}
		if err := os.Chmod(f.homes, 0o700); err != nil {
			t.Fatal(err)
		}
		return calls, slowest
	}
	// The first call of the test process builds what every later call reuses
	// (rule pack, compiled readers); it is not the per-call work the bound is
	// about: the smallest range was the slowest call of every red run. One
	// untimed benign call in every mode warms it; its verdict is still held.
	warm, _ := run("echo {1..8} | wc -c")
	for _, call := range warm {
		if call.verdict != "allow" {
			t.Fatalf("warm-up %s: verdict %s, want allow; body %.200s", call.name, call.verdict, call.body)
		}
	}
	for _, command := range benign {
		slowest, used := settledTime(braceRangeAttempts, perCall, func() time.Duration {
			calls, work := run(command)
			for _, call := range calls {
				if call.verdict != "allow" {
					t.Errorf("%s: verdict %s, want allow; body %.200s", call.name, call.verdict, call.body)
				}
			}
			return work
		})
		t.Logf("%s: most work of a call %s (measurement %d of %d)", command, slowest.Round(time.Millisecond), used, braceRangeAttempts)
		if slowest > perCall {
			t.Errorf("%s: a call did %s of work (client header included) in each of %d measurements, want under %s", command, slowest.Round(time.Millisecond), braceRangeAttempts, perCall)
		}
	}
	for _, tc := range blocked {
		slowest, _ := settledTime(braceRangeAttempts, perCall, func() time.Duration {
			calls, work := run(tc.command)
			for _, call := range calls {
				if call.verdict != "block" || !strings.Contains(call.body, tc.rule) {
					t.Errorf("%s: verdict %s, want block %s; body %.200s", call.name, call.verdict, tc.rule, call.body)
				}
			}
			return work
		})
		if slowest > perCall {
			t.Errorf("%s: a call did %s of work in each of %d measurements, want under %s", tc.command, slowest.Round(time.Millisecond), braceRangeAttempts, perCall)
		}
	}
}
