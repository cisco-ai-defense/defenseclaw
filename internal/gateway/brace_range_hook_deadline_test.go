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
	perCall := time.Second // the hook deadline is about 3 s, the client process takes about 1 s
	if hookAnswerRaceBuild {
		// The race detector makes these calls about 3x more expensive: the
		// four expensive commands took 0.28 to 0.34 s of work in a plain build
		// and 0.89 to 1.15 s under -race (dc-build-1, load average 96), which
		// left the 1 s bound inside the measurements (rel-1-0-10 GAP-2258).
		// The expansion this test guards costs about 3 s of CPU in a plain
		// build and far more under -race, so a race build is held to the hook
		// deadline and a regression still fails in both builds.
		perCall = 3 * time.Second
	}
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
		clientWork := startWorkClock()
		header := f.clientHeader(t, payload)
		client := clientWork()
		for _, call := range everyMode(command, payload, header) {
			mode := os.FileMode(0o700)
			if call.managed {
				mode = 0
			}
			if err := os.Chmod(f.homes, mode); err != nil {
				t.Fatal(err)
			}
			serveWork := startWorkClock()
			call.verdict, call.body = f.serve(call)
			slowest = max(slowest, client+serveWork())
			calls = append(calls, call)
		}
		if err := os.Chmod(f.homes, 0o700); err != nil {
			t.Fatal(err)
		}
		return calls, slowest
	}
	// A call's wall time is the CPU the code needs plus whatever a loaded box
	// takes from the test, and the second part moved the calls of this test
	// past the bound now and then (load average 30 to 36, rel-1-0-10
	// GAP-2258). The test therefore times the work (startWorkClock: the CPU
	// time of the process, the wall clock on Windows). The brace expansion it
	// guards costs about 3 s of CPU in every run, so it is over perCall in
	// every measurement, while a stall of the box moves one: each command is
	// measured up to braceRangeAttempts times and passes with its first run
	// inside the bound (settledTime); the verdicts are read on every run.
	for _, command := range benign {
		var calls []*hookCall
		slowest, used := settledTime(braceRangeAttempts, perCall, func() time.Duration {
			var slowest time.Duration
			calls, slowest = run(command)
			return slowest
		})
		for _, call := range calls {
			if call.verdict != "allow" {
				t.Errorf("%s: verdict %s, want allow; body %.200s", call.name, call.verdict, call.body)
			}
		}
		t.Logf("%s: slowest call %s of work (measurement %d of %d)", command, slowest.Round(time.Millisecond), used, braceRangeAttempts)
		if slowest > perCall {
			t.Errorf("%s: slowest call took %s (client header included) in each of %d measurements, want under %s", command, slowest.Round(time.Millisecond), braceRangeAttempts, perCall)
		}
	}
	for _, tc := range blocked {
		var calls []*hookCall
		slowest, _ := settledTime(braceRangeAttempts, perCall, func() time.Duration {
			var slowest time.Duration
			calls, slowest = run(tc.command)
			return slowest
		})
		for _, call := range calls {
			if call.verdict != "block" || !strings.Contains(call.body, tc.rule) {
				t.Errorf("%s: verdict %s, want block %s; body %.200s", call.name, call.verdict, tc.rule, call.body)
			}
		}
		if slowest > perCall {
			t.Errorf("%s: slowest call took %s in each of %d measurements, want under %s", tc.command, slowest.Round(time.Millisecond), braceRangeAttempts, perCall)
		}
	}
}
