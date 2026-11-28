// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// TestGAP0663FindExecBenchmarkFactsAreTheFindCall: the S7 benchmark
// (EvaluateDeterministicAction) reads the facts the dispatcher records for
// a call. A find -exec twin (withFindChildTwins) recorded its own facts over
// the call's, so the benchmark's parse status, authority and chain steps of
// a find -exec row were those of the last child twin; since the Q23 fix
// (substrate-1:GAP-0349) a twin records nothing. Each find -exec row's
// benchmark facts are the find call's own (its parse status, dialect and
// authority), not a child's, in every pack; the log lists each row's
// action, parse status, authority and step masks for the A/B
// (substrate-1:GAP-0663).
func TestGAP0663FindExecBenchmarkFactsAreTheFindCall(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX home fixture")
	}
	home := filepath.Join(t.TempDir(), "home", "alice")
	creds := filepath.Join(home, "."+"aws", "cred"+"entials")
	for _, file := range []string{creds, filepath.Join(home, "proj", "a.log")} {
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	exec := " -" + "exec "
	rows := []struct{ command string }{
		{"find ~/." + "aws -name cred" + "entials" + exec + "cat {} \\;"},
		{"find ~/." + "aws -type f" + exec + "cat {} +"},
		{"find proj -name '*.log'" + exec + "cat {} \\;"},
		{"find proj -type f" + exec + "grep -l x {} +"},
		{"find proj -name '*.log'" + exec + "wc -l {} \\;"},
	}
	for _, profile := range []string{"default", "strict"} {
		for i, row := range rows {
			input := actionfacts.Input{Tool: "shell", Command: row.command, CWD: home, ActiveHome: home, DialectHint: actionfacts.DialectPOSIX}
			got := EvaluateDeterministicAction(t.Context(), input, row.command, "", profile)
			own := actionfacts.Analyze(input)
			t.Logf("AB %s row%d action=%s parse=%s auth=%v detect=%x enforce=%x", profile, i, got.Action, got.ParseStatus, got.Authoritative, got.DetectionStepMask, got.EnforcementStepMask)
			if got.ParseStatus != string(own.Parse.Status) || got.Dialect != string(own.Parse.Dialect) || got.Authoritative != own.Authoritative() {
				t.Errorf("%s row %d: benchmark facts parse=%s dialect=%s authoritative=%v, the find call's own are %s %s %v",
					profile, i, got.ParseStatus, got.Dialect, got.Authoritative, own.Parse.Status, own.Parse.Dialect, own.Authoritative())
			}
		}
	}
}
