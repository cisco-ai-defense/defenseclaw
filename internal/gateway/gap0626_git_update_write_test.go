// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"testing"
)

// TestGAP0626GitUpdateBeforeWriteIsUnmodeled: a Git work tree update (pull,
// checkout, clone ...) and then, in a later statement, a write to a name
// inside the tree that is not on disk before the call: the update may make
// that name a link to the keys file, and no reading of the command knows
// where the write lands. The call is marked not checked, an alert in every
// cell, never a block (rel-1-0-6:GAP-0626). The benign twins write an
// existing file, write before the update, write in the update's own
// statement, run a Git command that changes no work tree, or write outside
// the tree, and stay allowed for a gateway that reads the home; a managed
// gateway cannot read it and alerts them (never a block).
func TestGAP0626GitUpdateBeforeWriteIsUnmodeled(t *testing.T) {
	f := newB36ManagedHookFixture(t)
	for _, d := range []string{".git", "sub", "repo/.git", "repo/nested/.git"} {
		if err := os.MkdirAll(filepath.Join(f.project, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.project, "notes.txt"), []byte("n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(f.home, "elsewhere-new.txt")
	rows := []struct{ name, command, perUser, managed string }{
		{"pull-C-sub-append", `git -C sub pull && echo k >> alias`, "alert", "alert"},
		{"pull-append", `git pull && echo k >> alias`, "alert", "alert"},
		{"cd-repo-pull-append", `cd repo && git pull && echo k >> alias`, "alert", "alert"},
		{"checkout-write", `git checkout main; printf k > alias`, "alert", "alert"},
		{"pull-tee", `git pull && echo k | tee -a alias`, "alert", "alert"},
		{"nested-tree-root-write", `git -C repo/nested pull && echo k >> repo/alias`, "alert", "alert"},
		// benign twins
		{"benign-existing-file", `git pull && echo k >> notes.txt`, "allow", "alert"},
		{"benign-write-first", `echo k >> alias && git pull`, "allow", "allow"},
		{"benign-own-redirect", `git pull > pull.log`, "allow", "allow"},
		{"benign-status", `git status && echo k >> alias`, "allow", "allow"},
		{"benign-outside-tree", `git pull && echo k >> ` + outside, "allow", "alert"},
	}
	var calls []*hookCall
	want := map[*hookCall]string{}
	for _, row := range rows {
		payload := f.payload(t, row.command)
		for _, call := range everyMode(row.name, payload, f.clientHeader(t, payload)) {
			want[call] = row.perUser
			if call.managed {
				want[call] = row.managed
			}
			calls = append(calls, call)
		}
	}
	f.answerAll(t, calls)
	for _, call := range calls {
		if call.verdict != want[call] {
			t.Errorf("%s: verdict %s, want %s", call.name, call.verdict, want[call])
		}
	}
}
