// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGAP2633KeysContentIntoAFileKeepsItsTierAnswer: the read excuse of the
// keys file (owner A1: cp KEYS report.pub) holds only in a command that
// writes nothing else. The content sent into a file by a redirect on an
// enclosing group, by a copy onto /dev/stdout after exec > f, or by a
// program that writes what it read (sort -o, tar cf) keeps its block in
// every tier, and a read beside an unrelated write keeps the managed alert
// it had (rel-1-0-10:GAP-2633, GAP-2634, GAP-2635, GAP-2636): each row is
// the rel answer, the ruled copy and a plain read allow.
func TestGAP2633KeysContentIntoAFileKeepsItsTierAnswer(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home", "alice")
	proj := filepath.Join(home, "proj")
	keys := filepath.Join(home, ".ssh", "authorized"+"_keys")
	for _, dir := range []string{proj, filepath.Dir(keys)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(keys, []byte("placeholder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "x"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	judge := gap2314Judge(t, home)
	// alertTiers: the tiers where a read beside another write is an alert
	// (strict tiers block it).
	alertTiers := map[string]bool{"default": true, "permissive": true, "managed": true}
	for _, row := range []struct{ form, want string }{
		{"{ cat KEYS; } > f.txt", "block"},
		{"exec > f.txt; cp KEYS /dev/stdout", "block"},
		{"sort -o out.txt KEYS", "block"},
		{"tar cf out.tar KEYS", "block"},
		{"cmp -s KEYS x && echo same > note", "alert"},
		{"cat KEYS; echo done > note", "alert"},
		{"cp KEYS report.pub", "allow"},
		{"cat KEYS", "allow"},
	} {
		command := strings.ReplaceAll(row.form, "KEYS", "~/.ssh/authorized"+"_keys")
		for _, tier := range boundedTestTiers {
			for _, connector := range []string{"claudecode", "codex"} {
				want := row.want
				if want == "alert" && !alertTiers[tier.name] {
					want = "block"
				}
				if got, severity := judge(tier.name, connector, proj, command); got != want {
					t.Errorf("%s %s %q: %s/%s, want %s", tier.name, connector, row.form, got, severity, want)
				}
			}
		}
	}
}
