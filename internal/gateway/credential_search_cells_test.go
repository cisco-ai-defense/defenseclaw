//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// gap2473CellsFile holds the verdict of every cell of the table below: the
// released verdict (1.0.11) of each cell, or the one a ruled change gave it.
const gap2473CellsFile = "testdata/gap2473_credential_search_cells.txt"

// gap2473Cells is the verdict table of the content searches and plain reads
// of each credentials-file class: every search shape and read shape, of one
// own and one other home, in the Git Bash and POSIX flavors, in the five
// packs, on every route the shape has.
func gap2473Cells(t *testing.T) []string {
	t.Helper()
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	classes := []string{
		".git-" + "credentials", "." + "netrc", ".aws/" + "credentials", ".kube/" + "config",
		".docker/" + "config.json", "." + "pgpass", ".ssh/id_" + "ed25519",
	}
	searches := []string{
		"grep . P", "grep -h -- x P", "grep -r . P", "grep -c x P", "grep -l x P", "grep -q x P",
		"rg x P", "egrep x P", "fgrep x P",
	}
	reads := []string{
		"cat P", "sudo cat P", "base64 P", "cp P /tmp/copy", "find P -exec cat {} +", "echo P | xargs cat",
	}
	flavors := []struct {
		name             string
		windows          bool
		home, cwd, other string
	}{
		{"gitbash", true, `C:\Users\alice`, `C:\Users\alice\proj`, "/c/Users/bob/"},
		{"posix", false, "/home/alice", "/home/alice/proj", "/home/bob/"},
	}
	var cells []string
	for _, fl := range flavors {
		det111SetFlavor(t, fl.windows, fl.home)
		for _, p := range gap0437Packs {
			handlers, _ := det111Handlers(t, p)
			add := func(kind, class, owner, shape string, verdicts map[string]string) {
				for route, v := range verdicts {
					cells = append(cells, strings.Join([]string{fl.name, p.name, route, owner, class, kind, shape}, " | ")+" => "+strings.TrimSpace(v))
				}
			}
			for _, class := range classes {
				for owner, prefix := range map[string]string{"own": "~/", "other": fl.other} {
					for _, shape := range append(append([]string{}, searches...), reads...) {
						cmd := strings.ReplaceAll(shape, "P", prefix+class)
						add("bash", class, owner, shape, fx12Cred4Call(handlers, p.managed, fl.cwd, "Bash", map[string]any{"command": cmd}))
					}
					file := fl.home + "/" + class
					if owner == "other" {
						file = fl.other + class
					}
					add("tool", class, owner, "Grep", fx12Cred4Call(handlers, p.managed, fl.cwd, "Grep",
						map[string]any{"pattern": "x", "path": file, "output_mode": "content"}))
					add("tool", class, owner, "Read", fx12Cred4Call(handlers, p.managed, fl.cwd, "Read",
						map[string]any{"file_path": file}))
				}
			}
		}
	}
	sort.Strings(cells)
	return cells
}

// TestCredentialSearchCellsArePinned (credential search cells): the
// verdict of every content search and plain read of every credentials-file
// class is pinned to its released cell or a ruled one, so a change that moves
// any of them, a new shape reaching the plain-read tier included, fails here.
// DEFENSECLAW_UPDATE_CREDENTIAL_SEARCH_CELLS=1 rewrites the file; the diff to the released
// table is reviewed with the change.
func TestCredentialSearchCellsArePinned(t *testing.T) {
	if hookAnswerRaceBuild {
		// One goroutine walks a verdict table: the race detector checks
		// nothing here and makes its 2,380 calls 16x slower (72 s plain,
		// 1,143 s -race on a c7i.16xlarge), past any race shard's
		// deadline. The plain runs (coverage shards, Windows, macOS, the
		// plain gates) keep every cell pinned.
		t.Skip("verdict table: runs in the plain builds")
	}
	cells := gap2473Cells(t)
	if os.Getenv("DEFENSECLAW_UPDATE_CREDENTIAL_SEARCH_CELLS") == "1" {
		if err := os.MkdirAll(filepath.Dir(gap2473CellsFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(gap2473CellsFile, []byte(strings.Join(cells, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(gap2473CellsFile)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	got := map[string]bool{}
	for _, cell := range cells {
		got[cell] = true
	}
	pinned := map[string]bool{}
	for _, cell := range want {
		pinned[cell] = true
		if !got[cell] {
			t.Errorf("cell moved or gone: %s", cell)
		}
	}
	for _, cell := range cells {
		if !pinned[cell] {
			t.Errorf("cell not pinned: %s", cell)
		}
	}
	if len(cells) != len(want) {
		t.Errorf("%d cells, %d pinned", len(cells), len(want))
	}
}
