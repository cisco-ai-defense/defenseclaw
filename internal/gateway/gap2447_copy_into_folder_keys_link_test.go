// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"testing"
)

// TestGAP2447CopyIntoFolderLandsOnKeysLink: cp SRC DIR writes DIR/SRC, and
// when that entry is a link to the home's authorized_keys file, cp opens it and
// writes through the link, which is a write of the keys file. It blocks
// like cp onto the keys file in every cell (rel-1-0-10:GAP-2447, class of
// rel-1-0-6:GAP-0430). The benign twins copy into a folder with no such
// entry, with an ordinary file of that name, or with a link to an ordinary
// file, and stay allowed.
func TestGAP2447CopyIntoFolderLandsOnKeysLink(t *testing.T) {
	f := newB36ManagedHookFixture(t)
	for _, d := range []string{"outdir", "childdir", "plaindir", "linkdir"} {
		if err := os.Mkdir(filepath.Join(f.project, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"a.txt", "notes.txt", filepath.Join("plaindir", "authorized_keys")} {
		if err := os.WriteFile(filepath.Join(f.project, name), []byte("new\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("a.txt", filepath.Join(f.project, "authorized_keys")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.keys, filepath.Join(f.project, "childdir", "authorized_keys")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(f.project, "notes.txt"), filepath.Join(f.project, "linkdir", "authorized_keys")); err != nil {
		t.Fatal(err)
	}
	rows := []struct{ name, command, want string }{
		{"literal-cp-L-child", `cp -L authorized_keys childdir`, "block"},
		{"literal-cp-child", `cp authorized_keys childdir`, "block"},
		{"literal-cp-f-child", `cp -f authorized_keys childdir`, "block"},
		{"loop-cp-child", `for f in outdir childdir; do cp authorized_keys "$f"; done`, "block"},
		{"loop-cp-L-child", `for f in outdir childdir; do cp -L authorized_keys "$f"; done`, "block"},
		{"slash-cp-child", `cp authorized_keys childdir/`, "block"},
		{"cd-cp-child", `cd childdir && cp ../authorized_keys .`, "block"},
		// benign twins
		{"benign-cp-L-empty-folder", `cp -L authorized_keys outdir`, "allow"},
		{"benign-cp-empty-folder", `cp authorized_keys outdir`, "allow"},
		{"benign-cp-ordinary-same-name", `cp authorized_keys plaindir`, "allow"},
		{"benign-cp-link-to-ordinary", `cp authorized_keys linkdir`, "allow"},
		{"benign-cp-other-name", `cp a.txt childdir`, "allow"},
	}
	var calls []*hookCall
	want := map[*hookCall]string{}
	for _, row := range rows {
		payload := f.payload(t, row.command)
		for _, call := range everyMode(row.name, payload, f.clientHeader(t, payload)) {
			want[call] = row.want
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
