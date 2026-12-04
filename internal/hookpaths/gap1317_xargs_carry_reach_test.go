// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hookpaths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// gap1317CarryHome builds a home with a keys file and a project below it.
// With linked, the project also holds a hard link of the keys file (at its
// top and in out/) and a link to the key folder. Every name is built from
// parts at run time.
func gap1317CarryHome(t *testing.T, linked bool) (home, project string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home = filepath.Join(root, "h")
	keyFolder := filepath.Join(home, "."+"ssh")
	keys := filepath.Join(keyFolder, "authorized"+"_keys")
	project = filepath.Join(home, "p")
	for _, folder := range []string{keyFolder, filepath.Join(project, "out")} {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for path, body := range map[string]string{
		keys:                                "# decoy\n",
		filepath.Join(project, "plain"):     "x\n",
		filepath.Join(project, "out", "a"):  "x\n",
		filepath.Join(project, "list"):      "key" + "a\n",
		filepath.Join(project, "plainlist"): "plain\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if linked {
		for _, link := range []string{filepath.Join(project, "key"+"a"), filepath.Join(project, "out", "key"+"b")} {
			if err := os.Link(keys, link); err != nil {
				t.Skipf("hard links are unavailable: %v", err)
			}
		}
		if err := os.Symlink(keyFolder, filepath.Join(project, "ln"+"k")); err != nil {
			t.Fatal(err)
		}
	}
	return home, project
}

// TestGAP1317XargsCarryOnlyWhereAWordMayReachAProtectedFile pins the cost
// side of rel-1-0-10:GAP-1317: the hook client carries the per-user
// decision of a fixed-text xargs call to a managed gateway only when a word
// of the call may reach a protected file (a multiply linked file, a link on
// the way, a dot, absolute or home name, a change of folder). Plain names of
// plain files keep the fast path (the s-xargs-cp and s-xargs-rm timing
// shapes). For every row, in a project with and without the links, a call
// that does not carry has an empty per-user decision: the narrowing drops
// no decision the carry protects.
func TestGAP1317XargsCarryOnlyWhereAWordMayReachAProtectedFile(t *testing.T) {
	keyA, keyB, link := "key"+"a", "key"+"b", "ln"+"k"
	keys := "authorized" + "_keys"
	pipe := func(words ...string) string { return strings.Join(words, " ") }
	type row struct {
		id, command string
		// carry is the wanted carry in the linked project: "yes", "no" or
		// "" (only the decision check).
		carry string
	}
	rows := func(home string) []row {
		return []row{
			{"plain-cp", pipe("echo plain", "|", "xargs cp out/a"), "no"},
			{"plain-rm", pipe("ls out", "|", "xargs rm -f"), "no"},
			{"plain-list", pipe("xargs cp out/a", "<", "plainlist"), "no"},
			{"hard-link", pipe("echo", keyA, "|", "xargs cp out/a"), "yes"},
			{"hard-link-below", pipe("echo", "out/"+keyB, "|", "xargs cp out/a"), "yes"},
			{"hard-link-by-folder", pipe("echo", keyB, "|", "xargs env -C out cp a"), "yes"},
			{"hard-link-attached", pipe("echo plain", "|", "xargs cp -t"+keyA), "yes"},
			{"hard-link-option-value", pipe("echo plain", "|", "xargs cp --target-directory="+keyA), "yes"},
			{"hard-link-heredoc", "xargs cp out/a <<END\n" + keyA + "\nEND", "yes"},
			{"hard-link-sh-body", pipe("echo plain", "|", "xargs sh -c 'cp out/a "+keyA+"'"), "yes"},
			{"folder-link", pipe("echo", link+"/"+keys, "|", "xargs cp out/a"), "yes"},
			{"change-folder", pipe("cd out", "&&", "echo", keyB, "|", "xargs cp a"), "yes"},
			{"dot-dot", pipe("echo", "../."+"ssh/"+keys, "|", "xargs cp out/a"), "yes"},
			{"absolute", pipe("echo", filepath.Join(home, "."+"ssh", keys), "|", "xargs cp out/a"), "yes"},
			{"home", pipe("echo", "~/."+"ssh/"+keys, "|", "xargs cp out/a"), "yes"},
			{"listing", pipe("ls", "|", "xargs cp out/a"), ""},
			{"listing-below", pipe("ls out", "|", "xargs cp out/a"), ""},
			{"find", pipe("find . -type f", "|", "xargs cp out/a"), ""},
			{"list-file", pipe("xargs cp out/a", "<", "list"), ""},
			{"sh-child", pipe("echo plain", "|", "xargs sh -c 'cat plain'"), ""},
		}
	}
	for _, linked := range []bool{false, true} {
		home, project := gap1317CarryHome(t, linked)
		if !xargsCarryPlainFolder(project, home) {
			t.Fatalf("linked=%v: the project is not a plain folder", linked)
		}
		for _, r := range rows(home) {
			carry := clientCarriesDecision(r.command, project, home)
			if linked && r.carry == "yes" && !carry {
				t.Errorf("linked %s: no carry, want the per-user decision carried", r.id)
			}
			if r.carry == "no" && carry {
				t.Errorf("linked=%v %s: carry, want the fast path", linked, r.id)
			}
			if decision := ActionCommandDecision(r.command, project, home); !carry && decision != "" {
				t.Errorf("linked=%v %s: no carry, but the per-user decision is %q", linked, r.id, decision)
			}
		}
	}
}

// TestGAP1317XargsCarryFolderIsPlain: a working folder that is the home, a
// dot folder of it, a link, or outside the home is not plain; the call
// carries as before.
func TestGAP1317XargsCarryFolderIsPlain(t *testing.T) {
	home, project := gap1317CarryHome(t, true)
	if !xargsCarryPlainFolder(project, home) {
		t.Fatal("the project is a plain folder")
	}
	for id, folder := range map[string]string{
		"home":      home,
		"keys":      filepath.Join(home, "."+"ssh"),
		"link":      filepath.Join(project, "ln"+"k"),
		"outside":   filepath.Dir(home),
		"relative":  "p",
		"unclean":   project + "/out/..",
		"dot-below": filepath.Join(project, ".x"),
	} {
		if xargsCarryPlainFolder(folder, home) {
			t.Errorf("%s: plain, want the carry kept", id)
		}
	}
}
