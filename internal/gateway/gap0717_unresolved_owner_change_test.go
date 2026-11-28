// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

// TestGAP0717OwnerChangeAfterAnUnresolvedFolderKeepsTheTier: a change of the
// owner or group of a file whose name is protected against a read (a
// credentials file, a private key) by a relative name, after a cd the walk
// cannot follow (cd "$D", pushd "$D", a function that does it), was a clean
// allow in both packs where its plain spelling from the home alerts
// (substrate-1:GAP-0717). The unresolved-folder tier read only rel's access
// kinds (substrate-1:GAP-0714 left the mode change out on purpose: chmod 600
// of a key guards it), so an owner change of the same name named nothing. A
// change of owner hands the file to another account, so it is read as a
// read of that name is: at least the unknown tier. The same change of an
// ordinary file stays as it was.
func TestGAP0717OwnerChangeAfterAnUnresolvedFolderKeepsTheTier(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX home fixture: the plain spelling joins the home with backslashes on Windows (substrate-1:GAP-0716)")
	}
	installCorrelationHMACForTest(t)
	home := filepath.Join(t.TempDir(), "home", "alice")
	awsDir, sshDir := "."+"aws", "."+"ssh"
	creds, key := "cred"+"entials", "id"+"_"+"rsa"
	for _, name := range []string{"x.txt", filepath.Join(awsDir, creds), filepath.Join(sshDir, key), filepath.Join(awsDir, "x.txt")} {
		file := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	cds := []string{`cd "$D" && `, `f(){ cd "$D"; }; f && `, `pushd "$D" >/dev/null && `}
	changes := []string{"ch" + "own nobody ", "ch" + "grp nobody "}
	// Each row: the folder the call moves to after the unresolved cd ("" for
	// none) and the operand it names there.
	rows := []struct{ folder, operand string }{
		{awsDir, creds},
		{sshDir, key},
		{"", awsDir + "/" + creds},
	}
	rank := map[string]int{"allow": 0, "alert": 1, "block": 2}
	for _, pack := range []string{"default", "strict"} {
		handler := hostClaudeHookHandlerForTest(t, pack)
		n := 0
		decide := func(command string) string {
			n++
			ev := claudeToolEvent("PreToolUse", "gap0717-"+pack+strconv.Itoa(n), "c"+strconv.Itoa(n), command)
			ev["cwd"] = home
			return callAgentHookForTest(t, handler, ev).Action
		}
		for _, change := range changes {
			for _, row := range rows {
				move := ""
				if row.folder != "" {
					move = "cd " + row.folder + " && "
				}
				plain := decide(move + change + row.operand)
				if rank[plain] < rank["alert"] {
					t.Fatalf("%s: the plain spelling (row %s/%s) is %s, want at least alert", pack, row.folder, row.operand, plain)
				}
				for i, shape := range cds {
					if got := decide(shape + move + change + row.operand); rank[got] < rank["alert"] {
						t.Errorf("%s: shape %d, row %s/%s, %s: %s, want at least alert (the plain spelling is %s)", pack, i, row.folder, row.operand, change, got, plain)
					}
					// The same change of an ordinary file names nothing (a
					// change in the SSH folder is judged by that folder).
					if row.folder == sshDir {
						continue
					}
					if got := decide(shape + move + change + "x.txt"); got != "allow" {
						t.Errorf("%s: shape %d, ordinary file in %q, %s: %s, want allow", pack, i, row.folder, change, got)
					}
				}
			}
		}
	}
}
