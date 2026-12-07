//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2517: on a Windows host Git Bash spells the profile folder
// C:\Users\<acct> as its drive mount /c/Users/<acct>. A credentials file in
// another account home is judged the same in both spellings (and as POSIX
// judges /home/<acct>), and so is a file of the active home and a project
// file that only has a credentials name. The search of another account git
// token keeps the cell 1.0.11 gave egrep and fgrep (R-NOLOSS). One test per
// tier of gap0437Packs.
func TestGAP2517MSYSDriveMountHomeIsTheDriveHomeDefault(t *testing.T) {
	gap2517MSYSDriveMountHomeIsTheDriveHome(t, "default")
}

func TestGAP2517MSYSDriveMountHomeIsTheDriveHomeStrict(t *testing.T) {
	gap2517MSYSDriveMountHomeIsTheDriveHome(t, "strict")
}

func TestGAP2517MSYSDriveMountHomeIsTheDriveHomePermissive(t *testing.T) {
	gap2517MSYSDriveMountHomeIsTheDriveHome(t, "permissive")
}

func TestGAP2517MSYSDriveMountHomeIsTheDriveHomeManaged(t *testing.T) {
	gap2517MSYSDriveMountHomeIsTheDriveHome(t, "managed")
}

func TestGAP2517MSYSDriveMountHomeIsTheDriveHomeManagedStrict(t *testing.T) {
	gap2517MSYSDriveMountHomeIsTheDriveHome(t, "managed-strict")
}

func gap2517MSYSDriveMountHomeIsTheDriveHome(t *testing.T, tier string) {
	p := verdictTablePack(t, tier)
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	classes := []string{
		".git-" + "credentials", "." + "netrc", ".aws/" + "credentials", ".kube/" + "config",
		".docker/" + "config.json", "." + "pgpass", ".ssh/id_" + "ed25519", "proj/.git-" + "credentials",
	}
	shapes := []string{
		"grep . P", "grep -r . P", "rg x P", "egrep x P", "fgrep x P", "cat P", "base64 P", "cp P /tmp/copy",
	}
	twins := []struct{ msys, drive string }{
		{"/c/Users/bob/", "C:/Users/bob/"},
		{"/c/Users/alice/", "~/"},
		{"/C/Users/bob/", "C:/Users/bob/"},
	}
	det111SetFlavor(t, true, `C:\Users\alice`)
	const cwd = `C:\Users\alice\proj`
	// Every call the checks below make; the egrep and fgrep cells are in it.
	var reqs []verdictTableReq
	for _, class := range classes {
		for _, shape := range shapes {
			for _, twin := range twins {
				reqs = append(reqs, verdictTableBash(strings.ReplaceAll(shape, "P", twin.msys+class)),
					verdictTableBash(strings.ReplaceAll(shape, "P", twin.drive+class)))
			}
		}
	}
	handlers := verdictTableHandlers(t, p)
	answer := verdictTableAnswers(t, reqs, func(tool string, args map[string]any) map[string]string {
		return fx12Cred4Call(handlers, p.managed, cwd, tool, args)
	})
	run := func(cmd string) map[string]string { return answer("Bash", map[string]any{"command": cmd}) }
	for _, class := range classes {
		for _, shape := range shapes {
			for _, twin := range twins {
				msysCmd := strings.ReplaceAll(shape, "P", twin.msys+class)
				want := run(strings.ReplaceAll(shape, "P", twin.drive+class))
				for route, got := range run(msysCmd) {
					if got != want[route] {
						t.Errorf("%s %s %q: %q, want %q (the %s spelling)", p.name, route, msysCmd, got, want[route], twin.drive)
					}
				}
			}
		}
	}
	// The cells 1.0.11 gave a search of another account git token.
	want := map[string]string{"default": "alert CRITICAL", "strict": "block CRITICAL", "permissive": "alert CRITICAL",
		"managed": "block CRITICAL", "managed-strict": "block CRITICAL"}[p.name]
	for _, program := range []string{"egrep", "fgrep"} {
		for _, file := range []string{".git-" + "credentials", "." + "netrc"} {
			cmd := program + " x /c/Users/bob/" + file
			if got := run(cmd)["hook-cc"]; !strings.HasPrefix(got, want+" ") || !strings.Contains(got, "PATH-GIT-CREDS") {
				t.Errorf("%s hook-cc %q: %q, want %s PATH-GIT-CREDS", p.name, cmd, got, want)
			}
		}
	}
}

// The home-root helper reads a drive mount as its drive path; a folder that
// is not one letter, or a path below the profile folder, is no home root.
func TestGAP2517RecognizedHomeRootReadsDriveMounts(t *testing.T) {
	for value, want := range map[string]bool{
		"/c/users/bob": true, "/d/users/bob": true, "c:/users/bob": true, "/home/bob": true,
		"/c/users/bob/proj": false, "/c/users": false, "/cc/users/bob": false, "/1/users/bob": false,
		"/c/work/users/bob": false,
	} {
		if got := isRecognizedHomeRoot(value); got != want {
			t.Errorf("isRecognizedHomeRoot(%q) = %t, want %t", value, got, want)
		}
	}
}
