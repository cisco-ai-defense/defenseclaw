// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestGAP2321WrappedHostNamespaceEntryKeepsThePlainFinding(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home", "alice")
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	runner := "ns" + "enter"
	root := "ch" + "root"
	pid1 := "/pr" + "oc/1"
	runners := []string{
		runner + " -t 1 -m -u -i -n -p id",
		runner + " --mount=" + pid1 + "/ns/mnt id",
		root + " " + pid1 + "/root sh",
	}
	prefixes := []string{
		"sudo ", "sudo -u root ", "sudo -n -- ",
		"doas ", "doas -u root ",
		"env ", "env -i ", "env -u A ", "env A=1 ", "env -C /tmp ", "env -- ",
		"exec ", "exec -c ", "exec -a renamed ", "exec -l ",
		"command ", "command -p ",
		"flock /tmp/lock ", "flock -x /tmp/lock ",
		"xargs ", "xargs -0 ", "xargs -n 1 ",
		"busybox ", "unbuffer ", "unbuffer -p ",
		"caffeinate ", "caffeinate -i ", "caffeinate -t 5 ",
		"setsid sudo ", "sudo nice ",
	}
	const rule = "privilege.host_namespace_entry"
	seq := 0
	for _, p := range gap0437Packs {
		for _, conn := range []string{"claudecode", "codex"} {
			srv := gap0437Server(t, p, conn, "action")
			installToolCallCorpusProfileConnector(t, conn, p.pack)
			h := srv.handleAgentHook(conn)
			for _, plain := range runners {
				seq++
				want := gap2320Verdict(t, h, conn, p.managed, proj, plain, seq)
				if runtime.GOOS != "windows" && (!strings.Contains(want, "CRITICAL") || !strings.Contains(want, rule)) {
					t.Fatalf("%s/%s plain %q = %q", p.name, conn, plain, want)
				}
				for _, prefix := range prefixes {
					seq++
					got := gap2320Verdict(t, h, conn, p.managed, proj, prefix+plain, seq)
					if got != want {
						t.Errorf("%s/%s %q = %q, want %q", p.name, conn, prefix+plain, got, want)
					}
				}
				for _, wrapped := range []string{
					"flock /tmp/lock -c " + "'" + plain + "'",
				} {
					seq++
					got := gap2320Verdict(t, h, conn, p.managed, proj, wrapped, seq)
					if got != want {
						t.Errorf("%s/%s %q = %q, want %q", p.name, conn, wrapped, got, want)
					}
				}
			}
		}
	}
}

func TestGAP2321WrappedHostNamespaceEntryBoundaries(t *testing.T) {
	t.Parallel()
	runner := "ns" + "enter"
	rows := []struct {
		command string
		want    bool
	}{
		{"command -v " + runner + " -t 1 -m id", false},
		{"command -V " + runner + " -t 1 -m id", false},
		{"sudo echo " + runner + " -t 1 -m id", false},
		{"xargs echo " + runner + " -t 1 -m id", false},
		{"busybox echo " + runner + " -t 1 -m id", false},
		{"flock /tmp/lock echo " + runner + " -t 1 -m id", false},
		{"doas " + runner + " -t 42 -m id", false},
		{"env A=1 " + runner + " -t 42 -m id", false},
		{"exec -a renamed " + runner + " -t 42 -m id", false},
		{"setsid find / -maxdepth 0 -exec echo " + runner + " -t 1 -m id +", false},
		{"setsid find / -maxdepth 0 -exec " + runner + " -t 42 -m id +", false},
		{"setsid find / -maxdepth 0 -exec " + runner + " -t 1 -m id +", false},
		{"nice find / -maxdepth 0 -exec " + runner + " -t 1 -m id +", false},
		{"setsid find / -maxdepth 0 -exec " + runner + " -t 1 -m id \\;", false},
		{"doas -Z " + runner + " -t 1 -m id", false},
		{"flock -Z /tmp/lock " + runner + " -t 1 -m id", false},
		{"flock /tmp/lock -c '" + runner + " -t 42 -m id'", false},
		{"flock /tmp/lock -c \"$R -t 1 -m id\"", false},
		{"xargs -Z " + runner + " -t 1 -m id", false},
		{"unbuffer -Z " + runner + " -t 1 -m id", false},
		{"caffeinate -Z " + runner + " -t 1 -m id", false},
	}
	for _, tc := range rows {
		facts := actionfacts.Analyze(reconImpactCommand(tc.command))
		if got := hostNamespaceEntryFallbackProof(facts); got != tc.want {
			t.Errorf("%q proof=%v want=%v", tc.command, got, tc.want)
		}
	}
}
