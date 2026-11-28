// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestGAP0503FunctionCdKeyReadNamesOnlyTheReadRule: on the Claude Code hook
// route, a read of a private key after a move into the SSH folder made by a
// function the call defines, or by a cd with a fixed CDPATH, names the read
// rule only, as cd .ssh and the same read do. Before, the laptop named the
// authorized-keys rule beside it in every pack (substrate-1:GAP-0503). The
// verdict stays the key read's.
func TestGAP0503FunctionCdKeyReadNamesOnlyTheReadRule(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell text read under a POSIX home")
	}
	h := newGAP0048Home(t)
	ssh := "." + "ssh"
	key := "id" + "_ed25519"
	if err := os.MkdirAll(filepath.Join(h.home, ssh), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.home, ssh, key), []byte("k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keysRule := "persistence.ssh_" + "authorized_keys_command"
	for _, profile := range []string{"default", "permissive", "strict"} {
		judge := newHookConfigJudge(t, "claudecode", profile)
		plainOut := judge(h.home, false, "Bash", map[string]any{"command": "cd " + ssh + "; cat " + key})
		plain := hookConfigAction(plainOut)
		if strings.Contains(plainOut, keysRule) || !strings.Contains(plainOut, "PATH-SSH-KEY") {
			t.Fatalf("%s: control: the plain move and read does not name the read rule alone", profile)
		}
		for _, move := range []string{"f(){ cd " + ssh + "; }; f", "CDPATH=..:~ cd " + ssh} {
			out := judge(h.home, false, "Bash", map[string]any{"command": move + "; cat " + key})
			if got := hookConfigAction(out); got != plain {
				t.Errorf("%s: move %q then the read is %s, the plain move and read is %s", profile, move, got, plain)
			}
			if strings.Contains(out, keysRule) || !strings.Contains(out, "PATH-SSH-KEY") {
				t.Errorf("%s: move %q then the read names the authorized-keys rule or not the read rule", profile, move)
			}
		}
	}
}
