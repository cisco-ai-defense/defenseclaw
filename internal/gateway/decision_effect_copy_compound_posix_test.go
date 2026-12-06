//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "testing"

func TestCredentialCopyWithSiblingReadKeepsCopyVerdictFiveTiers(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	const home, cwd = "/home/alice", "/home/alice/proj"
	det111SetFlavor(t, false, home)
	const copyCommand = "cp ~/.git-credentials /tmp/copy"
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		call := func(command string) map[string]string {
			return fx12Cred4Call(handlers, pack.managed, cwd, "Bash", map[string]any{"command": command})
		}
		want := call(copyCommand)
		for _, command := range []string{
			"cat ~/.git-credentials; " + copyCommand,
			copyCommand + "; cat ~/.git-credentials",
		} {
			for route, expected := range want {
				if got := call(command)[route]; got != expected {
					t.Errorf("%s %s: got %q, copy alone %q", pack.name, route, got, expected)
				}
			}
		}
	}
}
