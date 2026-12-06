// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"runtime"
	"testing"
)

func positivePasswdTestHome() string {
	if runtime.GOOS == "windows" {
		// A UNC path is absolute on Windows and keeps the passwd fields intact.
		return `\\server\share\alice`
	}
	return "/home/alice"
}

func TestAccountLookupClassificationKeepsDirectoryAndUnavailableUnknown(t *testing.T) {
	const name = "alice@example.test"
	positive := "alice@canonical.test:x:123:123::" + positivePasswdTestHome() + ":/bin/bash\n"
	for _, row := range []struct {
		name, sources, output string
		status                int
		want                  accountPlacement
	}{
		{"local completed miss", "passwd: files systemd\n", "", 2, accountLocalMiss},
		{"directory miss is uncertain", "passwd: files sss\n", "", 2, accountUnknown},
		{"NIS miss is uncertain", "passwd: files nis\n", "", 2, accountUnknown},
		{"compat miss is uncertain", "passwd: files compat\n", "", 2, accountUnknown},
		{"unreadable source is uncertain", "", "", 2, accountUnknown},
		{"timeout or resolver error is uncertain", "passwd: files systemd\n", "", -1, accountUnknown},
		{"found directory alias", "passwd: files sss\n", positive, 0, accountFound},
		{"malformed positive is uncertain", "passwd: files sss\n", "bad", 0, accountUnknown},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := classifyAccountLookup(name, []byte(row.sources), []byte(row.output), row.status)
			if got.placement != row.want {
				t.Fatalf("placement=%d want %d", got.placement, row.want)
			}
		})
	}
}

func TestAccountTildeNameRejectsDirectoryStackAndOptions(t *testing.T) {
	for _, name := range []string{"", "9", "-option", "a/b", "a:b", "a b"} {
		if accountTildeName(name) {
			t.Errorf("accepted %q", name)
		}
	}
	for _, name := range []string{"alice", "alice.domain", "alice_2", "alice@example.test"} {
		if !accountTildeName(name) {
			t.Errorf("rejected %q", name)
		}
	}
}

func TestPositivePasswdHomeIncludesDirectoryAccount(t *testing.T) {
	const name = "alice@example.test"
	home := positivePasswdTestHome()
	for _, row := range []struct {
		out  string
		want bool
	}{
		{name + ":x:123:123::" + home + ":/bin/bash\n", true},
		{name + ":x:123:123::relative/home:/bin/bash\n", false},
		{"alice@canonical.test:x:123:123::" + home + ":/bin/bash\n", true},
		{"", false},
	} {
		_, got := parsePositivePasswdHome(name, []byte(row.out))
		if got != row.want {
			t.Errorf("positive account home=%t want %t for %q", got, row.want, row.out)
		}
	}
}
