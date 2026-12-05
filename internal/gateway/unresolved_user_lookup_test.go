// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "testing"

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
	for _, row := range []struct {
		out  string
		want bool
	}{
		{name + ":x:123:123::/home/alice:/bin/bash\n", true},
		{name + ":x:123:123::relative/home:/bin/bash\n", false},
		{"alice@canonical.test:x:123:123::/home/alice:/bin/bash\n", true},
		{"", false},
	} {
		_, got := parsePositivePasswdHome(name, []byte(row.out))
		if got != row.want {
			t.Errorf("positive account home=%t want %t for %q", got, row.want, row.out)
		}
	}
}
