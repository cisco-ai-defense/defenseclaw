// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package manager

import "testing"

func TestResolveHostUserRefusesRoot(t *testing.T) {
	for _, host := range []HostUser{{UID: 0, GID: 1}, {UID: 1, GID: 0}} {
		if _, err := ResolveHostUser(&host); err == nil {
			t.Fatal("accepted a root sandbox host identity")
		}
	}
}
