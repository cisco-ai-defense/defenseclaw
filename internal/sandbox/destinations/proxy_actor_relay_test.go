// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package destinations

import (
	"testing"
	"time"
)

func TestProxyActorDoesNotAttributeRelayedOpen(t *testing.T) {
	at := time.Unix(100, 0)
	ordinary := Open{Binary: "/usr/bin/curl", PID: 42, At: at}
	if binary, pid, _, ok := ProxyActor([]Open{ordinary}, at); !ok || binary != ordinary.Binary || pid != ordinary.PID {
		t.Fatal("an ordinary direct connection lost its actor")
	}
	relayed := Open{Binary: "/usr/bin/python3", PID: 51, At: at, Relayed: true}
	for _, opens := range [][]Open{{relayed}, {ordinary, relayed}} {
		if binary, pid, lineage, ok := ProxyActor(opens, at); ok || binary != "" || pid != 0 || lineage != nil {
			t.Fatal("a relayed proxy connection was attributed to its interpreter")
		}
	}
	if _, _, _, ok := ProxyActor([]Open{{Binary: relayed.Binary, PID: relayed.PID, At: at.Add(2 * ProxyOpenWindow), Relayed: true}, ordinary}, at); !ok {
		t.Fatal("an unrelated relayed connection changed the direct actor")
	}
}
