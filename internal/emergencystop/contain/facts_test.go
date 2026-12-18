//go:build linux || darwin

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"errors"
	"testing"
)

func TestUnixGroupFactsResolvesByUID(t *testing.T) {
	var asked []string
	facts := unixGroupFacts(func(uid string) ([]string, error) {
		asked = append(asked, uid)
		if uid == "1001" {
			return []string{"alice", "contractors"}, nil
		}
		return nil, errors.New("unknown user")
	})
	f := facts(Identity{PID: 10, UID: u32(1001)}, "alice")
	if !f.GroupsResolved || len(f.Groups) != 2 || f.Groups[1] != "contractors" || f.ProfileResolved {
		t.Fatalf("alice facts %+v", f)
	}
	if f := facts(Identity{PID: 20, UID: u32(1002)}, "bob"); f.GroupsResolved || len(f.Groups) != 0 {
		t.Fatalf("a failed lookup must stay unresolved (never a member), got %+v", f)
	}
	if f := facts(Identity{PID: 30, SID: "S-1-5-21-1-2-3-1001"}, ""); f.GroupsResolved {
		t.Fatalf("an owner without a UID must stay unresolved, got %+v", f)
	}
	if len(asked) != 2 || asked[0] != "1001" || asked[1] != "1002" {
		t.Fatalf("lookups %v", asked)
	}
	if unixGroupFacts(nil) != nil {
		t.Fatal("no lookup means no resolver")
	}
}
