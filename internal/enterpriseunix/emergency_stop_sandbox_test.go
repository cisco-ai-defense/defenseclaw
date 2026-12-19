// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The gateway-down fan-out of `emergency-stop engage --stop-sandboxes`
// stops, through each account's own daemon, the running sandboxes of every
// account the stop covers: an account it does not cover and one whose
// daemon reports nothing running are not asked, one whose daemon cannot
// say is stopped as if a sandbox ran, and a failed stop is reported (by
// uid only) without hiding the others.
func TestEmergencyStopSandboxesFansOutToCoveredAccounts(t *testing.T) {
	alice := SandboxAccount{Name: "ent-alice", UID: 5001, GID: 5001, Home: "/home/ent-alice"}
	bob := SandboxAccount{Name: "ent-bob", UID: 5002, GID: 5002, Home: "/home/ent-bob"}
	carol := SandboxAccount{Name: "ent-carol", UID: 5003, GID: 5003, Home: "/home/ent-carol"}
	dave := SandboxAccount{Name: "ent-dave", UID: 5004, GID: 5004, Home: "/home/ent-dave"}
	ops := &fakeSandboxOps{
		accounts: []SandboxAccount{dave, carol, bob, alice},
		status: map[int]SandboxStatus{
			alice.UID: {Active: true, Running: 2},
			bob.UID:   {Active: true, Running: 1},
			carol.UID: {Active: true},
		},
		statusErr: map[int]error{dave.UID: errors.New("daemon socket unreachable")},
		running: map[int][]string{
			alice.UID: {"dc-claude-1", "dc-codex-2"},
			bob.UID:   {"dc-claude-9"},
			dave.UID:  {"dc-claude-4"},
		},
		groups: map[string][]string{alice.Name: {"contractors"}, carol.Name: {"contractors"}, dave.Name: {"contractors"}},
	}
	env := &Env{SandboxUsers: ops}
	res := env.EmergencyStopSandboxes(context.Background(), EmergencyStopSandboxesOptions{
		NeedGroups: true,
		Covers: func(a EmergencyStopAccount, groups []string, known bool) bool {
			return !known || slices.Contains(groups, "contractors")
		},
	})
	if res.Failed != 0 || res.Err() != nil || res.Stopped != 3 {
		t.Fatalf("result = %+v (%v)", res, res.Err())
	}
	var uids []int
	for _, a := range res.Accounts {
		uids = append(uids, a.UID)
	}
	if !slices.Equal(uids, []int{alice.UID, carol.UID, dave.UID}) {
		t.Fatalf("covered accounts = %v (bob is not a contractor)", uids)
	}
	if !res.Accounts[1].Idle || len(res.Accounts[1].Stopped) != 0 {
		t.Fatalf("an idle daemon was asked to stop: %+v", res.Accounts[1])
	}
	if got := res.Accounts[2].Stopped; !slices.Equal(got, []string{"dc-claude-4"}) {
		t.Fatalf("a daemon that cannot say must be stopped as if a sandbox ran: %+v", res.Accounts[2])
	}
	ops.mu.Lock()
	events := slices.Clone(ops.events)
	ops.mu.Unlock()
	slices.Sort(events)
	if want := []string{"stop-sandboxes ent-alice", "stop-sandboxes ent-dave"}; !slices.Equal(events, want) {
		t.Fatalf("daemon stops = %v, want %v", events, want)
	}

	// Every account, and a failed stop is reported without hiding others.
	ops.stopSandboxesErr = errors.New("`defenseclaw-gateway sandbox-daemon stop-sandboxes` exited 1: busy")
	res = env.EmergencyStopSandboxes(context.Background(), EmergencyStopSandboxesOptions{})
	if res.Failed != 3 || res.Err() == nil || !strings.Contains(res.Err().Error(), "busy") {
		t.Fatalf("failures = %+v", res)
	}
	for _, a := range res.Accounts {
		if strings.Contains(a.Error, "ent-") {
			t.Fatalf("a result names an account: %+v", a)
		}
	}

	// A fan-out out of time reports the accounts it did not reach.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ops.stopSandboxesErr = nil
	res = env.EmergencyStopSandboxes(ctx, EmergencyStopSandboxesOptions{Parallel: 1})
	if res.Failed != len(ops.accounts) || res.Stopped != 0 {
		t.Fatalf("a canceled fan-out = %+v, want every account reported not reached", res)
	}
}
