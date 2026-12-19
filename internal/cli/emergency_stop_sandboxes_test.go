// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/enterpriseunix"
)

func emergencyStopSandboxesSnapshot(t *testing.T, scope emergencystop.Scope, mode emergencystop.Mode) *emergencystop.Snapshot {
	t.Helper()
	state := emergencystop.NewEmptyState()
	state.Epoch = 3
	state.ActiveDirectives = []emergencystop.ActiveDirective{{
		Directive: emergencystop.Directive{
			Schema: emergencystop.DirectiveSchema, ID: "es-test-1", Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
			Action: emergencystop.ActionEngage, Mode: mode, Scope: scope, Surfaces: []string{emergencystop.SurfaceAll},
			Reason: "INC-7: pause agents",
		},
		IngestedAt: "2026-12-18T00:00:00Z",
	}}
	snap := emergencystop.CompileSnapshot(state)
	if snap == nil {
		t.Fatal("no snapshot compiled")
	}
	return snap
}

// stubManagedSandboxFanOut replaces the managed fan-out with fn for the test.
func stubManagedSandboxFanOut(t *testing.T, fn func(context.Context, enterpriseunix.EmergencyStopSandboxesOptions) (enterpriseunix.EmergencyStopSandboxesResult, error)) *int {
	t.Helper()
	calls := 0
	prev := emergencyStopManagedSandboxesFn
	emergencyStopManagedSandboxesFn = func(ctx context.Context, opts enterpriseunix.EmergencyStopSandboxesOptions) (enterpriseunix.EmergencyStopSandboxesResult, error) {
		calls++
		return fn(ctx, opts)
	}
	t.Cleanup(func() { emergencyStopManagedSandboxesFn = prev })
	return &calls
}

// `engage --stop-sandboxes` on a standalone managed host stops, through
// each account's daemon, the sandboxes of every account an active directive
// covers, even with the gateway down: by uid, by group (unknown groups fail
// closed), by connector (any sandbox of the account); a directive scoped to
// one sandbox is left to the gateway. Without the flag, on a release, or on
// a per-user install it asks nothing, and a failed stop is a warning, never
// a failed engage.
func TestEmergencyStopSandboxesAfterCommit(t *testing.T) {
	alice := enterpriseunix.EmergencyStopAccount{Name: "ent-alice", UID: 5001}
	bob := enterpriseunix.EmergencyStopAccount{Name: "ent-bob", UID: 5002}
	aliceUID := uint32(alice.UID)
	byUser := emergencyStopSandboxesSnapshot(t, emergencystop.Scope{Users: []emergencystop.UserSelector{{UID: &aliceUID}}}, emergencystop.ModeDeny)
	engage := func(snap *emergencystop.Snapshot) *emergencystop.ApplyResult {
		return &emergencystop.ApplyResult{Action: emergencystop.ActionEngage, DirectiveID: "es-test-1", Snapshot: snap, LayerResults: map[string]string{}}
	}

	var seen enterpriseunix.EmergencyStopSandboxesOptions
	calls := stubManagedSandboxFanOut(t, func(_ context.Context, opts enterpriseunix.EmergencyStopSandboxesOptions) (enterpriseunix.EmergencyStopSandboxesResult, error) {
		seen = opts
		return enterpriseunix.EmergencyStopSandboxesResult{
			Accounts: []enterpriseunix.EmergencyStopSandboxAccount{{UID: alice.UID, Stopped: []string{"dc-claude-1", "dc-codex-2"}}},
			Stopped:  2,
		}, nil
	})

	// Nothing without the flag, on a release, or on a per-user install.
	ctx := context.Background()
	if err := emergencyStopSandboxesAfterCommit(ctx, true, false, byUser, engage(byUser)); err != nil || *calls != 0 {
		t.Fatalf("without --stop-sandboxes: err %v, calls %d", err, *calls)
	}
	release := &emergencystop.ApplyResult{Action: emergencystop.ActionRelease, LayerResults: map[string]string{}}
	if err := emergencyStopSandboxesAfterCommit(ctx, true, true, byUser, release); err != nil || *calls != 0 {
		t.Fatalf("a release: err %v, calls %d", err, *calls)
	}
	oss := engage(byUser)
	if err := emergencyStopSandboxesAfterCommit(ctx, false, true, byUser, oss); err != nil || *calls != 0 ||
		oss.LayerResults[emergencystop.LayerSandbox] != "gateway" {
		t.Fatalf("a per-user install: err %v, calls %d, layer %q", err, *calls, oss.LayerResults[emergencystop.LayerSandbox])
	}

	// By uid: alice's account only, no group lookups.
	res := engage(byUser)
	if err := emergencyStopSandboxesAfterCommit(ctx, true, true, byUser, res); err != nil || *calls != 1 {
		t.Fatalf("managed engage: err %v, calls %d", err, *calls)
	}
	if got := res.LayerResults[emergencystop.LayerSandbox]; got != "stopped=2 accounts=1 failed=0" {
		t.Fatalf("layer result = %q", got)
	}
	if seen.NeedGroups || !seen.Covers(alice, nil, false) || seen.Covers(bob, nil, false) {
		t.Fatalf("a uid-scoped stop: needGroups %v, alice %v, bob %v", seen.NeedGroups, seen.Covers(alice, nil, false), seen.Covers(bob, nil, false))
	}

	// By group: the groups are read, and an account whose groups cannot be
	// read is covered (fail closed).
	byGroup := emergencyStopSandboxesSnapshot(t, emergencystop.Scope{Groups: []string{"contractors"}}, emergencystop.ModeHalt)
	if err := emergencyStopSandboxesAfterCommit(ctx, true, true, byGroup, engage(byGroup)); err != nil {
		t.Fatal(err)
	}
	if !seen.NeedGroups || !seen.Covers(alice, []string{"Contractors"}, true) || seen.Covers(bob, []string{"engineering"}, true) ||
		!seen.Covers(bob, nil, false) {
		t.Fatal("a group-scoped stop does not follow the account's groups")
	}

	// By connector: any account (its sandboxes all stop).
	byConnector := emergencyStopSandboxesSnapshot(t, emergencystop.Scope{Connectors: []string{"codex"}}, emergencystop.ModeContain)
	if err := emergencyStopSandboxesAfterCommit(ctx, true, true, byConnector, engage(byConnector)); err != nil {
		t.Fatal(err)
	}
	if !seen.Covers(alice, nil, true) || !seen.Covers(bob, nil, true) {
		t.Fatal("a connector-scoped stop must cover every account that may run that connector")
	}

	// Scoped to one sandbox: left to the gateway, which knows the sandbox.
	bySandbox := emergencyStopSandboxesSnapshot(t, emergencystop.Scope{Sandboxes: []string{"reg-1"}}, emergencystop.ModeTerminate)
	if err := emergencyStopSandboxesAfterCommit(ctx, true, true, bySandbox, engage(bySandbox)); err != nil {
		t.Fatal(err)
	}
	if seen.Covers(alice, nil, true) || seen.Covers(bob, nil, false) {
		t.Fatal("a sandbox-scoped stop must not stop whole accounts")
	}

	// A failed stop is a warning with the layer's tally; the engage stands.
	stubManagedSandboxFanOut(t, func(context.Context, enterpriseunix.EmergencyStopSandboxesOptions) (enterpriseunix.EmergencyStopSandboxesResult, error) {
		return enterpriseunix.EmergencyStopSandboxesResult{
			Accounts: []enterpriseunix.EmergencyStopSandboxAccount{{UID: alice.UID, Error: "`defenseclaw-gateway sandbox-daemon stop-sandboxes` exited 1: busy"}},
			Failed:   1,
		}, nil
	})
	res = engage(byUser)
	err := emergencyStopSandboxesAfterCommit(ctx, true, true, byUser, res)
	if err == nil || !strings.Contains(err.Error(), "busy") || res.LayerResults[emergencystop.LayerSandbox] != "stopped=0 accounts=1 failed=1" {
		t.Fatalf("a failed stop: err %v, layer %q", err, res.LayerResults[emergencystop.LayerSandbox])
	}

	// A host without per-account daemons leaves it to the gateway.
	stubManagedSandboxFanOut(t, func(context.Context, enterpriseunix.EmergencyStopSandboxesOptions) (enterpriseunix.EmergencyStopSandboxesResult, error) {
		return enterpriseunix.EmergencyStopSandboxesResult{}, enterpriseunix.ErrEmergencyStopSandboxesUnsupported
	})
	res = engage(byUser)
	if err := emergencyStopSandboxesAfterCommit(ctx, true, true, byUser, res); err != nil || res.LayerResults[emergencystop.LayerSandbox] != "gateway" {
		t.Fatalf("an unsupported host: err %v, layer %q", err, res.LayerResults[emergencystop.LayerSandbox])
	}
	stubManagedSandboxFanOut(t, func(context.Context, enterpriseunix.EmergencyStopSandboxesOptions) (enterpriseunix.EmergencyStopSandboxesResult, error) {
		return enterpriseunix.EmergencyStopSandboxesResult{}, errors.New("no layout")
	})
	res = engage(byUser)
	if err := emergencyStopSandboxesAfterCommit(ctx, true, true, byUser, res); err == nil || res.LayerResults[emergencystop.LayerSandbox] != "failed" {
		t.Fatalf("an environment error: err %v, layer %q", err, res.LayerResults[emergencystop.LayerSandbox])
	}
}
