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

// Package backendtest is the contract every sandbox backend meets behind
// the backend router (internal/sandbox/backend): its name is in the
// backend table, it holds exactly the names it has sandboxes (or creates)
// for, it answers not_found for a name it does not hold, a second create of
// a name is a conflict, a delete releases the name, its approval ids carry
// its approval prefix, and its activity names the sandbox. Each backend's
// own tests run it over that backend's fake.
package backendtest

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// Env is one backend under test, with nothing created yet.
type Env struct {
	Backend backend.Backend
	// Request returns a create request the backend accepts for name, on a
	// project no other sandbox of the test uses.
	Request func(name string) sandboxapi.CreateRequest
}

// Run runs the contract; newEnv makes a fresh Env for each subtest.
func Run(t *testing.T, newEnv func(t *testing.T) Env) {
	t.Run("Name", func(t *testing.T) {
		b := newEnv(t).Backend
		if _, ok := sandboxbackend.Lookup(b.Name()); !ok {
			t.Fatalf("Name() = %q, which the backend table does not have", b.Name())
		}
	})
	t.Run("UnknownName", func(t *testing.T) { unknownName(t, newEnv(t).Backend) })
	t.Run("CreateHoldsTheName", func(t *testing.T) { createHolds(t, newEnv(t)) })
	t.Run("DeleteReleasesTheName", func(t *testing.T) { deleteReleases(t, newEnv(t)) })
	t.Run("ApprovalIDs", func(t *testing.T) { approvalIDs(t, newEnv(t)) })
	t.Run("Activity", func(t *testing.T) { activity(t, newEnv(t)) })
}

const absent = "no-such-sandbox"

// byName are the by-name verbs the router sends to the backend that holds
// the name, or to the configured one when none does: each must then answer
// not_found itself.
func byName(ctx context.Context, b backend.Backend, name string) map[string]error {
	errOf := func(_ any, err error) error { return err }
	return map[string]error{
		"Get":             errOf(b.Get(ctx, name)),
		"Stop":            errOf(b.Stop(ctx, name)),
		"Start":           errOf(b.Start(ctx, name, sandboxapi.StartRequest{})),
		"Delete":          errOf(b.Delete(ctx, name, sandboxapi.DeleteRequest{})),
		"Undo":            errOf(b.Undo(ctx, name, sandboxapi.UndoRequest{})),
		"Review":          errOf(b.Review(ctx, name, sandboxapi.ReviewRequest{})),
		"Accept":          errOf(b.Accept(ctx, name, sandboxapi.AcceptRequest{})),
		"RunLog":          errOf(b.RunLog(ctx, name, 0)),
		"Destinations":    errOf(b.Destinations(ctx, name)),
		"Processes":       errOf(b.Processes(ctx, name)),
		"Discover":        errOf(b.Discover(ctx, name)),
		"RenderedPolicy":  errOf(b.RenderedPolicy(ctx, name)),
		"ReportDisk":      b.ReportDisk(ctx, name, sandboxapi.DiskReport{}),
		"ReportWorkspace": b.ReportWorkspace(ctx, name, sandboxapi.WorkspaceReport{}),
	}
}

func unknownName(t *testing.T, b backend.Backend) {
	if h := b.Holds(absent); h != backend.NotHeld {
		t.Fatalf("Holds(%q) = %v with nothing created, want NotHeld", absent, h)
	}
	if l, err := b.List(t.Context()); err != nil || len(l) != 0 {
		t.Fatalf("List with nothing created = %v, %v", l, err)
	}
	for verb, err := range byName(t.Context(), b, absent) {
		if !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
			t.Errorf("%s(%q) = %v, want not_found", verb, absent, err)
		}
	}
}

func listed(t *testing.T, b backend.Backend, name string) int {
	t.Helper()
	l, err := b.List(t.Context())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return len(slices.DeleteFunc(l, func(s sandboxapi.Sandbox) bool { return s.Name != name }))
}

func create(t *testing.T, e Env, name string) {
	t.Helper()
	sb, err := e.Backend.Create(t.Context(), e.Request(name))
	if err != nil || sb == nil || sb.Name != name {
		t.Fatalf("Create(%q) = %+v, %v", name, sb, err)
	}
}

func createHolds(t *testing.T, e Env) {
	b := e.Backend
	create(t, e, "contract-one")
	if h := b.Holds("contract-one"); h != backend.Held {
		t.Fatalf("Holds after create = %v, want Held", h)
	}
	if h := b.Holds(absent); h != backend.NotHeld {
		t.Fatalf("Holds(%q) after another create = %v, want NotHeld", absent, h)
	}
	if sb, err := b.Get(t.Context(), "contract-one"); err != nil || sb.Name != "contract-one" {
		t.Fatalf("Get = %+v, %v", sb, err)
	}
	if n := listed(t, b, "contract-one"); n != 1 {
		t.Fatalf("List names the sandbox %d times, want 1", n)
	}
	req := e.Request("contract-one")
	if _, err := b.Create(t.Context(), req); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
		t.Fatalf("a second create of the name = %v, want conflict", err)
	}
	if h := b.Holds("contract-one"); h != backend.Held {
		t.Fatalf("Holds after the refused second create = %v, want Held", h)
	}
}

func deleteReleases(t *testing.T, e Env) {
	b := e.Backend
	create(t, e, "contract-del")
	if _, err := b.Delete(t.Context(), "contract-del", sandboxapi.DeleteRequest{}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if h := b.Holds("contract-del"); h != backend.NotHeld {
		t.Fatalf("Holds after delete = %v, want NotHeld", h)
	}
	if _, err := b.Get(t.Context(), "contract-del"); !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Fatalf("Get after delete = %v, want not_found", err)
	}
	if n := listed(t, b, "contract-del"); n != 0 {
		t.Fatalf("List after delete names the sandbox %d times", n)
	}
	// The name is free again.
	create(t, e, "contract-del")
}

func approvalIDs(t *testing.T, e Env) {
	b := e.Backend
	create(t, e, "contract-ap")
	l, err := b.Approvals(t.Context(), "")
	if err != nil {
		t.Fatalf("Approvals: %v", err)
	}
	for _, a := range l {
		if !strings.HasPrefix(a.ID, b.ApprovalPrefix()) {
			t.Errorf("approval id %q lacks the backend's prefix %q", a.ID, b.ApprovalPrefix())
		}
	}
	if _, err := b.DecideApproval(t.Context(), b.ApprovalPrefix()+"ap_0000000000000000", sandboxapi.ApprovalDecision{}); err == nil {
		t.Fatal("deciding an approval id the backend never issued succeeded")
	}
}

func activity(t *testing.T, e Env) {
	b := e.Backend
	before := b.ActivitySince(0, "")
	var from uint64
	if len(before) > 0 {
		from = before[len(before)-1].Seq
	}
	create(t, e, "contract-feed")
	evs := b.ActivitySince(from, "contract-feed")
	if len(evs) == 0 {
		t.Fatal("a create published no activity for its sandbox")
	}
	for i, ev := range evs {
		if ev.Sandbox != "contract-feed" {
			t.Errorf("ActivitySince(_, contract-feed) returned an event of %q", ev.Sandbox)
		}
		if ev.Seq <= from || (i > 0 && ev.Seq <= evs[i-1].Seq) {
			t.Errorf("event %d has seq %d after %d: not increasing", i, ev.Seq, from)
		}
	}
}
