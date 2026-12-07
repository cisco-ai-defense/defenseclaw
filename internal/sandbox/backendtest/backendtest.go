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
// for, it answers not_found for a name it does not hold (every verb the
// router sends by name), it names a create as CreateName says, a second
// create of a name is a conflict, a delete releases the name, its approval
// ids carry its approval prefix (PlainApprovalStem when it has none) and
// decide once, and its activity names the sandbox. Each backend's own
// tests run it over that backend's fake.
package backendtest

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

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
	// Ask makes the backend raise one approval for its sandbox name (a
	// proposal only the operator can decide).
	Ask func(t *testing.T, name string)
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
	t.Run("CreateName", func(t *testing.T) { createName(t, newEnv(t)) })
	t.Run("CreateHoldsTheName", func(t *testing.T) { createHolds(t, newEnv(t)) })
	t.Run("DeleteReleasesTheName", func(t *testing.T) { deleteReleases(t, newEnv(t)) })
	t.Run("ApprovalIDs", func(t *testing.T) { approvalIDs(t, newEnv(t)) })
	t.Run("Activity", func(t *testing.T) { activity(t, newEnv(t)) })
}

// RunManaged runs the rows that need a managed daemon (one whose policy
// decisions a managed gateway keeps); newEnv makes a managed Env.
func RunManaged(t *testing.T, newEnv func(t *testing.T) Env) {
	t.Run("PolicyDecisionUnknownName", func(t *testing.T) {
		b := newEnv(t).Backend
		_, err := b.PolicyDecision(t.Context(), sandboxapi.PolicyDecisionRequest{Sandbox: absent, Host: "example.org", Kind: "allow"})
		if !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
			t.Fatalf("PolicyDecision(%q) = %v, want not_found", absent, err)
		}
	})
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
		"Unblock":         errOf(b.Unblock(ctx, sandboxapi.UnblockRequest{Sandbox: name, Host: "example.org"})),
		"PolicyTest": errOf(b.PolicyTest(ctx, sandboxapi.PolicyTestRequest{Sandbox: name,
			Checks: []sandboxapi.PolicyCheck{{Host: "example.org", Port: 443}}})),
		"Explain": errOf(b.Explain(ctx, sandboxapi.ExplainRequest{Sandbox: name})),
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
	// A name it does not hold has no approvals: an empty answer or
	// not_found (OpenShell lists none, as `sandbox approvals` always has).
	if l, err := b.Approvals(t.Context(), absent); len(l) != 0 || (err != nil && !sandboxapi.IsCode(err, sandboxapi.CodeNotFound)) {
		t.Errorf("Approvals(%q) = %v, %v, want none", absent, l, err)
	}
	// Only a managed daemon records policy decisions (RunManaged: not_found);
	// any backend refuses one for a sandbox it does not have.
	if _, err := b.PolicyDecision(t.Context(), sandboxapi.PolicyDecisionRequest{Sandbox: absent, Host: "example.org", Kind: "allow"}); err == nil {
		t.Errorf("PolicyDecision(%q) succeeded", absent)
	}
	if _, err := b.DecideApproval(t.Context(), b.ApprovalPrefix()+backend.PlainApprovalStem+"0000000000000000", sandboxapi.ApprovalDecision{Decision: "approve"}); !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Errorf("deciding an approval id the backend never issued = %v, want not_found", err)
	}
}

// createName: CreateName trims a padded name and generates a valid, free
// one for an unnamed create; Create then uses exactly the name it gives.
func createName(t *testing.T, e Env) {
	b := e.Backend
	req := e.Request("contract-name")
	req.Name = " \tcontract-name\n"
	if n, err := b.CreateName(req); err != nil || n != "contract-name" {
		t.Fatalf("CreateName(%q) = %q, %v, want contract-name", req.Name, n, err)
	}
	if sb, err := b.Create(t.Context(), req); err != nil || sb.Name != "contract-name" || b.Holds("contract-name") != backend.Held {
		t.Fatalf("Create(%q) = %+v, %v", req.Name, sb, err)
	}
	unnamed := e.Request("contract-gen")
	unnamed.Name = ""
	n, err := b.CreateName(unnamed)
	if err != nil || n == "" || strings.TrimSpace(n) != n || b.Holds(n) != backend.NotHeld {
		t.Fatalf("CreateName of an unnamed create = %q, %v (held %v)", n, err, b.Holds(n))
	}
	unnamed.Name = n
	if sb, err := b.Create(t.Context(), unnamed); err != nil || sb.Name != n {
		t.Fatalf("Create under the generated name %q = %+v, %v", n, sb, err)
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

// approvalIDs: a raised approval is listed for its sandbox and in the
// merged list, its id carries the backend's prefix (the unprefixed
// backend's start with PlainApprovalStem, which the router relies on), no
// other sandbox lists it, and it is decided once: a second decision is a
// conflict.
func approvalIDs(t *testing.T, e Env) {
	b := e.Backend
	if e.Ask == nil {
		t.Fatal("the Env has no Ask: the approval id rows cannot run")
	}
	create(t, e, "contract-ap")
	create(t, e, "contract-ap2")
	e.Ask(t, "contract-ap")
	var l []sandboxapi.Approval
	deadline := time.Now().Add(10 * time.Second)
	for {
		var err error
		if l, err = b.Approvals(t.Context(), "contract-ap"); err != nil {
			t.Fatalf("Approvals(contract-ap): %v", err)
		}
		if len(l) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(l) != 1 {
		t.Fatalf("Approvals(contract-ap) after one ask = %+v, want one", l)
	}
	id := l[0].ID
	stem := b.ApprovalPrefix()
	if stem == "" {
		stem = backend.PlainApprovalStem
	}
	if !strings.HasPrefix(id, stem) || l[0].Sandbox != "contract-ap" {
		t.Fatalf("approval %+v: id lacks %q or names another sandbox", l[0], stem)
	}
	all, err := b.Approvals(t.Context(), "")
	if err != nil || !slices.ContainsFunc(all, func(a sandboxapi.Approval) bool { return a.ID == id }) {
		t.Fatalf("Approvals(\"\") = %+v, %v, without %s", all, err, id)
	}
	if other, err := b.Approvals(t.Context(), "contract-ap2"); err != nil || len(other) != 0 {
		t.Fatalf("Approvals(contract-ap2) = %+v, %v, want none", other, err)
	}
	approve := sandboxapi.ApprovalDecision{Decision: "approve"}
	if _, err := b.DecideApproval(t.Context(), id, approve); err != nil {
		t.Fatalf("DecideApproval(%s): %v", id, err)
	}
	if _, err := b.DecideApproval(t.Context(), id, approve); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
		t.Fatalf("a second decision of %s = %v, want conflict", id, err)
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
