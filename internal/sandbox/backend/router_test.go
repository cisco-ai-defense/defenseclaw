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

package backend

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func router(t *testing.T, configured string, bs ...Backend) (*Router, *feed) {
	t.Helper()
	fd := &feed{}
	r, err := NewRouter(configured, fd, bs...)
	if err != nil {
		t.Fatal(err)
	}
	return r, fd
}

func TestNewRouterRefusesABadSet(t *testing.T) {
	os1, os2, bx := newFake("openshell", ""), newFake("openshell", ""), newFake("box", "box-")
	for name, tc := range map[string]struct {
		configured string
		bs         []Backend
	}{
		"one backend":           {"openshell", []Backend{os1}},
		"a name twice":          {"openshell", []Backend{os1, os2}},
		"configured missing":    {"other", []Backend{os1, bx}},
		"two unprefixed":        {"openshell", []Backend{os1, newFake("box", "")}},
		"no unprefixed":         {"box", []Backend{newFake("openshell", "a-"), bx}},
		"prefix of another one": {"openshell", []Backend{os1, newFake("box", "b"), newFake("bx", "box-")}},
	} {
		if _, err := NewRouter(tc.configured, &feed{}, tc.bs...); err == nil {
			t.Errorf("%s: router built", name)
		}
	}
	if _, err := NewRouter("openshell", nil, os1, bx); err == nil {
		t.Error("router built without a feed")
	}
}

// Every by-name verb goes to the backend that holds the name; a name no
// backend holds goes to the configured backend (its own not_found).
func TestByNameVerbsGoToTheHolder(t *testing.T) {
	ctx := context.Background()
	osb, bx := newFake("openshell", "", "os-1"), newFake("box", "box-", "bx-1")
	r, _ := router(t, "openshell", osb, bx)
	verbs := map[string]func(string){
		"Get":             func(n string) { r.Get(ctx, n) },
		"Delete":          func(n string) { r.Delete(ctx, n, sandboxapi.DeleteRequest{}) },
		"Stop":            func(n string) { r.Stop(ctx, n) },
		"Start":           func(n string) { r.Start(ctx, n, sandboxapi.StartRequest{}) },
		"Undo":            func(n string) { r.Undo(ctx, n, sandboxapi.UndoRequest{}) },
		"Review":          func(n string) { r.Review(ctx, n, sandboxapi.ReviewRequest{}) },
		"Accept":          func(n string) { r.Accept(ctx, n, sandboxapi.AcceptRequest{}) },
		"RunLog":          func(n string) { r.RunLog(ctx, n, 0) },
		"Destinations":    func(n string) { r.Destinations(ctx, n) },
		"RenderedPolicy":  func(n string) { r.RenderedPolicy(ctx, n) },
		"ReportWorkspace": func(n string) { r.ReportWorkspace(ctx, n, sandboxapi.WorkspaceReport{}) },
		"ReportDisk":      func(n string) { r.ReportDisk(ctx, n, sandboxapi.DiskReport{}) },
		"Discover":        func(n string) { r.Discover(ctx, n) },
		"Processes":       func(n string) { r.Processes(ctx, n) },
		"Approvals":       func(n string) { r.Approvals(ctx, n) },
		"Unblock":         func(n string) { r.Unblock(ctx, sandboxapi.UnblockRequest{Sandbox: n, Host: "h"}) },
		"PolicyDecision":  func(n string) { r.PolicyDecision(ctx, sandboxapi.PolicyDecisionRequest{Sandbox: n}) },
		"PolicyTest":      func(n string) { r.PolicyTest(ctx, sandboxapi.PolicyTestRequest{Sandbox: n}) },
		"Explain":         func(n string) { r.Explain(ctx, sandboxapi.ExplainRequest{Sandbox: n}) },
	}
	for verb, do := range verbs {
		for _, tc := range []struct {
			name string
			want *fake
		}{{"os-1", osb}, {"bx-1", bx}, {"nobody", osb}} {
			osb.calls, bx.calls = nil, nil
			do(tc.name)
			other := bx
			if tc.want == bx {
				other = osb
			}
			if got := tc.want.callsOf(); !slices.Equal(got, []string{verb + " " + tc.name}) || len(other.callsOf()) != 0 {
				t.Errorf("%s %s: %s got %v, %s got %v", verb, tc.name, tc.want.name, got, other.name, other.callsOf())
			}
		}
	}
}

// A name two backends both hold is refused as a conflict naming both, and
// no backend is called: the router never guesses which sandbox is meant.
func TestANameTwoBackendsHoldIsRefused(t *testing.T) {
	ctx := context.Background()
	osb, bx := newFake("openshell", "", "x"), newFake("box", "box-", "x")
	r, _ := router(t, "openshell", osb, bx)
	errOf := func(_ any, err error) error { return err }
	for verb, err := range map[string]error{
		"Get":            errOf(r.Get(ctx, "x")),
		"Delete":         errOf(r.Delete(ctx, "x", sandboxapi.DeleteRequest{})),
		"Stop":           errOf(r.Stop(ctx, "x")),
		"Start":          errOf(r.Start(ctx, "x", sandboxapi.StartRequest{})),
		"Undo":           errOf(r.Undo(ctx, "x", sandboxapi.UndoRequest{})),
		"ReportDisk":     r.ReportDisk(ctx, "x", sandboxapi.DiskReport{}),
		"Approvals":      errOf(r.Approvals(ctx, "x")),
		"Unblock":        errOf(r.Unblock(ctx, sandboxapi.UnblockRequest{Sandbox: "x", Host: "h"})),
		"Explain":        errOf(r.Explain(ctx, sandboxapi.ExplainRequest{Sandbox: "x"})),
		"Create (box)":   errOf(r.Create(ctx, sandboxapi.CreateRequest{Name: "x", Backend: "box"})),
		"Create (plain)": errOf(r.Create(ctx, sandboxapi.CreateRequest{Name: "x"})),
	} {
		if !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
			t.Errorf("%s of a name both backends hold = %v, want conflict", verb, err)
		}
	}
	if err := errOf(r.Get(ctx, "x")); err == nil || !strings.Contains(err.Error(), "OpenShell") || !strings.Contains(err.Error(), " box ") {
		t.Errorf("the conflict does not name both backends: %v", err)
	}
	if len(osb.callsOf()) != 0 || len(bx.callsOf()) != 0 {
		t.Fatalf("calls reached a backend: %v %v", osb.callsOf(), bx.callsOf())
	}
}

// A backend that cannot read its records may hold any name: a by-name
// call is refused as unavailable and reaches no backend.
func TestAnUnreadableBackendHoldsEveryName(t *testing.T) {
	ctx := context.Background()
	osb, bx := newFake("openshell", "", "os-1"), newFake("box", "box-")
	bx.blind = true
	r, _ := router(t, "openshell", osb, bx)
	if _, err := r.Get(ctx, "nobody"); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("get with an unreadable backend = %v", err)
	}
	if _, err := r.Create(ctx, sandboxapi.CreateRequest{Name: "new"}); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("create with an unreadable backend = %v", err)
	}
	if len(osb.callsOf()) != 0 || len(bx.callsOf()) != 0 {
		t.Fatalf("calls reached a backend: %v %v", osb.callsOf(), bx.callsOf())
	}
	// A name a readable backend holds still reaches it.
	if _, err := r.Get(ctx, "os-1"); err != nil || len(osb.callsOf()) != 1 {
		t.Fatalf("get of a held name = %v, %v", err, osb.callsOf())
	}
}

func TestCreateGoesToTheRequestedBackendWithAUniqueName(t *testing.T) {
	ctx := context.Background()
	osb, bx := newFake("openshell", "", "taken"), newFake("box", "box-")
	r, _ := router(t, "openshell", osb, bx)
	if sb, err := r.Create(ctx, sandboxapi.CreateRequest{Name: "a"}); err != nil || sb.Backend != "openshell" {
		t.Fatalf("default create = %+v, %v", sb, err)
	}
	if sb, err := r.Create(ctx, sandboxapi.CreateRequest{Name: "b", Backend: "box"}); err != nil || sb.Backend != "box" {
		t.Fatalf("--backend box create = %+v, %v", sb, err)
	}
	if _, err := r.Create(ctx, sandboxapi.CreateRequest{Name: "taken", Backend: "box"}); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) || slices.Contains(bx.callsOf(), "Create taken") {
		t.Fatalf("a name another backend holds = %v, box calls %v", err, bx.callsOf())
	}
	if _, err := r.Create(ctx, sandboxapi.CreateRequest{Name: "c", Backend: "nope"}); !sandboxapi.IsCode(err, sandboxapi.CodeInvalid) {
		t.Fatalf("an unknown backend = %v", err)
	}
}

// Two creates of one name on two backends at once: exactly one succeeds.
func TestConcurrentCreatesOfOneNameOnTwoBackends(t *testing.T) {
	ctx := context.Background()
	osb, bx := newFake("openshell", ""), newFake("box", "box-")
	osb.createDelay, bx.createDelay = 20*time.Millisecond, 20*time.Millisecond
	r, _ := router(t, "openshell", osb, bx)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, b := range []string{"openshell", "box"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = r.Create(ctx, sandboxapi.CreateRequest{Name: "same", Backend: b})
		}()
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		} else if !sandboxapi.IsCode(err, sandboxapi.CodeConflict) {
			t.Fatalf("losing create = %v, want conflict", err)
		}
	}
	if ok != 1 || osb.Holds("same") == bx.Holds("same") {
		t.Fatalf("%d creates succeeded; openshell holds %v, box holds %v", ok, osb.Holds("same"), bx.Holds("same"))
	}
}

func TestListAndApprovalsMerge(t *testing.T) {
	ctx := context.Background()
	osb, bx := newFake("openshell", "", "m", "a"), newFake("box", "box-", "z", "b")
	r, _ := router(t, "openshell", osb, bx)
	l, err := r.List(ctx)
	var names []string
	for _, s := range l {
		names = append(names, s.Name)
	}
	if err != nil || !slices.Equal(names, []string{"a", "b", "m", "z"}) {
		t.Fatalf("list = %v, %v", names, err)
	}
	ap, err := r.Approvals(ctx, "")
	if err != nil || len(ap) != 2 || ap[0].ID != "a1" || ap[1].ID != "box-a1" {
		t.Fatalf("approvals = %+v, %v", ap, err)
	}
}

func TestDecideApprovalRoutesByPrefix(t *testing.T) {
	ctx := context.Background()
	osb, bx := newFake("openshell", ""), newFake("box", "box-")
	r, _ := router(t, "box", osb, bx)
	r.DecideApproval(ctx, "box-7", sandboxapi.ApprovalDecision{})
	r.DecideApproval(ctx, "ap_7", sandboxapi.ApprovalDecision{})
	if !slices.Equal(bx.callsOf(), []string{"DecideApproval box-7"}) || !slices.Equal(osb.callsOf(), []string{"DecideApproval ap_7"}) {
		t.Fatalf("box %v openshell %v", bx.callsOf(), osb.callsOf())
	}
}

// With no sandbox, Explain goes to the request's backend, else the
// configured one; Unblock, PolicyDecision and PolicyTest to the configured.
func TestNoSandboxCallsGoToTheRequestedOrConfiguredBackend(t *testing.T) {
	ctx := context.Background()
	osb, bx := newFake("openshell", ""), newFake("box", "box-")
	r, _ := router(t, "box", osb, bx)
	r.Explain(ctx, sandboxapi.ExplainRequest{Backend: "openshell"})
	r.Explain(ctx, sandboxapi.ExplainRequest{})
	r.Unblock(ctx, sandboxapi.UnblockRequest{Host: "h", Always: true})
	r.PolicyDecision(ctx, sandboxapi.PolicyDecisionRequest{})
	r.PolicyTest(ctx, sandboxapi.PolicyTestRequest{})
	if !slices.Equal(osb.callsOf(), []string{"Explain "}) || !slices.Equal(bx.callsOf(), []string{"Explain ", "Unblock ", "PolicyDecision ", "PolicyTest "}) {
		t.Fatalf("openshell %v box %v", osb.callsOf(), bx.callsOf())
	}
	if _, err := r.Explain(ctx, sandboxapi.ExplainRequest{Backend: "nope"}); !sandboxapi.IsCode(err, sandboxapi.CodeInvalid) {
		t.Fatalf("explain of an unknown backend = %v", err)
	}
}

// Status is the configured backend's, naming every routed backend that is
// set up, the configured one first.
func TestStatusNamesEverySetUpBackend(t *testing.T) {
	ctx := context.Background()
	osb, bx := newFake("openshell", ""), newFake("box", "box-")
	r, _ := router(t, "box", osb, bx)
	st, err := r.Status(ctx)
	if err != nil || st.Backend != "box" || !slices.Equal(st.Backends, []string{"box", "openshell"}) {
		t.Fatalf("status = %+v, %v", st, err)
	}
	osb.setUp = false
	if st, _ := r.Status(ctx); !slices.Equal(st.Backends, []string{"box"}) {
		t.Fatalf("with openshell not set up: %v", st.Backends)
	}
}

// Activity comes from the one shared feed with the caller's cursor; no
// backend's own feed is read.
func TestActivityComesFromTheSharedFeed(t *testing.T) {
	osb, bx := newFake("openshell", ""), newFake("box", "box-")
	r, fd := router(t, "openshell", osb, bx)
	ev := r.ActivitySince(41, "")
	r.SubscribeActivity(42, "x")
	if len(ev) != 1 || ev[0].Seq != 42 || !reflect.DeepEqual(fd.since, []uint64{41, 42}) || len(osb.callsOf())+len(bx.callsOf()) != 0 {
		t.Fatalf("events %+v, feed %v, backend calls %v %v", ev, fd.since, osb.callsOf(), bx.callsOf())
	}
}
