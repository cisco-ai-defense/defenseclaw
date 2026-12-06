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
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	activityfeed "github.com/defenseclaw/defenseclaw/internal/sandbox/feed"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

type ingressBackend struct{ *fake }

func (*ingressBackend) RequiresIngress() bool { return true }

func TestRouterNamesTheRuntimeThatNeedsIngress(t *testing.T) {
	osb := newFake("openshell", "", "legacy")
	box := &ingressBackend{newFake("box", "box-", "boxed")}
	r, _ := router(t, "openshell", osb, box)
	if !r.SandboxIngressRequired("box") || r.SandboxIngressRequired("openshell") {
		t.Fatal("listener requirement did not follow the selected runtime")
	}
}

func TestRouterOwnsTheSharedFeedClose(t *testing.T) {
	shared := activityfeed.New(16, nil)
	osb, bx := newFake("openshell", ""), newFake("box", "box-")
	osStarted, osExited := make(chan struct{}), make(chan struct{})
	bxStarted, publishBox := make(chan struct{}), make(chan struct{})
	osExit, bxExit := make(chan struct{}), make(chan struct{})
	osb.run = func(ctx context.Context) error {
		close(osStarted)
		select {
		case <-osExit:
		case <-ctx.Done():
		}
		close(osExited)
		return nil
	}
	bx.run = func(ctx context.Context) error {
		close(bxStarted)
		for {
			select {
			case <-publishBox:
				shared.Publish(sandboxapi.ActivityEvent{Sandbox: "box-session", Kind: sandboxapi.ActivityLifecycle})
			case <-bxExit:
				return nil
			case <-ctx.Done():
				return nil
			}
		}
	}
	r, err := NewRouter("box", shared, osb, bx)
	if err != nil {
		t.Fatal(err)
	}
	_, events, cancelSub, ok := shared.Subscribe(shared.Seq(), "")
	if !ok {
		t.Fatal("subscribe to shared activity feed")
	}
	defer cancelSub()
	ctx, cancelRun := context.WithCancel(t.Context())
	defer cancelRun()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	for _, started := range []<-chan struct{}{osStarted, bxStarted} {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("router did not start both backends")
		}
	}
	close(osExit)
	select {
	case <-osExited:
	case <-time.After(3 * time.Second):
		t.Fatal("OpenShell backend did not exit")
	}
	select {
	case err := <-done:
		t.Fatalf("router ended while Box still ran: %v", err)
	default:
	}
	publishBox <- struct{}{}
	select {
	case event, open := <-events:
		if !open || event.Sandbox != "box-session" {
			t.Fatalf("Box event after OpenShell exit: event=%+v open=%v", event, open)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Box event was not delivered after OpenShell exit")
	}
	close(bxExit)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("router did not end after both backends")
	}
	select {
	case _, open := <-events:
		if open {
			t.Fatal("shared feed stayed open after both backends ended")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shared feed did not close after both backends ended")
	}
	shared.Close() // a second close is a no-op
}

func TestRouterClosesFeedOnce(t *testing.T) {
	osb, bx := newFake("openshell", ""), newFake("box", "box-")
	osb.run = func(context.Context) error { return nil }
	bx.run = func(context.Context) error { return nil }
	r, shared := router(t, "box", osb, bx)
	if err := r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if shared.closed != 1 {
		t.Fatalf("shared feed closed %d times, want once", shared.closed)
	}
	if err := r.Run(t.Context()); err == nil || shared.closed != 1 {
		t.Fatalf("second router Run: err=%v closes=%d", err, shared.closed)
	}
}

func TestRouterRunReturnsInitiatingFailureBeforeCanceledPeer(t *testing.T) {
	osb, bx := newFake("openshell", ""), newFake("box", "box-")
	started := make(chan struct{})
	osb.run = func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}
	boxFailure := errors.New("Box run failed")
	bx.run = func(context.Context) error {
		<-started
		return boxFailure
	}
	r, shared := router(t, "openshell", osb, bx)
	err := r.Run(t.Context())
	if err == nil || !strings.HasPrefix(err.Error(), boxFailure.Error()) ||
		!errors.Is(err, boxFailure) || !errors.Is(err, context.Canceled) {
		t.Fatalf("router lost initiating failure: %v", err)
	}
	if shared.closed != 1 {
		t.Fatalf("shared feed closed %d times, want once", shared.closed)
	}
}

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
	os1, bx := newFake("openshell", ""), newFake("box", "box-")
	for name, tc := range map[string]struct {
		configured string
		bs         []Backend
	}{
		"one backend":        {"openshell", []Backend{os1}},
		"a name twice":       {"openshell", []Backend{os1, newFake("openshell", "box-")}},
		"configured missing": {"other", []Backend{os1, bx}},
		"two unprefixed":     {"openshell", []Backend{os1, newFake("box", "")}},
		"no unprefixed":      {"box", []Backend{newFake("openshell", "x-"), bx}},
		// A prefix that starts another backend's, or that overlaps the
		// stem of every unprefixed id (ap_), would take its decisions.
		"prefix of another one": {"openshell", []Backend{os1, newFake("box", "b"), newFake("bx", "box-")}},
		"the unprefixed stem":   {"openshell", []Backend{os1, newFake("box", "ap_")}},
		"inside the stem":       {"openshell", []Backend{os1, newFake("box", "ap")}},
		"a stem extension":      {"openshell", []Backend{os1, newFake("box", "ap_b")}},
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
	if err := errOf(r.Get(ctx, "x")); err == nil || !strings.Contains(err.Error(), "OpenShell") || !strings.Contains(err.Error(), "Strands Box (preview)") {
		t.Errorf("the conflict does not name both backends: %v", err)
	}
	if len(osb.callsOf()) != 0 || len(bx.callsOf()) != 0 {
		t.Fatalf("calls reached a backend: %v %v", osb.callsOf(), bx.callsOf())
	}
}

// A backend that cannot read its records may hold any name: a by-name
// call is refused as unavailable and reaches no backend, even for a name
// a readable backend holds (the unreadable one may hold it too).
func TestAnUnreadableBackendHoldsEveryName(t *testing.T) {
	ctx := context.Background()
	osb, bx := newFake("openshell", "", "os-1"), newFake("box", "box-")
	bx.blind = true
	r, _ := router(t, "openshell", osb, bx)
	for _, name := range []string{"nobody", "os-1"} {
		if _, err := r.Get(ctx, name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) || !strings.Contains(err.Error(), "Strands Box (preview) sandbox records could not be read") {
			t.Fatalf("get of %s with an unreadable backend = %v", name, err)
		}
		if _, err := r.Unblock(ctx, sandboxapi.UnblockRequest{Sandbox: name, Host: "h"}); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
			t.Fatalf("unblock of %s with an unreadable backend = %v", name, err)
		}
	}
	for _, name := range []string{"new", "", " os-1"} {
		if _, err := r.Create(ctx, sandboxapi.CreateRequest{Name: name}); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
			t.Fatalf("create %q with an unreadable backend = %v", name, err)
		}
	}
	if len(osb.callsOf()) != 0 || len(bx.callsOf()) != 0 {
		t.Fatalf("calls reached a backend: %v %v", osb.callsOf(), bx.callsOf())
	}
}

// A collision found early in the table does not hide an unreadable third
// backend: the unreadable backend may hold the same name too.
func TestUnreadableThirdBackendPrecedesTwoHolderConflict(t *testing.T) {
	ctx := context.Background()
	osb := newFake("openshell", "", "same")
	bx := newFake("box", "box-", "same")
	other := newFake("other", "other-")
	other.blind = true
	r, _ := router(t, "openshell", osb, bx, other)
	for _, call := range []func() error{
		func() error { _, err := r.Get(ctx, "same"); return err },
		func() error { _, err := r.Delete(ctx, "same", sandboxapi.DeleteRequest{}); return err },
		func() error {
			_, err := r.Unblock(ctx, sandboxapi.UnblockRequest{Sandbox: "same", Host: "h"})
			return err
		},
	} {
		if err := call(); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) || !strings.Contains(err.Error(), "other sandbox records could not be read") {
			t.Errorf("by-name result = %v, want unavailable for unreadable backend", err)
		}
	}
	if len(osb.callsOf()) != 0 || len(bx.callsOf()) != 0 || len(other.callsOf()) != 0 {
		t.Fatal("a refused request reached a backend")
	}
}

// The router checks, and the backend creates under, the name the create
// ends up with: the request's name trimmed, or the one generated for an
// unnamed create, so no whitespace twin or generated name can give two
// backends one name.
func TestCreateChecksTheNameTheBackendCreates(t *testing.T) {
	ctx := context.Background()
	osb, bx := newFake("openshell", ""), newFake("box", "box-", "x")
	r, _ := router(t, "openshell", osb, bx)
	for _, name := range []string{" x", "x ", "\tx\n"} {
		if _, err := r.Create(ctx, sandboxapi.CreateRequest{Name: name}); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) || !strings.Contains(err.Error(), "named x ") {
			t.Fatalf("create %q while box holds x = %v", name, err)
		}
	}
	if osb.Holds("x") != NotHeld || len(osb.callsOf()) != 0 {
		t.Fatalf("a whitespace twin reached openshell: %v", osb.callsOf())
	}
	if sb, err := r.Create(ctx, sandboxapi.CreateRequest{Name: " y\t"}); err != nil || sb.Name != "y" || !slices.Equal(osb.callsOf(), []string{"Create y"}) {
		t.Fatalf("create of a padded free name = %+v, %v, calls %v", sb, err, osb.callsOf())
	}
	// An unnamed create whose generated name box holds draws another.
	osb.calls, osb.gen = nil, []string{"x", "fresh"}
	if sb, err := r.Create(ctx, sandboxapi.CreateRequest{}); err != nil || sb.Name != "fresh" || !slices.Equal(osb.callsOf(), []string{"Create fresh"}) {
		t.Fatalf("unnamed create = %+v, %v, calls %v", sb, err, osb.callsOf())
	}
	// One that only ever draws a held name is refused, and nothing is made.
	osb.calls, osb.gen = nil, []string{"x"}
	if _, err := r.Create(ctx, sandboxapi.CreateRequest{}); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) || len(osb.callsOf()) != 0 || osb.Holds("x") != NotHeld {
		t.Fatalf("unnamed create drawing only x = %v, calls %v", err, osb.callsOf())
	}
	// The same on the other side: box creates under the trimmed name.
	osb.held["z"] = true
	if _, err := r.Create(ctx, sandboxapi.CreateRequest{Name: "z ", Backend: "box"}); !sandboxapi.IsCode(err, sandboxapi.CodeConflict) || bx.Holds("z") != NotHeld {
		t.Fatalf("box create of a twin of openshell's z = %v", err)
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

func TestUnnamedPolicyCallsUseTheCurrentBackendSelection(t *testing.T) {
	osb, bx := newFake("openshell", ""), newFake("box", "box-")
	r, _ := router(t, "box", osb, bx)
	ctx := WithBackendSelection(t.Context(), "openshell")
	_, e1 := r.Unblock(ctx, sandboxapi.UnblockRequest{Host: "example.invalid", Always: true})
	_, e2 := r.PolicyDecision(ctx, sandboxapi.PolicyDecisionRequest{})
	_, e3 := r.PolicyTest(ctx, sandboxapi.PolicyTestRequest{})
	if e1 != nil || e2 != nil || e3 != nil ||
		!slices.Equal(osb.callsOf(), []string{"Unblock ", "PolicyDecision ", "PolicyTest "}) || len(bx.callsOf()) != 0 {
		t.Fatalf("current backend selection: errors=%v,%v,%v openshell=%v box=%v", e1, e2, e3, osb.callsOf(), bx.callsOf())
	}
}

// Status is the configured backend's own (the gateway stamps the backends
// set up from its configuration); no other backend is asked.
func TestStatusIsTheConfiguredBackends(t *testing.T) {
	ctx := context.Background()
	osb, bx := newFake("openshell", ""), newFake("box", "box-")
	r, _ := router(t, "box", osb, bx)
	if got := r.RegisteredBackends(); !slices.Equal(got, []string{"box", "openshell"}) {
		t.Fatalf("registered backends = %v", got)
	}
	st, err := r.Status(ctx)
	if err != nil || st.Backend != "box" || len(st.Backends) != 0 || !slices.Equal(bx.callsOf(), []string{"Status "}) || len(osb.callsOf()) != 0 {
		t.Fatalf("status = %+v, %v; box %v openshell %v", st, err, bx.callsOf(), osb.callsOf())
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

func TestRouterExplainLabelsOwningBackend(t *testing.T) {
	osb, bx := newFake("openshell", "", "old"), newFake("box", "box-")
	r, _ := router(t, "box", osb, bx)
	ex, err := r.Explain(t.Context(), sandboxapi.ExplainRequest{Sandbox: "old"})
	if err != nil || ex == nil || ex.Backend != "openshell" {
		t.Fatalf("OpenShell explanation = %+v, %v", ex, err)
	}
}

func TestRouterExplainRefusesRequestedBackendThatDoesNotOwnName(t *testing.T) {
	osb, bx := newFake("openshell", "", "old"), newFake("box", "box-")
	r, _ := router(t, "box", osb, bx)
	_, err := r.Explain(t.Context(), sandboxapi.ExplainRequest{Sandbox: "old", Backend: "box"})
	if !sandboxapi.IsCode(err, sandboxapi.CodeInvalid) || len(osb.callsOf()) != 0 || len(bx.callsOf()) != 0 {
		t.Fatalf("mismatched requested backend reached a controller: error=%v openshell=%v box=%v", err, osb.callsOf(), bx.callsOf())
	}
}

func TestRouterExplainUnknownNameUsesExplicitBackend(t *testing.T) {
	osb, bx := newFake("openshell", ""), newFake("box", "box-")
	r, _ := router(t, "box", osb, bx)
	_, err := r.Explain(t.Context(), sandboxapi.ExplainRequest{Sandbox: "absent", Backend: "openshell"})
	if err != nil || !slices.Equal(osb.callsOf(), []string{"Explain absent"}) || len(bx.callsOf()) != 0 {
		t.Fatalf("explicit backend for unknown name: error=%v openshell=%v box=%v", err, osb.callsOf(), bx.callsOf())
	}
}
