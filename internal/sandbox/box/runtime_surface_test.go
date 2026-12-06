//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/feed"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBoxControllerRefusalsPreserveRouterOwnership(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("held", "bx-000000000001")
	rec.Phase = "stopped"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"absent", "held"} {
		want := sandboxapi.CodeNotFound
		if name == "held" {
			want = sandboxapi.CodeRuleUnenforceable
		}
		if _, err := r.Undo(t.Context(), name, sandboxapi.UndoRequest{}); !sandboxapi.IsCode(err, want) {
			t.Errorf("Undo(%s) = %v; want %s", name, err, want)
		}
		if _, err := r.Processes(t.Context(), name); !sandboxapi.IsCode(err, want) {
			t.Errorf("Processes(%s) = %v; want %s", name, err, want)
		}
		if _, err := r.PolicyTest(t.Context(), sandboxapi.PolicyTestRequest{Sandbox: name}); !sandboxapi.IsCode(err, want) {
			t.Errorf("PolicyTest(%s) = %v; want %s", name, err, want)
		}
	}
	if approvals, err := r.Approvals(t.Context(), "held"); err != nil || len(approvals) != 0 {
		t.Fatalf("held Box approvals = %v, %v", approvals, err)
	}
	if _, err := r.Approvals(t.Context(), "absent"); !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Fatalf("absent Box approvals = %v", err)
	}
	if r.Holds("held") != backend.Held || r.Holds("absent") != backend.NotHeld {
		t.Fatal("an unsupported surface changed Box name ownership")
	}
	if _, err := r.Unblock(t.Context(), sandboxapi.UnblockRequest{Always: true}); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
		t.Fatalf("unnamed Box unblock = %v", err)
	}
	if _, err := r.PolicyTest(t.Context(), sandboxapi.PolicyTestRequest{}); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
		t.Fatalf("unnamed Box policy test = %v", err)
	}
}

func TestBoxUnnamedPolicyRefusesFailedIndividualRecord(t *testing.T) {
	store := testRecordStore(t)
	if err := store.save(testRecord("held", "bx-000000000001")); err != nil {
		t.Fatal(err)
	}
	bad, err := store.path("damaged")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(store.dir, "held.json"), bad); err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if r.Holds("damaged") != backend.Held {
		t.Fatal("failed Box record did not hold its name")
	}
	if _, err := r.Unblock(t.Context(), sandboxapi.UnblockRequest{Always: true}); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("unnamed policy call treated a partial inventory as complete: %v", err)
	}
}

type approvalOnlyBackend struct{ *Runtime }

func (*approvalOnlyBackend) Name() string              { return "openshell" }
func (*approvalOnlyBackend) ApprovalPrefix() string    { return "" }
func (*approvalOnlyBackend) Holds(string) backend.Hold { return backend.NotHeld }
func (*approvalOnlyBackend) Approvals(context.Context, string) ([]sandboxapi.Approval, error) {
	return []sandboxapi.Approval{{ID: "pending"}}, nil
}

func TestUnreadableBoxStoreDoesNotHideOpenShellApprovals(t *testing.T) {
	store := testRecordStore(t)
	if err := store.save(testRecord("held", "bx-000000000001")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(store.dir, store.dir+"-real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(store.dir+"-real", store.dir); err != nil {
		t.Fatal(err)
	}
	boxRuntime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	otherStore := testRecordStore(t)
	otherRuntime, err := New(Options{DataDir: otherStore.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	router, err := backend.NewRouter("box", feed.New(16, nil), &approvalOnlyBackend{otherRuntime}, boxRuntime)
	if err != nil {
		t.Fatal(err)
	}
	list, err := router.Approvals(t.Context(), "")
	if err != nil || len(list) != 1 || list[0].ID != "pending" {
		t.Fatalf("unreadable Box store hid another backend's approvals: list=%+v error=%v", list, err)
	}
}

type independentOpenShellBackend struct{ *Runtime }

func (*independentOpenShellBackend) Name() string           { return "openshell" }
func (*independentOpenShellBackend) ApprovalPrefix() string { return "" }
func (*independentOpenShellBackend) Holds(name string) backend.Hold {
	if name == "open" {
		return backend.Held
	}
	return backend.NotHeld
}
func (*independentOpenShellBackend) List(context.Context) ([]sandboxapi.Sandbox, error) {
	return []sandboxapi.Sandbox{{Name: "open", Backend: "openshell"}}, nil
}
func (*independentOpenShellBackend) Get(_ context.Context, name string) (*sandboxapi.Sandbox, error) {
	if name != "open" {
		return nil, sandboxapi.Errorf(sandboxapi.CodeNotFound, "not found")
	}
	return &sandboxapi.Sandbox{Name: name, Backend: "openshell"}, nil
}
func (*independentOpenShellBackend) Create(_ context.Context, req sandboxapi.CreateRequest) (*sandboxapi.Sandbox, error) {
	return &sandboxapi.Sandbox{Name: req.Name, Backend: "openshell"}, nil
}

func TestUncertainBoxScopeKeepsUnrelatedOpenShellUsable(t *testing.T) {
	store := testRecordStore(t)
	boxRuntime, err := New(Options{DataDir: store.dataDir,
		scopeStopper: func(context.Context, string, string, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	reserved, err := boxRuntime.reserveCreatingRecord(testRecord("held", "bx-000000000041"))
	if err != nil {
		t.Fatal(err)
	}
	if err := boxRuntime.beginScopeLaunch(t.Context(), reserved,
		func(context.Context, string, string) (string, error) { return "invalid-invocation", nil }); err == nil {
		t.Fatal("ambiguous Box launch was accepted")
	}
	otherStore := testRecordStore(t)
	other, err := New(Options{DataDir: otherStore.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	router, err := backend.NewRouter("openshell", feed.New(16, nil),
		&independentOpenShellBackend{other}, boxRuntime)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := router.Get(t.Context(), "open"); err != nil || got == nil || got.Backend != "openshell" {
		t.Errorf("known OpenShell name blocked by unrelated Box scope: got=%+v err=%v", got, err)
	}
	if got, err := router.Create(t.Context(), sandboxapi.CreateRequest{Name: "fresh", Backend: "openshell"}); err != nil || got == nil || got.Name != "fresh" {
		t.Errorf("OpenShell create blocked by unrelated Box scope: got=%+v err=%v", got, err)
	}
	if got, err := router.List(t.Context()); err != nil || len(got) != 2 || got[0].Name != "held" || got[1].Name != "open" {
		t.Errorf("merged inventory blocked by one uncertain Box scope: got=%+v err=%v", got, err)
	}
	if _, err := router.Get(t.Context(), "held"); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Errorf("uncertain Box name was not quarantined: %v", err)
	}
	recovered, err := New(Options{DataDir: store.dataDir,
		scopeStopper: func(context.Context, string, string, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	restartedRouter, err := backend.NewRouter("openshell", feed.New(16, nil),
		&independentOpenShellBackend{other}, recovered)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restartedRouter.Get(t.Context(), "open"); err != nil || got == nil || got.Backend != "openshell" {
		t.Errorf("restart kept unrelated OpenShell name blocked: got=%+v err=%v", got, err)
	}
	if got, err := restartedRouter.List(t.Context()); err != nil || len(got) != 2 {
		t.Errorf("restart kept merged inventory blocked: got=%+v err=%v", got, err)
	}
	if err := store.save(testRecord("open", "bx-000000000042")); err != nil {
		t.Fatal(err)
	}
	if _, err := restartedRouter.Get(t.Context(), "open"); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Errorf("a new Box record did not close the scoped exception: %v", err)
	}
	if _, err := restartedRouter.List(t.Context()); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Errorf("a changed Box inventory was merged as complete: %v", err)
	}
	if err := os.Remove(filepath.Join(store.dir, "open.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(store.dir, store.dir+"-saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(store.dir+"-saved", store.dir); err != nil {
		t.Fatal(err)
	}
	if _, err := restartedRouter.Get(t.Context(), "open"); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Errorf("unreadable Box inventory did not close the scoped exception: %v", err)
	}
	if _, err := restartedRouter.List(t.Context()); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Errorf("unreadable Box inventory was merged as complete: %v", err)
	}
}
