//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/feed"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBoxUnscopedFailureDoesNotWaitForRecordReconciliation(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.closing = true
	r.unavailable = true
	r.mu.Unlock()
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	for _, check := range []struct {
		name string
		call func() bool
	}{
		{"name exclusion", func() bool { return r.ExcludesName("outside") }},
		{"known list", func() bool { _, ok := r.ListKnown(t.Context()); return ok }},
	} {
		done := make(chan bool, 1)
		go func() { done <- check.call() }()
		select {
		case allowed := <-done:
			if allowed {
				t.Errorf("%s produced proof during shutdown", check.name)
			}
		case <-time.After(250 * time.Millisecond):
			t.Errorf("%s waited for the record lock without a scoped proof", check.name)
		}
	}
}

func TestBoxActivityWithoutFeedDoesNotOfferClosedSubscription(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	_, events, _, ok := r.SubscribeActivity(0, "")
	if ok || events != nil {
		t.Fatal("Box advertised a successful subscription on a closed channel")
	}
}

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

func TestRouterBoxIngressLossKeepsOpenShellRunning(t *testing.T) {
	store := testRecordStore(t)
	var ingress atomic.Bool
	ingress.Store(true)
	observed := make(chan struct{}, 1)
	stopped := make(chan struct{}, 1)
	boxRuntime, err := New(Options{DataDir: store.dataDir, IngressReady: func() bool {
		// Load before signalling observed so the test goroutine cannot flip
		// ingress to false before Run records seenLive on its initial probe.
		ready := ingress.Load()
		if ready {
			select {
			case observed <- struct{}{}:
			default:
			}
		}
		return ready
	}, scopeStopper: func(context.Context, string, string, string) error {
		stopped <- struct{}{}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	live := testRecord("held", "bx-000000000095")
	live.Phase = "ready"
	live.StartedAt = time.Now().UTC()
	live.ScopeNonce = "0123456789abcdef0123456789abcdef"
	live.ScopeInvocation = "abcdef0123456789abcdef0123456789"
	if err := store.save(live); err != nil {
		t.Fatal(err)
	}
	boxRuntime.mu.Lock()
	boxRuntime.records[live.Name] = live
	boxRuntime.mu.Unlock()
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
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- router.Run(ctx) }()
	var stoppedRouter atomic.Bool
	t.Cleanup(func() {
		cancel()
		if stoppedRouter.CompareAndSwap(false, true) {
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
		}
	})
	select {
	case <-observed:
	case <-time.After(time.Second):
		t.Fatal("Box did not check ingress health")
	}
	ingress.Store(false)
	deadline := time.After(2 * time.Second)
	for {
		boxRuntime.secretMu.Lock()
		contained := boxRuntime.disabled
		boxRuntime.secretMu.Unlock()
		if contained {
			break
		}
		select {
		case <-deadline:
			t.Fatal("Box did not contain secrets after ingress loss")
		case <-time.After(5 * time.Millisecond):
		}
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Box scope was not stopped after ingress loss")
	}
	deadline = time.After(2 * time.Second)
	for {
		boxRuntime.mu.Lock()
		contained := boxRuntime.records[live.Name]
		ready := contained.Phase == "stopped" && contained.ScopeNonce == "" && contained.ScopeInvocation == ""
		boxRuntime.mu.Unlock()
		if ready {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("Box scope identity remained active after ingress loss: %+v", contained)
		case <-time.After(5 * time.Millisecond):
		}
	}
	if loaded := store.loadAll(); loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" {
		t.Fatalf("Box scope stop was not durable: %+v", loaded)
	}
	if got, err := router.Get(t.Context(), "open"); err != nil || got == nil || got.Backend != "openshell" {
		t.Fatalf("OpenShell became unavailable after Box ingress loss: got=%+v err=%v", got, err)
	}
	select {
	case err := <-done:
		t.Fatalf("Box ingress loss ended the shared runtime: %v", err)
	default:
	}
	cancel()
	if stoppedRouter.CompareAndSwap(false, true) {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("shared runtime did not stop after shutdown")
		}
	}
}

func TestRouterBoxIngressLossStopFailureRecoversWithoutCancelingOpenShell(t *testing.T) {
	store := testRecordStore(t)
	var ingress atomic.Bool
	ingress.Store(true)
	firstStop := make(chan struct{}, 1)
	var stops atomic.Int32
	boxRuntime, err := New(Options{DataDir: store.dataDir, IngressReady: ingress.Load,
		scopeStopper: func(context.Context, string, string, string) error {
			if stops.Add(1) == 1 {
				firstStop <- struct{}{}
				return errors.New("fixture Box scope stop failed")
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	live := testRecord("held", "bx-000000000100")
	live.Phase = "ready"
	live.StartedAt = time.Now().UTC()
	live.ScopeNonce = "0123456789abcdef0123456789abcdef"
	live.ScopeInvocation = "abcdef0123456789abcdef0123456789"
	if err := store.save(live); err != nil {
		t.Fatal(err)
	}
	boxRuntime.mu.Lock()
	boxRuntime.records[live.Name] = live
	boxRuntime.mu.Unlock()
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
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- router.Run(ctx) }()
	if !boxRuntime.ingressLive() {
		t.Fatal("fixture listener was not live")
	}
	ingress.Store(false)
	select {
	case <-firstStop:
	case <-time.After(2 * time.Second):
		t.Fatal("ingress loss did not attempt the owned scope stop")
	}
	deadline := time.After(2 * time.Second)
	for boxRuntime.Holds("open") != backend.Unavailable {
		select {
		case <-deadline:
			t.Fatal("failed Box scope stop did not close uncertain name routing")
		case <-time.After(5 * time.Millisecond):
		}
	}
	if got, err := router.Get(t.Context(), "open"); err != nil || got == nil || got.Backend != "openshell" {
		t.Fatalf("OpenShell did not recover after Box scope retry: got=%+v err=%v", got, err)
	}
	if stops.Load() < 2 {
		t.Fatal("uncertain Box scope was not retried before OpenShell routing resumed")
	}
	select {
	case err := <-done:
		t.Fatalf("Box failure ended the shared runtime early: %v", err)
	default:
	}
	cancel()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "fixture Box scope stop failed") {
			t.Fatalf("shutdown lost the ingress containment failure: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shared runtime did not stop after daemon shutdown")
	}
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

func TestUncertainBoxLookupDoesNotRecoverAnotherLiveScope(t *testing.T) {
	store := testRecordStore(t)
	var stopped []string
	r, err := New(Options{DataDir: store.dataDir,
		scopeStopper: func(_ context.Context, id, _, _ string) error {
			stopped = append(stopped, id)
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	live := testRecord("live", "bx-000000000051")
	live.Phase = "ready"
	live.ScopeNonce = "0123456789abcdef0123456789abcdef"
	live.ScopeInvocation = "abcdef0123456789abcdef0123456789"
	live.StartedAt = time.Now().UTC()
	if err := store.save(live); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.records[live.Name] = live
	r.mu.Unlock()
	reserved, err := r.reserveCreatingRecord(testRecord("uncertain", "bx-000000000052"))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.beginScopeLaunch(t.Context(), reserved,
		func(context.Context, string, string) (string, error) { return "invalid-invocation", nil }); err == nil {
		t.Fatal("ambiguous Box launch was accepted")
	}
	if len(stopped) != 1 || stopped[0] != reserved.ID {
		t.Fatalf("unexpected scope stopped during launch: %v", stopped)
	}
	for _, name := range []string{"uncertain", "", "outside"} {
		if got := r.RefreshHold(name); got != backend.Unavailable {
			t.Errorf("RefreshHold(%q) = %v", name, got)
		}
	}
	if !r.ExcludesName("outside") {
		t.Fatal("an unrelated name could not be excluded")
	}
	if known, ok := r.ListKnown(t.Context()); !ok || len(known) != 2 {
		t.Fatalf("complete inventory was lost: ok=%t records=%+v", ok, known)
	}
	if len(stopped) != 1 || r.records[live.Name].Phase != "ready" {
		t.Fatalf("a read reconciled this daemon's live scope: stopped=%v", stopped)
	}
}

func TestBoxInvalidInvocationFailureNeverProvesOtherNames(t *testing.T) {
	for _, failure := range []string{"stop", "save"} {
		t.Run(failure, func(t *testing.T) {
			store := testRecordStore(t)
			r, err := New(Options{DataDir: store.dataDir,
				scopeStopper: func(context.Context, string, string, string) error {
					if failure == "stop" {
						return context.DeadlineExceeded
					}
					return nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			reserved, err := r.reserveCreatingRecord(testRecord("uncertain", "bx-000000000053"))
			if err != nil {
				t.Fatal(err)
			}
			if failure == "save" {
				r.store.afterSave = func(saved *record) error {
					if saved.Phase == "uncertain" {
						return context.DeadlineExceeded
					}
					return nil
				}
			}
			if err := r.beginScopeLaunch(t.Context(), reserved,
				func(context.Context, string, string) (string, error) { return "invalid-invocation", nil }); err == nil {
				t.Fatal("ambiguous Box launch was accepted")
			}
			if !r.uncertainLaunch || r.ExcludesName("outside") {
				t.Fatal("an unproved stop or save excluded another name")
			}
			if _, ok := r.ListKnown(t.Context()); ok {
				t.Fatal("an unproved stop or save advertised a complete inventory")
			}
		})
	}
}

func TestBoxFailedExitWatchDoesNotReconcileOtherLiveScopesOnRead(t *testing.T) {
	for _, failure := range []string{"stop", "save"} {
		t.Run(failure, func(t *testing.T) {
			store := testRecordStore(t)
			var stopped []string
			failedStop := false
			r, err := New(Options{DataDir: store.dataDir,
				scopeStopper: func(_ context.Context, id, _, _ string) error {
					stopped = append(stopped, id)
					if failure == "stop" && id == "bx-000000000061" && !failedStop {
						failedStop = true
						return context.DeadlineExceeded
					}
					return nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			for _, spec := range []struct{ name, id string }{
				{"first", "bx-000000000061"}, {"other", "bx-000000000062"},
			} {
				live := testRecord(spec.name, spec.id)
				live.Phase = "ready"
				live.ScopeNonce = "0123456789abcdef0123456789abcdef"
				live.ScopeInvocation = "abcdef0123456789abcdef0123456789"
				live.StartedAt = time.Now().UTC()
				if err := store.save(live); err != nil {
					t.Fatal(err)
				}
				r.mu.Lock()
				r.records[live.Name] = live
				r.watchedScopes[live.Name] = scopeIdentity{
					id: live.ID, nonce: live.ScopeNonce, invocation: live.ScopeInvocation,
				}
				r.mu.Unlock()
			}
			reserved, err := r.reserveCreatingRecord(testRecord("uncertain", "bx-000000000063"))
			if err != nil {
				t.Fatal(err)
			}
			if err := r.beginScopeLaunch(t.Context(), reserved,
				func(context.Context, string, string) (string, error) { return "invalid-invocation", nil }); err == nil {
				t.Fatal("ambiguous Box launch was accepted")
			}
			if failure == "save" {
				failedSave := false
				r.store.afterSave = func(saved *record) error {
					if saved.Name == "first" && saved.Phase == "stopped" && !failedSave {
						failedSave = true
						return context.DeadlineExceeded
					}
					return nil
				}
			}
			done := make(chan error, 1)
			done <- nil
			close(done)
			r.watchBoxScope("first", "bx-000000000061", "0123456789abcdef0123456789abcdef", done)
			before := len(stopped)
			for _, name := range []string{"uncertain", "", "outside"} {
				if got := r.RefreshHold(name); got != backend.Unavailable {
					t.Errorf("RefreshHold(%q) = %v", name, got)
				}
			}
			if !r.ExcludesName("outside") {
				t.Fatal("a watched scope blocked the unrelated backend after recovery")
			}
			if known, ok := r.ListKnown(t.Context()); !ok || len(known) != 3 {
				t.Fatalf("complete inventory was lost after recovery: ok=%t records=%+v", ok, known)
			}
			if len(stopped) <= before || r.records["other"].Phase != "ready" {
				t.Fatalf("a read missed recovery or changed a live scope: stopped=%v", stopped)
			}
			for _, id := range stopped {
				if id == "bx-000000000062" {
					t.Fatalf("a read stopped an unrelated live scope: stopped=%v", stopped)
				}
			}
		})
	}
}

func TestBoxFailedExitWatchRecoversOpenShellWithoutStoppingOtherBox(t *testing.T) {
	store := testRecordStore(t)
	var stopped []string
	r, err := New(Options{DataDir: store.dataDir,
		scopeStopper: func(_ context.Context, id, _, _ string) error {
			stopped = append(stopped, id)
			if id == "bx-000000000071" && len(stopped) == 1 {
				return context.DeadlineExceeded
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []struct{ name, id string }{
		{"first", "bx-000000000071"}, {"other", "bx-000000000072"},
	} {
		live := testRecord(spec.name, spec.id)
		live.Phase = "ready"
		live.ScopeNonce = "0123456789abcdef0123456789abcdef"
		live.ScopeInvocation = "abcdef0123456789abcdef0123456789"
		live.StartedAt = time.Now().UTC()
		if err := store.save(live); err != nil {
			t.Fatal(err)
		}
		r.mu.Lock()
		r.records[live.Name] = live
		r.watchedScopes[live.Name] = scopeIdentity{
			id: live.ID, nonce: live.ScopeNonce, invocation: live.ScopeInvocation,
		}
		r.mu.Unlock()
	}
	done := make(chan error, 1)
	done <- nil
	close(done)
	r.watchBoxScope("first", "bx-000000000071", "0123456789abcdef0123456789abcdef", done)
	if !r.unavailable {
		t.Fatal("failed scope stop did not close Box admission")
	}
	otherStore := testRecordStore(t)
	other, err := New(Options{DataDir: otherStore.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	router, err := backend.NewRouter("openshell", feed.New(16, nil),
		&independentOpenShellBackend{other}, r)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := router.Get(t.Context(), "open"); err != nil || got == nil || got.Backend != "openshell" {
		t.Fatalf("OpenShell stayed unavailable after Box scope recovery: got=%+v err=%v", got, err)
	}
	if len(stopped) != 2 || stopped[0] != "bx-000000000071" || stopped[1] != "bx-000000000071" ||
		r.records["other"].Phase != "ready" {
		t.Fatalf("recovery stopped the wrong scope: stopped=%v", stopped)
	}
}

func TestBoxFailedExplicitStopRetriesBeforeReopeningAdmission(t *testing.T) {
	store := testRecordStore(t)
	var stopped []string
	r, err := New(Options{DataDir: store.dataDir,
		scopeStopper: func(_ context.Context, id, _, _ string) error {
			stopped = append(stopped, id)
			if id == "bx-000000000081" && len(stopped) == 1 {
				return context.DeadlineExceeded
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []struct{ name, id string }{
		{"first", "bx-000000000081"}, {"other", "bx-000000000082"},
	} {
		live := testRecord(spec.name, spec.id)
		live.Phase = "ready"
		live.ScopeNonce = "0123456789abcdef0123456789abcdef"
		live.ScopeInvocation = "abcdef0123456789abcdef0123456789"
		live.StartedAt = time.Now().UTC()
		if err := store.save(live); err != nil {
			t.Fatal(err)
		}
		r.mu.Lock()
		r.records[live.Name] = live
		r.watchedScopes[live.Name] = scopeIdentity{
			id: live.ID, nonce: live.ScopeNonce, invocation: live.ScopeInvocation,
		}
		r.mu.Unlock()
	}
	if _, err := r.Stop(t.Context(), "first"); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("failed first stop was accepted: %v", err)
	}
	if !r.unavailable || len(stopped) != 1 {
		t.Fatalf("failed stop did not close admission: unavailable=%t stopped=%v", r.unavailable, stopped)
	}
	if got := r.RefreshHold("outside"); got != backend.NotHeld {
		t.Fatalf("recovery did not retry the failed stop: hold=%v stopped=%v", got, stopped)
	}
	if r.unavailable || len(stopped) != 2 || stopped[1] != "bx-000000000081" ||
		r.records["other"].Phase != "ready" {
		t.Fatalf("recovery cleared uncertainty without an exact stop: stopped=%v", stopped)
	}
}

func TestBoxFailedStopMissingRecordRetriesExactScopeBeforeReopening(t *testing.T) {
	store := testRecordStore(t)
	stops := 0
	allowStop := false
	r, err := New(Options{DataDir: store.dataDir,
		scopeStopper: func(context.Context, string, string, string) error {
			stops++
			if !allowStop {
				return context.DeadlineExceeded
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	live := testRecord("held", "bx-000000000091")
	live.Phase = "ready"
	live.ScopeNonce = "0123456789abcdef0123456789abcdef"
	live.ScopeInvocation = "abcdef0123456789abcdef0123456789"
	live.StartedAt = time.Now().UTC()
	if err := store.save(live); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.records[live.Name] = live
	r.watchedScopes[live.Name] = scopeIdentity{
		id: live.ID, nonce: live.ScopeNonce, invocation: live.ScopeInvocation,
	}
	r.mu.Unlock()
	if _, err := r.Stop(t.Context(), live.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("failed stop was accepted: %v", err)
	}
	path, err := store.path(live.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := r.RefreshHold("outside"); got != backend.Unavailable || !r.unavailable || stops != 2 {
		t.Fatalf("missing live record reopened admission: hold=%v unavailable=%t stops=%d", got, r.unavailable, stops)
	}
	allowStop = true
	r.mu.Lock()
	r.recoveryRetryAt = time.Time{}
	r.mu.Unlock()
	if got := r.RefreshHold("outside"); got != backend.NotHeld || r.unavailable || stops != 3 {
		t.Fatalf("missing scope did not recover after exact stop: hold=%v unavailable=%t stops=%d", got, r.unavailable, stops)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].ScopeNonce != "" || loaded.records[0].ScopeInvocation != "" {
		t.Fatalf("stopped scope was not durably reconstructed: %+v", loaded)
	}
}

func TestBoxMissingReadyRecordDoesNotStopWatchedScope(t *testing.T) {
	store := testRecordStore(t)
	stops := 0
	r, err := New(Options{DataDir: store.dataDir, scopeStopper: func(context.Context, string, string, string) error {
		stops++
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first", "second"} {
		id := "bx-000000000098"
		if name == "second" {
			id = "bx-000000000099"
		}
		rec := testRecord(name, id)
		rec.Phase = "ready"
		rec.ScopeNonce = "0123456789abcdef0123456789abcdef"
		rec.ScopeInvocation = "abcdef0123456789abcdef0123456789"
		rec.StartedAt = time.Now().UTC()
		if err := store.save(rec); err != nil {
			t.Fatal(err)
		}
		r.records[name] = rec
		r.watchedScopes[name] = scopeIdentity{id: rec.ID, nonce: rec.ScopeNonce, invocation: rec.ScopeInvocation}
	}
	path, err := store.path("first")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.unavailable = true
	r.mu.Unlock()
	if got := r.RefreshHold("outside"); got != backend.Unavailable || stops != 0 ||
		r.records["first"].Phase != "ready" || r.records["second"].Phase != "ready" {
		t.Fatalf("missing record stopped a watched live scope: hold=%v stops=%d", got, stops)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("missing ready record was reconstructed without a stop: %v", err)
	}
}

func TestBoxFailedStopDoesNotQueueReadersBehindRecovery(t *testing.T) {
	store := testRecordStore(t)
	var stops atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	r, err := New(Options{DataDir: store.dataDir,
		scopeStopper: func(context.Context, string, string, string) error {
			if stops.Add(1) == 2 {
				close(entered)
				<-release
			}
			return context.DeadlineExceeded
		}})
	if err != nil {
		t.Fatal(err)
	}
	live := testRecord("held", "bx-000000000094")
	live.Phase = "ready"
	live.ScopeNonce = "0123456789abcdef0123456789abcdef"
	live.ScopeInvocation = "abcdef0123456789abcdef0123456789"
	live.StartedAt = time.Now().UTC()
	if err := store.save(live); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.records[live.Name] = live
	r.watchedScopes[live.Name] = scopeIdentity{id: live.ID, nonce: live.ScopeNonce, invocation: live.ScopeInvocation}
	r.mu.Unlock()
	if _, err := r.Stop(t.Context(), live.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("failed stop was accepted: %v", err)
	}
	first := make(chan backend.Hold, 1)
	go func() { first <- r.RefreshHold("outside") }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("recovery did not enter the stop")
	}
	second := make(chan backend.Hold, 1)
	go func() { second <- r.RefreshHold("another") }()
	select {
	case got := <-second:
		if got != backend.Unavailable {
			t.Fatalf("concurrent read hold=%v", got)
		}
	case <-time.After(time.Second):
		close(release)
		t.Fatal("concurrent read waited for a stalled scope stop")
	}
	close(release)
	if got := <-first; got != backend.Unavailable {
		t.Fatalf("failed recovery hold=%v", got)
	}
}

func TestBoxAmbiguousScopeWithDamagedPeerBoundsRecoveryReads(t *testing.T) {
	store := testRecordStore(t)
	uncertain := testRecord("held", "bx-000000000095")
	uncertain.Phase = "uncertain"
	uncertain.ScopeNonce = "0123456789abcdef0123456789abcdef"
	if err := store.save(uncertain); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.dir, "peer.json"), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	stops := 0
	r, err := New(Options{DataDir: store.dataDir, scopeStopper: func(context.Context, string, string, string) error {
		stops++
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if stops != 1 || !r.unavailable {
		t.Fatalf("damaged peer did not close admission: stops=%d unavailable=%t", stops, r.unavailable)
	}
	for i := 0; i < 3; i++ {
		if got := r.RefreshHold("outside"); got != backend.Unavailable || stops != 1 {
			t.Fatalf("repeated read retried an ambiguous stop: hold=%v stops=%d", got, stops)
		}
	}
}

func TestBoxFailedStopBoundsRepeatedRecoveryReads(t *testing.T) {
	store := testRecordStore(t)
	stops := 0
	r, err := New(Options{DataDir: store.dataDir,
		scopeStopper: func(context.Context, string, string, string) error {
			stops++
			return context.DeadlineExceeded
		}})
	if err != nil {
		t.Fatal(err)
	}
	live := testRecord("held", "bx-000000000092")
	live.Phase = "ready"
	live.ScopeNonce = "0123456789abcdef0123456789abcdef"
	live.ScopeInvocation = "abcdef0123456789abcdef0123456789"
	live.StartedAt = time.Now().UTC()
	if err := store.save(live); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.records[live.Name] = live
	r.watchedScopes[live.Name] = scopeIdentity{
		id: live.ID, nonce: live.ScopeNonce, invocation: live.ScopeInvocation,
	}
	r.mu.Unlock()
	if _, err := r.Stop(t.Context(), live.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("failed stop was accepted: %v", err)
	}
	if got := r.RefreshHold("outside"); got != backend.Unavailable || stops != 2 {
		t.Fatalf("first recovery was not attempted: hold=%v stops=%d", got, stops)
	}
	if got := r.RefreshHold("outside"); got != backend.Unavailable || stops != 2 {
		t.Fatalf("a repeated read retried the expensive stop: hold=%v stops=%d", got, stops)
	}
	r.mu.Lock()
	r.recoveryRetryAt = time.Time{}
	r.mu.Unlock()
	if got := r.RefreshHold("outside"); got != backend.Unavailable || stops != 3 {
		t.Fatalf("retry did not resume after its bound: hold=%v stops=%d", got, stops)
	}
}

func TestBoxFailedStopSaveRetriesBeforeReopeningAdmission(t *testing.T) {
	for _, mode := range []string{"before", "after"} {
		t.Run(mode, func(t *testing.T) {
			store := testRecordStore(t)
			var r *Runtime
			stops := 0
			runtime, err := New(Options{DataDir: store.dataDir,
				scopeStopper: func(context.Context, string, string, string) error {
					stops++
					if mode == "before" && stops == 1 {
						r.store.dir = filepath.Join(store.dataDir, "missing-record-parent", "records")
					}
					return nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			r = runtime
			live := testRecord("held", "bx-000000000093")
			live.Phase = "ready"
			live.ScopeNonce = "0123456789abcdef0123456789abcdef"
			live.ScopeInvocation = "abcdef0123456789abcdef0123456789"
			live.StartedAt = time.Now().UTC()
			if err := store.save(live); err != nil {
				t.Fatal(err)
			}
			r.mu.Lock()
			r.records[live.Name] = live
			r.watchedScopes[live.Name] = scopeIdentity{
				id: live.ID, nonce: live.ScopeNonce, invocation: live.ScopeInvocation,
			}
			r.mu.Unlock()
			if mode == "after" {
				failed := false
				r.store.afterSave = func(saved *record) error {
					if saved.Phase == "stopped" && !failed {
						failed = true
						return context.DeadlineExceeded
					}
					return nil
				}
			}
			if _, err := r.Stop(t.Context(), live.Name); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
				t.Fatalf("failed save was accepted: %v", err)
			}
			r.store.dir = store.dir
			if got := r.RefreshHold("outside"); got != backend.NotHeld || r.unavailable || stops != 2 {
				t.Fatalf("failed save did not retry exact scope: hold=%v unavailable=%t stops=%d", got, r.unavailable, stops)
			}
		})
	}
}

func TestBoxRunRevokesHelpersBeforeWaitingForRecovery(t *testing.T) {
	store := testRecordStore(t)
	var live atomic.Bool
	live.Store(true)
	observed := make(chan struct{}, 1)
	r, err := New(Options{DataDir: store.dataDir, IngressReady: func() bool {
		ready := live.Load()
		if ready {
			select {
			case observed <- struct{}{}:
			default:
			}
		}
		return ready
	},
		AuditSecret: func(context.Context, string, string, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	const id = "bx-000000000100"
	r.secretMu.Lock()
	r.secrets[id] = activeSecretSession{name: "held", id: id, token: "fixture-helper", generation: 1,
		values: map[string]string{"OPENAI_API_KEY": "fixture-value"}}
	r.secretMu.Unlock()
	r.reloadMu.Lock()
	locked := true
	defer func() {
		if locked {
			r.reloadMu.Unlock()
		}
	}()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	select {
	case <-observed:
	case <-time.After(time.Second):
		t.Fatal("Box runtime did not observe the live listener")
	}
	live.Store(false)
	deadline := time.After(time.Second)
	for {
		r.secretMu.Lock()
		disabled := r.disabled
		r.secretMu.Unlock()
		if disabled {
			break
		}
		select {
		case <-deadline:
			t.Fatal("helper remained valid while shutdown waited for recovery")
		case <-time.After(5 * time.Millisecond):
		}
	}
	if value, ok, err := r.ResolveBoxSecret(t.Context(), "fixture-helper", id, "OPENAI_API_KEY"); err != nil || ok || value != "" {
		t.Fatalf("helper returned a value after ingress loss: ok=%t err=%v", ok, err)
	}
	r.reloadMu.Unlock()
	locked = false
	select {
	case err := <-done:
		t.Fatalf("ingress containment ended the shared runtime before daemon shutdown: %v", err)
	default:
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("ingress loss returned a clean shutdown")
	}
}
