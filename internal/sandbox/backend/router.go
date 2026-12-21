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
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// Router is the Controller over two or more backends: a by-name call goes
// to the backend that holds the name, Create to the request's backend
// (else the configured one) under one lock with the name unique across
// backends, List and Approvals("") merge, approval ids route by prefix,
// and activity comes from the one shared Feed.
type Router struct {
	configured Backend
	backends   []Backend // configured first, then in registration order
	feed       Feed
	createMu   sync.Mutex
	runMu      sync.Mutex
	runStarted bool
	closeOnce  sync.Once
	// emergencyGate is the Emergency Stop gate (SetEmergencyGate), nil
	// while none is installed.
	emergencyGate atomic.Pointer[EmergencyGate]
}

// EmergencyGate reports why Emergency Stop covers a new run of the sandbox
// name of harness (its connector) now, "" when it does not. name is "" for
// a create that names none yet, and harness "" for a start (the backend
// that holds the sandbox knows it, not the router).
type EmergencyGate func(name, harness string) string

// SetEmergencyGate installs (nil removes) the Emergency Stop gate: while it
// covers a sandbox, Create and Start are refused on every backend (Box
// included) with sandboxapi.EmergencyStopRefusal before the backend is
// asked. Stop, Delete and the reads stay open, so a person can still stop
// and pull a sandbox while the stop is engaged.
func (r *Router) SetEmergencyGate(g EmergencyGate) {
	if g == nil {
		r.emergencyGate.Store(nil)
		return
	}
	r.emergencyGate.Store(&g)
}

// emergencyRefusal is the gate's refusal of a new run of name of harness,
// nil while it does not cover it.
func (r *Router) emergencyRefusal(name, harness string) error {
	g := r.emergencyGate.Load()
	if g == nil || *g == nil {
		return nil
	}
	if why := (*g)(name, harness); why != "" {
		return sandboxapi.EmergencyStopRefusal(why)
	}
	return nil
}

var _ Controller = (*Router)(nil)

// Run serves every registered backend concurrently. A normal exit leaves the
// other backends running; a failure cancels them. The shared activity feed
// closes once, after all backend Run calls have returned.
func (r *Router) Run(ctx context.Context) error {
	r.runMu.Lock()
	if r.runStarted {
		r.runMu.Unlock()
		return errors.New("sandbox backend router is already running")
	}
	r.runStarted = true
	r.runMu.Unlock()
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var firstFailure sync.Once
	firstIndex := -1
	errs := make([]error, len(r.backends))
	for i, b := range r.backends {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = b.Run(runCtx)
			if errs[i] != nil {
				firstFailure.Do(func() {
					firstIndex = i
					cancel()
				})
			}
		}()
	}
	wg.Wait()
	r.closeOnce.Do(r.feed.Close)
	if firstIndex < 0 {
		return nil
	}
	// The error that canceled peers stays primary. Their context errors
	// remain available to errors.Is, but cannot hide the initiating failure.
	ordered := []error{errs[firstIndex]}
	for i, err := range errs {
		if i != firstIndex && err != nil {
			ordered = append(ordered, err)
		}
	}
	return errors.Join(ordered...)
}

// NewRouter routes over backends (at least two, distinct names, the
// configured one among them, exactly one with an empty approval prefix, no
// prefix that starts another and none overlapping PlainApprovalStem),
// publishing activity through feed.
func NewRouter(configured string, feed Feed, backends ...Backend) (*Router, error) {
	if len(backends) < 2 {
		return nil, errors.New("sandbox backend router: needs two or more backends (one backend is served unwrapped)")
	}
	if feed == nil {
		return nil, errors.New("sandbox backend router: no activity feed")
	}
	r := &Router{feed: feed}
	seen := map[string]bool{}
	unprefixed := 0
	for _, b := range backends {
		n := b.Name()
		if n == "" || seen[n] {
			return nil, fmt.Errorf("sandbox backend router: backend name %q is empty or registered twice", n)
		}
		seen[n] = true
		p := b.ApprovalPrefix()
		if p == "" {
			unprefixed++
		} else if strings.HasPrefix(p, PlainApprovalStem) || strings.HasPrefix(PlainApprovalStem, p) {
			return nil, fmt.Errorf("sandbox backend router: approval prefix %q of %s overlaps %q, which starts every unprefixed approval id", p, n, PlainApprovalStem)
		}
		for _, o := range backends {
			if o != b && p != "" && strings.HasPrefix(o.ApprovalPrefix(), p) {
				return nil, fmt.Errorf("sandbox backend router: approval prefix %q of %s is a prefix of %s's", p, n, o.Name())
			}
		}
		if n == configured {
			r.configured = b
		}
	}
	if unprefixed != 1 {
		return nil, fmt.Errorf("sandbox backend router: %d backends have unprefixed approval ids, want exactly 1", unprefixed)
	}
	if r.configured == nil {
		return nil, fmt.Errorf("sandbox backend router: the configured backend %q is not registered", configured)
	}
	r.backends = append(r.backends, r.configured)
	for _, b := range backends {
		if b != r.configured {
			r.backends = append(r.backends, b)
		}
	}
	return r, nil
}

func label(b Backend) string {
	if info, ok := sandboxbackend.Lookup(b.Name()); ok {
		return info.Label()
	}
	return b.Name()
}

// RegisteredBackends is the set this router can actually dispatch to, in
// configured-first order. API admission and status use the same set.
func (r *Router) RegisteredBackends() []string {
	names := make([]string, 0, len(r.backends))
	for _, b := range r.backends {
		names = append(names, b.Name())
	}
	return names
}

// SandboxIngressRequired reports whether the selected runtime needs the
// shared hook listener before a new sandbox can be created.
func (r *Router) SandboxIngressRequired(name string) bool {
	b, err := r.named(name)
	return err == nil && backendRequiresIngress(b)
}

func backendRequiresIngress(b Backend) bool {
	required, ok := b.(interface{ RequiresIngress() bool })
	return ok && required.RequiresIngress()
}

// Ready probes the backend selected by this request. The API has already
// resolved an omitted backend from the current configuration, so a stale
// router default cannot redirect the readiness check.
func (r *Router) Ready(ctx context.Context, req sandboxapi.ReadyRequest) (*sandboxapi.Status, error) {
	b := r.configured
	if req.Backend != "" {
		var err error
		b, err = r.named(req.Backend)
		if err != nil {
			return nil, err
		}
	}
	if ready, ok := b.(interface {
		Ready(context.Context, sandboxapi.ReadyRequest) (*sandboxapi.Status, error)
	}); ok {
		return ready.Ready(ctx, req)
	}
	return b.Status(ctx)
}

// StatusForBackend reads the backend selected by the daemon's current
// configuration, which may differ from the router's construction-time default.
func (r *Router) StatusForBackend(ctx context.Context, name string) (*sandboxapi.Status, error) {
	b, err := r.named(name)
	if err != nil {
		return nil, err
	}
	return b.Status(ctx)
}

func unavailable(b Backend) error {
	return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "the %s sandbox records could not be read; try again", label(b))
}

// owner is the backend that holds name. None holds it: the configured
// backend, so its own not_found answers. A backend that cannot read its
// records may hold it too, so while one cannot the call is refused as
// unavailable, even when another backend holds the name: the router
// cannot tell which sandbox the caller means. Two backends that both hold
// it get a conflict, and neither is called, for the same reason.
func (r *Router) owner(name string) (Backend, error) {
	b, _, err := r.ownerWithHold(name)
	return b, err
}

// ownerWithHold also reports whether the returned backend actually owns the
// name. An unknown name uses the default only for its not-found answer.
func (r *Router) ownerWithHold(name string) (Backend, bool, error) {
	var holder, second, blind Backend
	for _, b := range r.backends {
		switch freshHold(b, name) {
		case Held:
			if holder != nil {
				if second == nil {
					second = b
				}
			} else {
				holder = b
			}
		case Unavailable:
			if blind == nil {
				blind = b
			}
		}
	}
	if blind != nil {
		return nil, false, unavailable(blind)
	}
	if second != nil {
		return nil, false, sandboxapi.Errorf(sandboxapi.CodeConflict,
			"%s and %s both have a sandbox named %s, so DefenseClaw acts on neither; remove one of them first", label(holder), label(second), name)
	}
	if holder != nil {
		return holder, true, nil
	}
	return r.configured, false, nil
}

func freshHold(b Backend, name string) Hold {
	hold := b.Holds(name)
	if hold != NotHeld {
		if refresher, ok := b.(interface{ RefreshHold(string) Hold }); ok {
			hold = refresher.RefreshHold(name)
		}
	}
	if hold == Unavailable {
		if scoped, ok := b.(interface{ ExcludesName(string) bool }); ok && scoped.ExcludesName(name) {
			return NotHeld
		}
	}
	return hold
}

type selectedBackendKey struct{}

// WithBackendSelection pins the daemon's current configured backend for one
// unnamed request. Named requests continue to route by record ownership.
func WithBackendSelection(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, selectedBackendKey{}, name)
}

func (r *Router) forRequest(ctx context.Context, name string) (Backend, error) {
	if strings.TrimSpace(name) != "" {
		return r.owner(name)
	}
	if selected, _ := ctx.Value(selectedBackendKey{}).(string); selected != "" {
		return r.named(selected)
	}
	return r.configured, nil
}

func (r *Router) named(name string) (Backend, error) {
	for _, b := range r.backends {
		if b.Name() == name {
			return b, nil
		}
	}
	return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "sandbox backend %q is not set up here", name)
}

// Status is the router's construction-time default status. The gateway
// selects the current configured backend with StatusForBackend and stamps
// the live registered set in its response.
func (r *Router) Status(ctx context.Context) (*sandboxapi.Status, error) {
	return r.configured.Status(ctx)
}

// List merges every backend's sandboxes, ordered by name.
func (r *Router) List(ctx context.Context) ([]sandboxapi.Sandbox, error) {
	var all []sandboxapi.Sandbox
	for _, b := range r.backends {
		l, err := b.List(ctx)
		if sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
			if scoped, ok := b.(interface {
				ListKnown(context.Context) ([]sandboxapi.Sandbox, bool)
			}); ok {
				if known, sound := scoped.ListKnown(ctx); sound {
					l, err = known, nil
				}
			}
		}
		if err != nil {
			return nil, err
		}
		all = append(all, l...)
	}
	slices.SortStableFunc(all, func(a, b sandboxapi.Sandbox) int { return strings.Compare(a.Name, b.Name) })
	return all, nil
}

// generateTries bounds how often an unnamed create draws a new name
// because another backend holds the one it drew.
const generateTries = 8

// Create runs under one lock: the name the chosen backend gives the
// request (CreateName: trimmed, or generated for an unnamed create) must
// be free on every other backend, and every backend must be able to read
// its records, before that backend creates it under exactly that name.
func (r *Router) Create(ctx context.Context, req sandboxapi.CreateRequest) (*sandboxapi.Sandbox, error) {
	if err := r.emergencyRefusal(strings.TrimSpace(req.Name), req.Harness); err != nil {
		return nil, err
	}
	target := r.configured
	if req.Backend != "" {
		t, err := r.named(req.Backend)
		if err != nil {
			return nil, err
		}
		target = t
	}
	r.createMu.Lock()
	defer r.createMu.Unlock()
	generated := strings.TrimSpace(req.Name) == ""
	for try := 1; ; try++ {
		name, err := target.CreateName(req)
		if err != nil {
			return nil, err
		}
		holder, err := r.heldElsewhere(target, name)
		if err != nil {
			return nil, err
		}
		if holder == nil {
			req.Name = name
			// The name is final now: a directive that names this
			// sandbox refuses it too.
			if err := r.emergencyRefusal(name, req.Harness); err != nil {
				return nil, err
			}
			return target.Create(ctx, req)
		}
		if !generated || try == generateTries {
			return nil, sandboxapi.Errorf(sandboxapi.CodeConflict, "a %s sandbox named %s already exists; choose another name", label(holder), name)
		}
	}
}

// heldElsewhere is a backend other than target that holds name, or an
// unavailable error when some backend cannot read its records. The
// target's own hold is left to its Create, which refuses its own names.
func (r *Router) heldElsewhere(target Backend, name string) (Backend, error) {
	var holder Backend
	for _, b := range r.backends {
		hold := freshHold(b, name)
		switch hold {
		case Unavailable:
			return nil, unavailable(b)
		case Held:
			if b != target && holder == nil {
				holder = b
			}
		}
	}
	return holder, nil
}

func (r *Router) Get(ctx context.Context, name string) (*sandboxapi.Sandbox, error) {
	b, err := r.owner(name)
	if err != nil {
		return nil, err
	}
	return b.Get(ctx, name)
}

func (r *Router) Delete(ctx context.Context, name string, req sandboxapi.DeleteRequest) (*sandboxapi.DeleteResponse, error) {
	b, err := r.owner(name)
	if err != nil {
		return nil, err
	}
	return b.Delete(ctx, name, req)
}

func (r *Router) Stop(ctx context.Context, name string) (*sandboxapi.Sandbox, error) {
	b, err := r.owner(name)
	if err != nil {
		return nil, err
	}
	return b.Stop(ctx, name)
}

func (r *Router) Start(ctx context.Context, name string, req sandboxapi.StartRequest) (*sandboxapi.Sandbox, error) {
	if !req.RefreshOnly {
		if err := r.emergencyRefusal(name, ""); err != nil {
			return nil, err
		}
	}
	b, err := r.owner(name)
	if err != nil {
		return nil, err
	}
	return b.Start(ctx, name, req)
}

func (r *Router) Undo(ctx context.Context, name string, req sandboxapi.UndoRequest) (*sandboxapi.UndoResponse, error) {
	b, err := r.owner(name)
	if err != nil {
		return nil, err
	}
	return b.Undo(ctx, name, req)
}

func (r *Router) Review(ctx context.Context, name string, req sandboxapi.ReviewRequest) (*sandboxapi.ReviewResponse, error) {
	b, err := r.owner(name)
	if err != nil {
		return nil, err
	}
	return b.Review(ctx, name, req)
}

func (r *Router) Accept(ctx context.Context, name string, req sandboxapi.AcceptRequest) (*sandboxapi.Sandbox, error) {
	b, err := r.owner(name)
	if err != nil {
		return nil, err
	}
	return b.Accept(ctx, name, req)
}

func (r *Router) RunLog(ctx context.Context, name string, lines int) (*sandboxapi.RunLog, error) {
	b, err := r.owner(name)
	if err != nil {
		return nil, err
	}
	return b.RunLog(ctx, name, lines)
}

func (r *Router) Destinations(ctx context.Context, name string) (*sandboxapi.Destinations, error) {
	b, err := r.owner(name)
	if err != nil {
		return nil, err
	}
	return b.Destinations(ctx, name)
}

func (r *Router) RenderedPolicy(ctx context.Context, name string) (*sandboxapi.RenderedPolicy, error) {
	b, err := r.owner(name)
	if err != nil {
		return nil, err
	}
	return b.RenderedPolicy(ctx, name)
}

func (r *Router) ReportWorkspace(ctx context.Context, name string, report sandboxapi.WorkspaceReport) error {
	b, err := r.owner(name)
	if err != nil {
		return err
	}
	return b.ReportWorkspace(ctx, name, report)
}

func (r *Router) ReportDisk(ctx context.Context, name string, report sandboxapi.DiskReport) error {
	b, err := r.owner(name)
	if err != nil {
		return err
	}
	return b.ReportDisk(ctx, name, report)
}

func (r *Router) Discover(ctx context.Context, name string) (*sandboxapi.DiscoveryResult, error) {
	b, err := r.owner(name)
	if err != nil {
		return nil, err
	}
	return b.Discover(ctx, name)
}

func (r *Router) Processes(ctx context.Context, name string) (*sandboxapi.ProcessList, error) {
	b, err := r.owner(name)
	if err != nil {
		return nil, err
	}
	return b.Processes(ctx, name)
}

// Approvals of one sandbox come from its backend; with no sandbox, every
// backend's approvals are merged.
func (r *Router) Approvals(ctx context.Context, sandbox string) ([]sandboxapi.Approval, error) {
	if sandbox != "" {
		b, err := r.owner(sandbox)
		if err != nil {
			return nil, err
		}
		return b.Approvals(ctx, sandbox)
	}
	var all []sandboxapi.Approval
	for _, b := range r.backends {
		l, err := b.Approvals(ctx, "")
		if err != nil {
			return nil, err
		}
		all = append(all, l...)
	}
	return all, nil
}

// DecideApproval goes to the backend whose approval prefix starts id, else
// to the backend whose ids carry none.
func (r *Router) DecideApproval(ctx context.Context, id string, d sandboxapi.ApprovalDecision) (*sandboxapi.ApprovalResult, error) {
	var plain Backend
	for _, b := range r.backends {
		p := b.ApprovalPrefix()
		if p == "" {
			plain = b
		} else if strings.HasPrefix(id, p) {
			return b.DecideApproval(ctx, id, d)
		}
	}
	return plain.DecideApproval(ctx, id, d)
}

func (r *Router) Unblock(ctx context.Context, req sandboxapi.UnblockRequest) (*sandboxapi.UnblockResponse, error) {
	b, err := r.forRequest(ctx, req.Sandbox)
	if err != nil {
		return nil, err
	}
	return b.Unblock(ctx, req)
}

func (r *Router) PolicyDecision(ctx context.Context, req sandboxapi.PolicyDecisionRequest) (*sandboxapi.PolicyDecisionResponse, error) {
	b, err := r.forRequest(ctx, req.Sandbox)
	if err != nil {
		return nil, err
	}
	return b.PolicyDecision(ctx, req)
}

func (r *Router) PolicyTest(ctx context.Context, req sandboxapi.PolicyTestRequest) (*sandboxapi.PolicyTestResult, error) {
	b, err := r.forRequest(ctx, req.Sandbox)
	if err != nil {
		return nil, err
	}
	return b.PolicyTest(ctx, req)
}

// Explain of a sandbox goes to its backend; otherwise to the request's
// backend, else the configured one.
func (r *Router) Explain(ctx context.Context, req sandboxapi.ExplainRequest) (*sandboxapi.Explain, error) {
	var (
		b   Backend
		err error
	)
	switch {
	case req.Sandbox != "":
		var held bool
		b, held, err = r.ownerWithHold(req.Sandbox)
		if err == nil && req.Backend != "" && b.Name() != req.Backend {
			if held {
				return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid,
					"sandbox %q belongs to %s, not %s", req.Sandbox, label(b), req.Backend)
			}
			b, err = r.named(req.Backend)
		}
	case req.Backend != "":
		b, err = r.named(req.Backend)
	default:
		b = r.configured
	}
	if err != nil {
		return nil, err
	}
	ex, err := b.Explain(ctx, req)
	if ex != nil && ex.Backend == "" {
		ex.Backend = b.Name()
	}
	return ex, err
}

func (r *Router) ActivitySince(since uint64, sandbox string) []sandboxapi.ActivityEvent {
	return r.feed.Since(since, sandbox)
}

func (r *Router) SubscribeActivity(since uint64, sandbox string) ([]sandboxapi.ActivityEvent, <-chan sandboxapi.ActivityEvent, func(), bool) {
	return r.feed.Subscribe(since, sandbox)
}
