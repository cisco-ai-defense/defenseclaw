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
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// fake is a Backend that records which method ran for which name.
type fake struct {
	name, prefix string
	mu           sync.Mutex
	held         map[string]bool
	blind        bool     // its records cannot be read
	gen          []string // the names CreateName draws for unnamed creates, in turn
	calls        []string
	createDelay  time.Duration
	run          func(context.Context) error
}

func newFake(name, prefix string, held ...string) *fake {
	f := &fake{name: name, prefix: prefix, held: map[string]bool{}}
	for _, h := range held {
		f.held[h] = true
	}
	return f
}

func (f *fake) Name() string           { return f.name }
func (f *fake) ApprovalPrefix() string { return f.prefix }
func (f *fake) Run(ctx context.Context) error {
	if f.run != nil {
		return f.run(ctx)
	}
	<-ctx.Done()
	return nil
}
func (f *fake) Holds(name string) Hold {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.blind {
		return Unavailable
	}
	if f.held[name] {
		return Held
	}
	return NotHeld
}

// CreateName trims, else draws the next name of gen (the last one again
// once it runs out; gen-<n> with no gen), as a backend generates one for
// an unnamed create.
func (f *fake) CreateName(req sandboxapi.CreateRequest) (string, error) {
	if n := strings.TrimSpace(req.Name); n != "" {
		return n, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.gen) == 0 {
		return fmt.Sprintf("gen-%d", len(f.held)), nil
	}
	n := f.gen[0]
	if len(f.gen) > 1 {
		f.gen = f.gen[1:]
	}
	return n, nil
}
func (f *fake) call(m, name string) {
	f.mu.Lock()
	f.calls = append(f.calls, m+" "+name)
	f.mu.Unlock()
}
func (f *fake) callsOf() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}
func (f *fake) sb(name string) *sandboxapi.Sandbox {
	return &sandboxapi.Sandbox{Name: name, Backend: f.name}
}

func (f *fake) Status(context.Context) (*sandboxapi.Status, error) {
	f.call("Status", "")
	return &sandboxapi.Status{Backend: f.name}, nil
}
func (f *fake) List(context.Context) ([]sandboxapi.Sandbox, error) {
	f.call("List", "")
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []sandboxapi.Sandbox
	for n := range f.held {
		out = append(out, *f.sb(n))
	}
	return out, nil
}
func (f *fake) Get(_ context.Context, n string) (*sandboxapi.Sandbox, error) {
	f.call("Get", n)
	return f.sb(n), nil
}
func (f *fake) Create(_ context.Context, req sandboxapi.CreateRequest) (*sandboxapi.Sandbox, error) {
	f.call("Create", req.Name)
	time.Sleep(f.createDelay)
	name, err := f.CreateName(req)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.held[name] {
		return nil, sandboxapi.Errorf(sandboxapi.CodeConflict, "%s already has %s", f.name, name)
	}
	f.held[name] = true
	return f.sb(name), nil
}
func (f *fake) Delete(_ context.Context, n string, _ sandboxapi.DeleteRequest) (*sandboxapi.DeleteResponse, error) {
	f.call("Delete", n)
	return &sandboxapi.DeleteResponse{}, nil
}
func (f *fake) Stop(_ context.Context, n string) (*sandboxapi.Sandbox, error) {
	f.call("Stop", n)
	return f.sb(n), nil
}
func (f *fake) Start(_ context.Context, n string, _ sandboxapi.StartRequest) (*sandboxapi.Sandbox, error) {
	f.call("Start", n)
	return f.sb(n), nil
}
func (f *fake) Undo(_ context.Context, n string, _ sandboxapi.UndoRequest) (*sandboxapi.UndoResponse, error) {
	f.call("Undo", n)
	return &sandboxapi.UndoResponse{}, nil
}
func (f *fake) Review(_ context.Context, n string, _ sandboxapi.ReviewRequest) (*sandboxapi.ReviewResponse, error) {
	f.call("Review", n)
	return &sandboxapi.ReviewResponse{}, nil
}
func (f *fake) Accept(_ context.Context, n string, _ sandboxapi.AcceptRequest) (*sandboxapi.Sandbox, error) {
	f.call("Accept", n)
	return f.sb(n), nil
}
func (f *fake) RunLog(_ context.Context, n string, _ int) (*sandboxapi.RunLog, error) {
	f.call("RunLog", n)
	return &sandboxapi.RunLog{}, nil
}
func (f *fake) Destinations(_ context.Context, n string) (*sandboxapi.Destinations, error) {
	f.call("Destinations", n)
	return &sandboxapi.Destinations{}, nil
}
func (f *fake) RenderedPolicy(_ context.Context, n string) (*sandboxapi.RenderedPolicy, error) {
	f.call("RenderedPolicy", n)
	return &sandboxapi.RenderedPolicy{Backend: f.name, Sandbox: n}, nil
}
func (f *fake) ReportWorkspace(_ context.Context, n string, _ sandboxapi.WorkspaceReport) error {
	f.call("ReportWorkspace", n)
	return nil
}
func (f *fake) ReportDisk(_ context.Context, n string, _ sandboxapi.DiskReport) error {
	f.call("ReportDisk", n)
	return nil
}
func (f *fake) Discover(_ context.Context, n string) (*sandboxapi.DiscoveryResult, error) {
	f.call("Discover", n)
	return &sandboxapi.DiscoveryResult{}, nil
}
func (f *fake) Processes(_ context.Context, n string) (*sandboxapi.ProcessList, error) {
	f.call("Processes", n)
	return &sandboxapi.ProcessList{}, nil
}
func (f *fake) Approvals(_ context.Context, n string) ([]sandboxapi.Approval, error) {
	f.call("Approvals", n)
	return []sandboxapi.Approval{{ID: f.prefix + "a1", Sandbox: n}}, nil
}
func (f *fake) DecideApproval(_ context.Context, id string, _ sandboxapi.ApprovalDecision) (*sandboxapi.ApprovalResult, error) {
	f.call("DecideApproval", id)
	return &sandboxapi.ApprovalResult{}, nil
}
func (f *fake) Unblock(_ context.Context, req sandboxapi.UnblockRequest) (*sandboxapi.UnblockResponse, error) {
	f.call("Unblock", req.Sandbox)
	return &sandboxapi.UnblockResponse{}, nil
}
func (f *fake) PolicyDecision(_ context.Context, req sandboxapi.PolicyDecisionRequest) (*sandboxapi.PolicyDecisionResponse, error) {
	f.call("PolicyDecision", req.Sandbox)
	return &sandboxapi.PolicyDecisionResponse{}, nil
}
func (f *fake) Explain(_ context.Context, req sandboxapi.ExplainRequest) (*sandboxapi.Explain, error) {
	f.call("Explain", req.Sandbox)
	return &sandboxapi.Explain{}, nil
}
func (f *fake) PolicyTest(_ context.Context, req sandboxapi.PolicyTestRequest) (*sandboxapi.PolicyTestResult, error) {
	f.call("PolicyTest", req.Sandbox)
	return &sandboxapi.PolicyTestResult{}, nil
}
func (f *fake) ActivitySince(uint64, string) []sandboxapi.ActivityEvent {
	f.call("ActivitySince", "")
	return nil
}
func (f *fake) SubscribeActivity(uint64, string) ([]sandboxapi.ActivityEvent, <-chan sandboxapi.ActivityEvent, func(), bool) {
	f.call("SubscribeActivity", "")
	return nil, nil, func() {}, true
}

// feed is the shared activity feed of the router tests.
type feed struct {
	since  []uint64
	closed int
}

func (f *feed) Close() { f.closed++ }

func (f *feed) Since(since uint64, _ string) []sandboxapi.ActivityEvent {
	f.since = append(f.since, since)
	return []sandboxapi.ActivityEvent{{Seq: since + 1}}
}
func (f *feed) Subscribe(since uint64, _ string) ([]sandboxapi.ActivityEvent, <-chan sandboxapi.ActivityEvent, func(), bool) {
	f.since = append(f.since, since)
	return nil, nil, func() {}, true
}
