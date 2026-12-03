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

// Package backend is the seam between the sandbox REST API and the sandbox
// backends (OpenShell, Strands Box). Controller is what the API serves;
// Backend is one backend behind the Router, which the gateway uses only
// when more than one backend is registered (with one, the gateway serves
// that backend's own controller, unwrapped).
package backend

import (
	"context"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// Controller is the sandbox service behind the sandbox REST API
// (/api/v1/sandbox/...). Errors are *sandboxapi.Error; anything else is
// reported as internal.
type Controller interface {
	Status(ctx context.Context) (*sandboxapi.Status, error)
	List(ctx context.Context) ([]sandboxapi.Sandbox, error)
	Get(ctx context.Context, name string) (*sandboxapi.Sandbox, error)
	Create(ctx context.Context, req sandboxapi.CreateRequest) (*sandboxapi.Sandbox, error)
	Delete(ctx context.Context, name string, req sandboxapi.DeleteRequest) (*sandboxapi.DeleteResponse, error)
	Stop(ctx context.Context, name string) (*sandboxapi.Sandbox, error)
	Start(ctx context.Context, name string, req sandboxapi.StartRequest) (*sandboxapi.Sandbox, error)
	Undo(ctx context.Context, name string, req sandboxapi.UndoRequest) (*sandboxapi.UndoResponse, error)
	Review(ctx context.Context, name string, req sandboxapi.ReviewRequest) (*sandboxapi.ReviewResponse, error)
	// Accept records that the user kept the changes on top of a stopped
	// mounted sandbox's snapshot, so its next start takes a new one.
	Accept(ctx context.Context, name string, req sandboxapi.AcceptRequest) (*sandboxapi.Sandbox, error)
	// RunLog returns the log of the latest detached run the daemon kept
	// when it stopped the sandbox (its last lines lines; 0: all of it).
	RunLog(ctx context.Context, name string, lines int) (*sandboxapi.RunLog, error)
	// Destinations returns what the sandbox reached or tried to reach, by
	// host and kind (model provider, shadow AI, ...).
	Destinations(ctx context.Context, name string) (*sandboxapi.Destinations, error)
	// RenderedPolicy is the backend-native policy one of this daemon's
	// sandboxes runs with now (policy show --rendered).
	RenderedPolicy(ctx context.Context, name string) (*sandboxapi.RenderedPolicy, error)
	// ReportWorkspace records a copy-mode workspace step the CLI ran.
	ReportWorkspace(ctx context.Context, name string, report sandboxapi.WorkspaceReport) error
	// ReportDisk names in the feed a filling MicroVM disk a session found.
	ReportDisk(ctx context.Context, name string, report sandboxapi.DiskReport) error
	// Discover runs the AI discovery of a ready sandbox now.
	Discover(ctx context.Context, name string) (*sandboxapi.DiscoveryResult, error)
	// Processes returns a sandbox's process tree (empty while it is off).
	Processes(ctx context.Context, name string) (*sandboxapi.ProcessList, error)
	Approvals(ctx context.Context, sandbox string) ([]sandboxapi.Approval, error)
	DecideApproval(ctx context.Context, id string, d sandboxapi.ApprovalDecision) (*sandboxapi.ApprovalResult, error)
	Unblock(ctx context.Context, req sandboxapi.UnblockRequest) (*sandboxapi.UnblockResponse, error)
	PolicyDecision(ctx context.Context, req sandboxapi.PolicyDecisionRequest) (*sandboxapi.PolicyDecisionResponse, error)
	Explain(ctx context.Context, req sandboxapi.ExplainRequest) (*sandboxapi.Explain, error)
	// PolicyTest judges destinations with a sandbox's egress policy.
	PolicyTest(ctx context.Context, req sandboxapi.PolicyTestRequest) (*sandboxapi.PolicyTestResult, error)
	// ActivitySince returns buffered activity after since.
	ActivitySince(since uint64, sandbox string) []sandboxapi.ActivityEvent
	// SubscribeActivity returns buffered activity after since and a
	// channel of later events; cancel ends the subscription. ok is false
	// when too many streams are open.
	SubscribeActivity(since uint64, sandbox string) (backlog []sandboxapi.ActivityEvent, events <-chan sandboxapi.ActivityEvent, cancel func(), ok bool)
}

// Hold is a backend's answer about one sandbox name.
type Hold int

const (
	// NotHeld: none of the backend's records (or creates in flight)
	// holds the name.
	NotHeld Hold = iota
	// Held: a record, a record file that failed to load, an adopted
	// sandbox or a create in flight holds the name.
	Held
	// Unavailable: the backend could not read its records at all, so it
	// cannot say; every name counts as held and a create is refused with a
	// retryable error.
	Unavailable
)

// Backend is one sandbox backend behind the Router.
type Backend interface {
	Controller
	// Run serves this backend until its context ends or it stops. The
	// router keeps the shared feed open until every backend Run returns.
	Run(context.Context) error
	// Name is the backend's sandbox.backend value (sandboxbackend table).
	Name() string
	// Holds answers from what the backend keeps in memory: the records it
	// loaded at construction, the sandboxes it created or adopted since
	// (an adopted sandbox without a record holds its name too) and its
	// creates in flight. It never asks its gateway, so it answers the
	// same while that gateway is down, and it never waits for a reconcile.
	Holds(name string) Hold
	// ApprovalPrefix starts every approval id of this backend; "" for the
	// one backend whose ids carry none (OpenShell's ids, unchanged), which
	// all start with PlainApprovalStem.
	ApprovalPrefix() string
	// CreateName is the name Create gives req: its name with the spaces
	// around it trimmed, else (an unnamed create) a newly generated one.
	// The router checks that name on every backend and creates under it,
	// so a name stays unique across backends whatever form the caller
	// sent. An error refuses the create before anything is made.
	CreateName(req sandboxapi.CreateRequest) (string, error)
}

// PlainApprovalStem starts every approval id of the backend whose ids
// carry no prefix (OpenShell's ap_<hex>), so no backend's prefix may
// overlap it.
const PlainApprovalStem = "ap_"

// Feed is the one activity feed every backend publishes into, so one
// cursor (one sequence) covers them all (internal/sandbox/feed).
type Feed interface {
	Since(seq uint64, sandbox string) []sandboxapi.ActivityEvent
	Subscribe(since uint64, sandbox string) (backlog []sandboxapi.ActivityEvent, events <-chan sandboxapi.ActivityEvent, cancel func(), ok bool)
	Close()
}
