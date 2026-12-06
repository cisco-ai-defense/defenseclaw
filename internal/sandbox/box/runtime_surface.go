// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// unsupportedFeature checks ownership before refusing an unimplemented Box
// operation. The router relies on not_found for names no backend holds and
// unavailable when a damaged inventory cannot answer ownership.
func (r *Runtime) unsupportedFeature(ctx context.Context, name, feature string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if name == "" {
		if !r.recordsReadable() {
			return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box records cannot be read safely")
		}
		return sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable, "Box Preview cannot apply %s", feature)
	}
	switch r.Holds(name) {
	case backend.Unavailable:
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box records cannot be read safely")
	case backend.NotHeld:
		return sandboxapi.Errorf(sandboxapi.CodeNotFound, "Box sandbox was not found")
	default:
		return sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable, "Box Preview cannot apply %s", feature)
	}
}

func (r *Runtime) Undo(ctx context.Context, name string, _ sandboxapi.UndoRequest) (*sandboxapi.UndoResponse, error) {
	return nil, r.unsupportedFeature(ctx, name, "workspace undo")
}

func (r *Runtime) Review(ctx context.Context, name string, _ sandboxapi.ReviewRequest) (*sandboxapi.ReviewResponse, error) {
	return nil, r.unsupportedFeature(ctx, name, "workspace review")
}

func (r *Runtime) Accept(ctx context.Context, name string, _ sandboxapi.AcceptRequest) (*sandboxapi.Sandbox, error) {
	return nil, r.unsupportedFeature(ctx, name, "workspace acceptance")
}

func (r *Runtime) RunLog(ctx context.Context, name string, _ int) (*sandboxapi.RunLog, error) {
	return nil, r.unsupportedFeature(ctx, name, "detached run logs")
}

func (r *Runtime) Destinations(ctx context.Context, name string) (*sandboxapi.Destinations, error) {
	return nil, r.unsupportedFeature(ctx, name, "destination history")
}

func (r *Runtime) ReportWorkspace(ctx context.Context, name string, _ sandboxapi.WorkspaceReport) error {
	return r.unsupportedFeature(ctx, name, "copy-mode workspace reports")
}

func (r *Runtime) ReportDisk(ctx context.Context, name string, _ sandboxapi.DiskReport) error {
	return r.unsupportedFeature(ctx, name, "virtual disk reports")
}

func (r *Runtime) Discover(ctx context.Context, name string) (*sandboxapi.DiscoveryResult, error) {
	return nil, r.unsupportedFeature(ctx, name, "AI discovery")
}

func (r *Runtime) Processes(ctx context.Context, name string) (*sandboxapi.ProcessList, error) {
	return nil, r.unsupportedFeature(ctx, name, "process inventory")
}

func (r *Runtime) Approvals(ctx context.Context, name string) ([]sandboxapi.Approval, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if name == "" {
		// Box never owns approvals. Its damaged inventory must not suppress
		// approvals from a separate registered backend in the merged list.
		return []sandboxapi.Approval{}, nil
	}
	if err := r.unsupportedFeature(ctx, name, "interactive approvals"); sandboxapi.IsCode(err, sandboxapi.CodeNotFound) ||
		sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		return nil, err
	}
	return []sandboxapi.Approval{}, nil
}

func (r *Runtime) DecideApproval(ctx context.Context, _ string, _ sandboxapi.ApprovalDecision) (*sandboxapi.ApprovalResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, sandboxapi.Errorf(sandboxapi.CodeNotFound, "Box approval was not found")
}

func (r *Runtime) Unblock(ctx context.Context, req sandboxapi.UnblockRequest) (*sandboxapi.UnblockResponse, error) {
	return nil, r.unsupportedFeature(ctx, req.Sandbox, "egress unblock")
}

func (r *Runtime) PolicyDecision(ctx context.Context, req sandboxapi.PolicyDecisionRequest) (*sandboxapi.PolicyDecisionResponse, error) {
	return nil, r.unsupportedFeature(ctx, req.Sandbox, "policy decisions")
}

func (r *Runtime) PolicyTest(ctx context.Context, req sandboxapi.PolicyTestRequest) (*sandboxapi.PolicyTestResult, error) {
	return nil, r.unsupportedFeature(ctx, req.Sandbox, "policy tests")
}

func (r *Runtime) Explain(ctx context.Context, req sandboxapi.ExplainRequest) (*sandboxapi.Explain, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.Sandbox == "" {
		return nil, sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable, "Box Preview cannot explain an uncreated sandbox")
	}
	return nil, r.unsupportedFeature(ctx, req.Sandbox, "policy explanation")
}

func (r *Runtime) ActivitySince(since uint64, sandbox string) []sandboxapi.ActivityEvent {
	if r.feed == nil {
		return nil
	}
	return r.feed.Since(since, sandbox)
}

func (r *Runtime) SubscribeActivity(since uint64, sandbox string) ([]sandboxapi.ActivityEvent, <-chan sandboxapi.ActivityEvent, func(), bool) {
	if r.feed != nil {
		return r.feed.Subscribe(since, sandbox)
	}
	// A nil cancel distinguishes an unavailable feed from a full subscription
	// pool, for which the shared Feed returns a no-op cancel and ok=false.
	return nil, nil, nil, false
}
