//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// Delete removes a stopped Box sandbox through the same durable boundary as
// an abandoned create. A live or uncertain scope has to pass the owned-scope
// stop check first; a failed check leaves the name and private state held.
func (r *Runtime) Delete(ctx context.Context, name string, req sandboxapi.DeleteRequest) (*sandboxapi.DeleteResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.KeepSnapshot {
		return nil, sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable,
			"Box Preview cannot keep a workspace snapshot after deletion")
	}
	r.mu.Lock()
	if r.closing || r.unavailable || r.uncertainLaunch || r.failed[name] {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box state cannot be read safely")
	}
	if r.activeCreates[name] != "" {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeConflict, "Box creation is still in progress")
	}
	rec := r.records[name]
	if rec == nil {
		orphanID := ""
		for id, indexed := range r.bindingIndexes {
			if indexed.Name == name {
				orphanID = id
				break
			}
		}
		r.mu.Unlock()
		if orphanID != "" {
			if err := r.deleteIndexedOrphan(ctx, name, orphanID); err != nil {
				return nil, err
			}
			return &sandboxapi.DeleteResponse{Name: name, Deleted: true}, nil
		}
		return nil, sandboxapi.Errorf(sandboxapi.CodeNotFound, "Box sandbox %q was not found", name)
	}
	needsStop := rec.Phase == "ready" || rec.ScopeNonce != "" || rec.ScopeInvocation != ""
	r.mu.Unlock()
	if needsStop {
		if _, err := r.Stop(ctx, name); err != nil {
			return nil, err
		}
	}
	if err := r.removeBoxRecord(name, true); err != nil {
		return nil, err
	}
	return &sandboxapi.DeleteResponse{Name: name, Deleted: true}, nil
}
