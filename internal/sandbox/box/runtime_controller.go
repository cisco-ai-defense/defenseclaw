// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func sandboxOf(rec *record) *sandboxapi.Sandbox {
	return &sandboxapi.Sandbox{
		Name: rec.Name, ID: rec.ID, Harness: rec.Harness, Phase: rec.Phase,
		Pack: rec.Pack, Profile: rec.Profile, WorkdirMode: rec.Mode,
		Project: rec.Project, Backend: sandboxbackend.Box, Driver: "namespaces",
		CreatedAt: rec.CreatedAt, StartedAt: rec.StartedAt,
	}
}

// Stop closes the same owned cgroup that startup recovery and daemon shutdown
// close. It retains the durable identity and makes every name unavailable if
// either credential revocation, cgroup kill, or the final record save fails.
func (r *Runtime) Stop(ctx context.Context, name string) (*sandboxapi.Sandbox, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.mu.Lock()
	if r.closing || r.uncertainLaunch || r.unavailable || r.failed[name] {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box state cannot be read safely")
	}
	rec := r.records[name]
	if rec == nil {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeNotFound, "Box sandbox %q was not found", name)
	}
	if rec.Phase == "stopped" && rec.ScopeNonce == "" && rec.ScopeInvocation == "" {
		view := sandboxOf(rec)
		r.mu.Unlock()
		return view, nil
	}
	if rec.ScopeNonce == "" || (rec.ScopeInvocation == "" && rec.Phase != "creating" && rec.Phase != "uncertain") {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box scope identity is incomplete")
	}
	copy := *rec
	r.mu.Unlock()
	updated, err := r.stopRecordScope(&copy, "stopped")
	r.mu.Lock()
	r.records[name] = updated
	if err != nil {
		r.unavailable = true
	}
	r.mu.Unlock()
	if err != nil {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box scope could not be verified stopped")
	}
	return sandboxOf(updated), nil
}
