// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// Status reports Box's own record and scope state. A damaged inventory is
// unavailable, and its partial counts are never presented as complete.
func (r *Runtime) Status(ctx context.Context) (*sandboxapi.Status, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	st := &sandboxapi.Status{Enabled: true, Backend: sandboxbackend.Box,
		Backends: []string{sandboxbackend.Box}}
	if r.closing || r.unavailable || r.uncertainLaunch || len(r.failed) != 0 {
		st.Reason = "Box records or scopes cannot be verified"
		return st, nil
	}
	st.Available = true
	st.Sandboxes = len(r.records)
	live := 0
	for _, rec := range r.records {
		if rec.Phase == "ready" {
			st.Running++
		}
		if rec.Phase == "ready" || rec.Phase == "creating" || rec.Phase == "uncertain" || rec.ScopeNonce != "" {
			live++
		}
	}
	st.Live = &live
	return st, nil
}

// List refuses a partial inventory when a record directory or even one
// record could not be read. The router must not mistake an omitted Box name
// for an OpenShell name.
func (r *Runtime) List(ctx context.Context) ([]sandboxapi.Sandbox, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing || r.unavailable || r.uncertainLaunch || len(r.failed) != 0 {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box records cannot be read safely")
	}
	return r.listLocked(), nil
}

// ListKnown is the router's narrow fallback when a scope is uncertain but
// the complete Box name inventory was read. It preserves the uncertain
// record in merged lists without claiming Box itself is available.
func (r *Runtime) ListKnown(ctx context.Context) ([]sandboxapi.Sandbox, bool) {
	return r.knownScopedRecords(ctx)
}

func (r *Runtime) listLocked() []sandboxapi.Sandbox {
	out := make([]sandboxapi.Sandbox, 0, len(r.records))
	for _, rec := range r.records {
		out = append(out, *sandboxOf(rec))
	}
	slices.SortFunc(out, func(a, b sandboxapi.Sandbox) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Get holds an unreadable name as unavailable. It never asks another backend
// to supply a name whose Box record could not be checked.
func (r *Runtime) Get(ctx context.Context, name string) (*sandboxapi.Sandbox, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing || r.unavailable || r.uncertainLaunch || r.failed[name] {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box records cannot be read safely")
	}
	if rec := r.records[name]; rec != nil {
		return sandboxOf(rec), nil
	}
	return nil, sandboxapi.Errorf(sandboxapi.CodeNotFound, "Box sandbox %q was not found", name)
}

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
	if r.activeCreates[name] != "" {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeConflict, "Box launch is still in progress")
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
