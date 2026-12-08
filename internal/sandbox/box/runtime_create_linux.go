//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"
)

// beginActiveCreate holds the name for the entire prepared transaction,
// including the gaps between its individually durable steps. Discard cannot
// remove a record that the transaction may still launch.
func (r *Runtime) beginActiveCreate(rec *record) error {
	if rec == nil || !rec.valid(rec.Name) {
		return sandboxapi.Errorf(sandboxapi.CodeInvalid, "invalid Box creation record")
	}
	// The orphan sweep serializes its inventory with new reservations without
	// blocking the independent scope-launch recovery lock.
	r.sweepMu.Lock()
	defer r.sweepMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.admissionClosedLocked() || r.unavailable || r.uncertainLaunch {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box records cannot be read safely")
	}
	if r.activeCreates == nil {
		r.activeCreates = map[string]string{}
	}
	if r.activeCreates[rec.Name] != "" {
		return sandboxapi.Errorf(sandboxapi.CodeConflict, "a Box creation is already in progress")
	}
	if r.records[rec.Name] != nil || r.failed[rec.Name] || r.indexHoldsNameLocked(rec.Name) {
		return sandboxapi.Errorf(sandboxapi.CodeConflict, "a Box sandbox with this name already exists")
	}
	r.activeCreates[rec.Name] = rec.ID
	return nil
}

func (r *Runtime) finishActiveCreate(name, id string) {
	r.mu.Lock()
	if r.activeCreates[name] == id {
		delete(r.activeCreates, name)
	}
	r.mu.Unlock()
}

// createPrepared publishes a compiler-produced Box launch in recovery order.
// The name stays held if any later step fails; only an owned scope with a
// durable invocation can produce a ready response. The API Create path must
// resolve admission before calling this transaction; its render callback
// compiles the launch against the reserved private layout.
func (r *Runtime) createPrepared(ctx context.Context, rec *record, render func(context.Context, boxLayout) (compile.Rendered, error),
	credentials map[string]string, scan func(context.Context) ([]workspace.MaskedPath, error)) (*sandboxapi.Sandbox, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if rec == nil || render == nil || len(credentials) == 0 || r.bindings != nil && scan == nil {
		return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "Box launch inputs are incomplete")
	}
	if err := r.beginActiveCreate(rec); err != nil {
		return nil, err
	}
	defer r.finishActiveCreate(rec.Name, rec.ID)
	reserved, err := r.reserveCreatingRecord(rec)
	if err != nil {
		return nil, err
	}
	layout, err := r.prepareLayout(reserved.ID)
	if err != nil {
		return nil, err
	}
	var masks []workspace.MaskedPath
	if scan != nil {
		var maskErr error
		masks, maskErr = scan(ctx)
		if maskErr != nil {
			return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box workspace masks could not be scanned: %v", maskErr)
		}
	}
	if r.bindings != nil {
		spec, specErr := boxIngressSpec(reserved, masks)
		if specErr != nil {
			return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "%v", specErr)
		}
		binding, token, err := r.mintBoxBinding(reserved, spec)
		if err != nil {
			return nil, err
		}
		reserved.BindingID = binding.ID
		// The bearer is served only by the private helper's destination-scoped
		// secret source. It never enters the agent's process environment.
		withBinding := make(map[string]string, len(credentials)+1)
		for name, value := range credentials {
			withBinding[name] = value
		}
		withBinding["DEFENSECLAW_SANDBOX_TOKEN"] = token
		credentials = withBinding
	}
	rendered, err := render(ctx, layout)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(rendered.TOML) == 0 || len(rendered.Policy) == 0 {
		return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "Box policy compilation returned incomplete inputs")
	}
	if err := r.writeRendered(reserved.ID, rendered); err != nil {
		return nil, err
	}
	revokeAfterError := func(cause error) error {
		if revokeErr := r.revokeSecretSession(reserved.ID); revokeErr != nil {
			r.mu.Lock()
			r.unavailable = true
			r.mu.Unlock()
			return errors.Join(cause, revokeErr)
		}
		return cause
	}
	if _, err := r.beginSecretSession(reserved.Name, credentials); err != nil {
		return nil, revokeAfterError(err)
	}
	if err := r.startPreparedBox(ctx, reserved); err != nil {
		return nil, revokeAfterError(err)
	}
	return r.Get(ctx, reserved.Name)
}
