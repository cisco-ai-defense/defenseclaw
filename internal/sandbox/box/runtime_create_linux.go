//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// createPrepared publishes a compiler-produced Box launch in recovery order.
// The name stays held if any later step fails; only an owned scope with a
// durable invocation can produce a ready response. The API Create path must
// resolve admission before calling this transaction; its render callback
// compiles the launch against the reserved private layout.
func (r *Runtime) createPrepared(ctx context.Context, rec *record, render func(context.Context, boxLayout) (compile.Rendered, error),
	credentials map[string]string) (*sandboxapi.Sandbox, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if rec == nil || render == nil || len(credentials) == 0 {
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
