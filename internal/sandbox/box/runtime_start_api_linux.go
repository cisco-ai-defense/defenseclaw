//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// Start rechecks policy and credentials before reusing a stopped Box identity.
// A fresh creating intent is durable before any rendered input or scope is
// prepared; a failed start retains the name for explicit recovery.
func (r *Runtime) Start(ctx context.Context, name string, req sandboxapi.StartRequest) (*sandboxapi.Sandbox, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.config == nil || r.renderLaunch == nil {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box launch is not configured")
	}
	if req.NoSnapshot || req.NewSnapshot || req.EndVM {
		return nil, sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable, "Box Preview cannot apply this start override")
	}
	r.mu.Lock()
	if r.closing || r.unavailable || r.uncertainLaunch || len(r.failed) != 0 || r.activeCreates[name] != "" {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box state cannot be read safely")
	}
	current := r.records[name]
	if current == nil {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeNotFound, "Box sandbox was not found")
	}
	prior := *current
	r.mu.Unlock()
	if prior.Phase != "stopped" || prior.ScopeNonce != "" || prior.ScopeInvocation != "" {
		return nil, sandboxapi.Errorf(sandboxapi.CodeConflict, "Box scope must be verified stopped before start")
	}
	cfg := r.config()
	createReq := sandboxapi.CreateRequest{Name: prior.Name, Backend: sandboxbackend.Box,
		Harness: prior.Harness, Project: prior.Project, Pack: prior.Pack, Profile: prior.Profile, LLM: req.LLM}
	admitted, err := r.admitCreate(ctx, cfg, createReq)
	if err != nil {
		return nil, err
	}
	if admitted.name != prior.Name || admitted.project != prior.Project ||
		admitted.eff.Pack.Name != prior.Pack || admitted.eff.Profile != prior.Profile ||
		admitted.eff.Workspace.Mode != prior.Mode {
		return nil, sandboxapi.Errorf(sandboxapi.CodeConflict, "Box policy or project changed since creation")
	}
	reserved, err := r.reserveRestartRecord(&prior)
	if err != nil {
		return nil, err
	}
	defer r.finishActiveCreate(reserved.Name, reserved.ID)
	if err := r.revokeSecretSession(reserved.ID); err != nil {
		r.mu.Lock()
		r.unavailable = true
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box previous helper credential could not be revoked")
	}
	layout, err := r.existingLayout(reserved.ID)
	if err != nil {
		return nil, err
	}
	rendered, err := r.renderLaunch(ctx, cfg, createReq, admitted, layout)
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
	if _, err := r.beginSecretSession(reserved.Name, admitted.llm.Credentials); err != nil {
		return nil, revokeAfterError(err)
	}
	if err := r.startPreparedBox(ctx, reserved); err != nil {
		return nil, revokeAfterError(err)
	}
	return r.Get(ctx, reserved.Name)
}

func (r *Runtime) reserveRestartRecord(prior *record) (*record, error) {
	if prior == nil || !prior.valid(prior.Name) || prior.Phase != "stopped" ||
		prior.ScopeNonce != "" || prior.ScopeInvocation != "" {
		return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "invalid Box restart record")
	}
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.mu.Lock()
	if r.closing || r.unavailable || r.uncertainLaunch || len(r.failed) != 0 ||
		r.activeCreates[prior.Name] != "" {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box state cannot be read safely")
	}
	current := r.records[prior.Name]
	if current == nil || *current != *prior {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeConflict, "Box state changed before start")
	}
	reserved := *prior
	reserved.Phase = "creating"
	reserved.StartedAt = time.Time{}
	reserved.persisted = false
	r.records[prior.Name] = &reserved
	r.activeCreates[prior.Name] = prior.ID
	r.mu.Unlock()
	if err := r.store.save(&reserved); err != nil {
		r.mu.Lock()
		r.unavailable = true
		r.mu.Unlock()
		r.finishActiveCreate(prior.Name, prior.ID)
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box restart intent could not be saved")
	}
	r.mu.Lock()
	reserved.persisted = true
	r.mu.Unlock()
	result := reserved
	return &result, nil
}

// existingLayout accepts only the original private tree. Start never makes
// a missing tree in place because that would silently lose prior state.
func (r *Runtime) existingLayout(id string) (boxLayout, error) {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	if !validBoxID(id) || !r.hasCreatingID(id) || !noLinkedComponents(r.boxRoot) ||
		safefile.ValidatePrivateDirectory(filepath.Dir(r.boxRoot)) != nil {
		return boxLayout{}, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box layout cannot be read safely")
	}
	base := filepath.Join(r.boxRoot, id)
	layout := boxLayout{Root: base, View: filepath.Join(base, "view"),
		AgentHome: filepath.Join(base, "agent", "home"), AgentBin: filepath.Join(base, "agent", "bin"),
		HookFailures: filepath.Join(base, "agent", "hook-failures"),
		Private:      filepath.Join(base, "private"), Telemetry: filepath.Join(base, "private", "telemetry")}
	for _, dir := range []string{r.boxRoot, base, layout.View, filepath.Join(base, "agent"),
		layout.AgentHome, layout.AgentBin, layout.HookFailures, layout.Private, layout.Telemetry} {
		if !noLinkedComponents(dir) || safefile.ValidatePrivateDirectory(dir) != nil {
			return boxLayout{}, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box layout is missing or not private")
		}
	}
	return layout, nil
}
