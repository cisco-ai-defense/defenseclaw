//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"
)

// Create resolves the same pack and credential floor as the other sandbox
// backend before the durable Box transaction. A renderer is required before
// any name or layout can be reserved; its outputs are published only after
// that reservation and a private layout exist.
func (r *Runtime) Create(ctx context.Context, req sandboxapi.CreateRequest) (*sandboxapi.Sandbox, error) {
	if r.config == nil || r.renderLaunch == nil {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box launch is not configured")
	}
	if !r.ingressLive() {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "shared sandbox ingress is unavailable")
	}
	cfg := r.config()
	admitted, err := r.admitCreate(ctx, cfg, req)
	if err != nil {
		return nil, err
	}
	if err := r.boxUserNamespaceReady(); err != nil {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "%v", err)
	}
	var random [6]byte
	if _, err := io.ReadFull(rand.Reader, random[:]); err != nil {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box sandbox id could not be generated")
	}
	rec := &record{Version: recordVersion, Name: admitted.name,
		ID: fmt.Sprintf("bx-%x", random[:]), Harness: admitted.harness.Name,
		Phase: "creating", Project: admitted.project, Pack: admitted.eff.Pack.Name,
		Profile: admitted.eff.Profile, Mode: admitted.eff.Workspace.Mode,
		Tier: "user", CreatedAt: time.Now().UTC()}
	rec.Options = optionsFromCreate(req)
	rec.RepoPolicyDigest = admitted.repoDigest
	render := func(ctx context.Context, layout boxLayout) (compile.Rendered, error) {
		return r.renderLaunch(ctx, cfg, req, admitted, layout)
	}
	scan := func(ctx context.Context) ([]workspace.MaskedPath, error) {
		masks, err := r.scanBoxMasks(ctx, rec, admitted.eff)
		if err == nil {
			admitted.masked = masks
		}
		return masks, err
	}
	return r.createPrepared(ctx, rec, render, admitted.llm.Credentials, scan)
}
