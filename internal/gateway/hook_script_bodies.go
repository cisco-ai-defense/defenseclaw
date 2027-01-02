// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"net/http"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

type hookScriptBodiesContextKey struct{}

// withHookScriptBodies puts the script texts a standalone managed hook read as
// its user (hookpaths.ScriptBodiesHeader) on the request context. Every other
// gateway ignores the header: a per-user gateway reads the files itself, and
// Secure Client has no code_ast lane.
//
// The texts are a claim of the calling process and hold the user's code. They
// may only add findings, and they are never logged, audited or exported; a
// header that does not decode is dropped without a record for the same reason.
func withHookScriptBodies(ctx context.Context, cfg *config.Config, header http.Header) context.Context {
	value := header.Get(hookpaths.ScriptBodiesHeader)
	if value == "" || cfg == nil || cfg.SecureClientIntegration() || ManagedEnterpriseActive() ||
		!cfg.StandaloneEnterprise() || cfg.EffectiveCodeASTMode("") == config.CascadeLaneOff {
		return ctx
	}
	bodies := hookpaths.DecodeScriptBodies(value)
	if bodies == nil {
		return ctx
	}
	return context.WithValue(ctx, hookScriptBodiesContextKey{}, bodies)
}

// hookScriptBodiesFromContext is the script texts of the request by cleaned
// absolute path, nil when the hook sent none. The caller must not change it.
func hookScriptBodiesFromContext(ctx context.Context) map[string]string {
	bodies, _ := ctx.Value(hookScriptBodiesContextKey{}).(map[string]string)
	return bodies
}
