//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

type Runtime struct {
	runtimeCore
	sweepMu sync.Mutex
	// scopeAbsence is a test seam. Production proves a missing record's
	// deterministic systemd unit and cgroup are both absent before cleanup.
	scopeAbsence func(context.Context, string) error
	// Nil uses the production pin verifier and delegated scope starter.
	boxPinVerifier func(string, string, string, string) error
	scopeStarter   func(context.Context, string, string, []string) (string, <-chan error, error)
	// Nil reads the host kernel control. Tests inject a reader to prove a
	// malformed or unreadable AppArmor state refuses before any launch path.
	appArmorRead func(string) ([]byte, error)
	// renderLaunch is the integration seam for the host-validated workspace,
	// hook artifacts and compiler. A missing renderer refuses before reserve.
	renderLaunch func(context.Context, *config.Config, sandboxapi.CreateRequest, createAdmission, boxLayout) (compile.Rendered, error)
}

var _ backend.Backend = (*Runtime)(nil)
