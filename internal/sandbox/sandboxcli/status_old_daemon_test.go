// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"context"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

type olderBackendStatusAPI struct {
	API
	status *sandboxapi.Status
}

func (f *olderBackendStatusAPI) Status(context.Context) (*sandboxapi.Status, error) {
	return f.status, nil
}

func (f *olderBackendStatusAPI) StatusForBackend(context.Context, string) (*sandboxapi.Status, error) {
	// An older daemon ignores the selector and returns its configured default.
	return f.status, nil
}

func TestExplicitBackendExplainsOlderDaemonStatusMismatch(t *testing.T) {
	app := &App{}
	api := &olderBackendStatusAPI{status: &sandboxapi.Status{Enabled: true, Available: true,
		Backend: sandboxbackend.Box, Backends: []string{sandboxbackend.Box, sandboxbackend.OpenShell}}}
	st, err := app.preflight(t.Context(), api, sandboxapi.ReadyRequest{Harness: "codex", Backend: sandboxbackend.OpenShell}, nil)
	if st != nil || err == nil || !strings.Contains(err.Error(), "restart") {
		t.Fatalf("older daemon mismatch lacked a safe restart remedy: status=%+v err=%v", st, err)
	}
}
