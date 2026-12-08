// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package sandboxcli

import (
	"context"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

type selectedStatusAPI struct {
	API
	initial, selected *sandboxapi.Status
	selectedErr       error
	called            string
}

func (f *selectedStatusAPI) Status(context.Context) (*sandboxapi.Status, error) {
	return f.initial, nil
}

func (f *selectedStatusAPI) StatusForBackend(_ context.Context, name string) (*sandboxapi.Status, error) {
	f.called = name
	return f.selected, f.selectedErr
}

func TestPreflightUsesTheRequestedRegisteredRuntime(t *testing.T) {
	ta := newTestApp(t, "")
	api := &selectedStatusAPI{
		initial: &sandboxapi.Status{Enabled: true, Backend: sandboxbackend.Box,
			Backends: []string{sandboxbackend.Box, sandboxbackend.OpenShell}, Reason: "Box records unavailable"},
		selected: &sandboxapi.Status{Enabled: true, Available: true, Backend: sandboxbackend.OpenShell,
			Backends: []string{sandboxbackend.Box, sandboxbackend.OpenShell}},
	}
	st, err := ta.preflight(t.Context(), api, sandboxapi.ReadyRequest{Harness: "codex", Backend: sandboxbackend.OpenShell}, nil)
	if err != nil || st == nil || !st.Available || st.Backend != sandboxbackend.OpenShell || api.called != sandboxbackend.OpenShell {
		t.Fatalf("healthy explicit runtime was blocked by unhealthy default: status=%+v call=%q error=%v", st, api.called, err)
	}
}

func TestPreflightRefusesAnUnregisteredImplicitDefault(t *testing.T) {
	ta := newTestApp(t, "")
	api := &selectedStatusAPI{
		initial: &sandboxapi.Status{Enabled: true, Available: true, Backend: sandboxbackend.Box,
			Backends: []string{sandboxbackend.OpenShell}},
		selectedErr: sandboxapi.Errorf(sandboxapi.CodeBackendUnsupported, "Box is not set up"),
	}
	if st, err := ta.preflight(t.Context(), api, sandboxapi.ReadyRequest{Harness: "claudecode"}, nil); err == nil || st != nil || api.called != sandboxbackend.Box {
		t.Fatalf("unregistered implicit Box default used OpenShell availability: status=%+v call=%q error=%v", st, api.called, err)
	}
}
