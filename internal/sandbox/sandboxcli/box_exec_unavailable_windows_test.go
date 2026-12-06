//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

type boxExecWindowsAPI struct {
	API
	sandbox sandboxapi.Sandbox
	gets    int
	status  int
}

func (a *boxExecWindowsAPI) Get(context.Context, string) (*sandboxapi.Sandbox, error) {
	a.gets++
	return &a.sandbox, nil
}

func (a *boxExecWindowsAPI) Status(context.Context) (*sandboxapi.Status, error) {
	a.status++
	return nil, errors.New("a Box exec must refuse before the OpenShell gateway lookup")
}

func TestBoxExecWindowsRefusesBeforeOpenShellTransport(t *testing.T) {
	for _, tty := range []bool{false, true} {
		api := &boxExecWindowsAPI{sandbox: sandboxapi.Sandbox{
			Name: "box-preview", Backend: sandboxbackend.Box, Phase: "ready",
		}}
		cfg := config.DefaultConfig()
		cfg.DataDir = t.TempDir()
		app := &App{API: api, Cfg: cfg, IO: IO{
			In: strings.NewReader(""), Out: io.Discard, Err: io.Discard, TTY: tty,
		}}
		err := app.Exec(context.Background(), ExecOptions{Name: api.sandbox.Name, Command: []string{"true"}})
		var refusal *sandboxapi.BackendRefusal
		if !errors.As(err, &refusal) || refusal.Code != sandboxapi.ReasonBackendCapability ||
			api.gets != 1 || api.status != 0 {
			t.Fatalf("Box command did not refuse before transport: tty=%t error=%v get=%d status=%d",
				tty, err, api.gets, api.status)
		}
	}
}
