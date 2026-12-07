//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"errors"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandboxruntime"
)

func TestBoxPerRunFilesCannotUseOpenShellImageRenderer(t *testing.T) {
	layout := &SandboxRenderLayout{
		HookDir: "/box/agent/bin/hooks", HomeDir: "/box/agent/home",
		HookLogDir: "/box/agent/hook-failures", Workspace: "/work/project",
	}
	for _, tc := range []struct {
		name, version string
		provider      SandboxRunConfigProvider
	}{
		{"claudecode", "2.1.156", NewClaudeCodeConnector()},
		{"codex", "0.146.0", NewCodexConnector()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := SandboxRenderTarget{
				Ingress:      &SandboxIngress{Runtime: sandboxruntime.Box, Port: 18971},
				AgentVersion: tc.version, Layout: layout,
			}
			files, err := tc.provider.SandboxRunFiles(target, SandboxRunConfig{Safe: true})
			if !errors.Is(err, ErrBoxPerRunRenderer) {
				t.Fatalf("Box per-run files were not refused by the Box renderer guard: %d outputs, err=%v", len(files), err)
			}
		})
	}
}
