//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"errors"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func TestBoxExecRefusesBeforeOpenShellCommand(t *testing.T) {
	box := sampleSandbox("box-preview")
	box.Backend = sandboxbackend.Box
	open := sampleSandbox("open-shell")
	open.Backend = sandboxbackend.OpenShell
	ta := newTestApp(t, "", box, open)
	ta.IO.TTY = false
	err := ta.Exec(bg, ExecOptions{Name: box.Name, Command: []string{"true"}})
	var refusal *sandboxapi.BackendRefusal
	if !errors.As(err, &refusal) || refusal.Code != sandboxapi.ReasonBackendCapability ||
		!strings.Contains(refusal.Error(), "sandbox exec") ||
		!strings.Contains(refusal.Error(), "Strands Box (preview)") ||
		len(ta.stream.runs) != 0 {
		t.Fatalf("Box exec reached the OpenShell command path or lacked a named refusal: error=%v runs=%d", err, len(ta.stream.runs))
	}
	ta.ok(t, ta.Exec(bg, ExecOptions{Name: open.Name, Command: []string{"true"}}))
	if len(ta.stream.runs) != 1 {
		t.Fatalf("OpenShell exec did not retain its command path: runs=%d", len(ta.stream.runs))
	}
}
