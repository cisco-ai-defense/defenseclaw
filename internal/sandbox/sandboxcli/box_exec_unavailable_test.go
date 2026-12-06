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
	for _, tty := range []bool{false, true} {
		name := "non-interactive"
		if tty {
			name = "interactive"
		}
		t.Run(name, func(t *testing.T) {
			box := sampleSandbox("box-preview")
			box.Backend = sandboxbackend.Box
			stopped := sampleSandbox("box-stopped")
			stopped.Backend, stopped.Phase = sandboxbackend.Box, "stopped"
			open := sampleSandbox("open-shell")
			open.Backend = sandboxbackend.OpenShell
			legacy := sampleSandbox("older-record") // No backend field meant OpenShell.
			ta := newTestApp(t, "", box, stopped, open, legacy)
			ta.IO.TTY = tty
			for _, sb := range []sandboxapi.Sandbox{box, stopped} {
				err := ta.Exec(bg, ExecOptions{Name: sb.Name, Command: []string{"true"}})
				var refusal *sandboxapi.BackendRefusal
				if !errors.As(err, &refusal) || refusal.Code != sandboxapi.ReasonBackendCapability ||
					!strings.Contains(refusal.Error(), "sandbox exec") ||
					!strings.Contains(refusal.Error(), "Strands Box (preview)") ||
					len(ta.stream.runs) != 0 || len(ta.term.runs) != 0 {
					t.Fatalf("%s reached the OpenShell command path or lacked a named refusal: error=%v stream=%d terminal=%d",
						sb.Name, err, len(ta.stream.runs), len(ta.term.runs))
				}
			}
			for _, sb := range []sandboxapi.Sandbox{open, legacy} {
				ta.ok(t, ta.Exec(bg, ExecOptions{Name: sb.Name, Command: []string{"true"}}))
			}
			if tty && (len(ta.term.runs) != 2 || len(ta.stream.runs) != 0) ||
				!tty && (len(ta.stream.runs) != 2 || len(ta.term.runs) != 0) {
				t.Fatalf("OpenShell and older-record command paths changed: stream=%d terminal=%d",
					len(ta.stream.runs), len(ta.term.runs))
			}
		})
	}
}
