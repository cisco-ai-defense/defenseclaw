// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"strings"
	"testing"
)

func TestBoxDiscardRecoveryHelpDoesNotImplyAFileArgument(t *testing.T) {
	help := newSandboxSetupCmd().UsageString()
	for _, line := range strings.Split(help, "\n") {
		if !strings.Contains(line, "--discard-recovery") {
			continue
		}
		if strings.Contains(line, "--discard-recovery config.yaml.v9.bak") {
			t.Fatalf("boolean discard-recovery switch implies a file argument: %q", line)
		}
		return
	}
	t.Fatal("discard-recovery switch is absent from setup help")
}
