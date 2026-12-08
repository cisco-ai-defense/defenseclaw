// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package openshell_test

import (
	"strings"
	"testing"
)

func TestBoxProcessSpawnsAreInTheSandboxInventory(t *testing.T) {
	for _, path := range []string{"box/scope_linux.go", "box/scope_process_linux.go"} {
		why := spawnSites[path]
		if !strings.Contains(why, "Box systemd scope") || !strings.Contains(why, "OpenShell SSH session") {
			t.Errorf("%s is missing a Box process-spawn inventory reason: %q", path, why)
		}
	}
	// The shared scan checks every production spawn site, including new Box files.
	TestOnlyKnownFilesStartProcesses(t)
}
