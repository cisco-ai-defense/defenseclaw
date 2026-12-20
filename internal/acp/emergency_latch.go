// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package acp

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
)

// acpOSSEmergencyLatchPath is the per-user install's Emergency Stop outage
// latch: <data dir>/.emergency-stop (emergencystop.OSSLayout), where the data
// directory is DEFENSECLAW_HOME or ~/.defenseclaw as for every per-user
// command. "" when no home directory resolves.
var acpOSSEmergencyLatchPath = func() string {
	dataDir := strings.TrimSpace(os.Getenv("DEFENSECLAW_HOME"))
	if dataDir == "" {
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return ""
		}
		dataDir = filepath.Join(home, ".defenseclaw")
	}
	return filepath.Join(filepath.Clean(dataDir), latch.OSSFileName)
}
