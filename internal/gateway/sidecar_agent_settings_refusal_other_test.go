// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
)

// stageRefusalCodexAuthority: off Windows the start takes the Codex version
// and executable from agent_discovery.json, which the fixture writes.
func stageRefusalCodexAuthority(*testing.T, string, string) connector.SetupOpts {
	return connector.SetupOpts{}
}

// republishRefusalCodexAuthority: off Windows agent_discovery.json still
// names Codex, so a re-add needs nothing more.
func republishRefusalCodexAuthority(*testing.T, string, connector.SetupOpts) {}

// ownHookMarker is a text every DefenseClaw hook command the per-user setup
// writes contains: off Windows the hook scripts under the data folder.
func ownHookMarker(dataDir string) string { return filepath.Join(dataDir, "hooks") }
