// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import "testing"

// stageRefusalCodexAuthority: off Windows the start takes the Codex version
// and executable from agent_discovery.json, which the fixture writes.
func stageRefusalCodexAuthority(*testing.T, string, string) {}
