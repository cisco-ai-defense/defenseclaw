//go:build !windows && !darwin

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "github.com/defenseclaw/defenseclaw/internal/agentquarantine"

func installedSecureClientQuarantineProjection() (agentquarantine.HookProjection, bool) {
	return agentquarantine.HookProjection{}, false
}
