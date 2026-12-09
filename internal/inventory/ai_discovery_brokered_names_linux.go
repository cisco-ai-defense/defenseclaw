// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package inventory

import "github.com/defenseclaw/defenseclaw/internal/inventory/brokeredhomes"

const (
	maxBrokeredFileBytes        = brokeredhomes.MaxBrokeredFileBytes
	maxBrokeredYAMLTOMLBytes    = brokeredhomes.MaxBrokeredYAMLTOMLBytes
	maxBrokeredClaudeStateBytes = brokeredhomes.MaxBrokeredClaudeStateBytes
	maxBrokeredHomeReadBytes    = brokeredhomes.MaxBrokeredHomeReadBytes
	maxBrokeredReadBytes        = brokeredhomes.MaxBrokeredReadBytes
	maxBrokeredHomeReplyBytes   = brokeredhomes.MaxBrokeredHomeReplyBytes
	maxBrokeredReplyBytes       = brokeredhomes.MaxBrokeredReplyBytes
)

func parseMCPConfigBytesForNames(shape, source string, data []byte, limit int) (names []string, truncated bool, err error) {
	return brokeredhomes.ParseMCPConfigBytesForNames(shape, source, data, limit)
}

func parseClaudeDiscoveryStateNames(raw []byte, limit int) (servers []string, truncated bool, err error) {
	return brokeredhomes.ParseClaudeDiscoveryStateNames(raw, limit)
}
