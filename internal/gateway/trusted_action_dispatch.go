// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "github.com/defenseclaw/defenseclaw/internal/actionfacts"

// trustedCommandFieldName is whether the reader reads name as the command:
// the reader decides, so its aliases cannot drift from this check
// (substrate-1:GAP-1132, the GAP-1128 class).
func trustedCommandFieldName(name string) bool {
	field, known := actionfacts.ReadArgumentField(name)
	return known && field == "command"
}
