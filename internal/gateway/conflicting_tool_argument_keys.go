// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// conflictingToolArgumentField is the field an argument key names for the
// conflicting tool argument check; reader aliases come from actionfacts so
// the two cannot drift (substrate-1:GAP-1128).
func conflictingToolArgumentField(key string) (string, bool) {
	if field, known := actionfacts.ReadArgumentField(key); known {
		return field, true
	}
	field := strings.ToLower(key)
	switch field {
	case "old_string", "oldstring", "old-string", "old_str":
		return "old_string", true
	case "new_string", "newstring", "new-string", "new_str":
		return "new_string", true
	case "replace_all", "replaceall", "replace-all":
		return "replace_all", true
	case "edits":
		return field, true
	}
	return field, false
}
