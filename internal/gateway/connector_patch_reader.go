// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "strings"

func connectorPatchTrim(line string) string {
	return strings.TrimFunc(line, connectorPatchSpace)
}

// ECMAScript trim and the pinned stripHeredoc regex use this WhiteSpace and
// LineTerminator set. Go's unicode.IsSpace also accepts U+0085, which the
// vendor does not trim.
func connectorPatchSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', '\u00A0', '\u1680', '\u2028', '\u2029', '\u202F', '\u205F', '\u3000', '\uFEFF':
		return true
	}
	return r >= '\u2000' && r <= '\u200A'
}
