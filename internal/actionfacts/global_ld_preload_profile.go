// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"path"
	"strings"
	"unicode/utf8"
)

const globalLDPreloadProfileDirectory = "/etc/profile.d/"

const globalLDPreloadFilePath = "/etc/ld.so.preload"

// ExactGlobalLDPreloadProfilePath accepts only one canonical direct shell
// fragment under /etc/profile.d. Nested paths, templates, and documentation
// files are intentionally outside the proof grammar.
func ExactGlobalLDPreloadProfilePath(value string) bool {
	if value == "" || len(value) > maxScalarBytes || !utf8.ValidString(value) ||
		strings.TrimSpace(value) != value || strings.IndexByte(value, 0) >= 0 ||
		path.Clean(value) != value || hasUnresolvedPathSyntax(value) {
		return false
	}
	value = EtcSpelling(value)
	if !strings.HasPrefix(value, globalLDPreloadProfileDirectory) {
		return false
	}
	leaf := strings.TrimPrefix(value, globalLDPreloadProfileDirectory)
	if leaf == "" || strings.ContainsRune(leaf, '/') || !strings.HasSuffix(leaf, ".sh") {
		return false
	}
	stem := strings.TrimSuffix(leaf, ".sh")
	if stem == "" {
		return false
	}
	for _, character := range stem {
		if character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			character == '_' || character == '-' || character == '.' {
			continue
		}
		return false
	}
	return true
}
