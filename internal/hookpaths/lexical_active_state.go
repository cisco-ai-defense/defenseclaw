// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import "path/filepath"

// LexicalActiveStatePath recognizes an active security-state name under the
// caller's home without following links. Callers with an unresolved parent
// can keep its conservative protected-name reading, while ordinary
// siblings under the same directory remain ordinary.
func LexicalActiveStatePath(target, home string) bool {
	if !filepath.IsAbs(target) || !filepath.IsAbs(home) {
		return false
	}
	relative, err := filepath.Rel(filepath.Clean(home), filepath.Clean(target))
	return err == nil && actionProtectedStateRelative(filepath.ToSlash(relative))
}
