//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

// The caller applies safefile's private Windows descriptor checks to both
// directories and files; Unix mode and uid fields do not exist here.
func boxRenderedOwner(string, bool) error { return nil }
