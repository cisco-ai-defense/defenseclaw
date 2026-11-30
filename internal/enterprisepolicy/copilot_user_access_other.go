//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

// userFileAccessDrift is the Windows access-list check of a DefenseClaw
// file in a user's home (copilot_user_access_windows.go); it reports
// nothing elsewhere.
func userFileAccessDrift(string) (drift, rewriteHeals bool) { return false, false }
