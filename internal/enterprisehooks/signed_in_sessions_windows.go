//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

// WindowsSignedInSessionUsers lists the SIDs of the users who have a session
// now, active or disconnected (readWindowsSignedInSessionUsers). A disconnected
// session keeps running the user's processes, so it can still start agents.
// With an error it returns the users it did identify.
func WindowsSignedInSessionUsers() (map[string]bool, error) {
	return readWindowsSignedInSessionUsers()
}
