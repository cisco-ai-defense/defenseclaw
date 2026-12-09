//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

// WindowsSignedInSessionUsers has no sessions to list outside Windows: a
// pending target there waits for a sign-in.
func WindowsSignedInSessionUsers() (map[string]bool, error) { return nil, nil }
