// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package gateway

// enrollmentIncludeEntryState reports nothing on Windows: the Windows
// enumerator matches include_users entries by its own rules, which this
// check does not repeat.
var enrollmentIncludeEntryState = func(string) int { return enrollmentIncludeEnrolls }
