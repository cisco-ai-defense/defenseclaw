// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package gateway

import "github.com/defenseclaw/defenseclaw/internal/unixidentity"

// enrollmentIncludeEntryState says whether an include_users entry enrolls
// anyone on Linux and macOS. The hook guardian looks each entry up with the
// platform resolver (NSS on Linux, Open Directory on macOS) and never
// enrolls uid 0, so an entry that resolves to root, or that the resolver
// answers "no such account" for, enrolls nobody. A failed lookup is not
// reported.
var enrollmentIncludeEntryState = func(entry string) int {
	uid, _, err := profileExplainAccount(entry)
	switch {
	case err != nil && unixidentity.IsNotFound(err):
		return enrollmentIncludeUnknown
	case err == nil && uid == "0":
		return enrollmentIncludeRoot
	}
	return enrollmentIncludeEnrolls
}
