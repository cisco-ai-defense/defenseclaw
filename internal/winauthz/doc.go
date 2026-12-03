// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package winauthz is DefenseClaw's one answer to "does Windows grant this
// account these rights on this security descriptor": AuthzAccessCheck on a
// client context built from the account's SID, so the account's groups are
// read and a deny entry for a group it is in takes a right away. Callers ask
// it instead of matching access entries by hand, which misses what Windows
// decides from groups, inheritance and partial denies (rel-1-0-10 GAP-2146,
// GAP-2436).
//
// It also builds the descriptor a new file would get in a folder
// (InheritedFileDescriptor), so a caller can tell whether writing a file
// again would change what the account may do with it.
//
// Windows only; the package is empty elsewhere.
package winauthz
