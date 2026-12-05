// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin && !linux

package plane

// FileDropWorktrees is a no-op for sources using Windows path corroboration.
type FileDropWorktrees struct{}

func (*FileDropWorktrees) Suppresses(Event) bool { return false }
