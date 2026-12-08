// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package winpath

import "os"

// ReplaceFile is os.Rename: a POSIX rename never waits for open handles.
func ReplaceFile(source, destination string) error { return os.Rename(source, destination) }
