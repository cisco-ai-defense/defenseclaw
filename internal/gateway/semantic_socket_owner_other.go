//go:build !linux && !darwin

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "os"

func semanticSocketOwnedByUser(os.FileInfo) bool { return false }
