// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hookruntime

// RecordedConfig has no Windows sidecar; Windows uses installed runtime state.
func RecordedConfig(string) string { return "" }

// RecordedInstallHome has no Windows sidecar; Windows uses installed runtime state.
func RecordedInstallHome(string) string { return "" }
