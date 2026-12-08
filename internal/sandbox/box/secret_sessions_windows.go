//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

// Box secret sessions are unavailable on Windows.
type secretState struct{}

func newSecretState() secretState { return secretState{} }

func (*Runtime) disableSecretSessions() {}
