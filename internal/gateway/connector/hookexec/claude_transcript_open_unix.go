//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"os"
	"path/filepath"
	"syscall"
)

// OpenClaudeCodeTranscript opens path strictly under home via os.OpenRoot with
// O_NONBLOCK so a FIFO or parent swap cannot stall or escape the caller home.
func OpenClaudeCodeTranscript(home, path string) (*os.File, error) {
	rel, err := filepath.Rel(home, path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
