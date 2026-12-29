// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestClaudeMCPStateRejectsNonRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".claude.json")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := readMCPFromClaudeState(path, "")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("Claude state reader returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Claude state reader did not reject the non-regular file")
	}
}
