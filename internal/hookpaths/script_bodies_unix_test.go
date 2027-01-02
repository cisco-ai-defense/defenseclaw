// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hookpaths

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO named as a script is refused without waiting for a writer.
func TestResolveConnectorScriptBodiesNeverOpensAFIFO(t *testing.T) {
	dir := scriptBodiesDir(t)
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe.py"), 0o600); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	payload := scriptBodiesPayload(t, dir, "python3 pipe.py")
	done := make(chan map[string]string, 1)
	go func() { done <- ResolveConnectorScriptBodies("claudecode", "", "PreToolUse", payload) }()
	select {
	case got := <-done:
		if got != nil {
			t.Fatal("a FIFO was forwarded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the read waits on a FIFO")
	}
}
