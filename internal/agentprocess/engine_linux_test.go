// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package agentprocess

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func copyEngineTestBinary(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// Linux names the running image by its inode: the path a process was
// started from is its image until another file is renamed over that path,
// and a path that does not exist is not its image.
func TestEngineRunsImageFollowsTheRunningInode(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatalf("sleep: %v", err)
	}
	dir := t.TempDir()
	engine := filepath.Join(dir, "copilot")
	copyEngineTestBinary(t, sleep, engine)
	cmd := exec.Command(engine, "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	running := Engine{Path: engine, pid: cmd.Process.Pid}
	if same, known := running.RunsImage(engine); !same || !known {
		t.Fatalf("the started path: RunsImage = %v, %v", same, known)
	}
	copyEngineTestBinary(t, sleep, engine+".new")
	if err := os.Rename(engine+".new", engine); err != nil {
		t.Fatal(err)
	}
	if same, known := running.RunsImage(engine); same || !known {
		t.Fatalf("a file renamed over the path: RunsImage = %v, %v", same, known)
	}
	if same, known := running.RunsImage(filepath.Join(dir, "missing")); same || !known {
		t.Fatalf("a missing path: RunsImage = %v, %v", same, known)
	}
}

// A start time counted in another boot (its boot ID is not the current one)
// has no wall-clock time: it is zero, as an unknown start is, so a caller
// that compares change times with it evaluates.
func TestEngineWallStartOfAnotherBootIsUnknown(t *testing.T) {
	lookup, done := newLookup()
	defer done()
	self, err := lookup(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if wallStart(self).IsZero() {
		t.Fatal("the start of this process in this boot must be known")
	}
	other := self
	other.Boot += "-another-boot"
	if started := wallStart(other); !started.IsZero() {
		t.Fatalf("a start counted in another boot has wall start %v, want zero", started)
	}
}
