// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package scanner

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
)

// A process that ends while its state is read is gone, not an error: the
// detached-child test read /proc/<pid>/stat as the child exited and failed
// with "no such process" (main CI). Opening the file while the process runs
// and reading it after the process was reaped forces that order.
func TestScannerFixtureGoneWhileItsStateIsRead(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid := cmd.Process.Pid
	stat, err := os.Open("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	defer stat.Close()
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	_, err = io.ReadAll(stat)
	if !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("read of a reaped process's stat = %v, want ESRCH (the order this test forces)", err)
	}
	if !scannerProcGone(err) {
		t.Fatalf("a process that ended while its state was read is reported as an error: %v", err)
	}
	if scannerFixtureRunning(t, pid) {
		t.Fatalf("reaped process %d reported running", pid)
	}
}
