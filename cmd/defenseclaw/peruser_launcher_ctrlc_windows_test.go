//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The per-user launcher waits for the CLI under it. Ctrl+C on the console
// reaches both, and a Go program that does not ask for os.Interrupt is ended
// by it at once: the shell got its prompt back while the CLI still ran (and
// still handled the Ctrl+C). ignoreConsoleInterrupt keeps the launcher
// waiting. The test runs a copy of itself on its own console and sends that
// console a Ctrl+C: without the call the copy dies with STATUS_CONTROL_C_EXIT,
// with it the copy lives on and exits 0.
func TestWindowsPerUserLauncherOutlivesConsoleCtrlC(t *testing.T) {
	if mode := os.Getenv("DC_TEST_CTRLC_HELPER"); mode != "" {
		// A parent started in a new process group passes on "Ctrl+C
		// disabled"; turn it back on, as a console shell has it.
		if r, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler").Call(0, 0); r == 0 {
			os.Exit(4)
		}
		if mode == "ignore" {
			ignoreConsoleInterrupt()
		}
		if err := windows.GenerateConsoleCtrlEvent(windows.CTRL_C_EVENT, 0); err != nil {
			os.Exit(3)
		}
		time.Sleep(2 * time.Second)
		os.Exit(0)
	}
	const statusControlCExit = 0xC000013A
	for _, tc := range []struct {
		mode string
		want uint32
	}{{"plain", statusControlCExit}, {"ignore", 0}} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsPerUserLauncherOutlivesConsoleCtrlC$", "-test.count=1")
		cmd.Env = append(os.Environ(), "DC_TEST_CTRLC_HELPER="+tc.mode)
		// Its own console, so the Ctrl+C reaches only the copy.
		cmd.SysProcAttr = &windows.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE}
		err := cmd.Run()
		var code uint32
		var exit *exec.ExitError
		switch {
		case err == nil:
		case errors.As(err, &exit):
			code = uint32(exit.ExitCode())
		default:
			t.Fatalf("%s: start the copy: %v", tc.mode, err)
		}
		if code != tc.want {
			t.Fatalf("%s: the copy exited 0x%X, want 0x%X", tc.mode, code, tc.want)
		}
	}
}
