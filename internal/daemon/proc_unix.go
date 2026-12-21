// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package daemon

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/procidentity"
)

func daemonStartDir(_ string, dataDir string) string { return dataDir }

// daemonExecPath is the file the daemon child is started from. On Linux it
// is /proc/self/exe, the file this process already runs, so a path swapped
// after the caller checked the gateway cannot start instead (#643). Other
// Unix systems have no equivalent and start the checked path.
func daemonExecPath(executable string) string {
	if runtime.GOOS == "linux" {
		if info, err := os.Stat("/proc/self/exe"); err == nil && info.Mode().IsRegular() {
			return "/proc/self/exe"
		}
	}
	return executable
}

func setSysProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func daemonChildRegistersPID() bool { return false }

func sendTermSignal(proc *os.Process) error {
	return proc.Signal(syscall.SIGTERM)
}

func sendKillSignal(proc *os.Process) error {
	return proc.Signal(syscall.SIGKILL)
}

func processExists(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	// kill(2) with signal 0 answers ESRCH for a process that is gone and
	// EPERM for one this account may not signal: that process exists. The
	// gateway an administrator started for this home (the macOS app's
	// privileged helper runs it as root) is such a process; reading EPERM
	// as "gone" made status remove its PID record and report no gateway.
	err = proc.Signal(syscall.Signal(0))
	if err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	if runtime.GOOS == "linux" {
		// An unreaped zombie still accepts signal 0. It has already exited, and
		// waiting for PID 1 to reap it can make gateway stop time out in a
		// container. Only a positively identified Z state overrides signal 0.
		stat, readErr := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if readErr == nil {
			endComm := strings.LastIndexByte(string(stat), ')')
			if endComm >= 0 && endComm+2 < len(stat) && stat[endComm+2] == 'Z' {
				return false
			}
		} else if again := proc.Signal(syscall.Signal(0)); again != nil && !errors.Is(again, syscall.EPERM) {
			// The zombie was reaped between signal 0 and the read (the
			// Start exit-watcher's cmd.Wait does that at any moment): the
			// process is gone. Asking again, rather than reading a failed
			// read as "running", keeps an unreadable /proc entry of a live
			// process (hidepid) counted as running.
			return false
		}
	}
	return true
}

// processSignalable reports whether this account may signal pid. It is false
// only for a live process of another account (EPERM); a process that is gone
// stands in nobody's way.
func processSignalable(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return true
	}
	return !errors.Is(proc.Signal(syscall.Signal(0)), syscall.EPERM)
}

func waitForProcessExit(_ *os.Process, pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if !processExists(pid) {
			return true
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false
		}
		if remaining > 100*time.Millisecond {
			remaining = 100 * time.Millisecond
		}
		time.Sleep(remaining)
	}
}

// processStartIdentity returns an opaque string that uniquely identifies a
// process for the lifetime of that process. After PID reuse it will not match
// the previous process's value. Used by verifyProcess() to detect that a
// stale gateway.pid is now pointing at an unrelated process that happened to
// reuse the same PID.
//
// Closes avarice F-0942 (second half of chain F-3399). The returned string is
// platform-defined and only meaningful when compared to a value previously
// captured by writePIDInfo() for the same PID.
//
//   - Linux: field 22 of /proc/<pid>/stat (starttime in clock ticks since
//     boot). Stable for the lifetime of the process; resets after PID reuse.
//   - Darwin: native kern.proc start time with microsecond precision.
//
// Both are read by procidentity.Recorded.
//
// Returns ("", nil) on platforms where we can't read a stable identity (e.g.
// FreeBSD); callers should treat that as "skip the start-time check" rather
// than "process is dead".
func processStartIdentity(pid int) (string, error) {
	switch runtime.GOOS {
	case "linux", "darwin":
		// The one place that spells the identity, shared with every reader of
		// gateway.pid (the per-user hook compares it too).
		identity, ok := procidentity.Recorded(pid)
		if !ok {
			return "", fmt.Errorf("daemon: no start identity for pid %d", pid)
		}
		return identity, nil
	default:
		return "", nil
	}
}

// killStaleProcesses finds and kills any defenseclaw-gateway processes that
// are not tracked by the PID file. This prevents orphaned daemons from
// accumulating across restarts. The watchdog PID is preserved.
func (d *Daemon) killStaleProcesses() error {
	trackedPID, watchdogPID, err := d.protectedDaemonPIDs()
	if err != nil {
		return err
	}

	// Linux exposes both the executable and the NUL-delimited environment
	// through /proc, which lets us prove a candidate is one of our daemon
	// children for this exact data directory.  Other Unix platforms do not
	// provide an equivalent race-bounded proof here, so stale cleanup remains
	// best-effort and deliberately does nothing there.
	if runtime.GOOS != "linux" {
		return nil
	}

	self, err := os.Executable()
	if err != nil || self == "" {
		return nil
	}

	// Enumerate the kernel process table directly instead of invoking pgrep.
	// Start/restart can run with gateway credentials in the parent environment;
	// a PATH-resolved helper would both permit executable injection and inherit
	// those credentials. proveStaleDaemonProcess performs the exact executable,
	// daemon marker, data-directory, and start-identity checks for each numeric
	// candidate before any signal is sent.
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	myPID := os.Getpid()

	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || pid == myPID || pid == trackedPID || pid == watchdogPID {
			continue
		}
		startIdentity, proven := d.proveStaleDaemonProcess(pid, self)
		if !proven {
			continue
		}
		// Re-read the kernel process identity immediately before signalling.
		// If the inspected process exited and its PID was reused, fail closed.
		currentIdentity, err := processStartIdentity(pid)
		if err != nil || currentIdentity == "" || currentIdentity != startIdentity {
			continue
		}
		proc, err := os.FindProcess(pid)
		if err != nil {
			continue
		}
		fmt.Fprintf(os.Stderr, "[daemon] killing stale gateway process (PID %d)\n", pid)
		_ = proc.Signal(syscall.SIGTERM)
	}
	return nil
}

// proveStaleDaemonProcess returns the Linux start identity only after proving
// that pid is the exact gateway executable running as a daemon child for this
// Daemon's data directory. Numeric /proc entries are untrusted: a phase-two
// mutator wrapper legitimately contains "defenseclaw-gateway start" in its
// argv, and signalling it would race the real child against upgrade rollback.
func (d *Daemon) proveStaleDaemonProcess(pid int, executable string) (string, bool) {
	if runtime.GOOS != "linux" || pid <= 0 || executable == "" {
		return "", false
	}
	startIdentity, err := processStartIdentity(pid)
	if err != nil || startIdentity == "" {
		return "", false
	}

	actualExecutable, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "", false
	}
	// A replaced gateway can remain alive on its deleted inode.  Linux marks
	// that link with " (deleted)"; it is still the stale instance we intend to
	// stop when every other identity signal agrees.
	actualExecutable = strings.TrimSuffix(actualExecutable, " (deleted)")
	expectedExecutable := executable
	if resolved, resolveErr := filepath.EvalSymlinks(expectedExecutable); resolveErr == nil {
		expectedExecutable = resolved
	}
	if filepath.Clean(actualExecutable) != filepath.Clean(expectedExecutable) {
		return "", false
	}

	environment, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil || len(environment) == 0 || len(environment) > 4*1024*1024 {
		return "", false
	}
	markerCount := 0
	dataDirCount := 0
	for _, entry := range strings.Split(string(environment), "\x00") {
		switch entry {
		case EnvDaemon + "=1":
			markerCount++
		case EnvDataDir + "=" + d.dataDir:
			dataDirCount++
		}
	}
	if markerCount != 1 || dataDirCount != 1 {
		return "", false
	}
	return startIdentity, true
}
