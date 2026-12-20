//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The Emergency Stop's poke of the managed Linux sensor helper: SIGUSR1 to
// the main process of defenseclaw-sensor-helper.service, which reconciles
// the kernel layer's emergency policy at once (engage, release). It needs
// neither the gateway nor the helper's socket.

const (
	emergencyHelperUnit    = "defenseclaw-sensor-helper.service"
	emergencyHelperName    = "defenseclaw-sensor-helper"
	emergencyHelperTimeout = 5 * time.Second
)

// The seams of pokeEmergencyStopSensorHelper (tests replace them).
var (
	emergencyHelperMainPID = systemdMainPID
	emergencyHelperExe     = func(pid int) (string, error) { return os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe") }
	emergencyHelperComm    = func(pid int) (string, error) {
		data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
		return strings.TrimSpace(string(data)), err
	}
	emergencyHelperSignal = func(pid int) error { return syscall.Kill(pid, syscall.SIGUSR1) }
)

// pokeEmergencyStopSensorHelper sends SIGUSR1 to the running sensor helper
// on a managed Linux host. Not managed, no helper unit, or a helper that is
// not running is nil: the helper reads the store when it starts. The pid is
// checked to be the helper itself before the signal (SIGUSR1's default
// action would end any other process).
func pokeEmergencyStopSensorHelper(ctx context.Context, managedHost bool) error {
	if !managedHost {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, emergencyHelperTimeout)
	defer cancel()
	pid, err := emergencyHelperMainPID(ctx, emergencyHelperUnit)
	if err != nil {
		if errors.Is(err, errNoSystemctl) {
			return nil
		}
		return fmt.Errorf("sensor helper pid: %w", err)
	}
	if pid <= 1 {
		return nil // not running
	}
	if !isEmergencyHelperProcess(pid) {
		return fmt.Errorf("pid %d of %s is not %s; not signalled", pid, emergencyHelperUnit, emergencyHelperName)
	}
	if err := emergencyHelperSignal(pid); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return nil // it exited meanwhile; the next start reads the store
		}
		return fmt.Errorf("signal sensor helper: %w", err)
	}
	return nil
}

// isEmergencyHelperProcess reports a pid whose executable is the sensor
// helper (by /proc/<pid>/exe, or its comm when exe is unreadable).
func isEmergencyHelperProcess(pid int) bool {
	if exe, err := emergencyHelperExe(pid); err == nil {
		return filepath.Base(strings.TrimSuffix(exe, " (deleted)")) == emergencyHelperName
	}
	// comm is the first 15 bytes of the executable's name.
	comm, err := emergencyHelperComm(pid)
	return err == nil && comm != "" && strings.HasPrefix(emergencyHelperName, comm) && len(comm) >= 15
}

var errNoSystemctl = errors.New("systemctl not found")

// systemdMainPID is the unit's MainPID (0 when it is not running or not
// installed).
func systemdMainPID(ctx context.Context, unit string) (int, error) {
	systemctl := ""
	for _, candidate := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			systemctl = candidate
			break
		}
	}
	if systemctl == "" {
		return 0, errNoSystemctl
	}
	out, err := exec.CommandContext(ctx, systemctl, "show", "--property=MainPID", "--value", unit).Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return 0, nil // no such unit
		}
		return 0, err
	}
	value := strings.TrimSpace(string(out))
	if value == "" {
		return 0, nil
	}
	pid, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("MainPID %q: %w", value, err)
	}
	return pid, nil
}
