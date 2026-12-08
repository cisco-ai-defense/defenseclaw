//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	boxSystemctlPath  = "/usr/bin/systemctl"
	boxSystemdRunPath = "/usr/bin/systemd-run"
	boxEnvPath        = "/usr/bin/env"
	boxCgroupRoot     = "/sys/fs/cgroup"
	cgroup2Magic      = 0x63677270
)

func boxScopeUserEnv() []string {
	runtimeDir := "/run/user/" + strconv.Itoa(os.Getuid())
	return []string{"PATH=/usr/bin:/bin", "LANG=C", "XDG_RUNTIME_DIR=" + runtimeDir,
		"DBUS_SESSION_BUS_ADDRESS=unix:path=" + runtimeDir + "/bus"}
}

type boxScopeState struct {
	loadState    string
	activeState  string
	controlGroup string
	delegate     string
	killMode     string
	invocationID string
	description  string
}

func boxScopeUnit(id string) (string, error) {
	if !validBoxID(id) {
		return "", errors.New("box scope: invalid sandbox id")
	}
	return "defenseclaw-box-" + id + ".scope", nil
}

func expectedBoxCgroup(unit string) string {
	uid := strconv.Itoa(os.Getuid())
	return "/user.slice/user-" + uid + ".slice/user@" + uid + ".service/app.slice/" + unit
}

func boxScopePrerequisites() error {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(boxCgroupRoot, &fs); err != nil || fs.Type != cgroup2Magic {
		return errors.New("box scope: a delegated cgroup v2 is required")
	}
	for _, path := range []string{boxSystemctlPath, boxSystemdRunPath, boxEnvPath} {
		if !trustedBoxHostTool(path) {
			return errors.New("box scope: a trusted host tool is unavailable")
		}
	}
	runtimeDir := "/run/user/" + strconv.Itoa(os.Getuid())
	dir, err := os.Lstat(runtimeDir)
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0o022 != 0 {
		return errors.New("box scope: trusted user manager is unavailable")
	}
	dirStat, ok := dir.Sys().(*syscall.Stat_t)
	if !ok || dirStat.Uid != uint32(os.Getuid()) {
		return errors.New("box scope: trusted user manager is unavailable")
	}
	bus, err := os.Lstat(runtimeDir + "/bus")
	if err != nil || bus.Mode()&os.ModeSocket == 0 {
		return errors.New("box scope: trusted user manager is unavailable")
	}
	busStat, ok := bus.Sys().(*syscall.Stat_t)
	if !ok || busStat.Uid != uint32(os.Getuid()) {
		return errors.New("box scope: trusted user manager is unavailable")
	}
	return nil
}

func trustedBoxHostTool(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || info.Mode().Perm()&0o111 == 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}

func ownedBoxScopeState(state boxScopeState, unit, nonce, invocation string) bool {
	return state.loadState == "loaded" && state.activeState == "active" &&
		state.controlGroup == expectedBoxCgroup(unit) && state.delegate == "yes" &&
		state.killMode == "control-group" && validScopeInvocation(state.invocationID) &&
		(nonce == "" || state.description == "dcbox-"+nonce) &&
		(invocation == "" || state.invocationID == invocation)
}

func openBoxCgroup(unit string) (int, error) {
	path := boxCgroupRoot + expectedBoxCgroup(unit)
	dirfd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return -1, errors.New("box scope: owned cgroup is inaccessible")
	}
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(dirfd, &fs); err != nil || fs.Type != cgroup2Magic {
		syscall.Close(dirfd)
		return -1, errors.New("box scope: owned cgroup is not cgroup v2")
	}
	return dirfd, nil
}

func parseBoxScopeState(raw []byte) (boxScopeState, error) {
	want := map[string]bool{
		"LoadState": true, "ActiveState": true, "ControlGroup": true,
		"Delegate": true, "KillMode": true, "InvocationID": true, "Description": true,
	}
	values := make(map[string]string, len(want))
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || !want[key] || len(value) > 256 {
			return boxScopeState{}, errors.New("box scope: invalid unit properties")
		}
		if _, duplicate := values[key]; duplicate {
			return boxScopeState{}, errors.New("box scope: duplicate unit property")
		}
		values[key] = value
	}
	if len(values) != len(want) {
		return boxScopeState{}, errors.New("box scope: missing unit property")
	}
	return boxScopeState{loadState: values["LoadState"], activeState: values["ActiveState"],
		controlGroup: values["ControlGroup"], delegate: values["Delegate"],
		killMode: values["KillMode"], invocationID: values["InvocationID"],
		description: values["Description"]}, nil
}

func showBoxScope(ctx context.Context, unit string) (boxScopeState, error) {
	cmd := exec.CommandContext(ctx, boxSystemctlPath, "--user", "show", unit,
		"--property=LoadState,ActiveState,ControlGroup,Delegate,KillMode,InvocationID,Description", "--no-pager")
	cmd.Env = boxScopeUserEnv()
	raw, err := cmd.Output()
	if err != nil || len(raw) > 4096 {
		return boxScopeState{}, errors.New("box scope: user manager is unavailable")
	}
	return parseBoxScopeState(raw)
}

func boxCgroupPopulated(dirfd int) (bool, error) {
	fd, err := syscall.Openat(dirfd, "cgroup.events", syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, syscall.ENOENT) {
		return false, nil // The old cgroup was removed after its tasks exited.
	}
	if err != nil {
		return true, errors.New("box scope: cgroup events could not be read")
	}
	defer syscall.Close(fd)
	var buf [512]byte
	n, err := syscall.Read(fd, buf[:])
	if err != nil || n <= 0 || n == len(buf) {
		return true, errors.New("box scope: cgroup events are incomplete")
	}
	for _, line := range strings.Split(string(buf[:n]), "\n") {
		if line == "populated 0" {
			return false, nil
		}
		if line == "populated 1" {
			return true, nil
		}
	}
	return true, errors.New("box scope: cgroup population is unknown")
}

// stopBoxScope kills the entire old Box cgroup, including children that
// detached from the launcher's process group. It accepts an absent scope only
// when the deterministic cgroup path is absent too. Every uncertain state
// retains the record and prevents the runtime from serving it as ready.
func stopBoxScope(ctx context.Context, id, nonce, invocation string) error {
	if (nonce == "" && invocation == "") ||
		(nonce != "" && !validScopeInvocation(nonce)) ||
		(invocation != "" && !validScopeInvocation(invocation)) {
		return errors.New("box scope: a saved launch identity is required")
	}
	unit, err := boxScopeUnit(id)
	if err != nil {
		return err
	}
	if err := boxScopePrerequisites(); err != nil {
		return err
	}
	path := boxCgroupRoot + expectedBoxCgroup(unit)
	state, err := showBoxScope(ctx, unit)
	if err != nil {
		return err
	}
	if state.loadState == "not-found" && state.activeState == "inactive" && state.controlGroup == "" {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return errors.New("box scope: an untracked cgroup still exists")
	}
	if !ownedBoxScopeState(state, unit, nonce, invocation) {
		return errors.New("box scope: unit is not an owned delegated Box scope")
	}
	dirfd, err := openBoxCgroup(unit)
	if err != nil {
		return err
	}
	defer syscall.Close(dirfd)
	again, err := showBoxScope(ctx, unit)
	if err != nil || again != state {
		return errors.New("box scope: unit changed before stop")
	}
	fd, err := syscall.Openat(dirfd, "cgroup.kill", syscall.O_WRONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errors.New("box scope: cgroup.kill is unavailable")
	}
	n, writeErr := syscall.Write(fd, []byte("1"))
	closeErr := syscall.Close(fd)
	if writeErr != nil || closeErr != nil || n != 1 {
		return errors.New("box scope: cgroup.kill failed")
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		current, err := showBoxScope(ctx, unit)
		if err != nil {
			return err
		}
		if current.activeState == "active" && current.invocationID != state.invocationID {
			return errors.New("box scope: unit was replaced during stop")
		}
		populated, err := boxCgroupPopulated(dirfd)
		if err != nil {
			return err
		}
		if !populated && (current.activeState == "inactive" || current.loadState == "not-found") {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("box scope: stop deadline: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errors.New("box scope: tasks or unit remain after cgroup.kill")
}

// proveBoxScopeAbsent can release an index-only orphan only when both the
// deterministic user scope and its cgroup have disappeared. It cannot kill a
// live scope without the record's nonce, and therefore refuses uncertainty.
func proveBoxScopeAbsent(ctx context.Context, id string) error {
	unit, err := boxScopeUnit(id)
	if err != nil {
		return err
	}
	if err := boxScopePrerequisites(); err != nil {
		return err
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	state, err := showBoxScope(checkCtx, unit)
	if err != nil {
		return err
	}
	if state.loadState != "not-found" || state.activeState != "inactive" || state.controlGroup != "" {
		return errors.New("box scope: orphan unit may still contain a workload")
	}
	path := boxCgroupRoot + expectedBoxCgroup(unit)
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("box scope: orphan cgroup absence cannot be proven")
	}
	return nil
}
