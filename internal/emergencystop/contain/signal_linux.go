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

//go:build linux

package contain

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

// NewSignaler returns the Linux signaler: pidfd_open pins the process, the
// recorded start ticks and effective UID are re-verified against
// /proc/<pid>, and the signal goes through pidfd_send_signal on that pidfd,
// so a PID recycled after the check can never receive it. On a kernel
// without pidfds (ENOSYS, or EPERM from a seccomp filter) it falls back to
// verify-then-kill(2) with a microsecond residual window.
func NewSignaler() Signaler { return linuxSignaler{} }

type linuxSignaler struct{}

func (linuxSignaler) FreezeIsIdempotent() bool { return true }

func linuxSignal(op Op) (unix.Signal, error) {
	switch op {
	case OpFreeze:
		return unix.SIGSTOP, nil
	case OpResume:
		return unix.SIGCONT, nil
	case OpTerminate:
		return unix.SIGTERM, nil
	case OpKill:
		return unix.SIGKILL, nil
	}
	return 0, ErrUnsupported
}

func (linuxSignaler) Signal(id Identity, op Op) error {
	sig, err := linuxSignal(op)
	if err != nil {
		return err
	}
	if id.PID <= 1 || id.StartIdentity == "" {
		return ErrIdentityMismatch
	}
	fd, err := unix.PidfdOpen(id.PID, 0)
	fallback := false
	switch {
	case errors.Is(err, unix.ESRCH):
		return ErrGone
	case errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM):
		fallback = true
	case err != nil:
		return err
	default:
		defer unix.Close(fd)
	}
	// The pidfd is open before this check, so the verified process is the
	// pinned one (a recycled PID would show other start ticks).
	if err := verifyLinux(id); err != nil {
		return err
	}
	if fallback {
		err = unix.Kill(id.PID, sig)
	} else {
		err = unix.PidfdSendSignal(fd, sig, nil, 0)
	}
	if errors.Is(err, unix.ESRCH) {
		return ErrGone
	}
	return err
}

func (linuxSignaler) Alive(id Identity) bool { return verifyLinux(id) == nil }

// verifyLinux checks /proc/<pid>: same start ticks, same effective UID, not a zombie.
func verifyLinux(id Identity) error {
	state, ticks, ok := procStat(id.PID)
	if !ok || state == 'Z' || state == 'X' {
		return ErrGone
	}
	if ticks != id.StartIdentity {
		return ErrIdentityMismatch
	}
	if id.UID == nil {
		return ErrIdentityMismatch
	}
	uid, ok := effectiveUID(id.PID)
	if !ok {
		return ErrGone
	}
	if uid != *id.UID {
		return ErrIdentityMismatch
	}
	return nil
}

// procStat returns the state letter and start ticks (field 22) of /proc/<pid>/stat.
func procStat(pid int) (byte, string, bool) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, "", false
	}
	end := bytes.LastIndexByte(raw, ')')
	if end < 0 {
		return 0, "", false
	}
	fields := strings.Fields(string(raw[end+1:]))
	if len(fields) < 20 || len(fields[0]) != 1 {
		return 0, "", false
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return 0, "", false
	}
	return fields[0][0], fields[19], true
}

// effectiveUID reads the effective UID (second Uid: field) of /proc/<pid>/status.
func effectiveUID(pid int) (uint32, bool) {
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return 0, false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(line[len("Uid:"):])
		if len(fields) < 2 {
			return 0, false
		}
		v, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			return 0, false
		}
		return uint32(v), true
	}
	return 0, false
}

// rowStartIdentity is the validated start ticks of an ownership row.
func rowStartIdentity(r procprobe.Process) string {
	if r.NativeStartTicks == 0 {
		return ""
	}
	return strconv.FormatUint(r.NativeStartTicks, 10)
}

// executablePath reads /proc/<pid>/exe (needs CAP_SYS_PTRACE for other
// users' processes under the guardian's ProtectProc=invisible).
func executablePath(pid int) string {
	exe, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(exe, " (deleted)")
}
