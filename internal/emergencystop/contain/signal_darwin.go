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

//go:build darwin

package contain

import (
	"bytes"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"

	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

// darwinZombie is SZOMB in <sys/proc.h>.
const darwinZombie = 5

// NewSignaler returns the macOS signaler. macOS has no pidfd: the
// kern.proc.pid start time (microseconds) and effective UID are re-checked
// immediately before kill(2), leaving a documented microsecond residual
// window in which a PID would have to be recycled to a same-second,
// same-microsecond start, which the kernel's PID allocator does not do.
func NewSignaler() Signaler { return darwinSignaler{} }

type darwinSignaler struct{}

func (darwinSignaler) FreezeIsIdempotent() bool { return true }

func darwinSignal(op Op) (unix.Signal, error) {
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

func (darwinSignaler) Signal(id Identity, op Op) error {
	sig, err := darwinSignal(op)
	if err != nil {
		return err
	}
	if id.PID <= 1 || id.StartIdentity == "" {
		return ErrIdentityMismatch
	}
	if err := verifyDarwin(id); err != nil {
		return err
	}
	err = unix.Kill(id.PID, sig)
	if errors.Is(err, unix.ESRCH) {
		return ErrGone
	}
	return err
}

func (darwinSignaler) Alive(id Identity) bool { return verifyDarwin(id) == nil }

func verifyDarwin(id Identity) error {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", id.PID)
	if err != nil || info == nil || int(info.Proc.P_pid) != id.PID || info.Proc.P_stat == darwinZombie {
		return ErrGone
	}
	start := info.Proc.P_starttime
	if fmt.Sprintf("%d.%06d", start.Sec, start.Usec) != id.StartIdentity {
		return ErrIdentityMismatch
	}
	if id.UID == nil || info.Eproc.Ucred.Uid != *id.UID {
		return ErrIdentityMismatch
	}
	return nil
}

// rowStartIdentity formats the kernel start instant procprobe bound to the row.
func rowStartIdentity(r procprobe.Process) string {
	if r.StartedAt.IsZero() {
		return ""
	}
	return fmt.Sprintf("%d.%06d", r.StartedAt.Unix(), r.StartedAt.Nanosecond()/1000)
}

// executablePath reads the executable path kern.procargs2 records after its
// 4-byte argument count.
func executablePath(pid int) string {
	data, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(data) <= 4 {
		return ""
	}
	path := data[4:]
	if end := bytes.IndexByte(path, 0); end >= 0 {
		path = path[:end]
	}
	return string(path)
}
