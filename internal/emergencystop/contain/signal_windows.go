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

//go:build windows

package contain

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

// NtSuspendProcess / NtResumeProcess suspend and resume every thread of a
// process through a PROCESS_SUSPEND_RESUME handle. They are counted: each
// suspend needs one resume, so the engine never re-asserts a freeze here.
var (
	modNtdll             = windows.NewLazySystemDLL("ntdll.dll")
	procNtSuspendProcess = modNtdll.NewProc("NtSuspendProcess")
	procNtResumeProcess  = modNtdll.NewProc("NtResumeProcess")
)

// terminateExitCode is the exit code of a process Emergency Stop ended.
const terminateExitCode = 1

// NewSignaler returns the Windows signaler: every operation opens one handle,
// re-verifies the creation FILETIME (GetProcessTimes) and owner SID
// (GetTokenUser) on that handle, then suspends, resumes or terminates through
// the same handle. A handle pins the process object, so a recycled PID can
// never receive the operation.
func NewSignaler() Signaler { return windowsSignaler{} }

type windowsSignaler struct{}

func (windowsSignaler) FreezeIsIdempotent() bool { return false }

func (windowsSignaler) Signal(id Identity, op Op) error {
	access := uint32(windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.SYNCHRONIZE)
	switch op {
	case OpFreeze, OpResume:
		access |= windows.PROCESS_SUSPEND_RESUME
	case OpKill:
		access |= windows.PROCESS_TERMINATE
	case OpTerminate:
		// No SIGTERM: the engine skips the grace and freezes, then kills.
		return ErrUnsupported
	default:
		return ErrUnsupported
	}
	if id.PID <= 4 || id.StartIdentity == "" || id.SID == "" {
		return ErrIdentityMismatch
	}
	h, err := openProcess(id.PID, access)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := verifyHandle(h, id); err != nil {
		return err
	}
	switch op {
	case OpFreeze:
		return ntProcessCall(procNtSuspendProcess, h)
	case OpResume:
		return ntProcessCall(procNtResumeProcess, h)
	default:
		return windows.TerminateProcess(h, terminateExitCode)
	}
}

func (windowsSignaler) Alive(id Identity) bool {
	h, err := openProcess(id.PID, windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	if event, _ := windows.WaitForSingleObject(h, 0); event != uint32(windows.WAIT_TIMEOUT) {
		return false
	}
	return verifyHandle(h, id) == nil
}

func openProcess(pid int, access uint32) (windows.Handle, error) {
	if pid <= 0 || pid > int(^uint32(0)) {
		return 0, ErrGone
	}
	h, err := windows.OpenProcess(access, false, uint32(pid))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return 0, ErrGone
	}
	if err != nil {
		return 0, fmt.Errorf("contain: open process %d: %w", pid, err)
	}
	return h, nil
}

// verifyHandle checks the creation FILETIME, that the process has not
// exited, and the owner SID, all on the handle the operation uses.
func verifyHandle(h windows.Handle, id Identity) error {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return fmt.Errorf("contain: process times: %w", err)
	}
	if exit.HighDateTime != 0 || exit.LowDateTime != 0 {
		return ErrGone
	}
	ticks := uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime)
	if strconv.FormatUint(ticks, 10) != id.StartIdentity {
		return ErrIdentityMismatch
	}
	var token windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token); err != nil {
		return ErrIdentityMismatch // an owner that cannot be read is never signaled
	}
	defer token.Close()
	tu, err := token.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return ErrIdentityMismatch
	}
	if !strings.EqualFold(tu.User.Sid.String(), id.SID) {
		return ErrIdentityMismatch
	}
	return nil
}

// statusProcessIsTerminating is STATUS_PROCESS_IS_TERMINATING: the process
// is already exiting when NtSuspendProcess or NtResumeProcess reaches it.
const statusProcessIsTerminating = windows.NTStatus(0xC000010A)

func ntProcessCall(proc *windows.LazyProc, h windows.Handle) error {
	if err := proc.Find(); err != nil {
		return fmt.Errorf("contain: %s: %w", proc.Name, err)
	}
	status, _, _ := proc.Call(uintptr(h))
	return ntCallError(proc.Name, status)
}

// ntCallError maps an NTSTATUS return: success is nil, a process that is
// already exiting is ErrGone (a dying agent is not a failed freeze or
// resume), and any other status is an error naming the call.
func ntCallError(name string, status uintptr) error {
	switch ntStatus := windows.NTStatus(uint32(status)); {
	case ntStatus == 0:
		return nil
	case ntStatus == statusProcessIsTerminating:
		return ErrGone
	default:
		return fmt.Errorf("contain: %s: %w", name, ntStatus)
	}
}

// SystemLister reads the process table (procprobe.Snapshot: owner SID and
// creation time) and resolves each image path.
func SystemLister() Lister { return listSystem }

func listSystem() ([]Proc, error) {
	rows, _, err := procprobe.Snapshot()
	if err != nil && len(rows) == 0 {
		return nil, err
	}
	out := make([]Proc, 0, len(rows))
	for _, r := range rows {
		p := Proc{PID: r.PID, PPID: r.PPID, Name: r.Name, Cmdline: r.Cmdline, SID: r.UserSID, User: r.User}
		if !r.StartedAt.IsZero() {
			ft := windows.NsecToFiletime(r.StartedAt.UnixNano())
			p.StartIdentity = strconv.FormatUint(uint64(ft.HighDateTime)<<32|uint64(ft.LowDateTime), 10)
		}
		p.Exe = executablePath(r.PID)
		out = append(out, p)
	}
	return out, err
}

func executablePath(pid int) string {
	h, err := openProcess(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

// CurrentOwner is this process's token user SID (OSS own-SID containment).
func CurrentOwner() (*uint32, string) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return nil, ""
	}
	return nil, tu.User.Sid.String()
}
