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

// Package contain is Emergency Stop Layer 4: continuous host process
// containment of verified standalone CLI agent trees.
//
// It selects only high-confidence CLI connector processes (tactics.IdentifyAgent
// by executable, install path or absolute script path), never IDE hosts,
// argv heuristics, session roots, PID 1, root/SYSTEM, DefenseClaw's own
// binaries or the calling process and its ancestors. Every signal is sent on
// an OS-pinned identity: a Linux pidfd re-verified against the recorded start
// ticks and owner, a Windows process handle re-verified with GetProcessTimes
// and GetTokenUser, or on macOS a kern.proc.pid start time and UID re-check
// immediately before kill(2).
//
// contain freezes trees top-down (SIGSTOP / NtSuspendProcess) and records each
// frozen identity in contained.json so release or TTL expiry can resume them
// bottom-up, refusing any PID whose start identity no longer matches.
// terminate sends SIGTERM, waits a bounded grace, freezes the survivors and
// their children, then kills them (SIGKILL / TerminateProcess).
//
// The package has no gateway imports and starts no goroutines: the Z0 CLI,
// the Z1 hook guardian and (later) the OSS gateway drive it. When no contain
// or terminate directive is active and nothing is recorded to resume, it
// arms no timer and costs nothing.
//
// Honest limit: a long SIGSTOP of an interactive Unix terminal job triggers
// shell job control; after release the user may need `fg`. terminate is the
// recommended mode for persistent incidents.
package contain

import (
	"errors"
	"strconv"
	"time"
)

// Hard bounds.
const (
	// MaxSignalsPerSweep caps signals sent in one sweep (blast-radius bound).
	MaxSignalsPerSweep = 256
	// MaxTreeNodes caps one agent tree walk.
	MaxTreeNodes = 1024
	// MaxContainedEntries caps contained.json.
	MaxContainedEntries = 4096
	// MaxFreezeRounds bounds the top-down freeze re-sweep that catches fork races.
	MaxFreezeRounds = 5
	// DefaultTerminateGrace is the SIGTERM grace before survivors are killed.
	DefaultTerminateGrace = 3 * time.Second
	// MaxTerminateGrace bounds a configured grace.
	MaxTerminateGrace = 30 * time.Second
	// MaxResumeFailures drops a contained entry whose resume keeps failing
	// (for example EPERM) so one stuck row cannot keep the guardian armed.
	MaxResumeFailures = 5
)

// Op is one signaling primitive.
type Op int

const (
	// OpFreeze stops a process (SIGSTOP / NtSuspendProcess).
	OpFreeze Op = iota + 1
	// OpResume continues a frozen process (SIGCONT / NtResumeProcess).
	OpResume
	// OpTerminate asks a process to exit (SIGTERM). Windows has no
	// equivalent and answers ErrUnsupported.
	OpTerminate
	// OpKill ends a process (SIGKILL / TerminateProcess).
	OpKill
)

func (o Op) String() string {
	switch o {
	case OpFreeze:
		return "freeze"
	case OpResume:
		return "resume"
	case OpTerminate:
		return "terminate"
	case OpKill:
		return "kill"
	default:
		return "unknown"
	}
}

var (
	// ErrGone reports that the process no longer exists.
	ErrGone = errors.New("contain: process is gone")
	// ErrIdentityMismatch reports that the PID now names another process
	// (start identity or owner changed): it is never signaled.
	ErrIdentityMismatch = errors.New("contain: process identity changed")
	// ErrUnsupported reports an operation this platform cannot perform.
	ErrUnsupported = errors.New("contain: operation unsupported on this platform")
	// ErrBusy reports that another sweep holds the containment lock.
	ErrBusy = errors.New("contain: another containment sweep is running")
)

// Proc is one process-table row with the facts selection needs.
type Proc struct {
	PID  int
	PPID int
	// Name is the executable base name.
	Name string
	// Exe is the resolved executable path ("" when unknown).
	Exe string
	// Cmdline is the space-joined argv.
	Cmdline string
	// UID is the verified effective POSIX owner (nil when not verified).
	UID *uint32
	// SID is the Windows owner SID ("" when unknown).
	SID string
	// User is the owner account name when cheaply known.
	User string
	// StartIdentity is the OS start record (Linux start ticks, macOS
	// "sec.usec", Windows creation FILETIME); "" when unknown.
	StartIdentity string
}

// Identity is what a signal is pinned to.
type Identity struct {
	PID           int     `json:"pid"`
	StartIdentity string  `json:"start_identity"`
	UID           *uint32 `json:"uid,omitempty"`
	SID           string  `json:"sid,omitempty"`
}

func (id Identity) key() string { return strconv.Itoa(id.PID) + "@" + id.StartIdentity }

// owner is the zero-PII owner key ("uid:N" or "sid:S-1-...").
func (id Identity) owner() string {
	if id.SID != "" {
		return "sid:" + id.SID
	}
	if id.UID != nil {
		return "uid:" + strconv.FormatUint(uint64(*id.UID), 10)
	}
	return ""
}

func (p Proc) identity() Identity {
	return Identity{PID: p.PID, StartIdentity: p.StartIdentity, UID: p.UID, SID: p.SID}
}

// Signaler sends race-free, identity-verified signals.
type Signaler interface {
	// Signal re-verifies id on an OS-pinned reference and performs op.
	// It returns ErrGone, ErrIdentityMismatch, ErrUnsupported or an OS error.
	Signal(id Identity, op Op) error
	// Alive reports whether id still names a live process.
	Alive(id Identity) bool
	// FreezeIsIdempotent reports whether repeating OpFreeze is harmless
	// (SIGSTOP) rather than counted (Windows suspend count).
	FreezeIsIdempotent() bool
}

// Lister reads the process table.
type Lister func() ([]Proc, error)
