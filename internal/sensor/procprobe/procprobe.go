// Copyright 2026 Cisco Systems, Inc. and its affiliates
// Copyright (c) 2026 Mike Storm. All rights reserved.
//
// Derived from ShadowClaw -- Universal Shadow AI Detector, by Mike Storm,
// Distinguished Engineer, CCIE Security 13847. Reimplemented in Go and
// absorbed into the DefenseClaw gateway; see NOTICE for the modifications.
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

// Package procprobe acquires the process table for the runtime planes.
//
// # Why this does not reuse internal/inventory's process snapshot
//
// The inventory detector's processInfo is deliberately data-minimized: it
// never holds a command line, arguments, environment, or full executable path,
// and it matches on executable basenames alone. That is a reviewed privacy
// choice for a continuously-running inventory.
//
// It is also exactly the blind spot the runtime planes exist to close. An
// agent framework running inside a bare `python3` is invisible to a
// basename-only detector, and the sequence a shell-capable agent walks is
// visible only in argv. So this package reads argv, and that is a deliberate
// privacy expansion rather than an oversight:
//
//   - it is gated by configuration, off unless the runtime planes are enabled;
//   - argv never reaches the wire raw. It is classified as content and passes
//     through the same v8 field-class projection as everything else, so each
//     destination's redaction profile governs it;
//   - only the process's own argv is read. No environment values are read at
//     any point, matching the inventory detector's env-var-names-only rule.
package procprobe

import (
	"time"
	"unicode/utf8"
)

// truncateUTF8 cuts a string to at most limit bytes, on a rune boundary.
//
// Slicing at a byte offset can land inside a multi-byte rune and leave
// invalid UTF-8 behind. Cmdline is emitted as a content-class telemetry
// field, and protobuf string fields reject invalid UTF-8, so one truncated
// rune fails the whole OTLP export of that record.
func truncateUTF8(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

// Process is one row of the process table, with the fields the runtime planes
// need and nothing more.
type Process struct {
	PID  int
	PPID int
	// Name is the executable basename.
	Name string
	// Cmdline is the full argument vector, space-joined. This is the field the
	// inventory detector deliberately does not collect; see the package doc.
	Cmdline string
	// User is the owning username, when the platform supplies one cheaply.
	User string
	// EffectiveUID comes from the opt-in POSIX ownership snapshot. It is nil
	// without ownership evidence for the same process instance.
	EffectiveUID *int
	// UserSID is the stable Windows owner identity, when available.
	UserSID string
	// SessionID is the Windows Remote Desktop Services session the process
	// runs in. Zero is the services session, or a platform without sessions,
	// and names no user.
	SessionID uint32
	// CPUTime is cumulative CPU consumed by the process. Plane A works on the
	// delta between two polls, not this absolute value: a long-lived process
	// has a large total and may be entirely idle now.
	CPUTime time.Duration
	// RSSBytes is resident set size. Plane A reads it as "large enough to hold
	// model weights", which is a weak signal on its own and weighted as such.
	RSSBytes int64
	// StartedAt is when the kernel created the process, zero when this
	// platform could not supply it.
	//
	// It exists to disambiguate a recycled pid. A pid is only unique while
	// the process lives, and the correlator joins runtime observations
	// against a discovery snapshot up to fifteen minutes old -- long enough
	// on a busy host for the number to have been handed to something else.
	// Matching on the number alone would then account for one process using
	// evidence about another, which is the one substitution this subsystem
	// must never make.
	StartedAt time.Time
	// NativeStartTicks is Linux /proc/<pid>/stat field 22 in the opt-in
	// ownership snapshot. It uses the same procfs clock as fanotify's actor
	// identity and is independent of converting that clock to wall time.
	NativeStartTicks uint64
}

// ProcKey names one process instance: its pid together with the instant the
// kernel created it.
//
// A pid names a process only while it lives. Windows hands an exited
// process's pid to the next process within seconds, so anything that
// remembers a process across polls -- an episode, an agent session, the
// owner a finding is attributed to -- keys on this pair, and a process that
// reuses an exited process's pid is never merged with it (GAP-1372).
//
// Start is in Unix nanoseconds, zero when the platform could not supply it;
// two zero-start keys of one pid cannot be told apart by the key alone.
type ProcKey struct {
	PID   int
	Start int64
}

// KeyOf is the ProcKey of the process pid created at started.
func KeyOf(pid int, started time.Time) ProcKey {
	if started.IsZero() {
		return ProcKey{PID: pid}
	}
	return ProcKey{PID: pid, Start: started.UnixNano()}
}

// Key is the process instance this row describes.
func (p Process) Key() ProcKey { return KeyOf(p.PID, p.StartedAt) }

// Started is the creation time the key carries, zero when unknown.
func (k ProcKey) Started() time.Time {
	if k.Start == 0 {
		return time.Time{}
	}
	return time.Unix(0, k.Start)
}

// Snapshot reads the current process table.
//
// A row the caller is not allowed to inspect is omitted rather than returned
// half-filled, because a half-filled row would be scored as though its missing
// fields were zero. The count of omitted rows is returned so an unprivileged
// run can report how much of the table it could not see, rather than reporting
// a quiet host.
func Snapshot() (rows []Process, skipped int, err error) { return snapshot() }
