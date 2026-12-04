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

package acquire

import (
	"net"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/netprobe"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

// The wire types are declared separately from the domain types on purpose.
//
// Encoding the domain structs directly would make every field addition a
// silent protocol change between two processes that may be upgraded at
// different times. Keeping an explicit projection means a new field has to
// be added here to cross, which is the moment to think about whether it
// should.

type wireProcess struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid,omitempty"`
	Name    string `json:"name,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
	User    string `json:"user,omitempty"`
	// EffectiveUID is sent only in the owner-aware process projection.
	EffectiveUID     *int   `json:"effective_uid,omitempty"`
	NativeStartTicks uint64 `json:"native_start_ticks,omitempty"`
	// UserSID and Session carry the Windows owner and session, so a
	// brokered read attributes findings as a direct one does (GAP-1250).
	UserSID   string `json:"user_sid,omitempty"`
	Session   uint32 `json:"session,omitempty"`
	CPUNanos  int64  `json:"cpu_ns,omitempty"`
	RSSBytes  int64  `json:"rss,omitempty"`
	StartedAt int64  `json:"started_unix_ns,omitempty"`
}

func encodeProcess(row procprobe.Process) wireProcess {
	out := wireProcess{
		PID: row.PID, PPID: row.PPID, Name: row.Name, Cmdline: row.Cmdline,
		User: row.User, UserSID: row.UserSID, Session: row.SessionID,
		EffectiveUID: copyInt(row.EffectiveUID), NativeStartTicks: row.NativeStartTicks,
		CPUNanos: int64(row.CPUTime), RSSBytes: row.RSSBytes,
	}
	if !row.StartedAt.IsZero() {
		out.StartedAt = row.StartedAt.UnixNano()
	}
	return out
}

func decodeProcess(row wireProcess) procprobe.Process {
	out := procprobe.Process{
		PID: row.PID, PPID: row.PPID, Name: row.Name, Cmdline: row.Cmdline,
		User: row.User, UserSID: row.UserSID, SessionID: row.Session,
		EffectiveUID: copyInt(row.EffectiveUID), NativeStartTicks: row.NativeStartTicks,
		CPUTime: time.Duration(row.CPUNanos), RSSBytes: row.RSSBytes,
	}
	if row.StartedAt != 0 {
		out.StartedAt = time.Unix(0, row.StartedAt)
	}
	return out
}

type wireConnection struct {
	PID        int    `json:"pid,omitempty"`
	LocalPort  int    `json:"local_port,omitempty"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	State      string `json:"state,omitempty"`
}

func encodeConnection(row netprobe.Connection) wireConnection {
	out := wireConnection{
		PID: row.PID, LocalPort: row.LocalPort,
		RemotePort: row.RemotePort, State: string(row.State),
	}
	if row.RemoteIP != nil {
		out.RemoteIP = row.RemoteIP.String()
	}
	return out
}

func decodeConnection(row wireConnection) netprobe.Connection {
	out := netprobe.Connection{
		PID: row.PID, LocalPort: row.LocalPort,
		RemotePort: row.RemotePort, State: netprobe.State(row.State),
	}
	if row.RemoteIP != "" {
		// A peer address that will not parse is dropped rather than carried
		// as a nil-but-present field: a connection with a port and no
		// address is the shape the netprobe tests reject as impossible.
		if parsed := net.ParseIP(row.RemoteIP); parsed != nil {
			out.RemoteIP = parsed
		}
	}
	return out
}

type wireEvent struct {
	Kind           string `json:"kind"`
	PID            int    `json:"pid,omitempty"`
	PPID           int    `json:"ppid,omitempty"`
	ResponsiblePID int    `json:"responsible_pid,omitempty"`
	Name           string `json:"name,omitempty"`
	Cmdline        string `json:"cmdline,omitempty"`
	Path           string `json:"path,omitempty"`
	// Regular-file access is supplied by the opt-in file access stream.
	FileAccess         string `json:"file_access,omitempty"`
	FileAccessEvidence string `json:"file_access_evidence,omitempty"`
	FileDevice         int64  `json:"file_device,omitempty"`
	FileInode          uint64 `json:"file_inode,omitempty"`
	NativeStartTicks   uint64 `json:"native_start_ticks,omitempty"`
	Detail             string `json:"detail,omitempty"`
	User               string `json:"user,omitempty"`
	// UserSID is the account the event named for its process; the owner
	// book attributes the finding to it (GAP-1464).
	UserSID    string `json:"user_sid,omitempty"`
	AtUnixNano int64  `json:"at_unix_ns,omitempty"`
	// The Tetragon fields. Every one is omitempty, so a gateway that
	// predates them ignores them and a helper that predates them simply
	// never sends them; protocolVersion is unchanged.
	Exe          string `json:"exe,omitempty"`
	UID          *int   `json:"uid,omitempty"`
	AUID         *int   `json:"auid,omitempty"`
	ExecID       string `json:"exec_id,omitempty"`
	ParentExecID string `json:"parent_exec_id,omitempty"`
	StartNS      int64  `json:"start_ns,omitempty"`
	ContainerID  string `json:"container_id,omitempty"`
	Source       string `json:"source,omitempty"`
	Policy       string `json:"policy,omitempty"`
	Outcome      string `json:"outcome,omitempty"`
	Control      string `json:"control,omitempty"`
	Remote       string `json:"remote,omitempty"`
	Self         bool   `json:"self,omitempty"`
	Hook         string `json:"hook,omitempty"`
	HookTools    int    `json:"hook_tools,omitempty"`
	// The fields of an event of a Tetragon policy (plane.Event), omitempty
	// like the ones above. An event of the host's own policies travels in an
	// eventStreamFrame's policy_event member, which a gateway that predates
	// it skips.
	PolicyOwner    string   `json:"policy_owner,omitempty"`
	KernelHookType string   `json:"kernel_hook_type,omitempty"`
	KernelFunction string   `json:"kernel_function,omitempty"`
	KernelAction   string   `json:"kernel_action,omitempty"`
	PolicyMode     string   `json:"policy_mode,omitempty"`
	PolicyTags     []string `json:"policy_tags,omitempty"`
	PolicyMessage  string   `json:"policy_message,omitempty"`
	Target         string   `json:"target,omitempty"`
	Count          int      `json:"count,omitempty"`
	// The exec-time image identity the helper read (plane.Event); a gateway
	// that is not root cannot read another account's image itself.
	ImageSHA256  string `json:"image_sha256,omitempty"`
	ImageVersion string `json:"image_version,omitempty"`
	// ImageDigestState is plane.Event's (read, pending or failed),
	// omitempty like the fields above: a gateway that predates it ignores
	// it, and a helper that predates it sends none, which the host plane
	// treats as no digest coming (cowork-1-0-8 GAP-0067).
	ImageDigestState string `json:"image_digest_state,omitempty"`
	// Fork is plane.Event's: an exec event that is the kernel's fork of the
	// process. omitempty: a gateway that predates it ignores it, and from a
	// helper that predates it every event is an exec, as before.
	Fork bool `json:"fork,omitempty"`
}

func encodeEvent(event plane.Event) wireEvent {
	out := wireEvent{
		Kind: string(event.Kind), PID: event.PID, PPID: event.PPID,
		ResponsiblePID: event.ResponsiblePID, Name: event.Name,
		Cmdline: event.Cmdline, Path: event.Path, Detail: event.Detail,
		FileAccess: string(event.FileAccess), FileDevice: event.FileDevice, FileInode: event.FileInode,
		FileAccessEvidence: string(event.FileAccessEvidence),
		NativeStartTicks:   event.NativeStartTicks,
		User:               event.User, UserSID: event.UserSID,
		Exe: event.Exe, UID: copyInt(event.UID), AUID: copyInt(event.AUID),
		ExecID: event.ExecID, ParentExecID: event.ParentExecID, StartNS: event.StartNS,
		ContainerID: event.ContainerID, Source: string(event.Source),
		Policy: event.Policy, Outcome: string(event.Outcome), Control: event.Control, Remote: event.Remote,
		Self: event.Self, Hook: string(event.Hook), HookTools: event.HookTools,
		PolicyOwner: event.PolicyOwner, KernelHookType: event.KernelHookType, KernelFunction: event.KernelFunction,
		KernelAction: event.KernelAction, PolicyMode: event.PolicyMode, PolicyTags: copyStrings(event.PolicyTags),
		PolicyMessage: event.PolicyMessage, Target: event.Target, Count: event.Count,
		ImageSHA256: event.ImageSHA256, ImageVersion: event.ImageVersion,
		ImageDigestState: string(event.ImageDigestState), Fork: event.Fork,
	}
	if !event.At.IsZero() {
		out.AtUnixNano = event.At.UnixNano()
	}
	return out
}

func decodeEvent(event wireEvent) plane.Event {
	out := plane.Event{
		Kind: plane.Kind(event.Kind), PID: event.PID, PPID: event.PPID,
		ResponsiblePID: event.ResponsiblePID, Name: event.Name,
		Cmdline: event.Cmdline, Path: event.Path, Detail: event.Detail,
		FileAccess: plane.FileAccess(event.FileAccess), FileDevice: event.FileDevice, FileInode: event.FileInode,
		FileAccessEvidence: plane.FileAccessEvidence(event.FileAccessEvidence),
		NativeStartTicks:   event.NativeStartTicks,
		User:               event.User, UserSID: event.UserSID,
		Exe: event.Exe, UID: copyInt(event.UID), AUID: copyInt(event.AUID),
		ExecID: event.ExecID, ParentExecID: event.ParentExecID, StartNS: event.StartNS,
		ContainerID: event.ContainerID, Source: plane.EventSource(event.Source),
		Policy: event.Policy, Outcome: plane.KernelOutcome(event.Outcome), Control: event.Control, Remote: event.Remote,
		Self: event.Self, Hook: plane.HookMark(event.Hook), HookTools: event.HookTools,
		PolicyOwner: event.PolicyOwner, KernelHookType: event.KernelHookType, KernelFunction: event.KernelFunction,
		KernelAction: event.KernelAction, PolicyMode: event.PolicyMode, PolicyTags: copyStrings(event.PolicyTags),
		PolicyMessage: event.PolicyMessage, Target: event.Target, Count: event.Count,
		ImageSHA256: event.ImageSHA256, ImageVersion: event.ImageVersion,
		ImageDigestState: plane.DigestState(event.ImageDigestState), Fork: event.Fork,
	}
	if event.AtUnixNano != 0 {
		out.At = time.Unix(0, event.AtUnixNano)
	}
	return out
}

// copyInt keeps a decoded event from aliasing the value it was built from.
func copyInt(value *int) *int {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// copyStrings is copyInt for a list.
func copyStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	return append([]string(nil), values...)
}

type wireCoverage struct {
	Mechanism        string       `json:"mechanism,omitempty"`
	Kinds            []string     `json:"kinds,omitempty"`
	MissingKinds     []string     `json:"missing_kinds,omitempty"`
	Limitations      []string     `json:"limitations,omitempty"`
	FileDropAccess   bool         `json:"file_drop_access,omitempty"`
	FileDropPathOnly bool         `json:"file_drop_path_only,omitempty"`
	Backend          *wireBackend `json:"backend,omitempty"`
	// BufferDropped and KernelOverflows are plane.Coverage's: the helper's
	// own buffer drops and cn_proc overflows, which the gateway carries
	// across a reconnect with the backend's events_lost (cowork-1-0-8
	// GAP-0080). A helper that predates them sends none.
	BufferDropped   int64 `json:"buffer_dropped,omitempty"`
	KernelOverflows int64 `json:"kernel_overflows,omitempty"`
}

// wireBackend is plane.Backend on the wire (omitempty, like the Tetragon
// event fields).
type wireBackend struct {
	Kind           string              `json:"kind"`
	Version        string              `json:"version,omitempty"`
	Mode           string              `json:"mode,omitempty"`
	Socket         string              `json:"socket,omitempty"`
	EventsLost     int64               `json:"events_lost,omitempty"`
	LossKnown      bool                `json:"loss_known,omitempty"`
	FallbackReason string              `json:"fallback_reason,omitempty"`
	Policies       []wireBackendPolicy `json:"policies,omitempty"`
}

type wireBackendPolicy struct {
	Name  string `json:"name"`
	Mode  string `json:"mode,omitempty"`
	State string `json:"state,omitempty"`
	Error string `json:"error,omitempty"`
}

func encodeCoverage(coverage plane.Coverage) wireCoverage {
	out := wireCoverage{
		Mechanism: coverage.Mechanism, Limitations: coverage.Limitations,
		FileDropAccess: coverage.FileDropAccess, FileDropPathOnly: coverage.FileDropPathOnly,
		BufferDropped: coverage.BufferDropped, KernelOverflows: coverage.KernelOverflows,
	}
	for _, kind := range coverage.Kinds {
		out.Kinds = append(out.Kinds, string(kind))
	}
	for _, kind := range coverage.MissingKinds {
		out.MissingKinds = append(out.MissingKinds, string(kind))
	}
	if backend := coverage.Backend; backend != nil {
		wire := &wireBackend{
			Kind: backend.Kind, Version: backend.Version, Mode: backend.Mode, Socket: backend.Socket,
			EventsLost: backend.EventsLost, LossKnown: backend.LossKnown, FallbackReason: backend.FallbackReason,
		}
		for _, policy := range backend.Policies {
			wire.Policies = append(wire.Policies, wireBackendPolicy(policy))
		}
		out.Backend = wire
	}
	return out
}

func decodeCoverage(coverage wireCoverage) plane.Coverage {
	out := plane.Coverage{
		Mechanism: coverage.Mechanism, Limitations: coverage.Limitations,
		FileDropAccess: coverage.FileDropAccess, FileDropPathOnly: coverage.FileDropPathOnly,
		BufferDropped: coverage.BufferDropped, KernelOverflows: coverage.KernelOverflows,
	}
	for _, kind := range coverage.Kinds {
		out.Kinds = append(out.Kinds, plane.Kind(kind))
	}
	for _, kind := range coverage.MissingKinds {
		out.MissingKinds = append(out.MissingKinds, plane.Kind(kind))
	}
	if wire := coverage.Backend; wire != nil {
		backend := &plane.Backend{
			Kind: wire.Kind, Version: wire.Version, Mode: wire.Mode, Socket: wire.Socket,
			EventsLost: wire.EventsLost, LossKnown: wire.LossKnown, FallbackReason: wire.FallbackReason,
		}
		for _, policy := range wire.Policies {
			backend.Policies = append(backend.Policies, plane.BackendPolicy(policy))
		}
		out.Backend = backend
	}
	return out
}
