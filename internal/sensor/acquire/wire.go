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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// The protocol is deliberately tiny and closed.
//
// A client may ask for a fixed handful of things and may not describe any
// of them: the process table, the connection table, the event stream, DNS
// answers, liveness, the kernel-policy status and, from the Cowork VM
// helper, the discovery read of its configured homes. There is no path, no
// filter, no glob, no pid, and no command anywhere in a request. That is
// the whole security argument for putting a privileged
// process on the other end -- the set of things it will ever do is fixed at
// compile time, so a compromised client gains no reach it did not already
// have.
//
// Anything added here must preserve that. A field that lets the caller say
// *what* to read turns the helper into a confused deputy with root.
const (
	// OpProcesses asks for the process table.
	OpProcesses = "processes"
	// OpProcessesWithOwnership adds the native owner IDs of the same rows.
	OpProcessesWithOwnership = "processes_with_ownership"
	// OpConnections asks for the TCP table.
	OpConnections = "connections"
	// OpEvents subscribes to the Plane C event stream. The response is a
	// coverage frame followed by event frames until the connection closes.
	OpEvents = "events"
	// OpEventsWithFileAccess is the same stream and watch scope, with the
	// mode and identity of regular-file opens from sources that have them.
	// An older helper or unsupported source refuses this fixed operation.
	OpEventsWithFileAccess = "events_with_file_access"
	// OpDNS subscribes to observed DNS answers.
	OpDNS = "dns"
	// OpDNSWithEvidence adds answer time and conflict metadata to the same
	// fixed passive stream. It accepts no query or process selector.
	OpDNSWithEvidence = "dns_with_evidence"
	// OpHealth is a liveness probe that reads nothing.
	OpHealth = "health"
	// OpKernelStatus asks what the helper's kernel-policy reconciler has
	// applied (managed Linux with Tetragon): a read of the helper's own
	// state, fieldless like every other request. The gateway never sends
	// policy; it only learns what is running.
	OpKernelStatus = "kernel_status"
	// OpDiscovery asks for the AI Discovery read of the user homes the
	// helper's own configuration names (cowork-1-0-8 GAP-0008): a fixed
	// allowlist of agent config, MCP, skill, rule and plugin paths, read
	// without following links and within byte caps, answered with names,
	// presence and modification times only. Fieldless like every other
	// request: the caller names no home and no path. Only an unmanaged Linux
	// helper (the Cowork VM package) serves it; every other helper answers
	// "unsupported operation", as a helper that predates it does. The body
	// carries its own schema version (inventory.BrokeredHomeReport), so
	// protocolVersion is unchanged and both directions stay compatible.
	OpDiscovery = "discovery"
)

// protocolVersion is bumped on any incompatible frame change. A mismatch is
// refused rather than negotiated: two versions of a privileged protocol
// guessing at each other is not a state worth supporting.
const protocolVersion = 1

// maxFrameBytes bounds a single frame. The process table on a large host is
// the biggest thing that crosses, and this leaves generous headroom while
// still refusing a frame that could only be an attempt to exhaust the peer.
const maxFrameBytes = 64 << 20

// Request is what a client sends. It carries an operation and nothing else
// that could widen what the server reads.
type Request struct {
	Version int    `json:"version"`
	Op      string `json:"op"`
}

// Response is the server's reply header. Payload follows in Body.
type Response struct {
	Version int             `json:"version"`
	Op      string          `json:"op"`
	Error   string          `json:"error,omitempty"`
	Body    json.RawMessage `json:"body,omitempty"`
}

// ProcessTable is the OpProcesses payload.
type ProcessTable struct {
	Rows    []wireProcess `json:"rows"`
	Skipped int           `json:"skipped"`
}

// ConnectionTable is the OpConnections payload.
type ConnectionTable struct {
	Rows         []wireConnection `json:"rows"`
	Unattributed int              `json:"unattributed"`
}

// KernelStatus is the OpKernelStatus reply. It carries policy names, modes,
// uids and counters, and nothing a user did: no path, no command line. The
// helper's kernel-policy reconciler fills it from its own state; a helper
// without one answers Available false.
type KernelStatus struct {
	// Available is false when this helper runs no kernel-policy reconciler
	// (mode off or consume, a platform without Tetragon, or no reconciler
	// in this build); Reason then says which.
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	// Mode is the effective enterprise.tetragon mode the helper runs.
	Mode string `json:"mode,omitempty"`
	// KernelPolicy is the digest of the built-in control set
	// (sha256:<12 hex>), the value enforce_ack approves.
	KernelPolicy string `json:"kernel_policy,omitempty"`
	// Applied is true when the last reconcile pass left Tetragon with the
	// policies the intent and the caps call for.
	Applied bool `json:"applied"`
	// Tetragon describes the agent as the reconciler last saw it.
	Tetragon *KernelTetragon `json:"tetragon,omitempty"`
	// Backend is the kernel backend the helper selected
	// (internal/sensor/kernelbackend): the one the drop-in asked for, the
	// one that runs, why, and what it can do. Tetragon facts stay in
	// Tetragon. Nil from a helper that predates it; old gateways ignore it.
	Backend *KernelBackend `json:"backend,omitempty"`
	// Shirudo describes a Shirudo-enforcing host when that backend runs:
	// the target's verdict and whether the DefenseClaw agent shield is
	// loaded. Nil otherwise; old gateways ignore it.
	Shirudo *KernelShirudo `json:"shirudo,omitempty"`
	// Policies are the DefenseClaw policies the helper recorded or found.
	Policies []KernelPolicyStatus `json:"policies,omitempty"`
	// Users is the per-uid enforcement scope and burn-in.
	Users []KernelUserStatus `json:"users,omitempty"`
	// Counters are named totals (would_block, blocked, roots_over_limit,
	// ...).
	Counters map[string]int64 `json:"counters,omitempty"`
	// Pause is the break-glass pause, when one is in force.
	Pause *KernelPause `json:"pause,omitempty"`
	// Overrides are the policy families an operator moved to monitor or
	// deleted (kernel_policy_operator_override).
	Overrides []string `json:"overrides,omitempty"`
	// Warnings are the reason codes in force (tetragon_*, kernel_*).
	Warnings []string `json:"warnings,omitempty"`
	// UpdatedUnixNano is when the reconciler last wrote its state.
	UpdatedUnixNano int64 `json:"updated_unix_ns,omitempty"`
	// CountersEpoch names the run of the helper's since-start counts
	// (Counters' would_block_total and blocked_total, CustomerEvents and
	// CustomerPolicies): a random id (kernelpolicy.NewEpoch) drawn when the
	// helper process starts. Another value is a restarted helper whose
	// counts began again at zero, so the gateway counts their growth from
	// zero rather than guessing a restart from a count that went down,
	// which misses one whose new count already passed the old
	// (cowork-1-0-8 GAP-0080). Compared for equality only. Zero from a
	// helper that predates it.
	CountersEpoch int64 `json:"counters_epoch,omitempty"`
	// Changes is the reconciler's bounded ring of state changes, oldest
	// first; the gateway drains it by Seq into log.ai.runtime.kernel_policy
	// records (the helper emits no telemetry itself).
	Changes []KernelChange `json:"changes,omitempty"`
	// SeqEpoch names the sequence the Changes' Seq count in: the helper
	// starts a new one, again at 1, when its state file is missing or
	// unreadable. Another value is a restarted sequence (cowork-1-0-8
	// GAP-0080). Zero from a helper that predates it.
	SeqEpoch int64 `json:"seq_epoch,omitempty"`
	// IntentMode is the enterprise.tetragon mode the drop-in asks for, before
	// any cap (Mode is what runs). Approval says whether enforce_ack approves
	// this build's kernel controls: not_needed (the mode is not enforce),
	// missing, stale or approved.
	IntentMode string `json:"intent_mode,omitempty"`
	Approval   string `json:"approval,omitempty"`
	// CustomerPolicies are the host's own Tetragon policies (at most 64):
	// names, modes and the helper's counts of their kprobe and LSM events.
	// CustomerEvents totals every customer policy, listed or not. Present
	// in every mode with an event stream (consume, observe, enforce).
	CustomerPolicies []KernelCustomerPolicy `json:"customer_policies,omitempty"`
	CustomerEvents   *KernelCustomerEvents  `json:"customer_events,omitempty"`
}

// KernelCustomerPolicy is one of the host's own Tetragon policies as the
// helper saw it. DefenseClaw reads its events and never changes it.
type KernelCustomerPolicy struct {
	Name  string `json:"name"`
	Mode  string `json:"mode,omitempty"`
	State string `json:"state,omitempty"`
	KernelCustomerEvents
}

// KernelCustomerEvents count kprobe and LSM events of the host's own
// policies in the helper: every one it received (seen), the ones it
// forwarded (forwarded, folded repeats included), the ones it did not
// (dropped: over the volume budget, DefenseClaw's own processes, or
// customer_events off) and those of container processes (container, never
// forwarded).
type KernelCustomerEvents struct {
	Seen      int64 `json:"seen"`
	Forwarded int64 `json:"forwarded"`
	Dropped   int64 `json:"dropped"`
	Container int64 `json:"container,omitempty"`
	// Capped are the dropped events that went over the volume budget (the
	// rest of Dropped are DefenseClaw's own processes' and those
	// customer_events off kept back).
	Capped int64 `json:"capped,omitempty"`
}

// KernelChange is one kernel-policy state change.
type KernelChange struct {
	Seq        uint64 `json:"seq"`
	AtUnixNano int64  `json:"at_unix_ns,omitempty"`
	// Event is loaded, mode_changed, removed, operator_override, paused,
	// resumed, orphaned, reconcile_failed, ack_stale, uid_ready,
	// uid_burnin, tetragon_restarted or fallback.
	Event  string `json:"event"`
	Policy string `json:"policy,omitempty"`
	Family string `json:"family,omitempty"`
	Mode   string `json:"mode,omitempty"`
	State  string `json:"state,omitempty"`
	UID    *int   `json:"uid,omitempty"`
	Reason string `json:"reason,omitempty"`
	// CoveredSeconds and NeededSeconds are the user's burn-in progress at
	// the change, on uid_progress, uid_burnin and uid_ready.
	CoveredSeconds int64 `json:"covered_seconds,omitempty"`
	NeededSeconds  int64 `json:"needed_seconds,omitempty"`
}

// KernelTetragon is the agent the reconciler talks to.
type KernelTetragon struct {
	Version   string `json:"version,omitempty"`
	Socket    string `json:"socket,omitempty"`
	PID       int    `json:"pid,omitempty"`
	Connected bool   `json:"connected"`
	// KeepSensorsOnExit and LSM are the GetInfo facts enforcement needs;
	// nil when unknown (Tetragon 1.6 has no GetInfo).
	KeepSensorsOnExit *bool `json:"keep_sensors_on_exit,omitempty"`
	LSM               *bool `json:"lsm,omitempty"`
	// Installed is whether Tetragon's discovery file exists, so a host
	// without Tetragon on the native backend is not read as a fallback; nil
	// from a helper that predates it.
	Installed *bool `json:"installed,omitempty"`
}

// KernelBackend is the helper's kernel backend selection. Want is
// enterprise.kernel.backend (auto when unset); Kind is the backend that runs
// (empty in mode off). Capped is true when an explicitly named backend is
// absent: nothing loads policies and the mode is capped at consume; Reason
// then names why (kernel_backend_unavailable:...). The booleans and Lineage
// are the backend's capabilities.
type KernelBackend struct {
	Want          string `json:"want"`
	Kind          string `json:"kind,omitempty"`
	Capped        bool   `json:"capped,omitempty"`
	Reason        string `json:"reason,omitempty"`
	CanEnforce    bool   `json:"can_enforce"`
	RuntimePolicy bool   `json:"runtime_policy"`
	ReadDeny      bool   `json:"read_deny"`
	Attest        bool   `json:"attest"`
	Lineage       string `json:"lineage,omitempty"`
}

// KernelPolicyStatus is one DefenseClaw policy.
type KernelPolicyStatus struct {
	Name   string `json:"name"`
	Family string `json:"family,omitempty"`
	Mode   string `json:"mode,omitempty"`
	State  string `json:"state,omitempty"`
	Error  string `json:"error,omitempty"`
	// Recorded is true when the helper's own state lists the name.
	Recorded bool `json:"recorded"`
}

// KernelUserStatus is one enrolled uid.
type KernelUserStatus struct {
	UID int `json:"uid"`
	// Mode is enforce, burnin, monitor or observe_only.
	Mode           string           `json:"mode,omitempty"`
	Ready          bool             `json:"ready"`
	CoveredSeconds int64            `json:"covered_seconds,omitempty"`
	BurnInSeconds  int64            `json:"burn_in_seconds,omitempty"`
	Hits           map[string]int64 `json:"hits,omitempty"`
	Connectors     []string         `json:"connectors,omitempty"`
	Reason         string           `json:"reason,omitempty"`
	// WindowStartUnixNano is when the user's burn-in window started
	// (burnin.json), so a reader can turn covered agent time into a calendar
	// estimate (kernelpolicy.BurnInETA); 0 when the helper has no record.
	WindowStartUnixNano int64 `json:"window_start_unix_ns,omitempty"`
}

// KernelPause is the break-glass pause.
type KernelPause struct {
	UntilUnixNano int64  `json:"until_unix_ns,omitempty"`
	UntilReboot   bool   `json:"until_reboot,omitempty"`
	SetByUID      int    `json:"set_by_uid"`
	SetAtUnixNano int64  `json:"set_at_unix_ns,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// ErrVersionMismatch is returned when the peer speaks a different protocol.
var ErrVersionMismatch = errors.New("acquire: protocol version mismatch")

// writeFrame writes one length-prefixed JSON value.
func writeFrame(conn net.Conn, value any, deadline time.Duration) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("acquire: encode frame: %w", err)
	}
	if len(payload) > maxFrameBytes {
		return fmt.Errorf("acquire: frame of %d bytes exceeds the %d cap", len(payload), maxFrameBytes)
	}
	if deadline > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(deadline))
	}
	var header [4]byte
	header[0] = byte(len(payload) >> 24)
	header[1] = byte(len(payload) >> 16)
	header[2] = byte(len(payload) >> 8)
	header[3] = byte(len(payload))
	if _, err := conn.Write(header[:]); err != nil {
		return fmt.Errorf("acquire: write frame header: %w", err)
	}
	if _, err := conn.Write(payload); err != nil {
		return fmt.Errorf("acquire: write frame: %w", err)
	}
	return nil
}

// readFrame reads one length-prefixed JSON value into target.
func readFrame(conn net.Conn, target any, deadline time.Duration) error {
	if deadline > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(deadline))
	}
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	size := int(header[0])<<24 | int(header[1])<<16 | int(header[2])<<8 | int(header[3])
	if size < 0 || size > maxFrameBytes {
		// A declared length is peer-supplied. Allocating on it unchecked is
		// how a helper becomes the thing that kills the host.
		return fmt.Errorf("acquire: peer declared a %d byte frame, cap is %d", size, maxFrameBytes)
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return err
	}
	return json.Unmarshal(payload, target)
}

// KernelShirudo is what `shirudo status` says about a Shirudo-enforcing
// host, as the helper last read it (cached for 30 s). It carries no path
// and no record of what a user did.
type KernelShirudo struct {
	// Verdict is ok, degraded or tampered; Reason names the cause of a
	// verdict other than ok. Error is set instead when status could not be
	// read.
	Verdict string `json:"verdict,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Error   string `json:"error,omitempty"`
	// ShieldLoaded is true when the DefenseClaw agent shield is pinned;
	// ShieldPayload is its payload digest and ShieldLoadedAt when it loaded.
	ShieldLoaded   bool   `json:"shield_loaded"`
	ShieldPayload  string `json:"shield_payload,omitempty"`
	ShieldLoadedAt string `json:"shield_loaded_at,omitempty"`
	// TamperAttempts is the target's count of refused BPF operations this
	// boot.
	TamperAttempts uint64 `json:"tamper_attempts,omitempty"`
}
