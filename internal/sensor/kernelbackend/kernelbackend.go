// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

// Package kernelbackend picks the one kernel backend the managed Linux sensor
// helper runs DefenseClaw's kernel controls on, and names what that backend
// can do.
//
// A host runs one backend at a time: Tetragon (TracingPolicy over its gRPC
// socket), Shirudo (signed, TPM-measured BPF LSM shields; a Shirudo-enforcing
// host refuses Tetragon's programs) or native (cn_proc and fanotify,
// observation only). The policy work (enrollment, burn-in, modes, enforce_ack,
// pause, state) stays in internal/sensor/kernelpolicy; this package only
// decides which backend carries it and why, so status and verify say the same
// thing everywhere.
//
// Behavior is driven by Capabilities, not by the backend's name: whether a
// backend can deny at all, whether a policy change applies at run time or
// needs a rebuild, and how kernel events join hook events.
//
// The choice is fail closed. A backend the administrator names explicitly is
// never swapped for another one: when it is absent the mode is capped at
// consume with a reason. Only "auto" probes, in a fixed order. Mode off
// probes nothing and starts nothing.
package kernelbackend

import (
	"context"
	"fmt"
	"strings"
)

// Kind names a kernel backend. The tetragon and native values are the
// plane.Backend kinds the helper already reports on the wire.
type Kind string

const (
	// KindAuto probes in a fixed order: Shirudo enforcing, then Tetragon.
	KindAuto Kind = "auto"
	// KindTetragon is the customer's Tetragon 1.7.x.
	KindTetragon Kind = "tetragon"
	// KindShirudo is a Shirudo-enforcing host with a DefenseClaw shield.
	KindShirudo Kind = "shirudo"
	// KindNative is cn_proc and fanotify: observation only, never a deny.
	KindNative Kind = "native"
	// KindUnknown stands for a backend name this build does not know (a
	// hand-edited drop-in, or one a newer release wrote before a downgrade).
	// It is never a value to configure: Select caps it with a reason, and
	// nothing falls back to Tetragon.
	KindUnknown Kind = "unknown"
)

// Kinds lists every value enterprise.kernel.backend accepts, auto first.
var Kinds = []Kind{KindAuto, KindTetragon, KindShirudo, KindNative}

// ParseKind reads enterprise.kernel.backend. Empty is auto. Anything else
// that is not a kind is an error with KindUnknown, which the caller keeps
// (Select caps it) and notes.
func ParseKind(value string) (Kind, error) {
	kind := Kind(strings.ToLower(strings.TrimSpace(value)))
	if kind == "" {
		return KindAuto, nil
	}
	for _, known := range Kinds {
		if kind == known {
			return kind, nil
		}
	}
	return KindUnknown, fmt.Errorf("kernelbackend: unknown backend %q", value)
}

// Lineage is how a backend ties a kernel event to the agent process tree.
type Lineage string

const (
	// LineageExecID: each event carries the exec id of its process and its
	// parent, so a hook event joins a kernel event exactly (Tetragon).
	LineageExecID Lineage = "exec_id"
	// LineageTaskBits: the shield labels the agent's tasks in the kernel and
	// the label is inherited by children; joins go by pid and time window.
	LineageTaskBits Lineage = "task_bits"
	// LineageNone: no lineage beyond pid and parent pid at read time.
	LineageNone Lineage = "none"
)

// Capabilities are what a backend can do. Callers decide by these, never by
// the backend's name.
type Capabilities struct {
	Kind Kind `json:"kind"`
	// CanEnforce: the backend can refuse an operation in the kernel.
	CanEnforce bool `json:"can_enforce"`
	// RuntimePolicy: a change of enrolled users, binaries or mode applies at
	// run time. False means every change is a new signed build.
	RuntimePolicy bool `json:"runtime_policy"`
	// ReadDeny: the backend can refuse an open for reading (not only a
	// write), which the credential-file controls need.
	ReadDeny bool `json:"read_deny"`
	// Attest: the backend measures what it loads and can produce evidence a
	// remote verifier checks.
	Attest bool `json:"attest"`
	// Lineage is how kernel events join hook events.
	Lineage Lineage `json:"lineage"`
}

// CapabilitiesOf is the fixed capability table. Auto has none of its own: it
// takes those of the backend it selects.
func CapabilitiesOf(kind Kind) Capabilities {
	switch kind {
	case KindTetragon:
		return Capabilities{Kind: kind, CanEnforce: true, RuntimePolicy: true, ReadDeny: true, Lineage: LineageExecID}
	case KindShirudo:
		return Capabilities{Kind: kind, CanEnforce: true, ReadDeny: true, Attest: true, Lineage: LineageTaskBits}
	case KindNative:
		return Capabilities{Kind: kind, Lineage: LineageNone}
	}
	return Capabilities{Kind: kind, Lineage: LineageNone}
}

// Reason codes of a selection. They are status reason codes: a code, a colon
// and the detail.
const (
	// ReasonBackendUnavailable: the backend the administrator named is not
	// on this host (or not in this build); the mode is capped at consume.
	ReasonBackendUnavailable = "kernel_backend_unavailable"
	// ReasonShirudoEnforcing: auto found a Shirudo-enforcing host, where
	// Tetragon cannot load its programs.
	ReasonShirudoEnforcing = "tetragon_unavailable_shirudo_enforcing"
	// ReasonBackendNative: the administrator named the native backend, which
	// observes only: no kernel control is loaded and Tetragon is not used.
	ReasonBackendNative = "kernel_backend_native"
	// ReasonBackendShirudo: the administrator named the Shirudo backend and
	// the host is a Shirudo-enforcing target: the DefenseClaw agent shield
	// enforces, and DefenseClaw loads no Tetragon policy (Preview).
	ReasonBackendShirudo = "kernel_backend_shirudo"
)

// Presence is one probe's answer.
type Presence struct {
	// Present: the backend is on this host and trusted (its socket or binary
	// passed the same trust checks every other root-owned input does).
	Present bool
	// Detail says why not, for the reason code.
	Detail string
}

// Prober answers whether one backend is present. A prober is only ever
// called by Select, and never in mode off.
type Prober func(ctx context.Context) Presence

// Probes are the probers this build has. A kind without a prober is not in
// this build: naming it explicitly caps the mode, and auto skips it.
type Probes map[Kind]Prober

// Selected is the outcome of a selection.
type Selected struct {
	// Want is the backend the drop-in asked for (auto when unset).
	Want Kind `json:"want"`
	// Kind is the backend that runs; empty in mode off.
	Kind Kind `json:"kind,omitempty"`
	// Capped is true when an explicitly named backend is absent: nothing
	// loads policies and the mode is capped at consume. Kind then still
	// names the wanted backend, so status never claims another one runs.
	Capped bool `json:"capped,omitempty"`
	// Reason is a reason code with detail when Kind is not simply Want, or
	// when Capped.
	Reason string `json:"reason,omitempty"`
	// Capabilities are Kind's; zero in mode off.
	Capabilities Capabilities `json:"capabilities"`
}

// Select picks the backend for the helper's life.
//
//   - off: nothing is selected and no prober runs (off costs nothing);
//   - an explicit kind: that kind, never another one. Tetragon and native
//     are always selected as named: Tetragon's own reachability and
//     version checks run inside its reconciler and stream, as before this
//     package existed. Any other kind must have a prober in this build
//     that reports it present, or it is Capped with ReasonBackendUnavailable;
//   - auto: Shirudo when this build has a Shirudo prober and it reports an
//     enforcing host; otherwise Tetragon (whose stream falls back to native
//     events on its own, with its own fallback reason).
func Select(ctx context.Context, off bool, want Kind, probes Probes) Selected {
	if want == "" {
		want = KindAuto
	}
	out := Selected{Want: want}
	if off {
		return out
	}
	switch want {
	case KindTetragon, KindNative:
		out.Kind = want
	case KindAuto:
		out.Kind = KindTetragon
		if probe := probes[KindShirudo]; probe != nil {
			if presence := probe(ctx); presence.Present {
				out.Kind, out.Reason = KindShirudo, ReasonShirudoEnforcing+": auto selected shirudo"
			}
		}
	default:
		out.Kind = want
		probe := probes[want]
		if probe == nil {
			out.Capped, out.Reason = true, fmt.Sprintf("%s: %s is not available in this build", ReasonBackendUnavailable, want)
			break
		}
		if presence := probe(ctx); !presence.Present {
			out.Capped, out.Reason = true, fmt.Sprintf("%s: %s: %s", ReasonBackendUnavailable, want, presence.Detail)
		}
	}
	out.Capabilities = CapabilitiesOf(out.Kind)
	return out
}
