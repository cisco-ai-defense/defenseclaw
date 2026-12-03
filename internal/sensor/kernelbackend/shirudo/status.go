// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend"
)

// RuntimeBinary is the trusted shirudo on a target: the binary on the
// dm-verity runtime image. Shirudo's LSM lets only tasks that executed it
// read its state, so a copy elsewhere reports "Permission denied".
const RuntimeBinary = "/run/shirudo/runtime/usr/bin/shirudo"

// ShieldName is the upatch name of the DefenseClaw agent shield (its
// source file's base name), and EventsMap the map its decoder exports.
const (
	ShieldName = "agent-shield"
	EventsMap  = "dc_events"
)

// Verdicts of shirudo status, worst first.
const (
	VerdictTampered = "tampered"
	VerdictDegraded = "degraded"
	VerdictOK       = "ok"
)

// Status is the part of `shirudo status --json` (schema 1) DefenseClaw
// reads. Unknown fields are ignored: a newer Shirudo adds fields, and the
// ones read here are the documented ones.
type Status struct {
	Schema               int         `json:"schema"`
	Verdict              string      `json:"status"`
	Reason               *string     `json:"reason"`
	IsTarget             bool        `json:"is_target"`
	LSMAttached          bool        `json:"lsm_attached"`
	KeyringSerialMatches *bool       `json:"keyring_serial_matches"`
	Conditions           []Condition `json:"conditions"`
	Loaded               []Loaded    `json:"upatches_loaded"`
	Tamper               struct {
		Total uint64 `json:"total"`
	} `json:"tamper_attempts"`
}

// Condition is one of the seven status conditions.
type Condition struct {
	Type   string `json:"type"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Loaded is one upatch pinned on the target.
type Loaded struct {
	Name          string `json:"name"`
	Location      string `json:"location"`
	Status        string `json:"status"`
	LoadedAt      string `json:"loaded_at"`
	PayloadSHA256 string `json:"payload_sha256"`
}

// ParseStatus reads `shirudo status --json`.
func ParseStatus(raw []byte) (Status, error) {
	var s Status
	if err := json.Unmarshal(raw, &s); err != nil {
		return Status{}, fmt.Errorf("shirudo: status --json: %w", err)
	}
	if s.Schema != 1 {
		return Status{}, fmt.Errorf("shirudo: status --json schema %d; this build reads schema 1", s.Schema)
	}
	switch s.Verdict {
	case VerdictOK, VerdictDegraded, VerdictTampered:
	default:
		return Status{}, fmt.Errorf("shirudo: status --json verdict %q is not one this build knows", s.Verdict)
	}
	return s, nil
}

// Enforcing reports a Shirudo-enforcing target: shirudo init ran (the host
// is a target) and its LSM link is pinned. Such a host refuses Tetragon's
// programs whatever the verdict says.
func (s Status) Enforcing() bool { return s.IsTarget && s.LSMAttached }

// Shield returns the DefenseClaw agent shield when it is loaded.
func (s Status) Shield() (Loaded, bool) {
	for _, l := range s.Loaded {
		if l.Name == ShieldName {
			return l, true
		}
	}
	return Loaded{}, false
}

// Why says in one line what a non-ok verdict means.
func (s Status) Why() string {
	if s.Verdict == VerdictOK {
		return ""
	}
	why := s.Verdict
	if s.Reason != nil && *s.Reason != "" {
		why += ": " + *s.Reason
	}
	return why
}

// Runner runs the trusted shirudo binary with arguments and returns its
// standard output. The helper's runner checks the binary's trust first.
type Runner func(ctx context.Context, args ...string) ([]byte, error)

// ErrUntrusted is returned by a Runner whose binary failed the trust check.
var ErrUntrusted = errors.New("shirudo: the runtime binary is not root-owned or is writable by others")

// Probe answers whether this host is a Shirudo-enforcing target. It is the
// kernelbackend prober of the Shirudo backend: Select calls it only for
// auto or an explicit shirudo, never in mode off.
func Probe(run Runner) kernelbackend.Prober {
	return func(ctx context.Context) kernelbackend.Presence {
		status, err := ReadStatus(ctx, run)
		if err != nil {
			return kernelbackend.Presence{Detail: err.Error()}
		}
		if !status.Enforcing() {
			return kernelbackend.Presence{Detail: "not a Shirudo-enforcing target (shirudo init has not attached its LSM)"}
		}
		return kernelbackend.Presence{Present: true}
	}
}

// ReadStatus runs `shirudo status --json` and parses it.
func ReadStatus(ctx context.Context, run Runner) (Status, error) {
	if run == nil {
		return Status{}, errors.New("shirudo: no runtime binary in this build")
	}
	out, err := run(ctx, "status", "--json")
	if err != nil {
		return Status{}, fmt.Errorf("shirudo: status --json: %s", strings.TrimSpace(err.Error()))
	}
	return ParseStatus(out)
}
