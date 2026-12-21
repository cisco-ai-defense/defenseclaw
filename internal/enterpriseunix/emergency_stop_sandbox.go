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

package enterpriseunix

import (
	"errors"
	"time"
)

// Emergency Stop, the gateway-down sandbox stop (Z0 `emergency-stop engage
// --stop-sandboxes`). The running gateway already suspends and stops every
// covered sandbox through its daemon's policy answers; this fan-out stops
// them even while the gateway is down, through each account's own sandbox
// daemon (SandboxUserOps.StopSandboxes, the ExecStop of its unit: a
// MicroVM's disk is synced before its stop, and the sandboxes, their
// records and their work stay for `sandbox pull`). Linux and macOS only:
// a managed Windows host runs no per-account OpenShell daemon.

// ErrEmergencyStopSandboxesUnsupported is the fan-out on a platform without
// per-account sandbox daemons.
var ErrEmergencyStopSandboxesUnsupported = errors.New("the Emergency Stop sandbox fan-out is not supported on this platform")

// EmergencyStopAccount is an account the fan-out may stop the sandboxes of.
type EmergencyStopAccount struct {
	Name string
	UID  int
}

// EmergencyStopSandboxesOptions selects and bounds the fan-out.
type EmergencyStopSandboxesOptions struct {
	// Covers reports whether the Emergency Stop covers the sandboxes of
	// account a. groups are the account's groups when NeedGroups is set and
	// they could be read (known); a directive scoped to groups covers an
	// account whose groups are unknown (fail closed). Nil covers every
	// account.
	Covers func(a EmergencyStopAccount, groups []string, known bool) bool
	// NeedGroups reads each account's groups for Covers.
	NeedGroups bool
	// PerAccount bounds each account's stop (6 minutes when zero, the
	// daemon unit's own stop bound); Parallel is how many accounts stop at
	// once (4 when zero).
	PerAccount time.Duration
	Parallel   int
}

// EmergencyStopSandboxAccount is one account's outcome. It names the
// account by uid only.
type EmergencyStopSandboxAccount struct {
	UID     int      `json:"uid"`
	Stopped []string `json:"stopped,omitempty"`
	// Idle says the account's daemon reported no sandbox running, so
	// nothing was asked of it.
	Idle  bool   `json:"idle,omitempty"`
	Error string `json:"error,omitempty"`
}

// EmergencyStopSandboxesResult is the fan-out's outcome, by uid.
type EmergencyStopSandboxesResult struct {
	Accounts []EmergencyStopSandboxAccount `json:"accounts,omitempty"`
	// Stopped counts the sandboxes stopped; Failed the accounts whose stop
	// failed or did not finish in time.
	Stopped int `json:"stopped"`
	Failed  int `json:"failed"`
}

// Err is the fan-out's failure, nil when every covered account stopped.
func (r EmergencyStopSandboxesResult) Err() error {
	if r.Failed == 0 {
		return nil
	}
	var errs []error
	for _, a := range r.Accounts {
		if a.Error != "" {
			errs = append(errs, errors.New(a.Error))
		}
	}
	return errors.Join(errs...)
}
