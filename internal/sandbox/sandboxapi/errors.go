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

package sandboxapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Error codes. They are stable machine tokens; Message is for people.
const (
	// CodeDisabled: sandbox.enabled is false (or the platform has no
	// sandbox support).
	CodeDisabled = "disabled"
	// CodeUnavailable: the daemon is not connected to a supported local
	// OpenShell gateway right now.
	CodeUnavailable = "unavailable"
	CodeInvalid     = "invalid_request"
	CodeNotFound    = "not_found"
	// CodeConflict: the sandbox exists already or is in the wrong phase.
	CodeConflict = "conflict"
	// CodeUnsynced: a MicroVM's disk could not be synced before its stop,
	// so the stop was not made: it keeps running, and a stop now would lose
	// what it wrote since its last sync. Only a stop the user accepted that
	// loss for goes ahead (StopRequest.DiscardUnsynced, GAP-0902).
	CodeUnsynced = "unsynced"
	// CodeNeedsCopy: the project cannot be mounted live (a linked worktree,
	// a git directory outside the folder, a compute driver that mounts no
	// host folders, and the like; Detail says why); it can run in copy mode.
	CodeNeedsCopy = "needs_copy"
	// CodeAdminViolation: sandbox.admin refused the request ("blocked by
	// your organization's DefenseClaw policy").
	CodeAdminViolation = "admin_violation"
	// CodePolicyViolation: the pack, profile or a DefenseClaw invariant
	// refused the request.
	CodePolicyViolation = "policy_violation"
	CodePackInvalid     = "pack_invalid"
	// CodeBackendUnsupported: the request names a sandbox backend this
	// daemon has not set up or does not have (BackendRefusal says which).
	CodeBackendUnsupported = "backend_unsupported"
	// CodeRuleUnenforceable: the selected backend cannot express a required
	// deny, mask, protection, limit or other floor rule.
	CodeRuleUnenforceable = "rule_unenforceable"
	// CodeImageUnavailable: no hook-verified overlay image exists (and
	// building one was refused or failed).
	CodeImageUnavailable = "image_unavailable"
	// CodePolicyRejected: OpenShell rejected the sandbox configuration, or
	// the sandbox it made does not run as DefenseClaw prepared it (the
	// workload check after ready).
	CodePolicyRejected = "policy_rejected"
	// CodeUpstream: an OpenShell call failed.
	CodeUpstream = "upstream_error"
	CodeInternal = "internal"
)

// DisabledMessage is what every surface says while sandbox.enabled is
// false: sandbox run, connect and list, the gateway API and the manager.
const DisabledMessage = "OpenShell sandboxes are off; run `defenseclaw sandbox setup` to turn them on"

// OffMessage is DisabledMessage for st, which reports sandboxes off: for an
// account whose setup would stop at another account's gateway it says so,
// with the way on, instead of sending the user to setup first (GAP-0307).
//
// On a managed computer (Status.Managed set) the user can neither run setup
// nor see another account's gateway: the message says what the user may know
// (another account, or the unavailable reason), and ends with the
// organization's contact. A confirmed one-account sandbox slot refusal
// names the holder and the recovery step in Status.Reason.
func (st *Status) OffMessage() string {
	if st != nil && st.Managed != nil {
		return st.managedOffMessage()
	}
	if st == nil || st.GatewayElsewhere == "" {
		return DisabledMessage
	}
	return "OpenShell sandboxes are off for this account, and another account runs this machine's OpenShell gateway (" +
		st.GatewayElsewhere + "); one gateway runs on a machine, under the account that started it: run sandboxes from " +
		"that account, or have it hand its gateway over, then run `defenseclaw sandbox setup` here " +
		"(`defenseclaw sandbox doctor` names the hand-over command)"
}

// AccountBusyMessage is what a user on a single-sandbox-account computer is
// told while another account holds the sandbox ports (Q2): neutral, without
// the other account's name, uid or PID.
const AccountBusyMessage = "Sandboxes aren't available for your account on this computer right now: another account is using them"

// UnavailableSetupChanging is ManagedStatus.Unavailable while the
// organization's change of this computer's sandbox setup (its compute
// driver or OpenShell install mode) is not applied yet (#1203). It is a
// notice that clears by itself, not a refusal to take to IT.
const UnavailableSetupChanging = "your organization changed how sandboxes run on this computer, and DefenseClaw is still setting that up; " +
	"try again in a few minutes"

// OrganizationOffReason is ManagedStatus.Unavailable and the refusal text
// while the organization has turned sandboxes off (sandbox.enabled false).
const OrganizationOffReason = "sandboxes are turned off by your organization"

// AccountBusyReason and ManagedSettingOffReason are ManagedStatus.Unavailable
// in the JSON `sandbox status` prints while another account holds the
// computer's gateway, or while sandboxes are off under a setting the
// organization manages (the status of an older daemon): the field says why
// sandboxes can't run for the caller and is "" only when they can
// (rel-1-0-10:GAP-2110). A daemon never sends them; ManagedOff reads those
// two cases from gateway_elsewhere and enabled.
const (
	AccountBusyReason       = "another account is using this computer's sandboxes right now"
	ManagedSettingOffReason = "sandboxes are off on this computer, and your organization manages this setting"
)

// accountNotAllowedTail is shared by the two forms of the refusal an account
// gets when its profile sets sandbox.allowed false: a sentence (what `sandbox
// run` says) and a clause (the Sandboxes row of `sandbox status`).
const accountNotAllowedTail = "our organization doesn't allow sandboxes for your account"

const (
	AccountNotAllowedReason  = "y" + accountNotAllowedTail
	AccountNotAllowedMessage = "Y" + accountNotAllowedTail + "."
)

// ManagedOffKind is why sandboxes are off or refused for the caller on a
// managed computer. `sandbox status`, `sandbox run` and `sandbox doctor` all
// read it from ManagedOff, so they say the same thing.
type ManagedOffKind int

const (
	// ManagedOffNone: sandboxes are on for the caller.
	ManagedOffNone ManagedOffKind = iota
	// ManagedOffOrganization: the organization turned sandboxes off.
	ManagedOffOrganization
	// ManagedOffProfile: the caller's profile sets sandbox.allowed false.
	ManagedOffProfile
	// ManagedOffElsewhere: another account holds the computer's gateway.
	ManagedOffElsewhere
	// ManagedOffUnavailable: sandboxes can't run here for another reason
	// the daemon gave (ManagedStatus.Unavailable).
	ManagedOffUnavailable
	// ManagedOffSetting: off, and the organization manages that setting.
	ManagedOffSetting
)

// Closed reports a reason that closes sandboxes for the account by decision:
// the organization's switch, the account's profile, or a setting the
// organization manages. Nothing the account or its install does changes it,
// so no row may tell the account what its sandboxes need or will do; install
// problems and another account's gateway are not Closed (they can clear).
func (k ManagedOffKind) Closed() bool {
	return k == ManagedOffOrganization || k == ManagedOffProfile || k == ManagedOffSetting
}

// ManagedOff is the one decision of why sandboxes are off for the caller on a
// managed computer, and the only place that orders the reasons: the
// organization's switch (it holds for every account, and nothing below
// changes it), then the caller's profile, then the install itself (OpenShell
// missing, or a release that runs no sandbox: no account can use the
// computer's gateway then), and last another account's gateway. Every caller
// reads it (the Sandboxes and OpenShell rows of `sandbox status`, the doctor's
// rows and the refusal `sandbox run` ends with), so no path can name a later
// reason while an earlier one holds.
func (st *Status) ManagedOff() ManagedOffKind {
	if st == nil || st.Managed == nil {
		return ManagedOffNone
	}
	m := st.Managed
	switch {
	case m.Unavailable == OrganizationOffReason:
		return ManagedOffOrganization
	case m.AccountDenied:
		return ManagedOffProfile
	case m.Unavailable != "":
		return ManagedOffUnavailable
	case st.GatewayElsewhere != "" && (!st.Enabled || !st.Available):
		return ManagedOffElsewhere
	case st.Enabled:
		return ManagedOffNone
	}
	return ManagedOffSetting
}

// ManagedAsOff is the managed object as it must read while ManagedOff closes
// sandboxes for the account by decision (the organization's switch or the
// account's profile): no install recovery step the account could take, and
// for the profile its refusal in Unavailable, not the install text the daemon
// found first. The object then names the reason that holds, and Unavailable
// is never "" (which means sandboxes can run). Otherwise it is st.Managed
// itself. The daemon's status and `sandbox status --output json` both read
// it, so the daemon, the CLI and the TUI agree (rel-1-0-10:GAP-2109,
// GAP-2068).
func (st *Status) ManagedAsOff() *ManagedStatus {
	if st == nil || st.Managed == nil {
		return nil
	}
	kind := st.ManagedOff()
	if kind != ManagedOffOrganization && kind != ManagedOffProfile {
		return st.Managed
	}
	m := *st.Managed
	if kind == ManagedOffProfile {
		m.Unavailable = AccountNotAllowedReason
	}
	m.Recovery = ""
	return &m
}

// OrganizationOffMessage is what the caller is told while the organization
// has turned sandboxes off, whatever else would refuse them (a profile that
// denies them, another account's gateway): the reason, then who to ask.
func OrganizationOffMessage(requestAccess string) string {
	return UnavailableSentence(OrganizationOffReason) + " " + AccessContact(requestAccess)
}

// managedOffMessage is OffMessage for a managed computer.
func (st *Status) managedOffMessage() string {
	m := st.Managed
	var msg string
	switch kind := st.ManagedOff(); {
	case kind == ManagedOffOrganization:
		return OrganizationOffMessage(m.RequestAccess)
	case kind == ManagedOffProfile:
		msg = AccountNotAllowedMessage
	case kind == ManagedOffElsewhere:
		msg = AccountBusyMessage + "; try again when it has no sandbox running."
	case m.Unavailable == UnavailableSetupChanging:
		// A notice that clears by itself: it says to retry, with no
		// exception to ask IT for (GAP-0023, GAP-0187).
		return UnavailableSentence(m.Unavailable)
	case m.Unavailable != "":
		msg = UnavailableSentence(m.Unavailable)
	default:
		msg = "Sandboxes are off on this computer; your organization manages this setting."
	}
	return msg + " " + AccessContact(m.RequestAccess)
}

// UnavailableSentence is the sentence for why, the caller-facing reason
// sandboxes can't run for the caller ("OpenShell is not installed"): the
// reason travels bare (ManagedStatus.Unavailable, the managed gateway's
// settings) and only this sentence frames it, so it is never framed twice
// (GAP-0175).
func UnavailableSentence(why string) string {
	why = strings.TrimRight(strings.TrimSpace(DisplayText(why)), ". ")
	if why == "" {
		return "Sandboxes aren't available on this computer."
	}
	return "Sandboxes aren't available on this computer: " + why + "."
}

// AdminMessage is the sentence every admin refusal starts with.
const AdminMessage = "blocked by your organization's DefenseClaw policy"

// Error is the JSON error body of every non-2xx sandbox API response.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"error"`
	Detail  string `json:"detail,omitempty"`
	// Violation is the refusing policy decision, when there is one.
	Violation *Violation `json:"violation,omitempty"`
	// Status is the HTTP status; it is not serialized.
	Status int `json:"-"`
	// untyped: the body was not a DefenseClaw error (decodeError fallback).
	untyped bool
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return e.Message
	}
	return e.Message + ": " + e.Detail
}

// HTTPStatus returns the status the gateway answers with.
func (e *Error) HTTPStatus() int {
	if e.Status != 0 {
		return e.Status
	}
	return StatusForCode(e.Code)
}

// StatusForCode maps an error code onto its HTTP status.
func StatusForCode(code string) int {
	switch code {
	case CodeDisabled, CodeUnavailable:
		return http.StatusServiceUnavailable
	case CodeInvalid, CodePackInvalid, CodeBackendUnsupported, CodeRuleUnenforceable:
		return http.StatusBadRequest
	case CodeNotFound:
		return http.StatusNotFound
	case CodeConflict, CodeNeedsCopy, CodeImageUnavailable, CodeUnsynced:
		return http.StatusConflict
	case CodeAdminViolation, CodePolicyViolation:
		return http.StatusForbidden
	case CodePolicyRejected:
		return http.StatusUnprocessableEntity
	case CodeUpstream:
		return http.StatusBadGateway
	default:
		return http.StatusInternalServerError
	}
}

// Errorf builds an *Error.
func Errorf(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// AsError returns err as an *Error, wrapping anything else as internal.
func AsError(err error) *Error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return &Error{Code: CodeInternal, Message: err.Error()}
}

// IsCode reports whether err is an *Error with code.
func IsCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

// RouteMissingPrefix starts the not_found message of a daemon that has no
// such sandbox API route (a daemon of an older release).
const RouteMissingPrefix = "no sandbox API route "

// IsRouteMissing reports whether err is a daemon's answer that it has no
// such route: its own not_found for an unknown route, or the plain-text 404
// of a daemon from before the sandbox API answered every route with JSON.
// It never matches a not_found about a named thing (a sandbox, an
// approval), whatever the name.
func IsRouteMissing(err error) bool {
	var e *Error
	if !errors.As(err, &e) || e.Code != CodeNotFound {
		return false
	}
	return e.untyped || strings.HasPrefix(e.Message, RouteMissingPrefix)
}
