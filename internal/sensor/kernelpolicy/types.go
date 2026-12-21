// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

// Package kernelpolicy builds, loads, watches and retires the fixed set of
// DefenseClaw kernel controls that the root sensor helper hands to the
// Tetragon the customer already runs.
//
// It is defensive code. The controls protect a user's SSH private keys and
// shell startup files from the descendants of an AI agent the administrator
// enrolled, and nothing else: the user's own shell is never in scope. The
// package errs toward less enforcement at every decision point. A missing
// input, a failed call, a stale approval, a pause or an operator's change in
// Tetragon all leave policies in monitor mode, and an empty anchor list is
// never emitted, because Tetragon reads an empty matchBinaries as "match
// everything" and that would widen a deny to the whole host.
//
// The package has four parts that the sensor helper wires together:
//
//   - Compile and Lint turn the enrolled users, their resolved agent
//     installs and the live agent processes into TracingPolicy YAML, and
//     refuse any shape the design forbids.
//   - Controller is the reconciler. It owns the desired state (mode, approval,
//     per-user burn-in, pause, operator overrides) and applies it with
//     add-before-delete calls that only ever touch names it recorded itself.
//   - The state files under the helper's state directory are the only
//     interface to the root CLI, and Cleanup is the only thing that runs
//     without a Controller (uninstall, rollback, downgrade).
//   - Digest names the control set an administrator approves.
//
// Nothing here talks to Tetragon directly. Sensors is the narrow seam the
// helper satisfies with the verified unix-socket client.
package kernelpolicy

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend"
	kernel "github.com/defenseclaw/defenseclaw/policies/kernel"
)

// Mode is the effective enterprise.tetragon.mode the lifecycle rendered.
type Mode string

const (
	// ModeOff never talks to Tetragon, except to retire names it recorded.
	ModeOff Mode = "off"
	// ModeConsume reads events only (and retires recorded names).
	ModeConsume Mode = "consume"
	// ModeObserve loads the observe and connect policies and the controls
	// policy in monitor mode.
	ModeObserve Mode = "observe"
	// ModeEnforce additionally lets the controls deny, once the
	// administrator's approval matches and a user finished burn-in.
	ModeEnforce Mode = "enforce"
)

// ParseMode maps the drop-in value to a Mode. The empty value is the
// default, consume.
func ParseMode(value string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "":
		return ModeConsume, nil
	case "off":
		return ModeOff, nil
	case "consume":
		return ModeConsume, nil
	case "observe":
		return ModeObserve, nil
	case "enforce":
		return ModeEnforce, nil
	}
	return ModeConsume, fmt.Errorf("kernelpolicy: unknown mode %q", value)
}

// LoadsPolicies reports whether the mode may add policies to Tetragon.
func (m Mode) LoadsPolicies() bool { return m == ModeObserve || m == ModeEnforce }

// Family is a DefenseClaw policy family. The loaded name is
// defenseclaw-<family>-<render8>.
type Family string

const (
	FamilyObserve  Family = "observe"
	FamilyConnect  Family = "connect"
	FamilyControls Family = "controls"
	FamilyBurnin   Family = "controls-burnin"
	// FamilyDescendants and FamilyDescendantsBurnin carry the opt-in
	// controls (enterprise.kernel.controls), for the agent's descendants
	// only. They mirror controls and controls-burnin: the same users,
	// connectors, mode and anchors, in a policy of their own (the controls
	// policy's file_open hook has no selector left).
	FamilyDescendants       Family = "descendants"
	FamilyDescendantsBurnin Family = "descendants-burnin"
)

// Families lists every family in load order. FamilyEmergency
// (emergency.go) is not among them: the Emergency Stop's policy has its own
// plan and apply step (reconcileEmergency), outside MakePlan, the pause, the
// burn-in and the operator-override intent key.
var Families = []Family{FamilyObserve, FamilyConnect, FamilyControls, FamilyBurnin, FamilyDescendants, FamilyDescendantsBurnin}

// isEnforcingFamily reports a family that denies in enforce mode: controls,
// or its opt-in mirror descendants.
func isEnforcingFamily(f Family) bool { return f == FamilyControls || f == FamilyDescendants }

// isBurninFamily reports a family that only measures (always monitor).
func isBurninFamily(f Family) bool { return f == FamilyBurnin || f == FamilyDescendantsBurnin }

// PolicyMode is a loaded policy's mode. Monitor elides Override; a deny only
// happens in enforce.
type PolicyMode string

const (
	PolicyMonitor PolicyMode = "monitor"
	PolicyEnforce PolicyMode = "enforce"
)

// Limits and defaults from the design.
const (
	// DefaultBurnIn is the covered time a user needs before it is enforced.
	DefaultBurnIn = 168 * time.Hour
	// MinBurnIn and MaxBurnIn bound a non-zero burn_in.
	MinBurnIn = 24 * time.Hour
	MaxBurnIn = 2160 * time.Hour
	// DefaultPauseFor and MaxPauseFor bound the break-glass pause.
	DefaultPauseFor = 4 * time.Hour
	MaxPauseFor     = 7 * 24 * time.Hour

	// MaxPIDs caps the roots of a monitor controls policy at one PID group.
	// The policy has one file_open hook (Tetragon 1.7.0 keeps only the last
	// lsmhooks entry of a hook name, cilium/tetragon#4578), and its
	// selectors (the SSH exemption, then the SSH key, shell profile and
	// autostart selectors) fit MaxSelectors with one PID group only.
	MaxPIDs = maxPIDsPerSelector
	// Tetragon's process filter evaluates at most four matchPIDs values even
	// when it accepts a longer list.
	maxPIDsPerSelector = 4
	// MaxSelectors is Tetragon's per-hook selector budget (selector_limit.out).
	MaxSelectors = 5
	// maxValues bounds any one value list, so a very large enrollment is
	// refused rather than loaded half-understood.
	maxValues = 512
	// maxNumericValues is how many values Tetragon's Equal, NotEqual and Mask
	// take on a numeric argument (MAX_MATCH_VALUES in bpf/process/types/
	// basic.h, checked by writeMatchValues in v1.7.1). A longer list fails to
	// load the policy; InMap and NotInMap have no such limit (GAP-0049).
	maxNumericValues = 4
	// maxPathLen and maxBinaryLen bound a matched path (Tetragon rejects
	// binaries of 256 bytes or more).
	maxPathLen   = 1024
	maxBinaryLen = 255

	// hostNamespace is Tetragon's name for the host's pid namespace.
	hostNamespace = "host_ns"
	// eperm is the Override argError for -EPERM.
	eperm = -1
)

// Environment variable names of the helper's drop-in (rendered by the
// enterprise lifecycle, read only by defenseclaw-sensor-helper
// --managed-enterprise).
const (
	EnvMode              = "DEFENSECLAW_SENSOR_TETRAGON_MODE"
	EnvBurnIn            = "DEFENSECLAW_SENSOR_TETRAGON_BURN_IN"
	EnvEnforceAck        = "DEFENSECLAW_SENSOR_TETRAGON_ENFORCE_ACK"
	EnvEnforceConnectors = "DEFENSECLAW_SENSOR_TETRAGON_ENFORCE_CONNECTORS"
	EnvCustomerEvents    = "DEFENSECLAW_SENSOR_TETRAGON_CUSTOMER_EVENTS"
	// EnvMachinePolicyConnectors names the enrolled command-line connectors
	// on vendor machine policy that get no per-user rows in targets.yaml
	// (enrollment.unenrolled_users is not deny). The helper enrolls each of
	// them for every account of the enumerator's eligible-accounts record.
	EnvMachinePolicyConnectors = "DEFENSECLAW_SENSOR_TETRAGON_MACHINE_POLICY_CONNECTORS"
	// EnvKernelBackend is enterprise.kernel.backend when it is not auto:
	// tetragon, shirudo or native (kernelbackend). The six variables above
	// keep their names, so a drop-in still configures a helper of the
	// previous release after a downgrade.
	EnvKernelBackend = "DEFENSECLAW_SENSOR_KERNEL_BACKEND"
	// EnvKernelControls is enterprise.kernel.controls expanded: the comma
	// list of opt-in control ids the helper renders (Preview). Unset is
	// none.
	EnvKernelControls = "DEFENSECLAW_SENSOR_KERNEL_CONTROLS"
)

// MaxEnforceAcks bounds the digests enforce_ack may list: a release and
// the ones a ring upgrade still runs.
const MaxEnforceAcks = 4

// Values of enterprise.tetragon.customer_events.
const (
	// CustomerEventsAgent forwards the events of the host's own Tetragon
	// policies; the gateway records those below an AI agent (the default).
	CustomerEventsAgent = "agent"
	// CustomerEventsOff forwards none and keeps the counts and the list.
	CustomerEventsOff = "off"
)

// Approval states of enforce_ack (kernel_status approval).
const (
	ApprovalNotNeeded = "not_needed"
	ApprovalMissing   = "missing"
	ApprovalStale     = "stale"
	ApprovalApproved  = "approved"
)

// policyNamePattern is the only shape of name the helper may ever delete,
// and only when its own state also recorded it.
var policyNamePattern = lazyregexp.New(`^defenseclaw-(observe|connect|controls|controls-burnin|descendants|descendants-burnin|emergency)-[0-9a-f]{8}$`)

// IsDefenseClawName reports whether name has the shape of a policy this
// package loads. Matching the shape is necessary, never sufficient, to touch
// a name: the helper's own record decides.
func IsDefenseClawName(name string) bool { return policyNamePattern.MatchString(name) }

// FamilyOfName returns the family a DefenseClaw-shaped name belongs to.
func FamilyOfName(name string) (Family, bool) {
	if !IsDefenseClawName(name) {
		return "", false
	}
	trimmed := strings.TrimPrefix(name, "defenseclaw-")
	trimmed = trimmed[:len(trimmed)-len("-00000000")]
	return Family(trimmed), true
}

// Warning and reason codes. They are free-form strings in the lifecycle
// schemas; the names are the contract between the helper, the root CLI,
// doctor and the dashboards.
const (
	WarnTetragonUnavailable  = "tetragon_unavailable"
	WarnUnsupportedVersion   = "tetragon_unsupported_version"
	WarnPersistentSensors    = "tetragon_persistent_sensors"
	WarnEnforceAckMissing    = "kernel_enforce_ack_missing"
	WarnEnforceAckStale      = "kernel_enforce_ack_stale"
	WarnEnforcePaused        = "kernel_enforce_paused"
	WarnEnforceInactive      = "kernel_enforce_inactive"
	WarnBurnInSkipped        = "kernel_burn_in_skipped"
	WarnOperatorOverride     = "kernel_policy_operator_override"
	WarnForeignName          = "tetragon_foreign_defenseclaw_name"
	WarnReconcileFailed      = "kernel_reconcile_failed"
	WarnRootsOverLimit       = "kernel_roots_over_limit"
	WarnSessionPolicyPending = "kernel_session_policy_pending"
	WarnPIDMonitorOnly       = "kernel_pid_anchor_monitor_only"
	WarnBinaryScopeLimited   = "kernel_binary_anchor_scope_limited"
	WarnGuardrailObserve     = "kernel_enforce_guardrail_observe"
	WarnPolicyLoadError      = "kernel_policy_load_error"
	WarnPolicyNotApplied     = "kernel_policy_not_applied"
	WarnLSMUnavailable       = "kernel_lsm_unavailable"
	WarnPauseInvalid         = "kernel_pause_file_invalid"
	WarnConfigInvalid        = "tetragon_config_invalid"
	// NoteExtraLinks:<path> is a protected file with more than one hard
	// link: the other name is not matched by any path selector, so the
	// administrator removes it.
	NoteExtraLinks = "protected_file_extra_links"
	// NoteDentryMount:<path> is a protected path whose link and rename
	// selectors were left out because its home is not on the root mount.
	NoteDentryMount = "kernel_link_rename_not_covered"
	// NoteSymlinkedName:<path> is the catalog name of an opt-in hook file
	// with a symlink on the way to it that no value can name (outside the
	// home, in a folder the controls do not name, or too long a chain): the
	// file it points to is protected, but that link could be removed or
	// replaced so the name leads to a new file.
	NoteSymlinkedName      = "kernel_protected_name_symlinked"
	ReasonNoAnchors        = "kernel_enforce_inactive: no anchors"
	ReasonNoReadyUsers     = "kernel_enforce_inactive: no user finished burn-in"
	ReasonIdentityUnknown  = "tetragon_identity_unknown"
	ReasonHeuristicRoot    = "heuristic_root"
	ReasonIDEHosted        = "ide_hosted"
	ReasonNotEnrolled      = "not_enrolled"
	ReasonGuardrailObserve = "guardrail_observe"
)

// The two limits of enforcement, each a warning and the reason of a user
// that finished burn-in but stays in monitor mode:
//
//   - WarnPIDMonitorOnly: an agent session matched only by its process id (a
//     script-hosted agent, such as an npm install run by node) is monitored,
//     never denied, because a pid can be reused between two passes.
//   - WarnBinaryScopeLimited: a controls policy's binary selector carries one
//     uid, so when several users of the policy (in enforce, the users who
//     finished burn-in) have native installs, only the lowest uid is denied
//     and the others stay in monitor.

// WarnSessionsPredateControls:<n> counts the native agent sessions of
// enforced users that started before the enforcing controls policy loaded.
// Tetragon marks an agent's processes for the binaries anchor when the agent
// starts, so these are not denied until they restart (after enforce first
// loads, or after a Tetragon restart reloads the policies). Each is also an
// observed-only root with ReasonPredatesControls.
const (
	WarnSessionsPredateControls = "kernel_sessions_predate_controls"
	ReasonPredatesControls      = "predates_controls"
)

// WarnSessionsUnconfirmed:<n> counts the native agent sessions that fit an
// enforcing controls policy (its binary, started after the load) but whose
// start Tetragon never reported on the event stream, which is where its exec
// hook marks the session (the stream was down, or the helper restarted).
// They are not counted as anchored, and each is an observed-only root with
// ReasonKernelUnconfirmed (GAP-0166). A user enforce is loaded for with no
// denied session is armed: ReasonKernelUnconfirmed when such a session
// runs, ReasonNoAnchoredSession otherwise.
const (
	WarnSessionsUnconfirmed = "kernel_sessions_unconfirmed"
	ReasonKernelUnconfirmed = "kernel_unconfirmed"
	ReasonNoAnchoredSession = "no_anchored_session"
)

// WarnCustomerEventsCapped:<policy> is one of the host's own Tetragon
// policies whose events went over the helper's volume budget in the last
// hour (the counts stay exact).
const WarnCustomerEventsCapped = "tetragon_customer_events_capped"

// Dirs locates the helper's state (survives reboots) and runtime (does not)
// directories.
type Dirs struct {
	State string
	Run   string
}

// Default directory names: the helper's systemd StateDirectory and the
// RuntimeDirectory of its kernel-policy files (the until-reboot pause and the
// policy copies).
//
// The run directory is not the socket's /run/defenseclaw-sensor. The helper
// gives that one to the gateway's group so the gateway can reach the socket,
// and at the next start systemd 252 (RHEL 9) chowns a RuntimeDirectory whose
// owner differs back to the unit's, recursively, and fails on any regular
// file in it ("Failed to set up special execution directory in /run:
// Permission denied", status 233/RUNTIME_DIRECTORY): every restart after
// observe (its policy copies) or a pause failed (GAP-0031). This directory
// stays as systemd made it, root:root, so systemd never walks it.
const (
	DefaultStateDir = "/var/lib/defenseclaw-sensor"
	DefaultRunDir   = "/run/defenseclaw-sensor-tetragon"
)

// DefaultDirs returns the production locations.
func DefaultDirs() Dirs { return Dirs{State: DefaultStateDir, Run: DefaultRunDir} }

// Loaded is the file recording the exact names this helper loaded, one per
// line. It is the retire and cleanup source.
func (d Dirs) Loaded() string { return d.State + "/tetragon-loaded" }

// StateFile is the helper's applied-state snapshot.
func (d Dirs) StateFile() string { return d.State + "/tetragon-state.json" }

// BurnIn is the per-user burn-in record.
func (d Dirs) BurnIn() string { return d.State + "/burnin.json" }

// Pause is the durable break-glass file.
func (d Dirs) Pause() string { return d.State + "/tetragon-pause" }

// RuntimePause is the until-reboot break-glass file.
func (d Dirs) RuntimePause() string { return d.Run + "/tetragon-pause" }

// PolicyCopies is where the rendered policies are copied for an operator.
func (d Dirs) PolicyCopies() string { return d.Run + "/tetragon" }

// Lock is the reconciler lock file (see LockForCleanup).
func (d Dirs) Lock() string { return d.State + "/tetragon.lock" }

// Digest is the kernel_policy digest an administrator approves: "sha256:"
// and 12 hex. It covers the embedded control set and the Tetragon schema
// they are rendered for, and no per-host input.
func Digest() string { return kernel.Digest() }

// Intent is what the drop-in asks for. Only root-owned inputs reach it.
type Intent struct {
	Mode Mode
	// Requested is the mode the drop-in asked for when another kernel
	// backend runs and the Tetragon runtime therefore runs Mode off;
	// empty when the Tetragon runtime runs the drop-in's mode. It is
	// published so the lifecycle can tell the helper applied the drop-in;
	// Key and Digest leave it out.
	Requested Mode
	// Backend is the kernel backend the drop-in asks for; empty is auto,
	// and a name this build does not know is kernelbackend.KindUnknown.
	Backend kernelbackend.Kind
	// Controls are the opt-in control ids the drop-in turns on, sorted
	// (kernel.Expand). They change the kernel_policy digest (Digest).
	Controls []string
	// BurnIn is the covered time a user needs before it is enforced: 0, or
	// MinBurnIn..MaxBurnIn.
	BurnIn time.Duration
	// EnforceAcks are the kernel_policy digests the administrator approved
	// (enforce_ack, a string or a list of at most MaxEnforceAcks): the build
	// enforces when its own digest is one of them.
	EnforceAcks []string
	// EnforceConnectors are the enrolled connectors whose effective
	// guardrail mode is action. Only they can be anchored for a deny.
	EnforceConnectors []string
	// MachinePolicyConnectors are the machine-policy connectors the helper
	// enrolls for every eligible account (EnvMachinePolicyConnectors).
	MachinePolicyConnectors []string
	// CustomerEvents is customer_events: CustomerEventsAgent (also when
	// empty) or CustomerEventsOff.
	CustomerEvents string
	// Problems lists malformed drop-in values. Each one fell back to the
	// narrower default.
	Problems []string
}

// Key identifies the intent for the purpose of clearing operator overrides:
// an override lasts until the mode or the approval changes.
func (i Intent) Key() string {
	key := string(i.Mode) + "|" + strings.Join(i.EnforceAcks, ",")
	if len(i.Controls) > 0 {
		key += "|" + strings.Join(i.Controls, ",")
	}
	return key
}

// Selection is what the intent renders beyond the built-in controls.
func (i Intent) Selection() kernel.Selection { return kernel.Selection{Controls: i.Controls} }

// Digest is the kernel_policy digest of this intent's selection: Digest()
// when it turns on no opt-in control.
func (i Intent) Digest() string { return kernel.DigestOf(i.Selection()) }

// Approves reports whether enforce_ack approves this build's control set as
// the intent selects it.
func (i Intent) Approves() bool {
	for _, ack := range i.EnforceAcks {
		if kernel.AckMatchesFor(i.Selection(), ack) {
			return true
		}
	}
	return false
}

// Approval is the approval state of the intent: not needed outside enforce,
// else missing, stale (no listed digest is this build's) or approved.
func (i Intent) Approval() string {
	switch {
	case i.Mode != ModeEnforce:
		return ApprovalNotNeeded
	case len(i.EnforceAcks) == 0:
		return ApprovalMissing
	case !i.Approves():
		return ApprovalStale
	}
	return ApprovalApproved
}

// ForwardsCustomerEvents reports whether the events of the host's own
// Tetragon policies are forwarded to the gateway.
func (i Intent) ForwardsCustomerEvents() bool { return i.CustomerEvents != CustomerEventsOff }

// CustomerEventsSetting is customer_events as the published state names it.
func (i Intent) CustomerEventsSetting() string {
	if i.ForwardsCustomerEvents() {
		return CustomerEventsAgent
	}
	return CustomerEventsOff
}

// connectorName is the shape of a connector name in the drop-in; anything
// else is dropped (it could never match an enrolled connector anyway).
var connectorName = lazyregexp.New(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Lookup is the environment read seam (envvars.Lookup in the helper).
type Lookup func(name string) (string, bool)

// IntentFromLookup reads the drop-in. It never fails: every malformed value
// falls back to the safe side and is returned as a note, so a bad drop-in
// cannot stop the helper, loosen anything or enforce anything.
//
//   - a bad mode is consume (read only);
//   - a bad burn_in is the default 168h (longer is safer);
//   - a bad enforce_ack, or a list with one bad digest or more than
//     MaxEnforceAcks, is empty (no approval);
//   - a bad customer_events is off (nothing forwarded);
//   - a bad backend is auto (empty).
func IntentFromLookup(lookup Lookup) Intent {
	intent := Intent{Mode: ModeConsume, BurnIn: DefaultBurnIn}
	if lookup == nil {
		return intent
	}
	notes := &intent.Problems
	if value, ok := lookup(EnvMode); ok {
		mode, err := ParseMode(value)
		if err != nil {
			*notes = append(*notes, WarnConfigInvalid+":"+EnvMode)
		}
		intent.Mode = mode
	}
	if value, ok := lookup(EnvBurnIn); ok && strings.TrimSpace(value) != "" {
		duration, err := time.ParseDuration(strings.TrimSpace(value))
		switch {
		case err != nil, duration < 0,
			duration != 0 && (duration < MinBurnIn || duration > MaxBurnIn):
			*notes = append(*notes, WarnConfigInvalid+":"+EnvBurnIn)
		default:
			intent.BurnIn = duration
		}
	}
	if value, ok := lookup(EnvEnforceAck); ok {
		if acks, valid := parseAcks(value); valid {
			intent.EnforceAcks = acks
		} else {
			*notes = append(*notes, WarnConfigInvalid+":"+EnvEnforceAck)
		}
	}
	if value, ok := lookup(EnvCustomerEvents); ok {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "", CustomerEventsAgent:
		case CustomerEventsOff:
			intent.CustomerEvents = CustomerEventsOff
		default:
			intent.CustomerEvents = CustomerEventsOff
			*notes = append(*notes, WarnConfigInvalid+":"+EnvCustomerEvents)
		}
	}
	if value, ok := lookup(EnvKernelBackend); ok {
		// A name this build does not know is kept as unknown, which the
		// backend selection caps with a reason: never run as Tetragon.
		backend, err := kernelbackend.ParseKind(value)
		if err != nil {
			*notes = append(*notes, WarnConfigInvalid+":"+EnvKernelBackend)
		}
		if backend != kernelbackend.KindAuto {
			intent.Backend = backend
		}
	}
	if value, ok := lookup(EnvKernelControls); ok && strings.TrimSpace(value) != "" {
		// A list that does not expand turns on nothing: the narrower side.
		if ids, err := kernel.Expand(strings.Split(value, ",")); err != nil {
			*notes = append(*notes, WarnConfigInvalid+":"+EnvKernelControls)
		} else if len(ids) > 0 {
			intent.Controls = ids
		}
	}
	intent.EnforceConnectors = connectorList(lookup, EnvEnforceConnectors, notes)
	intent.MachinePolicyConnectors = connectorList(lookup, EnvMachinePolicyConnectors, notes)
	return intent
}

// connectorList reads a comma list of connector names from the drop-in,
// sorted and without duplicates. A malformed name is dropped and noted: it
// could never match an enrolled connector anyway.
func connectorList(lookup Lookup, name string, notes *[]string) []string {
	value, ok := lookup(name)
	if !ok {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(value, ",") {
		connector := strings.ToLower(strings.TrimSpace(part))
		switch {
		case connector == "" || seen[connector]:
		case !connectorName.MatchString(connector):
			*notes = addUnique(*notes, WarnConfigInvalid+":"+name)
		default:
			seen[connector] = true
			out = append(out, connector)
		}
	}
	sort.Strings(out)
	return out
}

// parseAcks reads the drop-in's enforce_ack: one digest, or a comma list
// of at most MaxEnforceAcks, each in the enforce_ack shape. Duplicates
// collapse; a one-item list is the single digest. Empty is no approval.
func parseAcks(value string) ([]string, bool) {
	var acks []string
	seen := map[string]bool{}
	for _, part := range strings.Split(value, ",") {
		ack := strings.TrimSpace(part)
		switch {
		case ack == "" && strings.TrimSpace(value) == "":
			return nil, true
		case ack == "" || !kernel.ValidAck(ack):
			return nil, false
		case !seen[ack]:
			seen[ack] = true
			acks = append(acks, ack)
		}
	}
	if len(acks) > MaxEnforceAcks {
		return nil, false
	}
	return acks, true
}
