// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package kernelpolicy

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
)

// The emergency family is Layer 5 of the Emergency Stop: one TracingPolicy
// with one bprm_check_security LSM hook that refuses (-EPERM) new programs
// for the agents an engaged contain or terminate directive names. It is the
// only family that may hook exec, and the exception is scoped to it in Lint
// (lintEmergency); every other family keeps "no exec hook".
//
// Selectors, first match wins, at most MaxSelectors:
//
//	S1  NoPost: an exec of one of DefenseClaw's own binaries (defenseclaw*),
//	    so hooks keep running and return clean denials and DefenseClaw can
//	    never lock itself out.
//	S2  Override -EPERM: any exec by a process descended from an agent
//	    binary of a host-wide stop (matchBinaries followChildren), any user
//	    but root.
//	S3  Override -EPERM: an exec of an agent binary itself (respawn) on a
//	    host-wide stop, any user but root.
//	S4  Override -EPERM: like S2 for the users of user-scoped stops only
//	    (uid InMap).
//	S5  Override -EPERM: like S3 for those users, and only for agent
//	    binaries inside their own homes. A shared binary (/usr/local/bin/
//	    claude) is never respawn-blocked by a user-scoped stop: stopping
//	    alice must never block bob on a shared host. Her running sessions on
//	    the shared binary are still denied new programs by S4, which carries
//	    her uid.
//
// More directives than the two groups hold are merged into them, widening
// within a group (a union of binaries and of targeted users), never across
// groups: a user-scoped directive never becomes a host-wide one. Every
// Override selector carries a uid condition that excludes root (uid 0).
//
// The policy is rendered enforce and loads as soon as an emergency stop
// reaches the kernel layer: it bypasses burn-in, enforce_ack and observe
// mode, a pause never demotes it, failSafe never touches it and retain never
// keeps it. It keeps the Tetragon 1.7.x, BPF LSM and keep-sensors-on-exit
// false requirements. On release or expiry it is deleted at once, whatever
// else the pass did.

// FamilyEmergency is the Emergency Stop kernel family.
const FamilyEmergency Family = "emergency"

// isEmergencyFamily reports the Emergency Stop family.
func isEmergencyFamily(f Family) bool { return f == FamilyEmergency }

// Emergency layer states (EmergencyStatus.State).
const (
	EmergencyEnforcing     = "enforcing"
	EmergencyPending       = "pending"
	EmergencyUnavailable   = "unavailable"
	EmergencyNotApplicable = "not_applicable"
	EmergencyOverridden    = "overridden"
)

// Emergency layer reasons and notes.
const (
	ReasonEmergencyModeOff           = "kernel_mode_off"
	ReasonEmergencyBPFLSMMissing     = "kernel_bpf_lsm_missing"
	ReasonEmergencyPersistentSensors = "kernel_persistent_sensors"
	ReasonEmergencyStateInvalid      = "emergency_stop_state_invalid"
	ReasonEmergencyModeNotReached    = "kernel_mode_not_reached"
	ReasonEmergencyScopeNotKernel    = "kernel_scope_not_applicable"
	ReasonEmergencyNoNativeBinaries  = "kernel_no_native_binaries"
	ReasonEmergencyLoadFailed        = "kernel_policy_load_error"
	ReasonEmergencyForeignName       = "kernel_policy_foreign_name"
	ReasonEmergencyOperatorDeleted   = "kernel_policy_operator_deleted"
	ReasonEmergencyOperatorMonitor   = "kernel_policy_operator_monitor"
	ReasonEmergencyReconcilerBusy    = "kernel_reconciler_busy"
	NoteEmergencyUserUnresolved      = "kernel_emergency_user_unresolved"
	NoteEmergencyScopeWidened        = "kernel_emergency_scope_widened"
	NoteEmergencySharedNotRespawn    = "kernel_emergency_shared_binary_not_respawn_blocked"
	NoteEmergencyUnsafeBinary        = "kernel_emergency_unsafe_binary_skipped"
	NoteEmergencyRootNotDenied       = "kernel_emergency_root_not_denied"
)

const (
	maxEmergencyNotes   = 16
	emergencyHook       = "bprm_check_security"
	emergencyBinprmType = "linux_binprm"
	// emergencyUIDResolve reads the exec'ing task's real uid from the
	// binprm's prepared credentials (exec keeps the real uid; a setuid
	// binary changes the effective one).
	emergencyUIDResolve  = "cred.uid.val"
	emergencyUIDLabel    = "exec_uid"
	emergencyOwnPrefix   = "defenseclaw"
	emergencyRootUID     = "0"
	emergencyPathArg     = 0
	emergencyUIDArg      = 1
	emergencyExpirySlack = 100 * time.Millisecond
	emergencyOwnLimit    = 64
)

// EmergencyKernelModes are the directive modes that reach the kernel layer.
// deny, halt and an invalid store (fail-closed deny) are enforced by the
// gateway, hook outage, sandbox and process layers only: the exec deny pairs
// with contain and terminate, which freeze or end the running trees it
// cannot see (followChildren marks a session only when it starts).
var EmergencyKernelModes = []emergencystop.Mode{emergencystop.ModeContain, emergencystop.ModeTerminate}

// kernelModeApplies reports a directive mode the kernel layer enforces.
func kernelModeApplies(mode emergencystop.Mode) bool {
	for _, m := range EmergencyKernelModes {
		if m == mode {
			return true
		}
	}
	return false
}

// EmergencyDirective is the kernel-relevant part of one active directive.
type EmergencyDirective struct {
	ID   string
	Mode emergencystop.Mode
	// All is a host-wide stop of every agent.
	All bool
	// Connectors limits the stop to these connectors (empty: every one).
	Connectors []string
	// UIDs and Users are the targeted users, by uid and by name (resolved
	// against the enrollment). Both empty is a host-wide stop.
	UIDs  []int
	Users []string
	// ExpiresAt is zero for a persistent directive.
	ExpiresAt time.Time
}

// userScoped reports a directive that names users.
func (d EmergencyDirective) userScoped() bool { return len(d.UIDs)+len(d.Users) > 0 }

func (d EmergencyDirective) allows(connector string) bool {
	if !IsCLIConnector(connector) {
		return false
	}
	return len(d.Connectors) == 0 || contains(d.Connectors, connector)
}

// EmergencyDemand is what the Emergency Stop store asks of the kernel layer
// now. The zero value is disengaged.
type EmergencyDemand struct {
	Epoch uint64
	// Engaged is any active directive (or an invalid store), whatever its
	// mode or scope.
	Engaged bool
	// Invalid is a corrupt or untrusted store: the gateway denies globally;
	// the kernel layer is not reached.
	Invalid bool
	// Directives are the active directives the kernel layer enforces.
	Directives []EmergencyDirective
	// NotApplicable are the active directives it does not (mode below
	// contain, kernel not among the surfaces, or a scope it cannot evaluate).
	NotApplicable []string
	// BelowKernel counts the not-applicable directives whose mode does not
	// reach the kernel layer.
	BelowKernel int
	// NextExpiry is the earliest expiry among Directives (zero: none).
	NextExpiry time.Time
}

// Active reports whether the kernel layer has anything to enforce.
func (d EmergencyDemand) Active() bool { return len(d.Directives) > 0 }

// StrictestMode is the highest mode among the kernel directives.
func (d EmergencyDemand) StrictestMode() emergencystop.Mode {
	var best emergencystop.Mode
	for _, dir := range d.Directives {
		best = emergencystop.StricterMode(best, dir.Mode)
	}
	return best
}

// DirectiveIDs are the kernel directives' ids, sorted.
func (d EmergencyDemand) DirectiveIDs() []string {
	ids := make([]string, 0, len(d.Directives))
	for _, dir := range d.Directives {
		ids = append(ids, dir.ID)
	}
	sort.Strings(ids)
	return ids
}

// EmergencySource reads the Emergency Stop store at now. The helper reads
// state.json and the latch with their trust checks on every call.
type EmergencySource func(now time.Time) EmergencyDemand

// EmergencyDemandFromSnapshot is the kernel layer's view of a snapshot: the
// unexpired directives whose mode reaches it, whose surfaces include kernel
// and whose scope it can evaluate (all, connectors, users by uid or name).
// A directive narrowed to sessions, tools, MCP servers, skills, sandboxes,
// groups or profiles is not applicable here: the gateway and sandbox layers
// enforce it, and widening it to its users would stop more than it names.
func EmergencyDemandFromSnapshot(snap *emergencystop.Snapshot, now time.Time) EmergencyDemand {
	if snap == nil {
		return EmergencyDemand{}
	}
	demand := EmergencyDemand{Epoch: snap.Epoch, Engaged: snap.HasActiveAt(now), Invalid: snap.Invalid}
	if snap.Invalid {
		return demand
	}
	for _, active := range snap.ActiveDirectives(now) {
		dir := active.Directive
		if !kernelModeApplies(dir.Mode) {
			demand.NotApplicable = append(demand.NotApplicable, dir.ID)
			demand.BelowKernel++
			continue
		}
		kd, ok := kernelDirective(dir)
		if !ok || !surfacesIncludeKernel(dir.Surfaces) {
			demand.NotApplicable = append(demand.NotApplicable, dir.ID)
			continue
		}
		if active.ExpiresAtUnix > 0 {
			kd.ExpiresAt = time.Unix(active.ExpiresAtUnix, 0).UTC()
			if demand.NextExpiry.IsZero() || kd.ExpiresAt.Before(demand.NextExpiry) {
				demand.NextExpiry = kd.ExpiresAt
			}
		}
		demand.Directives = append(demand.Directives, kd)
	}
	sort.Strings(demand.NotApplicable)
	sort.SliceStable(demand.Directives, func(i, j int) bool { return demand.Directives[i].ID < demand.Directives[j].ID })
	return demand
}

func surfacesIncludeKernel(surfaces []string) bool {
	if len(surfaces) == 0 {
		return true
	}
	for _, s := range surfaces {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == emergencystop.SurfaceAll || s == emergencystop.SurfaceKernel {
			return true
		}
	}
	return false
}

// kernelDirective keeps the dimensions the kernel layer evaluates. ok is
// false for a scope it cannot evaluate without widening it.
func kernelDirective(dir emergencystop.Directive) (EmergencyDirective, bool) {
	scope := dir.Scope
	if len(scope.Groups)+len(scope.Profiles)+len(scope.Sessions)+len(scope.Sandboxes)+
		len(scope.Tools)+len(scope.MCPServers)+len(scope.Skills) > 0 {
		return EmergencyDirective{}, false
	}
	kd := EmergencyDirective{ID: dir.ID, Mode: dir.Mode, All: scope.All}
	seen := map[string]bool{}
	for _, c := range scope.Connectors {
		c = strings.ToLower(strings.TrimSpace(c))
		if connectorName.MatchString(c) && !seen[c] {
			seen[c] = true
			kd.Connectors = append(kd.Connectors, c)
		}
	}
	sort.Strings(kd.Connectors)
	if len(scope.Connectors) > 0 && len(kd.Connectors) == 0 {
		return EmergencyDirective{}, false
	}
	usable := 0
	for _, u := range scope.Users {
		switch {
		case u.UID != nil:
			kd.UIDs = append(kd.UIDs, int(*u.UID))
			usable++
		case strings.TrimSpace(u.Name) != "":
			kd.Users = append(kd.Users, strings.ToLower(strings.TrimSpace(u.Name)))
			usable++
		}
		// A Windows SID names no Linux user.
	}
	if len(scope.Users) > 0 && usable == 0 {
		return EmergencyDirective{}, false
	}
	if scope.All {
		// all is host-wide: a user dimension beside it adds nothing.
		kd.UIDs, kd.Users = nil, nil
	}
	if !kd.All && len(kd.Connectors) == 0 && !kd.userScoped() {
		return EmergencyDirective{}, false
	}
	return kd, true
}

// EmergencyInput is everything compileEmergency reads.
type EmergencyInput struct {
	Demand     EmergencyDemand
	Enrollment Enrollment
	Installs   []Install
	Roots      []Root
	FS         FS
	// OwnBinaries are DefenseClaw's executables (S1). Only values whose
	// base name starts with "defenseclaw" are kept.
	OwnBinaries []string
}

// EmergencyCompiled is the result of compileEmergency.
type EmergencyCompiled struct {
	// Policy is nil when nothing can be denied (no native agent binary in
	// scope, or a lint finding dropped the policy).
	Policy *Policy
	Notes  []string
	// Global is a host-wide group; UIDs are the users of the user group.
	Global bool
	UIDs   []int
}

// emergencyGroup is one uid condition and the binaries it denies.
type emergencyGroup struct {
	global  bool
	uids    map[int]bool
	bins    map[string]bool
	respawn map[string]bool
	count   int
}

func newEmergencyGroup(global bool) *emergencyGroup {
	return &emergencyGroup{global: global, uids: map[int]bool{}, bins: map[string]bool{}, respawn: map[string]bool{}}
}

// DefaultEmergencyOwnNames are the DefenseClaw executables S1 lets run: every
// shipped helper an agent's hooks or the guardian execute (the hook guard,
// post and user hooks, the actor hook and relay), so an engaged stop never
// denies DefenseClaw's own enforcement path.
var DefaultEmergencyOwnNames = []string{
	"defenseclaw", "defenseclaw-hook", "defenseclaw-gateway", "defenseclaw-sensor-helper",
	"defenseclaw-acp", "defenseclaw-hook-guardian",
	"defenseclaw-hook-guard", "defenseclaw-hook-post", "defenseclaw-hook-user",
	"defenseclaw-actor-hook", "defenseclaw-actor-relay",
}

// EnvEmergencyStopKernelLayer turns the sensor helper's Emergency Stop kernel
// layer off when it is "off" (emergency_stop.layers.kernel: off). The
// enterprise lifecycle renders it into the helper's drop-in; the helper never
// reads config.yaml.
const EnvEmergencyStopKernelLayer = "DEFENSECLAW_EMERGENCY_STOP_KERNEL_LAYER"

// EmergencyKernelLayerOff reports whether lookup turns the kernel layer off.
// Only "off" does: unset, empty or any other value keeps the layer on, so a
// malformed value never disables an engaged stop's exec deny.
func EmergencyKernelLayerOff(lookup func(string) (string, bool)) bool {
	if lookup == nil {
		return false
	}
	value, ok := lookup(EnvEmergencyStopKernelLayer)
	return ok && strings.EqualFold(strings.TrimSpace(value), "off")
}

// EmergencyOwnBinaries is S1's list for the managed install's binary
// directories: each DefenseClaw executable there and its resolved path (the
// kernel names the file an exec opens, after symlinks).
func EmergencyOwnBinaries(fsys FS, binDirs ...string) []string {
	if fsys == nil {
		fsys = OSFS()
	}
	seen := map[string]bool{}
	for _, dir := range binDirs {
		dir = strings.TrimSpace(dir)
		if dir == "" || !path.IsAbs(dir) {
			continue
		}
		for _, name := range DefaultEmergencyOwnNames {
			candidate := path.Join(dir, name)
			if validOwnBinary(candidate) {
				seen[candidate] = true
			}
			if real, err := fsys.EvalSymlinks(candidate); err == nil && validOwnBinary(real) {
				seen[real] = true
			}
			if len(seen) >= emergencyOwnLimit {
				return sortedKeys(seen)
			}
		}
	}
	return sortedKeys(seen)
}

func validOwnBinary(p string) bool {
	return validBinary(p) && strings.HasPrefix(path.Base(p), emergencyOwnPrefix)
}

// emergencyUnsafeNames are programs an emergency selector must never name,
// whatever an install or root claims: shells, interpreters, package runners,
// privilege and login programs, init and Tetragon. A binaries or respawn
// value of one of them would deny every user's shell or every script.
var emergencyUnsafeNames = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "mksh": true, "csh": true, "tcsh": true,
	"fish": true, "ash": true, "busybox": true, "nodejs": true, "env": true, "sudo": true, "su": true, "doas": true,
	"runuser": true, "pkexec": true, "login": true, "sshd": true, "ssh": true, "systemd": true, "init": true,
	"bun": true, "deno": true, "npm": true, "npx": true, "pnpm": true, "yarn": true, "uv": true, "uvx": true,
	"pip": true, "pip3": true, "pipx": true, "java": true, "git": true, "make": true, "xargs": true,
	"tetragon": true, "systemctl": true, "dbus-daemon": true,
}

// emergencyUnsafePrefixes are interpreter families named with a version.
var emergencyUnsafePrefixes = []string{"node", "python", "pypy", "perl", "ruby", "php", "lua", "tclsh", "wish"}

// unsafeEmergencyBinary reports a value no emergency Override may name.
func unsafeEmergencyBinary(p string) bool {
	base := strings.ToLower(path.Base(p))
	if emergencyUnsafeNames[base] || strings.HasPrefix(base, emergencyOwnPrefix) {
		return true
	}
	for _, prefix := range emergencyUnsafePrefixes {
		if strings.HasPrefix(base, prefix) && strings.Trim(base[len(prefix):], "0123456789.-") == "" {
			return true
		}
	}
	return false
}

// userOwned reports a binary inside home (the user's own install, such as
// ~/.local/bin/claude or ~/.local/share/claude/versions/2.1.0).
func userOwned(home, binary string) bool {
	home = strings.TrimRight(path.Clean(home), "/")
	if home == "" || !path.IsAbs(home) || strings.Count(home, "/") < 2 {
		// "/" or "/home" is no one's own.
		return false
	}
	return binary != home && inside(home, binary)
}

// compileEmergency renders the emergency policy for the demand. It never
// widens a user-scoped directive to other users, and never names a shell, an
// interpreter or DefenseClaw's own binaries in a deny.
func compileEmergency(in EmergencyInput) EmergencyCompiled {
	var out EmergencyCompiled
	if !in.Demand.Active() {
		return out
	}
	fsys := in.FS
	if fsys == nil {
		fsys = OSFS()
	}
	note := func(n string) {
		if len(out.Notes) < maxEmergencyNotes {
			out.Notes = addUnique(out.Notes, n)
		}
	}
	byName := map[string]int{}
	for _, row := range in.Enrollment.Rows {
		if row.User != "" && row.UID > 0 {
			byName[strings.ToLower(row.User)] = row.UID
		}
	}
	global, user := newEmergencyGroup(true), newEmergencyGroup(false)
	addBinary := func(g *emergencyGroup, uid int, binary string) {
		if !validBinary(binary) {
			return
		}
		if unsafeEmergencyBinary(binary) {
			note(NoteEmergencyUnsafeBinary + ":" + path.Base(binary))
			return
		}
		g.bins[binary] = true
		switch {
		case g.global:
			g.respawn[binary] = true
		case userOwned(in.Enrollment.HomeOf(uid), binary):
			g.respawn[binary] = true
		default:
			note(NoteEmergencySharedNotRespawn)
		}
	}
	collect := func(g *emergencyGroup, dir EmergencyDirective, uidAllowed func(int) bool) {
		for _, install := range in.Installs {
			if !uidAllowed(install.UID) || !dir.allows(install.Connector) {
				continue
			}
			for _, binary := range install.NativeLaunches {
				addBinary(g, install.UID, binary)
			}
			for _, binary := range install.Native {
				addBinary(g, install.UID, binary)
			}
		}
		for _, root := range in.Roots {
			if !root.Native || !uidAllowed(root.UID) || !dir.allows(root.Connector) {
				continue
			}
			addBinary(g, root.UID, root.Exe)
			addBinary(g, root.UID, root.Launch)
		}
	}
	for _, dir := range in.Demand.Directives {
		if !dir.userScoped() {
			global.count++
			collect(global, dir, func(uid int) bool { return uid > 0 })
			continue
		}
		targets := map[int]bool{}
		for _, uid := range dir.UIDs {
			if uid <= 0 {
				note(NoteEmergencyRootNotDenied)
				continue
			}
			targets[uid] = true
		}
		for _, name := range dir.Users {
			if uid, ok := byName[name]; ok {
				targets[uid] = true
			} else {
				note(NoteEmergencyUserUnresolved)
			}
		}
		if len(targets) == 0 {
			continue
		}
		user.count++
		for uid := range targets {
			user.uids[uid] = true
		}
		collect(user, dir, func(uid int) bool { return targets[uid] })
	}
	if user.count > 1 {
		// Two user-scoped directives share one uid set and one binaries
		// list: a user named by one is also denied the other's connectors.
		// Wider within the named users, never beyond them.
		note(NoteEmergencyScopeWidened)
	}

	var own []string
	for _, binary := range in.OwnBinaries {
		if validOwnBinary(binary) {
			own = append(own, binary)
		}
	}
	own = dedupe(own)
	if len(own) == 0 {
		own = EmergencyOwnBinaries(fsys, "/opt/defenseclaw/bin")
	}

	hook := tpLsm{Hook: emergencyHook, Args: emergencyArgs()}
	hook.Selectors = append(hook.Selectors, tpSelector{
		MatchArgs:    []tpMatchArg{{Args: []int{emergencyPathArg}, Operator: "Equal", Values: own}},
		MatchActions: []tpAction{{Action: "NoPost"}},
	})
	for _, g := range []*emergencyGroup{global, user} {
		if len(g.bins) == 0 {
			continue
		}
		uidMatch := tpMatchArg{Args: []int{emergencyUIDArg}, Operator: "NotEqual", Values: []string{emergencyRootUID}}
		if g.global {
			out.Global = true
		} else {
			uids := make([]int, 0, len(g.uids))
			for uid := range g.uids {
				uids = append(uids, uid)
			}
			sort.Ints(uids)
			values := make([]string, len(uids))
			for i, uid := range uids {
				values[i] = strconv.Itoa(uid)
			}
			uidMatch = tpMatchArg{Args: []int{emergencyUIDArg}, Operator: "InMap", Values: values}
			out.UIDs = uids
		}
		lineage := tpBinaries{Operator: "In", Values: sortedKeys(g.bins), FollowChildren: true}
		hook.Selectors = append(hook.Selectors, emergencyDeny(&lineage, nil, uidMatch))
		if len(g.respawn) > 0 {
			hook.Selectors = append(hook.Selectors, emergencyDeny(nil, sortedKeys(g.respawn), uidMatch))
		}
	}
	if len(hook.Selectors) == 1 {
		note(ReasonEmergencyNoNativeBinaries)
		return out
	}
	tp := basePolicy()
	tp.Spec.LsmHooks = []tpLsm{hook}
	meta := Policy{UIDs: out.UIDs}
	for _, g := range []*emergencyGroup{global, user} {
		meta.Binaries = append(meta.Binaries, sortedKeys(g.bins)...)
	}
	meta.Binaries = dedupe(meta.Binaries)
	policy, dropped, err := finalize(FamilyEmergency, PolicyEnforce, tp, meta, LintOptions{FS: fsys})
	for _, d := range dropped {
		note(d)
	}
	if err != nil || policy == nil {
		return out
	}
	out.Policy = policy
	return out
}

// emergencyArgs are bprm_check_security's arguments: the binary being
// executed and the uid of the process executing it.
func emergencyArgs() []tpArg {
	return []tpArg{
		{Index: 0, Type: emergencyBinprmType},
		{Index: 0, Type: "uint32", Resolve: emergencyUIDResolve, Label: emergencyUIDLabel},
	}
}

// emergencyDeny is one Override -EPERM selector: the lineage form (binaries
// with followChildren) or the respawn form (the executed binary's path).
func emergencyDeny(binaries *tpBinaries, respawn []string, uid tpMatchArg) tpSelector {
	sel := tpSelector{MatchNamespaces: hostNS()}
	if binaries != nil {
		sel.MatchBinaries = []tpBinaries{*binaries}
	}
	if len(respawn) > 0 {
		sel.MatchArgs = append(sel.MatchArgs, tpMatchArg{Args: []int{emergencyPathArg}, Operator: "Equal", Values: respawn})
	}
	sel.MatchArgs = append(sel.MatchArgs, uid)
	argError := eperm
	sel.MatchActions = []tpAction{{Action: "Override", ArgError: &argError}, {Action: "Post"}}
	return sel
}

type lintAdd func(rule, hook, selector int, format string, args ...any)

// lintEmergency checks an emergency-family policy. It is the only place a
// bprm_check_security hook is allowed, and only in exactly this shape (rule
// numbers follow Lint's, so findings read alike):
//
//	5  one LSM hook, bprm_check_security, and no kprobe;
//	8  rendered policy-mode enforce; the hook's arguments are the binprm
//	   and the exec'ing uid (cred.uid.val);
//	7  two to MaxSelectors selectors;
//	2  the first is the NoPost exemption of DefenseClaw's own binaries
//	   (binprm path Equal, base name defenseclaw*), and nothing else is
//	   NoPost; every other selector is an Override in the host pid
//	   namespace, without a pid anchor, with one uid condition that
//	   excludes root (InMap of positive uids, or NotEqual 0), and either a
//	   lineage deny (matchBinaries In followChildren) or a respawn deny
//	   (the binprm path Equal), never both;
//	3  only Override -EPERM and a plain Post: never Sigkill;
//	4  no deny value is a shell, an interpreter, a privilege program or one
//	   of DefenseClaw's own binaries;
//	1, 6  every value is a clean absolute path under 256 bytes; lists are
//	   bounded and never empty.
func lintEmergency(tp tracingPolicy, enforcing bool) []Violation {
	var out []Violation
	add := func(rule, hook, selector int, format string, args ...any) {
		out = append(out, Violation{Rule: rule, Hook: hook, Selector: selector, Message: fmt.Sprintf(format, args...)})
	}
	if !enforcing {
		add(8, -1, -1, "an emergency policy is rendered policy-mode enforce")
	}
	if len(tp.Spec.Kprobes) > 0 {
		add(5, -1, -1, "an emergency policy has no kprobe")
	}
	if len(tp.Spec.LsmHooks) != 1 {
		add(5, -1, -1, "an emergency policy has exactly one LSM hook, not %d", len(tp.Spec.LsmHooks))
		return out
	}
	hook := tp.Spec.LsmHooks[0]
	if hook.Hook != emergencyHook {
		add(5, -1, -1, "an emergency policy hooks %s only, not %q", emergencyHook, hook.Hook)
	}
	want := emergencyArgs()
	if len(hook.Args) != len(want) {
		add(8, -1, -1, "%s takes the binprm and the exec'ing uid", emergencyHook)
	} else {
		for i := range want {
			if hook.Args[i] != want[i] {
				add(8, -1, -1, "argument %d is %+v, want %+v", i, hook.Args[i], want[i])
			}
		}
	}
	if len(hook.Selectors) < 2 {
		add(7, -1, -1, "an emergency hook has the exemption and at least one deny")
	}
	if len(hook.Selectors) > MaxSelectors {
		add(7, -1, -1, "%d selectors; Tetragon accepts %d per hook", len(hook.Selectors), MaxSelectors)
	}
	for s, sel := range hook.Selectors {
		if len(sel.MatchPIDs) > 0 {
			add(2, 0, s, "an emergency selector never uses a reusable numeric pid")
		}
		if s == 0 {
			lintEmergencyExemption(sel, add)
			continue
		}
		lintEmergencyDeny(s, sel, add)
	}
	return out
}

func lintEmergencyExemption(sel tpSelector, add lintAdd) {
	if !isNoPost(sel) || isOverride(sel) || len(sel.MatchActions) != 1 {
		add(2, 0, 0, "the first emergency selector is the NoPost exemption of DefenseClaw's own binaries")
	}
	if len(sel.MatchBinaries) > 0 || len(sel.MatchNamespaces) > 0 {
		add(2, 0, 0, "the exemption names the executed binary only")
	}
	if len(sel.MatchArgs) != 1 || sel.MatchArgs[0].position() != emergencyPathArg || sel.MatchArgs[0].Operator != "Equal" {
		add(2, 0, 0, "the exemption is one Equal on the executed binary")
		return
	}
	values := sel.MatchArgs[0].Values
	if len(values) == 0 {
		add(1, 0, 0, "the exemption has no value")
	}
	if len(values) > maxValues {
		add(7, 0, 0, "the exemption has %d values", len(values))
	}
	for _, v := range values {
		if !validOwnBinary(v) {
			add(6, 0, 0, "exemption %q is not a clean absolute path to a defenseclaw* binary", v)
		}
	}
}

func lintEmergencyDeny(s int, sel tpSelector, add lintAdd) {
	override := false
	for _, action := range sel.MatchActions {
		switch action.Action {
		case "Override":
			override = true
			if action.ArgError == nil || *action.ArgError != eperm {
				add(3, 0, s, "Override must return -EPERM (argError -1)")
			}
		case "Post":
			if action.ArgError != nil || action.RateLimit != "" || action.RateLimitScope != "" {
				add(3, 0, s, "Post carries an unexpected parameter")
			}
		default:
			add(3, 0, s, "action %q is not allowed in an emergency deny (only Override -EPERM and Post)", action.Action)
		}
	}
	if !override {
		add(2, 0, s, "every emergency selector after the exemption is an Override")
	}
	hostNS := false
	for _, ns := range sel.MatchNamespaces {
		if ns.Namespace == "Pid" && ns.Operator == "In" && len(ns.Values) == 1 && ns.Values[0] == hostNamespace {
			hostNS = true
		} else {
			add(2, 0, s, "an emergency deny names the host pid namespace only")
		}
	}
	if !hostNS {
		add(2, 0, s, "Override selector is not restricted to the host pid namespace")
	}
	uidConds, pathConds := 0, 0
	for _, arg := range sel.MatchArgs {
		switch arg.position() {
		case emergencyUIDArg:
			uidConds++
			lintEmergencyUID(s, arg, add)
		case emergencyPathArg:
			pathConds++
			if arg.Operator != "Equal" {
				add(6, 0, s, "a respawn deny matches the executed binary with Equal, not %q", arg.Operator)
			}
			lintEmergencyBinaries(s, arg.Values, add)
		default:
			add(8, 0, s, "matchArgs args %v does not name the binprm or the uid", arg.Args)
		}
	}
	if uidConds != 1 {
		add(2, 0, s, "an emergency deny has exactly one uid condition, not %d", uidConds)
	}
	lineage := 0
	for _, binaries := range sel.MatchBinaries {
		if binaries.Operator != "In" || !binaries.FollowChildren {
			add(2, 0, s, "an emergency lineage deny is matchBinaries In with followChildren")
		}
		lintEmergencyBinaries(s, binaries.Values, add)
		lineage++
	}
	switch {
	case lineage > 1:
		add(7, 0, s, "Tetragon accepts one matchBinaries entry per selector")
	case lineage+pathConds == 0:
		add(2, 0, s, "an emergency deny names agent binaries (lineage or respawn)")
	case lineage > 0 && pathConds > 0:
		add(2, 0, s, "an emergency deny is a lineage deny or a respawn deny, not both")
	case pathConds > 1:
		add(2, 0, s, "a respawn deny has one path condition")
	}
}

func lintEmergencyUID(s int, arg tpMatchArg, add lintAdd) {
	switch arg.Operator {
	case "NotEqual":
		if len(arg.Values) != 1 || arg.Values[0] != emergencyRootUID {
			add(2, 0, s, "a host-wide emergency deny excludes exactly root (NotEqual 0)")
		}
	case "InMap":
		if len(arg.Values) == 0 {
			add(1, 0, s, "the uid condition has no value")
		}
		if len(arg.Values) > maxValues {
			add(7, 0, s, "the uid condition has %d values", len(arg.Values))
		}
		for _, v := range arg.Values {
			if uid, err := strconv.Atoi(v); err != nil || uid <= 0 || strconv.Itoa(uid) != v {
				add(2, 0, s, "uid %q is not a user other than root", v)
			}
		}
	default:
		add(2, 0, s, "uid operator %q is not InMap or NotEqual 0", arg.Operator)
	}
}

func lintEmergencyBinaries(s int, values []string, add lintAdd) {
	if len(values) == 0 {
		add(1, 0, s, "an emergency deny has an empty binary list")
	}
	if len(values) > maxValues {
		add(7, 0, s, "an emergency deny has %d binaries", len(values))
	}
	for _, v := range values {
		if !validBinary(v) {
			add(6, 0, s, "binary %q is not a clean absolute path under %d bytes", v, maxBinaryLen)
			continue
		}
		if unsafeEmergencyBinary(v) {
			add(4, 0, s, "an emergency deny names %q (a shell, an interpreter or DefenseClaw's own)", v)
		}
	}
}

// emergencyGate is the kernel layer's requirements: a mode that talks to
// Tetragon, Tetragon 1.7.x with a known pid, the BPF LSM, and a Tetragon
// that drops its sensors when it exits (else a stopped helper could never
// retire the deny). Burn-in, enforce_ack, observe mode and a pause are
// deliberately not among them.
func emergencyGate(mode Mode, agent Agent) string {
	switch {
	case mode == ModeOff:
		return ReasonEmergencyModeOff
	case agent.PID <= 0:
		return ReasonIdentityUnknown
	case !agent.supportsPolicies():
		return WarnUnsupportedVersion
	case !agent.LSMKnown || !agent.LSM:
		return ReasonEmergencyBPFLSMMissing
	case !agent.KeepSensorsOnExitKnown || agent.KeepSensorsOnExit:
		return ReasonEmergencyPersistentSensors
	}
	return ""
}

// EmergencyStatus is the kernel layer of the Emergency Stop as the last pass
// left it (tetragon-state.json emergency_stop; absent while disengaged).
type EmergencyStatus struct {
	// State is enforcing, pending, unavailable, not_applicable or
	// overridden.
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	Epoch  uint64 `json:"epoch,omitempty"`
	// Mode is the strictest kernel directive's mode.
	Mode string `json:"mode,omitempty"`
	// DirectiveIDs are the kernel directives (at most 8).
	DirectiveIDs []string `json:"directive_ids,omitempty"`
	// NotApplicable counts the active directives the kernel layer does not
	// enforce.
	NotApplicable int `json:"not_applicable,omitempty"`
	// Policy is the emergency policy wanted (loaded when enforcing).
	Policy string `json:"policy,omitempty"`
	// Global is a host-wide deny; UIDs are the users of user-scoped ones.
	Global bool     `json:"global,omitempty"`
	UIDs   []int    `json:"uids,omitempty"`
	Notes  []string `json:"notes,omitempty"`
	// OverriddenEpoch is the epoch at which an operator deleted the
	// policy: it is not put back until the epoch changes.
	OverriddenEpoch uint64    `json:"overridden_epoch,omitempty"`
	ExpiresAt       time.Time `json:"expires_at,omitempty"`
	ChangedAt       time.Time `json:"changed_at"`
}

// sameAs reports two statuses that differ at most in ChangedAt.
func (s EmergencyStatus) sameAs(o EmergencyStatus) bool {
	return s.State == o.State && s.Reason == o.Reason && s.Epoch == o.Epoch && s.Mode == o.Mode &&
		strings.Join(s.DirectiveIDs, ",") == strings.Join(o.DirectiveIDs, ",") && s.NotApplicable == o.NotApplicable &&
		s.Policy == o.Policy && s.Global == o.Global && fmt.Sprint(s.UIDs) == fmt.Sprint(o.UIDs) &&
		strings.Join(s.Notes, ",") == strings.Join(o.Notes, ",") && s.OverriddenEpoch == o.OverriddenEpoch &&
		s.ExpiresAt.Equal(o.ExpiresAt)
}
