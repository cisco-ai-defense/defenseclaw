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

// Package hookwatch is the hook-silence watchdog every sandbox backend
// runs: a harness that keeps working (its model calls, its network
// traffic) without a single hook request reaching DefenseClaw for the
// pack's hooks.silence_after looks exactly like a tampered or disabled
// hook registration. The backend says what "working" is (MarkActive: for
// OpenShell, classified OCSF records of the harness's own binaries) and
// when a hook was heard (Session.LastHook); Check says when to raise the
// hook_silence finding, once per session, and what to do about it
// (Response).
package hookwatch

import (
	"time"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
)

// Response is what DefenseClaw does about the silent hooks of a sandbox
// whose harness is of tamper tier, under eff, and after how long (the
// pack's hooks.silence_after). A user-tier harness, whose hook
// registration the agent can edit, gets the pack's hooks.on_silence; an
// unknown response fails toward stopping. A managed-tier one only alerts:
// the agent cannot switch its root-owned registration off.
func Response(tier string, eff *packs.Effective) (response string, after time.Duration) {
	response, after = packs.OnSilenceStop, packs.DefaultSilenceAfter
	if eff != nil {
		response = eff.HookOnSilence
		if eff.HookSilenceAfter > 0 {
			after = eff.HookSilenceAfter
		}
	}
	if tier != connector.SandboxTamperTierUser || response == packs.OnSilenceAlert {
		return packs.OnSilenceAlert, after
	}
	return packs.OnSilenceStop, after
}

// Session is what the watchdog reads of a sandbox's current session.
type Session struct {
	// Started is when the session became ready, LastHook its latest hook
	// request (zero for none).
	Started, LastHook time.Time
	// Tier is the harness's tamper tier, Eff the sandbox's policy.
	Tier string
	Eff  *packs.Effective
	// Reach is the backend's finding that the session's hooks do not reach
	// DefenseClaw (zero for none).
	Reach Reach
}

// Reach is a backend's finding that a session's hooks do not reach the
// ingress: since when, the harness's latest hook attempt, and whether no
// hook request was ever seen (model calls alone prove nothing).
type Reach struct {
	Since, LastAttempt time.Time
	NoHookYet          bool
}

// ref is when the session's hooks were last heard from: its last hook
// request, or its start when none came yet.
func (s Session) ref() time.Time {
	if s.LastHook.After(s.Started) {
		return s.LastHook
	}
	return s.Started
}

// State is one sandbox's watchdog state.
type State struct {
	// activeAt is the harness's latest activity and activeSince the start
	// of its current run of activity (MarkActive).
	activeAt, activeSince time.Time
	// SilentSince is when the hooks fell silent (kept in the sandbox's
	// record across daemon restarts); SilenceSent marks the session's
	// finding raised.
	SilentSince time.Time
	SilenceSent bool
}

// NewSession starts the silence verdict over for a new session: one that
// stopped a session for silent hooks stops the next one too while they
// stay silent.
func (st *State) NewSession() { st.clear() }

// ObserveHook ends the silence verdict: a hook request reached DefenseClaw
// (the backend records it as the session's LastHook).
func (st *State) ObserveHook() { st.clear() }

func (st *State) clear() {
	st.SilentSince, st.SilenceSent = time.Time{}, false
}

// MarkActive records the harness's activity at `at`. Activity goes on one
// run while each event follows the last by less than hooks.silence_after;
// a run starts over at the first activity after a hook request (or the
// session's start), and after an idle stretch that long. So a harness idle
// for longer than silence_after that wakes for a moment (a new prompt
// before its first hook, a background request) is no silence.
func (st *State) MarkActive(at time.Time, s Session) {
	if !at.After(st.activeAt) {
		return
	}
	_, after := Response(s.Tier, s.Eff)
	if st.activeSince.Before(s.ref()) || at.Sub(st.activeAt) >= after {
		st.activeSince = at
	}
	st.activeAt = at
}

// Alarm is a session whose hooks went silent: the response, after how
// long, and since when the harness worked without them.
type Alarm struct {
	Response string
	After    time.Duration
	Since    time.Time
}

// Check reports, once per session, a ready session whose harness has been
// at work for silence_after, with no idle stretch that long, since its
// last hook request (or its start when no hook ever arrived), or whose
// hooks the backend found not reaching DefenseClaw while the harness kept
// trying them (Reach): every hook attempt since that finding is its work.
// A session that tried no hook since the finding is idle, not silent, and
// model calls without a single hook request prove nothing (NoHookYet).
// It sets SilentSince the first time either holds.
func (st *State) Check(now time.Time, s Session) (Alarm, bool) {
	response, after := Response(s.Tier, s.Eff)
	ref := s.ref()
	since := st.activeSince
	working := !ref.IsZero() && !since.Before(ref) && st.activeAt.Sub(since) >= after
	unreached := !s.Reach.Since.IsZero() && !s.Reach.NoHookYet && s.Reach.LastAttempt.After(s.Reach.Since) &&
		!s.LastHook.After(s.Started) && now.Sub(s.Reach.Since) >= after
	if !working && !unreached {
		return Alarm{}, false
	}
	if !working {
		since = s.Reach.Since
	}
	if st.SilentSince.IsZero() {
		st.SilentSince = ref
	}
	if st.SilenceSent {
		return Alarm{}, false
	}
	st.SilenceSent = true
	return Alarm{Response: response, After: after, Since: since}, true
}
