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

package hookwatch

import (
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
)

// A user-tier harness that works for silence_after without a hook raises
// one alarm per session with the pack's response; a hook request starts
// the run over; an idle stretch longer than silence_after is no silence.
func TestSilence(t *testing.T) {
	eff := &packs.Effective{HookOnSilence: packs.OnSilenceStop, HookSilenceAfter: time.Minute}
	start := time.Unix(1_800_000_000, 0)
	s := Session{Started: start, Tier: connector.SandboxTamperTierUser, Eff: eff}
	var st State
	for i := 0; i <= 6; i++ {
		st.MarkActive(start.Add(time.Duration(i)*10*time.Second), s)
	}
	a, ok := st.Check(start.Add(time.Minute), s)
	if !ok || a.Response != packs.OnSilenceStop || a.After != time.Minute || !a.Since.Equal(start) || !st.SilentSince.Equal(start) {
		t.Fatalf("alarm = %+v %v, state %+v", a, ok, st)
	}
	if _, ok := st.Check(start.Add(2*time.Minute), s); ok {
		t.Fatal("a second alarm in one session")
	}
	st.ObserveHook()
	if !st.SilentSince.IsZero() || st.SilenceSent {
		t.Fatalf("a hook request kept %+v", st)
	}
	st.SilentSince, st.SilenceSent = start, true
	st.NewSession()
	if !st.SilentSince.IsZero() || st.SilenceSent {
		t.Fatalf("a new session kept %+v", st)
	}

	var idle State
	idle.MarkActive(start.Add(time.Second), s)
	idle.MarkActive(start.Add(3*time.Minute), s)
	if _, ok := idle.Check(start.Add(3*time.Minute), s); ok {
		t.Fatal("an idle stretch was silence")
	}

	var heard State
	for i := 0; i <= 6; i++ {
		heard.MarkActive(start.Add(time.Duration(i)*10*time.Second), s)
	}
	h := s
	h.LastHook = start.Add(50 * time.Second)
	if _, ok := heard.Check(start.Add(time.Minute), h); ok {
		t.Fatal("silence after a hook request")
	}

	m := s
	m.Tier = connector.SandboxTamperTierManaged
	var managed State
	for i := 0; i <= 6; i++ {
		managed.MarkActive(start.Add(time.Duration(i)*10*time.Second), m)
	}
	if a, ok := managed.Check(start.Add(time.Minute), m); !ok || a.Response != packs.OnSilenceAlert {
		t.Fatalf("managed tier = %+v %v, want an alert", a, ok)
	}
}

// Hooks the backend found not reaching DefenseClaw raise the alarm once the
// harness kept trying them for silence_after; no attempt since the finding,
// or no hook request ever, keeps the warning only.
func TestUnreachedHooks(t *testing.T) {
	eff := &packs.Effective{HookOnSilence: packs.OnSilenceAlert, HookSilenceAfter: time.Minute}
	start := time.Unix(1_800_000_000, 0)
	since := start.Add(time.Second)
	s := Session{Started: start, Tier: connector.SandboxTamperTierUser, Eff: eff,
		Reach: Reach{Since: since, LastAttempt: since.Add(30 * time.Second)}}
	var st State
	if a, ok := st.Check(since.Add(time.Minute), s); !ok || !a.Since.Equal(since) || a.Response != packs.OnSilenceAlert {
		t.Fatalf("unreached = %+v %v", a, ok)
	}
	for _, r := range []Reach{{Since: since, LastAttempt: since}, {Since: since, LastAttempt: since.Add(time.Second), NoHookYet: true}} {
		var quiet State
		q := s
		q.Reach = r
		if _, ok := quiet.Check(since.Add(time.Minute), q); ok {
			t.Errorf("%+v raised the alarm", r)
		}
	}
}
