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

package gateway

import (
	"fmt"
	"testing"
	"time"
)

// A session is told once per connector and purpose, until it ends or stays
// idle past steeringSessionIdle; a request without a session ID is told
// every time.
func TestSteeringSessionTrackerTellsEachSessionOnce(t *testing.T) {
	var tracker steeringSessionTracker
	now := time.Unix(1_800_000_000, 0)
	first := func(connector, session string, at time.Time) bool {
		return tracker.first(connector, session, steerSessionNote, at)
	}
	if !first("codex", "s1", now) || first("codex", "s1", now.Add(time.Minute)) {
		t.Fatal("a session was not told exactly once")
	}
	if !first("claudecode", "s1", now) || !first("codex", "s2", now) {
		t.Fatal("another connector or session was not told")
	}
	if !first("codex", "", now) || !first("codex", "", now.Add(time.Minute)) {
		t.Fatal("a request without a session ID was not told every time")
	}
	tracker.end("codex", "s1")
	if !first("codex", "s1", now.Add(2*time.Minute)) {
		t.Fatal("a session that ended and started again was not told")
	}
	if first("claudecode", "s1", now.Add(2*time.Minute)) {
		t.Fatal("ending one connector's session forgot another's")
	}
	if first("codex", "s2", now.Add(steeringSessionIdle-time.Second)) || !first("codex", "s2", now.Add(steeringSessionIdle)) {
		t.Fatal("a session was not told again exactly when its idle window passed")
	}
}

// A full tracker forgets the sessions told longest ago, never one it just
// told, and never grows past steeringSessionMax.
func TestSteeringSessionTrackerStaysBounded(t *testing.T) {
	var tracker steeringSessionTracker
	now := time.Unix(1_800_000_000, 0)
	for i := range steeringSessionMax + 10 {
		tracker.first("codex", fmt.Sprintf("s%d", i), steerSessionNote, now.Add(time.Duration(i)*time.Second))
	}
	if len(tracker.told) > steeringSessionMax {
		t.Fatalf("tracker holds %d sessions, more than %d", len(tracker.told), steeringSessionMax)
	}
	later := now.Add(time.Duration(steeringSessionMax+10) * time.Second)
	if tracker.first("codex", fmt.Sprintf("s%d", steeringSessionMax+9), steerSessionNote, later) {
		t.Fatal("the session told last was forgotten")
	}
	if !tracker.first("codex", "s0", steerSessionNote, later) {
		t.Fatal("the session told first was kept while the tracker was full")
	}
}
