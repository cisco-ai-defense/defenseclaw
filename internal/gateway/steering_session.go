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
	"crypto/sha256"
	"sync"
	"time"
)

// steeringPurpose is what steering tells a session once.
type steeringPurpose string

// steerSessionNote is the session note (guardrail.SteeringIndex.SessionNote).
const steerSessionNote steeringPurpose = "session_note"

// steeringPurposes lists every purpose, for forgetting a session that ends.
var steeringPurposes = []steeringPurpose{steerSessionNote}

const (
	// steeringSessionIdle is how long a session stays told.
	steeringSessionIdle = 24 * time.Hour
	// steeringSessionMax bounds the sessions remembered.
	steeringSessionMax = 4096
)

// steeringSessionTracker remembers which sessions steering told what, by
// connector, session ID and purpose, until the session ends or
// steeringSessionIdle passes. It shares nothing with the kernel block and
// sandbox alert ledgers: the first forgets a denial after ten minutes, the
// second folds sessionless requests into one per day, and a shared entry
// would let one notice silence another. The zero value is ready to use.
type steeringSessionTracker struct {
	mu   sync.Mutex
	told map[steeringSessionKey]time.Time
}

// steeringSessionKey holds the session ID as a digest, so a long ID costs
// no more than a short one.
type steeringSessionKey struct {
	connector string
	purpose   steeringPurpose
	session   [sha256.Size]byte
}

// first reports whether connector's session has not been told purpose, and
// records that it now has. A request without a session ID is always told:
// a repeat is better than silence. When the tracker is full it forgets the
// sessions told longest ago, which are then told again.
func (t *steeringSessionTracker) first(connector, session string, purpose steeringPurpose, now time.Time) bool {
	if session == "" {
		return true
	}
	key := steeringSessionKey{connector: connector, purpose: purpose, session: sha256.Sum256([]byte(session))}
	t.mu.Lock()
	defer t.mu.Unlock()
	if at, told := t.told[key]; told && now.Sub(at) < steeringSessionIdle {
		return false
	}
	if t.told == nil {
		t.told = make(map[steeringSessionKey]time.Time)
	}
	if len(t.told) >= steeringSessionMax {
		t.forgetOldest(now)
	}
	t.told[key] = now
	return true
}

// end forgets connector's session, which is told again if it starts again.
func (t *steeringSessionTracker) end(connector, session string) {
	if session == "" {
		return
	}
	digest := sha256.Sum256([]byte(session))
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, purpose := range steeringPurposes {
		delete(t.told, steeringSessionKey{connector: connector, purpose: purpose, session: digest})
	}
}

// forgetOldest drops every entry idle past steeringSessionIdle, else the one
// told longest ago.
func (t *steeringSessionTracker) forgetOldest(now time.Time) {
	var oldest steeringSessionKey
	var oldestAt time.Time
	for key, at := range t.told {
		if now.Sub(at) >= steeringSessionIdle {
			delete(t.told, key)
			continue
		}
		if oldestAt.IsZero() || at.Before(oldestAt) {
			oldest, oldestAt = key, at
		}
	}
	if len(t.told) >= steeringSessionMax {
		delete(t.told, oldest)
	}
}
