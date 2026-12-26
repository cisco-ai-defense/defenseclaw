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

const (
	// steeringSessionIdle is how long a session stays told.
	steeringSessionIdle = 24 * time.Hour
	// steeringSessionMax bounds the sessions remembered.
	steeringSessionMax = 4096
)

// steeringSessionTracker remembers which sessions got the session note
// (guardrail.SteeringIndex.SessionNote), for steeringSessionIdle. It shares
// nothing with the kernel block and sandbox alert ledgers: the first forgets
// a denial after ten minutes, the second folds sessionless requests into one
// per day, and a shared entry would let one notice silence another. The zero
// value is ready to use.
type steeringSessionTracker struct {
	mu sync.Mutex
	// told is keyed by the digest of a sessionStartGateKey, so a long
	// session ID costs no more than a short one.
	told map[[sha256.Size]byte]time.Time
}

// isTold reports whether key's session got the note. A request without a
// session ID (key "") never did: a repeat is better than silence.
func (t *steeringSessionTracker) isTold(key string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	at, told := t.told[sha256.Sum256([]byte(key))]
	return told && now.Sub(at) < steeringSessionIdle
}

// tell records that key's session got the note. When the tracker is full it
// forgets the sessions told longest ago, which are then told again.
func (t *steeringSessionTracker) tell(key string, now time.Time) {
	if key == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.told == nil {
		t.told = make(map[[sha256.Size]byte]time.Time)
	}
	if len(t.told) >= steeringSessionMax {
		t.forgetOldest(now)
	}
	t.told[sha256.Sum256([]byte(key))] = now
}

// forgetOldest drops every entry idle past steeringSessionIdle, else the one
// told longest ago.
func (t *steeringSessionTracker) forgetOldest(now time.Time) {
	var oldest [sha256.Size]byte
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
