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

package contain

import (
	"sort"
	"time"
)

// Anti-flap bounds.
const (
	// StormThreshold is how many freezes or kills of one (connector, owner)
	// within StormWindow make a respawn storm.
	StormThreshold = 5
	// StormWindow is the respawn-storm look-back window.
	StormWindow = 5 * time.Minute
	// StormReportEvery coalesces respawn_storm report rows per key.
	StormReportEvery = time.Minute
	// maxStormKeys bounds tracker memory.
	maxStormKeys = 1024
)

type stormKey struct {
	connector string
	owner     string
}

type stormState struct {
	hits         []time.Time
	lastReported time.Time
}

// StormTracker detects respawn storms. Enforcement never stops during a
// storm (every respawn is still frozen or killed); only reporting coalesces
// and the guardian backs off to its slowest interval instead of spinning.
// It is not safe for concurrent use; one Engine owns it.
type StormTracker struct {
	keys map[stormKey]*stormState
}

// NewStormTracker returns an empty tracker.
func NewStormTracker() *StormTracker { return &StormTracker{keys: make(map[stormKey]*stormState)} }

// record adds one enforcement hit and reports whether the key is storming.
func (s *StormTracker) record(connector, owner string, now time.Time) bool {
	if s == nil {
		return false
	}
	if s.keys == nil {
		s.keys = make(map[stormKey]*stormState)
	}
	k := stormKey{connector, owner}
	st := s.keys[k]
	if st == nil {
		if len(s.keys) >= maxStormKeys {
			s.prune(now)
			if len(s.keys) >= maxStormKeys {
				s.evictOldest()
			}
		}
		st = &stormState{}
		s.keys[k] = st
	}
	st.hits = append(trimBefore(st.hits, now.Add(-StormWindow)), now)
	if len(st.hits) > StormThreshold*4 {
		st.hits = st.hits[len(st.hits)-StormThreshold*4:]
	}
	return len(st.hits) >= StormThreshold
}

// storms returns the connectors whose keys are storming and due for a
// coalesced report row, marking them reported.
func (s *StormTracker) storms(now time.Time) map[string]int64 {
	if s == nil {
		return nil
	}
	var out map[string]int64
	for k, st := range s.keys {
		st.hits = trimBefore(st.hits, now.Add(-StormWindow))
		if len(st.hits) < StormThreshold {
			continue
		}
		if !st.lastReported.IsZero() && now.Sub(st.lastReported) < StormReportEvery {
			continue
		}
		st.lastReported = now
		if out == nil {
			out = make(map[string]int64)
		}
		out[k.connector]++
	}
	return out
}

// Active reports whether any key is storming at now.
func (s *StormTracker) Active(now time.Time) bool {
	if s == nil {
		return false
	}
	for _, st := range s.keys {
		if len(trimBefore(st.hits, now.Add(-StormWindow))) >= StormThreshold {
			return true
		}
	}
	return false
}

func (s *StormTracker) prune(now time.Time) {
	for k, st := range s.keys {
		st.hits = trimBefore(st.hits, now.Add(-StormWindow))
		if len(st.hits) == 0 {
			delete(s.keys, k)
		}
	}
}

func (s *StormTracker) evictOldest() {
	type aged struct {
		k    stormKey
		last time.Time
	}
	all := make([]aged, 0, len(s.keys))
	for k, st := range s.keys {
		var last time.Time
		if n := len(st.hits); n > 0 {
			last = st.hits[n-1]
		}
		all = append(all, aged{k, last})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].last.Before(all[j].last) })
	for _, a := range all[:len(all)/4+1] {
		delete(s.keys, a.k)
	}
}

func trimBefore(hits []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(hits) && hits[i].Before(cutoff) {
		i++
	}
	return hits[i:]
}
