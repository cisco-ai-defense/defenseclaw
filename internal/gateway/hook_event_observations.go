// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/copilotargs"
)

// The hook events a managed gateway saw since it started, for status and
// verify. An agent build whose hook events do not match the connector's hook
// contract has every such event refused here, and the hook then answers on
// its own: verify names the refusals so the administrator can update the
// agent instead of reading the audit rows (connector_hook_events_refused).
// The events the gateway answered show which hook surfaces an agent build
// really delivers (Cursor Agent CLI builds that send no beforeSubmitPrompt).
//
// Both halves come only from the gateway's own handling of a hook call: a
// refusal from the contract check that refused it (noteRefused, called by
// recordConnectorHookRejection), an answer from the verdict it served for a
// call that passed that check (noteAnswered, called by
// finalizeAgentHookAnswer with the connector of the route and the event it
// parsed). No other audit row counts, whatever its labels: a refusal report
// of an unenrolled account (whose connector and event are the account's own
// labels), a caller-gone or evicted delivery, a synthesized event or a
// foreign-session denial is not an event the gateway answered, so it neither
// clears a refusal nor shows that an agent build delivers an event.
//
// The record is in memory only and starts empty with the gateway. It counts
// labels, never bodies, and is bounded: hookEventConnectorMax connectors and
// hookEventPerConnectorMax events or refusal keys per connector; later new
// labels are counted as dropped.
//
// A refusal describes the agent build that sent it, so it stays only until
// that build is gone: an answer to the same connector and event after the
// refusal drops it (the updated agent delivers the event), and a refusal
// whose last time is hookEventRefusalWindow old is no longer reported.
const (
	hookEventConnectorMax    = 32
	hookEventPerConnectorMax = 64
	hookEventRefusalWindow   = 24 * time.Hour
)

// hookEventContractRefusals are the refusal reasons of a hook event that does
// not match the hook contract its command binds or its connector publishes.
var hookEventContractRefusals = map[string]bool{
	"harness_event_mismatch":  true,
	"bound_event_mismatch":    true,
	"bound_contract_mismatch": true,
	"event_outside_contract":  true,
	"invalid_event":           true,
	"missing_event":           true,
	"missing_bound_event":     true,
	"missing_bound_contract":  true,
	"conflicting_event":       true,
}

// HookEventRefusal is one connector, event and refusal reason of the
// /health "hook_events" object, with its count and last time.
type HookEventRefusal struct {
	Connector string    `json:"connector"`
	Event     string    `json:"event"`
	Reason    string    `json:"reason"`
	Count     int       `json:"count"`
	Last      time.Time `json:"last"`
}

// HookEventsSnapshot is the /health "hook_events" object of a managed
// gateway: since when it counts, the events it answered per connector and
// the contract refusals.
type HookEventsSnapshot struct {
	Since    time.Time           `json:"since"`
	Answered map[string][]string `json:"answered"`
	Refused  []HookEventRefusal  `json:"refused"`
	Dropped  int                 `json:"dropped,omitempty"`
}

type hookEventRefusalKey struct{ connector, event, reason string }

type hookEventRecord struct {
	mu       sync.Mutex
	now      func() time.Time
	since    time.Time
	answered map[string]map[string]bool
	refused  map[hookEventRefusalKey]*HookEventRefusal
	perConn  map[string]int // refusal keys per connector
	dropped  int
}

func newHookEventRecord(now func() time.Time) *hookEventRecord {
	if now == nil {
		now = time.Now
	}
	return &hookEventRecord{
		now: now, since: now().UTC(),
		answered: map[string]map[string]bool{},
		refused:  map[hookEventRefusalKey]*HookEventRefusal{},
		perConn:  map[string]int{},
	}
}

// hookEvents is the process record of the gateway.
var hookEvents = newHookEventRecord(nil)

// noteAnswered records that the gateway answered connector's event, and drops
// the earlier refusals of the same connector and event, whatever their
// reason. Only finalizeAgentHookAnswer calls it.
func (h *hookEventRecord) noteAnswered(connector, event string) {
	if h == nil || connector == "" || event == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.knownConnectorLocked(connector) {
		h.dropped++
		return
	}
	h.clearRefusalsLocked(connector, event)
	events := h.answered[connector]
	if events == nil {
		events = map[string]bool{}
		h.answered[connector] = events
	}
	if !events[event] && len(events) >= hookEventPerConnectorMax {
		h.dropped++
		return
	}
	events[event] = true
}

// noteRefused records a refusal of connector's event whose reason is in
// hookEventContractRefusals; any other refusal reason is not recorded. Only
// recordConnectorHookRejection calls it.
func (h *hookEventRecord) noteRefused(connector, event, reason string) {
	if h == nil || connector == "" || event == "" || !hookEventContractRefusals[reason] {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.knownConnectorLocked(connector) {
		h.dropped++
		return
	}
	key := hookEventRefusalKey{connector, event, reason}
	entry := h.refused[key]
	if entry == nil {
		if h.perConn[connector] >= hookEventPerConnectorMax {
			h.dropped++
			return
		}
		entry = &HookEventRefusal{Connector: connector, Event: event, Reason: reason}
		h.refused[key] = entry
		h.perConn[connector]++
	}
	entry.Count++
	entry.Last = h.now().UTC()
}

// hookEventSameDelivery is the key under which an answer and a refusal are
// the same connector event. A Copilot CLI event and the Local harness event
// it maps to are one event (a refused Local PreToolUse is answered as the
// CLI's preToolUse once the CLI runs the machine policy hooks), and event
// names are matched without case.
func hookEventSameDelivery(connector, event string) string {
	if connector == "copilot" {
		if local := copilotargs.LocalEventOfCLI(event); local != "" {
			event = local
		}
	}
	return strings.ToLower(event)
}

// clearRefusalsLocked drops the refusals of connector's event.
func (h *hookEventRecord) clearRefusalsLocked(connector, event string) {
	if h.perConn[connector] == 0 {
		return
	}
	key := hookEventSameDelivery(connector, event)
	for k := range h.refused {
		if k.connector == connector && hookEventSameDelivery(connector, k.event) == key {
			delete(h.refused, k)
			h.perConn[connector]--
		}
	}
}

// knownConnectorLocked reports whether connector has a place in the record,
// taking one for a new connector while there is room.
func (h *hookEventRecord) knownConnectorLocked(connector string) bool {
	if _, ok := h.answered[connector]; ok {
		return true
	}
	if _, ok := h.perConn[connector]; ok {
		return true
	}
	seen := map[string]bool{}
	for name := range h.answered {
		seen[name] = true
	}
	for name := range h.perConn {
		seen[name] = true
	}
	if len(seen) >= hookEventConnectorMax {
		return false
	}
	h.perConn[connector] = 0
	return true
}

// snapshot returns a sorted copy of the record. It first drops the refusals
// last seen hookEventRefusalWindow or longer ago.
func (h *hookEventRecord) snapshot() HookEventsSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	cutoff := h.now().UTC().Add(-hookEventRefusalWindow)
	for k, entry := range h.refused {
		if !entry.Last.After(cutoff) {
			delete(h.refused, k)
			h.perConn[k.connector]--
		}
	}
	snap := HookEventsSnapshot{Since: h.since, Answered: map[string][]string{}, Refused: []HookEventRefusal{}, Dropped: h.dropped}
	for connector, events := range h.answered {
		names := make([]string, 0, len(events))
		for name := range events {
			names = append(names, name)
		}
		sort.Strings(names)
		snap.Answered[connector] = names
	}
	for _, entry := range h.refused {
		snap.Refused = append(snap.Refused, *entry)
	}
	sort.Slice(snap.Refused, func(i, j int) bool {
		a, b := snap.Refused[i], snap.Refused[j]
		if a.Connector != b.Connector {
			return a.Connector < b.Connector
		}
		if a.Event != b.Event {
			return a.Event < b.Event
		}
		return a.Reason < b.Reason
	})
	return snap
}
