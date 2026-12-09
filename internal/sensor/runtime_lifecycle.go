// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/redaction"
)

const runtimeLifecycleLimit = 1024

// RuntimeLifecycleEvent is a source-specific transition, independent of risk
// scoring. Reported identities and OS-observed process identities are
// separate. OccurrenceID is an internal replay key and never leaves the log.
type RuntimeLifecycleEvent struct {
	Kind             string    `json:"kind"`
	Source           string    `json:"source"`
	Evidence         string    `json:"evidence"`
	At               time.Time `json:"at"`
	ObservedAt       time.Time `json:"observed_at"`
	Connector        string    `json:"connector,omitempty"`
	SessionID        string    `json:"session_id,omitempty"`
	RunID            string    `json:"run_id,omitempty"`
	AgentID          string    `json:"agent_id,omitempty"`
	ParentAgentID    string    `json:"parent_agent_id,omitempty"`
	InvocationID     string    `json:"invocation_id,omitempty"`
	ToolName         string    `json:"tool_name,omitempty"`
	Status           string    `json:"status,omitempty"`
	PID              int       `json:"pid,omitempty"`
	HarnessPID       int       `json:"harness_pid,omitempty"`
	HarnessStartedAt time.Time `json:"harness_started_at,omitzero"`
	OccurrenceID     string    `json:"-"`
}

type RuntimeLifecycleCounts struct {
	AgentStarted  uint64 `json:"agent_started"`
	AgentFinished uint64 `json:"agent_finished"`
	ToolStarted   uint64 `json:"tool_started"`
	ToolFinished  uint64 `json:"tool_finished"`
}

// RuntimeLifecycleSnapshot has counts since the runtime service started and,
// on a per-user gateway, a bounded history in collector observation order.
type RuntimeLifecycleSnapshot struct {
	Sources          map[string]RuntimeLifecycleCounts `json:"sources"`
	Events           []RuntimeLifecycleEvent           `json:"events,omitempty"`
	DetailsAvailable bool                              `json:"details_available"`
	HistoryEvicted   uint64                            `json:"history_evicted"`
	Dropped          uint64                            `json:"dropped"`
}

type runtimeLifecycleLog struct {
	mu         sync.Mutex
	countsOnly bool
	keys       [][sha256.Size]byte
	events     []RuntimeLifecycleEvent
	seen       map[[sha256.Size]byte]struct{}
	counts     map[string]RuntimeLifecycleCounts
	next       int
	evicted    uint64
	dropped    uint64
}

// RuntimeLifecycleEnabled lets the gateway skip metadata normalization work
// on disabled planes.
func (s *Service) RuntimeLifecycleEnabled() bool {
	return s != nil && s.runtimeLifecycle != nil
}

// RecordRuntimeLifecycle takes a bounded, content-free transition from an
// existing gateway or host producer. It never does I/O.
func (s *Service) RecordRuntimeLifecycle(event RuntimeLifecycleEvent) {
	if !s.RuntimeLifecycleEnabled() {
		return
	}
	if !normalizeRuntimeLifecycle(&event) {
		s.noteRuntimeLifecycleLoss()
		return
	}
	event.ObservedAt = s.options.Now().UTC()
	s.runtimeLifecycle.record(event)
}

func (s *Service) noteRuntimeLifecycleLoss() {
	log := s.runtimeLifecycle
	if log != nil {
		log.mu.Lock()
		log.dropped++
		log.mu.Unlock()
	}
}

var runtimeLifecycleLabel = regexp.MustCompile("^[A-Za-z0-9_.:@-]{1,200}$")

func normalizeRuntimeLifecycle(event *RuntimeLifecycleEvent) bool {
	switch event.Kind {
	case "agent.started", "agent.finished", "tool.started", "tool.finished":
	default:
		return false
	}
	if event.At.IsZero() {
		return false
	}
	event.At = event.At.UTC()
	for _, value := range []*string{&event.Connector, &event.SessionID, &event.RunID,
		&event.AgentID, &event.ParentAgentID, &event.InvocationID, &event.ToolName, &event.OccurrenceID} {
		if *value != "" && (!runtimeLifecycleLabel.MatchString(*value) || redaction.AssertNoCredentials(*value) != nil) {
			*value = ""
		}
	}
	switch event.Status {
	case "", "completed", "failed", "denied", "cancelled", "unknown":
	default:
		event.Status = ""
	}
	if strings.HasSuffix(event.Kind, ".started") {
		event.Status = ""
	}
	isTool := strings.HasPrefix(event.Kind, "tool.")
	switch event.Source {
	case "host_process":
		if event.Evidence != "observed" || !isTool || event.PID <= 0 ||
			event.HarnessPID <= 0 || event.HarnessPID == event.PID || event.HarnessStartedAt.IsZero() ||
			event.At.Before(event.HarnessStartedAt) || event.InvocationID == "" {
			return false
		}
		event.HarnessStartedAt = event.HarnessStartedAt.UTC()
		event.Connector, event.SessionID, event.RunID, event.AgentID, event.ParentAgentID = "", "", "", "", ""
	case "connector_hook", "openclaw_stream":
		if event.Evidence != "reported" && event.Evidence != "inferred" {
			return false
		}
		// Protocol identifiers never prove a native process binding.
		event.PID, event.HarnessPID, event.HarnessStartedAt = 0, 0, time.Time{}
		if isTool {
			if event.InvocationID == "" {
				if event.OccurrenceID == "" {
					return false
				}
				digest := sha256.Sum256([]byte(event.OccurrenceID))
				event.InvocationID = "observed-" + hex.EncodeToString(digest[:16])
			}
			return event.InvocationID != "" && (event.SessionID != "" || event.RunID != "")
		}
		event.InvocationID, event.ToolName = "", ""
		return event.SessionID != "" || event.RunID != "" || event.AgentID != ""
	default:
		return false
	}
	return true
}

func (l *runtimeLifecycleLog) record(event RuntimeLifecycleEvent) {
	identity := []string{
		event.Source, event.Kind, event.Connector, event.SessionID, event.RunID,
		event.AgentID, event.InvocationID, event.OccurrenceID, strconv.Itoa(event.HarnessPID),
	}
	if event.Source == "openclaw_stream" && strings.HasPrefix(event.Kind, "tool.") && event.OccurrenceID != "" {
		identity = []string{event.Source, event.Kind, event.Connector, event.OccurrenceID}
	}
	key := sha256.Sum256([]byte(strings.Join(identity, "\x00")))
	event.OccurrenceID = ""

	l.mu.Lock()
	defer l.mu.Unlock()
	if _, exists := l.seen[key]; exists {
		return
	}
	if l.seen == nil {
		l.seen = make(map[[sha256.Size]byte]struct{})
		l.counts = make(map[string]RuntimeLifecycleCounts)
	}
	if len(l.keys) == runtimeLifecycleLimit {
		delete(l.seen, l.keys[l.next])
		l.keys[l.next] = key
		if !l.countsOnly {
			l.events[l.next] = event
			l.evicted++
		}
		l.next = (l.next + 1) % runtimeLifecycleLimit
	} else {
		l.keys = append(l.keys, key)
		if !l.countsOnly {
			l.events = append(l.events, event)
		}
	}
	l.seen[key] = struct{}{}
	counts := l.counts[event.Source]
	switch event.Kind {
	case "agent.started":
		counts.AgentStarted++
	case "agent.finished":
		counts.AgentFinished++
	case "tool.started":
		counts.ToolStarted++
	case "tool.finished":
		counts.ToolFinished++
	}
	l.counts[event.Source] = counts
}

func (l *runtimeLifecycleLog) snapshot() *RuntimeLifecycleSnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	result := &RuntimeLifecycleSnapshot{
		DetailsAvailable: !l.countsOnly,
		Sources:          make(map[string]RuntimeLifecycleCounts, len(l.counts)),
		HistoryEvicted:   l.evicted,
		Dropped:          l.dropped,
	}
	for source, counts := range l.counts {
		result.Sources[source] = counts
	}
	if len(l.events) > 0 {
		result.Events = make([]RuntimeLifecycleEvent, 0, len(l.events))
		result.Events = append(result.Events, l.events[l.next:]...)
		result.Events = append(result.Events, l.events[:l.next]...)
	}
	return result
}
