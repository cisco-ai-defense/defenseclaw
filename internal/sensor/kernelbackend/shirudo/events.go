// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"fmt"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
)

// PolicyName names the shield on plane events (Event.Policy), as a
// Tetragon policy name does there.
const PolicyName = "defenseclaw-agent-shield"

// RuleLookup tells what a record's rule index means in the shield build
// loaded on this host: the control id. ok is false for an index the build
// does not have (a record of another build, or a corrupt line).
type RuleLookup func(rule uint16) (controlID string, ok bool)

// Clock turns a record's CLOCK_MONOTONIC nanoseconds into wall time. The
// helper reads the shield's export on the host the shield runs on, so one
// offset (wall now minus monotonic now) converts both.
type Clock func(monotonicNS uint64) time.Time

// PlaneEvents turns one snapshot into plane events, one per record: the
// process, its uid, the file name and what the shield did. The shield knows
// the file's name, not its full path, and keeps no exec id, so these events
// join a hook session by pid and time (lineage task_bits), never exactly.
// A record that matched more than once since the last export says how
// often in Detail. Records whose rule the build does not have are counted
// in unknown (every match the record aggregates, saturating at
// math.MaxInt64) and dropped: a control
// DefenseClaw cannot name is not reported as one.
func PlaneEvents(snap Snapshot, rules RuleLookup, clock Clock) (events []plane.Event, unknown int64) {
	for _, record := range snap.Events {
		control, ok := rules(record.Rule)
		if !ok {
			unknown = addCount(unknown, max(record.Count, 1))
			continue
		}
		uid := int(record.UID)
		kind := plane.KindFileWrite
		if record.Op == OpOpenRead {
			kind = plane.KindFileRead
		}
		outcome := plane.OutcomeWouldBlock
		if record.Enforced {
			outcome = plane.OutcomeBlocked
		}
		events = append(events, plane.Event{
			Kind:        kind,
			PID:         int(record.TGID),
			Name:        record.Comm,
			Path:        record.Target,
			Detail:      eventDetail(record),
			UID:         &uid,
			At:          clock(record.LastNS),
			Source:      plane.SourceShirudo,
			Policy:      PolicyName,
			PolicyOwner: plane.PolicyOwnerDefenseClaw,
			Outcome:     outcome,
			Control:     control,
		})
	}
	return events, unknown
}

// eventDetail is the operation, and how often the record matched when more
// than once (the shield keeps one record per process, rule and operation).
func eventDetail(record Event) string {
	if record.Count > 1 {
		return fmt.Sprintf("%s (%d times since the last export)", opName(record.Op), record.Count)
	}
	return opName(record.Op)
}

func opName(op Op) string {
	for name, value := range opNames {
		if value == op {
			return name
		}
	}
	return ""
}

// MonotonicClock returns the Clock of this host now.
func MonotonicClock(now time.Time, monotonicNow time.Duration) Clock {
	offset := now.Add(-monotonicNow)
	return func(ns uint64) time.Time {
		if ns == 0 {
			return now
		}
		return offset.Add(time.Duration(ns))
	}
}
