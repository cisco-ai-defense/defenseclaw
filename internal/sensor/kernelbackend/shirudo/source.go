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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
)

// ExportPath is the Shirudo map export file the helper reads
// (map_export.json_path in the signed Shirudo config). It is in the sensor
// helper's state folder, which only root can write and which every managed
// install creates: the helper trusts a file only when root alone can change
// it along the whole path, and the DefenseClaw data folder belongs to the
// service account. Shirudo creates the file root-owned, mode 0644. Export
// drains the map, so a second consumer of the same records needs OTLP, not
// this file.
const ExportPath = "/var/lib/defenseclaw-sensor/shirudo-export.jsonl"

// RulesPath is the rule table of the shield build loaded on this host,
// written beside the build's policy by DefenseClaw's build step.
const RulesPath = "/etc/defenseclaw/kernel/" + RulesFilename

// Reason codes of the Shirudo backend.
const (
	ReasonExportUnreadable = "shirudo_export_unreadable"
	ReasonShieldNotLoaded  = "shirudo_shield_not_loaded"
	ReasonRulesUnreadable  = "shirudo_rules_unreadable"
	ReasonPlanStale        = "shirudo_plan_stale"
	ReasonExportMissing    = "shirudo_export_missing"
)

// RuleTable is the rules file: the build's rule index to control id, and
// what the build assumed about the host, which kernel status and verify
// compare to the host (PlanStale).
type RuleTable struct {
	Version int         `json:"version"`
	Rules   []RuleEntry `json:"rules"`
	// Anchors are the agent files the build anchors agents on.
	Anchors []AnchorEntry `json:"anchors"`
	// Homes are the folders whose names the build's targets use.
	Homes []string `json:"homes,omitempty"`
	// Protected are the resolved files under Homes the targets name; a
	// folder between one of them and its home that becomes a mount root
	// hides the names the target matches.
	Protected []ProtectedEntry `json:"protected,omitempty"`
}

// AnchorEntry is one planned agent file, its identity (FileID), the agent
// pattern its exec must match (Pattern.String) and its connector.
type AnchorEntry struct {
	Path      string `json:"path"`
	Dev       uint32 `json:"dev"`
	Ino       uint64 `json:"ino"`
	Agent     string `json:"agent"`
	Connector string `json:"connector"`
}

// ProtectedEntry is one resolved protected file and the home whose names
// its target uses.
type ProtectedEntry struct {
	Home string `json:"home"`
	Path string `json:"path"`
}

// RuleEntry associates one rodata rule index with a kernel control.
type RuleEntry struct {
	Index   uint16 `json:"index"`
	Control string `json:"control"`
}

// LoadRules reads the rules file after trusted says it is root-owned and
// not writable by others.
func LoadRules(path string, trusted func(string) bool) (RuleLookup, error) {
	table, err := ReadRuleTable(path, trusted)
	if err != nil {
		return nil, err
	}
	byIndex, err := table.byIndex()
	if err != nil {
		return nil, fmt.Errorf("%s: %s: %w", ReasonRulesUnreadable, path, err)
	}
	return func(index uint16) (string, bool) {
		control, ok := byIndex[index]
		return control, ok
	}, nil
}

// ReadRuleTable reads and checks the rules file after trusted says it is
// root-owned and not writable by others.
func ReadRuleTable(path string, trusted func(string) bool) (RuleTable, error) {
	if trusted == nil || !trusted(path) {
		return RuleTable{}, fmt.Errorf("%s: %s is not root-owned or is writable by others", ReasonRulesUnreadable, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return RuleTable{}, fmt.Errorf("%s: %w", ReasonRulesUnreadable, err)
	}
	var table RuleTable
	if err := json.Unmarshal(raw, &table); err != nil {
		return RuleTable{}, fmt.Errorf("%s: decode %s: %w", ReasonRulesUnreadable, path, err)
	}
	if _, err := table.byIndex(); err != nil {
		return RuleTable{}, fmt.Errorf("%s: %s: %w", ReasonRulesUnreadable, path, err)
	}
	return table, nil
}

// SourceOptions configure NewSource.
type SourceOptions struct {
	// Native is the cn_proc and fanotify source; its events pass through
	// unchanged. Required.
	Native plane.Source
	// Mode is the effective enterprise.kernel mode, reported in coverage.
	Mode string
	// Export reads the shield's records; Rules names them. A nil Rules
	// (no rules file) reads nothing and says why in coverage.
	Export *ExportReader
	Rules  RuleLookup
	// RulesErr is why Rules is nil.
	RulesErr error
	// Interval is how often the export file is read (default 5 s).
	Interval time.Duration
	// Now is the wall clock for current-delivery coverage; nil uses time.Now.
	Now func() time.Time
	// Clock converts record times; nil uses the host's monotonic clock.
	Clock func() Clock
	// Tap sees every batch of shield events (the reconciler's counters).
	Tap func(plane.KernelBatch)
}

// Source is the event source of a Shirudo-backend helper: the native
// process and file events, plus the shield's records read from the map
// export. The shield, not this source, enforces; the source only reports.
type Source struct {
	options SourceOptions
	buffer  *plane.Buffer
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	lost      atomic.Int64
	mu        sync.Mutex
	reason    string
	started   bool
	nativeErr error
	// read: a snapshot of the shield's map was read at least once (an
	// export file with none, or only other maps, says nothing); unknown:
	// the count of lost records is not exact since then (a snapshot without
	// its drop record, a line that could not be read, a file that vanished,
	// shrank or was replaced, a read that failed). Loss is known only with
	// read and without unknown.
	read    bool
	unknown bool
	// active is true only while a trusted shield export timestamp is fresh.
	// It controls the file event kinds advertised now; read above remembers
	// historical snapshots for loss accounting.
	active             bool
	lastShieldExportAt time.Time
}

const (
	// Shirudo's map-export timer runs every five seconds. Two cycles bound
	// how long a shield snapshot can support a current file-kind claim.
	shirudoMapExportCycle = 5 * time.Second
	maxShieldSnapshotAge  = 2 * shirudoMapExportCycle
)

func shieldSnapshotFresh(now, exportedAt time.Time) bool {
	age := now.Sub(exportedAt)
	return !exportedAt.IsZero() && age >= 0 && age <= maxShieldSnapshotAge
}

func (s *Source) now() time.Time {
	if s.options.Now != nil {
		return s.options.Now()
	}
	return time.Now()
}

// NewSource builds the Shirudo source.
func NewSource(options SourceOptions) *Source {
	if options.Interval <= 0 {
		options.Interval = 5 * time.Second
	}
	return &Source{options: options, buffer: plane.NewBuffer()}
}

// EnableFileDropAccess keeps the helper's native file-access opt-in when the
// Shirudo backend wraps that source. The shield export itself adds no paths.
func (s *Source) EnableFileDropAccess() {
	if s != nil {
		if native, ok := s.options.Native.(plane.FileDropSource); ok {
			native.EnableFileDropAccess()
		}
	}
}

// SetFileDropRoots forwards only the helper's trusted roots to native capture.
func (s *Source) SetFileDropRoots(roots []string) {
	if s != nil {
		plane.SetFileDropRoots(s.options.Native, roots)
	}
}

// Start starts the native source and the export reader.
func (s *Source) Start(ctx context.Context) error {
	if s.options.Native == nil {
		return errors.New("shirudo: the source has no native source")
	}
	nativeErr := s.options.Native.Start(ctx)
	if nativeErr != nil && (s.options.Rules == nil || s.options.Export == nil) {
		_ = s.options.Native.Close()
		return nativeErr
	}
	ctx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.cancel, s.started = cancel, true
	s.nativeErr = nativeErr
	if s.options.Rules == nil {
		s.reason = ReasonRulesUnreadable
		if s.options.RulesErr != nil {
			s.reason = s.options.RulesErr.Error()
		}
	}
	s.mu.Unlock()
	if nativeErr == nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			for event := range s.options.Native.Events() {
				s.buffer.Push(event)
			}
		}()
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.follow(ctx)
	}()
	return nil
}

func (s *Source) follow(ctx context.Context) {
	if s.options.Rules == nil || s.options.Export == nil {
		<-ctx.Done()
		return
	}
	ticker := time.NewTicker(s.options.Interval)
	defer ticker.Stop()
	for {
		s.readOnce()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// readOnce reads what the export appended since the last read.
func (s *Source) readOnce() {
	resets := s.options.Export.Resets()
	snaps, bad, err := s.options.Export.Read()
	now := s.now()
	s.mu.Lock()
	switch {
	case err == nil:
		s.reason = ""
		s.read = s.read || len(snaps) > 0
		if s.options.Export.Resets() != resets {
			s.lastShieldExportAt = time.Time{}
		}
		futureShield := false
		for _, snap := range snaps {
			if snap.TimeUnixNano > math.MaxInt64 {
				futureShield = true
				continue
			}
			at := time.Unix(0, int64(snap.TimeUnixNano))
			if at.After(now) {
				futureShield = true
			} else if at.After(s.lastShieldExportAt) {
				s.lastShieldExportAt = at
			}
		}
		if bad > 0 || futureShield || (s.options.Export.Resets() != resets && len(snaps) == 0) {
			s.active = false
			s.lastShieldExportAt = time.Time{}
		} else if len(snaps) > 0 || s.active {
			s.active = shieldSnapshotFresh(now, s.lastShieldExportAt)
		}
	case errors.Is(err, os.ErrNotExist):
		// No export run yet, or map_export.json_path names another file:
		// loss stays unknown, and kernel verify says which. A file that
		// was read and is gone may have taken records with it.
		s.reason = ""
		s.unknown = s.unknown || s.read
		s.active = false
		s.lastShieldExportAt = time.Time{}
	default:
		s.reason = ReasonExportUnreadable + ": " + err.Error()
		s.unknown = s.unknown || s.read
		s.active = false
		s.lastShieldExportAt = time.Time{}
	}
	if bad > 0 || s.options.Export.Resets() != resets {
		s.unknown = true
	}
	s.mu.Unlock()
	clock := s.clock()
	var batch plane.KernelBatch
	lost := int64(bad)
	for _, snap := range snaps {
		events, unknown := PlaneEvents(snap, s.options.Rules, clock)
		lost = addCount(addCount(lost, uint64(unknown)), uint64(snap.Lost()))
		if !snap.LossKnown() {
			s.mu.Lock()
			s.unknown = true
			s.mu.Unlock()
		}
		batch.Events = append(batch.Events, events...)
	}
	batch.Dropped = lost
	// One reader updates the total; a count that saturates is not exact.
	total := addCount(s.lost.Load(), uint64(lost))
	s.lost.Store(total)
	if total == math.MaxInt64 {
		s.mu.Lock()
		s.unknown = true
		s.mu.Unlock()
	}
	for _, event := range batch.Events {
		s.buffer.Push(event)
	}
	if s.options.Tap != nil && (len(batch.Events) > 0 || lost > 0) {
		s.options.Tap(batch)
	}
}

func (s *Source) clock() Clock {
	if s.options.Clock != nil {
		return s.options.Clock()
	}
	return MonotonicClock(time.Now(), monotonicNow())
}

// Events is the merged delivery channel.
func (s *Source) Events() <-chan plane.Event { return s.buffer.Events() }

// Coverage is the native coverage with the Shirudo backend described.
func (s *Source) Coverage() plane.Coverage {
	coverage := s.options.Native.Coverage()
	s.mu.Lock()
	if s.active {
		if !shieldSnapshotFresh(s.now(), s.lastShieldExportAt) {
			s.active = false
		}
	}
	reason, known, nativeErr, active := s.reason, s.read && !s.unknown, s.nativeErr, s.active
	s.mu.Unlock()
	if nativeErr != nil {
		coverage.Mechanism = "Shirudo agent shield map export"
		coverage.Kinds = nil
		coverage.MissingKinds = []plane.Kind{plane.KindExec, plane.KindExit, plane.KindPrivilege}
		coverage.Limitations = append(coverage.Limitations, "native Plane C unavailable: "+nativeErr.Error())
		if reason != "" {
			reason += "; "
		}
		reason += "native Plane C unavailable: " + nativeErr.Error()
	}
	if active {
		for _, kind := range []plane.Kind{plane.KindFileRead, plane.KindFileWrite} {
			if !slices.Contains(coverage.Kinds, kind) {
				coverage.Kinds = append(coverage.Kinds, kind)
			}
			coverage.MissingKinds = slices.DeleteFunc(coverage.MissingKinds, func(missing plane.Kind) bool { return missing == kind })
		}
	} else if nativeErr != nil {
		coverage.MissingKinds = append(coverage.MissingKinds, plane.KindFileRead, plane.KindFileWrite)
		coverage.Limitations = append(coverage.Limitations, "Shirudo map export has no current shield snapshot")
		if reason != "" {
			reason += "; "
		}
		reason += ReasonExportMissing
	}
	coverage.Backend = &plane.Backend{
		Kind: plane.BackendShirudo, Mode: s.options.Mode, EventsLost: s.lost.Load(), LossKnown: known,
		FallbackReason: reason,
	}
	coverage.BufferDropped += s.buffer.Dropped()
	return coverage
}

// Close stops both halves.
func (s *Source) Close() error {
	s.mu.Lock()
	cancel, started := s.cancel, s.started
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	var err error
	if started {
		err = s.options.Native.Close()
		s.wg.Wait()
	}
	s.buffer.Close()
	return err
}
