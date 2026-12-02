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
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
)

// ExportPath is the JSON-lines file DefenseClaw reads the shield's records
// from. The operator names it as map_export.json_path in the signed Shirudo
// config; Shirudo creates it root-owned, mode 0644. Export drains the map,
// so a second consumer of the same records needs OTLP, not this file.
const ExportPath = "/var/lib/defenseclaw/kernel/shirudo-export.jsonl"

// RulesPath is the rule table of the shield build loaded on this host,
// written beside the build's policy by DefenseClaw's build step.
const RulesPath = "/etc/defenseclaw/kernel/shirudo-rules.json"

// Reason codes of the Shirudo backend.
const (
	ReasonExportUnreadable = "shirudo_export_unreadable"
	ReasonShieldNotLoaded  = "shirudo_shield_not_loaded"
	ReasonRulesUnreadable  = "shirudo_rules_unreadable"
)

// RuleTable is the rules file: the build's rule index to control id.
type RuleTable struct {
	Version int `json:"version"`
	Rules   []struct {
		Index   uint16 `json:"index"`
		Control string `json:"control"`
	} `json:"rules"`
}

// LoadRules reads the rules file after trusted says it is root-owned and
// not writable by others.
func LoadRules(path string, trusted func(string) bool) (RuleLookup, error) {
	if trusted == nil || !trusted(path) {
		return nil, fmt.Errorf("%s: %s is not root-owned or is writable by others", ReasonRulesUnreadable, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ReasonRulesUnreadable, err)
	}
	var table RuleTable
	if err := json.Unmarshal(raw, &table); err != nil || table.Version != 1 {
		return nil, fmt.Errorf("%s: %s is not a version 1 rule table", ReasonRulesUnreadable, path)
	}
	byIndex := map[uint16]string{}
	for _, rule := range table.Rules {
		if rule.Control == "" || byIndex[rule.Index] != "" || rule.Index >= TargetMax {
			return nil, fmt.Errorf("%s: %s has an empty, repeated or out-of-range rule %d", ReasonRulesUnreadable, path, rule.Index)
		}
		byIndex[rule.Index] = rule.Control
	}
	return func(index uint16) (string, bool) {
		control, ok := byIndex[index]
		return control, ok
	}, nil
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

	lost    atomic.Int64
	mu      sync.Mutex
	reason  string
	started bool
}

// NewSource builds the Shirudo source.
func NewSource(options SourceOptions) *Source {
	if options.Interval <= 0 {
		options.Interval = 5 * time.Second
	}
	return &Source{options: options, buffer: plane.NewBuffer()}
}

// Start starts the native source and the export reader.
func (s *Source) Start(ctx context.Context) error {
	if s.options.Native == nil {
		return errors.New("shirudo: the source has no native source")
	}
	if err := s.options.Native.Start(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.cancel, s.started = cancel, true
	if s.options.Rules == nil {
		s.reason = ReasonRulesUnreadable
		if s.options.RulesErr != nil {
			s.reason = s.options.RulesErr.Error()
		}
	}
	s.mu.Unlock()
	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		for event := range s.options.Native.Events() {
			s.buffer.Push(event)
		}
	}()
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
	snaps, bad, err := s.options.Export.Read()
	s.mu.Lock()
	switch {
	case err == nil:
		s.reason = ""
	case errors.Is(err, os.ErrNotExist):
		// No export run yet: the shield may have nothing to report.
		s.reason = ""
	default:
		s.reason = ReasonExportUnreadable + ": " + err.Error()
	}
	s.mu.Unlock()
	clock := s.clock()
	var batch plane.KernelBatch
	lost := int64(bad)
	for _, snap := range snaps {
		events, unknown := PlaneEvents(snap, s.options.Rules, clock)
		lost += int64(unknown)
		if snap.Truncated {
			lost++
		}
		batch.Events = append(batch.Events, events...)
	}
	batch.Dropped = lost
	s.lost.Add(lost)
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
	reason := s.reason
	s.mu.Unlock()
	coverage.Backend = &plane.Backend{
		Kind: plane.BackendShirudo, Mode: s.options.Mode, EventsLost: s.lost.Load(), LossKnown: true,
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
