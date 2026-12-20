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
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
)

// Guardian sweep cadence.
const (
	// BackoffMin is the sweep interval right after activity (2 s).
	BackoffMin = 2 * time.Second
	// BackoffMax is the quiet and respawn-storm interval (10 s).
	BackoffMax = 10 * time.Second
	// QueueRetry is the flush retry interval while only queued rows remain.
	QueueRetry = 30 * time.Second
	// kickDelay coalesces a burst of state-file events into one sweep.
	kickDelay = 200 * time.Millisecond
)

// GuardianConfig wires a Guardian.
type GuardianConfig struct {
	Engine *Engine
	// Load returns the current Emergency Stop snapshot (nil = disengaged).
	Load func() *emergencystop.Snapshot
	// Post delivers one report row to the gateway; nil queues every row.
	Post  PostFunc
	Queue Queue
	// StateDir is the Emergency Stop state directory the caller's fsnotify
	// watcher reports to Kick (state.json is replaced by atomic rename).
	StateDir string
	Log      io.Writer
	// LogPrefix starts every log line ("[hook-guardian]").
	LogPrefix string
	Now       func() time.Time
}

// Guardian drives continuous containment from an existing event loop. It
// starts no goroutine and, while nothing is engaged, recorded or queued, holds
// no timer: SweepC and ExpiryC return nil channels, which a select never
// chooses. Its methods are not safe for concurrent use; call them from the
// loop that selects on its channels. A nil *Guardian is inert.
type Guardian struct {
	cfg     GuardianConfig
	sweep   *time.Timer
	expiry  *time.Timer
	backoff time.Duration
	// expiryAt is the armed TTL wake-up (zero when none).
	expiryAt time.Time
}

// NewGuardian returns a Guardian; nil when cfg has no Engine or Load.
func NewGuardian(cfg GuardianConfig) *Guardian {
	if cfg.Engine == nil || cfg.Load == nil {
		return nil
	}
	if cfg.LogPrefix == "" {
		cfg.LogPrefix = "[emergency-stop]"
	}
	return &Guardian{cfg: cfg}
}

func (g *Guardian) now() time.Time {
	if g.cfg.Now != nil {
		return g.cfg.Now()
	}
	return time.Now()
}

// SweepC fires when the next containment sweep is due (nil when disarmed).
func (g *Guardian) SweepC() <-chan time.Time {
	if g == nil || g.sweep == nil {
		return nil
	}
	return g.sweep.C
}

// ExpiryC fires at the earliest contain/terminate directive expiry (nil when none).
func (g *Guardian) ExpiryC() <-chan time.Time {
	if g == nil || g.expiry == nil {
		return nil
	}
	return g.expiry.C
}

// Armed reports whether any timer is armed (tests and status).
func (g *Guardian) Armed() bool { return g != nil && (g.sweep != nil || g.expiry != nil) }

// WatchDir is the directory the caller adds to its fsnotify watcher: the
// state directory, or its nearest existing parent before the first engage.
func (g *Guardian) WatchDir() string {
	if g == nil || g.cfg.StateDir == "" {
		return ""
	}
	dir := filepath.Clean(g.cfg.StateDir)
	for range 4 {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

// Owns reports whether an fsnotify event path belongs to Emergency Stop state.
func (g *Guardian) Owns(path string) bool {
	if g == nil || g.cfg.StateDir == "" || path == "" {
		return false
	}
	dir := filepath.Clean(g.cfg.StateDir)
	p := filepath.Clean(path)
	return p == dir || strings.HasPrefix(p, dir+string(filepath.Separator))
}

// Start is Kick at guardian start: a restarted guardian reloads state.json and
// contained.json and sweeps at once.
func (g *Guardian) Start() { g.Kick() }

// Kick re-evaluates state after a state-file event, TTL expiry or start. It
// arms a near-immediate sweep when there is work, or disarms every timer.
func (g *Guardian) Kick() {
	if g == nil {
		return
	}
	if !g.hasWork(g.cfg.Load()) {
		g.disarm()
		return
	}
	g.backoff = BackoffMin
	arm(&g.sweep, kickDelay)
}

// OnExpiry handles ExpiryC.
func (g *Guardian) OnExpiry(ctx context.Context) {
	if g == nil {
		return
	}
	g.expiry, g.expiryAt = nil, time.Time{}
	if !g.hasWork(g.cfg.Load()) {
		g.disarm()
		return
	}
	g.backoff = BackoffMin
	g.OnSweep(ctx)
}

// OnSweep handles SweepC: one sweep, its report, then re-arm or disarm.
func (g *Guardian) OnSweep(ctx context.Context) {
	if g == nil {
		return
	}
	disarmTimer(&g.sweep)
	snap := g.cfg.Load()
	rep, err := g.cfg.Engine.Sweep(ctx, snap)
	if err != nil && !errors.Is(err, ErrBusy) && !errors.Is(err, context.Canceled) {
		g.logf("emergency-stop process sweep failed: %v", err)
	}
	queued := g.report(ctx, rep)
	g.rearm(snap, rep, err, queued)
}

// Stop disarms every timer.
func (g *Guardian) Stop() {
	if g != nil {
		g.disarm()
	}
}

func (g *Guardian) hasWork(snap *emergencystop.Snapshot) bool {
	if snap != nil && snap.Invalid {
		// Fail closed: nothing is resumed while the store is invalid; the
		// next state-file event re-evaluates.
		return false
	}
	if active, _ := g.cfg.Engine.layerActive(snap, g.now()); active && g.cfg.Engine.Disabled == "" {
		return true
	}
	if exists(g.cfg.Engine.Ledger.Path) {
		return true
	}
	return exists(g.cfg.Queue.Path)
}

func (g *Guardian) rearm(snap *emergencystop.Snapshot, rep Report, sweepErr error, queued int) {
	now := g.now()
	active := false
	var expiry time.Time
	if snap == nil || !snap.Invalid {
		active, expiry = g.cfg.Engine.layerActive(snap, now)
		if g.cfg.Engine.Disabled != "" {
			active = false
		}
	}
	switch {
	case snap != nil && snap.Invalid:
		g.disarm()
		return
	case active || rep.Contained > 0 || errors.Is(sweepErr, ErrBusy):
		switch {
		case rep.Storm:
			g.backoff = BackoffMax
		case rep.Activity():
			g.backoff = BackoffMin
		case g.backoff <= 0:
			g.backoff = BackoffMin
		default:
			g.backoff = min(g.backoff*2, BackoffMax)
		}
		arm(&g.sweep, g.backoff)
	case queued > 0 || g.cfg.Queue.Len() > 0:
		arm(&g.sweep, QueueRetry)
	default:
		disarmTimer(&g.sweep)
	}
	if !expiry.IsZero() {
		if !expiry.Equal(g.expiryAt) || g.expiry == nil {
			// Wake just after the expiry instant so the lazy TTL check sees it.
			arm(&g.expiry, max(expiry.Sub(now)+time.Second, 0))
			g.expiryAt = expiry
		}
	} else {
		disarmTimer(&g.expiry)
		g.expiryAt = time.Time{}
	}
}

// report delivers the sweep's rows (flushing the offline queue first) and
// returns how many rows were queued for later.
func (g *Guardian) report(ctx context.Context, rep Report) int {
	rows := rep.Rows()
	if len(rows) == 0 && g.cfg.Queue.Len() == 0 {
		return 0
	}
	sent, queued, err := g.cfg.Queue.Deliver(ctx, g.cfg.Post, rows)
	if len(rows) > 0 || len(rep.Warnings) > 0 {
		line := fmt.Sprintf("emergency-stop process: epoch=%d mode=%s %s sent=%d queued=%d",
			rep.Epoch, firstNonEmpty(string(rep.Mode), "none"), rep.Summary(), sent, queued)
		if err != nil {
			line += " report_error=" + quoteErr(err)
		}
		g.logf("%s", line)
		for _, w := range rep.Warnings {
			g.logf("emergency-stop process warning: %s", w)
		}
	}
	return queued
}

func (g *Guardian) logf(format string, args ...any) {
	if g.cfg.Log == nil {
		return
	}
	fmt.Fprintf(g.cfg.Log, "%s %s\n", g.cfg.LogPrefix, fmt.Sprintf(format, args...))
}

func (g *Guardian) disarm() {
	disarmTimer(&g.sweep)
	disarmTimer(&g.expiry)
	g.expiryAt = time.Time{}
	g.backoff = 0
}

func arm(t **time.Timer, d time.Duration) {
	if *t == nil {
		*t = time.NewTimer(d)
		return
	}
	(*t).Reset(d) // Go 1.23+: Reset discards a stale fire
}

func disarmTimer(t **time.Timer) {
	if *t != nil {
		(*t).Stop()
		*t = nil
	}
}

func exists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Lstat(path)
	return err == nil
}

func quoteErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return fmt.Sprintf("%q", s)
}
