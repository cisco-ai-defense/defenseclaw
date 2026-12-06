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

package nestguard

import (
	"context"
	"errors"
	"sync"
	"time"
)

// runnerRestart paces restarting a guard that failed.
const runnerRestart = 30 * time.Second

// runnerFinalTimeout bounds the final pass of a session's guard.
const runnerFinalTimeout = 2 * time.Minute

// Session is one sandbox session as its Runner sees it.
type Session struct {
	// Name names the sandbox in log lines.
	Name string
	// Root is the project the guard watches.
	Root string
	// Guarded: the sandbox gets the guard (a mounted project, with a
	// guard set up on this daemon).
	Guarded bool
	// HasBaseline: the session took its baseline before the workload ran;
	// without one no guard runs (one taken later could take in what the
	// workload planted).
	HasBaseline bool
	Baseline    Baseline
	TakenAt     time.Time
	// Unswept: the session's final pass has not run yet.
	Unswept bool
}

// Host is the backend side of one sandbox's Runner. Its Lock is the
// backend's own lock over the sandbox's state, and the Runner keeps its
// state under that lock too, so a backend that uses a Runner takes its
// locks in the same order as one that ran the guard itself. Methods
// marked "lock held" are called with it held, the others without.
type Host interface {
	sync.Locker
	// Running is the context guards run in while the backend runs, nil
	// once it stopped. It is called with and without the lock held, so
	// it must not take it.
	Running() context.Context
	// Released (lock held): the sandbox is released, so no guard starts.
	Released() bool
	// Session (lock held) is the sandbox's current session.
	Session() Session
	// Guard runs the guard of a session until ctx ends, or once with
	// opts.Once.
	Guard(ctx context.Context, opts Options) error
	// Options are the guard options of session s.
	Options(ctx context.Context, s Session) Options
	// MarkSwept (lock held) records that the final pass of the session
	// whose baseline was taken at takenAt ran, unless the session changed.
	MarkSwept(takenAt time.Time)
	// Save keeps the session state after a final pass.
	Save() error
	Logf(format string, args ...any)
}

// Runner runs the guard over the sessions of one sandbox: while its
// workload may run (Start), and once it stopped, a final pass over the
// project that catches what the workload left after the guard's last
// event or poll (End with final, Finish). The zero Runner is ready; its
// fields are guarded by the Host's lock.
type Runner struct {
	run *runnerRun
	// ending closes once the last guard ended, its final pass included.
	ending chan struct{}
}

// runnerRun is one running guard.
type runnerRun struct {
	cancel context.CancelFunc
	done   chan struct{}
	// final asks for the final pass once the guard ended (the workload
	// stopped).
	final bool
}

// Running (lock held) reports a running guard.
func (r *Runner) Running() bool { return r.run != nil }

// Start runs the guard, after the previous session's final pass, until
// End, Finish or Stop ends it.
func (r *Runner) Start(h Host) {
	runCtx := h.Running()
	if runCtx == nil {
		return
	}
	h.Lock()
	if r.run != nil || h.Released() {
		h.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(runCtx)
	run := &runnerRun{cancel: cancel, done: make(chan struct{})}
	r.run = run
	ending := r.ending
	r.ending = run.done
	h.Unlock()
	go func() {
		defer close(run.done)
		defer cancel()
		if ending != nil {
			// The previous session's final pass first.
			<-ending
		}
		r.loop(ctx, h)
		h.Lock()
		final := run.final
		h.Unlock()
		if final {
			r.finalPass(runCtx, h)
		}
	}()
}

// End ends the running guard without waiting for it; with final, a final
// pass follows (on the guard's goroutine, or on one of its own when no
// guard runs). Wait waits for both.
func (r *Runner) End(h Host, final bool) {
	h.Lock()
	run := r.run
	r.run = nil
	if run != nil {
		run.final = final
		h.Unlock()
		run.cancel()
		return
	}
	runCtx := h.Running()
	if !final || runCtx == nil {
		h.Unlock()
		return
	}
	ending := r.ending
	done := make(chan struct{})
	r.ending = done
	h.Unlock()
	go func() {
		defer close(done)
		if ending != nil {
			<-ending
		}
		r.finalPass(runCtx, h)
	}()
}

// Wait waits until the last guard ended, its final pass included.
func (r *Runner) Wait(h Host) {
	h.Lock()
	ending := r.ending
	h.Unlock()
	if ending != nil {
		<-ending
	}
}

// Finish ends the session's guard once its workload is gone (before a new
// session's baseline; a delete) and runs the final pass the session still
// lacks, waiting for both.
func (r *Runner) Finish(ctx context.Context, h Host) {
	h.Lock()
	run := r.run
	r.run = nil
	if run != nil {
		run.final = true
	}
	h.Unlock()
	if run != nil {
		run.cancel()
	}
	r.Wait(h)
	r.finalPass(ctx, h)
}

// Stop stops the guard for good (the backend stops, the sandbox is
// released) and waits for it; no final pass runs.
func (r *Runner) Stop(h Host) {
	h.Lock()
	run := r.run
	r.run = nil
	if run != nil {
		run.final = false
	}
	h.Unlock()
	if run != nil {
		run.cancel()
	}
	r.Wait(h)
}

// finalPass runs the final pass over a session whose workload stopped
// (Session.Unswept): once, with the session's baseline, so the next
// session's baseline never takes in a repository the workload left at
// the end. It is recorded as done unless it failed (a later Finish runs
// it again).
func (r *Runner) finalPass(ctx context.Context, h Host) {
	h.Lock()
	s := h.Session()
	h.Unlock()
	if !s.Guarded || !s.HasBaseline || !s.Unswept {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, runnerFinalTimeout)
	defer cancel()
	opts := h.Options(ctx, s)
	opts.Once = true
	if err := h.Guard(ctx, opts); err != nil && !errors.Is(err, ErrUnsupported) {
		h.Logf("sandbox %s: nested-repository guard: the final pass failed: %v", s.Name, err)
		return
	}
	if ctx.Err() != nil {
		return
	}
	h.Lock()
	h.MarkSwept(s.TakenAt)
	h.Unlock()
	if err := h.Save(); err != nil {
		h.Logf("sandbox %s: save the nested-repository guard state: %v", s.Name, err)
	}
}

// loop runs the guard until ctx ends, restarting one that failed.
func (r *Runner) loop(ctx context.Context, h Host) {
	for ctx.Err() == nil {
		h.Lock()
		s := h.Session()
		h.Unlock()
		if !s.HasBaseline {
			// The backend takes the baseline before the workload runs;
			// one taken now could take in what the workload planted.
			h.Logf("sandbox %s: nested-repository guard: the session has no baseline, so the guard does not run", s.Name)
			return
		}
		err := h.Guard(ctx, h.Options(ctx, s))
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, ErrUnsupported) {
			h.Logf("sandbox %s: %v", s.Name, err)
			return
		}
		if err != nil {
			h.Logf("sandbox %s: nested-repository guard stopped: %v", s.Name, err)
		}
		t := time.NewTimer(runnerRestart)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}
