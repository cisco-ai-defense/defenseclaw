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
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// runnerHost is a Host over one in-memory session; guard records each run
// and returns when ctx ends (a pass with Once returns at once).
type runnerHost struct {
	sync.Mutex
	ctx      context.Context
	session  Session
	released bool
	runs     []string // "watch" or "final", in order
	saved    int
	logs     []string
	passErr  error
	started  chan struct{}
}

func newRunnerHost(t *testing.T) *runnerHost {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &runnerHost{ctx: ctx, started: make(chan struct{}, 8), session: Session{Name: "box1", Root: t.TempDir(),
		Guarded: true, HasBaseline: true, TakenAt: time.Unix(100, 0), Unswept: true}}
}

func (h *runnerHost) Running() context.Context { return h.ctx }
func (h *runnerHost) Released() bool           { return h.released }
func (h *runnerHost) Session() Session         { return h.session }
func (h *runnerHost) Options(_ context.Context, s Session) Options {
	return Options{Root: s.Root, Baseline: s.Baseline}
}
func (h *runnerHost) MarkSwept(takenAt time.Time) {
	if h.session.TakenAt.Equal(takenAt) {
		h.session.Unswept = false
	}
}
func (h *runnerHost) Save() error { h.Lock(); h.saved++; h.Unlock(); return nil }
func (h *runnerHost) Logf(format string, args ...any) {
	h.Lock()
	h.logs = append(h.logs, fmt.Sprintf(format, args...))
	h.Unlock()
}
func (h *runnerHost) Guard(ctx context.Context, opts Options) error {
	h.Lock()
	kind := "watch"
	if opts.Once {
		kind = "final"
	}
	h.runs = append(h.runs, kind)
	err := h.passErr
	h.Unlock()
	if opts.Once {
		return err
	}
	h.started <- struct{}{}
	<-ctx.Done()
	return ctx.Err()
}
func (h *runnerHost) state() ([]string, Session, int) {
	h.Lock()
	defer h.Unlock()
	return slices.Clone(h.runs), h.session, h.saved
}

// A session's guard runs until End; End with final runs one final pass,
// which marks the session swept and saves it; Wait waits for both.
func TestRunnerRunsTheGuardThenOneFinalPass(t *testing.T) {
	var r Runner
	h := newRunnerHost(t)
	r.Start(h)
	<-h.started
	r.Start(h) // a running guard is not started twice
	h.Lock()
	running := r.Running()
	h.Unlock()
	if !running {
		t.Fatal("the guard does not run")
	}
	r.End(h, true)
	r.Wait(h)
	runs, s, saved := h.state()
	if !slices.Equal(runs, []string{"watch", "final"}) || s.Unswept || saved != 1 {
		t.Fatalf("runs %v, unswept %v, saved %d", runs, s.Unswept, saved)
	}
	// A swept session gets no second final pass.
	r.Finish(context.Background(), h)
	if runs, _, _ := h.state(); len(runs) != 2 {
		t.Fatalf("a swept session ran %v", runs)
	}
}

// Stop ends the guard with no final pass; a released sandbox, a backend
// that does not run and a session without a baseline start no guard.
func TestRunnerStopAndRefusals(t *testing.T) {
	var r Runner
	h := newRunnerHost(t)
	r.Start(h)
	<-h.started
	r.Stop(h)
	if runs, s, _ := h.state(); !slices.Equal(runs, []string{"watch"}) || !s.Unswept {
		t.Fatalf("stop: runs %v, unswept %v", runs, s.Unswept)
	}
	h.released = true
	r.Start(h)
	r.Wait(h)
	h.released = false
	h.session.HasBaseline = false
	r.Start(h)
	r.Wait(h)
	if runs, _, _ := h.state(); len(runs) != 1 || !slices.ContainsFunc(h.logs, func(l string) bool {
		return l == "sandbox box1: nested-repository guard: the session has no baseline, so the guard does not run"
	}) {
		t.Fatalf("runs %v, logs %v", runs, h.logs)
	}
	stopped := newRunnerHost(t)
	stopped.ctx = nil
	r2 := Runner{}
	r2.Start(stopped)
	r2.End(stopped, true)
	r2.Wait(stopped)
	if runs, _, _ := stopped.state(); len(runs) != 0 {
		t.Fatalf("a backend that does not run ran %v", runs)
	}
}

// With no guard running, End with final runs the final pass on its own
// goroutine; a failed pass leaves the session unswept and unsaved, and
// Finish runs it again (ErrUnsupported counts as done).
func TestRunnerFinalPassWithoutAGuard(t *testing.T) {
	var r Runner
	h := newRunnerHost(t)
	h.passErr = errors.New("scan failed")
	r.End(h, true)
	r.Wait(h)
	if runs, s, saved := h.state(); !slices.Equal(runs, []string{"final"}) || !s.Unswept || saved != 0 {
		t.Fatalf("failed pass: runs %v, unswept %v, saved %d", runs, s.Unswept, saved)
	}
	h.passErr = ErrUnsupported // no guard on this platform: the pass counts as done
	r.Finish(context.Background(), h)
	if runs, s, saved := h.state(); len(runs) != 2 || s.Unswept || saved != 1 {
		t.Fatalf("unsupported pass: runs %v, unswept %v, saved %d", runs, s.Unswept, saved)
	}
}
