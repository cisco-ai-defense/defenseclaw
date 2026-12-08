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

package manager

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/nestguard"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// maxGuardDetections bounds the detections a record keeps per session, and
// maxDetectionText each text field of one.
const (
	maxGuardDetections = 64
	maxDetectionText   = 1024
)

// guardBaselineBytes bounds what a baseline adds to its sandbox's record
// (JSON bytes of its paths), well under recordMaxBytes: the project decides
// how many repositories and gitlinks it lists, and a record too large to
// read back would lose the sandbox's policy on the next restart.
const guardBaselineBytes = 4 << 20

// guardRecord is the nested-repository guard state of a mounted sandbox's
// current session.
type guardRecord struct {
	// Baseline is what the project held when the session started; it is
	// taken before the sandbox runs, so nothing the agent creates is in it.
	Baseline   nestguard.Baseline    `json:"baseline"`
	TakenAt    time.Time             `json:"taken_at"`
	Detections []nestguard.Detection `json:"detections,omitempty"`
	// Unswept marks a session whose final pass (nestguard.Runner) has not run
	// yet: the workload may have left a repository after the guard's last
	// event or poll, and the next session's baseline would take it in.
	Unswept bool `json:"unswept,omitempty"`
}

// GuardFunc runs the nested-repository guard of one project until ctx ends,
// or once with opts.Once (the final pass).
type GuardFunc func(ctx context.Context, opts nestguard.Options) error

// runNestGuard is the default GuardFunc.
func runNestGuard(ctx context.Context, opts nestguard.Options) error {
	g, err := nestguard.New(opts)
	if err != nil {
		return err
	}
	return g.Run(ctx)
}

// guarded reports whether a sandbox's project gets the guard.
func guarded(rec record) bool {
	return rec.WorkdirMode == config.OpenShellWorkdirMount && rec.Project != ""
}

// takeGuardBaseline records the session's starting point on rec. It runs
// before the sandbox starts, so the agent cannot plant a repository in it.
// A failed baseline only disables the guard's view of pre-existing
// repositories: every .git found later is quarantined, which errs on the
// safe side, so the error is logged rather than failing the start.
func (m *Manager) takeGuardBaseline(ctx context.Context, rec *record) {
	if !guarded(*rec) {
		rec.Guard = nil
		return
	}
	b, err := nestguard.TakeBaseline(ctx, rec.Project, 0, m.opts.GuardGitlinks)
	if err != nil {
		m.logf("nested-repository guard for %s: baseline: %v", rec.Name, err)
	}
	b = boundBaseline(b, guardBaselineBytes)
	if b.Truncated {
		m.logf("nested-repository guard for %s: the project is too large to list every existing repository", rec.Name)
	}
	rec.Guard = &guardRecord{Baseline: b, TakenAt: m.now().UTC(), Unswept: true}
}

// boundBaseline keeps the repositories and gitlinks of b that fit in limit
// JSON bytes, marking a cut baseline Truncated. What it leaves out errs on
// the safe side, as a failed baseline does: a repository missing from the
// baseline is quarantined when the guard sees it, a gitlink is reported.
// The project's own repository (".") is always kept.
func boundBaseline(b nestguard.Baseline, limit int) nestguard.Baseline {
	size := func(p string) int {
		n, _ := json.Marshal(p)
		return len(n) + 8 // separator and indent
	}
	total := 0
	for _, p := range append(slices.Clip(b.Repos), b.Gitlinks...) {
		total += size(p)
	}
	if total <= limit {
		return b
	}
	budget := limit
	keep := func(list []string) []string {
		for i, p := range list {
			if budget -= size(p); budget < 0 {
				b.Truncated = true
				return slices.Clip(list[:i])
			}
		}
		return list
	}
	own := slices.Contains(b.Repos, ".")
	repos := keep(slices.DeleteFunc(slices.Clone(b.Repos), func(r string) bool { return r == "." }))
	if own {
		repos = append([]string{"."}, repos...)
	}
	b.Repos = repos
	b.Gitlinks = keep(b.Gitlinks)
	return b
}

// syncGuard runs the guard while a mounted sandbox's workload may run
// (starting, ready, stopping or deleting: the grace period of a stop or a
// delete still runs it) and ends it once the workload stopped, with a
// final pass over the project that catches what the workload left after
// the guard's last event or poll. A session that ended without a final
// pass (it stopped while the daemon was down) gets it when the daemon sees
// it stopped. A delete runs the final pass itself (Runner.Finish). Callers
// must not hold Manager.mu.
func (m *Manager) syncGuard(b *liveSandbox, phase audit.SandboxPhase) {
	m.mu.Lock()
	guardable := guarded(b.rec) && !b.deleted && m.opts.Guard != nil
	want := guardable && workloadPhase(phase)
	running := b.guard.Running()
	final := guardable && stoppedWorkload(phase) && b.rec.Guard != nil && b.rec.Guard.Unswept
	m.mu.Unlock()
	switch {
	case want && !running:
		b.guard.Start(m.guardHost(b))
	case !want && (running || final):
		b.guard.End(m.guardHost(b), final)
	}
}

// workloadPhase reports a phase in which the sandbox's workload may run.
func workloadPhase(p audit.SandboxPhase) bool {
	switch p {
	case audit.SandboxPhaseStarting, audit.SandboxPhaseReady, audit.SandboxPhaseStopping, audit.SandboxPhaseDeleting:
		return true
	}
	return false
}

// stoppedWorkload reports a phase in which the workload has stopped.
func stoppedWorkload(p audit.SandboxPhase) bool {
	switch p {
	case audit.SandboxPhaseStopped, audit.SandboxPhaseCompleted, audit.SandboxPhaseError:
		return true
	}
	return false
}

// guardHost is a sandbox's side of its nestguard.Runner, under Manager.mu.
func (m *Manager) guardHost(b *liveSandbox) nestguard.Host { return guardHost{m: m, b: b} }

type guardHost struct {
	m *Manager
	b *liveSandbox
}

func (h guardHost) Lock()                    { h.m.mu.Lock() }
func (h guardHost) Unlock()                  { h.m.mu.Unlock() }
func (h guardHost) Running() context.Context { return h.m.running() }
func (h guardHost) Released() bool           { return h.b.deleted }

func (h guardHost) Session() nestguard.Session {
	rec := h.b.rec
	s := nestguard.Session{Name: rec.Name, Root: rec.Project, Guarded: guarded(rec) && h.m.opts.Guard != nil}
	if g := rec.Guard; g != nil {
		s.HasBaseline, s.Baseline, s.TakenAt, s.Unswept = true, g.Baseline, g.TakenAt, g.Unswept
	}
	return s
}

func (h guardHost) Guard(ctx context.Context, opts nestguard.Options) error {
	return h.m.opts.Guard(ctx, opts)
}

// Options are the guard options of the session s.
func (h guardHost) Options(ctx context.Context, s nestguard.Session) nestguard.Options {
	m, b := h.m, h.b
	return nestguard.Options{
		Root: s.Root, Baseline: s.Baseline, Now: m.now, Gitlinks: m.opts.GuardGitlinks,
		OnDetect: func(d nestguard.Detection) { m.nestedRepo(ctx, b, d) },
		OnMerge:  func(d nestguard.Detection) { m.nestedRepoMerged(b, d) },
		Logf: func(format string, args ...any) {
			m.logf("sandbox %s: "+format, append([]any{s.Name}, args...)...)
		},
	}
}

func (h guardHost) MarkSwept(takenAt time.Time) {
	if g := h.b.rec.Guard; g != nil && g.Unswept && g.TakenAt.Equal(takenAt) {
		next := *g
		next.Unswept = false
		h.b.rec.Guard = &next
	}
}

func (h guardHost) Save() error                     { return h.m.saveRecord(h.b) }
func (h guardHost) Logf(format string, args ...any) { h.m.logf(format, args...) }

// nestedRepo records one guard detection: on the sandbox record (the
// end-of-session review lists it), as workspace and finding telemetry, and
// on the activity feed (the run UI and the TUI show it).
func (m *Manager) nestedRepo(ctx context.Context, b *liveSandbox, d nestguard.Detection) {
	m.mu.Lock()
	if g := b.rec.Guard; g == nil || len(g.Detections) < maxGuardDetections {
		// Record copies taken under the lock share the guard record and
		// are saved after it is released, so a detection replaces the
		// guard record instead of writing through that shared pointer.
		next := guardRecord{TakenAt: m.now().UTC()}
		if g != nil {
			next = *g
		}
		kept := d
		kept.Dir, kept.Quarantined = truncate(d.Dir, maxDetectionText), truncate(d.Quarantined, maxDetectionText)
		kept.Error = truncate(d.Error, maxDetectionText)
		next.Detections = append(slices.Clip(next.Detections), kept)
		b.rec.Guard = &next
	}
	rec := b.rec
	id := b.identity()
	m.mu.Unlock()
	if err := m.saveRecord(b); err != nil {
		m.logf("sandbox %s: save the nested-repository detection: %v", rec.Name, err)
	}
	ctx = context.WithoutCancel(ctx)
	one := int64(1)
	// The names are the agent's: made safe to print before they reach
	// the finding, the feed and the terminal.
	label := sandboxapi.DisplayText(d.Label())
	d.Dir, d.Quarantined, d.Error = sandboxapi.DisplayText(d.Dir), sandboxapi.DisplayText(d.Quarantined), sandboxapi.DisplayText(d.Error)
	severity, title, description, remediation := "HIGH", "", "", ""
	switch {
	case d.Kind == nestguard.KindGitlink:
		title = "Gitlink added to the mounted project's index"
		description = "The sandbox added a submodule entry (" + d.Dir + ") to the project's index; `git submodule update` on this machine would fetch and check it out."
		remediation = "Review .gitmodules and the entry before running git submodule commands; `defenseclaw sandbox undo` restores the index."
	case d.Error != "":
		severity = "CRITICAL"
		title = "Nested repository created in the mounted project (quarantine failed)"
		description = "A new " + label + " appeared during the session and could not be quarantined: " + d.Error + ". Its configuration can run code when git runs in that folder on this machine."
		remediation = "Do not run git (or a git-aware shell prompt) in " + d.Dir + "; remove " + label + " or run `defenseclaw sandbox undo`."
	default:
		title = "Nested repository created in the mounted project"
		description = "A new " + label + " appeared during the session; DefenseClaw renamed it to " + d.Quarantined + " so git on this machine never reads its configuration."
		remediation = "Inspect " + d.Quarantined + " before renaming it back; `defenseclaw sandbox undo` removes it."
	}
	if d.Kind == nestguard.KindRepository {
		ev := audit.SandboxWorkspaceEvent{
			Sandbox: id, Operation: audit.SandboxWorkspaceQuarantine, Initiator: "defenseclaw", FileCount: &one,
			FlaggedCount: &one, Paths: []string{label}, Severity: severity, Timestamp: d.At,
		}
		if d.Error != "" {
			ev.Result, ev.FailureClass = audit.SandboxWorkspaceFailed, "rename_failed"
		}
		m.tel.RecordSandboxWorkspace(ctx, ev)
	}
	m.tel.RecordSandboxFinding(ctx, audit.SandboxFindingEvent{
		Sandbox: id, Kind: audit.SandboxFindingNestedRepo, Severity: severity, Title: title, Description: truncate(description, 1024),
		Evidence: truncate(label, 1024), Remediation: truncate(remediation, 1024), TargetRef: d.Dir, Confidence: 1, Timestamp: d.At,
	})
	msg := "⚠ quarantined a new git repository at " + label + " → " + d.Quarantined
	switch {
	case d.Kind == nestguard.KindGitlink:
		msg = "⚠ a gitlink (submodule) was added to the index: " + d.Dir
	case d.Error != "":
		msg = "⚠ a new git repository appeared at " + label + " and could not be quarantined: " + d.Error
	}
	m.feed.Publish(sandboxapi.ActivityEvent{
		Time: d.At, Kind: sandboxapi.ActivityFinding, Sandbox: rec.Name, Severity: severity,
		Reason: sandboxapi.ReasonNestedRepo, Message: msg,
	})
}

// maxDetectionAlso bounds the further quarantined names a detection keeps.
const maxDetectionAlso = 8

// nestedRepoMerged records that a repository creation the guard reported
// was quarantined again under another name (the guard merged it into the
// detection): the record's detection gets the name, so the review and undo
// know it, without a second finding or feed line.
func (m *Manager) nestedRepoMerged(b *liveSandbox, d nestguard.Detection) {
	m.mu.Lock()
	g := b.rec.Guard
	found := false
	if g != nil {
		next := *g
		next.Detections = slices.Clone(g.Detections)
		dir, name := truncate(d.Dir, maxDetectionText), truncate(d.Quarantined, maxDetectionText)
		for i := range next.Detections {
			if kept := &next.Detections[i]; kept.Kind == d.Kind && kept.Dir == dir && kept.Quarantined == name {
				also := make([]string, 0, min(len(d.Also), maxDetectionAlso))
				for _, a := range d.Also[:min(len(d.Also), maxDetectionAlso)] {
					also = append(also, truncate(a, maxDetectionText))
				}
				kept.Also, found = also, true
				break
			}
		}
		if found {
			b.rec.Guard = &next
		}
	}
	name := b.rec.Name
	m.mu.Unlock()
	if !found {
		return
	}
	m.logf("sandbox %s: quarantined %s again as %s (the same repository creation)", name, sandboxapi.DisplayText(d.Label()),
		sandboxapi.DisplayText(d.Also[len(d.Also)-1]))
	if err := m.saveRecord(b); err != nil {
		m.logf("sandbox %s: save the nested-repository detection: %v", name, err)
	}
}

// quarantinedPaths are the quarantined .git entries of a record's session.
func quarantinedPaths(g *guardRecord) []string {
	if g == nil {
		return nil
	}
	var out []string
	for _, d := range g.Detections {
		if d.Quarantined != "" {
			out = append(out, d.Quarantined)
		}
		out = append(out, d.Also...)
	}
	return out
}

// nestedView renders a record's detections for the API.
func nestedView(g *guardRecord) []sandboxapi.NestedRepo {
	if g == nil {
		return nil
	}
	out := make([]sandboxapi.NestedRepo, 0, len(g.Detections))
	for _, d := range g.Detections {
		out = append(out, sandboxapi.NestedRepo{
			Kind: string(d.Kind), Path: sandboxapi.DisplayText(d.Label()), Quarantined: sandboxapi.DisplayText(d.Quarantined),
			Also: sandboxapi.DisplayTexts(d.Also), Error: sandboxapi.DisplayText(d.Error), At: d.At,
		})
	}
	return out
}
