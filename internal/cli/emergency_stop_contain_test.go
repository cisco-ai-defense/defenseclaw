// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop/contain"
)

type containTestHost struct {
	mu     sync.Mutex
	procs  []contain.Proc
	ops    []string
	posted []contain.EnforcementReport
	down   bool
}

func (h *containTestHost) list() ([]contain.Proc, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]contain.Proc(nil), h.procs...), nil
}

func (h *containTestHost) Signal(id contain.Identity, op contain.Op) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.procs {
		if p.PID == id.PID && p.StartIdentity == id.StartIdentity {
			h.ops = append(h.ops, op.String())
			return nil
		}
	}
	return contain.ErrGone
}

func (h *containTestHost) Alive(id contain.Identity) bool { return true }
func (h *containTestHost) FreezeIsIdempotent() bool       { return true }

func containTestOwner(t *testing.T) (*uint32, string) {
	t.Helper()
	uid, sid := contain.CurrentOwner()
	if uid == nil && sid == "" {
		t.Skip("the test account cannot be identified")
	}
	return uid, sid
}

func containTestAgent(pid int, uid *uint32, sid string) contain.Proc {
	return contain.Proc{
		PID: pid, PPID: 2, Name: "claude", Exe: "/usr/local/bin/claude", Cmdline: "claude",
		UID: uid, SID: sid, StartIdentity: "1000",
	}
}

func withContainTestSeams(t *testing.T, h *containTestHost, loadedCfg *config.Config) string {
	t.Helper()
	dataDir := t.TempDir()
	prevLister, prevSignaler, prevPost, prevOSS := emergencyStopContainLister, emergencyStopContainSignaler, emergencyStopContainPostFn, emergencyStopOSSDataDirFn
	t.Cleanup(func() {
		emergencyStopContainLister, emergencyStopContainSignaler, emergencyStopContainPostFn, emergencyStopOSSDataDirFn = prevLister, prevSignaler, prevPost, prevOSS
	})
	emergencyStopContainLister = func() contain.Lister { return h.list }
	emergencyStopContainSignaler = func() contain.Signaler { return h }
	emergencyStopContainPostFn = func(_ context.Context, managedHost bool, _ *config.Config, row contain.EnforcementReport) error {
		if managedHost {
			return errors.New("unexpected managed transport")
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.down {
			return errors.New("gateway down")
		}
		h.posted = append(h.posted, row)
		return nil
	}
	emergencyStopOSSDataDirFn = func() (string, *config.Config, error) { return dataDir, loadedCfg, nil }
	return dataDir
}

func containTestSnapshot(mode emergencystop.Mode) *emergencystop.Snapshot {
	return emergencystop.CompileSnapshot(&emergencystop.State{
		Schema: emergencystop.StateSchema, Epoch: 5, Floors: map[string]uint64{},
		ActiveDirectives: []emergencystop.ActiveDirective{{Directive: emergencystop.Directive{
			Schema: emergencystop.DirectiveSchema, ID: "es-cli-test", Issuer: "local-admin", Seq: 1,
			Action: emergencystop.ActionEngage, Mode: mode, Scope: emergencystop.Scope{All: true},
			Surfaces: []string{"*"}, Reason: "test",
		}}},
	})
}

func TestEmergencyStopContainAfterCommitOSSOwnAccountOnly(t *testing.T) {
	uid, sid := containTestOwner(t)
	other := containTestAgent(20, nil, "S-1-5-21-9-9-9-4242")
	if uid != nil {
		otherUID := *uid + 1
		other = containTestAgent(20, &otherUID, "")
	}
	h := &containTestHost{procs: []contain.Proc{containTestAgent(10, uid, sid), other}}
	dataDir := withContainTestSeams(t, h, nil)

	res := &emergencystop.ApplyResult{LayerResults: map[string]string{}}
	if err := emergencyStopContainAfterCommit(context.Background(), false, containTestSnapshot(emergencystop.ModeContain), res); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(h.ops, ","); got != "freeze" {
		t.Fatalf("ops %q; OSS must freeze only the caller's own agent", got)
	}
	if !strings.Contains(res.LayerResults["process"], "frozen=1") {
		t.Fatalf("layer result %q", res.LayerResults["process"])
	}
	if len(h.posted) != 1 || h.posted[0].Outcome != contain.OutcomeFrozen || h.posted[0].Epoch != 5 {
		t.Fatalf("posted %+v", h.posted)
	}
	layout := emergencystop.OSSLayout(dataDir)
	if _, err := os.Stat(layout.ContainedPath); err != nil {
		t.Fatalf("contained.json: %v", err)
	}

	// Release: resume and clear the record.
	h.ops = nil
	res = &emergencystop.ApplyResult{LayerResults: map[string]string{}}
	if err := emergencyStopContainAfterCommit(context.Background(), false, nil, res); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(h.ops, ","); got != "resume" {
		t.Fatalf("release ops %q", got)
	}
	if _, err := os.Stat(layout.ContainedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("contained.json after release: %v", err)
	}
}

func TestEmergencyStopContainAfterCommitQueuesWhileGatewayDown(t *testing.T) {
	uid, sid := containTestOwner(t)
	h := &containTestHost{procs: []contain.Proc{containTestAgent(10, uid, sid)}, down: true}
	dataDir := withContainTestSeams(t, h, nil)
	res := &emergencystop.ApplyResult{LayerResults: map[string]string{}}
	err := emergencyStopContainAfterCommit(context.Background(), false, containTestSnapshot(emergencystop.ModeContain), res)
	if err == nil || !strings.Contains(err.Error(), "queued") {
		t.Fatalf("err %v; the queued report must surface as an Apply warning", err)
	}
	if n := (contain.Queue{Path: emergencystop.OSSLayout(dataDir).EnforcementQueuePath}).Len(); n != 1 {
		t.Fatalf("queued rows %d", n)
	}
}

func TestEmergencyStopContainAfterCommitLayerOff(t *testing.T) {
	uid, sid := containTestOwner(t)
	h := &containTestHost{procs: []contain.Proc{containTestAgent(10, uid, sid)}}
	off := &config.Config{EmergencyStop: config.EmergencyStopConfig{Layers: config.EmergencyStopLayersConfig{Process: config.EmergencyStopLayerOff}}}
	withContainTestSeams(t, h, off)
	res := &emergencystop.ApplyResult{LayerResults: map[string]string{}}
	if err := emergencyStopContainAfterCommit(context.Background(), false, containTestSnapshot(emergencystop.ModeTerminate), res); err != nil {
		t.Fatal(err)
	}
	if len(h.ops) != 0 || res.LayerResults["process"] != "off" {
		t.Fatalf("ops %v result %q", h.ops, res.LayerResults["process"])
	}
}

func TestEmergencyStopContainAfterCommitDenyIsNotApplicable(t *testing.T) {
	uid, sid := containTestOwner(t)
	h := &containTestHost{procs: []contain.Proc{containTestAgent(10, uid, sid)}}
	withContainTestSeams(t, h, nil)
	res := &emergencystop.ApplyResult{LayerResults: map[string]string{}}
	if err := emergencyStopContainAfterCommit(context.Background(), false, containTestSnapshot(emergencystop.ModeDeny), res); err != nil {
		t.Fatal(err)
	}
	if len(h.ops) != 0 || res.LayerResults["process"] != "not_applicable" {
		t.Fatalf("ops %v result %q", h.ops, res.LayerResults["process"])
	}
}

// groupScopedContainSnapshot is a contain directive scoped to one group.
func groupScopedContainSnapshot(scope emergencystop.Scope) *emergencystop.Snapshot {
	return emergencystop.CompileSnapshot(&emergencystop.State{
		Schema: emergencystop.StateSchema, Epoch: 6, Floors: map[string]uint64{},
		ActiveDirectives: []emergencystop.ActiveDirective{{Directive: emergencystop.Directive{
			Schema: emergencystop.DirectiveSchema, ID: "es-cli-group", Issuer: "local-admin", Seq: 1,
			Action: emergencystop.ActionEngage, Mode: emergencystop.ModeContain, Scope: scope,
			Surfaces: []string{"*"}, Reason: "test",
		}}},
	})
}

// A --group or --profile scoped stop on a managed multi-user host freezes
// only the members it names, never every user's agents.
func TestEmergencyStopContainEngineGroupScopeNeverWidens(t *testing.T) {
	memberUID, otherUID := uint32(5001), uint32(5002)
	member := containTestAgent(10, &memberUID, "")
	other := containTestAgent(20, &otherUID, "")
	other.StartIdentity = "2000"
	prevLister, prevSignaler, prevFacts := emergencyStopContainLister, emergencyStopContainSignaler, emergencyStopContainFacts
	t.Cleanup(func() {
		emergencyStopContainLister, emergencyStopContainSignaler, emergencyStopContainFacts = prevLister, prevSignaler, prevFacts
	})
	run := func(facts func(contain.Identity, string) contain.SubjectFacts, scope emergencystop.Scope) (*containTestHost, contain.Report) {
		t.Helper()
		h := &containTestHost{procs: []contain.Proc{member, other}}
		emergencyStopContainLister = func() contain.Lister { return h.list }
		emergencyStopContainSignaler = func() contain.Signaler { return h }
		emergencyStopContainFacts = func() func(contain.Identity, string) contain.SubjectFacts { return facts }
		layout := emergencystop.OSSLayout(t.TempDir())
		engine := newEmergencyStopContainEngine(layout, true, nil)
		rep, err := engine.Sweep(context.Background(), groupScopedContainSnapshot(scope))
		if err != nil {
			t.Fatal(err)
		}
		return h, rep
	}
	facts := func(id contain.Identity, _ string) contain.SubjectFacts {
		if id.UID != nil && *id.UID == memberUID {
			return contain.SubjectFacts{Groups: []string{"contractors"}, GroupsResolved: true}
		}
		return contain.SubjectFacts{Groups: []string{"staff"}, GroupsResolved: true}
	}

	h, _ := run(facts, emergencystop.Scope{Groups: []string{"contractors"}})
	if got := strings.Join(h.ops, ","); got != "freeze" {
		t.Fatalf("group-scoped ops %q; want only the member's agent frozen", got)
	}

	// No groups resolver (Windows): the group scope is not applicable.
	h, rep := run(nil, emergencystop.Scope{Groups: []string{"contractors"}})
	if len(h.ops) != 0 || emergencyStopContainLayerResult(rep) != "not_applicable" {
		t.Fatalf("unresolvable group stop ops %v result %q", h.ops, emergencyStopContainLayerResult(rep))
	}

	// A profile is never resolved by the process layer: not applicable.
	h, rep = run(facts, emergencystop.Scope{Profiles: []string{"restricted"}})
	if len(h.ops) != 0 || emergencyStopContainLayerResult(rep) != "not_applicable" {
		t.Fatalf("profile-scoped stop ops %v result %q", h.ops, emergencyStopContainLayerResult(rep))
	}
}

func TestEmergencyStopEnforcementRejectedStatuses(t *testing.T) {
	if !emergencyStopEnforcementRejected("gateway answered HTTP 400") || emergencyStopEnforcementRejected("gateway answered HTTP 503") {
		t.Fatal("only refusals of the row itself are permanent")
	}
	if !emergencyStopEnforcementStatusRejected(422) || emergencyStopEnforcementStatusRejected(401) {
		t.Fatal("status mapping")
	}
}

func TestEmergencyStopContainAfterCommitRefreshesStaleSnapshotAfterRelease(t *testing.T) {
	uid, sid := containTestOwner(t)
	h := &containTestHost{procs: []contain.Proc{containTestAgent(10, uid, sid)}}
	dataDir := withContainTestSeams(t, h, nil)

	// Commit a newer release (epoch 6, no active directives) to the on-disk
	// store before an earlier engage's AfterStateCommitted process sweep runs.
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{
		Layout: emergencystop.OSSLayout(dataDir),
	})
	if _, err := store.WriteState(&emergencystop.State{
		Schema:           emergencystop.StateSchema,
		Epoch:            6,
		Floors:           map[string]uint64{emergencystop.LocalAdminIssuer: 2},
		ActiveDirectives: nil,
	}); err != nil {
		t.Fatalf("WriteState: %v", err)
	}

	staleEngageSnap := containTestSnapshot(emergencystop.ModeContain) // epoch 5
	res := &emergencystop.ApplyResult{LayerResults: map[string]string{}}
	if err := emergencyStopContainAfterCommit(context.Background(), false, staleEngageSnap, res); err != nil {
		t.Fatalf("emergencyStopContainAfterCommit: %v", err)
	}
	if len(h.ops) != 0 {
		t.Fatalf("stale engage snapshot signaled processes after release: ops=%v", h.ops)
	}
	if got := res.LayerResults[emergencystop.LayerProcess]; got != "not_applicable" {
		t.Fatalf("layer result = %q, want not_applicable", got)
	}
}
