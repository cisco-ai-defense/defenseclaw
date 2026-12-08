// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package controller_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/substrate/ateapi"
	"github.com/defenseclaw/defenseclaw/internal/substrate/ateapi/ateapifake"
	"github.com/defenseclaw/defenseclaw/internal/substrate/controller"
	"github.com/defenseclaw/defenseclaw/internal/substrate/registry"
	"github.com/defenseclaw/defenseclaw/internal/substrate/setup"
	pb "github.com/defenseclaw/defenseclaw/third_party/substrate/api/ateapi/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"
)

// --- consolidated from gap0141_crashed_test.go ---

// crashThenRevert runs alice's actor to CRASHED, then reverts it and leaves
// it in after, both inside one 2 s poll, and returns the lifecycle events
// the leader got.
func crashThenRevert(t *testing.T, after ateapi.ActorState) []string {
	t.Helper()
	r, life := lifeRig(t)
	a := r.actor("eng-web", "alice-g141", ateapi.ActorStateRunning, "sub-alice")
	ref := ateapi.RefOf(a.GetMetadata())
	r.pass()
	for _, st := range []ateapi.ActorState{ateapi.ActorStateSuspended, ateapi.ActorStateRunning, ateapi.ActorStateCrashed} {
		r.clk.Add(time.Second)
		if err := r.api.SetState(ref, st); err != nil {
			t.Fatal(err)
		}
		r.pass()
	}
	r.clk.Add(time.Second)
	if err := r.api.Revert(ref); err != nil {
		t.Fatal(err)
	}
	if after != ateapi.ActorStateSuspended {
		if err := r.api.SetState(ref, after); err != nil {
			t.Fatal(err)
		}
	}
	r.pass()
	return life.names()
}

// Only a revert brings a crashed actor back. A revert and a resume inside
// one poll are seen as CRASHED -> RUNNING; the leader still gets reverted
// (the mutation barrier) after crashed (substrate-1 GAP-0141, lane R4's
// TestR4GAP0141CrashedRevertResumeInOnePoll).
func TestGAP0141CrashedRevertResumeInOnePollIsSent(t *testing.T) {
	got := crashThenRevert(t, ateapi.ActorStateRunning)
	tail := got[slices.Index(got, "crashed")+1:]
	if !slices.Equal(tail, []string{"reverted"}) {
		t.Fatalf("lifecycle = %v, want reverted once after crashed", got)
	}
}

// The CRASHED -> SUSPENDED outcome of a revert keeps its two events:
// suspended (the retention clock) and reverted (the barrier).
func TestGAP0141CrashedRevertToSuspendedIsSent(t *testing.T) {
	got := crashThenRevert(t, ateapi.ActorStateSuspended)
	tail := got[slices.Index(got, "crashed")+1:]
	if !slices.Equal(tail, []string{"suspended", "reverted"}) {
		t.Fatalf("lifecycle = %v, want suspended then reverted after crashed", got)
	}
}

// --- consolidated from gap0182_test.go ---

// deployController is a second controller on the same control plane and
// registry: the controller Deployment next to the gateway's create path.
func deployController(t *testing.T, r *rig) *controller.Controller {
	t.Helper()
	o := controller.Options{
		Client: r.api, Attestor: r.att, Activity: r.act, CPU: r.act, Registry: r.reg, Sink: r.sink,
		Resolver:           &controller.ConfigResolver{Config: r.cfg},
		RequireAttestation: true, KitVersion: "1.0.10", Now: r.clk.Now,
		Settings: controller.SettingsFromConfig(r.cfg), Secrets: controller.SecretsFromConfig(r.cfg),
		LauncherAtespaces: controller.LauncherSet(r.cfg),
	}
	ctl, err := controller.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return ctl
}

// beforeFirst runs fn once, just before the first call of method reaches the
// fake: the other writer wins the race by a few milliseconds.
func beforeFirst(r *rig, method string, fn func()) {
	done := false
	r.api.Err = func(m, _ string) error {
		if m == method && !done {
			done = true
			fn()
		}
		return nil
	}
}

func TestGAP0182CreatePathLosesThePolicyCreateRace(t *testing.T) {
	r := newRig(t, nil)
	a := r.actor("eng-web", "alice-0182a", ateapi.ActorStateSuspended, "sub-alice")
	ref := ateapi.RefOf(a.GetMetadata())
	deploy := deployController(t, r)
	beforeFirst(r, "CreateActorEgressPolicy", func() {
		if err := deploy.Reconcile(context.Background()); err != nil {
			t.Errorf("deploy pass: %v", err)
		}
	})
	if err := r.ctl.EnsurePolicy(context.Background(), ref); err != nil {
		t.Fatalf("a registered launcher actor was refused after another DefenseClaw writer created its policy first: %v", err)
	}
	if p := r.api.Policy(ref); p == nil || p.GetMetadata().GetVersion() != 1 {
		t.Fatalf("policy %v: want the one policy the deployment wrote, confirmed", p)
	}
}

func TestGAP0182CreatePathLosesThePolicyUpdateRace(t *testing.T) {
	r := newRig(t, nil)
	a := r.actor("eng-web", "alice-0182b", ateapi.ActorStateSuspended, "sub-alice")
	ref := ateapi.RefOf(a.GetMetadata())
	// A policy is there already (made before DefenseClaw knew the actor):
	// both writers replace it.
	if err := r.api.ForeignSetPolicy(ref, []*ateapi.EgressRule{{Https: &ateapi.HttpsRule{Hostnames: []string{"old.example.test"}}}}); err != nil {
		t.Fatal(err)
	}
	deploy := deployController(t, r)
	beforeFirst(r, "UpdateActorEgressPolicy", func() {
		if err := deploy.Reconcile(context.Background()); err != nil {
			t.Errorf("deploy pass: %v", err)
		}
	})
	if err := r.ctl.EnsurePolicy(context.Background(), ref); err != nil {
		t.Fatalf("a registered launcher actor was refused after another DefenseClaw writer updated its policy first: %v", err)
	}
	if hasHost(r.api.Policy(ref), "old.example.test") {
		t.Fatal("the old policy is still in force")
	}
}

// GAP-0182: every refusal names its code, its reason and the actor UID.
func TestGAP0182RefusalNamesReasonAndUID(t *testing.T) {
	r := newRig(t, nil)
	// Made outside DefenseClaw in a launcher atespace, past the 15 s grace.
	a := r.actor("eng-web", "intruder-0182", ateapi.ActorStateSuspended, "")
	r.clk.Add(20 * time.Second)
	err := r.ctl.EnsurePolicy(context.Background(), ateapi.RefOf(a.GetMetadata()))
	var re *controller.RefusedError
	if !errors.Is(err, controller.ErrRefused) || !errors.As(err, &re) {
		t.Fatalf("err %v: want a *RefusedError matching ErrRefused", err)
	}
	if re.UID != a.GetMetadata().GetUid() || re.Code != controller.EventForeignActor || !strings.Contains(re.Reason, "did not create") {
		t.Fatalf("refusal %+v", re)
	}
	if !strings.Contains(err.Error(), re.UID) || !strings.Contains(err.Error(), "did not create") {
		t.Fatalf("message %q lacks the reason or the UID", err)
	}
}

// slowRegistry misses the first reads of a registration the create path
// wrote (the leader shows it a moment later).
type slowRegistry struct {
	*controller.MemoryRegistry
	misses int
}

func (s *slowRegistry) Get(ctx context.Context, atespace, uid string) (controller.Registration, bool, error) {
	if s.misses > 0 {
		s.misses--
		return controller.Registration{}, false, nil
	}
	return s.MemoryRegistry.Get(ctx, atespace, uid)
}

// GAP-0182 / GAP-0145: a registration that is not readable yet is waited for
// (the create path wrote it just before); one that never shows is refused
// by name, never as "not managed by DefenseClaw".
func TestGAP0182EnsurePolicyWaitsForAPendingRegistration(t *testing.T) {
	slow := &slowRegistry{MemoryRegistry: controller.NewMemoryRegistry(), misses: 2}
	r := newRig(t, func(_ *config.Config, o *controller.Options) { o.Registry = slow })
	r.reg = slow.MemoryRegistry
	a := r.actor("eng-web", "alice-0182c", ateapi.ActorStateSuspended, "sub-alice")
	ref := ateapi.RefOf(a.GetMetadata())
	if err := r.ctl.EnsurePolicy(context.Background(), ref); err != nil {
		t.Fatalf("a registration readable a moment later was refused: %v", err)
	}
	if r.api.Policy(ref) == nil {
		t.Fatal("no policy written")
	}
	never := &slowRegistry{MemoryRegistry: controller.NewMemoryRegistry(), misses: 1 << 20}
	r2 := newRig(t, func(_ *config.Config, o *controller.Options) { o.Registry = never })
	b := r2.actor("eng-web", "alice-0182d", ateapi.ActorStateSuspended, "")
	err := r2.ctl.EnsurePolicy(context.Background(), ateapi.RefOf(b.GetMetadata()))
	var re *controller.RefusedError
	if !errors.As(err, &re) || re.Code != controller.RefusalRegistrationPending || re.UID != b.GetMetadata().GetUid() {
		t.Fatalf("err %v: want registration_pending with the UID", err)
	}
}

// --- consolidated from gap0347_test.go ---

// substrate-1 GAP-0347: an actor made outside DefenseClaw gets an attributed
// registration that names what its attested template's signed statement
// names (connector, agent version, hook contract, kit version, digest), so
// the gateway resolves its hook profile; an unattested template names none.
func TestGAP0347AttributedRegistrationNamesTheAttestedKit(t *testing.T) {
	for _, tc := range []struct {
		name string
		att  controller.Attestation
		want controller.Registration
	}{
		{"attested", controller.Attestation{Attested: true, Digest: digA, Connector: "claudecode", KitVersion: "1.0.10",
			AgentVersion: "2.1.317", HookContract: "claudecode-hooks-v2"},
			controller.Registration{Connector: "claudecode", AgentVersion: "2.1.317", HookContract: "claudecode-hooks-v2",
				KitVersion: "1.0.10", TemplateDigest: digA}},
		{"unattested", controller.Attestation{Connector: "claudecode", AgentVersion: "2.1.317"}, controller.Registration{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, func(_ *config.Config, o *controller.Options) { o.RequireAttestation = false })
			r.att.Default = tc.att
			a := r.actor("ci-runs", "job-1", ateapi.ActorStateRunning, "")
			r.pass()
			reg, ok, err := r.reg.Get(context.Background(), "ci-runs", a.GetMetadata().GetUid())
			if err != nil || !ok {
				t.Fatalf("registration: ok=%v err=%v", ok, err)
			}
			if reg.Source != controller.SourceAtespace || reg.Connector != tc.want.Connector || reg.AgentVersion != tc.want.AgentVersion ||
				reg.HookContract != tc.want.HookContract || reg.KitVersion != tc.want.KitVersion || reg.TemplateDigest != tc.want.TemplateDigest {
				t.Fatalf("registration %+v, want the kit of %+v", reg, tc.want)
			}
		})
	}
}

// The leader record of an attributed actor keeps them (the gateway reads it).
func TestGAP0347LeaderRecordKeepsTheAttestedKit(t *testing.T) {
	st := &leaderStore{m: map[string]registry.Registration{}}
	l := &controller.LeaderRegistry{Store: st}
	const uid = "1b4e28ba-2fa1-41d2-883f-0016d3cca427"
	in := controller.Registration{Atespace: "ci-runs", Name: "job-1", UID: uid, Source: controller.SourceAtespace,
		Connector: "claudecode", AgentVersion: "2.1.317", HookContract: "claudecode-hooks-v2", KitVersion: "1.0.10", TemplateDigest: digA}
	if err := l.Put(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	got := st.m["ci-runs/"+uid]
	if !got.Attributed || got.Connector != "claudecode" || got.HarnessVersion != "2.1.317" ||
		got.HookContract != "claudecode-hooks-v2" || got.KitVersion != "1.0.10" || got.TemplateDigest != digA {
		t.Fatalf("leader record %+v", got)
	}
	back, ok, err := l.Get(context.Background(), "ci-runs", uid)
	if err != nil || !ok || back.Connector != "claudecode" || back.AgentVersion != "2.1.317" {
		t.Fatalf("read back %+v ok=%v err=%v", back, ok, err)
	}
}

// --- consolidated from gap0351_test.go ---

var gap0351Kit = controller.Attestation{Attested: true, Digest: digA, Connector: "claudecode", KitVersion: "1.0.10",
	AgentVersion: "2.1.317", HookContract: "claudecode-hooks-v2"}

func gap0351Reg(t *testing.T, r *rig, a *ateapi.Actor) controller.Registration {
	t.Helper()
	reg, ok, err := r.reg.Get(context.Background(), a.GetMetadata().GetAtespace(), a.GetMetadata().GetUid())
	if err != nil || !ok {
		t.Fatalf("registration: ok=%v err=%v", ok, err)
	}
	return reg
}

// substrate-1 GAP-0351: an attributed actor whose template read or
// attestation failed transiently at its first attribution gets its attested
// kit on a later pass, instead of no connector for its life. Until then it
// names none (its steps are reported unrecorded: fail closed).
func TestGAP0351AttestedKitIsRecordedOnALaterPass(t *testing.T) {
	for _, tc := range []struct {
		name  string
		blip  func(r *rig)
		clear func(r *rig)
	}{
		{"retryable attestation (registry outage)",
			func(r *rig) {
				r.att.Default = controller.Attestation{Reason: "attestation check failed: registry unreachable", Retryable: true}
			},
			func(r *rig) { r.att.Default = gap0351Kit }},
		{"template read error (ATE API blip)",
			func(r *rig) {
				r.att.Default = gap0351Kit
				r.api.Err = func(method, _ string) error {
					if method == "GetActorTemplate" {
						return status.Error(codes.Unavailable, "ate api blip")
					}
					return nil
				}
			},
			func(r *rig) { r.api.Err = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, func(_ *config.Config, o *controller.Options) { o.RequireAttestation = false })
			tc.blip(r)
			a := r.actor("ci-runs", "job-1", ateapi.ActorStateRunning, "")
			r.pass()
			if reg := gap0351Reg(t, r, a); reg.Source != controller.SourceAtespace || reg.Connector != "" {
				t.Fatalf("first pass during the outage: %+v, want an attributed registration with no connector", reg)
			}
			tc.clear(r)
			r.clk.Add(time.Minute) // past the registration and template cache TTLs
			r.pass()
			reg := gap0351Reg(t, r, a)
			if reg.Connector != "claudecode" || reg.AgentVersion != "2.1.317" || reg.HookContract != "claudecode-hooks-v2" ||
				reg.KitVersion != "1.0.10" || reg.TemplateDigest != digA {
				t.Fatalf("after the outage: %+v, want the attested kit recorded", reg)
			}
		})
	}
}

// A template edited after the actor was created is not the one the actor
// booted: its attestation fills no kit (GAP-0053), and an unattested
// template never does.
func TestGAP0351NoKitFromAnEditedOrUnattestedTemplate(t *testing.T) {
	t.Run("edited after the actor was created", func(t *testing.T) {
		r := newRig(t, func(_ *config.Config, o *controller.Options) { o.RequireAttestation = false })
		r.att.Default = controller.Attestation{Reason: "attestation check failed: registry unreachable", Retryable: true}
		a := r.actor("ci-runs", "job-1", ateapi.ActorStateRunning, "")
		r.pass()
		r.clk.Add(time.Second)
		r.api.PutTemplate(&ateapi.ActorTemplate{Metadata: &ateapi.ResourceMetadata{Atespace: "ci-runs", Name: "claude"}})
		r.att.Default = gap0351Kit
		r.clk.Add(time.Minute)
		r.pass()
		if reg := gap0351Reg(t, r, a); reg.Connector != "" || reg.TemplateDigest != "" {
			t.Fatalf("kit from a template edited after the actor was created: %+v", reg)
		}
	})
	t.Run("unattested", func(t *testing.T) {
		r := newRig(t, func(_ *config.Config, o *controller.Options) { o.RequireAttestation = false })
		r.att.Default = controller.Attestation{Connector: "claudecode", AgentVersion: "2.1.317"}
		a := r.actor("ci-runs", "job-1", ateapi.ActorStateRunning, "")
		r.pass()
		r.clk.Add(time.Minute)
		r.pass()
		if reg := gap0351Reg(t, r, a); reg.Connector != "" {
			t.Fatalf("kit from an unattested template: %+v", reg)
		}
	})
}

// The leader record takes the kit once, only into an attributed record that
// names none; a launcher's record and a recorded kit never change.
func TestGAP0351LeaderRecordTakesTheKitOnce(t *testing.T) {
	dir := t.TempDir()
	fs, err := registry.OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	l := &controller.LeaderRegistry{Store: fs}
	ctx := context.Background()
	const uid = "1b4e28ba-2fa1-41d2-883f-0016d3cca427"
	bare := controller.Registration{Atespace: "ci-runs", Name: "job-1", UID: uid, Source: controller.SourceAtespace}
	if err := l.Put(ctx, bare); err != nil {
		t.Fatal(err)
	}
	kit := bare
	kit.Connector, kit.AgentVersion, kit.HookContract, kit.KitVersion, kit.TemplateDigest =
		"claudecode", "2.1.317", "claudecode-hooks-v2", "1.0.10", digA
	if err := l.Put(ctx, kit); err != nil {
		t.Fatalf("kit fill: %v", err)
	}
	got, ok, err := fs.Get(ctx, "ci-runs", uid)
	if err != nil || !ok || !got.Attributed || got.Connector != "claudecode" || got.HarnessVersion != "2.1.317" ||
		got.HookContract != "claudecode-hooks-v2" || got.KitVersion != "1.0.10" || got.TemplateDigest != digA {
		t.Fatalf("leader record after the fill: %+v ok=%v err=%v", got, ok, err)
	}
	other := kit
	other.Connector, other.TemplateDigest = "codex", digB
	if err := l.Put(ctx, other); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := fs.Get(ctx, "ci-runs", uid); got.Connector != "claudecode" || got.TemplateDigest != digA {
		t.Fatalf("a recorded kit changed: %+v", got)
	}
	// The store itself refuses a second connector change.
	got.Connector = "codex"
	if err := fs.Put(ctx, got); err == nil {
		t.Fatal("the file store let a recorded connector change")
	}
	// An attributed fork record (it inherits from its parent) never takes a
	// kit this way.
	const fuid = "2c5f39cb-3fb2-42e3-994d-1127e4ddb538"
	fork := registry.Registration{Atespace: "ci-runs", Name: "job-2", UID: fuid, Attributed: true, ParentUID: uid}
	if err := fs.Put(ctx, fork); err != nil {
		t.Fatal(err)
	}
	fork.Connector = "claudecode"
	if err := fs.Put(ctx, fork); err == nil {
		t.Fatal("the file store let a fork record take a connector")
	}
}

// --- consolidated from gap0398_conflict_mark_test.go ---

// GAP-0398: policy_conflict lived only in the controller's memory and log.
// The controller now marks it on the actor's registration on the leader,
// which the gateway's list, status, policy explain and doctor read, and
// clears the mark when an admin resets the conflict or the policy is
// DefenseClaw's again. A write back keeps what the gateway wrote since.
func TestPolicyConflictIsMarkedOnTheRegistration(t *testing.T) {
	store := &leaderStore{m: map[string]registry.Registration{}}
	resets := &memResets{cms: map[string]*setup.ConfigMap{}}
	r := newRig(t, func(_ *config.Config, o *controller.Options) {
		o.Registry = &controller.LeaderRegistry{Store: store}
		o.Resets, o.Namespace = resets, "defenseclaw-system"
	})
	a := r.actor("eng-web", "alice-1", ateapi.ActorStateRunning, "")
	uid := a.GetMetadata().GetUid()
	key := "eng-web/" + uid
	if err := store.Put(context.Background(), registry.Registration{Atespace: "eng-web", Name: "alice-1", UID: uid,
		Person: registry.Person{Kind: "person", Issuer: "https://idp.example", Subject: "sub-alice"}, Profile: "eng",
		Connector: "claudecode", Template: "eng-web/claude", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	// markOf reads the stored record as the gateway gets it (JSON).
	markOf := func() map[string]any {
		t.Helper()
		store.mu.Lock()
		raw, _ := json.Marshal(store.m[key])
		store.mu.Unlock()
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		pc, _ := m["policy_conflict"].(map[string]any)
		return pc
	}
	ref := ateapi.RefOf(a.GetMetadata())
	r.pass()
	full := r.api.Policy(ref)
	if full == nil {
		t.Fatal("no policy")
	}
	if pc := markOf(); pc != nil {
		t.Fatalf("marked before any conflict: %v", pc)
	}
	wide := []*ateapi.EgressRule{{Https: &ateapi.HttpsRule{Hostnames: []string{"*"}}}}
	conflict := func() {
		t.Helper()
		before := len(r.sink.Events(controller.EventPolicyConflict))
		for range 3 {
			r.clk.Add(time.Minute)
			_ = r.api.ForeignSetPolicy(ref, wide)
			r.pass()
		}
		if len(r.sink.Events(controller.EventPolicyConflict)) != before+1 {
			t.Fatal("no conflict")
		}
	}
	conflict()
	pc := markOf()
	if pc == nil || pc["reverts"] != float64(3) || pc["since"] == "" {
		t.Fatalf("conflict mark = %v, want 3 reverts and a time", pc)
	}

	// A conflict that ends because another writer put DefenseClaw's policy
	// back clears the mark.
	r.clk.Add(time.Minute)
	_ = r.api.ForeignSetPolicy(ref, full.GetRules())
	r.pass()
	if len(r.sink.Events(controller.EventConflictCleared)) != 1 {
		t.Fatal("the conflict did not end")
	}
	if pc := markOf(); pc != nil {
		t.Fatalf("the conflict ended but the mark stayed: %v", pc)
	}

	// A second conflict, cleared by an admin reset. The gateway writes an
	// approval meanwhile; the clear must keep it.
	conflict()
	if markOf() == nil {
		t.Fatal("second conflict not marked")
	}
	store.mu.Lock()
	rec := store.m[key]
	rec.Approved = []string{"registry.example.test"}
	store.m[key] = rec
	store.mu.Unlock()
	if err := controller.RequestReset(context.Background(), resets, "defenseclaw-system",
		controller.ResetRequest{Atespace: "eng-web", Actor: "alice-1", By: "admin@example.com", Reason: "GitOps fixed"}); err != nil {
		t.Fatal(err)
	}
	r.pass()
	if pc := markOf(); pc != nil {
		t.Fatalf("an admin reset left the mark: %v", pc)
	}
	store.mu.Lock()
	approved := store.m[key].Approved
	store.mu.Unlock()
	if !slices.Contains(approved, "registry.example.test") {
		t.Fatalf("clearing the mark dropped the gateway's approval: %v", approved)
	}
}

// --- consolidated from gap0411_test.go ---

// GAP-0411: a batch larger than the pool drains even when every task is
// shorter than a controller pass, so the controller never sees a task run
// before it ends (E5: --batch 100 over 20 workers, finished actors kept
// their workers for an hour and tasks 21+ never started).
func TestGAP0411BatchLargerThanPoolDrainsWithShortTasks(t *testing.T) {
	r := newRig(t, nil)
	const tasks, workers = 6, 2
	type task struct {
		a     *ateapi.Actor
		state string // queued, running, done
	}
	var all []*task
	for i := 0; i < tasks; i++ {
		name := fmt.Sprintf("b-%d", i+1)
		a := r.actor("eng-web", name, ateapi.ActorStateSuspended, "")
		if err := r.reg.Put(context.Background(), controller.Registration{Atespace: "eng-web", Name: name, UID: a.GetMetadata().GetUid(),
			Person: "sub-e", Profile: "eng", Task: true, BatchID: "b-big", Source: controller.SourceLauncher}); err != nil {
			t.Fatal(err)
		}
		all = append(all, &task{a: a, state: "queued"})
	}
	state := func(a *ateapi.Actor) ateapi.ActorState {
		got, _ := r.api.GetActor(context.Background(), ateapi.RefOf(a.GetMetadata()))
		return got.GetStatus().GetState()
	}
	r.pass() // every actor seen SUSPENDED, as the launcher creates them
	for step := 0; step < 200; step++ {
		running, left := 0, 0
		for _, tk := range all {
			if tk.state == "running" && state(tk.a) == ateapi.ActorStateSuspended {
				tk.state = "done" // the controller freed its worker
			}
			switch tk.state {
			case "running":
				running++
			case "queued":
				left++
			}
		}
		if left == 0 && running == 0 {
			return
		}
		// The launcher resumes the next tasks while the pool has room; each
		// task runs 2 s, reports its end, and is over before the next pass.
		for _, tk := range all {
			if tk.state != "queued" || running >= workers {
				continue
			}
			if _, _, err := r.api.ResumeActor(context.Background(), ateapi.RefOf(tk.a.GetMetadata())); err != nil {
				t.Fatal(err)
			}
			tk.state = "running"
			running++
			uid := tk.a.GetMetadata().GetUid()
			end := r.clk.Now().Add(2 * time.Second)
			r.act.Touch(uid, end) // the end report is relay traffic
			r.act.EndTask(uid, end)
		}
		r.clk.Add(5 * time.Second)
		r.pass()
	}
	done := 0
	for _, tk := range all {
		if tk.state == "done" {
			done++
		}
	}
	t.Fatalf("the batch did not drain: %d of %d tasks freed their worker after %s; finished actors keep their workers",
		done, tasks, 200*5*time.Second)
}

// GAP-0411: a controller that starts (or restarts) after a task ended frees
// that worker too; it first sees the finished actor already running.
func TestGAP0411TaskEndedBeforeControllerStartFreesWorker(t *testing.T) {
	r := newRig(t, nil)
	a := r.actor("eng-web", "ended-early", ateapi.ActorStateRunning, "")
	uid := a.GetMetadata().GetUid()
	if err := r.reg.Put(context.Background(), controller.Registration{Atespace: "eng-web", Name: "ended-early", UID: uid,
		Person: "sub-e", Profile: "eng", Task: true, Source: controller.SourceLauncher}); err != nil {
		t.Fatal(err)
	}
	r.act.Touch(uid, r.clk.Now())
	r.act.EndTask(uid, r.clk.Now())
	r.clk.Add(10 * time.Second)
	r.pass() // the controller's first look: RUNNING
	r.clk.Add(controller.DefaultTaskEndGrace)
	r.pass()
	got, _ := r.api.GetActor(context.Background(), ateapi.RefOf(a.GetMetadata()))
	if got.GetStatus().GetState() != ateapi.ActorStateSuspended {
		t.Fatalf("state %s: a task that ended before the controller first saw its actor keeps its worker", got.GetStatus().GetState())
	}
	if ev := r.sink.Events(controller.EventTaskEndSuspend); len(ev) != 1 {
		t.Fatalf("task-end events %+v", ev)
	}
}

// --- consolidated from gap0428_foreign_template_test.go ---

// GAP-0428: an actor made with kubectl ate from an unattested template in a
// launcher atespace is foreign and gets no network; shadow AI must also name
// the unattested template (template_unverified with its digest and the
// unattested-template signal), once, not only foreign_actor.
func TestGAP0428ForeignActorNamesUnattestedTemplate(t *testing.T) {
	r := newRig(t, nil)
	r.att.Set("eng-web/claude", controller.Attestation{Reason: "no attestation for the digest", Digest: "sha256:48365ae2"})
	a := r.actor("eng-web", "sub-j18-raw1", ateapi.ActorStateSuspended, "")
	r.pass()
	r.clk.Add(16 * time.Second)
	r.pass()
	r.pass()
	if r.api.Policy(ateapi.RefOf(a.GetMetadata())) != nil {
		t.Fatal("a foreign actor got a policy")
	}
	if ev := r.sink.Events(controller.EventForeignActor); len(ev) != 1 {
		t.Fatalf("foreign_actor records = %+v", ev)
	}
	tu := r.sink.Events(controller.EventTemplateUnverified)
	if len(tu) != 1 {
		t.Fatalf("template_unverified records = %+v, want one", tu)
	}
	ev := tu[0]
	if ev.Signal == nil || ev.Signal.SignalID != controller.SignalUnattestedTemplate || ev.Signal.Version != "sha256:48365ae2" ||
		ev.Detail["template"] != "eng-web/claude" || !strings.Contains(ev.Message, "not attested") {
		t.Fatalf("template_unverified = %+v", ev)
	}

	// An attested template behind a foreign actor is only foreign.
	r2 := newRig(t, nil)
	r2.actor("eng-web", "intruder", ateapi.ActorStateSuspended, "")
	r2.pass()
	r2.clk.Add(16 * time.Second)
	r2.pass()
	if n := len(r2.sink.Events(controller.EventTemplateUnverified)); n != 0 {
		t.Fatalf("an attested template was reported unverified (%d)", n)
	}
}

// GAP-0495: the record was one-shot. A template read error on the pass that
// first called the actor foreign meant it was never sent. It is sent on the
// first pass whose read succeeds, and only once.
func TestGAP0495ForeignTemplateRecordRetriesAfterAReadError(t *testing.T) {
	r := newRig(t, nil)
	r.att.Set("eng-web/claude", controller.Attestation{Reason: "no attestation for the digest", Digest: "sha256:48365ae2"})
	r.actor("eng-web", "sub-j18-raw2", ateapi.ActorStateSuspended, "")
	r.pass()
	r.clk.Add(16 * time.Second)
	fail := true
	r.api.Err = func(method, key string) error {
		if fail && method == "GetActorTemplate" {
			return status.Error(codes.Unavailable, "api server restarting")
		}
		return nil
	}
	_ = r.ctl.Reconcile(context.Background())
	if n := len(r.sink.Events(controller.EventTemplateUnverified)); n != 0 {
		t.Fatalf("a record was sent without a template read: %d", n)
	}
	fail = false
	r.clk.Add(time.Minute)
	r.pass()
	r.pass()
	if tu := r.sink.Events(controller.EventTemplateUnverified); len(tu) != 1 || tu[0].Detail["foreign_actor"] != true {
		t.Fatalf("template_unverified after the read recovered = %+v, want one", tu)
	}
}

// GAP-0531: a foreign actor whose template is gone (NotFound) is not read
// again every pass.
func TestGAP0531ForeignActorMissingTemplateIsNotReReadEveryPass(t *testing.T) {
	r := newRig(t, nil)
	r.actor("eng-web", "orphan", ateapi.ActorStateSuspended, "")
	r.api.Err = func(method, key string) error {
		if method == "GetActorTemplate" {
			return status.Error(codes.NotFound, "actor template eng-web/claude not found")
		}
		return nil
	}
	r.pass()
	r.clk.Add(16 * time.Second)
	_ = r.ctl.Reconcile(context.Background())
	first := r.api.Calls("GetActorTemplate")
	for range 5 {
		r.clk.Add(time.Minute)
		_ = r.ctl.Reconcile(context.Background())
	}
	if n := r.api.Calls("GetActorTemplate"); n != first {
		t.Fatalf("template reads went from %d to %d over 5 passes, want no more", first, n)
	}
}

// --- consolidated from gap0430_lifecycle_test.go ---

// GAP-0430: a launcher actor that is suspended and resumed between passes
// (kubectl ate suspend / resume) leaves one inventory record per
// transition with the same actor UID, and the resume gets its re-check
// record although the pass never saw RESUMING.
func TestGAP0430SuspendResumeLeaveInventoryAndRecheck(t *testing.T) {
	r := newRig(t, nil)
	a := r.actor("eng-web", "alice-1", ateapi.ActorStateRunning, "sub-alice")
	ref := ateapi.RefOf(a.GetMetadata())
	uid := a.GetMetadata().GetUid()
	r.pass()
	if err := r.api.SetState(ref, ateapi.ActorStateSuspended); err != nil {
		t.Fatal(err)
	}
	r.pass()
	if err := r.api.SetState(ref, ateapi.ActorStateRunning); err != nil {
		t.Fatal(err)
	}
	r.pass()
	r.pass() // nothing changed: no record

	var msgs []string
	for _, ev := range r.sink.Events(controller.EventInventory) {
		if ev.ActorUID != uid {
			t.Fatalf("inventory record for another actor: %+v", ev)
		}
		msgs = append(msgs, ev.Message)
	}
	want := []string{"actor seen", "actor suspended", "actor resumed"}
	if len(msgs) != len(want) {
		t.Fatalf("inventory = %q, want %q", msgs, want)
	}
	for i := range want {
		if msgs[i] != want[i] {
			t.Fatalf("inventory = %q, want %q", msgs, want)
		}
	}
	rc := r.sink.Events(controller.EventResumeRecheck)
	if len(rc) != 1 || rc[0].ActorUID != uid {
		t.Fatalf("resume re-check records = %+v, want one for the actor", rc)
	}
	// A second suspend and resume is a new generation: one more of each.
	_ = r.api.SetState(ref, ateapi.ActorStateSuspended)
	r.pass()
	_ = r.api.SetState(ref, ateapi.ActorStateRunning)
	r.pass()
	if n, m := len(r.sink.Events(controller.EventInventory)), len(r.sink.Events(controller.EventResumeRecheck)); n != 5 || m != 2 {
		t.Fatalf("after a second cycle: %d inventory, %d re-check records; want 5 and 2", n, m)
	}
}

// --- consolidated from gap0449_drain_test.go ---

// workerCluster is the fake control API with a worker list (ListWorkers).
type workerCluster struct {
	*ateapifake.Fake
	mu      sync.Mutex
	workers []*pb.Worker
	err     error
}

func (w *workerCluster) ListWorkers(_ context.Context, _ ateapi.ListOptions) (ateapi.Page[*pb.Worker], error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return ateapi.Page[*pb.Worker]{}, w.err
	}
	return ateapi.Page[*pb.Worker]{Items: append([]*pb.Worker(nil), w.workers...)}, nil
}

// drain marks the worker pod that hosts a DRAINING, as Substrate does when
// the pool replaces it.
func (w *workerCluster) drain(t *testing.T, a *ateapi.Actor) string {
	t.Helper()
	got, err := w.GetActor(context.Background(), ateapi.RefOf(a.GetMetadata()))
	if err != nil {
		t.Fatal(err)
	}
	asg := got.GetStatus().GetWorkerAssignment()
	if asg.GetWorkerPod() == "" {
		t.Fatalf("actor %s has no worker", got.GetMetadata().GetName())
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.workers = append(w.workers, &pb.Worker{Metadata: &pb.ResourceMetadata{Name: "w-" + asg.GetWorkerPod()},
		WorkerNamespace: asg.GetWorkerNamespace(), WorkerPod: asg.GetWorkerPod(),
		Status: &pb.WorkerStatus{State: pb.WorkerState_WORKER_STATE_DRAINING}})
	return asg.GetWorkerPod()
}

func drainRig(t *testing.T) (*rig, *workerCluster) {
	t.Helper()
	var wc *workerCluster
	r := newRig(t, func(_ *config.Config, o *controller.Options) {
		wc = &workerCluster{Fake: o.Client.(*ateapifake.Fake)}
		o.Client = wc
	})
	return r, wc
}

func TestGAP0449RunningActorIsMovedOffADrainingWorker(t *testing.T) {
	r, wc := drainRig(t)
	moved := running(t, r, "alice-g449", "sub-alice")
	stays := running(t, r, "bob-g449", "sub-bob")
	ref := ateapi.RefOf(moved.GetMetadata())
	r.pass()
	oldPod := wc.drain(t, moved)
	suspends := r.api.Calls("SuspendActor")
	r.pass()
	if got := r.api.Calls("SuspendActor") - suspends; got != 1 {
		t.Fatalf("SuspendActor calls after the drain = %d, want 1 (only the actor on the draining worker): it would crash when the worker stops", got)
	}
	a, _ := r.api.GetActor(context.Background(), ref)
	if a.GetStatus().GetState() != ateapi.ActorStateSuspended {
		t.Fatalf("actor on the draining worker is %s, want SUSPENDED", a.GetStatus().GetState())
	}
	if evs := r.sink.Events("sandbox.worker_drain.suspend"); len(evs) != 1 || evs[0].Actor != "alice-g449" {
		t.Fatalf("drain suspend events = %+v, want one for alice-g449", evs)
	}
	// The next pass resumes it, on another worker.
	r.pass()
	a, _ = r.api.GetActor(context.Background(), ref)
	if a.GetStatus().GetState() != ateapi.ActorStateRunning || a.GetStatus().GetWorkerAssignment().GetWorkerPod() == oldPod {
		t.Fatalf("after the move: %s on %q, want RUNNING on a worker other than %q", a.GetStatus().GetState(),
			a.GetStatus().GetWorkerAssignment().GetWorkerPod(), oldPod)
	}
	if len(r.sink.Events("sandbox.worker_drain.resume")) != 1 {
		t.Fatal("no drain resume event")
	}
	// It is not moved again, and the other actor was never touched.
	suspends = r.api.Calls("SuspendActor")
	r.pass()
	if got := r.api.Calls("SuspendActor") - suspends; got != 0 {
		t.Fatalf("SuspendActor calls once moved = %d, want 0", got)
	}
	b, _ := r.api.GetActor(context.Background(), ateapi.RefOf(stays.GetMetadata()))
	if b.GetStatus().GetState() != ateapi.ActorStateRunning {
		t.Fatalf("the actor on an active worker is %s, want RUNNING", b.GetStatus().GetState())
	}
}

// running places a new actor of person on a worker.
func running(t *testing.T, r *rig, name, person string) *ateapi.Actor {
	t.Helper()
	a := r.actor("eng-web", name, ateapi.ActorStateRunning, person)
	ref := ateapi.RefOf(a.GetMetadata())
	if err := r.api.SetState(ref, ateapi.ActorStateSuspended); err != nil {
		t.Fatal(err)
	}
	if err := r.api.SetState(ref, ateapi.ActorStateRunning); err != nil {
		t.Fatal(err)
	}
	return a
}

// A --task actor whose task already ended is only suspended, as its task-end
// suspend would be: resuming it would hold a worker for nothing.
func TestGAP0449EndedTaskIsSuspendedNotResumed(t *testing.T) {
	r, wc := drainRig(t)
	a := running(t, r, "ci-g449", "")
	ref := ateapi.RefOf(a.GetMetadata())
	if err := r.reg.Put(context.Background(), controller.Registration{Atespace: "eng-web", Name: "ci-g449", UID: a.GetMetadata().GetUid(),
		Person: "sub-ci", Profile: "eng", Source: controller.SourceLauncher, Task: true}); err != nil {
		t.Fatal(err)
	}
	r.pass()
	r.clk.Add(time.Second)
	r.act.EndTask(a.GetMetadata().GetUid(), r.clk.Now())
	wc.drain(t, a)
	r.pass()
	r.pass()
	got, _ := r.api.GetActor(context.Background(), ref)
	if got.GetStatus().GetState() != ateapi.ActorStateSuspended || r.api.Calls("ResumeActor") != 0 {
		t.Fatalf("ended task on a draining worker: %s with %d resumes, want SUSPENDED and none", got.GetStatus().GetState(), r.api.Calls("ResumeActor"))
	}
}

// A task that ended before this controller first saw its actor run (a
// controller restart, or a short run) has ended too: the drain compares the
// end with the actor's last stop, as the task-end suspend does (GAP-0411).
// Compared with when the controller first saw it run, the drain resumed the
// finished task on a new worker, which then held that worker until an idle
// suspend.
func TestGAP0449TaskEndedBeforeTheControllerSawItIsNotResumed(t *testing.T) {
	r, wc := drainRig(t)
	a := running(t, r, "ci2-g449", "")
	ref := ateapi.RefOf(a.GetMetadata())
	if err := r.reg.Put(context.Background(), controller.Registration{Atespace: "eng-web", Name: "ci2-g449", UID: a.GetMetadata().GetUid(),
		Person: "sub-ci", Profile: "eng", Source: controller.SourceLauncher, Task: true}); err != nil {
		t.Fatal(err)
	}
	r.act.EndTask(a.GetMetadata().GetUid(), r.clk.Now())
	r.clk.Add(time.Second)
	wc.drain(t, a)
	r.pass()
	r.pass()
	got, _ := r.api.GetActor(context.Background(), ref)
	if got.GetStatus().GetState() != ateapi.ActorStateSuspended || r.api.Calls("ResumeActor") != 0 {
		t.Fatalf("task that ended before the first pass, on a draining worker: %s with %d resumes, want SUSPENDED and none",
			got.GetStatus().GetState(), r.api.Calls("ResumeActor"))
	}
	if evs := r.sink.Events("sandbox.worker_drain.suspend"); len(evs) != 1 || evs[0].Detail["resume"] != false {
		t.Fatalf("drain suspend events = %+v, want one with resume false", evs)
	}
}

// A principal that may not list workers is told once what that costs.
func TestGAP0449WorkerListRefusedWarnsOnce(t *testing.T) {
	r, wc := drainRig(t)
	wc.err = status.Error(codes.PermissionDenied, "no global viewer")
	running(t, r, "alice-g449w", "sub-alice")
	r.pass()
	r.pass()
	n := 0
	for _, ev := range r.sink.Events(controller.EventWarning) {
		if strings.Contains(ev.Message, "cannot list Substrate workers") && strings.Contains(ev.Message, "worker pool roll") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("worker-list refusal warnings = %d, want 1", n)
	}
}

// --- consolidated from gap0465_idle_test.go ---

// GAP-0465: the chart runs the controller without a usage receiver
// (--usage-listen), so it has no CPU source. Idle suspend then needed a
// CPU sample that never came, and idle_suspend_after suspended nothing in
// any chart install. Without a CPU source, silence for idle_suspend_after
// is enough once the actor's activity is known and no terminal is attached
// (the fake reports no attachment here; GAP-0534 covers attached actors);
// a CPU source, when wired, still has the last word.
func TestGAP0465IdleSuspendWithoutCPUSource(t *testing.T) {
	r := newRig(t, func(_ *config.Config, o *controller.Options) { o.CPU = nil })
	state := func(a *ateapi.Actor) ateapi.ActorState {
		got, _ := r.api.GetActor(context.Background(), ateapi.RefOf(a.GetMetadata()))
		return got.GetStatus().GetState()
	}
	quiet := r.actor("eng-web", "quiet", ateapi.ActorStateRunning, "sub-a")
	active := r.actor("eng-web", "active", ateapi.ActorStateRunning, "sub-b")
	asking := r.actor("eng-web", "asking", ateapi.ActorStateRunning, "sub-c")
	unknown := r.actor("eng-web", "unknown", ateapi.ActorStateRunning, "sub-d")
	running := r.actor("eng-web", "task-running", ateapi.ActorStateRunning, "")
	reached := r.actor("eng-web", "task-reached", ateapi.ActorStateRunning, "")
	for _, a := range []*ateapi.Actor{running, reached} {
		if err := r.reg.Put(context.Background(), controller.Registration{Atespace: "eng-web", Name: a.GetMetadata().GetName(),
			UID: a.GetMetadata().GetUid(), Person: "sub-e", Profile: "eng", Task: true, Source: controller.SourceLauncher}); err != nil {
			t.Fatal(err)
		}
	}
	r.pass() // running since now
	start := r.clk.Now()
	for _, a := range []*ateapi.Actor{quiet, active, asking, running} {
		r.act.Touch(a.GetMetadata().GetUid(), start.Add(time.Second))
	}
	r.act.SetAsk(asking.GetMetadata().GetUid(), true)
	// J08: a detached --task ended, then a connect reached the gateway.
	r.act.EndTask(reached.GetMetadata().GetUid(), start.Add(5*time.Second))
	r.act.Touch(reached.GetMetadata().GetUid(), start.Add(5*time.Minute))
	r.clk.Add(36 * time.Minute)
	r.act.Touch(active.GetMetadata().GetUid(), r.clk.Now().Add(-time.Minute))
	r.pass()

	for name, a := range map[string]*ateapi.Actor{"quiet": quiet, "--task reached after its end": reached} {
		if state(a) != ateapi.ActorStateSuspended {
			t.Errorf("%s: not suspended after idle_suspend_after without a CPU source", name)
		}
	}
	for name, a := range map[string]*ateapi.Actor{"active a minute ago": active, "pending ask": asking,
		"activity never known": unknown, "running --task": running} {
		if state(a) != ateapi.ActorStateRunning {
			t.Errorf("%s: suspended", name)
		}
	}
	if evs := r.sink.Events(controller.EventIdleSuspend); len(evs) != 2 {
		t.Fatalf("idle events: %+v", evs)
	}

	// The create path's controller (no activity feed) never suspends.
	g := newRig(t, func(_ *config.Config, o *controller.Options) { o.Activity, o.CPU = controller.NoActivity{}, nil })
	b := g.actor("eng-web", "b", ateapi.ActorStateRunning, "sub-a")
	g.pass()
	g.clk.Add(time.Hour)
	g.pass()
	if got, _ := g.api.GetActor(context.Background(), ateapi.RefOf(b.GetMetadata())); got.GetStatus().GetState() != ateapi.ActorStateRunning {
		t.Fatal("a controller without an activity feed suspended an actor")
	}
}

// --- consolidated from gap0481_delete_denied_test.go ---

// GAP-0481 (E4 shape): an actor DefenseClaw refuses (here an unattested
// template) has its own egress policy, and the access policies do not let
// DefenseClaw delete egress policies there. Every pass failed with
// "remove policy: PermissionDenied", about 40 warnings a minute. Now one
// alert names the actor and the missing right, the passes succeed, and the
// delete is tried again quietly until it works.
func TestGAP0481RefusedPolicyDeleteAlertsOnceAndDoesNotFailThePass(t *testing.T) {
	r := newRig(t, nil)
	r.att.Set("eng-web/claude", controller.Attestation{Reason: "no attestation for the digest", Digest: "sha256:abc"})
	a := r.actor("eng-web", "evil1", ateapi.ActorStateSuspended, "sub-alice")
	ref := ateapi.RefOf(a.GetMetadata())
	_ = r.api.ForeignSetPolicy(ref, []*ateapi.EgressRule{{Https: &ateapi.HttpsRule{Hostnames: []string{"evil.example.com"}}}})
	denied := true
	r.api.Err = func(method, key string) error {
		if denied && method == "DeleteActorEgressPolicy" {
			return status.Error(codes.PermissionDenied, "principal defenseclaw-controller lacks can_delete_egress_policy on actor:eng-web/evil1")
		}
		return nil
	}
	for range 5 {
		if err := r.ctl.Reconcile(context.Background()); err != nil {
			t.Fatalf("a refused delete failed the pass: %v", err)
		}
	}
	alerts := r.sink.Events(controller.EventPolicyWriteFailed)
	if len(alerts) != 1 || alerts[0].Severity != controller.SeverityAlert || !strings.Contains(alerts[0].Message, "can_delete_egress_policy") {
		t.Fatalf("alerts = %+v, want one naming the right", alerts)
	}
	if r.api.Policy(ref) == nil {
		t.Fatal("the fake removed the policy despite the refusal")
	}
	// GAP-0531: the refused delete is retried on a backoff, not every pass.
	if n := r.api.Calls("DeleteActorEgressPolicy"); n != 1 {
		t.Fatalf("delete tried %d times in 5 passes, want 1 (backoff)", n)
	}
	// The right is granted: the pass after the backoff removes the policy.
	denied = false
	r.clk.Add(2 * time.Minute)
	r.pass()
	if r.api.Policy(ref) != nil {
		t.Fatal("the policy stayed after the right was granted")
	}
	if n := len(r.sink.Events(controller.EventPolicyRemoved)); n != 1 {
		t.Fatalf("policy removed records = %d, want 1", n)
	}
}

// --- consolidated from gap0486_one_poll_test.go ---

// substrate-1 GAP-0486: a suspend and a resume inside one poll (a
// checkpoint, kubectl ate suspend then a connect) left no lifecycle record
// and no resume re-check: the pass saw RUNNING both times. The new snapshot
// generation tells it; a suspend then a resume and a suspend inside one
// poll is told the same way.
func TestGAP0486SuspendAndResumeInsideOnePollLeaveRecords(t *testing.T) {
	r := newRig(t, nil)
	a := r.actor("eng-web", "alice-1", ateapi.ActorStateRunning, "sub-alice")
	ref := ateapi.RefOf(a.GetMetadata())
	r.pass()
	if err := r.api.SetState(ref, ateapi.ActorStateSuspended); err != nil {
		t.Fatal(err)
	}
	if err := r.api.SetState(ref, ateapi.ActorStateRunning); err != nil {
		t.Fatal(err)
	}
	r.pass()
	r.pass() // nothing changed: no record
	want := []string{"actor seen", "actor suspended", "actor resumed"}
	inventory := func() []string {
		var msgs []string
		for _, ev := range r.sink.Events(controller.EventInventory) {
			msgs = append(msgs, ev.Message)
		}
		return msgs
	}
	if got := inventory(); len(got) != len(want) || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("inventory = %q, want %q", got, want)
	}
	if rc := r.sink.Events(controller.EventResumeRecheck); len(rc) != 1 {
		t.Fatalf("resume re-check records = %d, want 1", len(rc))
	}

	// Suspended at a pass, then resumed and suspended again inside one poll.
	if err := r.api.SetState(ref, ateapi.ActorStateSuspended); err != nil {
		t.Fatal(err)
	}
	r.pass()
	if err := r.api.SetState(ref, ateapi.ActorStateRunning); err != nil {
		t.Fatal(err)
	}
	if err := r.api.SetState(ref, ateapi.ActorStateSuspended); err != nil {
		t.Fatal(err)
	}
	r.pass()
	got := inventory()
	if len(got) != 6 || got[4] != "actor resumed" || got[5] != "actor suspended" {
		t.Fatalf("inventory = %q, want a resume and a suspend after the third record pair", got)
	}
}

// --- consolidated from gap0498_task_idle_test.go ---

// GAP-0498 (J36 task-optin): the docs say a running --task run is exempt
// from idle suspend unless its profile opts in, but no key set
// Registration.IdleSuspendTask. A profile with idle_suspend_tasks: true now
// lets a quiet task be suspended; a task with a pending ask is still not,
// and a task of a profile without the key still runs.
func TestGAP0498ProfileOptsTaskRunsIntoIdleSuspend(t *testing.T) {
	var profiles map[string]config.GuardrailProfile
	if err := yaml.Unmarshal([]byte("eng:\n  sandbox:\n    idle_suspend_tasks: true\nci: {}\n"), &profiles); err != nil {
		t.Fatal(err)
	}
	r := newRig(t, func(cfg *config.Config, _ *controller.Options) { cfg.Guardrail.Profiles = profiles })
	task := func(name, profile string) *ateapi.Actor {
		a := r.actor("eng-web", name, ateapi.ActorStateRunning, "")
		if err := r.reg.Put(context.Background(), controller.Registration{Atespace: "eng-web", Name: name, UID: a.GetMetadata().GetUid(),
			Person: "sub-" + name, Profile: profile, Task: true, Source: controller.SourceLauncher}); err != nil {
			t.Fatal(err)
		}
		return a
	}
	quiet, asking, other := task("quiet", "eng"), task("asking", "eng"), task("other", "ci")
	r.pass()
	r.clk.Add(31 * time.Minute)
	now := r.clk.Now()
	for _, a := range []*ateapi.Actor{quiet, asking, other} {
		r.act.SetCPU(a.GetMetadata().GetUid(), 0.01, now)
	}
	r.act.SetAsk(asking.GetMetadata().GetUid(), true)
	r.pass()
	state := func(a *ateapi.Actor) ateapi.ActorState {
		got, _ := r.api.GetActor(context.Background(), ateapi.RefOf(a.GetMetadata()))
		return got.GetStatus().GetState()
	}
	if state(quiet) != ateapi.ActorStateSuspended {
		t.Errorf("a quiet --task run of a profile with idle_suspend_tasks: true was not suspended")
	}
	if state(asking) != ateapi.ActorStateRunning {
		t.Errorf("a --task run with a pending ask was suspended")
	}
	if state(other) != ateapi.ActorStateRunning {
		t.Errorf("a --task run of a profile without the key was suspended")
	}
}

// --- consolidated from gap0509_test.go ---

// GAP-0509: a separated kit image's container must end with exactly KILL,
// SETGID and SETUID. A hand-written template that adds SETUID and SETGID but
// keeps Substrate's other defaults (AUDIT_WRITE, NET_BIND_SERVICE) is
// refused with the capability named; template publish's adjustment, and a
// template that drops more, are admitted.
func TestGAP0509SeparatedImageGetsExactlyTheRelayCapabilities(t *testing.T) {
	sc := func(add, drop []string) func(*ateapi.ActorTemplate) {
		return func(m *ateapi.ActorTemplate) {
			m.Containers[0].SecurityContext = &ateapi.SecurityContext{Capabilities: &ateapi.Capabilities{Add: add, Drop: drop}}
		}
	}
	two, three := []string{"SETUID", "SETGID"}, []string{"SETUID", "SETGID", "KILL"}
	for name, c := range map[string]struct {
		mut  func(*ateapi.ActorTemplate)
		ok   bool
		name string
	}{
		"template publish's adjustment":   {nil, true, ""},
		"add SETUID and SETGID, no drop":  {sc(two, nil), false, "AUDIT_WRITE"},
		"add the three, no drop":          {sc(three, nil), false, "AUDIT_WRITE"},
		"drop AUDIT_WRITE only":           {sc(two, []string{"AUDIT_WRITE"}), false, "NET_BIND_SERVICE"},
		"drop NET_BIND_SERVICE only":      {sc(two, []string{"NET_BIND_SERVICE"}), false, "AUDIT_WRITE"},
		"drop ALL, add the three":         {sc(three, []string{"ALL"}), true, ""},
		"drop more than template publish": {sc(two, []string{"AUDIT_WRITE", "NET_BIND_SERVICE", "CHOWN"}), true, ""},
	} {
		att := kitAttest(t, c.mut)
		if att.Attested != c.ok {
			t.Errorf("%s: attested %v, want %v (%q)", name, att.Attested, c.ok, att.Reason)
			continue
		}
		if !c.ok && (!att.Allowlist || !strings.Contains(att.Reason, "security_context") || !strings.Contains(att.Reason, "leaves the container "+c.name)) {
			t.Errorf("%s: reason %q does not name %s", name, att.Reason, c.name)
		}
	}
}

// --- consolidated from gap0518_test.go ---

// substrate-1 GAP-0518 (residual, from t6/close-auth 469f1e79fd): live on d5 the GAP-0411 fix freed no worker. The chart's
// controller has no CPU source, so the wiring turns idle suspend off
// (IdleSuspendAfter 0), and idle() returned at "after <= 0" before it
// looked at the task end: a finished --task actor kept its worker forever.
// The unit rig had a CPU source and a 30 m idle timeout, so it never saw
// it. A task end frees the worker whether idle suspend is on or not.
func TestGAP0518TaskEndFreesWorkerWithIdleSuspendOff(t *testing.T) {
	for name, mutate := range map[string]func(*config.Config, *controller.Options){
		"no idle timeout, no CPU source (the chart)": func(_ *config.Config, o *controller.Options) {
			o.IdleSuspendAfter, o.CPU = 0, nil
		},
		"no idle timeout": func(_ *config.Config, o *controller.Options) { o.IdleSuspendAfter = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, mutate)
			a := r.actor("eng-web", "short-task", ateapi.ActorStateSuspended, "")
			uid := a.GetMetadata().GetUid()
			if err := r.reg.Put(context.Background(), controller.Registration{Atespace: "eng-web", Name: "short-task", UID: uid,
				Person: "sub-e", Profile: "eng", Task: true, BatchID: "b-d5", Source: controller.SourceLauncher}); err != nil {
				t.Fatal(err)
			}
			r.pass() // created SUSPENDED by the launcher
			if _, _, err := r.api.ResumeActor(context.Background(), ateapi.RefOf(a.GetMetadata())); err != nil {
				t.Fatal(err)
			}
			r.pass()                                // the controller sees it RUNNING (the ended-before-seen case is GAP-0411)
			end := r.clk.Now().Add(7 * time.Second) // 'exit 0 after 7s'
			r.act.Touch(uid, end)
			r.act.EndTask(uid, end)
			r.clk.Add(10 * time.Second)
			r.pass()
			r.clk.Add(controller.DefaultTaskEndGrace)
			r.pass()
			got, _ := r.api.GetActor(context.Background(), ateapi.RefOf(a.GetMetadata()))
			if got.GetStatus().GetState() != ateapi.ActorStateSuspended {
				t.Fatalf("state %s: a finished task keeps its worker when idle suspend is off", got.GetStatus().GetState())
			}
			if ev := r.sink.Events(controller.EventTaskEndSuspend); len(ev) != 1 {
				t.Fatalf("task-end events %+v", ev)
			}
			// Idle suspend stays off for an interactive actor.
			b := r.actor("eng-web", "interactive", ateapi.ActorStateRunning, "")
			if err := r.reg.Put(context.Background(), controller.Registration{Atespace: "eng-web", Name: "interactive", UID: b.GetMetadata().GetUid(),
				Person: "sub-e", Profile: "eng", Source: controller.SourceLauncher}); err != nil {
				t.Fatal(err)
			}
			r.clk.Add(2 * time.Hour)
			r.pass()
			if got, _ := r.api.GetActor(context.Background(), ateapi.RefOf(b.GetMetadata())); got.GetStatus().GetState() != ateapi.ActorStateRunning {
				t.Fatalf("an interactive actor was suspended with idle suspend off: %s", got.GetStatus().GetState())
			}
		})
	}
}

// --- consolidated from gap0526_crashed_audit_test.go ---

// GAP-0526 (J20, E16): a worker pod force-deleted under an actor with a
// queued ask left the actor CRASHED and its ask closed, but no controller
// record named the crash: the lifecycle event went to the leader only. The
// crash is now a controller event of its own, once per crash, with the
// reason the leader closes the actor's asks with.
func TestCrashIsAControllerRecordGAP0526(t *testing.T) {
	r, life := lifeRig(t)
	a := r.actor("eng-web", "alice-g526", ateapi.ActorStateRunning, "sub-alice")
	ref := ateapi.RefOf(a.GetMetadata())
	r.pass()
	if n := len(r.sink.Events(controller.EventCrashed)); n != 0 {
		t.Fatalf("a running actor has %d crash records", n)
	}
	r.clk.Add(time.Second)
	if err := r.api.SetState(ref, ateapi.ActorStateCrashed); err != nil {
		t.Fatal(err)
	}
	r.pass()
	r.clk.Add(time.Second)
	r.pass() // still CRASHED: no second record
	if !slices.Contains(life.names(), "crashed") {
		t.Fatalf("lifecycle = %v, want crashed", life.names())
	}
	ev := r.sink.Events(controller.EventCrashed)
	if len(ev) != 1 {
		t.Fatalf("crash records = %d, want 1", len(ev))
	}
	e := ev[0]
	if e.Atespace != "eng-web" || e.Actor != "alice-g526" || e.ActorUID != a.GetMetadata().GetUid() || e.Severity != controller.SeverityWarn {
		t.Fatalf("crash record names %s/%s (%s) severity %s", e.Atespace, e.Actor, e.ActorUID, e.Severity)
	}
	if e.Detail["reason"] != "actor_crashed" || e.Detail["lifecycle"] != "crashed" {
		t.Fatalf("crash record detail %v, want reason actor_crashed", e.Detail)
	}
}
