// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package controller_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/substrate/ateapi"
	"github.com/defenseclaw/defenseclaw/internal/substrate/chainstate"
	"github.com/defenseclaw/defenseclaw/internal/substrate/configwatch"
	"github.com/defenseclaw/defenseclaw/internal/substrate/controller"
	"github.com/defenseclaw/defenseclaw/internal/substrate/controller/controllerfake"
	"github.com/defenseclaw/defenseclaw/internal/substrate/render"
	"github.com/defenseclaw/defenseclaw/internal/substrate/secretbind"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// --- consolidated from gap0534_idle_test.go ---

// attachFeed is an activity feed that also reports terminal attachments
// (the gateway's attach reports through the leader).
type attachFeed struct {
	*controllerfake.Activity
	at map[string]time.Time
}

func (f *attachFeed) Attached(uid string) (time.Time, bool) { t, ok := f.at[uid]; return t, ok }

// blindFeed reports activity but cannot tell attachments (a feed older
// than GAP-0534).
type blindFeed struct{ f *controllerfake.Activity }

func (b blindFeed) LastActivity(uid string) (time.Time, bool) { return b.f.LastActivity(uid) }

func (b blindFeed) PendingAsk(uid string) bool { return b.f.PendingAsk(uid) }

func gap0534State(r *rig, a *ateapi.Actor) ateapi.ActorState {
	got, _ := r.api.GetActor(context.Background(), ateapi.RefOf(a.GetMetadata()))
	return got.GetStatus().GetState()
}

// substrate-1 GAP-0534 (PLAN E4): without a CPU source (every chart
// install) 7abaca4d93 suspended an actor after idle_suspend_after with no
// hook, model or relay traffic, so a busy but quiet actor (a long build the
// person watches in an attached terminal) was suspended mid-work. Without
// a CPU source only positive evidence of idleness counts: no terminal
// attached, and the window runs from the last attachment too.
func TestGAP0534AttachedQuietActorKeptWithoutCPUSource(t *testing.T) {
	feed := &attachFeed{at: map[string]time.Time{}}
	r := newRig(t, func(_ *config.Config, o *controller.Options) {
		feed.Activity = o.Activity.(*controllerfake.Activity)
		o.Activity, o.CPU = feed, nil
	})
	attached := r.actor("eng-web", "attached-build", ateapi.ActorStateRunning, "sub-a")
	leftRecently := r.actor("eng-web", "detached-20m", ateapi.ActorStateRunning, "sub-b")
	leftLongAgo := r.actor("eng-web", "detached-40m", ateapi.ActorStateRunning, "sub-c")
	never := r.actor("eng-web", "never-attached", ateapi.ActorStateRunning, "sub-d")
	r.pass()
	start := r.clk.Now()
	for _, a := range []*ateapi.Actor{attached, leftRecently, leftLongAgo, never} {
		r.act.Touch(a.GetMetadata().GetUid(), start.Add(time.Second))
	}
	r.clk.Add(2 * time.Hour)
	now := r.clk.Now()
	feed.at[attached.GetMetadata().GetUid()] = now.Add(-time.Minute)          // open: reported a minute ago
	feed.at[leftRecently.GetMetadata().GetUid()] = now.Add(-20 * time.Minute) // closed 20 min ago
	feed.at[leftLongAgo.GetMetadata().GetUid()] = now.Add(-40 * time.Minute)  // closed 40 min ago
	r.pass()

	for name, a := range map[string]*ateapi.Actor{"attached, quiet for 2 h": attached, "detached 20 min ago": leftRecently} {
		if s := gap0534State(r, a); s != ateapi.ActorStateRunning {
			t.Errorf("%s: %s without a CPU source (a busy attached actor must not be idle-suspended)", name, s)
		}
	}
	for name, a := range map[string]*ateapi.Actor{"detached 40 min ago": leftLongAgo, "never attached": never} {
		if s := gap0534State(r, a); s != ateapi.ActorStateSuspended {
			t.Errorf("%s: %s, want suspended (no attachment, no activity for idle_suspend_after)", name, s)
		}
	}
}

// substrate-1 GAP-0534: without a CPU source, an actor is idle only on
// positive evidence. A feed that cannot tell attachments, or one that never
// heard of the actor, makes nothing idle; a wired CPU source keeps the
// last word.
func TestGAP0534UnknownAttachmentOrActivityIsNotIdleWithoutCPUSource(t *testing.T) {
	r := newRig(t, func(_ *config.Config, o *controller.Options) {
		o.Activity, o.CPU = blindFeed{o.Activity.(*controllerfake.Activity)}, nil
	})
	heard := r.actor("eng-web", "heard-quiet", ateapi.ActorStateRunning, "sub-a")
	unknown := r.actor("eng-web", "never-heard", ateapi.ActorStateRunning, "sub-b")
	r.pass()
	r.act.Touch(heard.GetMetadata().GetUid(), r.clk.Now().Add(time.Second))
	r.clk.Add(2 * time.Hour)
	r.pass()
	for name, a := range map[string]*ateapi.Actor{"attachments unknown": heard, "activity unknown": unknown} {
		if s := gap0534State(r, a); s != ateapi.ActorStateRunning {
			t.Errorf("%s: %s without a CPU source", name, s)
		}
	}

	// A CPU source decides: attached or not, a low fresh sample is idle.
	feed := &attachFeed{at: map[string]time.Time{}}
	c := newRig(t, func(_ *config.Config, o *controller.Options) {
		feed.Activity = o.Activity.(*controllerfake.Activity)
		o.Activity = feed
	})
	a := c.actor("eng-web", "attached-low-cpu", ateapi.ActorStateRunning, "sub-a")
	c.pass()
	uid := a.GetMetadata().GetUid()
	c.act.Touch(uid, c.clk.Now().Add(time.Second))
	c.clk.Add(time.Hour)
	feed.at[uid] = c.clk.Now()
	c.act.SetCPU(uid, 0.01, c.clk.Now())
	c.pass()
	if s := gap0534State(c, a); s != ateapi.ActorStateSuspended {
		t.Fatalf("with a CPU source a low sample is idle, attached or not: %s", s)
	}
}

// --- consolidated from gap0534_optin_test.go ---

// substrate-1 GAP-0534: substrate.idle_suspend_without_cpu (an opt-in)
// makes silence alone idle without a CPU source, an attached actor's too;
// off, the attached actor is kept. The fake feed reports attachments
// (controller.AttachSource), as the leader's activity.Source does.
func TestGAP0534IdleSuspendWithoutCPUOptIn(t *testing.T) {
	for _, optIn := range []bool{false, true} {
		r := newRig(t, func(_ *config.Config, o *controller.Options) { o.CPU, o.IdleSuspendWithoutCPU = nil, optIn })
		var _ controller.AttachSource = r.act
		a := r.actor("eng-web", "attached", ateapi.ActorStateRunning, "sub-a")
		r.pass()
		uid := a.GetMetadata().GetUid()
		r.act.Touch(uid, r.clk.Now().Add(time.Second))
		r.clk.Add(time.Hour)
		r.act.Attach(uid, r.clk.Now().Add(-30*time.Second))
		r.pass()
		want := ateapi.ActorStateRunning
		if optIn {
			want = ateapi.ActorStateSuspended
		}
		if s := gap0534State(r, a); s != want {
			t.Errorf("idle_suspend_without_cpu %v: attached quiet actor %s, want %s", optIn, s, want)
		}
	}
}

// --- consolidated from gap0539_running_test.go ---

// runRec is a lifecycle sink that also takes running reports.
type runRec struct {
	lifeRec
	rmu     sync.Mutex
	reports [][]string
	fail    bool
}

func (r *runRec) Running(_ context.Context, actors []chainstate.Actor) error {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	if r.fail {
		return errors.New("leader unreachable")
	}
	var uids []string
	for _, a := range actors {
		uids = append(uids, a.UID)
	}
	slices.Sort(uids)
	r.reports = append(r.reports, uids)
	return nil
}

func (r *runRec) got() [][]string {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	return slices.Clone(r.reports)
}

// substrate-1 GAP-0539: the controller tells the leader which actors it sees
// running, about once a minute, so a quiet running actor's chain window runs
// on wall time. Only RUNNING actors are named; a failed report warns once.
func TestGAP0539ControllerReportsRunningActors(t *testing.T) {
	life := &runRec{}
	r := newRig(t, func(_ *config.Config, o *controller.Options) { o.Lifecycle = life })
	run := r.actor("eng-web", "alice-1", ateapi.ActorStateRunning, "sub-alice")
	r.actor("eng-web", "alice-2", ateapi.ActorStateSuspended, "sub-alice")
	r.pass()
	want := []string{run.GetMetadata().GetUid()}
	if got := life.got(); len(got) != 1 || !slices.Equal(got[0], want) {
		t.Fatalf("first pass reports %v, want one report of %v", got, want)
	}
	r.clk.Add(10 * time.Second)
	r.pass()
	if got := life.got(); len(got) != 1 {
		t.Fatalf("a report every pass: %v", got)
	}
	r.clk.Add(time.Minute)
	r.pass()
	if got := life.got(); len(got) != 2 || !slices.Equal(got[1], want) {
		t.Fatalf("after a minute: %v", got)
	}
	// The running actor suspends: it is no longer reported.
	if err := r.api.SetState(ateapi.RefOf(run.GetMetadata()), ateapi.ActorStateSuspended); err != nil {
		t.Fatal(err)
	}
	r.clk.Add(time.Minute)
	r.pass()
	if got := life.got(); len(got) != 2 {
		t.Fatalf("a report with no running actor: %v", got)
	}
	// A failed report warns once.
	if err := r.api.SetState(ateapi.RefOf(run.GetMetadata()), ateapi.ActorStateRunning); err != nil {
		t.Fatal(err)
	}
	life.rmu.Lock()
	life.fail = true
	life.rmu.Unlock()
	before := len(r.sink.Events())
	for i := 0; i < 3; i++ {
		r.clk.Add(time.Minute)
		r.pass()
	}
	warned := 0
	for _, ev := range r.sink.Events()[before:] {
		if ev.Type == controller.EventWarning && ev.Severity == controller.SeverityWarn && strings.HasPrefix(ev.Message, "the leader did not take the report of running actors") {
			warned++
		}
	}
	if warned != 1 {
		t.Fatalf("%d running-report warnings for 3 failed reports, want 1", warned)
	}
}

// --- consolidated from gap0576_caps_test.go ---

// GAP-0576 item 4: admission normalised capability names (lower case,
// CAP_, padding) and ignored unknown drop names, so a template that drops
// "all" was read as dropping everything while Substrate might keep its
// defaults. Admission takes only Substrate's spelling: a known capability,
// upper case, no CAP_ prefix, no padding, or ALL in drop. The template
// publish adjustment is admitted.
func TestGAP0576CapabilityNamesMustBeSubstratesSpelling(t *testing.T) {
	sc := func(add, drop []string) func(*ateapi.ActorTemplate) {
		return func(m *ateapi.ActorTemplate) {
			m.Containers[0].SecurityContext = &ateapi.SecurityContext{Capabilities: &ateapi.Capabilities{Add: add, Drop: drop}}
		}
	}
	two := []string{"SETUID", "SETGID"}
	three := []string{"SETUID", "SETGID", "KILL"}
	for name, c := range map[string]struct {
		mut func(*ateapi.ActorTemplate)
		ok  bool
	}{
		"template publish's adjustment":    {nil, true},
		"drop ALL, add the three":          {sc(three, []string{"ALL"}), true},
		"drop all (lower case), add three": {sc(three, []string{"all"}), false},
		"add CAP_SETUID":                   {sc([]string{"CAP_SETUID", "SETGID"}, []string{"AUDIT_WRITE", "NET_BIND_SERVICE"}), false},
		"add setgid (lower case)":          {sc([]string{"SETUID", "setgid"}, []string{"AUDIT_WRITE", "NET_BIND_SERVICE"}), false},
		"add padded SETUID":                {sc([]string{" SETUID", "SETGID"}, []string{"AUDIT_WRITE", "NET_BIND_SERVICE"}), false},
		"drop cap_audit_write":             {sc(two, []string{"cap_audit_write", "NET_BIND_SERVICE"}), false},
		"drop an unknown name too":         {sc(two, []string{"AUDIT_WRITE", "NET_BIND_SERVICE", "NOT_A_CAP"}), false},
	} {
		att := kitAttest(t, c.mut)
		if att.Attested != c.ok {
			t.Errorf("%s: attested %v, want %v (%q)", name, att.Attested, c.ok, att.Reason)
			continue
		}
		if !c.ok && (!att.Allowlist || !strings.Contains(att.Reason, "security_context.capabilities")) {
			t.Errorf("%s: reason %q", name, att.Reason)
		}
	}
}

// --- consolidated from gap0583_test.go ---

// GAP-0583: the unattested-templates gauge counted every template verdict
// the controller had cached, and the cache never dropped a template, so
// after the last actor of an unattested template was deleted the gauge
// (and the DefenseClawUnattestedTemplates alert) stayed up until a
// controller restart. Only templates of the actors the last pass listed
// count now.
func TestGAP0583UnattestedTemplatesCountsOnlyTemplatesInUse(t *testing.T) {
	r := newRig(t, nil)
	r.att.Set("eng-web/claude", controller.Attestation{Reason: "no attestation for the digest", Digest: "sha256:abc"})
	a := r.actor("eng-web", "alice-g583", ateapi.ActorStateSuspended, "sub-alice")
	ref := ateapi.RefOf(a.GetMetadata())
	if err := r.ctl.EnsurePolicy(context.Background(), ref); !errors.Is(err, controller.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	r.pass()
	if n := r.ctl.UnattestedTemplates(); n != 1 {
		t.Fatalf("unattested templates = %d with the actor running, want 1", n)
	}
	if _, err := r.api.DeleteActor(context.Background(), ref, nil); err != nil {
		t.Fatal(err)
	}
	r.clk.Add(time.Second)
	r.pass()
	if n := r.ctl.UnattestedTemplates(); n != 0 {
		t.Fatalf("unattested templates = %d after the template's last actor was deleted, want 0", n)
	}
}

// GAP-0583 (review 2): an atespace the pass could not list kept its
// templates by the template's atespace, not the actor's. An actor's
// template can live in another atespace, so an unattested template of an
// actor in an unlisted atespace stopped counting while the actor still ran.
func TestGAP0583UnlistedAtespaceKeepsTemplatesFromOtherAtespaces(t *testing.T) {
	r := newRig(t, nil)
	r.api.PutTemplate(&ateapi.ActorTemplate{Metadata: &ateapi.ResourceMetadata{Atespace: "shared-tmpl", Name: "claude"}})
	r.att.Set("shared-tmpl/claude", controller.Attestation{Reason: "no attestation for the digest", Digest: "sha256:abc"})
	a := r.api.PutActor(&ateapi.Actor{Metadata: &ateapi.ResourceMetadata{Atespace: "eng-web", Name: "alice-g583x"},
		ActorTemplate: ateapi.Ref("shared-tmpl", "claude"), Status: &ateapi.ActorStatus{State: ateapi.ActorStateSuspended}})
	if err := r.reg.Put(context.Background(), controller.Registration{Atespace: "eng-web", Name: "alice-g583x", UID: a.GetMetadata().GetUid(),
		Person: "sub-alice", Profile: "eng", Source: controller.SourceLauncher}); err != nil {
		t.Fatal(err)
	}
	ref := ateapi.RefOf(a.GetMetadata())
	if err := r.ctl.EnsurePolicy(context.Background(), ref); !errors.Is(err, controller.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	r.pass()
	if n := r.ctl.UnattestedTemplates(); n != 1 {
		t.Fatalf("unattested templates = %d with the actor listed, want 1", n)
	}
	// eng-web can no longer be listed (and no global list): its actor is
	// kept, and so is its template.
	r.api.Err = func(method, key string) error {
		if method == "ListActors" && (key == "" || key == "eng-web") {
			return status.Error(codes.PermissionDenied, "denied")
		}
		return nil
	}
	r.actor("ci-runs", "job-g583x", ateapi.ActorStateSuspended, "")
	r.clk.Add(time.Second)
	r.pass()
	if n := r.ctl.UnattestedTemplates(); n != 1 {
		t.Fatalf("unattested templates = %d while the actor's atespace could not be listed, want 1", n)
	}
}

// --- consolidated from gap1076_bound_secret_egress_test.go ---

// gap1076Provider is the Substrate Kubernetes credential provider as the
// egress calls it: the URI is ate-secret://k8s.io/<provider-name>/<ns>/
// <secret>/<key>, the only provider name is default (the local cluster),
// and the namespace policy says which namespaces an atespace may read.
type gap1076Provider struct {
	allowed map[string][]string // atespace -> namespaces
	secrets map[string]string   // ns/secret/key -> value
}

func (p gap1076Provider) fetch(uri, atespace string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "ate-secret" || u.Host != "k8s.io" {
		return "", errors.New("not a k8s.io credential URI")
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 4 || parts[0] != "default" {
		return "", errors.New("credential fetch failed: credential URI " + uri + ": path must begin with default (only local Secrets are supported)")
	}
	if !slices.Contains(p.allowed[atespace], parts[1]) {
		return "", errors.New("namespace " + parts[1] + " is not allowed for atespace " + atespace)
	}
	v, ok := p.secrets[strings.Join(parts[1:], "/")]
	if !ok {
		return "", errors.New("no such Secret key")
	}
	return v, nil
}

// gap1076Egress is the egress's mitm leg for one request: the HTTPS rule of
// the request's host replaces each credential header with the provider's
// value. A fetch error leaves the header out, as the live egress did
// (GitHub answered "Requires authentication").
func gap1076Egress(t *testing.T, policy *ateapi.EgressPolicy, p gap1076Provider, atespace string, req *http.Request) []error {
	t.Helper()
	var errs []error
	for _, rule := range policy.GetRules() {
		https := rule.GetHttps()
		if https == nil || !slices.Contains(https.GetHostnames(), req.URL.Hostname()) {
			continue
		}
		for _, h := range https.GetEffects().GetReplaceHeaders() {
			if h.GetCredentialUri() == "" {
				continue
			}
			v, err := p.fetch(h.GetCredentialUri(), atespace)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			req.Header.Set(h.GetHeader(), h.GetPrefix()+v)
		}
	}
	return errs
}

// TestBoundPersonSecretIsInjectedOnEgressGAP1076: a person's own secret,
// bound to api.github.com with the github template (the SV-LIVE5 repro),
// reaches GitHub as the template's Authorization header: the source the
// controller renders is one the Kubernetes credential provider resolves,
// from the self-service namespace the chart grants, at the key the gateway
// stored the value under. A host the secret is not bound to gets no
// credential, and another person's actor gets none either.
func TestBoundPersonSecretIsInjectedOnEgressGAP1076(t *testing.T) {
	store := secretbind.New(&cmBindings{})
	now := time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)
	binding := secretbind.Binding{ID: "b-00001076a1", Name: "sv5gh", Owner: render.PersonKey("sub-alice"), Template: "github",
		Hosts: []string{"api.github.com"}, State: secretbind.Active, Created: now}
	if err := store.Update(context.Background(), func(d *secretbind.Doc) error {
		d.Bindings = append(d.Bindings, binding)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var cfg *config.Config
	r := newRig(t, func(c *config.Config, o *controller.Options) {
		c.Substrate.Egress.Allow = append(c.Substrate.Egress.Allow, "api.github.com", "gitlab.com")
		cfg = c
		o.Bindings = controller.BindingsFrom(store, c, func() time.Time { return now })
	})
	alice := ateapi.RefOf(r.actor("eng-web", "alice-1", ateapi.ActorStateRunning, "sub-alice").GetMetadata())
	bob := ateapi.RefOf(r.actor("eng-web", "bob-1", ateapi.ActorStateRunning, "sub-bob").GetMetadata())
	r.pass()

	// The value as the gateway stores it on `secrets add` (made-up token).
	tpl, ok := secretbind.Find(secretbind.Catalog(cfg.Substrate.SecretTemplates), "github")
	if !ok {
		t.Fatal("no github template")
	}
	token := "t6-fixsec-gap1076-token"
	stored, err := tpl.StoredValue(binding, token)
	if err != nil {
		t.Fatal(err)
	}
	ss := cfg.Substrate.SelfServiceSecrets
	provider := gap1076Provider{
		// The chart grants the launcher atespace the admin secrets and the
		// self-service namespace (credentialProvider.userSecrets).
		allowed: map[string][]string{"eng-web": {"defenseclaw-actor-secrets", ss.EffectiveNamespace()}},
		secrets: map[string]string{ss.EffectiveNamespace() + "/" + secretbind.ValueSecretName(render.PersonKey("sub-alice")) + "/" + binding.ID: stored},
	}

	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	if errs := gap1076Egress(t, r.api.Policy(alice), provider, "eng-web", req); len(errs) > 0 {
		t.Fatalf("the egress could not fetch the bound secret: %v", errs)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("api.github.com request Authorization = %q, want the github template's Basic form", got)
	}

	other, _ := http.NewRequest(http.MethodGet, "https://gitlab.com/api/v4/user", nil)
	if errs := gap1076Egress(t, r.api.Policy(alice), provider, "eng-web", other); len(errs) > 0 || other.Header.Get("Authorization") != "" {
		t.Fatalf("an unbound host got a credential: %q %v", other.Header.Get("Authorization"), errs)
	}
	bobs, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	if errs := gap1076Egress(t, r.api.Policy(bob), provider, "eng-web", bobs); len(errs) > 0 || bobs.Header.Get("Authorization") != "" {
		t.Fatalf("another person's actor got alice's credential: %q %v", bobs.Header.Get("Authorization"), errs)
	}
}

// --- consolidated from r12_gap0295_test.go ---

// Scoped listing (no global viewer role): a launcher atespace removed from
// config.yaml must take DefenseClaw's policy off its running actors (the
// docs say so), not leave the old policy and report them deleted.
func TestGAP0295ScopedLauncherRemovalDropsPolicy(t *testing.T) {
	r := newLiveRig(t)
	r.api.Err = func(method, key string) error {
		if method == "ListActors" && key == "" {
			return status.Error(codes.PermissionDenied, "no global viewer")
		}
		return nil
	}
	a := r.actor("eng-web", "alice-1", ateapi.ActorStateRunning, "sub-alice")
	ref := ateapi.RefOf(a.GetMetadata())
	r.pass()
	if !r.policyHas(ref, j9Host) {
		t.Fatal("baseline: host not allowed")
	}
	r.cm.set("v2", j9Config(func(c *config.Config) { c.Substrate.LauncherAtespaces = map[string][]string{"eng": {"eng-other"}} }))
	r.clk.Add(configwatch.DefaultInterval)
	r.pass()
	r.pass()
	del := len(r.sink.Events(controller.EventDeleted))
	if p := r.api.Policy(ref); p != nil {
		t.Fatalf("R12: scoped mode: running actor in a removed launcher atespace keeps DefenseClaw's old policy (allows %s=%v); %d 'actor deleted' events for a running actor",
			j9Host, r.policyHas(ref, j9Host), del)
	}
	if del != 0 {
		t.Fatalf("R12: %d actor deleted events for a running actor", del)
	}
}

// --- consolidated from r12_gap0305_test.go ---

type scriptedSource struct {
	mu    sync.Mutex
	cur   *config.Config
	dig   string
	gen   uint64
	queue []configwatch.Change
}

func (s *scriptedSource) Current() (*config.Config, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur, s.dig
}

func (s *scriptedSource) Refresh(context.Context) configwatch.Change {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) == 0 {
		return configwatch.Change{Config: s.cur, Digest: s.dig, Gen: s.gen}
	}
	ch := s.queue[0]
	s.queue = s.queue[1:]
	if ch.Changed {
		s.cur, s.dig, s.gen = ch.Config, ch.Digest, ch.Gen
	}
	return ch
}

func TestGAP0305ReloadIsMonotonic(t *testing.T) {
	v1 := j9Config(nil)
	v2 := j9Config(func(c *config.Config) { c.Substrate.Egress.Allow = without(c.Substrate.Egress.Allow, j9Host) })
	src := &scriptedSource{cur: v1, dig: "d1"}
	// Caller B's Refresh returned early (A was reading) with d1; A's
	// Refresh then committed d2. A takes reloadMu first, B second.
	src.queue = []configwatch.Change{
		{Config: v2, Digest: "d2", Previous: "d1", Changed: true, Gen: 1}, // A
		{Config: v1, Digest: "d1", Gen: 0},                                // B: stale snapshot
	}
	r := newRig(t, func(cfg *config.Config, o *controller.Options) {
		*cfg = *v1
		o.Resolver = &controller.ConfigResolver{Config: v1}
		o.Config = src
		o.Live = func(c *config.Config) controller.Live {
			return controller.Live{Settings: controller.SettingsFromConfig(c), Secrets: controller.SecretsFromConfig(c),
				LauncherAtespaces: controller.LauncherSet(c), RequireAttestation: true, Templates: c.Substrate.Templates,
				Attestor: o.Attestor, Resolver: &controller.ConfigResolver{Config: c}, IdleSuspendAfter: 30 * time.Minute}
		}
	})
	r.pass() // A
	if d := r.ctl.Digest(); d != "d2" {
		t.Fatalf("A did not apply d2: %s", d)
	}
	r.pass() // B
	if d := r.ctl.Digest(); d != "d2" {
		cur, _ := src.Current()
		t.Fatalf("R12 delta: a stale Refresh snapshot rolled the controller back from d2 to %s while the watcher holds %q (removed host allowed again: %v)",
			d, "d2", len(cur.Substrate.Egress.Allow) == 1 && d == "d1")
	}
}

// TestGAP0305ConcurrentCreatesNeverRollBack: many create-path reloads racing
// a stream of tightenings end on the newest config (run with -race).
func TestGAP0305ConcurrentCreatesNeverRollBack(t *testing.T) {
	r := newLiveRig(t)
	a := r.actor("eng-web", "alice-1", ateapi.ActorStateSuspended, "sub-alice")
	ref := ateapi.RefOf(a.GetMetadata())
	for i := 2; i <= 6; i++ {
		raw := fmt.Sprintf("v%d", i)
		r.cm.set(raw, j9Config(func(c *config.Config) { c.Substrate.Egress.Allow = without(c.Substrate.Egress.Allow, j9Host) }))
		r.clk.Add(configwatch.DefaultInterval)
		var wg sync.WaitGroup
		for k := 0; k < 8; k++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := r.ctl.EnsurePolicy(context.Background(), ref); err != nil {
					t.Errorf("EnsurePolicy: %v", err)
				}
			}()
		}
		wg.Wait()
		if got, want := r.ctl.Digest(), configwatch.Digest([]byte(raw)); got != want {
			t.Fatalf("after %s the controller is on %s, not %s", raw, got, want)
		}
	}
}

// --- consolidated from r13_gap0392_test.go ---

func lastLagMS(t *testing.T, r *rig) int64 {
	t.Helper()
	ev := r.sink.Events(controller.EventPolicyWritten)
	if len(ev) == 0 {
		t.Fatal("no sandbox.policy.written event")
	}
	ms, ok := ev[len(ev)-1].Detail["policy_lag_ms"].(int64)
	if !ok {
		t.Fatalf("policy_lag_ms = %#v", ev[len(ev)-1].Detail["policy_lag_ms"])
	}
	return ms
}

// GAP-0392: policy_lag_ms of a rewrite is the time from the change (as the
// controller saw it) to the write, not the actor's age.
func TestGAP0392PolicyLagIsFromTheChangeNotTheActorAge(t *testing.T) {
	r := newLiveRig(t)
	a := r.actor("eng-web", "alice-1", ateapi.ActorStateRunning, "sub-alice")
	ref := ateapi.RefOf(a.GetMetadata())
	r.pass()
	if got := lastLagMS(t, r.rig); got != 0 {
		t.Fatalf("first policy: policy_lag_ms = %d, want 0 (written on the pass that saw the actor)", got)
	}

	// A config change an hour into the actor's life: written on the pass
	// that applies it.
	r.clk.Add(time.Hour)
	r.cm.set("v2", j9Config(func(c *config.Config) { c.Substrate.Egress.Allow = without(c.Substrate.Egress.Allow, j9Host) }))
	r.pass()
	if got := lastLagMS(t, r.rig); got != 0 {
		t.Fatalf("config change: policy_lag_ms = %d, want 0 (the actor age is %s)", got, time.Hour)
	}

	// A foreign change, reverted on the next pass.
	r.clk.Add(time.Hour)
	if err := r.api.ForeignSetPolicy(ref, nil); err != nil {
		t.Fatal(err)
	}
	r.pass()
	if got := lastLagMS(t, r.rig); got != 0 {
		t.Fatalf("revert: policy_lag_ms = %d, want 0", got)
	}

	// A config change whose first write fails: the lag runs from when the
	// change was applied to the write that lands.
	r.clk.Add(time.Hour)
	failing := true
	r.api.Err = func(method, _ string) error {
		if failing && method == "UpdateActorEgressPolicy" {
			return errors.New("unavailable")
		}
		return nil
	}
	r.cm.set("v1", nil)
	r.clk.Add(configwatch.DefaultInterval)
	_ = r.ctl.Reconcile(context.Background())
	failing = false
	r.clk.Add(30 * time.Second)
	r.pass()
	if !r.policyHas(ref, j9Host) {
		t.Fatal("the restored host is not in the policy")
	}
	if got := lastLagMS(t, r.rig); got != 30_000 {
		t.Fatalf("retried write: policy_lag_ms = %d, want 30000", got)
	}
}

// --- consolidated from r13_gap0400_test.go ---

// GAP-0400 (runbook J24): a policy another writer deletes is a foreign
// change like an edit. It is restored, it is a foreign_rule row, and three
// in the window mark policy_conflict (deny-only), as edits do.
func TestGAP0400DeletedPolicyCountsAsAForeignChange(t *testing.T) {
	r := newRig(t, nil)
	a := r.actor("eng-web", "alice-1", ateapi.ActorStateRunning, "sub-alice")
	ref := ateapi.RefOf(a.GetMetadata())
	r.pass()
	want := r.api.Policy(ref)
	if len(r.sink.Events(controller.EventForeignRule)) != 0 {
		t.Fatal("the first policy is a foreign change")
	}
	deny, err := render.DenyOnly(controller.SettingsFromConfig(r.cfg))
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		r.clk.Add(time.Minute)
		if _, err := r.api.DeleteActorEgressPolicy(context.Background(), ref, nil); err != nil {
			t.Fatal(err)
		}
		r.pass()
		exp := want
		if i == 3 {
			exp = deny
		}
		if got := r.api.Policy(ref); got == nil || !render.Equal(got, exp) {
			t.Fatalf("delete %d: policy = %v", i, got.GetRules())
		}
		fr := r.sink.Events(controller.EventForeignRule)
		if len(fr) != i {
			t.Fatalf("delete %d: foreign_rule events = %d, want %d", i, len(fr), i)
		}
		if d := fr[i-1].Detail; d["deleted"] != true || d["reverts_in_window"] != i {
			t.Fatalf("delete %d: foreign_rule detail = %v", i, d)
		}
	}
	conf := r.sink.Events(controller.EventPolicyConflict)
	if len(conf) != 1 || conf[0].Severity != controller.SeverityAlert {
		t.Fatalf("policy_conflict events = %+v", conf)
	}
}

// --- consolidated from r13_gap0425_test.go ---

// GAP-0425 (PLAN E17): DefenseClaw makes no forks, so a fork found in a
// launcher atespace (kubectl ate as a cluster administrator) was made
// outside DefenseClaw: sandbox.fork says forked_by unknown with no person,
// and the fork is refused like an actor created there outside DefenseClaw
// (foreign_actor, no policy).
func TestGAP0425ForkMadeOutsideDefenseClawIsNotItsOwn(t *testing.T) {
	r := newRig(t, nil)
	parent := r.actor("eng-web", "alice-1", ateapi.ActorStateSuspended, "sub-alice")
	r.pass()
	child, err := r.api.Fork(ateapi.RefOf(parent.GetMetadata()), "t1", "alice-1-fork")
	if err != nil {
		t.Fatal(err)
	}
	cref, uid := ateapi.RefOf(child.GetMetadata()), child.GetMetadata().GetUid()
	r.pass()
	r.pass()
	fk := r.sink.Events(controller.EventFork)
	if len(fk) != 1 || fk[0].ActorUID != uid || fk[0].Detail["forked_by"] != controller.ForkedByUnknown || fk[0].Detail["person_bound"] != false {
		t.Fatalf("fork events = %+v", fk)
	}
	if r.api.Policy(cref) != nil {
		t.Fatal("a fork made outside DefenseClaw in a launcher atespace got a policy")
	}
	fa := r.sink.Events(controller.EventForeignActor)
	if len(fa) != 1 || fa[0].ActorUID != uid || fa[0].Signal == nil || fa[0].Signal.SignalID != controller.SignalForeignActor {
		t.Fatalf("foreign_actor events = %+v", fa)
	}
	if reg, ok, _ := r.reg.Get(context.Background(), "eng-web", uid); ok && reg.Person != "" {
		t.Fatalf("the fork is bound to its parent's person: %+v", reg)
	}
}
