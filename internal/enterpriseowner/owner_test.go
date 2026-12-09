// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterpriseowner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
)

// ownerConfig is the rendered shape: engineering
// (1, overlay eng-strict), contractors (2, no overlay), interns (3, overlay
// interns), and the default profile.
func ownerConfig() *config.Config {
	cfg := &config.Config{DeploymentMode: "managed_enterprise"}
	cfg.Enterprise.Profile = "standalone"
	cfg.Enterprise.OwnerSelection = config.EnterpriseOwnerSelectionConfig{Population: "enrolled", Overlays: map[string]string{
		"eng-strict": "policies/machine/eng-strict.yaml", "interns": "policies/machine/interns.yaml",
	}}
	cfg.Guardrail.ProfileSelection = "priority"
	cfg.Guardrail.DefaultProfile = "default"
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"default":     {},
		"engineering": {Priority: 1, MachineOverlay: "eng-strict"},
		"contractors": {Priority: 2},
		"interns":     {Priority: 3, MachineOverlay: "interns"},
	}
	return cfg
}

// fakeMatcher answers by account ID.
type fakeMatcher map[string]fakeAnswer

type fakeAnswer struct {
	profiles  []string
	uncertain bool
	err       error
}

func (f fakeMatcher) Match(_ context.Context, account Account) (Match, error) {
	a := f[account.ID]
	return Match{Profiles: a.profiles, Uncertain: a.uncertain}, a.err
}

var testBundle = &enterprisebundle.Ref{BundleID: "b-01HZZZZZZZZZZZZZZZZZZZZZZZ", Version: 7, ManifestSHA256: strings.Repeat("a", 64)}

func resolve(t *testing.T, population []Account, m Matcher, previous *enterprisebundle.OwnerState) *enterprisebundle.OwnerState {
	t.Helper()
	st := Resolve(context.Background(), Input{
		Config: ownerConfig(), Bundle: testBundle, Population: population, PopulationKnown: true,
		Matcher: m, Previous: previous, Now: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC), Reason: enterprisebundle.OwnerReasonBundleApply,
	})
	if err := st.Validate(); err != nil {
		t.Fatalf("decision does not validate: %v (%+v)", err, st)
	}
	return st
}

func TestNoMatchingProfileIsTheDefault(t *testing.T) {
	st := resolve(t, []Account{{ID: "1001", Name: "alice"}}, fakeMatcher{"1001": {}}, nil)
	if st.Owner != "" || st.Overlay != "" || st.Provisional || st.Uncertain != 0 || st.Retry != nil {
		t.Fatalf("decision = %+v, want the default (no owner, no overlay), definitive", st)
	}
}

func TestNoEnrolledUsersIsTheDefault(t *testing.T) {
	st := resolve(t, nil, fakeMatcher{}, nil)
	if st.Owner != "" || st.Overlay != "" || st.Provisional || st.Enrolled != 0 {
		t.Fatalf("decision = %+v, want the default for a machine with nobody enrolled", st)
	}
}

func TestSeveralUsersTakeTheBestPriority(t *testing.T) {
	population := []Account{{ID: "1001"}, {ID: "1002"}, {ID: "1003"}}
	m := fakeMatcher{"1001": {profiles: []string{"interns"}}, "1002": {profiles: []string{"contractors", "engineering"}}, "1003": {}}
	st := resolve(t, population, m, nil)
	if st.Owner != "engineering" || st.Overlay != "eng-strict" || st.Provisional || st.Enrolled != 3 {
		t.Fatalf("decision = %+v, want engineering (priority 1) with eng-strict", st)
	}
	// A profile without an overlay owns the machine with config.yaml's
	// own settings.
	st = resolve(t, population[:1], fakeMatcher{"1001": {profiles: []string{"contractors", "interns"}}}, nil)
	if st.Owner != "contractors" || st.Overlay != "" {
		t.Fatalf("decision = %+v, want contractors with no overlay", st)
	}
	// The default profile never owns the machine, even when an assignment
	// names it.
	st = resolve(t, population[:1], fakeMatcher{"1001": {profiles: []string{"default"}}}, nil)
	if st.Owner != "" {
		t.Fatalf("decision = %+v, want no owner", st)
	}
}

// A lookup failure keeps the current owner: machine settings are never
// lowered because the directory did not answer.
func TestLookupFailureIsSticky(t *testing.T) {
	previous := &enterprisebundle.OwnerState{SchemaVersion: 1, BundleID: testBundle.BundleID, BundleVersion: 6, ManifestSHA256: strings.Repeat("b", 64),
		Owner: "engineering", Overlay: "eng-strict", Reason: enterprisebundle.OwnerReasonBundleApply, Enrolled: 2}
	population := []Account{{ID: "1001"}, {ID: "1002"}}
	m := fakeMatcher{"1001": {profiles: []string{"interns"}}, "1002": {err: errors.New("sssd: timed out")}}
	st := resolve(t, population, m, previous)
	if st.Owner != "engineering" || st.Overlay != "eng-strict" || st.Provisional || st.Uncertain != 1 {
		t.Fatalf("decision = %+v, want the kept engineering owner, definitive, one uncertain", st)
	}
	if st.Retry == nil || st.Retry.Attempts != 1 {
		t.Fatalf("an uncertain decision is retried with backoff, got %+v", st.Retry)
	}
	// An uncertain group fact is uncertainty too.
	m["1002"] = fakeAnswer{uncertain: true}
	if st := resolve(t, population, m, previous); st.Owner != "engineering" || st.Uncertain != 1 {
		t.Fatalf("decision = %+v, want engineering kept", st)
	}
	// A proven higher-ranked owner still raises the machine at once.
	previous.Owner, previous.Overlay = "interns", "interns"
	m["1001"] = fakeAnswer{profiles: []string{"engineering"}}
	if st := resolve(t, population, m, previous); st.Owner != "engineering" || !st.Provisional {
		t.Fatalf("decision = %+v, want engineering raised and provisional while one account is uncertain", st)
	}
	// An unreadable population keeps the owner too.
	st = Resolve(context.Background(), Input{Config: ownerConfig(), Bundle: testBundle, Matcher: m, Previous: previous,
		Reason: enterprisebundle.OwnerReasonOwnerChange})
	if st.Owner != "interns" || st.PopulationDigest != "" {
		t.Fatalf("unknown population decision = %+v, want interns kept and no digest", st)
	}
}

// A first decision without facts is the best proven owner (the default when
// nothing is proven), provisional and retried.
func TestFirstInstallWithoutFactsIsProvisional(t *testing.T) {
	st := resolve(t, []Account{{ID: "1001"}}, fakeMatcher{"1001": {err: errors.New("no directory")}}, nil)
	if st.Owner != "" || st.Overlay != "" || !st.Provisional || st.Uncertain != 1 || st.Retry == nil {
		t.Fatalf("decision = %+v, want the provisional default", st)
	}
	retry := resolve(t, []Account{{ID: "1001"}}, fakeMatcher{"1001": {err: errors.New("no directory")}}, st)
	if !retry.Provisional || retry.Retry.Attempts != 2 {
		t.Fatalf("second attempt = %+v, want provisional and attempt 2", retry)
	}
	at, _ := time.Parse(time.RFC3339Nano, retry.Retry.NotBefore)
	if want := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC).Add(2 * BackoffMin); !at.Equal(want) {
		t.Fatalf("retry not before %s, want %s", at, want)
	}
	// Once the directory answers, the decision is definitive.
	done := resolve(t, []Account{{ID: "1001"}}, fakeMatcher{"1001": {profiles: []string{"interns"}}}, retry)
	if done.Owner != "interns" || done.Provisional || done.Retry != nil {
		t.Fatalf("answered decision = %+v, want definitive interns", done)
	}
}

func TestOffWhenNotPriorityOrNoOverlays(t *testing.T) {
	cfg := ownerConfig()
	cfg.Guardrail.ProfileSelection = "strictest"
	st := Resolve(context.Background(), Input{Config: cfg, Bundle: testBundle, PopulationKnown: true,
		Population: []Account{{ID: "1"}}, Matcher: fakeMatcher{"1": {profiles: []string{"engineering"}}}, Reason: enterprisebundle.OwnerReasonBundleApply})
	if st.Owner != "" || st.Enrolled != 0 || Enabled(cfg) {
		t.Fatalf("strictest: %+v, want nothing resolved", st)
	}
	cfg = ownerConfig()
	cfg.Enterprise.OwnerSelection.Overlays = nil
	if Enabled(cfg) {
		t.Fatal("owner selection must be off without overlays")
	}
}

func TestBackoffDoublesToAnHour(t *testing.T) {
	for attempt, want := range map[int]time.Duration{0: time.Minute, 1: time.Minute, 2: 2 * time.Minute, 3: 4 * time.Minute, 7: time.Hour, 100: time.Hour} {
		if got := Backoff(attempt); got != want {
			t.Errorf("Backoff(%d) = %s, want %s", attempt, got, want)
		}
	}
	now := time.Now()
	st := &enterprisebundle.OwnerState{Retry: &enterprisebundle.OwnerRetry{Attempts: 1, NotBefore: now.Add(time.Minute).Format(time.RFC3339Nano)}}
	if RetryDue(st, now) || !RetryDue(st, now.Add(2*time.Minute)) || !RetryDue(nil, now) {
		t.Fatal("RetryDue does not follow not_before")
	}
}

// The population digest names nobody and does not depend on order.
func TestPopulationDigestNamesNobody(t *testing.T) {
	a := PopulationDigest([]Account{{ID: "1001", Name: "alice"}, {ID: "1002", Name: "bob"}})
	b := PopulationDigest([]Account{{ID: "1002", Name: "bob"}, {ID: "1001", Name: "alice"}, {ID: "1001"}})
	if a != b || !strings.HasPrefix(a, "sha256:") || strings.Contains(a, "alice") {
		t.Fatalf("digests %s and %s", a, b)
	}
	if a == PopulationDigest([]Account{{ID: "1001"}}) {
		t.Fatal("another population digests the same")
	}
}

func TestEnrolledAccountsFromTheTargetsManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.yaml")
	if accounts, known, err := EnrolledAccounts(path, nil); err != nil || !known || len(accounts) != 0 {
		t.Fatalf("missing manifest = %v %v %v, want an empty known population", accounts, known, err)
	}
	uid1, uid2 := 1001, 1002
	off := false
	manifest := enterprisehooks.Manifest{Version: 1, Targets: []enterprisehooks.ManifestTarget{
		{User: "alice", UID: &uid1, Connector: "codex"},
		{User: "alice", UID: &uid1, Connector: "claudecode"},
		{User: "bob", UID: &uid2, Connector: "codex", Enabled: &off},
		{User: "carol", SID: "S-1-5-21-1-2-3-1001", Connector: "codex"},
	}}
	got := ManifestAccounts(manifest)
	if len(got) != 2 || got[0].ID != "1001" || got[1].ID != "S-1-5-21-1-2-3-1001" {
		t.Fatalf("ManifestAccounts = %+v, want alice once and carol; bob's row is disabled", got)
	}
	if err := os.WriteFile(path, []byte("version: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, known, err := EnrolledAccounts(path, nil); known || err == nil {
		t.Fatalf("an unreadable manifest must be unknown, got known=%v err=%v", known, err)
	}
}
