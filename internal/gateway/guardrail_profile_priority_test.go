// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// priorityTestPlatform is identityTestPlatforms' Linux entry with the SSSD
// provider, whose accounts are keyed (an incarnation the proven store
// keeps).
func priorityTestPlatform() (identityTestPlatform, identityTestProvider) {
	p := identityTestPlatforms[0]
	return p, p.providers[1]
}

// priorityTestConfig ranks tooling (laxer, block at HIGH) above strict
// (block at LOW); watch is the default profile and has no priority.
func priorityTestConfig(selection string, assignments ...config.ProfileAssignment) *config.Config {
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "observe"
	cfg.Guardrail.ProfileSelection = selection
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"strict":  {Mode: "action", BlockAt: "LOW"},
		"tooling": {Mode: "action", BlockAt: "HIGH"},
		"watch":   {Mode: "observe"},
	}
	if selection == config.ProfileSelectionPriority {
		cfg.Guardrail.Profiles["strict"] = config.GuardrailProfile{Mode: "action", BlockAt: "LOW", Priority: 2}
		cfg.Guardrail.Profiles["tooling"] = config.GuardrailProfile{Mode: "action", BlockAt: "HIGH", Priority: 1}
	}
	cfg.Guardrail.ProfileAssignments = assignments
	cfg.Guardrail.DefaultProfile = "watch"
	return cfg
}

func priorityTestSet(t *testing.T, cfg *config.Config) *guardrailProfileSet {
	t.Helper()
	set, err := newGuardrailProfileSet(cfg, nil, true)
	if err != nil || set == nil {
		t.Fatalf("profile set: %v", err)
	}
	return set
}

func groupAssignment(profile, group string) config.ProfileAssignment {
	return config.ProfileAssignment{Profile: profile, Match: config.ProfileMatch{Groups: []string{group}}}
}

func userAssignment(profile, user string) config.ProfileAssignment {
	return config.ProfileAssignment{Profile: profile, Match: config.ProfileMatch{Users: []string{user}}}
}

// Priority picks the matching profile with the lowest priority number, even
// when it is laxer; strictest keeps the strictest one.
func TestPrioritySelectionPicksTheHighestRankedMatch(t *testing.T) {
	p, provider := priorityTestPlatform()
	subject := identityTestSubject(p, provider, stateProven, true)
	assignments := []config.ProfileAssignment{groupAssignment("strict", p.group), userAssignment("tooling", p.id)}

	priority := priorityTestSet(t, priorityTestConfig(config.ProfileSelectionPriority, assignments...))
	got := priority.matchUncached(&subject, subjectSourcePeerCredentials, "", "")
	if got.Name != "tooling" || got.Refused != "" || got.Selection != config.ProfileSelectionPriority {
		t.Fatalf("priority decision = %+v, want tooling (priority 1) and selection priority", got)
	}
	if got.Assignment != 2 || got.Match != profileMatchUser {
		t.Fatalf("priority decision assignment/match = %d/%s, want the tooling users assignment", got.Assignment, got.Match)
	}
	if !reflect.DeepEqual(got.Candidates, []string{"strict", "tooling"}) {
		t.Fatalf("candidates = %v, want both matching profiles for explain", got.Candidates)
	}
	if len(got.provenMembers) != 0 {
		t.Fatalf("priority scans only the chosen profile's rules, got members %v", got.provenMembers)
	}

	strictest := priorityTestSet(t, priorityTestConfig("", assignments...))
	if got := strictest.matchUncached(&subject, subjectSourcePeerCredentials, "", ""); got.Name != "strict" || got.Selection != "" {
		t.Fatalf("strictest decision = %+v, want strict and no selection mark", got)
	}
}

func TestPrioritySelectionDefaults(t *testing.T) {
	p, provider := priorityTestPlatform()
	set := priorityTestSet(t, priorityTestConfig(config.ProfileSelectionPriority, groupAssignment("strict", "nobody-group")))
	subject := identityTestSubject(p, provider, stateProven, true)
	if got := set.matchUncached(&subject, subjectSourcePeerCredentials, "", ""); got.Name != "watch" || got.Match != profileMatchDefault || got.Refused != "" {
		t.Fatalf("no matching profile = %+v, want the default profile", got)
	}
	if got := set.matchUncached(nil, "", "", ""); got.Name != "watch" || got.Match != profileMatchDefaultUnverified {
		t.Fatalf("unverified caller = %+v, want default_unverified", got)
	}
}

// A "maybe" ranked above the best "yes" is uncertainty: without a proven
// profile for the account the request is refused, naming the missing fact.
func TestPrioritySelectionRefusesAHigherRankedMaybe(t *testing.T) {
	p, provider := priorityTestPlatform()
	// strict (priority 2) matches by uid; tooling (priority 1) needs the
	// groups the lookup did not give.
	set := priorityTestSet(t, priorityTestConfig(config.ProfileSelectionPriority,
		userAssignment("strict", p.id), groupAssignment("tooling", p.group)))
	subject := identityTestSubject(p, provider, stateGroupsUnknown, true)
	got := set.matchUncached(&subject, subjectSourcePeerCredentials, "", "")
	if got.Refused == "" || !strings.Contains(strings.Join(got.Unproven, ","), "groups:") {
		t.Fatalf("decision = %+v, want a refusal naming the unproven groups", got)
	}
	if got.Selection != config.ProfileSelectionPriority {
		t.Fatalf("selection = %q", got.Selection)
	}
	// Telemetry keeps the refusal reason and never an inferred profile.
	tel := guardrailProfileTelemetryFromDecision(got)
	if _, ok := tel.Name.Get(); ok {
		t.Fatalf("a refused decision recorded profile %v", tel.Name)
	}
}

// A "maybe" ranked below the best "yes" changes nothing.
func TestPrioritySelectionIgnoresALowerRankedMaybe(t *testing.T) {
	p, provider := priorityTestPlatform()
	set := priorityTestSet(t, priorityTestConfig(config.ProfileSelectionPriority,
		userAssignment("tooling", p.id), groupAssignment("strict", p.group)))
	subject := identityTestSubject(p, provider, stateGroupsUnknown, true)
	got := set.matchUncached(&subject, subjectSourcePeerCredentials, "", "")
	if got.Name != "tooling" || got.Refused != "" || len(got.Unproven) != 0 {
		t.Fatalf("decision = %+v, want tooling with nothing unproven", got)
	}
}

// Any ranked "maybe" without a "yes" is uncertainty, never a silent default.
func TestPrioritySelectionNeverFallsSilentlyToTheDefault(t *testing.T) {
	p, provider := priorityTestPlatform()
	set := priorityTestSet(t, priorityTestConfig(config.ProfileSelectionPriority, groupAssignment("tooling", p.group)))
	subject := identityTestSubject(p, provider, stateGroupsUnknown, true)
	got := set.matchUncached(&subject, subjectSourcePeerCredentials, "", "")
	if got.Refused == "" {
		t.Fatalf("decision = %+v, want a refusal", got)
	}
}

// With a profile proven for the account incarnation, the outage keeps it
// (provenProfileStore) instead of refusing.
func TestPrioritySelectionKeepsTheLastProvenProfileInAnOutage(t *testing.T) {
	p, provider := priorityTestPlatform()
	set := priorityTestSet(t, priorityTestConfig(config.ProfileSelectionPriority,
		userAssignment("strict", p.id), groupAssignment("tooling", p.group)))
	proven := identityTestSubject(p, provider, stateProven, true)
	first := set.matchUncached(&proven, subjectSourcePeerCredentials, "", "")
	if first.Name != "tooling" || first.Refused != "" {
		t.Fatalf("proven decision = %+v, want tooling", first)
	}
	outage := identityTestSubject(p, provider, stateGroupsUnknown, true)
	got := set.matchUncached(&outage, subjectSourcePeerCredentials, "", "")
	if got.Name != "tooling" || got.Refused != "" || got.Match != profileMatchDefaultLookupFailed || len(got.Unproven) == 0 {
		t.Fatalf("outage decision = %+v, want the last proven tooling, unproven, not refused", got)
	}
}

func TestPrioritySelectionKeepsProvenDefaultInSameConnectorOutage(t *testing.T) {
	p, provider := priorityTestPlatform()
	set := priorityTestSet(t, priorityTestConfig(config.ProfileSelectionPriority,
		groupAssignment("tooling", p.group)))
	proven := identityTestSubject(p, provider, stateProven, false)
	if got := set.matchUncached(&proven, subjectSourcePeerCredentials, "codex", ""); got.Name != "watch" || got.Refused != "" {
		t.Fatalf("proven decision = %+v, want default", got)
	}
	outage := identityTestSubject(p, provider, stateGroupsUnknown, false)
	got := set.matchUncached(&outage, subjectSourcePeerCredentials, "codex", "")
	if got.Name != "watch" || got.Refused != "" || len(got.Unproven) == 0 {
		t.Fatalf("outage decision = %+v, want last proven default with unknown groups", got)
	}
}

func TestPrioritySelectionDoesNotReuseAnotherConnectorProof(t *testing.T) {
	p, provider := priorityTestPlatform()
	set := priorityTestSet(t, priorityTestConfig(config.ProfileSelectionPriority,
		config.ProfileAssignment{Profile: "strict", Match: config.ProfileMatch{Users: []string{p.id}}},
		config.ProfileAssignment{Profile: "tooling", Match: config.ProfileMatch{Groups: []string{p.group}, Connectors: []string{"codex"}}},
	))
	proven := identityTestSubject(p, provider, stateProven, false)
	if got := set.matchUncached(&proven, subjectSourcePeerCredentials, "claudecode", ""); got.Name != "strict" || got.Refused != "" {
		t.Fatalf("other connector decision = %+v, want strict", got)
	}
	outage := identityTestSubject(p, provider, stateGroupsUnknown, true)
	got := set.matchUncached(&outage, subjectSourcePeerCredentials, "codex", "")
	if got.Refused == "" || len(got.Unproven) == 0 {
		t.Fatalf("outage decision = %+v, want refusal until codex group is proven", got)
	}
}

func TestPrioritySelectionKeepsEachConnectorProofAcrossOutage(t *testing.T) {
	p, provider := priorityTestPlatform()
	set := priorityTestSet(t, priorityTestConfig(config.ProfileSelectionPriority,
		groupAssignment("tooling", p.group)))
	proven := identityTestSubject(p, provider, stateProven, true)
	for _, connector := range []string{"codex", "claudecode"} {
		if got := set.matchUncached(&proven, subjectSourcePeerCredentials, connector, ""); got.Name != "tooling" || got.Refused != "" {
			t.Fatalf("%s proven decision = %+v, want tooling", connector, got)
		}
	}
	outage := identityTestSubject(p, provider, stateGroupsUnknown, true)
	for _, connector := range []string{"codex", "claudecode"} {
		got := set.matchUncached(&outage, subjectSourcePeerCredentials, connector, "")
		if got.Name != "tooling" || got.Refused != "" || len(got.Unproven) == 0 {
			t.Fatalf("%s outage decision = %+v, want its own proven tooling", connector, got)
		}
	}
}

// A proven profile from another connector is not evidence that it still
// applies when a new request proves a different profile and leaves a better
// ranked group assignment unresolved.
func TestPrioritySelectionRefusesStaleProvenProfileAcrossConnector(t *testing.T) {
	p, provider := priorityTestPlatform()
	set := priorityTestSet(t, priorityTestConfig(config.ProfileSelectionPriority,
		config.ProfileAssignment{Profile: "strict", Match: config.ProfileMatch{Users: []string{p.id}, Connectors: []string{"codex"}}},
		config.ProfileAssignment{Profile: "tooling", Match: config.ProfileMatch{Groups: []string{p.group}, Connectors: []string{"codex"}}},
	))
	proven := identityTestSubject(p, provider, stateProven, false)
	first := set.matchUncached(&proven, subjectSourcePeerCredentials, "claudecode", "")
	if first.Name != "watch" || first.Refused != "" {
		t.Fatalf("first decision = %+v, want proven default", first)
	}
	outage := identityTestSubject(p, provider, stateGroupsUnknown, true)
	got := set.matchUncached(&outage, subjectSourcePeerCredentials, "codex", "")
	if got.Refused == "" || len(got.Unproven) == 0 {
		t.Fatalf("outage decision = %+v, want refusal while higher-ranked group is unknown", got)
	}
}

// Strictest stays exactly as it was: an unset guardrail.profile_selection
// and an explicit strictest decide byte for byte alike, also across
// uncertain and refused passes, and carry no selection mark.
func TestStrictestSelectionIsUnchanged(t *testing.T) {
	p, provider := priorityTestPlatform()
	assignmentSets := [][]config.ProfileAssignment{
		{groupAssignment("strict", p.group), userAssignment("tooling", p.id)},
		{userAssignment("strict", p.id), groupAssignment("tooling", p.group)},
		{groupAssignment("tooling", p.group)},
		{groupAssignment("strict", "nobody-group")},
	}
	states := []string{stateProven, stateGroupsUnknown, stateUnknown, stateGroupsUnproven}
	for i, assignments := range assignmentSets {
		unset := priorityTestSet(t, priorityTestConfig("", assignments...))
		explicit := priorityTestSet(t, priorityTestConfig(config.ProfileSelectionStrictest, assignments...))
		for _, state := range states {
			for _, inGroup := range []bool{true, false} {
				a := identityTestSubject(p, provider, state, inGroup)
				b := identityTestSubject(p, provider, state, inGroup)
				da := unset.matchUncached(&a, subjectSourcePeerCredentials, "", "")
				db := explicit.matchUncached(&b, subjectSourcePeerCredentials, "", "")
				if !reflect.DeepEqual(da, db) {
					t.Fatalf("assignments %d, %s, in group %t: unset %+v != strictest %+v", i, state, inGroup, da, db)
				}
				if da.Selection != "" {
					t.Fatalf("strictest decision carries selection %q", da.Selection)
				}
				if tel := guardrailProfileTelemetryFromDecision(da); tel.Selection.IsPresent() {
					t.Fatal("strictest telemetry carries a selection attribute")
				}
			}
		}
	}
}

func TestPrioritySelectionTelemetryNamesTheRule(t *testing.T) {
	p, provider := priorityTestPlatform()
	set := priorityTestSet(t, priorityTestConfig(config.ProfileSelectionPriority, userAssignment("tooling", p.id)))
	subject := identityTestSubject(p, provider, stateProven, true)
	tel := guardrailProfileTelemetryFromDecision(set.matchUncached(&subject, subjectSourcePeerCredentials, "", ""))
	if got, _ := tel.Selection.Get(); got != "priority" {
		t.Fatalf("telemetry selection = %q, want priority", got)
	}
	if got, _ := tel.Name.Get(); got != "tooling" {
		t.Fatalf("telemetry profile = %q, want tooling", got)
	}
}

// The per-request pick stays one in-memory pass over the assignments under
// either rule (the hook hot path is unchanged).
func BenchmarkSelectProfile(b *testing.B) {
	p, provider := priorityTestPlatform()
	assignments := []config.ProfileAssignment{groupAssignment("strict", p.group), userAssignment("tooling", p.id)}
	for _, selection := range []string{config.ProfileSelectionStrictest, config.ProfileSelectionPriority} {
		b.Run(selection, func(b *testing.B) {
			set, err := newGuardrailProfileSet(priorityTestConfig(selection, assignments...), nil, true)
			if err != nil {
				b.Fatal(err)
			}
			subject := identityTestSubject(p, provider, stateProven, true)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = set.matchUncached(&subject, subjectSourcePeerCredentials, "", "")
			}
		})
	}
}
