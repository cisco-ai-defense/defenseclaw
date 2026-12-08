// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/routing/engine"
	"github.com/defenseclaw/defenseclaw/internal/routingadmin"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// The verified group lists of one AD account (eng1 of dclab.test, NetBIOS
// DCLAB) as each OS gives them (rel-1-0-10:GAP-1124).
var (
	gap1124Domains = groupDomains{netbios: "DCLAB", dns: "dclab.test"}
	gap1124Lists   = map[string][]string{
		"linux sssd":    {"dcad-r102-eng1@dclab.test", "dc-r102-devs@dclab.test", "domain users@dclab.test"},
		"macos":         {"staff", "DCLAB\\Domain Users", "DCLAB\\dc-r102-devs"},
		"windows names": {"S-1-5-21-1-2-3-513", "DCLAB\\Domain Users", "S-1-5-21-1-2-3-1104", "DCLAB\\dc-r102-devs"},
	}
)

// One AD group written name@domain, DOMAIN\name or with the DNS domain as
// prefix selects the account on every OS, whatever form the OS lists.
func TestSubjectGroupsFoldOneGroupAcrossOSForms(t *testing.T) {
	for os, list := range gap1124Lists {
		for _, want := range []string{"dc-r102-devs@dclab.test", `DCLAB\dc-r102-devs`, `dclab\DC-R102-DEVS`, "DC-R102-Devs@DCLAB.TEST.",
			`dclab.test\dc-r102-devs`, "dc-r102-devs@DCLAB"} {
			if !(&subjectGroups{list: list, domains: gap1124Domains}).has(want) {
				t.Errorf("%s: %q does not select the account in DCLAB\\dc-r102-devs", os, want)
			}
		}
		for _, want := range []string{"dc-r102-dev@dclab.test", `DCLAB\dc-r102-devs2`, "dc-r102-devs@dclab.test.evil.example", `EVIL\dc-r102-devs`} {
			if (&subjectGroups{list: list, domains: gap1124Domains}).has(want) {
				t.Errorf("%s: %q selects the account", os, want)
			}
		}
	}
	// A bare name matches the name part of an own-domain qualified group
	// on either Unix spelling, as well as an exact bare group.
	if !(&subjectGroups{list: gap1124Lists["macos"], domains: gap1124Domains}).has("dc-r102-devs") {
		t.Error("macOS: a bare name selects DOMAIN\\name")
	}
}

func TestBareGroupUsesOnlyVerifiedSubjectDomain(t *testing.T) {
	for _, listed := range []string{`DCLAB\Team`, `dclab.test\TEAM`, "team@DCLAB.TEST"} {
		if !(&subjectGroups{list: []string{listed}, domains: gap1124Domains}).has("tEaM") {
			t.Errorf("bare group did not match own domain group %q", listed)
		}
	}
	for _, listed := range []string{`TRUST\Team`, "team@trust.test"} {
		if (&subjectGroups{list: []string{listed}, domains: gap1124Domains}).has("Team") {
			t.Errorf("bare group matched trusted domain group %q", listed)
		}
	}
	if (&subjectGroups{list: []string{"team@dclab.test"}}).has("team") {
		t.Fatal("unverified domain matched a bare group")
	}
}

func TestBareGroupAliasCannotSatisfyASIDSelector(t *testing.T) {
	const sidShapedName = "S-1-5-21-4-5-6-5000"
	listed := []string{`DCLAB\` + sidShapedName}
	if (&subjectGroups{list: listed, domains: gap1124Domains}).has(sidShapedName) {
		t.Fatal("Unix SID selector matched a group named like a SID")
	}
	sids := newProfileGroupSIDs([]config.ProfileAssignment{{Match: config.ProfileMatch{Groups: []string{"team"}}}},
		func(string) (string, error) { return sidShapedName, nil }, time.Second)
	if (&subjectGroups{list: listed, domains: gap1124Domains, sids: sids, accountSID: "S-1-5-21-4-5-6-1100"}).has("team") {
		t.Fatal("Windows SID selector matched a bare alias instead of a token SID")
	}
}

func TestRemoteWindowsSubjectUsesVerifiedDomainWithoutGroupSID(t *testing.T) {
	const accountSID = "S-1-5-21-1-2-3-1100"
	const ownGroupSID = "S-1-5-21-1-2-3-5000"
	for _, spelling := range []string{`DCLAB\Team`, "tEaM@DcLaB.TeSt"} {
		groups := &subjectGroups{accountSID: accountSID, domains: gap1124Domains,
			list: []string{ownGroupSID, spelling}}
		if !groups.has("TEAM") || !groups.has(ownGroupSID) || !groups.has(spelling) {
			t.Errorf("remote Windows subject lost own-domain or exact group %q", spelling)
		}
	}
	for _, listed := range [][]string{{ownGroupSID, `TRUST\Team`}, {ownGroupSID, "Team@trust.test"}, {ownGroupSID, "Team"}} {
		if (&subjectGroups{accountSID: accountSID, domains: gap1124Domains, list: listed}).has("Team") {
			t.Fatalf("remote Windows subject selected an unproved group from %q", listed)
		}
	}
	if (&subjectGroups{accountSID: accountSID, list: []string{`DCLAB\Team`}}).has("Team") {
		t.Fatal("unverified domain selected a remote Windows group")
	}
}

func TestQualifiedTrustedDomainKeepsTrailingDot(t *testing.T) {
	groups := &subjectGroups{list: []string{"team@trust.example."}, domains: gap1124Domains}
	if !groups.has("team@TRUST.EXAMPLE") || groups.has("team") {
		t.Fatal("trailing-dot spelling was lost or trusted domain became a bare alias")
	}
	oddDomain := &subjectGroups{list: []string{"team@\x01"}, domains: gap1124Domains}
	if !oddDomain.has("team@\x01") || oddDomain.has("team") {
		t.Fatal("a directory domain impersonated the verified own-domain key")
	}
}

func TestBareGroupChecksUseOnlyVerifiedDomain(t *testing.T) {
	pairs := []groupDomains{gap1124Domains}
	known := foldedGroupExists(func(_ context.Context, name string) (bool, error) {
		return name == "team@dclab.test", nil
	}, pairs)
	if ok, err := known(context.Background(), "team"); err != nil || !ok {
		t.Fatalf("own domain group: %v %v", ok, err)
	}
	if !groupSpellingsFold("team", "team@DCLAB.TEST", pairs) || groupSpellingsFold("team", "team@trust.test", pairs) {
		t.Fatal("bare name warning fold crossed domain boundary")
	}
	qualify := foldedGroupQualify(func(context.Context, string) (bool, error) { return false, nil },
		func(context.Context, string) string { return "team@dclab.test" }, pairs)
	if got := qualify(context.Background(), "team"); got != "" {
		t.Fatalf("matched group was respelled: %q", got)
	}
}

func TestBareGroupOwnDomainLookupFailureIsNotAbsence(t *testing.T) {
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"team"}}}}
	lookupErr := errors.New("directory unavailable")
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "error", err: lookupErr},
		{name: "deadline", err: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			known := foldedGroupExists(func(_ context.Context, name string) (bool, error) {
				if name == "team" {
					return false, nil
				}
				return false, tc.err
			}, []groupDomains{gap1124Domains})
			if yes, err := known(context.Background(), "team"); yes || !errors.Is(err, tc.err) {
				t.Fatalf("own-domain lookup failure became absence: known=%v err=%v", yes, err)
			}
			warnings := unknownAssignmentGroupsForOS(context.Background(), assignments, known, nil, nil, "linux")
			if slices.ContainsFunc(warnings, func(s string) bool { return strings.Contains(s, "selects nobody") }) {
				t.Fatalf("failed lookup warned that the group is absent: %q", warnings)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	known := foldedGroupExists(func(_ context.Context, name string) (bool, error) {
		if name == "team" {
			cancel()
		}
		return false, nil
	}, []groupDomains{gap1124Domains})
	if yes, err := known(ctx, "team"); yes || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled lookup became absence: known=%v err=%v", yes, err)
	}
}

func TestStatusResolveWarningsDoNotStartFreshGroupPass(t *testing.T) {
	savedExists := profileGroupExists
	savedHealth := directoryCacheHealth
	t.Cleanup(func() { profileGroupExists, directoryCacheHealth = savedExists, savedHealth })
	var lookups atomic.Int32
	profileGroupExists = func(context.Context, string) (bool, error) {
		lookups.Add(1)
		return true, nil
	}
	directoryCacheHealth = func() identityCacheHealth { return identityCacheHealth{} }
	set := &guardrailProfileSet{assignments: []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"team"}}}}}
	set.groupCheck.checked, set.groupCheck.checkedAt, set.groupCheck.keep = true, time.Now(), time.Minute
	_ = profileExplainWarnings(set, profileDecision{}, &profileSubject{}, false)
	if lookups.Load() != 0 {
		t.Fatalf("status started a fresh directory group pass: %d lookups", lookups.Load())
	}
	_ = profileExplainWarnings(set, profileDecision{}, &profileSubject{}, true)
	if lookups.Load() == 0 {
		t.Fatal("explicit explain did not start a fresh group pass")
	}
}

func TestResolveNamesPendingFirstGroupPassWithoutWaiting(t *testing.T) {
	set := &guardrailProfileSet{assignments: []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"team"}}}}}
	set.groupCheck.running = make(chan struct{})
	warnings := profileExplainWarnings(set, profileDecision{}, &profileSubject{}, false)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "still running") {
		t.Fatalf("cached resolve hid its first pending group pass: %q", warnings)
	}
}

func TestBareGroupLookupErrorDoesNotClaimALocalCollision(t *testing.T) {
	exists := func(context.Context, string) (bool, error) { return false, errors.New("directory unavailable") }
	qualify := foldedGroupQualify(exists, func(context.Context, string) string { return "team@trust.test" }, []groupDomains{gap1124Domains})
	if got := qualify(context.Background(), "team"); got != "" {
		t.Fatalf("directory error was reported as a bare-name collision: %q", got)
	}
}

func TestBareGroupCollisionWarningKeepsLocalAndOwnDomainGroups(t *testing.T) {
	ctx := context.Background()
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"team"}}}}
	pairs := []groupDomains{gap1124Domains}
	for _, tc := range []struct {
		name       string
		local      bool
		listed     string
		wantNotice bool
	}{
		{name: "directory only", listed: "team@dclab.test"},
		{name: "local and directory", local: true, listed: "team@dclab.test", wantNotice: true},
		{name: "own match with trusted qualifier", listed: "team@trust.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := func(_ context.Context, name string) (bool, error) {
				return name == "team@dclab.test" || tc.local && name == "team", nil
			}
			listed := func(context.Context, string) string { return tc.listed }
			known := foldedGroupExists(raw, pairs)
			qualify := foldedGroupQualify(raw, listed, pairs)
			if ok, err := known(ctx, "team"); err != nil || !ok {
				t.Fatalf("own-domain group was not found: %v %v", ok, err)
			}
			warnings := unknownAssignmentGroupsForOS(ctx, assignments, known, qualify, nil, "linux")
			if !tc.wantNotice {
				if len(warnings) != 0 {
					t.Fatalf("directory-only match reported a collision: %q", warnings)
				}
				return
			}
			if len(warnings) != 1 || !strings.Contains(warnings[0], "can select a local group") ||
				!strings.Contains(warnings[0], "verified own domain") {
				t.Fatalf("local and directory collision was hidden or misdescribed: %q", warnings)
			}
		})
	}
}

func TestBareGroupWithoutDomainRecordsAvoidsFalseAbsence(t *testing.T) {
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"team"}}}}
	missing := func(context.Context, string) (bool, error) { return false, nil }
	listed := func(context.Context, string) string { return "team@dclab.test" }
	warnings := unknownAssignmentGroupsForOS(context.Background(), assignments, missing, listed, nil, "linux")
	if len(warnings) != 1 || !strings.Contains(warnings[0], "host knows it as") ||
		strings.Contains(warnings[0], "not known") || strings.Contains(warnings[0], "selects nobody") {
		t.Fatalf("host-wide check claimed an unverified domain group selects nobody: %q", warnings)
	}
}

func TestBareGroupWithoutVerifiedMacDomainWarnsBeforeDefaultProfile(t *testing.T) {
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"tEaM"}}}}
	subject := &profileSubject{Groups: []string{`CORP\Team`}}
	if (&subjectGroups{list: subject.Groups, domains: groupDomainsOf(subject)}).has("team") {
		t.Fatal("unverified Mac account domain selected a qualified group")
	}
	warnings := bareGroupDomainWarnings(assignments, subject, "darwin", nil)
	if len(warnings) != 1 || !strings.Contains(warnings[0], `CORP\\Team`) || !strings.Contains(warnings[0], "not confirmed") {
		t.Fatalf("explain omitted the group this account could not select: %q", warnings)
	}
	status := bareGroupDomainWarnings(assignments, nil, "darwin", nil)
	if len(status) != 0 {
		t.Fatalf("status without an account claimed an unmatched directory group: %q", status)
	}
	subject.AccountDomain = "CORP"
	if warnings = bareGroupDomainWarnings(assignments, subject, "darwin", nil); len(warnings) != 0 {
		t.Fatalf("verified own-domain group was warned as unmatched: %q", warnings)
	}
}

func TestBareGroupWindowsSIDParity(t *testing.T) {
	const sid = "S-1-5-21-4-5-6-5000"
	const accountSID = "S-1-5-21-4-5-6-1100"
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"team"}}}}
	sids := newProfileGroupSIDs(assignments, func(string) (string, error) { return sid, nil }, time.Second)
	if !(&subjectGroups{list: []string{sid}, sids: sids, accountSID: accountSID}).has("team") {
		t.Fatal("Windows SID-backed bare assignment stopped matching its token group")
	}
	if (&subjectGroups{list: []string{"S-1-5-21-4-5-6-5001"}, sids: sids, accountSID: accountSID}).has("team") {
		t.Fatal("Windows SID-backed bare assignment matched another token group")
	}
}

func TestBareGroupWindowsVerifiedNameFallbackWithoutAccountSID(t *testing.T) {
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"team"}}}}
	sids := newProfileGroupSIDs(assignments, func(string) (string, error) { return "S-1-5-21-9-8-7-5000", nil }, time.Second)
	domains := groupDomains{netbios: "CORP", dns: "corp.example"}
	for _, group := range []string{`CORP\Team`, "Team@corp.example"} {
		if !(&subjectGroups{list: []string{group}, sids: sids, domains: domains}).has("tEaM") {
			t.Errorf("verified own-domain group %q did not match without account SID", group)
		}
	}
	for _, group := range []string{`TRUST\Team`, "Team@trust.example", "Team@corp.example"} {
		candidate := &subjectGroups{list: []string{group}, sids: sids}
		if group != "Team@corp.example" {
			candidate.domains = domains
		}
		if candidate.has("team") {
			t.Errorf("unverified or trusted group %q matched without account SID", group)
		}
	}
	if (&subjectGroups{list: []string{`CORP\Team`}, sids: sids, domains: domains,
		accountSID: "S-1-12-1-1-2-3-4"}).has("Team") {
		t.Fatal("an Entra SID was treated as a missing account SID")
	}
}

func TestSameWindowsSIDDomainFailsClosed(t *testing.T) {
	const account = "S-1-5-21-1-2-3-1100"
	for _, tc := range []struct {
		group string
		want  bool
	}{
		{group: "S-1-5-21-1-2-3-5000", want: true},
		{group: "s-1-5-21-1-2-3-5000", want: true},
		{group: "S-1-5-21-4-5-6-5000"},
		{group: "S-1-5-32-544"},
		{group: "S-1-12-1-1-2-3-4"},
		{group: "S-1-5-21-1-2-3-4-5000"},
		{group: "not-a-sid"},
	} {
		if got := sameWindowsSIDDomain(account, tc.group); got != tc.want {
			t.Errorf("group SID %q: own domain = %v, want %v", tc.group, got, tc.want)
		}
	}
	if sameWindowsSIDDomain("", "S-1-5-21-1-2-3-5000") {
		t.Fatal("missing account SID proved an own domain")
	}
}

func TestWindowsBareGroupScopeWarningCoversLocalAndBuiltinGroups(t *testing.T) {
	for _, tc := range []struct {
		name, sid, reason string
	}{
		{"BUILTIN", "S-1-5-32-544", "selects no account by bare name"},
		{"local SAM", "S-1-5-21-1-2-3-5000", "only accounts in that group's own SID domain"},
		{"Entra", "S-1-12-1-1-2-3-4", "selects no account by bare name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"Team"}}}}
			set := &guardrailProfileSet{assignments: assignments,
				groupSIDs: newProfileGroupSIDs(assignments, func(string) (string, error) { return tc.sid, nil }, time.Second)}
			warnings := windowsBareGroupScopeWarnings(set)
			if len(warnings) != 1 || !strings.Contains(warnings[0], tc.reason) {
				t.Fatalf("%s warning = %q", tc.name, warnings)
			}
		})
	}
}

func TestExplainGroupWarningsRefreshAndAgreeWithMatch(t *testing.T) {
	savedExists, savedQualify := profileGroupExists, profileGroupQualifiedName
	savedHealth := directoryCacheHealth
	t.Cleanup(func() {
		profileGroupExists, profileGroupQualifiedName, directoryCacheHealth = savedExists, savedQualify, savedHealth
	})
	known := false
	profileGroupExists = func(context.Context, string) (bool, error) { return known, nil }
	profileGroupQualifiedName = func(context.Context, string) string { return "" }
	directoryCacheHealth = func() identityCacheHealth { return identityCacheHealth{} }
	set := &guardrailProfileSet{assignments: []config.ProfileAssignment{
		{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"team"}}},
		{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"TeAm"}}},
	}}
	set.groupCheck.warnings = []string{`assignment 1: group "team" is not known to this host (renamed or deleted in the directory?), so it selects nobody`}
	set.groupCheck.checked = true
	set.groupCheck.checkedAt = time.Now()
	subject := &profileSubject{}
	known = true
	if got := profileExplainWarnings(set, profileDecision{}, subject, true); slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "not known") }) {
		t.Fatalf("explain reused a stale negative group pass: %q", got)
	}
	known = false
	set.groupCheck.mu.Lock()
	set.groupCheck.freshAt = time.Time{} // emulate a later explain after the rate interval
	set.groupCheck.mu.Unlock()
	decision := profileDecision{Match: profileMatchGroup, MatchedGroup: "team", Assignment: 1}
	if got := profileExplainWarnings(set, decision, subject, true); slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "selects nobody") }) {
		t.Fatalf("matched group was also reported as absent in another assignment: %q", got)
	}
}

func TestExplainDoesNotReportAnotherSubjectGroupAbsent(t *testing.T) {
	// A directory cache another test left unhealthy adds its own warning;
	// this test is about the group warnings only, as its neighbours are.
	savedHealth := directoryCacheHealth
	directoryCacheHealth = func() identityCacheHealth { return identityCacheHealth{} }
	t.Cleanup(func() { directoryCacheHealth = savedHealth })
	set := &guardrailProfileSet{assignments: []config.ProfileAssignment{
		{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"team"}}},
		{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"other"}}},
	}}
	set.groupCheck.checked, set.groupCheck.checkedAt, set.groupCheck.keep = true, time.Now(), time.Minute
	set.groupCheck.warnings = []string{
		`assignment 1: group "team" is not known to this host, so it selects nobody`,
		`assignment 2: group "other" is not known to this host, so it selects nobody`,
	}
	subject := &profileSubject{Groups: []string{"team@dclab.test"}, AccountDomain: "DCLAB", Domain: "dclab.test"}
	warnings := profileExplainWarnings(set, profileDecision{Match: profileMatchUser}, subject, false)
	if len(warnings) != 1 || !strings.Contains(warnings[0], `group "other"`) {
		t.Fatalf("a user's matched group was reported absent: %q", warnings)
	}
}

func TestFreshExplainRateLimitReturnsNoStaleAbsence(t *testing.T) {
	savedExists, savedQualify, savedHealth := profileGroupExists, profileGroupQualifiedName, directoryCacheHealth
	t.Cleanup(func() {
		profileGroupExists, profileGroupQualifiedName, directoryCacheHealth = savedExists, savedQualify, savedHealth
	})
	var lookups atomic.Int32
	profileGroupExists = func(context.Context, string) (bool, error) { lookups.Add(1); return true, nil }
	profileGroupQualifiedName = func(context.Context, string) string { return "" }
	directoryCacheHealth = func() identityCacheHealth { return identityCacheHealth{} }
	set := &guardrailProfileSet{assignments: []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"team"}}}}}
	if got := set.freshGroupWarnings(); len(got) != 0 {
		t.Fatalf("first fresh group check: %q", got)
	}
	set.groupCheck.mu.Lock()
	set.groupCheck.warnings = []string{
		`assignment 1: group "team" is not known, so it selects nobody`,
		`assignment 1: users entry "missing" has a warning`,
	}
	set.groupCheck.mu.Unlock()
	decision := profileDecision{Match: profileMatchGroup, MatchedGroup: "team", Assignment: 1}
	got := profileExplainWarnings(set, decision, &profileSubject{}, true)
	if !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "ran recently") }) ||
		!slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, `users entry "missing"`) }) ||
		slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "not known") || strings.Contains(s, "selects nobody") }) {
		t.Fatalf("rate-limited explain lost its retry note or reported the matched group absent: %q", got)
	}
	if got := lookups.Load(); got != 1 {
		t.Fatalf("repeat explain started %d lookups within one interval", got)
	}
}

func TestProfileListUsesCachedGroupWarningsWithoutFreshPass(t *testing.T) {
	savedExists, savedQualify, savedHealth := profileGroupExists, profileGroupQualifiedName, directoryCacheHealth
	t.Cleanup(func() {
		profileGroupExists, profileGroupQualifiedName, directoryCacheHealth = savedExists, savedQualify, savedHealth
	})
	var lookups atomic.Int32
	profileGroupExists = func(context.Context, string) (bool, error) { lookups.Add(1); return false, nil }
	profileGroupQualifiedName = func(context.Context, string) string { return "" }
	directoryCacheHealth = func() identityCacheHealth { return identityCacheHealth{} }
	set := &guardrailProfileSet{assignments: []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"team"}}}}}
	set.groupCheck.checked, set.groupCheck.checkedAt, set.groupCheck.keep = true, time.Now(), time.Minute
	set.groupCheck.freshAt = time.Now()
	set.groupCheck.warnings = []string{`assignment 1: group "team" is not known to this host, so it selects nobody`}
	warnings := profileExplainWarnings(set, profileDecision{}, nil, false)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "not known") || lookups.Load() != 0 {
		t.Fatalf("profile list lost cached group warning or forced a lookup: warnings=%q lookups=%d", warnings, lookups.Load())
	}
}

func TestExplainMatchedGroupFiltersPrintedCombiningSpelling(t *testing.T) {
	savedExists, savedQualify, savedHealth := profileGroupExists, profileGroupQualifiedName, directoryCacheHealth
	t.Cleanup(func() {
		profileGroupExists, profileGroupQualifiedName, directoryCacheHealth = savedExists, savedQualify, savedHealth
	})
	profileGroupExists = func(context.Context, string) (bool, error) { return false, nil }
	profileGroupQualifiedName = func(context.Context, string) string { return "" }
	directoryCacheHealth = func() identityCacheHealth { return identityCacheHealth{} }
	set := &guardrailProfileSet{assignments: []config.ProfileAssignment{
		{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"téam"}}},
		{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"te\u0301am"}}},
	}}
	decision := profileDecision{Match: profileMatchGroup, MatchedGroup: "téam", Assignment: 1}
	if got := profileExplainWarnings(set, decision, &profileSubject{}, true); slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "selects nobody") }) {
		t.Fatalf("matched group was reported absent under a combining spelling: %q", got)
	}
}

func TestFreshExplainGroupPassSharesStalledLookupAndDropsStaleNegative(t *testing.T) {
	savedExists, savedQualify, savedHealth := profileGroupExists, profileGroupQualifiedName, directoryCacheHealth
	savedBudget := profileGroupCheckBudget
	t.Cleanup(func() {
		profileGroupExists, profileGroupQualifiedName, directoryCacheHealth = savedExists, savedQualify, savedHealth
		profileGroupCheckBudget = savedBudget
	})
	profileGroupCheckBudget = 25 * time.Millisecond
	var lookups atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	profileGroupExists = func(context.Context, string) (bool, error) {
		if lookups.Add(1) == 1 {
			close(started)
		}
		<-release // simulates a directory API that ignores cancellation
		return true, nil
	}
	profileGroupQualifiedName = func(context.Context, string) string { return "" }
	directoryCacheHealth = func() identityCacheHealth { return identityCacheHealth{} }
	set := &guardrailProfileSet{assignments: []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"team"}}}}}
	set.groupCheck.checked, set.groupCheck.checkedAt, set.groupCheck.keep = true, time.Now(), time.Minute
	set.groupCheck.warnings = []string{`assignment 1: group "team" is not known, so it selects nobody`}
	first := make(chan []string, 1)
	go func() { first <- set.freshGroupWarnings() }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("fresh group pass never began")
	}
	if got := <-first; len(got) != 1 || !strings.Contains(got[0], "did not finish") || strings.Contains(got[0], "not known") {
		t.Fatalf("timed-out fresh pass hid incompleteness or returned a stale negative: %q", got)
	}
	if got := set.freshGroupWarnings(); len(got) != 1 || !strings.Contains(got[0], "did not finish") || strings.Contains(got[0], "not known") {
		t.Fatalf("shared stalled pass hid incompleteness or returned a stale negative: %q", got)
	}
	if got := lookups.Load(); got != 1 {
		t.Fatalf("concurrent explains started %d uncancellable lookups, want one", got)
	}
	set.groupCheck.mu.Lock()
	running := set.groupCheck.running
	set.groupCheck.mu.Unlock()
	if running == nil {
		t.Fatal("stalled pass lost its single-flight marker")
	}
	close(release)
	select {
	case <-running:
	case <-time.After(time.Second):
		t.Fatal("released group pass did not finish")
	}
}

func TestFreshExplainReadsSIDTableWithoutDirectDirectoryLookup(t *testing.T) {
	savedExists, savedQualify, savedHealth := profileGroupExists, profileGroupQualifiedName, directoryCacheHealth
	t.Cleanup(func() {
		profileGroupExists, profileGroupQualifiedName, directoryCacheHealth = savedExists, savedQualify, savedHealth
	})
	var directLookups atomic.Int32
	profileGroupExists = func(context.Context, string) (bool, error) {
		directLookups.Add(1)
		return false, nil
	}
	profileGroupQualifiedName = func(context.Context, string) string { return "" }
	directoryCacheHealth = func() identityCacheHealth { return identityCacheHealth{} }
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"team"}}}}
	for _, tc := range []struct {
		name string
		sid  string
	}{
		{name: "known SID", sid: "S-1-5-21-4-5-6-5000"},
		{name: "unresolved SID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sids := &profileGroupSIDs{entries: map[string]*profileGroupSIDEntry{
				foldKey("team"): {name: "team", sid: tc.sid},
			}}
			set := &guardrailProfileSet{assignments: assignments, groupSIDs: sids}
			if warnings := set.freshGroupWarnings(); len(warnings) != 0 {
				t.Fatalf("cached SID check gave a false absence: %q", warnings)
			}
			if got := directLookups.Load(); got != 0 {
				t.Fatalf("fresh explain bypassed the SID lookup lane %d times", got)
			}
		})
	}
}

func TestFreshExplainChecksLiteralSIDStillNamesAGroup(t *testing.T) {
	savedExists, savedQualify, savedHealth := profileGroupExists, profileGroupQualifiedName, directoryCacheHealth
	t.Cleanup(func() {
		profileGroupExists, profileGroupQualifiedName, directoryCacheHealth = savedExists, savedQualify, savedHealth
	})
	const sid = "S-1-5-21-4-5-6-5000"
	var lookups atomic.Int32
	profileGroupExists = func(_ context.Context, name string) (bool, error) {
		if name != sid {
			t.Errorf("unexpected group lookup %q", name)
		}
		lookups.Add(1)
		return false, nil // deleted SID or a user SID, not a group
	}
	profileGroupQualifiedName = func(context.Context, string) string { return "" }
	directoryCacheHealth = func() identityCacheHealth { return identityCacheHealth{} }
	set := &guardrailProfileSet{assignments: []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{sid}}}}, groupSIDs: &profileGroupSIDs{}}
	known, err := set.freshGroupExists(context.Background(), sid, profileGroupExists)
	if err != nil || known || lookups.Load() != 1 {
		t.Fatalf("literal SID was assumed to be an existing group: known=%v err=%v lookups=%d", known, err, lookups.Load())
	}
}

// Folding never moves an account into a group of another domain, and pairs
// two domain spellings only by the subject's own verified facts.
func TestSubjectGroupsNeverFoldAcrossDomains(t *testing.T) {
	other := []string{`OTHER\dc-r102-devs`, "dc-r102-devs@other.test", "dc-r102-devs@dclab.test.other.test"}
	for _, want := range []string{"dc-r102-devs@dclab.test", `DCLAB\dc-r102-devs`} {
		if (&subjectGroups{list: other, domains: gap1124Domains}).has(want) {
			t.Errorf("a group of another domain selected by %q", want)
		}
	}
	// The OTHER account's own domain pairs OTHER and other.test only.
	otherDomains := groupDomains{netbios: "OTHER", dns: "other.test"}
	if !(&subjectGroups{list: other[:1], domains: otherDomains}).has("dc-r102-devs@other.test") {
		t.Error("OTHER\\name and name@other.test are one group of the OTHER account")
	}
	if (&subjectGroups{list: []string{`DCLAB\dc-r102-devs`}, domains: otherDomains}).has("dc-r102-devs@dclab.test") {
		t.Error("the OTHER account's facts do not pair DCLAB with dclab.test")
	}
	// Facts that name only one spelling pair nothing.
	for _, d := range []groupDomains{{}, {netbios: "DCLAB"}, {dns: "dclab.test"}, {netbios: "dclab.test", dns: "dclab.test"}} {
		if (&subjectGroups{list: []string{`DCLAB\dc-r102-devs`}, domains: d}).has("dc-r102-devs@dclab.test") {
			t.Errorf("%+v: DCLAB\\name selected by name@dclab.test without a verified pair", d)
		}
		if !(&subjectGroups{list: []string{`DCLAB\dc-r102-devs`}, domains: d}).has(`dclab\dc-r102-devs`) {
			t.Errorf("%+v: the exact spelling still selects", d)
		}
	}
}

// A name with both separators, or one twice, is no qualified name: a plain
// LDAP group named DCLAB\dc-r102-devs inside an SSSD domain does not become
// the AD group, and no written name folds into it.
func TestSubjectGroupsDoNotFoldSpoofedNames(t *testing.T) {
	spoofs := []string{`DCLAB\dc-r102-devs@ldap`, `DCLAB\dc-r102-devs@dclab.test`, `X\DCLAB\dc-r102-devs`, "dc-r102-devs@dclab.test@ldap", `DCLAB\`, "@dclab.test"}
	for _, group := range spoofs {
		for _, want := range []string{`DCLAB\dc-r102-devs`, "dc-r102-devs@dclab.test", "dc-r102-devs@ldap", "dc-r102-devs"} {
			if (&subjectGroups{list: []string{group}, domains: gap1124Domains}).has(want) {
				t.Errorf("group %q selected by %q", group, want)
			}
		}
	}
	// The account's own name or principal is not a group.
	subject := profileSubject{UserID: "1001", UserName: "dc-r102-devs", Principal: "dc-r102-devs@DCLAB.TEST", UPN: "dc-r102-devs@dclab.test",
		AccountDomain: "DCLAB", Domain: "dclab.test", Directory: useridentity.DirectoryActiveDirectory}
	m := config.ProfileMatch{Groups: []string{"dc-r102-devs@dclab.test", `DCLAB\dc-r102-devs`, "dc-r102-devs"}}
	if _, _, ok := assignmentMatches(m, &subject, &subjectGroups{domains: groupDomainsOf(&subject)}, true, "", ""); ok {
		t.Error("an account named like the group is not in it")
	}
}

// The gap: a group budget written dc-r102-devs@dclab.test, on_exceed deny.
// The Linux and macOS requests of the same account charge one pooled key,
// and once the group is over its limit the macOS request is refused too.
// An account of another domain in a same-named group is neither charged nor
// refused.
func TestRoutingGroupBudgetPoolsAndDeniesOnEveryOSForm(t *testing.T) {
	now := time.Now()
	budget := config.RoutingBudget{ID: "b-grp-devs", Scope: config.RoutingBudgetScopeGroup, Subject: "dc-r102-devs@dclab.test",
		Period: "day", LimitUSD: 5, OnExceed: config.RoutingBudgetOnExceedDeny}
	policy := routingadmin.Compile(nil, []config.RoutingBudget{budget}, true)
	caller := func(name, accountDomain, domain string, source string, groups []string) routingadmin.Caller {
		ctx := withVerifiedSubject(context.Background(), VerifiedSubject{UserID: "1001", IDKind: useridentity.KindPOSIXUID, UserName: name,
			Source: subjectSourcePeerCredentials, Directory: useridentity.DirectoryFacts{Source: source, Assurance: useridentity.AssuranceVerified,
				Directory: useridentity.DirectoryActiveDirectory, Domain: domain, AccountDomain: accountDomain, Groups: groups, ResolvedAt: now}})
		match := routingCallerMatcher(ctx)
		if match == nil {
			t.Fatal("verified subject: no matcher")
		}
		return routingadmin.CallerFromEngine(engine.Caller{Verified: true, Key: "uid:1001", Matches: match}, true)
	}
	linux := caller("dcad-r102-eng1@dclab.test", "DCLAB", "dclab.test", useridentity.SourceSSSD, gap1124Lists["linux sssd"])
	mac := caller("dcad-r102-eng1", "DCLAB", "dclab.test", useridentity.SourceMacOSOpenDirectory, gap1124Lists["macos"])
	stranger := caller("dcad-r102-eng1", "OTHER", "other.test", useridentity.SourceMacOSOpenDirectory, []string{`OTHER\dc-r102-devs`})

	ledger := routingadmin.NewLedger()
	ledger.ApplyRemote(policy.BudgetIDs(), nil, now)
	fromLinux := policy.Evaluate(routingadmin.Request{Caller: linux, Connector: "claudecode"}, ledger, now)
	fromMac := policy.Evaluate(routingadmin.Request{Caller: mac, Connector: "claudecode"}, ledger, now)
	if len(fromLinux.ChargeKeys) != 1 || !slices.Equal(fromLinux.ChargeKeys, fromMac.ChargeKeys) {
		t.Fatalf("one pooled group key: linux %v, macOS %v", fromLinux.ChargeKeys, fromMac.ChargeKeys)
	}
	if v := policy.Evaluate(routingadmin.Request{Caller: stranger, Connector: "claudecode"}, ledger, now); len(v.ChargeKeys) != 0 || v.Deny != nil {
		t.Fatalf("an OTHER account is not in the group: %+v", v)
	}
	ledger.Charge(fromLinux.ChargeKeys, 6, now)
	for name, c := range map[string]routingadmin.Caller{"linux": linux, "macos": mac} {
		if v := policy.Evaluate(routingadmin.Request{Caller: c, Connector: "claudecode"}, ledger, now); v.Deny == nil || v.Deny.Code != "budget_exceeded:b-grp-devs" {
			t.Errorf("%s: the group is over its deny limit: %+v", name, v)
		}
	}
	if v := policy.Evaluate(routingadmin.Request{Caller: stranger, Connector: "claudecode"}, ledger, now); v.Deny != nil {
		t.Fatalf("an OTHER account is not refused by the DCLAB group budget: %+v", v.Deny)
	}
}

func TestSplitGroupName(t *testing.T) {
	for _, tc := range []struct {
		in, domain, name string
		form             groupNameForm
	}{
		{"devs", "", "devs", groupNameBare},
		{` DCLAB\devs `, "DCLAB", "devs", groupNameQualified},
		{"devs@dclab.test.", "dclab.test", "devs", groupNameQualified},
		{`.\devs`, ".", "devs", groupNameQualified},
		{`DCLAB\devs@ldap`, "", "", groupNameOpaque},
		{`DCLAB\`, "", "", groupNameOpaque},
		{"@dclab.test", "", "", groupNameOpaque},
		{"a@b@c", "", "", groupNameOpaque},
	} {
		domain, name, form := splitGroupName(tc.in)
		if domain != tc.domain || name != tc.name || form != tc.form {
			t.Errorf("splitGroupName(%q) = %q %q %d", tc.in, domain, name, form)
		}
	}
}

// The group checks know a group by its paired spelling, and a respelling
// SSSD answers that the matcher folds is no mismatch.
func TestGroupChecksKnowThePairedSpelling(t *testing.T) {
	pairs := []groupDomains{gap1124Domains}
	if got := pairedGroupSpellings("dc-r102-devs@dclab.test", pairs); !slices.Equal(got, []string{`DCLAB\dc-r102-devs`}) {
		t.Fatalf("paired spellings: %q", got)
	}
	if got := pairedGroupSpellings(`OTHER\dc-r102-devs`, pairs); got != nil {
		t.Fatalf("no pair for OTHER: %q", got)
	}
	macOS := func(_ context.Context, name string) (bool, error) { return name == `DCLAB\dc-r102-devs`, nil }
	exists := foldedGroupExists(macOS, pairs)
	if known, err := exists(context.Background(), "dc-r102-devs@dclab.test"); err != nil || !known {
		t.Fatalf("name@domain on a Mac that lists DOMAIN\\name: %v %v", known, err)
	}
	if known, _ := exists(context.Background(), "dc-r102-devs@other.test"); known {
		t.Fatal("another domain's name is not known by the DCLAB spelling")
	}
	assignments := []config.ProfileAssignment{{Match: config.ProfileMatch{Groups: []string{`DCLAB\dc-r102-devs`}}},
		{Match: config.ProfileMatch{Groups: []string{"dc-ml@dclab.test"}}}}
	sssd := func(context.Context, string) (bool, error) { return true, nil }
	respell := func(_ context.Context, name string) string {
		switch name {
		case `DCLAB\dc-r102-devs`:
			return "dc-r102-devs@dclab.test"
		case "dc-ml@dclab.test":
			return "dc-ml" // SSSD switched to short names (GAP-0916)
		}
		return ""
	}
	warnings := unknownAssignmentGroupsForOS(context.Background(), assignments, sssd, foldedGroupQualify(nil, respell, pairs), nil, "linux")
	if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "assignment 2:") {
		t.Fatalf("only the short-name respelling is a mismatch: %q", warnings)
	}
}

// GAP-1136: only a respelling inside a verified domain pair is folded by the
// matcher. A group of another domain (OTHER\x listed as x@other.test, or
// TRUST\x as x@trust.example.com) stays unselected, so its warning stays.
func TestRespelledGroupWarningIsKeptForADomainTheMatcherDoesNotFold(t *testing.T) {
	pairs := []groupDomains{gap1124Domains}
	for _, tc := range []struct {
		written, listed string
		folds           bool
	}{
		{`DCLAB\x`, "x@dclab.test", true},
		{"x@dclab.test", `DCLAB\x`, true},
		{`dclab.test\x`, `DCLAB\x`, false}, // both are backslash spellings: not a respelling
		{`OTHER\x`, "x@other.test", false},
		{`TRUST\x`, "x@trust.example.com", false},
		{`DCLAB\x`, "x@other.test", false},
		{`OTHER\x`, "x@dclab.test", false},
		{`DCLAB\x`, `x`, false},
	} {
		if got := groupSpellingsFold(tc.written, tc.listed, pairs); got != tc.folds {
			t.Errorf("groupSpellingsFold(%q, %q) = %v, want %v", tc.written, tc.listed, got, tc.folds)
		}
		if groupSpellingsFold(tc.written, tc.listed, nil) {
			t.Errorf("no verified pair folds nothing: %q %q", tc.written, tc.listed)
		}
	}
	assignments := []config.ProfileAssignment{{Match: config.ProfileMatch{Groups: []string{`TRUST\x`}}}}
	sssd := func(context.Context, string) (bool, error) { return true, nil }
	respell := func(context.Context, string) string { return "x@trust.example.com" }
	got := unknownAssignmentGroupsForOS(context.Background(), assignments, sssd, foldedGroupQualify(nil, respell, pairs), nil, "linux")
	want := `assignment 1: group "TRUST\\x" is listed by this host as "x@trust.example.com", the name account group lists carry, so the assignment selects nobody; write "x@trust.example.com"`
	if len(got) != 1 || got[0] != want {
		t.Fatalf("a trusted domain's respelling must keep its warning: %q", got)
	}
}

func TestRoutingAdminGroupWarningsNameTheRuleOrBudget(t *testing.T) {
	selectors := []routingAdminGroupSelector{{label: "routing.admin rule r1"}, {label: "routing.admin budget b-grp-devs"}}
	got := routingAdminGroupWarningsFrom(selectors, []string{
		`assignment 2: group "dc-r102-devs@dclab.test" is not known to this host (renamed or deleted in the directory?), so it selects nobody`,
		`assignment 1: group "x" is listed by this host as "y", the name account group lists carry, so the assignment selects nobody; write "y"`,
	})
	want := []string{
		`routing.admin budget b-grp-devs: group "dc-r102-devs@dclab.test" is not known to this host (renamed or deleted in the directory?), so it selects nobody (routing_admin_group_unmatched)`,
		`routing.admin rule r1: group "x" is listed by this host as "y", the name account group lists carry, so it selects nobody; write "y" (routing_admin_group_unmatched)`,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
	cfg := &config.Config{}
	cfg.Routing.Admin = &config.RoutingAdminConfig{Budgets: []config.RoutingBudget{{ID: "b", Scope: config.RoutingBudgetScopeGroup, Subject: "nosuch-grp"}}}
	if w := RoutingAdminGroupWarnings(context.Background(), cfg, ""); w != nil {
		t.Fatalf("a per-user install gets no group warnings: %q", w)
	}
}

func TestProfileGroupLSANames(t *testing.T) {
	if got := profileGroupLSANames("dc-r102-devs@dclab.test"); !slices.Equal(got, []string{"dc-r102-devs@dclab.test", `dclab.test\dc-r102-devs`}) {
		t.Fatalf("%q", got)
	}
	for _, name := range []string{`DCLAB\dc-r102-devs`, "dc-r102-devs", `DCLAB\x@y`} {
		if got := profileGroupLSANames(name); !slices.Equal(got, []string{name}) {
			t.Fatalf("%q: %q", name, got)
		}
	}
}
