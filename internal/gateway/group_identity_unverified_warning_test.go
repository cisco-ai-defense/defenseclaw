// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// The same resolve response is printed by profile explain and repeated by
// doctor. A qualified group without a verified own domain cannot select a
// bare assignment; the fallback must name that reason to the operator.
func TestUnverifiedOwnDomainWarnsOnProfileResolve(t *testing.T) {
	managedExplainView(t)
	previousLookup := profileExplainSubjectLookup
	profileExplainSubjectLookup = func(string) (profileSubject, error) {
		return profileSubject{UserID: "1201", UserName: "alice", Groups: []string{`CORP\Team`}}, nil
	}
	t.Cleanup(func() { profileExplainSubjectLookup = previousLookup; liveGuardrailProfiles.Store(nil) })
	liveGuardrailProfiles.Store(nil)
	cfg := &config.Config{}
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"default": {Mode: "observe"}, "strict": {Mode: "action"},
	}
	cfg.Guardrail.DefaultProfile = "default"
	cfg.Guardrail.ProfileAssignments = []config.ProfileAssignment{{
		Profile: "strict", Match: config.ProfileMatch{Groups: []string{"Team"}},
	}}
	api := NewAPIServer("127.0.0.1:0", nil, nil, nil, nil, cfg)
	t.Cleanup(func() { api.setGuardrailProfiles(nil) })
	req := httptest.NewRequest(http.MethodGet, "/api/v1/guardrail/profiles/resolve?user=alice", nil)
	req.RemoteAddr = "127.0.0.1:40000"
	rec := httptest.NewRecorder()
	api.handleGuardrailProfileResolve(rec, req)
	var out struct {
		Profile  string   `json:"profile"`
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("resolve response: %v", err)
	}
	if !strings.Contains(strings.Join(out.Warnings, "\n"), strconv.Quote(`CORP\Team`)) ||
		!strings.Contains(strings.Join(out.Warnings, "\n"), "not confirmed") {
		t.Fatalf("unverified domain group had no explanation: %q", out.Warnings)
	}
	if out.Profile != "default" {
		t.Fatalf("unverified domain matched a bare assignment: profile=%q", out.Profile)
	}
}

func TestDoctorGroupWarningDoesNotDisappearAfterEightConfirmedAccounts(t *testing.T) {
	oldRecords, oldHostRecords := profileShortNameRecords, profileHostGroupRecords
	oldHolder, oldCache := profileExplainAccountName, cachedDirectoryFacts
	var records []enterprisehooks.IdentitySpoolRecord
	names := map[string]string{}
	for i := 0; i < 9; i++ {
		id := strconv.Itoa(1201 + i)
		name := "user" + strconv.Itoa(i)
		names[id] = name
		records = append(records, enterprisehooks.IdentitySpoolRecord{Key: id, User: name,
			Facts: useridentity.DirectoryFacts{Directory: useridentity.DirectoryActiveDirectory,
				Source: useridentity.SourceSSSD, Groups: []string{`CORP\Team`}, ResolvedAt: time.Now()}})
	}
	profileShortNameRecords = func() []enterprisehooks.IdentitySpoolRecord { return records }
	profileHostGroupRecords = profileShortNameRecords
	profileExplainAccountName = func(id string) (string, bool) { return names[id], names[id] != "" }
	cachedDirectoryFacts = func(id string) (useridentity.DirectoryFacts, time.Time, bool) {
		if id == records[8].Key {
			return useridentity.DirectoryFacts{}, time.Time{}, false
		}
		return useridentity.DirectoryFacts{Directory: useridentity.DirectoryActiveDirectory,
			Source: useridentity.SourceSSSD, AccountDomain: "CORP", Groups: []string{`CORP\Team`}, ResolvedAt: time.Now()}, time.Now(), true
	}
	t.Cleanup(func() {
		profileShortNameRecords, profileHostGroupRecords = oldRecords, oldHostRecords
		profileExplainAccountName, cachedDirectoryFacts = oldHolder, oldCache
	})
	set := &guardrailProfileSet{assignments: []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"Team"}}}}}
	warnings := standaloneProfileWarnings(set, nil)
	if !strings.Contains(strings.Join(warnings, "\n"), strconv.Quote(`CORP\Team`)) ||
		!strings.Contains(strings.Join(warnings, "\n"), "not confirmed") {
		t.Fatalf("ninth unverified account disappeared after confirmed accounts: %q", warnings)
	}
	// If eight possible records belong to removed account holders, the
	// bounded check must say it is incomplete rather than report silence.
	cachedDirectoryFacts = func(string) (useridentity.DirectoryFacts, time.Time, bool) {
		return useridentity.DirectoryFacts{}, time.Time{}, false
	}
	profileExplainAccountName = func(id string) (string, bool) {
		if id == records[8].Key {
			return names[id], true
		}
		return "stale", true
	}
	warnings = standaloneProfileWarnings(set, nil)
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, "incomplete") || !strings.Contains(joined, strconv.Quote(`CORP\Team`)) {
		t.Fatalf("bounded host check hid the unverified account: %q", warnings)
	}
}

func TestHostGroupWarningsReportRecordLimit(t *testing.T) {
	set := &guardrailProfileSet{assignments: []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"Team"}}}}}
	records := make([]enterprisehooks.IdentitySpoolRecord, verifiedGroupDomainsMax+1)
	records[len(records)-1].Facts.Groups = []string{`CORP\Team`}
	warnings := bareGroupHostWarnings(set, records)
	if !strings.Contains(strings.Join(warnings, "\n"), "incomplete") {
		t.Fatalf("record cap silently omitted a qualified group: %q", warnings)
	}
	for _, assignment := range []config.ProfileAssignment{
		{Profile: "strict", Match: config.ProfileMatch{Users: []string{"alice"}}},
		{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"S-1-5-21-1-2-3-5000"}}},
	} {
		set.assignments = []config.ProfileAssignment{assignment}
		if warnings := bareGroupHostWarnings(set, records); len(warnings) != 0 {
			t.Fatalf("record cap warned without a bare group assignment: %q", warnings)
		}
	}
}

// Doctor reads the gateway's status/health warnings, without a requested
// subject. An authorized current-holder record must carry the same fallback
// reason as an explicit profile explanation.
func TestUnverifiedOwnDomainWarnsInDoctorHealth(t *testing.T) {
	oldRecords, oldHostRecords := profileShortNameRecords, profileHostGroupRecords
	oldHolder, oldCache := profileExplainAccountName, cachedDirectoryFacts
	record := enterprisehooks.IdentitySpoolRecord{Key: "1201", User: "alice", Facts: useridentity.DirectoryFacts{
		Directory: useridentity.DirectoryActiveDirectory, Source: useridentity.SourceSSSD,
		Groups: []string{`CORP\Team`}, ResolvedAt: time.Now(),
	}}
	profileShortNameRecords = func() []enterprisehooks.IdentitySpoolRecord { return []enterprisehooks.IdentitySpoolRecord{record} }
	profileHostGroupRecords = profileShortNameRecords
	profileExplainAccountName = func(id string) (string, bool) { return "alice", id == record.Key }
	cachedDirectoryFacts = func(string) (useridentity.DirectoryFacts, time.Time, bool) {
		return useridentity.DirectoryFacts{}, time.Time{}, false
	}
	t.Cleanup(func() {
		profileShortNameRecords, profileHostGroupRecords = oldRecords, oldHostRecords
		profileExplainAccountName, cachedDirectoryFacts = oldHolder, oldCache
		liveGuardrailProfiles.Store(nil)
	})
	cfg := &config.Config{DeploymentMode: "managed_enterprise"}
	cfg.Enterprise.Profile = managed.ProfileStandalone
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{"default": {Mode: "observe"}, "strict": {Mode: "action"}}
	cfg.Guardrail.DefaultProfile = "default"
	cfg.Guardrail.ProfileAssignments = []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"Team"}}}}
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, nil, nil, cfg)
	t.Cleanup(func() { api.setGuardrailProfiles(nil) })
	for name, tc := range map[string]struct {
		handler http.HandlerFunc
		ctx     context.Context
	}{
		"status for doctor": {api.handleStatus, context.Background()},
		"health as root":    {api.handleHealth, withManagedHookPeer(context.Background(), managedHookPeer{UID: 0})},
	} {
		rec := httptest.NewRecorder()
		tc.handler(rec, httptest.NewRequest(http.MethodGet, "/", nil).WithContext(tc.ctx))
		var out struct {
			Warnings []string `json:"profile_warnings"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		joined := strings.Join(out.Warnings, "\n")
		if !strings.Contains(joined, strconv.Quote(`CORP\Team`)) || !strings.Contains(joined, "not confirmed") {
			t.Fatalf("%s omitted the unverified own-domain reason: %q", name, out.Warnings)
		}
	}
	profileExplainAccountName = func(string) (string, bool) { return "bob", true }
	rec := httptest.NewRecorder()
	api.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	var stale struct {
		Warnings []string `json:"profile_warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stale); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(stale.Warnings, "\n"), strconv.Quote(`CORP\Team`)) {
		t.Fatalf("stale holder record produced a host warning: %q", stale.Warnings)
	}
	profileExplainAccountName = func(id string) (string, bool) { return "alice", id == record.Key }
	cachedDirectoryFacts = func(string) (useridentity.DirectoryFacts, time.Time, bool) {
		return useridentity.DirectoryFacts{Directory: useridentity.DirectoryActiveDirectory,
			Source: useridentity.SourceSSSD, AccountDomain: "CORP", Groups: []string{`CORP\Team`}, ResolvedAt: time.Now()}, time.Now(), true
	}
	rec = httptest.NewRecorder()
	api.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	var confirmed struct {
		Warnings []string `json:"profile_warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &confirmed); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(confirmed.Warnings, "\n"), "not confirmed") {
		t.Fatalf("verified own-domain group was warned as unmatched: %q", confirmed.Warnings)
	}
}
