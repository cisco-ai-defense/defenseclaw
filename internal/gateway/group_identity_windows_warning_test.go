// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package gateway

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

func TestWindowsBareTrustedDomainGroupExplainsWhyItMisses(t *testing.T) {
	const trustedSID = "S-1-5-21-4-5-6-5000"
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"Team"}}}}
	set := &guardrailProfileSet{assignments: assignments,
		groupSIDs: newProfileGroupSIDs(assignments, func(string) (string, error) { return trustedSID, nil }, time.Second)}
	subject := &profileSubject{UserID: "S-1-5-21-1-2-3-1100", AccountDomain: "CORP", Groups: []string{trustedSID}}
	warnings := bareWindowsGroupDomainWarnings(set, subject)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "verified own domain") {
		t.Fatalf("trusted-domain group missed without a reason: %q", warnings)
	}
	subject.UserID = "S-1-5-21-4-5-6-1100"
	if warnings = bareWindowsGroupDomainWarnings(set, subject); len(warnings) != 0 {
		t.Fatalf("own-domain group was warned as unmatched: %q", warnings)
	}
	subject.UserID = ""
	subject.Groups = []string{trustedSID, `CORP\Team`}
	if warnings = bareWindowsGroupDomainWarnings(set, subject); len(warnings) != 0 {
		t.Fatalf("verified-name fallback was warned as unmatched: %q", warnings)
	}
}

func TestWindowsOwnSIDMatchDoesNotWarnAboutUnconfirmedNameDomain(t *testing.T) {
	const accountSID = "S-1-5-21-1-2-3-1100"
	const groupSID = "S-1-5-21-1-2-3-5000"
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"Team"}}}}
	set := &guardrailProfileSet{assignments: assignments,
		groupSIDs: newProfileGroupSIDs(assignments, func(string) (string, error) { return groupSID, nil }, time.Second)}
	subject := &profileSubject{UserID: accountSID, Groups: []string{`CORP\Team`, groupSID}}
	if warnings := bareGroupDomainWarnings(assignments, subject, "windows", set.groupSIDs); len(warnings) != 0 {
		t.Fatalf("verified SID match warned that the group is unmatched: %q", warnings)
	}
	oldRecords, oldCache := profileHostGroupRecords, cachedDirectoryFacts
	record := enterprisehooks.IdentitySpoolRecord{Key: accountSID, User: "alice", Facts: useridentity.DirectoryFacts{
		Directory: useridentity.DirectoryActiveDirectory, Source: useridentity.SourceWindowsLSA,
		Groups: []string{`CORP\Team`, groupSID}, ResolvedAt: time.Now(),
	}}
	profileHostGroupRecords = func() []enterprisehooks.IdentitySpoolRecord { return []enterprisehooks.IdentitySpoolRecord{record} }
	cachedDirectoryFacts = func(string) (useridentity.DirectoryFacts, time.Time, bool) {
		return useridentity.DirectoryFacts{}, time.Time{}, false
	}
	t.Cleanup(func() { profileHostGroupRecords, cachedDirectoryFacts = oldRecords, oldCache })
	if warnings := standaloneProfileWarnings(set, nil); strings.Contains(strings.Join(warnings, "\n"), "not confirmed") {
		t.Fatalf("doctor contradicted the verified SID match: %q", warnings)
	}
}

func TestWindowsBuiltinBareGroupWarnsDoctor(t *testing.T) {
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"Administrators"}}}}
	set := &guardrailProfileSet{assignments: assignments,
		groupSIDs: newProfileGroupSIDs(assignments, func(string) (string, error) { return "S-1-5-32-544", nil }, time.Second)}
	warnings := standaloneProfileWarnings(set, nil)
	if !strings.Contains(strings.Join(warnings, "\n"), "selects no account by bare name") {
		t.Fatalf("doctor omitted the BUILTIN group boundary: %q", warnings)
	}
}

func TestWindowsUnverifiedOwnDomainWarnsDoctor(t *testing.T) {
	oldRecords, oldCache := profileHostGroupRecords, cachedDirectoryFacts
	record := enterprisehooks.IdentitySpoolRecord{Key: "S-1-12-1-1-2-3-4", User: "alice", Facts: useridentity.DirectoryFacts{
		Directory: useridentity.DirectoryActiveDirectory, Source: useridentity.SourceWindowsLSA,
		Groups: []string{`CORP\Team`}, ResolvedAt: time.Now(),
	}}
	profileHostGroupRecords = func() []enterprisehooks.IdentitySpoolRecord { return []enterprisehooks.IdentitySpoolRecord{record} }
	cachedDirectoryFacts = func(string) (useridentity.DirectoryFacts, time.Time, bool) {
		return useridentity.DirectoryFacts{}, time.Time{}, false
	}
	t.Cleanup(func() { profileHostGroupRecords, cachedDirectoryFacts = oldRecords, oldCache })
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"Team"}}}}
	set := &guardrailProfileSet{assignments: assignments,
		groupSIDs: newProfileGroupSIDs(assignments, func(string) (string, error) { return "S-1-12-1-5-6-7-8", nil }, time.Second)}
	warnings := standaloneProfileWarnings(set, nil)
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, strconv.Quote(`CORP\Team`)) || !strings.Contains(joined, "not confirmed") {
		t.Fatalf("doctor omitted the Windows unverified-domain reason: %q", warnings)
	}
	record.Facts.AccountDomain = "CORP"
	if warnings = standaloneProfileWarnings(set, nil); strings.Contains(strings.Join(warnings, "\n"), "not confirmed") {
		t.Fatalf("verified own-domain group was warned as unmatched: %q", warnings)
	}
}
