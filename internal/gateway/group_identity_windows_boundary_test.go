// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// This test uses the SID table the standalone Windows gateway builds. The
// same bare assignment must select an own-domain group and refuse a group
// whose SID belongs to a trusted domain, regardless of LSA search order.
func TestWindowsBareGroupDoesNotSelectTrustedDomainSID(t *testing.T) {
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"Team"}}}}
	for _, tc := range []struct {
		name, groupSID, want string
	}{
		{name: "own domain", groupSID: "S-1-5-21-1-2-3-5000", want: "strict"},
		{name: "trusted domain", groupSID: "S-1-5-21-4-5-6-5000", want: "default"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := &guardrailProfileSet{
				defaultProfile: "default", assignments: assignments, matches: newProfileMatchCache(),
				profiles:  map[string]config.DerivedGuardrailProfile{"default": {}, "strict": {}},
				groupSIDs: newProfileGroupSIDs(assignments, func(string) (string, error) { return tc.groupSID, nil }, time.Second),
			}
			subject := profileSubjectFromVerified(VerifiedSubject{UserID: "S-1-5-21-1-2-3-1100",
				IDKind: useridentity.KindWindowsSID, UserName: `CORP\alice`, Directory: useridentity.DirectoryFacts{
					Directory: useridentity.DirectoryActiveDirectory, Source: useridentity.SourceWindowsLSA,
					AccountDomain: "CORP", Groups: []string{tc.groupSID}, ResolvedAt: time.Now(),
				}}, true)
			if got := set.match(&subject, profileSubjectVerified, "codex", ""); got.Name != tc.want {
				t.Fatalf("bare group resolved to %s domain: profile %q, want %q", tc.name, got.Name, tc.want)
			}
		})
	}
}

func TestWindowsUnverifiedOwnDomainNamesQualifiedUnmatchedGroup(t *testing.T) {
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"Team"}}}}
	subject := &profileSubject{UserName: "alice", Groups: []string{`CORP\Team`}}
	warnings := bareGroupDomainWarnings(assignments, subject, "windows", nil)
	if len(warnings) != 1 || !strings.Contains(warnings[0], strconv.Quote(`CORP\Team`)) || !strings.Contains(warnings[0], "not confirmed") {
		t.Fatalf("Windows unverified-domain group had no specific warning: %q", warnings)
	}
}
