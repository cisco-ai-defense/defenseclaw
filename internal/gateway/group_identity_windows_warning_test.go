// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package gateway

import (
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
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

func TestWindowsBuiltinBareGroupWarnsDoctor(t *testing.T) {
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{"Administrators"}}}}
	set := &guardrailProfileSet{assignments: assignments,
		groupSIDs: newProfileGroupSIDs(assignments, func(string) (string, error) { return "S-1-5-32-544", nil }, time.Second)}
	warnings := standaloneProfileWarnings(set, nil)
	if !strings.Contains(strings.Join(warnings, "\n"), "selects no account by bare name") {
		t.Fatalf("doctor omitted the BUILTIN group boundary: %q", warnings)
	}
}
