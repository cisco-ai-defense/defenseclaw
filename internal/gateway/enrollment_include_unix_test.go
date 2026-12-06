// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package gateway

import (
	"errors"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/unixidentity"
)

// GAP-2421: ensure, status and verify said nothing about an include_users
// entry that enrolls nobody: root, which the guardian never enrolls, or a
// name of no account. Both are listed by position; a known account and a
// failed lookup are not, the entry text is not repeated, and Secure Client
// says nothing (as for exclude_users).
func TestGAP2421StandaloneStatusNamesIncludeEntriesThatEnrollNobody(t *testing.T) {
	restore := profileExplainAccount
	t.Cleanup(func() { profileExplainAccount = restore })
	profileExplainAccount = func(name string) (string, string, error) {
		switch name {
		case "root", "0":
			return "0", "root", nil
		case "r112mgd-alice", "CORP\\r112mgd-alice":
			return "1001", "r112mgd-alice", nil
		case "r112mgd-flaky":
			return "", "", errors.New("lookup timed out")
		}
		return "", "", unixidentity.ErrNotFound
	}
	cfg := &config.Config{DeploymentMode: "managed_enterprise"}
	cfg.Enterprise.Profile = "standalone"
	cfg.Enterprise.Enrollment.IncludeUsers = []string{"root", "r112mgd-alice", "r112mgd-nosuch", "r112mgd-flaky", "CORP\\r112mgd-alice", " ", "0"}
	var got []string
	for _, warning := range standaloneProfileWarnings(nil, cfg) {
		if strings.HasPrefix(warning, EnrollmentIncludeWarningPrefix) {
			got = append(got, warning)
		}
	}
	if len(got) != 2 || !strings.Contains(got[0], "2 entries (position 1, 7 in the list) name root, which is never enrolled") ||
		!strings.Contains(got[1], "1 entry (position 3 in the list) matches no account this host knows") {
		t.Fatalf("include warnings = %q", got)
	}
	for _, warning := range got {
		if strings.Contains(warning, "r112mgd") {
			t.Fatalf("a warning repeats the entry text: %q", warning)
		}
	}
	// Every entry enrolls someone: nothing to say.
	cfg.Enterprise.Enrollment.IncludeUsers = []string{"r112mgd-alice", "r112mgd-flaky"}
	for _, warning := range standaloneProfileWarnings(nil, cfg) {
		if strings.HasPrefix(warning, EnrollmentIncludeWarningPrefix) {
			t.Fatalf("an include list that enrolls everyone it names warned %q", warning)
		}
	}
	cfg.Enterprise.Enrollment.IncludeUsers = []string{"root"}
	cfg.Enterprise.Profile = "secure_client"
	for _, warning := range standaloneProfileWarnings(nil, cfg) {
		if strings.HasPrefix(warning, EnrollmentIncludeWarningPrefix) {
			t.Fatalf("a Secure Client config warned %q", warning)
		}
	}
}
