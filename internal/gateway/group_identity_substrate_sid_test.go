// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/substrate/identity"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

func TestSubstrateVerifiedLiteralSIDGroupStillSelects(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-5000"
	previous := identityFactsEnabled.Load()
	setIdentityFactsEnabled(true)
	t.Cleanup(func() { setIdentityFactsEnabled(previous) })
	person := identity.Person{Kind: identity.PersonHuman, Issuer: "https://idp.example.test",
		Subject: "oidc-person-1", Principal: "person@example.test", Groups: []string{sid}}
	ctx := substrateActorCallContext(t, person, "sid-group", "7d1e2c3b-4a5f-4e6d-8c9b-0a1b2c3d4e5f")
	actor, _ := profileRequestSubject(ctx)
	if actor == nil || actor.UserID != person.Subject {
		t.Fatal("verified actor subject was not selected")
	}
	set := &guardrailProfileSet{}
	if state, _ := set.groupsState([]string{sid}, actor, identityResolution{Groups: proofProven}); state != matchYes {
		t.Fatal("verified actor's exact group SID no longer selects")
	}
	unix := &profileSubject{UserID: "1001", IDKind: useridentity.KindPOSIXUID, Groups: []string{sid}}
	if state, _ := set.groupsState([]string{sid}, unix, identityResolution{Groups: proofProven}); state != matchNo {
		t.Fatal("Unix group name was promoted to a literal SID")
	}
}

func TestLiteralSIDGroupProvenanceSeparatesMatchCache(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-5000"
	local := &profileSubject{UserID: "1001", IDKind: useridentity.KindPOSIXUID, Groups: []string{sid}}
	actor := *local
	actor.literalGroupSIDs = true
	localKey := profileMatchKey(local, profileSubjectVerified, "codex", nil, profilePathAny, "")
	actorKey := profileMatchKey(&actor, profileSubjectVerified, "codex", nil, profilePathAny, "")
	if localKey == actorKey {
		t.Fatal("verified actor SID decision reused a local account cache key")
	}
}

func TestWorkloadSubjectSeparatesProfileDecisionCache(t *testing.T) {
	const subjectID = "repo:acme/ci:ref:refs/heads/main"
	cfg := config.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{"baseline": {}, "workload": {}}
	cfg.Guardrail.DefaultProfile = "baseline"
	cfg.Guardrail.ProfileAssignments = []config.ProfileAssignment{{Profile: "workload",
		Match: config.ProfileMatch{Substrate: &config.ProfileMatchSubstrate{Workloads: []string{"repo:acme/ci:*"}}}}}
	newSet := func() *guardrailProfileSet {
		set, err := newGuardrailProfileSet(cfg, guardrail.NewRulePackCache(), false)
		if err != nil {
			t.Fatal(err)
		}
		if set.matches == nil {
			t.Fatal("profile decision cache was not enabled")
		}
		return set
	}
	human := &profileSubject{UserID: subjectID}
	workload := *human
	workload.substrateWorkload = subjectID
	for _, first := range []bool{false, true} {
		set := newSet()
		if first {
			if got := set.match(&workload, profileSubjectVerified, "claudecode", ""); got.Name != "workload" {
				t.Fatalf("workload first: %q", got.Name)
			}
			if got := set.match(human, profileSubjectVerified, "claudecode", ""); got.Name != "baseline" {
				t.Fatalf("human reused a workload decision: %q", got.Name)
			}
		} else {
			if got := set.match(human, profileSubjectVerified, "claudecode", ""); got.Name != "baseline" {
				t.Fatalf("human first: %q", got.Name)
			}
			if got := set.match(&workload, profileSubjectVerified, "claudecode", ""); got.Name != "workload" {
				t.Fatalf("workload reused a human decision: %q", got.Name)
			}
		}
	}
}

func TestLiteralSIDWarningAllowsVerifiedRemoteGroupList(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-5000"
	assignments := []config.ProfileAssignment{{Profile: "strict", Match: config.ProfileMatch{Groups: []string{sid}}}}
	warnings := staticGroupWarnings(assignments, "linux")
	if len(warnings) != 1 || strings.Contains(warnings[0], "selects nobody on this host") {
		t.Fatalf("literal SID warning contradicts verified remote group matching: %q", warnings)
	}
}

func TestFoldedGroupChecksAgreeOnCaseSensitiveOwnDomain(t *testing.T) {
	const want = "TEAM"
	exists := func(_ context.Context, name string) (bool, error) { return name == "team@dclab.test", nil }
	pairs := []groupDomains{{netbios: "DCLAB", dns: "dclab.test"}}
	known := foldedGroupExists(exists, pairs)
	if yes, err := known(context.Background(), want); err != nil || !yes {
		t.Fatalf("matched lowercase own-domain group was reported absent: %v %v", yes, err)
	}
	qualify := foldedGroupQualify(exists, func(context.Context, string) string { return "TEAM@trust.test" }, pairs)
	if listed := qualify(context.Background(), want); listed != "" {
		t.Fatalf("matched own-domain group was warned as a foreign spelling: %q", listed)
	}
}
