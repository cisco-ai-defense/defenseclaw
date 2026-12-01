// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-1608 (ruling option a): with a real workdir, a wide read
// under the workdir spelled with a $(pwd)/, `pwd`/ or "$(pwd)"/ head is the
// read its $PWD/ spelling is. The read-only reading of the mention lane
// walked into the substitution, found the pwd call off its reader list and
// judged the statement a writer, so the capped walk kept the write-position
// verdict (a block in default, permissive and managed) where the $PWD/ head
// gets the TRUNCATED unknown tier. The substitution forms the reading
// accepts are pinned by TestGAP1608BarePWDSubstitution (hookpaths).
func TestGAP1608PwdSubstitutionHeadReadsAsThePWDHead(t *testing.T) {
	useDefaultEffectsLane(t)
	home, _ := r3TierHome(t)
	proj := filepath.Join(home, "proj")
	for folder := range 8 {
		sub := filepath.Join(proj, "wide", fmt.Sprintf("d%d", folder))
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		for file := range 600 {
			if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("f%03d", file)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	pattern := strings.Join([]string{"wide", "*", "*"}, "/")
	sub := "$(" + "pwd" + ")"
	heads := []string{sub + "/", "`" + "pwd" + "`/", `"` + sub + `"/`}
	programs := []string{"cat", "head -n1"}
	for _, tier := range boundedTestTiers {
		for _, route := range r3PosixRoutes() {
			api := gap0589TierAPI(t, route.connector, tier.posture, tier.managed, tier.tier)
			for _, program := range programs {
				want, wantFindings := route.decide(t, api, t.Context(), proj, program+" $PWD/"+pattern)
				if tier.name == "default" && want != "alert" {
					t.Fatalf("%s %s %s: the $PWD head is %s, want the TRUNCATED alert (control void)", tier.name, route.name, program, want)
				}
				wantIDs := gap1608RuleIDs(wantFindings)
				for _, head := range heads {
					command := program + " " + head + pattern
					got, findings := route.decide(t, api, t.Context(), proj, command)
					if got != want || !slices.Equal(gap1608RuleIDs(findings), wantIDs) {
						t.Errorf("%s %s %q: %s %v, want the $PWD head's %s %v", tier.name, route.name, command, got, gap1608RuleIDs(findings), want, wantIDs)
					}
				}
			}
		}
	}
}

func gap1608RuleIDs(findings []string) []string {
	ids := make([]string, 0, len(findings))
	for _, finding := range findings {
		id, _, _ := strings.Cut(finding, ":")
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
