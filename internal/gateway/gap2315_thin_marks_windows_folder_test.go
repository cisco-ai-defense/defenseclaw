// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"path"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// gap2315Answer is what the secret-read chain learns of a set of reads by
// secretReadPathIdentity for a call proven to keep its folder: whether one
// is not exact, and its first two different exact identities.
func gap2315Answer(reads []actionfacts.PathFact, cwd string) (bool, []string) {
	var ids []string
	for _, read := range reads {
		if read.Value == "" || read.CredentialReadPlaceable() {
			continue
		}
		identity, exact := provenSecretReadPathIdentity(cwd, read)
		if !exact {
			return true, ids
		}
		if len(ids) < 2 && (len(ids) == 0 || ids[0] != identity) {
			ids = append(ids, identity)
		}
		if len(ids) == 2 {
			break
		}
	}
	return false, ids
}

// rel-1-0-10:GAP-2315: on a Windows host a Git Bash read the search resolved
// under the call's drive folder is exact to secretReadPathIdentity
// (GAP-0559), and the thinning of the private record marked its reads by
// exactPathIdentity, to which it is not: the first read settled the set and
// the reads that told two files apart were dropped, so a recursive search
// then an upload of one found file lost chain.secret_read_then_egress on
// the thinned record (the TestGAP0674ThinReadsDifferential* rows natively).
// The marks now use the chain's identity: the kept reads give the chain the
// answers the whole record gives.
func TestGAP2315ThinMarksUseTheWindowsFolderIdentity(t *testing.T) {
	saved := toolChainDriveMounts
	toolChainDriveMounts = true
	t.Cleanup(func() { toolChainDriveMounts = saved })
	cwd := "C:" + `\` + "w"
	secret := "." + "env"
	read := func(dir string) actionfacts.PathFact {
		rel := path.Join(dir, secret)
		return actionfacts.PathFact{
			Access: actionfacts.PathAccessRead, Flavor: actionfacts.PathFlavorPOSIX,
			Value: rel, Resolved: "C:/w/" + rel,
		}
	}
	for _, tc := range []struct {
		name  string
		reads []actionfacts.PathFact
	}{
		{"two folders", []actionfacts.PathFact{read("t0/s00"), read("t0/s01"), read("t4/one")}},
		{"one file twice then another", []actionfacts.PathFact{read("t0/s00"), read("t0/s00"), read("t0/s00"), read("t4/one")}},
		{"one file only", []actionfacts.PathFact{read("t4/one"), read("t4/one"), read("t4/one")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := range tc.reads {
				if _, exact := provenSecretReadPathIdentity(cwd, tc.reads[i]); !exact {
					t.Fatalf("read %d names no file: the shape is not GAP-2315's", i)
				}
			}
			marks := chainDistinctCredentialReads(tc.reads, cwd)
			var kept []actionfacts.PathFact
			for i, keep := range marks {
				if keep {
					kept = append(kept, tc.reads[i])
				}
			}
			gotInexact, gotIDs := gap2315Answer(kept, cwd)
			wantInexact, wantIDs := gap2315Answer(tc.reads, cwd)
			if gotInexact != wantInexact || fmt.Sprint(gotIDs) != fmt.Sprint(wantIDs) {
				t.Fatalf("kept %d of %d reads: answers %v %q, want %v %q", len(kept), len(tc.reads), gotInexact, gotIDs, wantInexact, wantIDs)
			}
		})
	}
}
