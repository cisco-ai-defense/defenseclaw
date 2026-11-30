// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// rel-1-0-10:GAP-2392 (checker round 2): the client keeps a .. step that
// crossed a link as an unclean key. Respelled by a lexical join, that key
// named a different file than its answer describes. Only clean keys are
// listed under the gateway's folder spelling; the rest keep only their own
// spelling (no alias, fail closed).
func TestGAP2392UncleanEvidenceKeysAreNotRespelled(t *testing.T) {
	base := t.TempDir()
	logical, physical := filepath.Join(base, "tmp", "work"), filepath.Join(base, "private", "tmp", "work")
	targets := map[string]string{
		hookpaths.CWDKey:                        logical,
		hookpaths.DirectoryFactPrefix + logical: physical,
		gap2392Path(logical, "l", "..", "b"):    gap2392Path(base, "elsewhere", "b"),
		gap2392Path(logical, ".", "c"):          gap2392Path(base, "elsewhere", "c"),
		gap2392Path(logical, "a.txt"):           gap2392Path(physical, "a.txt"),
	}
	got := evidenceInCWDSpelling(targets, physical)
	for _, key := range []string{gap2392Path(physical, "b"), gap2392Path(physical, "l", "..", "b"), gap2392Path(physical, "c")} {
		if value, ok := got[key]; ok {
			t.Errorf("unclean key respelled as %q -> %q", key, value)
		}
	}
	if got[gap2392Path(physical, "a.txt")] != gap2392Path(physical, "a.txt") {
		t.Errorf("clean key not respelled: %v", got)
	}
}
