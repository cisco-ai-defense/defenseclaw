// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// gap2392Path joins parts below root with the OS separator, as the hook
// client spells its keys (no cleaning), so the tests run on every OS.
func gap2392Path(root string, parts ...string) string {
	return root + string(filepath.Separator) + strings.Join(parts, string(filepath.Separator))
}

// evidenceInCWDSpelling lists each answer under the reported folder also
// under its physical spelling, keeps an answer the map already has for that
// spelling, and changes nothing when the folders agree or the map does not
// say how the reported folder resolves.
func TestGAP2392EvidenceIsReadInTheGatewayFolderSpelling(t *testing.T) {
	base := t.TempDir()
	logical, physical := filepath.Join(base, "tmp", "work"), filepath.Join(base, "private", "tmp", "work")
	elsewhere, kept := gap2392Path(base, "elsewhere", "d"), gap2392Path(base, "kept")
	targets := map[string]string{
		hookpaths.CWDKey:                                         logical,
		hookpaths.DirectoryFactPrefix + logical:                  physical,
		gap2392Path(logical, "a.txt"):                            gap2392Path(physical, "a.txt"),
		hookpaths.LinkTextFactPrefix + gap2392Path(logical, "b"): gap2392Path(physical, "b"),
		gap2392Path(logical, "c"):                                "",
		gap2392Path(physical, "c"):                               kept,
		elsewhere:                                                elsewhere,
		hookpaths.TruncatedKey:                                   "1",
	}
	got := evidenceInCWDSpelling(targets, physical)
	for key, want := range map[string]string{
		gap2392Path(physical, "a.txt"):                            gap2392Path(physical, "a.txt"),
		hookpaths.LinkTextFactPrefix + gap2392Path(physical, "b"): gap2392Path(physical, "b"),
		gap2392Path(physical, "c"):                                kept,
		gap2392Path(logical, "a.txt"):                             gap2392Path(physical, "a.txt"),
		hookpaths.TruncatedKey:                                    "1",
	} {
		if value, ok := got[key]; !ok || value != want {
			t.Errorf("%q: %q (present %v), want %q", key, value, ok, want)
		}
	}
	if _, ok := got[gap2392Path(base, "private", "elsewhere", "d")]; ok {
		t.Error("a path outside the reported folder was respelled")
	}
	if len(targets) != 8 {
		t.Error("the client map was changed in place")
	}
	for _, cwd := range []string{logical, gap2392Path(base, "other"), ""} {
		if same := evidenceInCWDSpelling(targets, cwd); len(same) != len(targets) {
			t.Errorf("cwd %q: %d entries, want the map unchanged", cwd, len(same))
		}
	}
	noFact := map[string]string{hookpaths.CWDKey: logical, gap2392Path(logical, "a"): gap2392Path(physical, "a")}
	if same := evidenceInCWDSpelling(noFact, physical); len(same) != len(noFact) {
		t.Error("a map with no directory fact for the reported folder was respelled")
	}
}
