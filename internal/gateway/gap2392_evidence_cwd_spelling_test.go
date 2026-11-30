// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// evidenceInCWDSpelling lists each answer under the reported folder also
// under its physical spelling, keeps an answer the map already has for that
// spelling, and changes nothing when the folders agree or the map does not
// say how the reported folder resolves.
func TestGAP2392EvidenceIsReadInTheGatewayFolderSpelling(t *testing.T) {
	logical, physical := "/tmp/work", "/private/tmp/work"
	targets := map[string]string{
		hookpaths.CWDKey:                              logical,
		hookpaths.DirectoryFactPrefix + logical:       physical,
		logical + "/a.txt":                            physical + "/a.txt",
		hookpaths.LinkTextFactPrefix + logical + "/b": physical + "/b",
		logical + "/c":                                "",
		physical + "/c":                               "/kept",
		"/elsewhere/d":                                "/elsewhere/d",
		hookpaths.TruncatedKey:                        "1",
	}
	got := evidenceInCWDSpelling(targets, physical)
	for key, want := range map[string]string{
		physical + "/a.txt":                            physical + "/a.txt",
		hookpaths.LinkTextFactPrefix + physical + "/b": physical + "/b",
		physical + "/c":                                "/kept",
		logical + "/a.txt":                             physical + "/a.txt",
		hookpaths.TruncatedKey:                         "1",
	} {
		if value, ok := got[key]; !ok || value != want {
			t.Errorf("%q: %q (present %v), want %q", key, value, ok, want)
		}
	}
	if _, ok := got["/private/elsewhere/d"]; ok {
		t.Error("a path outside the reported folder was respelled")
	}
	if len(targets) != 8 {
		t.Error("the client map was changed in place")
	}
	for _, cwd := range []string{logical, "/other", ""} {
		if same := evidenceInCWDSpelling(targets, cwd); len(same) != len(targets) {
			t.Errorf("cwd %q: %d entries, want the map unchanged", cwd, len(same))
		}
	}
	noFact := map[string]string{hookpaths.CWDKey: logical, logical + "/a": physical + "/a"}
	if same := evidenceInCWDSpelling(noFact, physical); len(same) != len(noFact) {
		t.Error("a map with no directory fact for the reported folder was respelled")
	}
}
