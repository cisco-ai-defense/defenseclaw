// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// rel-1-0-10:GAP-2392 (checker round 2): the client keeps a .. step that
// crossed a link as an unclean key. Respelled by a lexical join, that key
// named a different file than its answer describes. Only clean keys are
// listed under the gateway's folder spelling; the rest keep only their own
// spelling (no alias, fail closed).
func TestGAP2392UncleanEvidenceKeysAreNotRespelled(t *testing.T) {
	logical, physical := "/tmp/work", "/private/tmp/work"
	targets := map[string]string{
		hookpaths.CWDKey:                        logical,
		hookpaths.DirectoryFactPrefix + logical: physical,
		logical + "/l/../b":                     "/elsewhere/b",
		logical + "/./c":                        "/elsewhere/c",
		logical + "/a.txt":                      physical + "/a.txt",
	}
	got := evidenceInCWDSpelling(targets, physical)
	for _, key := range []string{physical + "/b", physical + "/l/../b", physical + "/c"} {
		if value, ok := got[key]; ok {
			t.Errorf("unclean key respelled as %q -> %q", key, value)
		}
	}
	if got[physical+"/a.txt"] != physical+"/a.txt" {
		t.Errorf("clean key not respelled: %v", got)
	}
}
