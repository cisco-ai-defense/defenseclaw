// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hookpaths

import (
	"os"
	"path/filepath"
	"testing"
)

// rel-1-0-10:GAP-2360 (checker round 2): a match that is no folder gives its
// folder read back, but each one is still an open or a stat. Without a bound
// of their own, */* over one folder of very many files probed every file
// (seconds on Windows) where rel/1.0.11 stopped at once as a capped walk. Past
// the name bound the walk is capped again, and a capped write keeps the
// protected target; below it the GAP-2360 fix holds.
func TestGAP2360FileProbesStayBounded(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	many, some := filepath.Join(home, "many"), filepath.Join(home, "some")
	gap2360Files(t, many, actionGlobMaxNames+1)
	gap2360Files(t, some, 400)
	for _, row := range []struct{ cwd, decision string }{
		{some, ""},
		{many, "protected-target"},
	} {
		if got := ActionCommandDecision("git add */*", row.cwd, home); got != row.decision {
			t.Errorf("git add */* in %s: decision %q, want %q", filepath.Base(row.cwd), got, row.decision)
		}
	}
}
