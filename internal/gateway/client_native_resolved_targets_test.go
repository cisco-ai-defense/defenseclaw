// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path/filepath"
	"testing"
)

func TestClientResolvedPathTargetsKeepsNativeAbsoluteWalk(t *testing.T) {
	root := t.TempDir()
	spelling := root + string(filepath.Separator) + "link" + string(filepath.Separator) + ".." + string(filepath.Separator) + ".bashrc"
	physical := filepath.Join(root, ".bashrc")
	got := clientResolvedPathTargets(map[string]string{
		spelling:          physical,
		"/c/link/../note": "/c/home/note",
		"relative":        physical,
	})
	if got[spelling] != physical || got["/c/link/../note"] != "/c/home/note" || len(got) != 2 {
		t.Fatal("absolute native walk answer was not retained exactly")
	}
}
