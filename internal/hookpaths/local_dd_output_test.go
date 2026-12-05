// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalLinkPlacementReadsAssignedOutput(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "outer", "account")
	if err := os.MkdirAll(filepath.Join(home, "project"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "project-link")
	if err := os.Symlink(filepath.Join(home, "project"), link); err != nil {
		t.Fatal(err)
	}
	command := "dd if=/tmp/input of=" + filepath.ToSlash(link) + "/../.bashrc"
	places := LocalCommandWordPlaces(command, home, home, ResolveWriteTarget)
	resolved, changed := LinkResolvedCommand(command, home, places)
	if !changed || !strings.Contains(resolved, "of="+filepath.ToSlash(filepath.Join(home, ".bashrc"))) {
		t.Fatalf("assigned output was not placed: changed=%t command=%q", changed, resolved)
	}
}
