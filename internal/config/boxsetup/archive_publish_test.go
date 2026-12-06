// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoxArchivePublicationNeverReplacesAnExistingFile(t *testing.T) {
	dir := t.TempDir()
	partial := filepath.Join(dir, ".journal.partial")
	archive := filepath.Join(dir, ".journal.discarded.json")
	if err := os.WriteFile(partial, []byte("new archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, []byte("prior archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := publishArchiveNoReplace(partial, archive); err == nil ||
		!strings.Contains(err.Error(), partial) || !strings.Contains(err.Error(), archive) {
		t.Fatalf("archive publication did not refuse an existing file with both paths: %v", err)
	}
	got, err := os.ReadFile(archive)
	if err != nil || string(got) != "prior archive" {
		t.Fatalf("existing archive changed: %v", err)
	}
	if got, err := os.ReadFile(partial); err != nil || string(got) != "new archive" {
		t.Fatalf("unpublished copy was lost: %v", err)
	}
}
