// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package boxsetup

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoxArchivePublicationOtherErrorsNameBothPaths(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing bool
	}{
		{name: "existing archive", existing: true},
		{name: "missing partial"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			partial := filepath.Join(dir, ".journal.partial")
			archive := filepath.Join(dir, ".journal.discarded.json")
			if tc.existing {
				if err := os.WriteFile(partial, []byte("new archive"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(archive, []byte("prior archive"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err := publishArchiveNoReplace(partial, archive)
			if err == nil || !strings.Contains(err.Error(), partial) || !strings.Contains(err.Error(), archive) {
				t.Fatalf("publish error does not identify partial %q and archive %q: %v", partial, archive, err)
			}
			if tc.existing {
				if !errors.Is(err, fs.ErrExist) {
					t.Fatalf("existing archive error = %v, want fs.ErrExist", err)
				}
				got, readErr := os.ReadFile(archive)
				if readErr != nil || string(got) != "prior archive" {
					t.Fatalf("existing archive changed: %q, %v", got, readErr)
				}
				got, readErr = os.ReadFile(partial)
				if readErr != nil || string(got) != "new archive" {
					t.Fatalf("partial disappeared: %q, %v", got, readErr)
				}
			}
		})
	}
}
