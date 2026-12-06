// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestBoxArchivePublicationFallsBackWithoutExclusiveRename(t *testing.T) {
	for _, cause := range []error{unix.EINVAL, unix.ENOSYS, unix.EOPNOTSUPP} {
		t.Run(cause.Error(), func(t *testing.T) {
			dir := t.TempDir()
			partial := filepath.Join(dir, ".journal.partial")
			archive := filepath.Join(dir, ".journal.discarded.json")
			if err := os.WriteFile(partial, []byte("complete copy"), 0o600); err != nil {
				t.Fatal(err)
			}
			unsupported := func(string, string) error { return cause }
			if err := publishArchiveNoReplaceWith(partial, archive, unsupported); err != nil {
				t.Fatalf("private fallback refused a free archive name: %v", err)
			}
			if got, err := os.ReadFile(archive); err != nil || string(got) != "complete copy" {
				t.Fatalf("fallback changed the complete copy: %v", err)
			}
			if err := os.WriteFile(partial, []byte("second copy"), 0o600); err != nil {
				t.Fatal(err)
			}
			err := publishArchiveNoReplaceWith(partial, archive, unsupported)
			if !errors.Is(err, fs.ErrExist) || !strings.Contains(err.Error(), partial) || !strings.Contains(err.Error(), archive) {
				t.Fatalf("fallback did not refuse an existing archive by name: %v", err)
			}
			if got, err := os.ReadFile(archive); err != nil || string(got) != "complete copy" {
				t.Fatalf("fallback replaced an existing archive: %v", err)
			}
		})
	}
}
