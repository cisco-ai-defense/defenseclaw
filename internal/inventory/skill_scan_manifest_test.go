// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"
)

func TestSkillScanArchiveRejectsDuplicateRootManifestAliases(t *testing.T) {
	entries, err := fs.ReadDir(fstest.MapFS{
		"SKILL.md": {},
		"skill.md": {},
	}, ".")
	if err != nil {
		t.Fatal(err)
	}
	for i, first := range entries {
		t.Run(first.Name(), func(t *testing.T) {
			archive := skillScanArchive{names: make(map[string]struct{})}
			if err := archive.acceptEntry(first.Name(), first); err != nil {
				t.Fatalf("single manifest rejected: %v", err)
			}
			archive.addFile(first.Name(), []byte("Review checklist\n"))
			if got := archive.files[0].name; got != "SKILL.md" {
				t.Fatalf("archive manifest name = %q, want SKILL.md", got)
			}

			second := entries[1-i]
			if err := archive.acceptEntry(second.Name(), second); !errors.Is(err, ErrSkillScanPackageUnsupported) {
				t.Fatalf("second manifest error = %v, want %v", err, ErrSkillScanPackageUnsupported)
			}
		})
	}
}

func TestSkillScanArchiveRejectsNonASCIIManifestAlias(t *testing.T) {
	entries, err := fs.ReadDir(fstest.MapFS{"ſKILL.md": {}}, ".")
	if err != nil {
		t.Fatal(err)
	}
	archive := skillScanArchive{names: make(map[string]struct{})}
	entry := entries[0]
	if err := archive.acceptEntry(entry.Name(), entry); !errors.Is(err, ErrSkillScanPackageUnsupported) {
		t.Fatalf("non-ASCII manifest error = %v, want %v", err, ErrSkillScanPackageUnsupported)
	}
}

func TestSkillScanArchiveRejectsCanonicalManifestDirectory(t *testing.T) {
	entries, err := fs.ReadDir(fstest.MapFS{
		"SKILL.md/reference.txt": {},
		"ſKILL.md":               {},
	}, ".")
	if err != nil {
		t.Fatal(err)
	}
	archive := skillScanArchive{names: make(map[string]struct{})}
	for _, entry := range entries {
		if entry.IsDir() {
			if err := archive.acceptEntry(entry.Name(), entry); !errors.Is(err, ErrSkillScanPackageUnsupported) {
				t.Fatalf("manifest directory error = %v, want %v", err, ErrSkillScanPackageUnsupported)
			}
			return
		}
	}
	t.Fatal("fixture did not contain the manifest directory")
}
