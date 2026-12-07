// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestStageSyncsEveryMemberAndDirectoryBeforeReturning(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Setup refuses Box on Windows before any download, so Stage never
		// runs there; its directory fsync is a POSIX durability step.
		t.Skip("Strands Box stages its Linux release only on Linux hosts")
	}
	files := []member{
		{name: "box", mode: 0o700, typeflag: tar.TypeReg, data: "pinned box"},
		{name: "strands-box-contain-trampoline", mode: 0o700, typeflag: tar.TypeReg, data: "pinned trampoline"},
		{name: "strands-box-sock-alias", mode: 0o700, typeflag: tar.TypeReg, data: "pinned alias"},
	}
	archiveBytes, err := os.ReadFile(archive(t, files...))
	if err != nil {
		t.Fatal(err)
	}
	archiveHash := sha256.Sum256(archiveBytes)
	pins := Pins{Archive: fmt.Sprintf("%x", archiveHash), Files: make(map[string]string, len(files))}
	for _, file := range files {
		pins.Files[file.name] = digest(file.data)
	}

	for _, failAt := range []string{
		"data directory", "box", "strands-box-contain-trampoline", "strands-box-sock-alias",
		"stage directory", "sandbox directory",
	} {
		t.Run(failAt, func(t *testing.T) {
			data := t.TempDir()
			if err := os.Chmod(data, 0o700); err != nil {
				t.Fatal(err)
			}
			sandbox := filepath.Join(data, "sandbox")
			if err := os.Mkdir(sandbox, 0o700); err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(data, "config.yaml")
			journalPath := filepath.Join(sandbox, ".box-setup-recovery.json")
			for path, value := range map[string]string{configPath: "old config", journalPath: "old journal"} {
				if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			failed := errors.New("injected sync failure")
			var reached []string
			syncFile := func(f *os.File) error {
				name := filepath.Base(f.Name())
				reached = append(reached, name)
				if name == failAt {
					return failed
				}
				return f.Sync()
			}
			syncDir := func(path string) error {
				name := "stage directory"
				switch path {
				case data:
					name = "data directory"
				case sandbox:
					name = "sandbox directory"
				default:
					if filepath.Dir(path) != sandbox || !strings.HasPrefix(filepath.Base(path), ".box-stage-") {
						t.Fatalf("unexpected directory sync path %q", path)
					}
				}
				reached = append(reached, name)
				if name == failAt {
					return failed
				}
				return syncStageDirectory(path)
			}
			stage, err := stagePinned(context.Background(), data, "synthetic-linux.tar.gz", pins,
				staticTransport{body: archiveBytes}, syncFile, syncDir)
			if stage != "" || !errors.Is(err, failed) {
				t.Fatalf("failure at %q returned usable stage %q, err %v; syncs %v", failAt, stage, err, reached)
			}
			if !containsSync(reached, failAt) {
				t.Fatalf("failure at %q did not reach its sync: %v", failAt, reached)
			}
			entries, err := os.ReadDir(sandbox)
			if err != nil || len(entries) != 1 || entries[0].Name() != ".box-setup-recovery.json" {
				t.Fatalf("failed stage remained publishable: entries %v, err %v", entries, err)
			}
			for path, want := range map[string]string{configPath: "old config", journalPath: "old journal"} {
				got, err := os.ReadFile(path)
				if err != nil || string(got) != want {
					t.Fatalf("sync failure changed %s: %q, %v", filepath.Base(path), got, err)
				}
			}
		})
	}
}

func containsSync(syncs []string, want string) bool {
	for _, sync := range syncs {
		if sync == want {
			return true
		}
	}
	return false
}
