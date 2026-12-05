// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
)

func TestBoxDiscardKeepsV9SourceAfterInterruptedRecovery(t *testing.T) {
	in := setupInput(t, true)
	in.afterPhase = func(phase string) error {
		if phase == "binary" {
			panic("setup process loss after publication")
		}
		return nil
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("setup did not reach the crash boundary")
			}
		}()
		_ = Apply(context.Background(), in)
	}()
	in.afterPhase = nil
	in.afterRecoveryStep = func(phase string) {
		if phase == "side" {
			panic("recovery process loss after side files")
		}
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("recovery did not reach the side-file boundary")
			}
		}()
		_, _ = Recover(context.Background(), in)
	}()
	in.afterRecoveryStep = nil
	if backup, err := os.ReadFile(in.ConfigPath + config.ConfigV9BackupSuffix); err != nil || string(backup) != "older backup" {
		t.Fatalf("recovery should restore the older backup, leaving the v9 source only in the journal: %v", err)
	}
	current, err := os.ReadFile(in.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	later := append(append([]byte(nil), current...), []byte("# later owner edit\n")...)
	if err := os.WriteFile(in.ConfigPath, later, 0o640); err != nil {
		t.Fatal(err)
	}
	if recovered, err := Recover(context.Background(), in); err == nil || recovered {
		t.Fatalf("later edit was not refused: recovered=%t err=%v", recovered, err)
	}
	archive, err := DiscardRecovery(context.Background(), in)
	if err != nil || archive == "" {
		t.Fatalf("explicit discard failed: archive=%q err=%v", archive, err)
	}
	if got, err := os.ReadFile(in.ConfigPath); err != nil || !bytes.Equal(got, later) {
		t.Fatalf("discard changed the later config: %v", err)
	}
	sandboxDir := filepath.Join(in.DataDir, "sandbox")
	archived, err := filepath.Glob(filepath.Join(sandboxDir, ".box-setup-recovery.discarded.*.json"))
	if err != nil || len(archived) != 1 {
		t.Fatalf("discard lost the only v9 source: archives=%d err=%v", len(archived), err)
	}
	if archive != archived[0] {
		t.Fatalf("discard did not return its archived source path: %q", archive)
	}
	info, err := os.Lstat(archived[0])
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("archived journal is not a private regular file: %v", err)
	}
	j, exists, err := readJournal(archived[0], in.ConfigPath, sandboxDir)
	if err != nil || !exists || !bytes.Equal(j.Config.Bytes, []byte(sourceV9)) {
		t.Fatalf("archived journal lost the v9 source: exists=%t err=%v", exists, err)
	}
	if pending, err := Pending(in); err != nil || !pending {
		t.Fatalf("discard made Box runnable: pending=%t err=%v", pending, err)
	}
}

func TestBoxDiscardCopiesJournalWhenHardLinksAreUnavailable(t *testing.T) {
	in := setupInput(t, true)
	in.afterPhase = func(phase string) error {
		if phase == "binary" {
			panic("setup process loss after publication")
		}
		return nil
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("setup did not reach its crash boundary")
			}
		}()
		_ = Apply(context.Background(), in)
	}()
	in.afterPhase = nil
	journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
	want, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	in.linkJournal = func(string, string) error { return errors.New("hard links unavailable") }
	first, err := DiscardRecovery(context.Background(), in)
	if err != nil || first == "" {
		t.Fatalf("copy fallback failed: archive=%q err=%v", first, err)
	}
	if got, err := os.ReadFile(first); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("copy fallback changed the recovery source: %v", err)
	}
	if info, err := os.Lstat(first); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("copied archive is not private: %v", err)
	}
	if pending, err := Pending(in); err != nil || !pending {
		t.Fatalf("copy fallback made Box runnable: pending=%t err=%v", pending, err)
	}
	// A crash after publication could leave both an archive and the active
	// journal. Replaying discard must preserve each private copy separately.
	if err := os.Link(first, journalPath); err != nil {
		t.Fatal(err)
	}
	second, err := DiscardRecovery(context.Background(), in)
	if err != nil || second == "" || second == first {
		t.Fatalf("replayed discard lost an archive: first=%q second=%q err=%v", first, second, err)
	}
	for _, path := range []string{first, second} {
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("replayed archive changed: %v", err)
		}
	}
}

func TestBoxDiscardNamesArchiveAfterFinalDirectorySyncFailure(t *testing.T) {
	in := setupInput(t, true)
	in.afterPhase = func(phase string) error {
		if phase == "binary" {
			panic("setup process loss after publication")
		}
		return nil
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("setup did not reach its crash boundary")
			}
		}()
		_ = Apply(context.Background(), in)
	}()
	in.afterPhase = nil
	flushes := 0
	in.syncDiscardDir = func(dir string) error {
		flushes++
		if flushes == 2 {
			return errors.New("directory sync failed")
		}
		return cfgtxn.SyncDir(dir)
	}
	archive, discardErr := DiscardRecovery(context.Background(), in)
	if archive != "" || discardErr == nil || flushes != 2 {
		t.Fatalf("final sync failure was not returned: archive=%q err=%v flushes=%d", archive, discardErr, flushes)
	}
	archives, globErr := filepath.Glob(filepath.Join(in.DataDir, "sandbox", ".box-setup-recovery.discarded.*.json"))
	if globErr != nil || len(archives) != 1 || !strings.Contains(discardErr.Error(), archives[0]) {
		t.Fatalf("the error did not identify its surviving archive: count=%d err=%v", len(archives), discardErr)
	}
	if pending, err := Pending(in); err != nil || !pending {
		t.Fatalf("failed final sync made Box runnable: pending=%t err=%v", pending, err)
	}
}

func TestBoxDiscardCopyFailureKeepsJournalWithoutAFinalArchive(t *testing.T) {
	in := setupInput(t, true)
	in.afterPhase = func(phase string) error {
		if phase == "binary" {
			panic("setup process loss after publication")
		}
		return nil
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("setup did not reach its crash boundary")
			}
		}()
		_ = Apply(context.Background(), in)
	}()
	in.afterPhase = nil
	journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
	want, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	in.linkJournal = func(string, string) error { return errors.New("hard links unavailable") }
	in.beforeArchiveCopy = func(f *os.File) error {
		_, _ = f.Write([]byte("incomplete copy"))
		return errors.New("copy interrupted")
	}
	archive, err := DiscardRecovery(context.Background(), in)
	if archive != "" || err == nil || !strings.Contains(err.Error(), "no journal archive was kept") || strings.Contains(err.Error(), "\n") {
		t.Fatalf("copy failure gave an unclear archive result: archive=%q err=%v", archive, err)
	}
	if got, readErr := os.ReadFile(journalPath); readErr != nil || !bytes.Equal(got, want) {
		t.Fatalf("copy failure changed the active journal: %v", readErr)
	}
	for _, pattern := range []string{".box-setup-recovery.discarded.*.json", ".box-setup-recovery.discarded.*.partial"} {
		matches, globErr := filepath.Glob(filepath.Join(in.DataDir, "sandbox", pattern))
		if globErr != nil || len(matches) != 0 {
			t.Fatalf("copy failure kept a partial archive: pattern=%q matches=%v err=%v", pattern, matches, globErr)
		}
	}
	in.beforeArchiveCopy = nil
	archive, err = DiscardRecovery(context.Background(), in)
	if err != nil || archive == "" {
		t.Fatalf("retry after copy failure did not archive the journal: archive=%q err=%v", archive, err)
	}
	if got, readErr := os.ReadFile(archive); readErr != nil || !bytes.Equal(got, want) {
		t.Fatalf("retry archive changed the journal: %v", readErr)
	}
}

func TestBoxDiscardProcessLossLeavesOnlyAPartialName(t *testing.T) {
	if configPath := os.Getenv("BOX_DISCARD_CRASH_CONFIG"); configPath != "" {
		in := Input{ConfigPath: configPath, DataDir: os.Getenv("BOX_DISCARD_CRASH_DATA")}
		in.linkJournal = func(string, string) error { return errors.New("hard links unavailable") }
		in.beforeArchiveCopy = func(f *os.File) error {
			_, _ = f.Write([]byte("incomplete copy"))
			os.Exit(71) // process loss: deferred removal must not run
			return nil
		}
		_, _ = DiscardRecovery(context.Background(), in)
		os.Exit(72)
	}
	in := setupInput(t, true)
	in.afterPhase = func(phase string) error {
		if phase == "binary" {
			panic("setup process loss after publication")
		}
		return nil
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("setup did not reach its crash boundary")
			}
		}()
		_ = Apply(context.Background(), in)
	}()
	cmd := exec.Command(os.Args[0], "-test.run=^TestBoxDiscardProcessLossLeavesOnlyAPartialName$")
	cmd.Env = append(os.Environ(), "BOX_DISCARD_CRASH_CONFIG="+in.ConfigPath, "BOX_DISCARD_CRASH_DATA="+in.DataDir)
	output, err := cmd.CombinedOutput()
	var exited *exec.ExitError
	if !errors.As(err, &exited) || exited.ExitCode() != 71 {
		t.Fatalf("copy did not reach the abrupt process-loss point: err=%v output=%q", err, output)
	}
	dir := filepath.Join(in.DataDir, "sandbox")
	archives, err := filepath.Glob(filepath.Join(dir, ".box-setup-recovery.discarded.*.json"))
	if err != nil || len(archives) != 0 {
		t.Fatalf("process loss left a final-name archive: count=%d err=%v", len(archives), err)
	}
	partials, err := filepath.Glob(filepath.Join(dir, ".box-setup-recovery.discarded.*.partial"))
	if err != nil || len(partials) != 1 {
		t.Fatalf("process loss did not leave exactly one clearly partial name: count=%d err=%v", len(partials), err)
	}
	in.afterPhase = nil
	in.linkJournal = func(string, string) error { return errors.New("hard links unavailable") }
	archive, err := DiscardRecovery(context.Background(), in)
	if err != nil || archive == "" {
		t.Fatalf("replayed discard did not publish a complete archive: archive=%q err=%v", archive, err)
	}
	if info, statErr := os.Stat(archive); statErr != nil || info.Size() == 0 {
		t.Fatalf("replayed archive is missing or empty: err=%v", statErr)
	}
	report, err := PartialRecoveryArchives(in.DataDir)
	if err != nil || report.Count != 1 || len(report.Paths) != 1 || report.Paths[0] != partials[0] {
		t.Fatalf("replayed discard hid an earlier partial copy: report=%+v err=%v", report, err)
	}
}
