// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
)

func TestBoxSetupConflictBeforeCommitRestoresSideFilesAndJournal(t *testing.T) {
	in := setupInput(t, true)
	later := []byte("config_version: 9\nopenshell:\n  enabled: true\n  pack: strict\n")
	in.afterPhase = func(phase string) error {
		if phase == "record" {
			return os.WriteFile(in.ConfigPath, later, 0o640)
		}
		return nil
	}
	if err := Apply(context.Background(), in); !errors.Is(err, cfgtxn.ErrConflict) {
		t.Fatalf("concurrent config edit did not cause a conflict: %v", err)
	}
	if got, err := os.ReadFile(in.ConfigPath); err != nil || !bytes.Equal(got, later) {
		t.Fatalf("later config edit was not preserved: %v", err)
	}
	for _, item := range []struct{ path, want string }{
		{in.ConfigPath + config.ConfigV9BackupSuffix, "older backup"},
		{config.MigrationV10RecordPath(in.ConfigPath), "older record"},
	} {
		got, err := os.ReadFile(item.path)
		if err != nil || string(got) != item.want {
			t.Fatalf("side file was not rolled back: %s: %v", filepath.Base(item.path), err)
		}
	}
	for _, path := range []string{in.StageDir, filepath.Join(in.DataDir, "sandbox", journalName)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("conflicted setup left %s: %v", filepath.Base(path), err)
		}
	}
	if got, err := os.ReadFile(in.BinaryPath); err != nil || string(got) != "old pinned Box" {
		t.Fatalf("prior binary was changed by conflicted setup: %v", err)
	}
}

func TestBoxSetupCrashBeforeCommitRetainsLaterV9Edit(t *testing.T) {
	in := setupInput(t, false)
	in.afterPhase = func(phase string) error {
		if phase == "record" {
			panic("simulated process loss before config commit")
		}
		return nil
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("record crash injection was not reached")
			}
		}()
		_ = Apply(context.Background(), in)
	}()
	later := []byte("config_version: 9\nopenshell:\n  enabled: true\n  pack: strict\n")
	if err := os.WriteFile(in.ConfigPath, later, 0o640); err != nil {
		t.Fatal(err)
	}
	if recovered, err := Recover(context.Background(), in); err != nil || !recovered {
		t.Fatalf("interrupted setup did not recover around a later v9 edit: recovered=%t err=%v", recovered, err)
	}
	if got, err := os.ReadFile(in.ConfigPath); err != nil || !bytes.Equal(got, later) {
		t.Fatalf("recovery changed the later v9 config: %v", err)
	}
	for _, path := range []string{in.ConfigPath + config.ConfigV9BackupSuffix,
		config.MigrationV10RecordPath(in.ConfigPath), in.StageDir,
		filepath.Join(in.DataDir, "sandbox", journalName)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("crash recovery left an uncommitted setup file %s: %v", filepath.Base(path), err)
		}
	}
}

func TestBoxSetupRechecksStagedReleasePinsBeforeJournal(t *testing.T) {
	in := setupInput(t, false)
	if err := os.WriteFile(filepath.Join(in.StageDir, "box"), []byte("changed after download"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), in); err == nil {
		t.Fatal("changed staged binary was published")
	}
	if got, err := os.ReadFile(in.ConfigPath); err != nil || !bytes.Equal(got, []byte(sourceV9)) {
		t.Fatalf("refused staged binary changed config: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(in.DataDir, "sandbox", journalName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused staged binary wrote a recovery journal: %v", err)
	}
}

func TestBoxSetupDiscardAfterPublishedBinaryKeepsLaterConfigUntilReinstall(t *testing.T) {
	in := setupInput(t, true)
	in.afterPhase = func(phase string) error {
		if phase == "binary" {
			panic("simulated process loss after Box publication")
		}
		return nil
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("binary crash injection was not reached")
			}
		}()
		_ = Apply(context.Background(), in)
	}()
	current, err := os.ReadFile(in.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	later := append(append([]byte(nil), current...), []byte("# a later owner edit\n")...)
	if err := os.WriteFile(in.ConfigPath, later, 0o640); err != nil {
		t.Fatal(err)
	}
	if recovered, err := Recover(context.Background(), in); err == nil || recovered {
		t.Fatalf("automatic recovery overwrote a later edit: recovered=%v err=%v", recovered, err)
	}
	if discarded, err := DiscardRecovery(context.Background(), in); err != nil || !discarded {
		t.Fatalf("explicit discard failed: discarded=%v err=%v", discarded, err)
	}
	if pending, err := Pending(in); err != nil || !pending {
		t.Fatalf("Box became runnable before reinstall: pending=%v err=%v", pending, err)
	}
	if got, err := os.ReadFile(in.ConfigPath); err != nil || !bytes.Equal(got, later) {
		t.Fatalf("discard changed later config: %v", err)
	}
	if got, err := os.ReadFile(in.BinaryPath); err != nil || string(got) != "new pinned Box" {
		t.Fatalf("discard changed published binary: %v", err)
	}
	in.afterPhase = nil
	in.StageDir = filepath.Join(in.DataDir, "sandbox", ".box-stage-retry")
	if err := os.Mkdir(in.StageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(in.StageDir, "box"), []byte("new pinned Box"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if pending, err := Pending(in); err != nil || pending {
		t.Fatalf("reinstalled Box remains pending: pending=%v err=%v", pending, err)
	}
}
