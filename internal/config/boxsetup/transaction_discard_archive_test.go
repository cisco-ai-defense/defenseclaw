// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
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
