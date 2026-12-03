// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func crashBoxSetupAfterJournal(t *testing.T, in Input) {
	t.Helper()
	in.afterPhase = func(phase string) error {
		if phase == "journal" {
			panic("simulated process loss")
		}
		return nil
	}
	panicked := false
	func() {
		defer func() { panicked = recover() != nil }()
		_ = Apply(context.Background(), in)
	}()
	if !panicked {
		t.Fatal("journal crash injection did not run")
	}
}

func TestBoxSetupRecoveryRefusesUnexpectedBinaryBeforeSwap(t *testing.T) {
	in := setupInput(t, false)
	crashBoxSetupAfterJournal(t, in)
	binaryDir := filepath.Dir(in.BinaryPath)
	if err := os.Mkdir(binaryDir, 0o700); err != nil {
		t.Fatal(err)
	}
	laterBinary := []byte("later independent binary")
	if err := os.WriteFile(in.BinaryPath, laterBinary, 0o700); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
	journalBefore, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	configBefore, err := os.ReadFile(in.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	recovered, recoveryErr := Recover(context.Background(), in)
	if recoveryErr == nil || recovered {
		t.Fatalf("unexpected binary was removed: recovered=%t err=%v", recovered, recoveryErr)
	}
	for path, want := range map[string][]byte{
		in.ConfigPath: configBefore, in.BinaryPath: laterBinary, journalPath: journalBefore,
		filepath.Join(in.StageDir, "box"): []byte("new pinned Box"),
	} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("refusal changed %s: %v", path, err)
		}
	}
}

func TestBoxSetupRecoveryBoundsJournalRead(t *testing.T) {
	in := setupInput(t, false)
	crashBoxSetupAfterJournal(t, in)
	journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
	const oversize = 32<<20 + 1
	if err := os.Truncate(journalPath, oversize); err != nil {
		t.Fatal(err)
	}
	configBefore, err := os.ReadFile(in.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	recovered, recoveryErr := Recover(context.Background(), in)
	if recoveryErr == nil || recovered || !strings.Contains(recoveryErr.Error(), "read limit") {
		t.Fatalf("oversized journal did not fail at bounded read: recovered=%t err=%v", recovered, recoveryErr)
	}
	configAfter, err := os.ReadFile(in.ConfigPath)
	if err != nil || !bytes.Equal(configAfter, configBefore) {
		t.Fatalf("oversized journal changed config: %v", err)
	}
	if info, err := os.Stat(journalPath); err != nil || info.Size() != oversize {
		t.Fatalf("refusal changed oversized journal: info=%v err=%v", info, err)
	}
}
