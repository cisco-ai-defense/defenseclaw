// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package boxsetup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestBoxSetupRecoveryRefusesChangedStagedBinaryMode(t *testing.T) {
	in := setupInput(t, false)
	crashBoxSetupAfterJournal(t, in)
	stagedPath := filepath.Join(in.StageDir, "box")
	if err := os.Chmod(stagedPath, 0o600); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
	journalBefore, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	recovered, recoveryErr := Recover(context.Background(), in)
	if recoveryErr == nil || recovered {
		t.Fatalf("changed staged binary mode accepted: recovered=%t err=%v", recovered, recoveryErr)
	}
	journalAfter, err := os.ReadFile(journalPath)
	if err != nil || !bytes.Equal(journalAfter, journalBefore) {
		t.Fatalf("refusal changed journal: %v", err)
	}
	staged, err := os.Stat(stagedPath)
	if err != nil || staged.Mode().Perm() != 0o600 {
		t.Fatalf("refusal changed staged binary mode: %v, %v", staged, err)
	}
}
