//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoxSetupWindowsStagePinAdmitsFixtureAndRejectsChangedBytes(t *testing.T) {
	good := setupInput(t, false)
	info, err := os.Stat(filepath.Join(good.StageDir, "box"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o111 != 0 {
		t.Fatalf("Windows fixture unexpectedly reports POSIX executable bits: %v", info.Mode())
	}
	good.afterPhase = func(phase string) error {
		if phase == "journal" {
			return errors.New("injected after pinned stage admission")
		}
		return nil
	}
	if err := Apply(context.Background(), good); err == nil ||
		!strings.Contains(err.Error(), "injected after pinned stage admission") {
		t.Fatalf("hash-matching Windows stage did not reach journal phase: %v", err)
	}
	assertRestored(t, good, false, "journal")

	changed := setupInput(t, false)
	if err := os.WriteFile(filepath.Join(changed.StageDir, "box"), []byte("changed after pin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), changed); err == nil || !strings.Contains(err.Error(), "release pin") {
		t.Fatalf("changed Windows stage did not fail its release pin: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(changed.DataDir, "sandbox", journalName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("changed stage created a recovery journal: %v", err)
	}
}
