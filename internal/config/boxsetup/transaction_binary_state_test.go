// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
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

func TestBoxSetupRecoveryRefusesLaterBinaryContent(t *testing.T) {
	for _, tc := range []struct {
		name, phase, target string
		prior               bool
		movePrior           bool
	}{
		{"stage", "journal", "stage", false, false},
		{"old-before-swap", "journal", "binary", true, false},
		{"old-mid-swap", "config", "previous", true, true},
		{"published-fresh", "binary", "binary", false, false},
		{"published-prior", "binary", "binary", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := setupInput(t, tc.prior)
			in.afterPhase = func(phase string) error {
				if phase == tc.phase {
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
				t.Fatal("binary crash injection did not run")
			}
			sandboxDir := filepath.Join(in.DataDir, "sandbox")
			previousDir := filepath.Join(sandboxDir, ".box-setup-previous")
			if tc.movePrior {
				if err := os.Rename(filepath.Dir(in.BinaryPath), previousDir); err != nil {
					t.Fatal(err)
				}
			}
			targets := map[string]string{
				"stage":    filepath.Join(in.StageDir, "box"),
				"binary":   in.BinaryPath,
				"previous": filepath.Join(previousDir, "box"),
			}
			original, err := os.ReadFile(targets[tc.target])
			if err != nil || len(original) == 0 {
				t.Fatalf("binary before later edit: length=%d err=%v", len(original), err)
			}
			later := append([]byte(nil), original...)
			later[0] ^= 1
			if err := os.WriteFile(targets[tc.target], later, 0o700); err != nil {
				t.Fatal(err)
			}
			paths := []string{in.ConfigPath, in.ConfigPath + config.ConfigV9BackupSuffix,
				config.MigrationV10RecordPath(in.ConfigPath), cfgtxn.GenerationPath(in.ConfigPath),
				filepath.Join(sandboxDir, journalName),
				targets["stage"], targets["binary"], targets["previous"]}
			journalState, exists, err := readJournal(filepath.Join(sandboxDir, journalName), in.ConfigPath, sandboxDir)
			if err != nil || !exists {
				t.Fatalf("crash journal unavailable: exists=%t err=%v", exists, err)
			}
			paths = append(paths, journalState.Extra...)
			before := make(map[string]fileState, len(paths))
			for _, path := range paths {
				state, err := regular(path)
				if err != nil {
					t.Fatal(err)
				}
				before[path] = state
			}
			recovered, recoveryErr := Recover(context.Background(), in)
			if recoveryErr == nil || recovered {
				t.Fatalf("later binary content was removed: recovered=%t err=%v", recovered, recoveryErr)
			}
			for _, path := range paths {
				after, err := regular(path)
				if err != nil || !reflect.DeepEqual(after, before[path]) {
					t.Fatalf("refusal changed %s: before=%+v after=%+v err=%v", path, before[path], after, err)
				}
			}
		})
	}
}

func TestBoxSetupRecoveryRefusesRenamedStagedBinary(t *testing.T) {
	in := setupInput(t, false)
	crashBoxSetupAfterJournal(t, in)
	originalPath := filepath.Join(in.StageDir, "box")
	renamedPath := filepath.Join(in.StageDir, "renamed-box")
	if err := os.Rename(originalPath, renamedPath); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
	journalBefore, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	recovered, recoveryErr := Recover(context.Background(), in)
	if recoveryErr == nil || recovered {
		t.Fatalf("renamed staged binary accepted: recovered=%t err=%v", recovered, recoveryErr)
	}
	if _, err := os.Lstat(originalPath); !os.IsNotExist(err) {
		t.Fatalf("refusal recreated original staged name: %v", err)
	}
	for path, want := range map[string][]byte{
		renamedPath: []byte("new pinned Box"), journalPath: journalBefore,
		in.ConfigPath: []byte(sourceV9),
	} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("refusal changed %s: %v", path, err)
		}
	}
}

func TestBoxSetupRejectsOversizedRecoveryJournalBeforeWrite(t *testing.T) {
	in := setupInput(t, true)
	backupPath := in.ConfigPath + config.ConfigV9BackupSuffix
	recordPath := config.MigrationV10RecordPath(in.ConfigPath)
	largeBackup := bytes.Repeat([]byte("b"), 12<<20)
	largeRecord := bytes.Repeat([]byte("r"), 12<<20)
	if err := os.WriteFile(backupPath, largeBackup, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recordPath, largeRecord, 0o640); err != nil {
		t.Fatal(err)
	}
	err := Apply(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), "journal exceeds") {
		t.Fatalf("oversized recovery journal was published: %v", err)
	}
	for path, want := range map[string][]byte{
		in.ConfigPath: []byte(sourceV9), backupPath: largeBackup, recordPath: largeRecord,
		in.BinaryPath: []byte("old pinned Box"), filepath.Join(in.StageDir, "box"): []byte("new pinned Box"),
	} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("oversized journal changed %s: %v", path, err)
		}
	}
	journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
	if _, err := os.Lstat(journalPath); !os.IsNotExist(err) {
		t.Fatalf("oversized journal was left on disk: %v", err)
	}
}
