// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
)

func crashBoxSetupAfterConfig(t *testing.T, in Input) {
	t.Helper()
	in.afterPhase = func(phase string) error {
		if phase == "config" {
			panic("simulated process loss")
		}
		return nil
	}
	var applyErr error
	panicked := false
	func() {
		defer func() { panicked = recover() != nil }()
		applyErr = Apply(context.Background(), in)
	}()
	if !panicked {
		t.Fatalf("config crash injection did not run: %v", applyErr)
	}
}

func TestBoxSetupRecoveryRejectsThirdWriterState(t *testing.T) {
	for _, changed := range []string{"config", "backup", "record", "generation"} {
		t.Run(changed, func(t *testing.T) {
			in := setupInput(t, true)
			crashBoxSetupAfterConfig(t, in)
			paths := map[string]string{
				"config":     in.ConfigPath,
				"backup":     in.ConfigPath + config.ConfigV9BackupSuffix,
				"record":     config.MigrationV10RecordPath(in.ConfigPath),
				"generation": cfgtxn.GenerationPath(in.ConfigPath),
			}
			if err := os.WriteFile(paths[changed], []byte(fmt.Sprintf("later writer changed %s\n", changed)), 0o600); err != nil {
				t.Fatal(err)
			}
			before := make(map[string]fileState, len(paths))
			for name, path := range paths {
				var err error
				before[name], err = regular(path)
				if err != nil {
					t.Fatal(err)
				}
			}
			journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
			journalBefore, err := os.ReadFile(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			binaryBefore, err := os.ReadFile(in.BinaryPath)
			if err != nil {
				t.Fatal(err)
			}
			recovered, recoveryErr := Recover(context.Background(), in)
			if recoveryErr == nil || recovered {
				t.Fatalf("later %s state was overwritten: recovered=%t err=%v", changed, recovered, recoveryErr)
			}
			for name, path := range paths {
				after, err := regular(path)
				if err != nil || !reflect.DeepEqual(after, before[name]) {
					t.Fatalf("recovery changed %s after later writer: before=%+v after=%+v err=%v", name, before[name], after, err)
				}
			}
			journalAfter, journalErr := os.ReadFile(journalPath)
			binaryAfter, binaryErr := os.ReadFile(in.BinaryPath)
			if journalErr != nil || !bytes.Equal(journalBefore, journalAfter) || binaryErr != nil || !bytes.Equal(binaryBefore, binaryAfter) {
				t.Fatalf("refused recovery changed journal or binary: journal=%v binary=%v", journalErr, binaryErr)
			}
		})
	}
}

func TestBoxSetupRecoveryKeepsGenerationMonotonic(t *testing.T) {
	in := setupInput(t, false)
	crashBoxSetupAfterConfig(t, in)
	before, err := cfgtxn.ReadGenerationState(in.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := Recover(context.Background(), in)
	if err != nil || !recovered {
		t.Fatalf("recover committed config: recovered=%t err=%v", recovered, err)
	}
	after, err := cfgtxn.ReadGenerationState(in.ConfigPath)
	if err != nil || after.Generation <= before.Generation || after.ConfigSHA256 != cfgtxn.SHA256Hex([]byte(sourceV9)) {
		t.Fatalf("generation moved backwards on recovery: before=%+v after=%+v err=%v", before, after, err)
	}
}

func TestBoxSetupRecoveryRejectsLaterSideRecordSibling(t *testing.T) {
	for _, sibling := range []string{"backup", "record"} {
		t.Run(sibling, func(t *testing.T) {
			in := setupInput(t, true)
			crashBoxSetupAfterConfig(t, in)
			sandboxDir := filepath.Join(in.DataDir, "sandbox")
			journalPath := filepath.Join(sandboxDir, journalName)
			j, exists, err := readJournal(journalPath, in.ConfigPath, sandboxDir)
			if err != nil || !exists || len(j.Extra) != 2 {
				t.Fatalf("crash did not preserve both side records: exists=%t extra=%d err=%v", exists, len(j.Extra), err)
			}
			var sidePath string
			for _, path := range j.Extra {
				if (sibling == "backup" && strings.HasPrefix(path, in.ConfigPath+config.ConfigV9BackupSuffix+".")) ||
					(sibling == "record" && strings.HasPrefix(path, strings.TrimSuffix(config.MigrationV10RecordPath(in.ConfigPath), ".json")+".")) {
					sidePath = path
				}
			}
			if sidePath == "" {
				t.Fatalf("%s sibling is missing from journal", sibling)
			}
			if err := os.WriteFile(sidePath, []byte("later side record writer"), 0o600); err != nil {
				t.Fatal(err)
			}
			paths := []string{in.ConfigPath, in.ConfigPath + config.ConfigV9BackupSuffix,
				config.MigrationV10RecordPath(in.ConfigPath), cfgtxn.GenerationPath(in.ConfigPath),
				in.BinaryPath, journalPath, sidePath}
			before := make(map[string]fileState, len(paths))
			for _, path := range paths {
				before[path], err = regular(path)
				if err != nil {
					t.Fatal(err)
				}
			}
			recovered, recoveryErr := Recover(context.Background(), in)
			if recoveryErr == nil || recovered {
				t.Fatalf("later side record was deleted: recovered=%t err=%v", recovered, recoveryErr)
			}
			for _, path := range paths {
				after, readErr := regular(path)
				if readErr != nil || !reflect.DeepEqual(before[path], after) {
					t.Fatalf("refusal changed %s: before=%+v after=%+v err=%v", path, before[path], after, readErr)
				}
			}
		})
	}
}
