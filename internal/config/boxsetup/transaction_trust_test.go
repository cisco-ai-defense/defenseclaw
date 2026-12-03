// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
)

func seedRecoveryJournal(t *testing.T, in Input, prior []byte) string {
	t.Helper()
	path := filepath.Join(in.DataDir, "sandbox", journalName)
	j := journal{
		Version: journalVersion, ConfigPath: in.ConfigPath,
		ConfigSHA256: cfgtxn.SHA256Hex(prior),
		Config:       fileState{Exists: true, Mode: 0o600, Bytes: prior},
		StageDir:     in.StageDir,
	}
	if err := writeJournal(path, j); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBoxSetupRecoveryRejectsIncompleteJournalWithoutChangingConfig(t *testing.T) {
	in := setupInput(t, false)
	before, err := os.ReadFile(in.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
	if err := os.WriteFile(journalPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, recoverErr := Recover(context.Background(), in)
	if recoverErr == nil || recovered {
		t.Fatalf("incomplete recovery journal accepted: recovered=%t err=%v", recovered, recoverErr)
	}
	after, err := os.ReadFile(in.ConfigPath)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatalf("incomplete recovery journal changed config: %q, %v", after, err)
	}
	if _, err := os.Lstat(journalPath); err != nil {
		t.Fatalf("incomplete journal was removed: %v", err)
	}
}

func TestBoxSetupRecoveryRejectsForeignConfigJournal(t *testing.T) {
	in := setupInput(t, false)
	journalPath := seedRecoveryJournal(t, in, []byte("config_version: 9\nopenshell:\n  enabled: true\n"))
	otherPath := filepath.Join(filepath.Dir(in.ConfigPath), "other-config.yaml")
	other := []byte("config_version: 9\nopenshell:\n  enabled: false\n")
	if err := os.WriteFile(otherPath, other, 0o600); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(in.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	in.ConfigPath = otherPath
	recovered, recoverErr := Recover(context.Background(), in)
	if recoverErr == nil || recovered {
		t.Fatalf("foreign recovery journal accepted: recovered=%t err=%v", recovered, recoverErr)
	}
	for path, want := range map[string][]byte{otherPath: other, filepath.Join(filepath.Dir(otherPath), "config.yaml"): original} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("foreign journal changed %s: %q, %v", path, got, err)
		}
	}
	if _, err := os.Lstat(journalPath); err != nil {
		t.Fatalf("foreign journal was removed: %v", err)
	}
}

func TestBoxSetupRecoveryRejectsExternalSideRecordBeforeRestore(t *testing.T) {
	in := setupInput(t, false)
	original, err := os.ReadFile(in.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "unrelated.txt")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	forged := []byte("config_version: 9\nopenshell:\n  enabled: true\n")
	j := journal{
		Version: journalVersion, ConfigPath: in.ConfigPath,
		ConfigSHA256: cfgtxn.SHA256Hex(forged),
		Config:       fileState{Exists: true, Mode: 0o600, Bytes: forged},
		StageDir:     in.StageDir, Extra: []string{outside},
	}
	journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
	if err := writeJournal(journalPath, j); err != nil {
		t.Fatal(err)
	}
	recovered, recoverErr := Recover(context.Background(), in)
	if recoverErr == nil || recovered {
		t.Fatalf("external side record accepted: recovered=%t err=%v", recovered, recoverErr)
	}
	after, err := os.ReadFile(in.ConfigPath)
	if err != nil || !bytes.Equal(after, original) {
		t.Fatalf("external side record changed config: %q, %v", after, err)
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "keep" {
		t.Fatalf("external side record changed outside file: %q, %v", got, err)
	}
	if _, err := os.Lstat(journalPath); err != nil {
		t.Fatalf("rejected journal was removed: %v", err)
	}
}
