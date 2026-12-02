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

package connector

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A Codex backup record that does not read or is not valid JSON is a problem
// of the data folder, not of Codex's config.toml: the error has to name the
// record so the operator does not edit the wrong file.
func TestReadCodexCopiedHomeBackupRecordNamesTheRecord(t *testing.T) {
	t.Run("missing record is not an error", func(t *testing.T) {
		record := filepath.Join(t.TempDir(), "config.toml.json")
		_, found, err := readCodexCopiedHomeBackupRecord(record)
		if err != nil || found {
			t.Fatalf("missing record: found=%v err=%v, want not found and no error", found, err)
		}
	})
	t.Run("corrupt record names its path", func(t *testing.T) {
		record := filepath.Join(t.TempDir(), "config.toml.json")
		if err := os.WriteFile(record, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, found, err := readCodexCopiedHomeBackupRecord(record)
		if err == nil || found {
			t.Fatalf("corrupt record: found=%v err=%v, want an error", found, err)
		}
		if !strings.Contains(err.Error(), record) {
			t.Fatalf("error does not name the record %s: %v", record, err)
		}
	})
	t.Run("unreadable record names its path", func(t *testing.T) {
		record := filepath.Join(t.TempDir(), "config.toml.json")
		if err := os.Mkdir(record, 0o700); err != nil { // a folder where the record file should be
			t.Fatal(err)
		}
		_, _, err := readCodexCopiedHomeBackupRecord(record)
		if err == nil || !strings.Contains(err.Error(), record) {
			t.Fatalf("unreadable record: error does not name %s: %v", record, err)
		}
	})
	t.Run("valid record reads", func(t *testing.T) {
		record := filepath.Join(t.TempDir(), "config.toml.json")
		if err := os.WriteFile(record, []byte(`{"version":1,"connector":"codex","logical_name":"config.toml"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		backup, found, err := readCodexCopiedHomeBackupRecord(record)
		if err != nil || !found || backup.Connector != "codex" {
			t.Fatalf("valid record: found=%v connector=%q err=%v", found, backup.Connector, err)
		}
	})
}

// On Windows the copied-home lookup is what reads the record; a corrupt one
// reaches the Codex setup check through it.
func TestCodexCopiedHomeNativeCommandsCorruptRecordNamesTheRecord(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the copied-home lookup is Windows only")
	}
	dataDir := t.TempDir()
	record := managedFileBackupPath(dataDir, "codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(record), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(record, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := codexCopiedHomeNativeCommands(dataDir, filepath.Join(t.TempDir(), "config.toml"))
	if err == nil || !strings.Contains(err.Error(), record) {
		t.Fatalf("error does not name the record %s: %v", record, err)
	}
}
