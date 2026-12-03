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
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

func seedRecoveryJournal(t *testing.T, in Input, prior []byte) string {
	t.Helper()
	path := filepath.Join(in.DataDir, "sandbox", journalName)
	stageDigest, _, err := binarySetDigest(in.StageDir)
	if err != nil {
		t.Fatal(err)
	}
	stageEntries, err := binarySetEntries(in.StageDir)
	if err != nil {
		t.Fatal(err)
	}
	j := journal{
		Version: journalVersion, ConfigPath: in.ConfigPath,
		ConfigSHA256:      cfgtxn.SHA256Hex(prior),
		Config:            fileState{Exists: true, Mode: 0o600, Bytes: prior},
		Candidate:         fingerprint(fileState{Exists: true, Mode: 0o600, Bytes: prior}),
		GenerationAfter:   generationExpectation{Counter: 1, Reset: true},
		StageBinarySHA256: stageDigest,
		StageManifest:     stageEntries,
		StageDir:          in.StageDir,
		DiscardDir:        filepath.Join(in.DataDir, "sandbox", ".box-setup-discard-00000000000000000000000000000004"),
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
	if err := safefile.ProtectFile(journalPath); err != nil {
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

func TestBoxSetupRecoveryRejectsMissingSavedStateWithoutChangingPriorFiles(t *testing.T) {
	for _, missing := range []string{"backup", "record", "generation", "had_binary", "extra", "backup.exists",
		"backup.exists-null", "backup.mode-null", "backup.bytes-null", "record.exists-null",
		"generation.bytes-null", "had_binary-null", "config.mode-out-of-range", "backup.mode-out-of-range",
		"record.mode-out-of-range", "generation.mode-out-of-range"} {
		t.Run(missing, func(t *testing.T) {
			in := setupInput(t, true)
			paths := []string{in.ConfigPath, in.ConfigPath + config.ConfigV9BackupSuffix,
				config.MigrationV10RecordPath(in.ConfigPath), cfgtxn.GenerationPath(in.ConfigPath), in.BinaryPath}
			before := make(map[string][]byte, len(paths))
			for _, path := range paths {
				var err error
				before[path], err = os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
			}
			stageDigest, _, err := binarySetDigest(in.StageDir)
			if err != nil {
				t.Fatal(err)
			}
			stageEntries, err := binarySetEntries(in.StageDir)
			if err != nil {
				t.Fatal(err)
			}
			priorDigest, _, err := binarySetDigest(filepath.Dir(in.BinaryPath))
			if err != nil {
				t.Fatal(err)
			}
			j := journal{Version: journalVersion, ConfigPath: in.ConfigPath,
				ConfigSHA256: cfgtxn.SHA256Hex(before[in.ConfigPath]), StageDir: in.StageDir, HadBinary: true,
				StageBinarySHA256: stageDigest, StageManifest: stageEntries, PriorBinarySHA256: priorDigest,
				DiscardDir: filepath.Join(in.DataDir, "sandbox", ".box-setup-discard-00000000000000000000000000000005")}
			j.Config = fileState{Exists: true, Mode: 0o640, Bytes: before[in.ConfigPath]}
			j.Backup = fileState{Exists: true, Mode: 0o640, Bytes: before[paths[1]]}
			j.Record = fileState{Exists: true, Mode: 0o640, Bytes: before[paths[2]]}
			j.Generation = fileState{Exists: true, Mode: 0o640, Bytes: before[paths[3]]}
			j.Candidate = fingerprint(fileState{Exists: true, Mode: 0o640, Bytes: []byte("candidate config")})
			j.BackupAfter = fingerprint(j.Backup)
			j.RecordAfter = fingerprint(j.Record)
			j.GenerationAfter = generationExpectation{Counter: 1, Reset: true}
			raw, err := json.Marshal(j)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			switch missing {
			case "had_binary-null":
				fields["had_binary"] = json.RawMessage("null")
			case "backup.exists", "backup.exists-null", "backup.mode-null", "backup.bytes-null",
				"record.exists-null", "generation.bytes-null", "config.mode-out-of-range",
				"backup.mode-out-of-range", "record.mode-out-of-range", "generation.mode-out-of-range":
				stateName := "backup"
				switch missing {
				case "config.mode-out-of-range":
					stateName = "config"
				case "record.exists-null", "record.mode-out-of-range":
					stateName = "record"
				case "generation.bytes-null", "generation.mode-out-of-range":
					stateName = "generation"
				}
				var saved map[string]json.RawMessage
				if err := json.Unmarshal(fields[stateName], &saved); err != nil {
					t.Fatal(err)
				}
				switch missing {
				case "backup.exists":
					delete(saved, "exists")
				case "backup.exists-null":
					saved["exists"] = json.RawMessage("null")
				case "record.exists-null":
					saved["exists"] = json.RawMessage("null")
				case "backup.mode-null":
					saved["mode"] = json.RawMessage("null")
				case "backup.bytes-null":
					saved["bytes"] = json.RawMessage("null")
				case "generation.bytes-null":
					saved["bytes"] = json.RawMessage("null")
				case "config.mode-out-of-range", "backup.mode-out-of-range",
					"record.mode-out-of-range", "generation.mode-out-of-range":
					saved["mode"] = json.RawMessage("4095")
				}
				fields[stateName], err = json.Marshal(saved)
			default:
				delete(fields, missing)
			}
			if err != nil {
				t.Fatal(err)
			}
			raw, err = json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
			if err := os.WriteFile(journalPath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := safefile.ProtectFile(journalPath); err != nil {
				t.Fatal(err)
			}
			recovered, err := Recover(context.Background(), in)
			if err == nil || recovered {
				t.Fatalf("partial journal accepted: recovered=%t err=%v", recovered, err)
			}
			for _, path := range paths {
				after, readErr := os.ReadFile(path)
				if readErr != nil || !bytes.Equal(after, before[path]) {
					t.Fatalf("partial journal changed %s: %q, %v", path, after, readErr)
				}
			}
			if _, err := os.Lstat(journalPath); err != nil {
				t.Fatalf("partial journal was removed: %v", err)
			}
		})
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
		ConfigSHA256:    cfgtxn.SHA256Hex(forged),
		Config:          fileState{Exists: true, Mode: 0o600, Bytes: forged},
		Candidate:       fingerprint(fileState{Exists: true, Mode: 0o600, Bytes: original}),
		GenerationAfter: generationExpectation{Counter: 1, Reset: true},
		StageDir:        in.StageDir, Extra: []string{outside},
	}
	j.StageBinarySHA256, _, err = binarySetDigest(in.StageDir)
	if err != nil {
		t.Fatal(err)
	}
	j.StageManifest, err = binarySetEntries(in.StageDir)
	if err != nil {
		t.Fatal(err)
	}
	j.DiscardDir = filepath.Join(in.DataDir, "sandbox", ".box-setup-discard-00000000000000000000000000000006")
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
