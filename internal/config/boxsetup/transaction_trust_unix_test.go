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

//go:build !windows

package boxsetup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
)

func TestBoxSetupRecoveryRefusesPublicOrLinkedJournalPath(t *testing.T) {
	for _, kind := range []string{"data", "sandbox", "journal", "linked-ancestor"} {
		t.Run(kind, func(t *testing.T) {
			in := setupInput(t, false)
			original, err := os.ReadFile(in.ConfigPath)
			if err != nil {
				t.Fatal(err)
			}
			journalPath := seedRecoveryJournal(t, in, []byte("config_version: 9\nopenshell:\n  enabled: true\n"))
			switch kind {
			case "data":
				if err := os.Chmod(in.DataDir, 0o777); err != nil {
					t.Fatal(err)
				}
			case "sandbox":
				if err := os.Chmod(filepath.Dir(journalPath), 0o777); err != nil {
					t.Fatal(err)
				}
			case "journal":
				if err := os.Chmod(journalPath, 0o644); err != nil {
					t.Fatal(err)
				}
			case "linked-ancestor":
				alias := filepath.Join(filepath.Dir(in.ConfigPath), "linked-data")
				if err := os.Symlink(in.DataDir, alias); err != nil {
					t.Fatal(err)
				}
				in.DataDir = alias
			}
			recovered, recoverErr := Recover(context.Background(), in)
			if recoverErr == nil || recovered {
				t.Fatalf("unsafe recovery path accepted: recovered=%t err=%v", recovered, recoverErr)
			}
			got, err := os.ReadFile(in.ConfigPath)
			if err != nil || !bytes.Equal(got, original) {
				t.Fatalf("unsafe journal changed private config: %q, %v", got, err)
			}
			if _, err := os.Lstat(journalPath); err != nil {
				t.Fatalf("unsafe journal was removed: %v", err)
			}
		})
	}
}

func TestBoxSetupRecoveryRefusesLinkedAncestorOnly(t *testing.T) {
	in := setupInput(t, false)
	stageDigest, _, err := binarySetDigest(in.StageDir)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(in.DataDir)
	alias := filepath.Join(filepath.Dir(root), "linked-ancestor-only")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	realJournalPath := filepath.Join(in.DataDir, "sandbox", journalName)
	in.ConfigPath = filepath.Join(alias, "config.yaml")
	in.DataDir = filepath.Join(alias, "data")
	in.StageDir = filepath.Join(alias, "data", "sandbox", ".box-stage-test")
	in.BinaryPath = filepath.Join(alias, "data", "sandbox", "box-bin", "box")
	prior, err := regular(in.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	j := journal{Version: journalVersion, ConfigPath: in.ConfigPath,
		ConfigSHA256: cfgtxn.SHA256Hex(prior.Bytes), Config: prior,
		Candidate: fingerprint(prior), GenerationAfter: generationExpectation{Counter: 1, Reset: true},
		StageDir: in.StageDir, StageBinarySHA256: stageDigest}
	j.StageManifest, err = binarySetEntries(in.StageDir)
	if err != nil {
		t.Fatal(err)
	}
	j.DiscardDir = filepath.Join(in.DataDir, "sandbox", ".box-setup-discard-00000000000000000000000000000007")
	if err := writeJournal(realJournalPath, j); err != nil {
		t.Fatal(err)
	}
	journalBefore, err := os.ReadFile(realJournalPath)
	if err != nil {
		t.Fatal(err)
	}
	recovered, recoveryErr := Recover(context.Background(), in)
	if recoveryErr == nil || recovered {
		t.Fatalf("linked ancestor accepted: recovered=%t err=%v", recovered, recoveryErr)
	}
	configAfter, configErr := os.ReadFile(in.ConfigPath)
	journalAfter, journalErr := os.ReadFile(realJournalPath)
	if configErr != nil || !bytes.Equal(configAfter, prior.Bytes) || journalErr != nil || !bytes.Equal(journalAfter, journalBefore) {
		t.Fatalf("linked ancestor refusal changed config or journal: config=%v journal=%v", configErr, journalErr)
	}
	if _, err := os.Lstat(in.StageDir); err != nil {
		t.Fatalf("linked ancestor refusal removed stage: %v", err)
	}
}
