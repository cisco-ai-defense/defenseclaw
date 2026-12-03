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
