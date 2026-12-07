// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// A recovery journal is untrusted; its side-entry list cannot claim the
// authoritative migration record and make Recover overwrite that record.
func TestBoxRecoveryRejectsMigrationRecordSideAliasBeforeMutation(t *testing.T) {
	in := setupInput(t, false)
	crashBoxSetupAfterConfig(t, in)
	journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
	raw, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	var state journal
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	recordPath := config.MigrationV10RecordPath(in.ConfigPath)
	beforeRecord, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	recordInfo, err := os.Stat(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	state.Record = fileState{Exists: true, Mode: recordInfo.Mode().Perm(), Bytes: beforeRecord}
	state.Extra = append(state.Extra, recordPath)
	if err := writeJournal(journalPath, state); err != nil {
		t.Fatal(err)
	}
	beforeConfig, err := os.ReadFile(in.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeJournal, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := Recover(context.Background(), in)
	if err == nil || recovered || !strings.Contains(err.Error(), "invalid side record") {
		t.Fatalf("migration record side alias accepted: recovered=%t error=%v", recovered, err)
	}
	for path, want := range map[string][]byte{in.ConfigPath: beforeConfig, recordPath: beforeRecord, journalPath: beforeJournal} {
		got, readErr := os.ReadFile(path)
		if readErr != nil || !bytes.Equal(got, want) {
			t.Errorf("refused alias changed %s: error=%v", filepath.Base(path), readErr)
		}
	}
}
