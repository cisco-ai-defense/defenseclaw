// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestBoxSetupKeepsPriorBackupPrivatelyAndRecordsItsLocation(t *testing.T) {
	in := setupInput(t, true)
	if err := Apply(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	backup := in.ConfigPath + config.ConfigV9BackupSuffix
	kept, err := filepath.Glob(backup + ".*")
	if err != nil || len(kept) != 1 {
		t.Fatalf("prior backup was not kept once: %v %v", kept, err)
	}
	info, err := os.Stat(kept[0])
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("kept backup mode = %o, want 600", info.Mode().Perm())
	}
	recordBytes, err := os.ReadFile(config.MigrationV10RecordPath(in.ConfigPath))
	if err != nil {
		t.Fatal(err)
	}
	var record struct {
		Notes []string `json:"notes"`
	}
	if err := json.Unmarshal(recordBytes, &record); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, note := range record.Notes {
		found = found || strings.Contains(note, kept[0])
	}
	if !found {
		t.Fatalf("migration record did not name kept prior backup: notes=%v", record.Notes)
	}
}
