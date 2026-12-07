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

func TestBoxSetupMigrationRecordNamesRetainedPriorBackup(t *testing.T) {
	in := setupInput(t, true)
	if err := Apply(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	kept, err := filepath.Glob(in.ConfigPath + config.ConfigV9BackupSuffix + ".*")
	if err != nil || len(kept) != 1 {
		t.Fatalf("retained backup count = %d, error %v", len(kept), err)
	}
	data, err := os.ReadFile(config.MigrationV10RecordPath(in.ConfigPath))
	if err != nil {
		t.Fatal(err)
	}
	var record struct {
		Notes []string `json:"notes"`
	}
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	for _, note := range record.Notes {
		if strings.Contains(note, kept[0]) {
			return
		}
	}
	t.Fatalf("migration record did not name retained backup %s", kept[0])
}
