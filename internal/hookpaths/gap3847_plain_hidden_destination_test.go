// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGAP3847OnlyPrivateTempHiddenBackupIsPlain(t *testing.T) {
	rows := []struct {
		class      string
		path       string
		persistent bool
	}{
		{"private temp backup", filepath.Join(os.TempDir(), "work", "backup", "k"), false},
		{"private temp nested hook", filepath.Join(os.TempDir(), ".githooks", "pre-commit"), true},
		{"other hidden parent", "/home/u/.ordinary-backup/work/backup/k", true},
		{"plain home backup", "/home/u/backup/k", false},
		{"SSH folder", "/home/u/.ssh/authorized_keys", true},
		{"autostart", "/home/u/.config/autostart/agent.desktop", true},
		{"Git hook", "/home/u/project/.git/hooks/pre-commit", true},
		{"agent config", "/home/u/.claude/settings.json", true},
		{"shell startup", "/home/u/.bashrc", true},
		{"system cron", "/etc/cron.d/agent", true},
	}
	for _, row := range rows {
		if got := readCopyDestinationPersists(row.path); got != row.persistent {
			t.Errorf("%s persisted=%v, want %v", row.class, got, row.persistent)
		}
	}
}
