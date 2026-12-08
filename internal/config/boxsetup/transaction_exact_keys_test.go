// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

func TestBoxSetupRecoveryRejectsCaseVariantJournalKeys(t *testing.T) {
	for _, tc := range []struct {
		name, old, replacement string
	}{
		{"binary-state", `"had_binary":true`, `"had_binary":true,"Had_Binary":false`},
		{"duplicate-binary-state", `"had_binary":true`, `"had_binary":true,"had_binary":false`},
		{"saved-backup", `"backup":{"exists":true`, `"backup":{"exists":true,"Exists":false`},
		{"duplicate-saved-backup", `"backup":{"exists":true`, `"backup":{"exists":true,"exists":false`},
		{"saved-backup-mode", `"backup":{"exists":true,"mode":MODE`, `"backup":{"exists":true,"mode":MODE,"Mode":4095`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := setupInput(t, true)
			backupPath := in.ConfigPath + config.ConfigV9BackupSuffix
			if err := os.WriteFile(backupPath, []byte(sourceV9), 0o640); err != nil {
				t.Fatal(err)
			}
			// The journal saves the backup's mode as the host reads it: 0640
			// (416) on POSIX, 0666 (438) on Windows, where a writable file
			// reads as 0666 whatever mode it was written with.
			backupInfo, err := os.Stat(backupPath)
			if err != nil {
				t.Fatal(err)
			}
			mode := strconv.FormatUint(uint64(backupInfo.Mode().Perm()), 10)
			tc.old = strings.ReplaceAll(tc.old, "MODE", mode)
			tc.replacement = strings.ReplaceAll(tc.replacement, "MODE", mode)
			crashBoxSetupAfterConfig(t, in)
			sandboxDir := filepath.Join(in.DataDir, "sandbox")
			journalPath := filepath.Join(sandboxDir, journalName)
			j, exists, err := readJournal(journalPath, in.ConfigPath, sandboxDir)
			if err != nil || !exists {
				t.Fatalf("crash journal unavailable: exists=%t err=%v", exists, err)
			}
			for _, side := range j.Extra {
				if strings.HasPrefix(side, backupPath+".") {
					t.Fatalf("backup case is shadowed by a saved sibling: %s", filepath.Base(side))
				}
			}
			raw, err := os.ReadFile(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			changed := bytes.Replace(raw, []byte(tc.old), []byte(tc.replacement), 1)
			if bytes.Equal(changed, raw) {
				t.Fatalf("journal key fixture was absent: %s", tc.name)
			}
			if err := os.WriteFile(journalPath, changed, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := safefile.ProtectFile(journalPath); err != nil {
				t.Fatal(err)
			}
			paths := []string{in.ConfigPath, in.ConfigPath + config.ConfigV9BackupSuffix,
				config.MigrationV10RecordPath(in.ConfigPath), cfgtxn.GenerationPath(in.ConfigPath), in.BinaryPath}
			before := make(map[string]fileState, len(paths))
			for _, path := range paths {
				before[path], err = regular(path)
				if err != nil {
					t.Fatal(err)
				}
			}
			recovered, recoveryErr := Recover(context.Background(), in)
			if recoveryErr == nil || recovered {
				t.Fatalf("case-variant journal key accepted: recovered=%t err=%v", recovered, recoveryErr)
			}
			for _, path := range paths {
				after, readErr := regular(path)
				if readErr != nil || !reflect.DeepEqual(before[path], after) {
					t.Fatalf("refusal changed %s: before=%+v after=%+v err=%v", path, before[path], after, readErr)
				}
			}
			journalAfter, err := os.ReadFile(journalPath)
			if err != nil || !bytes.Equal(journalAfter, changed) {
				t.Fatalf("refusal changed the journal: %v", err)
			}
		})
	}
}
