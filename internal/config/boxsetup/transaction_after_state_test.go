// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

func TestBoxSetupRecoveryRejectsAfterStateKeyAndNull(t *testing.T) {
	for _, item := range []struct {
		name, alias, aliasValue, nullField string
	}{
		{"candidate", "Exists", "true", "sha256"},
		{"backup_after", "Exists", "true", "mode"},
		{"record_after", "Exists", "true", "mode"},
		{"generation_after", "Counter", "1", "reset"},
	} {
		for _, variant := range []string{"case-variant", "null"} {
			t.Run(item.name+"/"+variant, func(t *testing.T) {
				in := setupInput(t, false)
				crashBoxSetupAfterConfig(t, in)
				journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
				raw, err := os.ReadFile(journalPath)
				if err != nil {
					t.Fatal(err)
				}
				var doc map[string]json.RawMessage
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatal(err)
				}
				original := doc[item.name]
				if len(original) < 2 || original[0] != '{' {
					t.Fatalf("journal lacks %s object", item.name)
				}
				if variant == "case-variant" {
					alias := []byte(`{"` + item.alias + `":` + item.aliasValue + `,`)
					doc[item.name] = append(alias, original[1:]...)
				} else {
					var nested map[string]json.RawMessage
					if err := json.Unmarshal(original, &nested); err != nil {
						t.Fatal(err)
					}
					if _, ok := nested[item.nullField]; !ok {
						t.Fatalf("journal lacks %s.%s", item.name, item.nullField)
					}
					nested[item.nullField] = json.RawMessage("null")
					doc[item.name], err = json.Marshal(nested)
					if err != nil {
						t.Fatal(err)
					}
				}
				changed, err := json.Marshal(doc)
				if err != nil || bytes.Equal(raw, changed) {
					t.Fatalf("after-state mutation did not change the journal: %v", err)
				}
				if err := os.WriteFile(journalPath, changed, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := safefile.ProtectFile(journalPath); err != nil {
					t.Fatal(err)
				}
				paths := []string{in.ConfigPath, in.ConfigPath + config.ConfigV9BackupSuffix,
					config.MigrationV10RecordPath(in.ConfigPath), cfgtxn.GenerationPath(in.ConfigPath),
					in.BinaryPath, filepath.Join(in.StageDir, "box")}
				before := make(map[string]fileState, len(paths))
				for _, path := range paths {
					before[path], err = regular(path)
					if err != nil {
						t.Fatal(err)
					}
				}
				recovered, err := Recover(context.Background(), in)
				want := "invalid candidate state"
				if variant == "null" {
					want = "null candidate state"
				}
				if recovered || err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("after-state %s accepted or wrong guard: recovered=%t err=%v", variant, recovered, err)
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
}
