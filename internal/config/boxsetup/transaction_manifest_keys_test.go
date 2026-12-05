// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

func TestBoxSetupRecoveryRejectsNullOrAliasedManifestField(t *testing.T) {
	for _, variant := range []string{"null-size", "aliased-size"} {
		t.Run(variant, func(t *testing.T) {
			in := setupInput(t, false)
			if err := os.WriteFile(filepath.Join(in.StageDir, "box"), nil, 0o700); err != nil {
				t.Fatal(err)
			}
			in.StagePins["box"] = fmt.Sprintf("%x", sha256.Sum256(nil))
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
			var entries []map[string]json.RawMessage
			if err := json.Unmarshal(doc["stage_manifest"], &entries); err != nil || len(entries) != 1 {
				t.Fatalf("stage manifest fixture: entries=%d err=%v", len(entries), err)
			}
			switch variant {
			case "null-size":
				entries[0]["size"] = json.RawMessage("null")
			case "aliased-size":
				entries[0]["Size"] = json.RawMessage("0")
			}
			doc["stage_manifest"], err = json.Marshal(entries)
			if err != nil {
				t.Fatal(err)
			}
			changed, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(journalPath, changed, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := safefile.ProtectFile(journalPath); err != nil {
				t.Fatal(err)
			}
			configBefore, err := os.ReadFile(in.ConfigPath)
			if err != nil {
				t.Fatal(err)
			}
			recovered, err := Recover(context.Background(), in)
			if err == nil || recovered || !strings.Contains(err.Error(), "stage manifest entry") {
				t.Fatalf("malformed stage manifest accepted: recovered=%t err=%v", recovered, err)
			}
			configAfter, err := os.ReadFile(in.ConfigPath)
			if err != nil || !bytes.Equal(configBefore, configAfter) {
				t.Fatalf("refusal changed config: %v", err)
			}
			journalAfter, err := os.ReadFile(journalPath)
			if err != nil || !bytes.Equal(changed, journalAfter) {
				t.Fatalf("refusal changed journal: %v", err)
			}
		})
	}
}
