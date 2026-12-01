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

package guardrail

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

// The bundled packs carry no tiers.yaml (rel-1-0-10:GAP-2331): each keeps
// the built-in column and its manifest names its tier. A copy that carries
// its tier's built-in column as tiers.yaml (DET111 D4) loads it, and the
// column names the pack's own tier.
func TestShippedPacksLoadTheirTiers(t *testing.T) {
	for _, tier := range []decide.Tier{decide.TierDefault, decide.TierPermissive, decide.TierStrict} {
		name := tier.String()
		source := filepath.Join("..", "..", "policies", "guardrail", name)
		rp, err := LoadRulePack(source)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rp.Tiers != nil {
			t.Fatalf("%s: the bundled pack loaded a tiers.yaml", name)
		}
		if got := rp.Posture(); got != name {
			t.Fatalf("%s: posture %q", name, got)
		}
		dir := filepath.Join(t.TempDir(), name)
		if err := os.CopyFS(dir, os.DirFS(source)); err != nil {
			t.Fatal(err)
		}
		column, err := decide.MarshalColumn(decide.Builtin().ColumnOf(tier))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, decide.TiersFile), column, 0o644); err != nil {
			t.Fatal(err)
		}
		rp, err = LoadRulePack(dir)
		if err != nil {
			t.Fatalf("%s copy with tiers.yaml: %v", name, err)
		}
		if rp.Tiers == nil || rp.Tiers.Tier != tier {
			t.Fatalf("%s copy: tiers.yaml column %+v", name, rp.Tiers)
		}
	}
}

// A tiers.yaml that does not pass decide's schema check refuses the pack
// with invalid_tiers; a pack without one loads with no column.
func TestRulePackTiersAreChecked(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pack")
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "policies", "guardrail", "default"))); err != nil {
		t.Fatal(err)
	}
	write := func(rel, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rp, err := LoadRulePack(dir)
	if err != nil {
		t.Fatalf("pack without tiers.yaml: %v", err)
	}
	if rp.Tiers != nil {
		t.Fatal("pack without tiers.yaml got a column")
	}
	write(decide.TiersFile, "version: 1\ntier: default\nrows:\n  - id: truncated\n    per_user: {floor: allow, levels: false}\n    managed: {floor: alert, levels: false}\n")
	_, err = LoadRulePack(dir)
	var packErr *RulePackError
	if !errors.As(err, &packErr) || packErr.Code != "invalid_tiers" {
		t.Fatalf("silent-allow tiers.yaml: err = %v, want invalid_tiers", err)
	}
}
