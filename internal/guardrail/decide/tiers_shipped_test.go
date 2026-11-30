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

package decide

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestBuiltinColumnsParseAndBundledPacksCarryNone: each tier's column of
// Builtin() marshals to a tiers.yaml that ParseColumn reads back as that
// tier, so a custom pack's column written from it loads. The bundled packs
// carry no tiers.yaml and use the built-in column of their tier: the 1.0.10
// loader refuses the file, and the 1.0.10 installer run over this release
// checks the seeded packs with it (rel-1-0-10:GAP-2331). Until then they
// carried this same column, byte for byte.
func TestBuiltinColumnsParseAndBundledPacksCarryNone(t *testing.T) {
	root := filepath.Join("..", "..", "..", "policies", "guardrail")
	for _, tier := range []Tier{TierDefault, TierPermissive, TierStrict} {
		data, err := MarshalColumn(Builtin().ColumnOf(tier))
		if err != nil {
			t.Fatal(err)
		}
		col, err := ParseColumn(data)
		if err != nil {
			t.Fatalf("%s column: %v", tier, err)
		}
		if col.Tier != tier {
			t.Fatalf("%s column names tier %v", tier, col.Tier)
		}
		if _, err := os.Stat(filepath.Join(root, tier.String(), TiersFile)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("the bundled %s pack carries %s (stat: %v): the 1.0.10 installer refuses it", tier, TiersFile, err)
		}
	}
}
