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

package setup

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/modelusage"
	"github.com/defenseclaw/defenseclaw/internal/substrate/kit"
)

// TestGAP1175ChartPricesKitDefaultModel: substrate-1 GAP-1175. The price
// table the chart seeds had no row for the model the Claude Code kit runs
// (kit.ClaudeCodeBedrockModel), so every call of a default actor landed in
// "other" with no cost and a dollar budget never saw it. The seeded table
// prices it, on Bedrock (the kit's route) and on the Claude API.
func TestGAP1175ChartPricesKitDefaultModel(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(chartDir, "files", "default-pricing.json"))
	if err != nil {
		t.Fatal(err)
	}
	var p config.PricingConfig
	if err := yaml.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	table := modelusage.NewPriceTable(p)
	u := modelusage.Usage{Input: 1_000_000, Output: 1_000_000, Has: modelusage.HasInput | modelusage.HasOutput}
	for _, c := range []struct{ provider, model string }{
		{"bedrock", kit.ClaudeCodeBedrockModel},
		{"bedrock", "global.anthropic.claude-haiku-5-5"},
		{"anthropic", "claude-haiku-5-5"},
	} {
		if key := table.ModelKey(c.provider, c.model); key == "other" {
			t.Errorf("%s/%s: no price row (model other)", c.provider, c.model)
		}
		usd, _, ok := table.Compute(c.provider, c.model, u)
		if !ok || usd <= 0 {
			t.Errorf("%s/%s: no cost (%v %v)", c.provider, c.model, usd, ok)
		}
	}
}
