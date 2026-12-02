// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package modelusage

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func tierPricing() config.PricingConfig {
	rates := func(in, out float64) config.PriceRatesConfig {
		return config.PriceRatesConfig{InputPerMTok: f(in), OutputPerMTok: f(out)}
	}
	base := rates(1, 4)
	base.CacheReadPerMTok = f(0.1)
	long := config.LongContextPriceConfig{AboveInputTokens: 1000, PriceRatesConfig: rates(5, 20)}
	long.CacheReadPerMTok = f(0.5)
	return config.PricingConfig{
		Version: "tier1",
		Models: []config.PriceEntryConfig{
			{Provider: "anthropic", Model: "tiered*", PriceRatesConfig: base, LongContext: &long},
			{Provider: "anthropic", Model: "flat*", PriceRatesConfig: base},
		},
		UnknownModel: config.PricingUnknownFallback,
		Fallback:     rates(2, 8),
	}
}

// One rule for every row: over the row's threshold the whole call is priced
// at the tier (cache rate fallbacks inside the tier included), at or under it
// at the row's rates, and a row without a tier never changes.
func TestComputeTierRule(t *testing.T) {
	tb := NewPriceTable(tierPricing())
	use := func(in, cr, out int64) Usage {
		return Usage{Input: in, CacheRead: cr, Output: out, Has: HasInput | HasOutput | HasCacheRead}
	}
	for _, tc := range []struct {
		name, model string
		u           Usage
		usd         float64
		tier        string
	}{
		{"at the threshold", "tiered-1", use(1000, 200, 100), (800*1 + 200*0.1 + 100*4) / 1e6, ""},
		{"over the threshold", "tiered-1", use(1001, 200, 100), (801*5 + 200*0.5 + 100*20) / 1e6, ReasonLongContext},
		{"cache counts toward the prompt", "tiered-1", use(1001, 1001, 0), (1001 * 0.5) / 1e6, ReasonLongContext},
		{"a row without a tier", "flat-1", use(5_000_000, 0, 100), (5_000_000*1 + 100*4) / 1e6, ""},
	} {
		usd, _, tier, ok := tb.ComputeTier("anthropic", tc.model, tc.u)
		if !ok || !near(usd, tc.usd) || tier != tc.tier {
			t.Errorf("%s: usd %v tier %q ok=%v, want %v %q", tc.name, usd, tier, ok, tc.usd, tc.tier)
		}
		if plain, _, _ := tb.Compute("anthropic", tc.model, tc.u); !near(plain, usd) {
			t.Errorf("%s: Compute %v and ComputeTier %v disagree", tc.name, plain, usd)
		}
	}
	// The fallback rates are one flat set: no tier.
	usd, key, tier, ok := tb.ComputeTier("anthropic", "unlisted", use(5_000_000, 0, 0))
	if !ok || key != "fallback" || tier != "" || !near(usd, 10) {
		t.Errorf("fallback: %v %q %q %v", usd, key, tier, ok)
	}
	// A call without an input count has no cost, tier or not.
	if _, _, _, ok := tb.ComputeTier("anthropic", "tiered-1", Usage{Output: 1, Has: HasOutput}); ok {
		t.Error("a call with no input count was priced")
	}
}

// A usage reason already set by another billing feature is kept: the tier
// does not overwrite it.
func TestLongContextReasonKeepsAnExistingReason(t *testing.T) {
	s := &snapshot{table: NewPriceTable(tierPricing()), cost: true}
	u := Usage{Input: 5000, Output: 10, Has: HasInput | HasOutput, Partial: "service_tier:priority"}
	f := facts()
	f.SelectedProvider, f.SelectedModel = "anthropic", "tiered-1"
	c := s.price(f, 200, &u, nil)
	if c.Partial != "service_tier:priority" || u.Partial != "service_tier:priority" || c.USD == nil || !near(*c.USD, (5000*5+10*20)/1e6) {
		t.Fatalf("%+v %q", c, u.Partial)
	}
}

// The seeded table: it decodes with no unknown key, validates, and every row
// whose source note records a long-context multiplier has the tier (one table,
// one rule: a row cannot say "billed N times" in prose and stay flat).
func TestSeededTableLongContextRowsMatchTheirNotes(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "bundles", "pricing", "default-pricing.json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(false)
	var doc struct {
		Sources []struct {
			Row  string `yaml:"row"`
			Note string `yaml:"note"`
		} `yaml:"_sources"`
		config.PricingConfig `yaml:",inline"`
	}
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	strict := yaml.NewDecoder(bytes.NewReader(raw))
	strict.KnownFields(true)
	var pricingOnly struct {
		Comment string                    `yaml:"_comment"`
		Sources []map[string]string       `yaml:"_sources"`
		Models  []config.PriceEntryConfig `yaml:"models"`
		Version string                    `yaml:"version"`
		Unknown string                    `yaml:"unknown_model"`
	}
	if err := strict.Decode(&pricingOnly); err != nil {
		t.Fatalf("the seed has a key the config does not know: %v", err)
	}
	notes := regexp.MustCompile(`(?i)billed \d+ times|long.context`)
	rows := map[string]*config.LongContextPriceConfig{}
	for _, m := range doc.Models {
		rows[strings.ToLower(m.Provider+"/"+m.Model)] = m.LongContext
	}
	seen := 0
	for _, s := range doc.Sources {
		if !notes.MatchString(s.Note) {
			continue
		}
		seen++
		lc, ok := rows[strings.ToLower(s.Row)]
		if !ok || lc == nil {
			t.Errorf("%s: the source note records a long-context rate but the row has no long_context tier", s.Row)
		}
	}
	if seen < 2 {
		t.Fatalf("only %d source notes record a long-context rate", seen)
	}
	for row, lc := range rows {
		if lc == nil {
			continue
		}
		var noted bool
		for _, s := range doc.Sources {
			if strings.EqualFold(s.Row, row) && notes.MatchString(s.Note) {
				noted = true
			}
		}
		if !noted {
			t.Errorf("%s: a long_context tier without a source note recording its rate", row)
		}
	}
}

// A row without a tier serialises (and so digests) as before; a tier is part
// of the digest, so a table that gains one is told apart.
func TestLongContextDigest(t *testing.T) {
	b, _ := json.Marshal(config.PriceEntryConfig{Provider: "p", Model: "m"})
	if strings.Contains(string(b), "long_context") {
		t.Fatalf("an untiered row grew a key: %s", b)
	}
	flat := tierPricing()
	flat.Models[0].LongContext = nil
	if NewPriceTable(flat).Digest() == NewPriceTable(tierPricing()).Digest() {
		t.Fatal("the digest ignores the long-context tier")
	}
}
