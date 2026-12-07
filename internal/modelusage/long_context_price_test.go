// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package modelusage

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// Seeded long-context prices. The Claude Haiku 5.5 rows bill a prompt over
// 100,000 tokens (cached tokens included) at 5 times their list rates, the
// whole call; the rows' notes in bundles/pricing/default-pricing.json record
// both. The expected dollars below are written out here, never read back
// from the table under test.
const (
	haikuLongThreshold = 100_000
	// USD per million tokens: up to the threshold, then over it.
	haikuIn, haikuOut, haikuCR, haikuCW                 = 0.10, 0.50, 0.01, 0.125
	haikuLongIn, haikuLongOut, haikuLongCR, haikuLongCW = 0.50, 2.50, 0.05, 0.625
)

func seededPricing(t *testing.T) config.PricingConfig {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "bundles", "pricing", "default-pricing.json"))
	if err != nil {
		t.Fatal(err)
	}
	var p config.PricingConfig
	if err := yaml.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("the seeded table does not validate: %v", err)
	}
	return p
}

// haikuPrompt is a prompt of n input tokens: 10,000 cache writes, 50,000
// cache reads and the rest uncached, with 2,000 output tokens.
func haikuPrompt(n int64) Usage {
	return Usage{
		Input: n, Output: 2000, CacheRead: 50_000, CacheCreation: 10_000,
		Has: HasInput | HasOutput | HasCacheRead | HasCacheCreation,
	}
}

func haikuUSD(n int64, in, out, cr, cw float64) float64 {
	return (float64(n-60_000)*in + 50_000*cr + 10_000*cw + 2000*out) / 1e6
}

// haiku55Models are the affected models: both providers of the seed, the
// Bedrock inference-profile spellings of the kit's default model included.
var haiku55Models = []struct{ provider, model string }{
	{"anthropic", "claude-haiku-5-5"},
	{"anthropic", "claude-haiku-5-5-20261101"},
	{"bedrock", "claude-haiku-5-5"},
	{"bedrock", "global.anthropic.claude-haiku-5-5"},
	{"bedrock", "us.anthropic.claude-haiku-5-5"},
}

// A prompt of exactly 100,000 tokens is at the base rate; one token more is
// billed at the long-context rate, on every affected model.
func TestSeededHaiku55PricesLongContextAtTheTier(t *testing.T) {
	tb := NewPriceTable(seededPricing(t))
	for _, m := range haiku55Models {
		under, _, ok := tb.Compute(m.provider, m.model, haikuPrompt(haikuLongThreshold))
		if want := haikuUSD(haikuLongThreshold, haikuIn, haikuOut, haikuCR, haikuCW); !ok || !near(under, want) {
			t.Errorf("%s/%s at %d tokens: %v ok=%v, want the base rate %v", m.provider, m.model, haikuLongThreshold, under, ok, want)
		}
		over, _, ok := tb.Compute(m.provider, m.model, haikuPrompt(haikuLongThreshold+1))
		if want := haikuUSD(haikuLongThreshold+1, haikuLongIn, haikuLongOut, haikuLongCR, haikuLongCW); !ok || !near(over, want) {
			t.Errorf("%s/%s at %d tokens: %v ok=%v, want the long-context rate %v", m.provider, m.model, haikuLongThreshold+1, over, ok, want)
		}
	}
}

// The usage record carries the long_context reason when, and only when, the
// call was priced at the tier, and the budget is charged that cost.
func TestSeededHaiku55RecordAndBudgetUseTheTier(t *testing.T) {
	for _, tc := range []struct {
		name       string
		prompt     int64
		wantUSD    float64
		wantReason string
	}{
		{"just under", haikuLongThreshold, haikuUSD(haikuLongThreshold, haikuIn, haikuOut, haikuCR, haikuCW), ""},
		{"just over", haikuLongThreshold + 1, haikuUSD(haikuLongThreshold+1, haikuLongIn, haikuLongOut, haikuLongCR, haikuLongCW), "long_context"},
	} {
		for _, m := range haiku55Models {
			e := NewEngine(newCapture())
			charges := &nativeChargeSink{}
			e.SetSpendSink(charges)
			e.Apply(enabled(), seededPricing(t))
			f := facts()
			f.RequestedProvider, f.RequestedModel = m.provider, m.model
			f.SelectedProvider, f.SelectedModel = m.provider, m.model
			f.ChargeKeys = []string{"user:u1"}
			c := e.Begin(context.Background(), f)
			c.UpstreamHeader(200, http.Header{})
			// input_tokens is the uncached count; the cache counters are added to it.
			c.Body([]byte(`{"usage":{"input_tokens":` + itoa(int(tc.prompt-60_000)) +
				`,"cache_read_input_tokens":50000,"cache_creation_input_tokens":10000,"output_tokens":2000}}`))
			rec := c.End(nil)
			e.Apply(config.TokenomicsConfig{}, config.PricingConfig{})
			label := tc.name + " " + m.provider + "/" + m.model
			if rec.Usage.Input != tc.prompt || rec.Cost.USD == nil || !near(*rec.Cost.USD, tc.wantUSD) || rec.Cost.Basis != BasisComputed {
				t.Errorf("%s: input %d cost %v basis %q, want %v", label, rec.Usage.Input, rec.Cost.USD, rec.Cost.Basis, tc.wantUSD)
				continue
			}
			if rec.Usage.Partial != tc.wantReason || rec.Cost.Partial != tc.wantReason {
				t.Errorf("%s: usage.partial %q cost.partial %q, want %q", label, rec.Usage.Partial, rec.Cost.Partial, tc.wantReason)
			}
			if len(charges.usd) != 1 || !charges.known[0] || !near(charges.usd[0], tc.wantUSD) {
				t.Errorf("%s: budget charges %v known %v, want one charge of %v", label, charges.usd, charges.known, tc.wantUSD)
			}
		}
	}
}

// The same rule prices a native OTel import and a Claude API row with a
// larger prompt and no cache split.
func TestSeededHaiku55NativeRecordUsesTheTier(t *testing.T) {
	e := NewEngine()
	charges := &nativeChargeSink{}
	e.SetSpendSink(charges)
	e.Apply(enabled(), seededPricing(t))
	defer e.Apply(config.TokenomicsConfig{}, config.PricingConfig{})
	rec := nativeRecord(nil)
	rec.Facts.SelectedProvider, rec.Facts.SelectedModel = "anthropic", "claude-haiku-5-5"
	rec.Facts.ChargeKeys = []string{"user:u1"}
	rec.Usage = Usage{Input: 400_000, Output: 1000, Has: HasInput | HasOutput}
	out, ok := e.RecordNative(rec)
	want := (400_000*haikuLongIn + 1000*haikuLongOut) / 1e6
	if !ok || out.Cost.USD == nil || !near(*out.Cost.USD, want) || out.Usage.Partial != "long_context" {
		t.Fatalf("native record: %+v usage.partial %q, want %v", out.Cost, out.Usage.Partial, want)
	}
	if len(charges.usd) != 1 || !near(charges.usd[0], want) {
		t.Fatalf("budget charges %v, want %v", charges.usd, want)
	}
}
