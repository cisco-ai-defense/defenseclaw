// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func lcRates(in, out float64) PriceRatesConfig {
	return PriceRatesConfig{InputPerMTok: &in, OutputPerMTok: &out}
}

// A row's long-context tier needs a threshold and both base rates, every
// refusal names the key, and a valid tier passes.
func TestPricingLongContextValidation(t *testing.T) {
	row := func(lc *LongContextPriceConfig) PricingConfig {
		return PricingConfig{Version: "v1", Models: []PriceEntryConfig{
			{Provider: "anthropic", Model: "m*", PriceRatesConfig: lcRates(1, 2), LongContext: lc},
		}}
	}
	neg := -1.0
	for _, tc := range []struct {
		name string
		lc   *LongContextPriceConfig
		want string // "" valid
	}{
		{"valid", &LongContextPriceConfig{AboveInputTokens: 100000, PriceRatesConfig: lcRates(5, 10)}, ""},
		{"no tier", nil, ""},
		{"no threshold", &LongContextPriceConfig{PriceRatesConfig: lcRates(5, 10)}, "long_context.above_input_tokens"},
		{"threshold too large", &LongContextPriceConfig{AboveInputTokens: TokenomicsMaxLongContextTokens + 1, PriceRatesConfig: lcRates(5, 10)}, "long_context.above_input_tokens"},
		{"no input rate", &LongContextPriceConfig{AboveInputTokens: 10, PriceRatesConfig: PriceRatesConfig{OutputPerMTok: &neg}}, "long_context.input_per_mtok"},
		{"negative rate", &LongContextPriceConfig{AboveInputTokens: 10, PriceRatesConfig: PriceRatesConfig{InputPerMTok: &neg, OutputPerMTok: &neg}}, "long_context.input_per_mtok"},
	} {
		err := row(tc.lc).Validate()
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), "observability.pricing.models[0]."+tc.want)):
			t.Errorf("%s: error %v does not name %s", tc.name, err, tc.want)
		}
	}
}
