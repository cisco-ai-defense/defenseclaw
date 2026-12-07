// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// TokenomicsMinProductVersion is the first release that reads
// observability.tokenomics and observability.pricing. DefenseClaw 1.0.9 and
// earlier validate config.yaml against a closed schema and refuse the whole
// file when either key is present, whatever its value.
const TokenomicsMinProductVersion = "1.0.10"

// TokenomicsMinVersionKeysInRaw lists the tokenomics keys a config.yaml
// writes and the earliest release that understands all of them. Read the
// raw YAML so a key counts even when its value is false or empty.
func TokenomicsMinVersionKeysInRaw(raw []byte) (keys []string, floor string) {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil || doc == nil {
		return nil, ""
	}
	observability, _ := doc["observability"].(map[string]any)
	for _, k := range []string{"tokenomics", "pricing"} {
		if _, set := observability[k]; set {
			keys = append(keys, "observability."+k)
			floor = TokenomicsMinProductVersion
		}
	}
	pricing, _ := observability["pricing"].(map[string]any)
	models, _ := pricing["models"].([]any)
	for i, item := range models {
		model, _ := item.(map[string]any)
		if _, set := model["long_context"]; set {
			keys = append(keys, fmt.Sprintf("observability.pricing.models[%d].long_context", i))
			floor = "1.0.12"
		}
	}
	return keys, floor
}
