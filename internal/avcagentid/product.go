// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package avcagentid

import "strings"

const productSurfacePrefix = "urn:cisco:defenseclaw:v1:cmid:"

// productKeys follows the connector mappings in Spec 018 and the IdFab catalog.
var productKeys = map[string]string{
	"amp":           "amp.amp",
	"antigravity":   "google.antigravity",
	"claudecode":    "anthropic.claude-code",
	"claudedesktop": "anthropic.claude-desktop",
	"codex":         "openai.codex",
	"copilot":       "github.copilot",
	"cursor":        "anysphere.cursor",
	"devin":         "cognition.devin",
	"hermes":        "nousresearch.hermes-agent",
	"kiro":          "amazon.kiro",
	"openclaw":      "openclaw.openclaw",
	"opencode":      "opencode.opencode",
}

// ProductKey maps approved DefenseClaw product groups to IdFab catalog keys.
// Products with pending catalog entries stay unresolved.
func ProductKey(connector string) string {
	if connector == "cowork" || connector == "claudecowork" {
		connector = "claudecode"
	}
	return productKeys[connector]
}

// ProductSurfaceID identifies a product on a device. The CMID keeps its case.
func ProductSurfaceID(cmid, connector string) string {
	cmid = NormalizeCMID(cmid)
	key := ProductKey(connector)
	if cmid == "" || key == "" {
		return ""
	}
	return productSurfacePrefix + cmid + ":product:" + key
}

func ParseProductSurfaceID(id string) (cmid, product string, ok bool) {
	rest, ok := strings.CutPrefix(id, productSurfacePrefix)
	if !ok {
		return "", "", false
	}
	cmid, product, ok = strings.Cut(rest, ":product:")
	if !ok || cmid == "" || NormalizeCMID(cmid) != cmid {
		return "", "", false
	}
	for _, catalogKey := range productKeys {
		if catalogKey == product {
			return cmid, product, true
		}
	}
	return "", "", false
}

func IsProductSurfaceID(id string) bool {
	_, _, ok := ParseProductSurfaceID(id)
	return ok
}
