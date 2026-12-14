// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package avcagentid

import "strings"

const productSurfacePrefix = "urn:cisco:defenseclaw:v1:cmid:"

// ProductKey maps approved DefenseClaw product groups to IdFab catalog keys.
// Products with pending catalog entries stay unresolved.
func ProductKey(connector string) string {
	switch connector {
	case "claudecode", "cowork", "claudecowork":
		return "anthropic.claude-code"
	case "codex":
		return "openai.codex"
	case "cursor":
		return "anysphere.cursor"
	default:
		return ""
	}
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
	for _, connector := range []string{"claudecode", "codex", "cursor"} {
		if ProductKey(connector) == product {
			return cmid, product, true
		}
	}
	return "", "", false
}

func IsProductSurfaceID(id string) bool {
	_, _, ok := ParseProductSurfaceID(id)
	return ok
}
