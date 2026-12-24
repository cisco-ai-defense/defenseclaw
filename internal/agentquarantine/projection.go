// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
)

// Message is the denial text shared by the gateway and the native hook.
const Message = "AI Defense quarantined this agent."

// CheckedHeader reports the decimal version of the trusted projection the
// gateway used for the registered product. A different version cannot clear
// a native hook's known local quarantine.
const CheckedHeader = "X-DefenseClaw-Quarantine-Checked"

// HookProjection is the local view for managed hook launchers. It contains no
// tenant or device identifiers. A trusted machine scope protects the file and
// the controller writes this view only after checking the enrolled target.
type HookProjection struct {
	Version    int  `json:"version"`
	ClaudeCode bool `json:"claude_code"`
	Codex      bool `json:"codex"`
	Cursor     bool `json:"cursor"`
	Copilot    bool `json:"copilot"`
}

const (
	legacyHookProjectionVersion = 1
	hookProjectionVersion       = 2
	maxHookProjectionSize       = 1024

	// LegacyHookProjectionName is kept readable by the original Windows
	// launchers during an upgrade. Write the new format to HookProjectionName.
	LegacyHookProjectionName = "hooks.json"
	// HookProjectionName is the expanded machine projection for four products.
	HookProjectionName = "hooks-v2.json"
)

// Project derives the hook view for the current authenticated enrollment.
func (s State) Project(enrollment Enrollment) HookProjection {
	return HookProjection{
		Version:    hookProjectionVersion,
		ClaudeCode: s.engaged(enrollment, productClaudeCode),
		Codex:      s.engaged(enrollment, productCodex),
		Cursor:     s.engaged(enrollment, productCursor),
		Copilot:    s.engaged(enrollment, productCopilot),
	}
}

var projectionFlagNames = [productCount]string{
	productClaudeCode: "claude_code",
	productCodex:      "codex",
	productCursor:     "cursor",
	productCopilot:    "copilot",
}

func readInstalledHookProjection(path string, read func(string) (HookProjection, bool)) (HookProjection, bool) {
	if path == "" {
		return HookProjection{}, false
	}
	dir := filepath.Dir(path)
	if projection, ok := read(filepath.Join(dir, HookProjectionName)); ok &&
		projection.Version == hookProjectionVersion {
		return projection, true
	}
	if projection, ok := read(filepath.Join(dir, LegacyHookProjectionName)); ok &&
		projection.Version == legacyHookProjectionVersion {
		return projection, true
	}
	return HookProjection{}, false
}

func decodeHookProjection(raw []byte) (HookProjection, bool) {
	if len(raw) > maxHookProjectionSize {
		return HookProjection{}, false
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return HookProjection{}, false
	}

	fields := make(map[string]json.RawMessage, productCount+1)
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return HookProjection{}, false
		}
		if _, exists := fields[name]; exists {
			return HookProjection{}, false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return HookProjection{}, false
		}
		fields[name] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return HookProjection{}, false
	}
	var version int
	if _, err := decoder.Token(); err != io.EOF || json.Unmarshal(fields["version"], &version) != nil {
		return HookProjection{}, false
	}
	var productLimit quarantineProduct
	switch version {
	case legacyHookProjectionVersion:
		productLimit = productCursor
	case hookProjectionVersion:
		productLimit = productCount
	default:
		return HookProjection{}, false
	}
	if len(fields) != int(productLimit)+1 {
		return HookProjection{}, false
	}
	var flags [productCount]bool
	for product, name := range projectionFlagNames[:productLimit] {
		var flag *bool
		if json.Unmarshal(fields[name], &flag) != nil || flag == nil {
			return HookProjection{}, false
		}
		flags[product] = *flag
	}
	return HookProjection{
		Version: version, ClaudeCode: flags[productClaudeCode], Codex: flags[productCodex],
		Cursor: flags[productCursor], Copilot: flags[productCopilot],
	}, true
}

// VerifiedFor reports whether the projection version contains a decision for
// the registered product. A legacy projection never confirms release for a
// newly supported product.
func (projection HookProjection) VerifiedFor(connector string) bool {
	product, known := connectorProduct(connector)
	return known && (projection.Version == hookProjectionVersion ||
		(projection.Version == legacyHookProjectionVersion && product < productCursor))
}

// Blocks applies a successfully decoded projection to a registered event.
func (projection HookProjection) Blocks(connector, event string) bool {
	if !projection.VerifiedFor(connector) || !CanBlockHook(connector, event) {
		return false
	}
	switch connector {
	case "claudecode":
		return projection.ClaudeCode
	case "codex":
		return projection.Codex
	case "cursor":
		return projection.Cursor
	case "copilot":
		return projection.Copilot
	default:
		return false
	}
}
