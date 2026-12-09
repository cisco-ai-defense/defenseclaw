// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package configcatalog

import (
	"bytes"
	"encoding/json"
)

// Render encodes a catalog as stable JSON: struct fields in declaration
// order, map keys sorted, two-space indent, no HTML escaping, and a final
// newline. The same inputs always give the same bytes.
func Render(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
