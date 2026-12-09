// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

// DecodeStrictRulesFile applies the same one-document decoder used when
// activating a rule pack. Catalog generation uses it for protection files.
func DecodeStrictRulesFile(data []byte, name string) (*RulesFileYAML, error) {
	var file RulesFileYAML
	if err := decodeStrictYAML(data, name, &file); err != nil {
		return nil, err
	}
	return &file, nil
}
