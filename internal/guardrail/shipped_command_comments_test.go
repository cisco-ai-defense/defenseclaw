// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestShippedCommandRuleCommentsHaveNoInternalReferences(t *testing.T) {
	privateReference := regexp.MustCompile(`\b(?:GAP|TST)-[0-9]+\b|\brel-[0-9]+(?:-[0-9]+)+\b|\bS7\b|internal/|#[0-9]{4}`)
	for _, pack := range []string{"default", "permissive", "strict"} {
		t.Run(pack, func(t *testing.T) {
			path := filepath.Join("..", "..", "policies", "guardrail", pack, "rules", "commands.yaml")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for lineNumber, line := range strings.Split(string(raw), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "#") && privateReference.MatchString(line) {
					t.Errorf("%s:%d contains an internal reference in a shipped comment", path, lineNumber+1)
				}
			}
		})
	}
}
