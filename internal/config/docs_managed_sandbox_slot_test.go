// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagedSandboxDocsStateOneAccountSlotAndRecovery(t *testing.T) {
	root := filepath.Join("..", "..", "docs-site", "content", "docs", "enterprise")
	page := filepath.Join(root, "sandboxes", "index.mdx")
	if _, err := os.Stat(page); os.IsNotExist(err) {
		page = filepath.Join(root, "sandboxes.mdx")
	}
	data, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, phrase := range []string{
		"One account at a time on a shared host",
		"If an agent is listed in `required_for`",
		"Ask the account holding the slot to stop its sandboxes, or use another host",
	} {
		if !strings.Contains(text, phrase) {
			t.Errorf("managed sandbox limits omit %q", phrase)
		}
	}
	if strings.Contains(text, "without the name of the first") {
		t.Error("managed sandbox limits still describe the old anonymous refusal")
	}
}
