// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

func TestDocsCELPackValidationCaptureMatchesLoader(t *testing.T) {
	t.Parallel()
	page, err := os.ReadFile("../../docs-site/content/docs/guardrail/cel/index.mdx")
	if err != nil {
		t.Fatal(err)
	}
	const opener = "```yaml title=\"~/.defenseclaw/policies/guardrail/my-org/rules/my-org.yaml\"\n"
	start := strings.Index(string(page), opener)
	if start < 0 {
		t.Fatal("CEL guide has no my-org rule example")
	}
	rest := string(page[start+len(opener):])
	end := strings.Index(rest, "\n```")
	if end < 0 {
		t.Fatal("CEL guide has no end to my-org rule example")
	}
	root := t.TempDir()
	source := "../../policies/guardrail/default"
	if err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		dest := filepath.Join(root, rel)
		if entry.IsDir() {
			return os.MkdirAll(dest, 0o755)
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("nonregular default pack file %s", rel)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(dest, body, 0o644)
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "rules", "my-org.yaml"), []byte(rest[:end]+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pack, err := guardrail.LoadRulePack(root)
	if err != nil {
		t.Fatal(err)
	}
	summary := pack.Summary()
	for _, capture := range []string{
		fmt.Sprintf("rules: %d/%d enabled across %d files", summary.EnabledRuleCount, summary.RuleCount, summary.RuleFileCount),
		"files digest: " + summary.FilesDigest[:8] + "…",
	} {
		if !strings.Contains(string(page), capture) {
			t.Errorf("CEL validation guide is stale; missing %q (full files digest %s)", capture, summary.FilesDigest)
		}
	}
}
