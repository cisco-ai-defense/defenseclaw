// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package rulepackcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePackFile(t *testing.T, root, rel, body string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

const validRuleYAML = `version: 1
category: command
rules:
  - id: TEST-RULE-1
    expression: >-
      f.commands.exists(c, c.program == "rm" && defenseclaw.guardrail.semantic.v1.OperationKind.OPERATION_KIND_DELETE in c.operations)
    pattern: "\\brm\\b"
    title: "Test destructive delete"
    severity: HIGH
    confidence: 0.9
    tags: [destructive]
`

func TestValidateCustomRulePackValidAndPostures(t *testing.T) {
	for _, posture := range []string{"default", "permissive", "strict"} {
		t.Run(posture, func(t *testing.T) {
			dir := t.TempDir()
			writePackFile(t, dir, "rules/commands.yaml", validRuleYAML)
			writePackFile(t, dir, PackManifestFile, `{"posture":"`+posture+`"}`)

			digest, gotPosture, err := ValidateCustomRulePack(dir)
			if err != nil {
				t.Fatalf("ValidateCustomRulePack: %v", err)
			}
			if !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
				t.Fatalf("unexpected digest %q", digest)
			}
			if gotPosture != posture {
				t.Fatalf("posture = %q, want %q", gotPosture, posture)
			}
			raw, err := RulePackDigest(dir)
			if err != nil || "sha256:"+raw != digest {
				t.Fatalf("RulePackDigest = (%q, %v), want %q", raw, err, digest)
			}
		})
	}
}

func TestValidateCustomRulePackRejectsInvalidPacksFailClosed(t *testing.T) {
	t.Run("bad cel expression", func(t *testing.T) {
		dir := t.TempDir()
		writePackFile(t, dir, PackManifestFile, `{"posture":"default"}`)
		writePackFile(t, dir, "rules/commands.yaml", `version: 1
category: command
rules:
  - id: BAD-CEL
    expression: f.no_such_field == 1
    pattern: "rm"
    title: "Bad"
    severity: HIGH
    confidence: 0.9
    tags: [test]
`)
		if _, _, err := ValidateCustomRulePack(dir); err == nil {
			t.Fatal("expected bad CEL expression to be rejected")
		}
	})

	t.Run("invalid manifest posture", func(t *testing.T) {
		dir := t.TempDir()
		writePackFile(t, dir, PackManifestFile, `{"posture":"relaxed"}`)
		writePackFile(t, dir, "rules/commands.yaml", validRuleYAML)
		if _, _, err := ValidateCustomRulePack(dir); err == nil {
			t.Fatal("expected unknown posture to be rejected")
		}
	})

	t.Run("empty dir", func(t *testing.T) {
		if _, _, err := ValidateCustomRulePack(t.TempDir()); err == nil {
			t.Fatal("expected empty directory to be rejected")
		}
	})

	t.Run("unexpected yaml", func(t *testing.T) {
		dir := t.TempDir()
		writePackFile(t, dir, "rules/commands.yaml", validRuleYAML)
		writePackFile(t, dir, "extra.yaml", "foo: bar\n")
		if _, _, err := ValidateCustomRulePack(dir); err == nil {
			t.Fatal("expected unexpected yaml to be rejected")
		}
	})

	t.Run("scalar coercion rejected", func(t *testing.T) {
		dir := t.TempDir()
		writePackFile(t, dir, "rules/commands.yaml", `version: 1
category: command
rules:
  - id: 12345
    pattern: "rm"
    title: "Int ID"
    severity: HIGH
    confidence: 0.9
    tags: [test]
`)
		if _, _, err := ValidateCustomRulePack(dir); err == nil {
			t.Fatal("expected integer rule ID coercion to be rejected")
		}
	})

	t.Run("duplicate finding id against omitted embedded judge", func(t *testing.T) {
		dir := t.TempDir()
		writePackFile(t, dir, "judge/pii.yaml", `version: 1
name: pii
enabled: true
system_prompt: "prompt"
categories:
  dup:
    finding_id: JUDGE-EXFIL-FILE
    severity: HIGH
`)
		if _, _, err := ValidateCustomRulePack(dir); err == nil {
			t.Fatal("expected duplicate finding_id against omitted embedded exfil judge to be rejected")
		}
	})
}
