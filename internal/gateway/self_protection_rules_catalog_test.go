// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
)

// policies/guardrail/self-protection-rules.json is the list of protections the
// gateway reports from its own code (selfProtectionRules). The CLI reads it to
// refuse "guardrail rule disable" and "guardrail rule severity" for them: a
// rules.disable entry never turns them off, so the CLI must not say it did.
// The file is generated from selfProtectionRules; this test keeps it in step.

func renderSelfProtectionRules(t *testing.T) []byte {
	t.Helper()
	ids := make([]string, 0, len(selfProtectionRules))
	for id, on := range selfProtectionRules {
		if on {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	document := struct {
		Version int      `json:"version"`
		Rules   []string `json:"rules"`
	}{Version: 1, Rules: ids}
	rendered, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		t.Fatalf("encode the self-protection list: %v", err)
	}
	return append(rendered, '\n')
}

func selfProtectionRulesPath(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller(0) failed; cannot locate policies/guardrail/self-protection-rules.json")
	}
	return filepath.Join(filepath.Dir(thisFile), "..", "..", "policies", "guardrail", "self-protection-rules.json")
}

func TestSelfProtectionRulesJSONMatchesCode(t *testing.T) {
	rendered := renderSelfProtectionRules(t)
	if len(selfProtectionRules) == 0 {
		t.Fatal("selfProtectionRules is empty: the state-write protection must stay listed")
	}
	path := selfProtectionRulesPath(t)
	if os.Getenv("DEFENSECLAW_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, rendered, 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		t.Logf("wrote %s; run `make _bundle-data` to refresh the wheel copy", path)
		return
	}
	committed, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v\ngenerate it with:\n  DEFENSECLAW_UPDATE_GOLDEN=1 go test ./internal/gateway -run TestSelfProtectionRulesJSONMatchesCode", path, err)
	}
	committed = bytes.ReplaceAll(committed, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(committed, rendered) {
		t.Fatalf("policies/guardrail/self-protection-rules.json does not match selfProtectionRules.\n"+
			"want:\n%s\ngot:\n%s\nThe file is generated; regenerate it with\n"+
			"  DEFENSECLAW_UPDATE_GOLDEN=1 go test ./internal/gateway -run TestSelfProtectionRulesJSONMatchesCode\n"+
			"then run `make _bundle-data` and commit the JSON with the list change.", rendered, committed)
	}
}
