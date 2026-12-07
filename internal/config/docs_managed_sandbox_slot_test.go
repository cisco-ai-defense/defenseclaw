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
		"its host run is refused under `when_unavailable: refuse`",
		"Under `when_unavailable: alert`, it runs on the host with an alert naming the holder",
		"Ask the account holding the slot to stop its sandboxes, or use another host",
		"If the gateway port has a listener but DefenseClaw cannot confirm which account holds it",
	} {
		if !strings.Contains(text, phrase) {
			t.Errorf("managed sandbox limits omit %q", phrase)
		}
	}
	for _, stale := range []string{"without the name of the first", "without showing that account's name", "with no name or PID"} {
		if strings.Contains(text, stale) {
			t.Errorf("managed sandbox limits still describe the old anonymous refusal: %q", stale)
		}
	}
	reference, err := os.ReadFile(filepath.Join("..", "..", "docs-site", "content", "docs", "reference", "sandbox-cli.mdx"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(reference), "and name no one") || !strings.Contains(string(reference), "name that account and ask it to stop its sandboxes") {
		t.Error("sandbox CLI reference does not describe the named busy-slot refusal")
	}
	telemetry, err := os.ReadFile(filepath.Join("..", "..", "docs-site", "content", "docs", "observability", "sandbox-telemetry.mdx"))
	if err != nil {
		t.Fatal(err)
	}
	for _, phrase := range []string{
		"When the gateway confirms the holder, the administrator record names the account and what to do",
		"A changed holder or reason gets a new administrator record",
		"An unconfirmed holder remains unnamed",
	} {
		if !strings.Contains(string(telemetry), phrase) {
			t.Errorf("sandbox telemetry page omits %q", phrase)
		}
	}
}
