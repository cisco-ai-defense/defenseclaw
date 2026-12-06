// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestRequireSandboxOccupiedSlotAdminAlertNamesHolderAndRecovery(t *testing.T) {
	useSandboxAvailability(t, sandboxDevicesUsable)
	oldHolder, oldAccount, oldRegistered := sandboxSlotHolder, sandboxAccountNow, sandboxSlotRegistered
	sandboxSlotHolder = func(int) (int, bool) { return 5002, true }
	sandboxAccountNow = func(int) (string, error) { return "sandbox-holder", nil }
	sandboxSlotRegistered = func(*APIServer, int) (bool, error) { return true, nil }
	t.Cleanup(func() {
		sandboxSlotHolder, sandboxAccountNow, sandboxSlotRegistered = oldHolder, oldAccount, oldRegistered
	})

	hook := requireSandboxHooks[0]
	api, store := requireSandboxTestAPI(t, config.OpenShellWhenUnavailableAlert, hook.connector)
	out := postRequireSandboxHook(t, api, hook, requireSandboxProject(t), nil, nil)
	if out["action"] != "allow" {
		t.Fatalf("alert floor should allow host run: %v", out)
	}
	rows, err := store.ListEvents(100)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if !strings.Contains(row.Details, "account_busy") {
			continue
		}
		if !strings.Contains(row.Details, "sandbox-holder") || !strings.Contains(row.Details, "stop their sandboxes") {
			t.Fatalf("admin alert omits holder or recovery: %s", row.Details)
		}
		return
	}
	t.Fatalf("no account_busy admin alert among %d rows: %v", len(rows), fmt.Sprint(rows))
}
