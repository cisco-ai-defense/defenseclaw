// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestRequireSandboxSlotAlertRespectsFloor(t *testing.T) {
	useSandboxAvailability(t, sandboxDevicesUsable)
	oldHolder, oldAccount, oldRegistered := sandboxSlotHolder, sandboxAccountNow, sandboxSlotRegistered
	sandboxSlotHolder = func(int) (int, bool) { return 5002, true }
	sandboxAccountNow = func(int) (string, error) { return "sandbox-holder", nil }
	sandboxSlotRegistered = func(*APIServer, int) (bool, error) { return true, nil }
	t.Cleanup(func() {
		sandboxSlotHolder, sandboxAccountNow, sandboxSlotRegistered = oldHolder, oldAccount, oldRegistered
	})
	hook := requireSandboxHooks[0]
	api, _ := requireSandboxTestAPI(t, config.OpenShellWhenUnavailableAlert, hook.connector)
	out := postRequireSandboxHook(t, api, hook, requireSandboxProject(t), nil, nil)
	if out["action"] != "allow" || !strings.Contains(fmt.Sprint(out), "sandbox-holder") {
		t.Fatalf("occupied slot under alert floor = %v, want allowed host run with holder advice", out)
	}
}
