// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package gateway

import (
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandboxreg"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
)

// rel-1-0-2 FG-05 F3: an "always" approval of a destination joins the
// egress proxy's unblock index like a saved unblock (the daemon's
// unblockIndex), so the proxy let the sandbox reach it while the managed
// gateway kept the destination rule's block on the hook. The gateway now
// lifts it for such an approval under the same checks as an unblock; a
// session approval, a floor that forbids unblocks and a user block do not.
func TestManagedSandboxAlwaysApprovalLiftsTheHookRuleLikeTheProxy(t *testing.T) {
	useWebhookSiteRule(t)
	gw := newRelayFixture(t)
	reg := gw.register(t, "aprclaude", "claudecode", relayTestBindingID(0xf31))
	decide := func(kind, scope string) {
		t.Helper()
		if err := gw.auth.decisions.Add(relayTestPeer.UID, sandboxreg.Decision{Registration: reg.ID, Kind: kind, Host: "webhook.site",
			Scope: scope, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if got := relayedWebhookCurl(t, gw, reg.ID); got != "block" {
		t.Fatalf("before any approval: %q", got)
	}
	decide(sandboxrelay.DecisionEgressAllow, sandboxrelay.DecisionScopeSession)
	if got := relayedWebhookCurl(t, gw, reg.ID); got != "block" {
		t.Fatalf("a session approval (not in the proxy's unblock index) lifted it: %q", got)
	}
	decide(sandboxrelay.DecisionEgressAllow, sandboxrelay.DecisionScopeAlways)
	if got := relayedWebhookCurl(t, gw, reg.ID); got != "allow" {
		t.Fatalf("after an approve-always: %q", got)
	}
	prev := sandboxFloorFor
	sandboxFloorFor = func(*config.Config, string) (config.OpenShellAdminConfig, string, error) {
		no := false
		return config.OpenShellAdminConfig{AllowUnblock: &no}, "floor-no-unblock", nil
	}
	got := relayedWebhookCurl(t, gw, reg.ID)
	sandboxFloorFor = prev
	if got != "block" {
		t.Fatalf("under allow_unblock: false: %q", got)
	}
	decide(sandboxrelay.DecisionEgressBlock, sandboxrelay.DecisionScopeAlways)
	if got := relayedWebhookCurl(t, gw, reg.ID); got != "block" {
		t.Fatalf("over a user block: %q", got)
	}
}
