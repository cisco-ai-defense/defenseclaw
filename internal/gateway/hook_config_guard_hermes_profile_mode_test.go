package gateway

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
)

// hermesGuardProfileConfig is a Hermes config whose connector mode is observe
// and whose named profile "beta" runs in profileMode ("" for no profile).
func hermesGuardProfileConfig(root, profileMode string) *config.Config {
	cfg := config.DefaultConfig()
	cfg.DataDir = root
	cfg.Guardrail.Connector = "hermes"
	cfg.Guardrail.Mode = "observe"
	if profileMode != "" {
		cfg.Connectors.Hermes.Profiles = map[string]config.HermesProfileConfig{"beta": {Mode: profileMode}}
	}
	return cfg
}

// hermesGuardSetupOpts are the hook options Setup renders for cfg, as
// connectorSetupOptsChecked builds them.
func hermesGuardSetupOpts(root string, cfg *config.Config) connector.SetupOpts {
	tier := cfg.HookPolicyTierForConnector("hermes")
	return connector.SetupOpts{
		DataDir:        root,
		HookFailMode:   cfg.EffectiveHookOutageFailModeForConnectorAtTier("hermes", tier),
		PolicyTier:     tier,
		GuardrailMode:  cfg.SetupGuardrailModeForConnector("hermes"),
		HILTEnabled:    cfg.EffectiveHILTForConnector("hermes").Enabled,
		HermesProfiles: cfg.HermesProfileNames(),
	}
}

// The hook guard's runtime policy carries the mode Setup renders with: for
// Hermes the strictest named-profile mode, for other connectors the connector
// mode. With the connector in observe and a profile in action, a guard check
// that compared against observe found drift on every refresh and re-ran Hermes
// Setup with observe, rewriting every Hermes home.
func TestHookConfigGuardRuntimePolicyUsesTheSetupMode(t *testing.T) {
	for _, tc := range []struct {
		name, profileMode, connectorName, want string
	}{
		{"hermes profile in action", "action", "hermes", "action"},
		{"hermes without profiles", "", "hermes", "observe"},
		{"hermes profile in observe", "observe", "hermes", "observe"},
		{"other connector keeps its own mode", "action", "codex", "observe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := hermesGuardProfileConfig(t.TempDir(), tc.profileMode)
			guard := NewHookConfigGuard(nil, nil, time.Hour)
			sidecar := &Sidecar{}
			sidecar.bindHookRuntimePolicyResolver(guard)
			sidecar.publishConfig(cfg)
			guard.mu.Lock()
			resolve := guard.policyResolver
			guard.mu.Unlock()
			policy, release, ok := resolve(tc.connectorName)
			if release != nil {
				release()
			}
			if !ok {
				t.Fatal("resolver reported no policy")
			}
			if policy.guardrailMode != tc.want {
				t.Fatalf("guard policy mode = %q, want %q", policy.guardrailMode, tc.want)
			}
			if setup := cfg.SetupGuardrailModeForConnector(tc.connectorName); policy.guardrailMode != setup {
				t.Fatalf("guard policy mode %q differs from the setup mode %q", policy.guardrailMode, setup)
			}
		})
	}
}

// A guard refresh with a Hermes profile in action re-renders, when it does,
// with the action mode Setup used, never with the connector's observe mode.
func TestHookConfigGuardHermesProfileRefreshKeepsTheActionMode(t *testing.T) {
	root := t.TempDir()
	cfg := hermesGuardProfileConfig(root, "action")
	if got := cfg.EffectiveGuardrailModeForConnector("hermes"); got != "observe" {
		t.Fatalf("connector mode = %q, want observe", got)
	}
	opts := hermesGuardSetupOpts(root, cfg)
	if opts.GuardrailMode != "action" {
		t.Fatalf("setup mode = %q, want action", opts.GuardrailMode)
	}
	conn := &runtimePolicyCaptureConnector{
		stubConnector: stubConnector{name: "hermes"},
		configPath:    filepath.Join(root, "hooks.json"),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := conn.Setup(ctx, opts); err != nil {
		t.Fatal(err)
	}
	guard := NewHookConfigGuard(nil, nil, time.Hour)
	if !guard.Start(ctx, conn, opts) {
		t.Fatal("guard did not start")
	}
	defer guard.Stop()
	sidecar := &Sidecar{}
	sidecar.bindHookRuntimePolicyResolver(guard)
	sidecar.publishConfig(cfg)

	for i := 0; i < 2; i++ {
		guard.mu.Lock()
		guard.suppressUntil = time.Time{}
		guard.mu.Unlock()
		// The stub registers no hook contract, so a refresh that re-renders
		// reports the contract inactive after its Setup call; the mode of
		// that call is what this test checks.
		if err := guard.RefreshPolicy(ctx); err != nil {
			t.Logf("refresh %d: %v", i+1, err)
		}
		conn.mu.Lock()
		calls, mode := conn.setupCalls, conn.lastOpts.GuardrailMode
		conn.mu.Unlock()
		if mode != "action" {
			t.Fatalf("refresh %d re-ran Setup (call %d) with mode %q, want action", i+1, calls, mode)
		}
	}
}
