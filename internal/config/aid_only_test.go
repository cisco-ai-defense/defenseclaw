package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestAIDOnly_DefaultFalse verifies that aid_only defaults to false when
// loading a minimal config.
func TestAIDOnly_DefaultFalse(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	minimalConfig := `
guardrail:
  enabled: true
  mode: observe
`
	require.NoError(t, os.WriteFile(cfgPath, []byte(minimalConfig), 0644))

	cfg, err := LoadFromFile(cfgPath)
	require.NoError(t, err)
	require.NotNil(t, cfg)
	require.False(t, cfg.Guardrail.AIDOnly, "aid_only should default to false")
}

// TestAIDOnly_LoadsFromYAML verifies that aid_only: true loads correctly
// when scanner_mode is remote.
func TestAIDOnly_LoadsFromYAML(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	configWithAIDOnly := `
guardrail:
  enabled: true
  mode: observe
  scanner_mode: remote
  aid_only: true
`
	require.NoError(t, os.WriteFile(cfgPath, []byte(configWithAIDOnly), 0644))

	cfg, err := LoadFromFile(cfgPath)
	require.NoError(t, err)
	require.NotNil(t, cfg)
	require.True(t, cfg.Guardrail.AIDOnly, "aid_only should be true")
}

// TestAIDOnly_RequiresRemoteScanner verifies that aid_only: true with
// scanner_mode: local produces a validation error.
func TestAIDOnly_RequiresRemoteScanner(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	invalidConfig := `
guardrail:
  enabled: true
  mode: observe
  scanner_mode: local
  aid_only: true
`
	require.NoError(t, os.WriteFile(cfgPath, []byte(invalidConfig), 0644))

	_, err := LoadFromFile(cfgPath)
	require.Error(t, err)
	require.Contains(t, err.Error(), "aid_only requires scanner_mode remote or both",
		"validation error should mention scanner_mode requirement")
}

// TestHookFailMode_CloseAlias verifies that "close" is accepted as an alias
// for "closed" in hook_fail_mode.
func TestHookFailMode_CloseAlias(t *testing.T) {
	// Test validation accepts "close"
	err := validateGuardrailHookFailMode("close")
	require.NoError(t, err, `validateGuardrailHookFailMode("close") should return nil`)

	// Test EffectiveHookFailMode normalizes "close" to "closed"
	gc := &GuardrailConfig{HookFailMode: "close"}
	effective := gc.EffectiveHookFailMode()
	require.Equal(t, "closed", effective,
		`EffectiveHookFailMode() should normalize "close" to "closed"`)
}

// TestAIDFailClosed verifies the AIDFailClosed helper method returns the
// correct boolean for various combinations of aid_only and hook_fail_mode.
func TestAIDFailClosed(t *testing.T) {
	tests := []struct {
		name         string
		aidOnly      bool
		hookFailMode string
		want         bool
	}{
		{"aid_only false, closed", false, "closed", false},
		{"aid_only true, open", true, "open", false},
		{"aid_only true, closed", true, "closed", true},
		{"aid_only true, close alias", true, "close", true},
		{"aid_only true, empty (defaults to closed)", true, "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gc := &GuardrailConfig{
				AIDOnly:      tt.aidOnly,
				HookFailMode: tt.hookFailMode,
			}
			got := gc.AIDFailClosed()
			require.Equal(t, tt.want, got,
				"AIDFailClosed() = %v, want %v for aid_only=%v, hook_fail_mode=%q",
				got, tt.want, tt.aidOnly, tt.hookFailMode)
		})
	}
}
