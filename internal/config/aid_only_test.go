package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	if err := os.WriteFile(cfgPath, []byte(minimalConfig), 0644); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}

	cfg, err := LoadFromFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFromFile failed: %v", err)
	}
	if cfg == nil {
		t.Fatal("LoadFromFile returned nil config")
	}
	if cfg.Guardrail.AIDOnly {
		t.Errorf("aid_only = true, want false (should default to false)")
	}
}

// TestAIDOnly_LoadsFromYAML verifies that aid_only: true loads correctly
// when scanner_mode is remote or both.
func TestAIDOnly_LoadsFromYAML(t *testing.T) {
	tests := []struct {
		name        string
		scannerMode string
	}{
		{"scanner_mode: remote", "remote"},
		{"scanner_mode: both", "both"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "config.yaml")

			configWithAIDOnly := `
guardrail:
  enabled: true
  mode: observe
  scanner_mode: ` + tt.scannerMode + `
  aid_only: true
`
			if err := os.WriteFile(cfgPath, []byte(configWithAIDOnly), 0644); err != nil {
				t.Fatalf("failed to write config: %v", err)
			}

			cfg, err := LoadFromFile(cfgPath)
			if err != nil {
				t.Fatalf("LoadFromFile failed: %v", err)
			}
			if cfg == nil {
				t.Fatal("LoadFromFile returned nil config")
			}
			if !cfg.Guardrail.AIDOnly {
				t.Errorf("aid_only = false, want true")
			}
		})
	}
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
	if err := os.WriteFile(cfgPath, []byte(invalidConfig), 0644); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}

	_, err := LoadFromFile(cfgPath)
	if err == nil {
		t.Fatal("LoadFromFile succeeded, want validation error")
	}
	if !strings.Contains(err.Error(), "aid_only requires scanner_mode remote or both") {
		t.Errorf("error = %q, want error containing %q", err.Error(), "aid_only requires scanner_mode remote or both")
	}
}

// TestHookFailMode_CloseAlias verifies that "close" is accepted as an alias
// for "closed" in hook_fail_mode.
func TestHookFailMode_CloseAlias(t *testing.T) {
	// Test validation accepts "close"
	if err := validateGuardrailHookFailMode("close"); err != nil {
		t.Errorf("validateGuardrailHookFailMode(\"close\") = %v, want nil", err)
	}

	// Test EffectiveHookFailMode normalizes "close" to "closed"
	gc := &GuardrailConfig{HookFailMode: "close"}
	effective := gc.EffectiveHookFailMode()
	if effective != "closed" {
		t.Errorf("EffectiveHookFailMode() = %q, want \"closed\" (should normalize \"close\" to \"closed\")", effective)
	}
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
			if got != tt.want {
				t.Errorf("AIDFailClosed() = %v, want %v (aid_only=%v, hook_fail_mode=%q)",
					got, tt.want, tt.aidOnly, tt.hookFailMode)
			}
		})
	}
}
