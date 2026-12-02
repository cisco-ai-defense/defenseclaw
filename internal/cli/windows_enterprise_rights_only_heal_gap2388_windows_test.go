//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/hookcli"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"golang.org/x/sys/windows"
)

// configRightsOnlyFixture writes config.yaml through the lifecycle writer (so
// config.generation.json records it), pins the standalone scope and the
// config heal's seams, and records each heal; the heal publishes when the
// record is the file's digest (the generic rules are pinned in managed).
func configRightsOnlyFixture(t *testing.T) (string, *[]managed.RightsOnlyHeal) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("the config heal is the guardian's or an elevated administrator's")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if _, err := configwrite.ReplaceDocument(context.Background(), path, []byte("config_version: 9\ngateway:\n  api_port: 18970\n"),
		configwrite.Options{Actor: configwrite.ActorLifecycle}); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
	managed.MarkStandaloneLifecycleProcess()
	t.Cleanup(managed.UnmarkStandaloneLifecycleProcess)
	leaf, account, record, heal := windowsConfigRightsOnlyLeafDrift, windowsConfigRightsOnlyAccount,
		windowsConfigRightsOnlyAdminRecord, windowsConfigRightsOnlyHeal
	t.Cleanup(func() {
		windowsConfigRightsOnlyLeafDrift, windowsConfigRightsOnlyAccount = leaf, account
		windowsConfigRightsOnlyAdminRecord, windowsConfigRightsOnlyHeal = record, heal
	})
	windowsConfigRightsOnlyLeafDrift = func(path, _ string) *managed.UntrustedPrincipalError {
		return &managed.UntrustedPrincipalError{Path: path, SID: "S-1-5-32-545"}
	}
	windowsConfigRightsOnlyAccount = func(string) (string, bool) { return `NT AUTHORITY\LOCAL SERVICE`, true }
	windowsConfigRightsOnlyAdminRecord = func(string) bool { return true }
	var calls []managed.RightsOnlyHeal
	windowsConfigRightsOnlyHeal = func(h managed.RightsOnlyHeal) (bool, error) {
		calls = append(calls, h)
		data, err := os.ReadFile(h.Path)
		if err != nil {
			return false, err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != strings.TrimPrefix(strings.ToLower(h.Record), "sha256:") {
			return false, managed.ErrRightsOnlyContentDrift
		}
		return true, h.Publish(data)
	}
	return path, &calls
}

func ownedConfigClaim(released *int) func() managedConfigOwnership {
	return func() managedConfigOwnership { return managedConfigOwnership{release: func() { *released++ }} }
}

// rel-1-0-10 GAP-2388: config.yaml whose bytes are the recorded generation's
// is healed as a new object under the canonical config descriptor, inside the
// lifecycle's ownership, and no new generation is recorded.
func TestGAP2388ConfigRightsOnlyDriftIsHealed(t *testing.T) {
	path, calls := configRightsOnlyFixture(t)
	before, err := configwrite.ReadGenerationState(path)
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	released := 0
	healed, err := healWindowsManagedConfigRightsOnlyDrift(path, ownedConfigClaim(&released))
	if err != nil || !healed || len(*calls) != 1 || released != 1 {
		t.Fatalf("heal = %v %v (calls %d, released %d), want healed once inside the claim", healed, err, len(*calls), released)
	}
	if got := (*calls)[0].Record; !strings.EqualFold(strings.TrimPrefix(got, "sha256:"), strings.TrimPrefix(before.ConfigSHA256, "sha256:")) {
		t.Fatalf("heal record %q, want the generation's %q", got, before.ConfigSHA256)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(original) {
		t.Fatalf("bytes after the heal changed: %v", err)
	}
	after, err := configwrite.ReadGenerationState(path)
	if err != nil || after.Generation != before.Generation || after.ConfigSHA256 != before.ConfigSHA256 {
		t.Fatalf("generation after the heal = %+v %v, want %+v unchanged", after, err, before)
	}
	result, err := managed.AssessCanonical(path, managed.ObjectConfigFile, managed.CanonicalOptions{Quiet: true, GatewayServiceAccount: `NT AUTHORITY\LOCAL SERVICE`})
	if err != nil || result.Outcome == managed.CanonicalBoundary {
		t.Fatalf("descriptor after the heal: %+v %v", result, err)
	}
	if leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".config-heal-*")); len(leftovers) != 0 {
		t.Fatalf("stage left behind: %v", leftovers)
	}
}

// A hand edit the guardian recorded is content drift; a record an untrusted
// account can write is not a record; a lifecycle run that owns config.yaml
// is left alone; and the Secure Client scope never heals.
func TestGAP2388ConfigRightsOnlyHealRefusals(t *testing.T) {
	t.Run("hand edit recorded", func(t *testing.T) {
		path, calls := configRightsOnlyFixture(t)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := configwrite.RecordUnrecorded(context.Background(), path, append(raw, '\n'), configwrite.Options{Actor: configwrite.ActorUnattributedHandEdit}); err != nil {
			t.Fatal(err)
		}
		released := 0
		if healed, err := healWindowsManagedConfigRightsOnlyDrift(path, ownedConfigClaim(&released)); healed || err != nil || len(*calls) != 0 {
			t.Fatalf("heal = %v %v (calls %d), want no heal of a recorded hand edit", healed, err, len(*calls))
		}
	})
	t.Run("record not admin-only", func(t *testing.T) {
		path, calls := configRightsOnlyFixture(t)
		windowsConfigRightsOnlyAdminRecord = func(string) bool { return false }
		released := 0
		if healed, err := healWindowsManagedConfigRightsOnlyDrift(path, ownedConfigClaim(&released)); healed || err != nil || len(*calls) != 0 {
			t.Fatalf("heal = %v %v (calls %d), want no heal", healed, err, len(*calls))
		}
	})
	t.Run("a lifecycle run owns config.yaml", func(t *testing.T) {
		path, calls := configRightsOnlyFixture(t)
		claim := func() managedConfigOwnership {
			return managedConfigOwnership{reason: "a lifecycle run holds lifecycle.lock"}
		}
		if healed, err := healWindowsManagedConfigRightsOnlyDrift(path, claim); healed || err != nil || len(*calls) != 0 {
			t.Fatalf("heal = %v %v (calls %d), want no heal", healed, err, len(*calls))
		}
	})
	t.Run("no gateway account", func(t *testing.T) {
		path, calls := configRightsOnlyFixture(t)
		windowsConfigRightsOnlyAccount = func(string) (string, bool) { return "", false }
		if healed, err := healWindowsManagedConfigRightsOnlyDrift(path, nil); healed || err != nil || len(*calls) != 0 {
			t.Fatalf("heal = %v %v (calls %d), want no heal", healed, err, len(*calls))
		}
	})
	t.Run("secure client", func(t *testing.T) {
		path, calls := configRightsOnlyFixture(t)
		managed.UnmarkStandaloneLifecycleProcess()
		pinTrustProfile := setTemporaryEnvironment(map[string]string{managed.EnterpriseProfileEnv: ""})
		t.Cleanup(pinTrustProfile)
		if managed.StandaloneRefusesContentDrift() {
			t.Skip("this computer's own process is in the standalone scope")
		}
		if healed, err := healWindowsManagedConfigRightsOnlyDrift(path, nil); healed || err != nil || len(*calls) != 0 {
			t.Fatalf("heal = %v %v (calls %d), want nothing", healed, err, len(*calls))
		}
		if got := healWindowsStandaloneRightsOnlyDrift(windowsRightsOnlyHealScope{config: true}); len(got) != 0 {
			t.Fatalf("Secure Client heal reported %v", got)
		}
	})
}

// An elevated `enterprise windows repair` from an administrator's own prompt
// (no gateway service pins in its environment) heals config.yaml: it takes
// the gateway service account from the installed layout for the call and
// puts the environment back after it. Without a layout it logs a named skip.
func TestGAP2388RepairHealsConfigFromAnAdministratorPrompt(t *testing.T) {
	path, calls := configRightsOnlyFixture(t)
	windowsConfigRightsOnlyAccount = managed.StandaloneManagedTreeAccount
	t.Cleanup(setTemporaryEnvironment(map[string]string{
		managed.ConfigPathEnv: "", "DEFENSECLAW_HOME": "", managed.DeploymentModeEnv: "", managed.WindowsServiceAccountEnv: "",
	}))
	claude, codex, claim := windowsRightsOnlyHealClaude, windowsRightsOnlyHealCodex, windowsEnterpriseConfigLifecycleClaim
	standalone, sink := hookcli.WindowsManagedLayout.Standalone, managed.ReportResilienceEvent
	t.Cleanup(func() {
		windowsRightsOnlyHealClaude, windowsRightsOnlyHealCodex, windowsEnterpriseConfigLifecycleClaim = claude, codex, claim
		hookcli.WindowsManagedLayout.Standalone, managed.ReportResilienceEvent = standalone, sink
	})
	windowsRightsOnlyHealClaude = func() (bool, error) { return false, nil }
	windowsRightsOnlyHealCodex = func(string) (bool, error) { return false, nil }
	released := 0
	windowsEnterpriseConfigLifecycleClaim = ownedConfigClaim(&released)
	var skips []map[string]string
	managed.ReportResilienceEvent = func(marker string, fields map[string]string) {
		if marker == managed.MarkerSkip && fields["action"] == managed.RightsOnlyHealAction {
			skips = append(skips, fields)
		}
	}
	if account, ok := windowsConfigRightsOnlyAccount(path); ok {
		t.Fatalf("the test environment already names the gateway account %q", account)
	}
	layout := managed.StandaloneLayout{ConfigPath: path, DataDir: filepath.Dir(path), ServiceUser: `NT AUTHORITY\LOCAL SERVICE`}
	hookcli.WindowsManagedLayout.Standalone = func() (managed.StandaloneLayout, error) { return layout, nil }
	got := repairWindowsEnterpriseRightsOnlyDrift()
	if len(got) != 1 || !strings.Contains(got[0], "config.yaml") || len(*calls) != 1 || released != 1 {
		t.Fatalf("repair healed %q (calls %d, released %d), want config.yaml once inside the claim", got, len(*calls), released)
	}
	if account := os.Getenv(managed.WindowsServiceAccountEnv); account != "" {
		t.Fatalf("the repair left the gateway account %q in the environment", account)
	}
	if len(skips) != 0 {
		t.Fatalf("skip lines %v after a heal", skips)
	}

	// A layout that names no service account: nothing to pin, so the heal
	// cannot name the account and says so.
	layout.ServiceUser = ""
	if got := repairWindowsEnterpriseRightsOnlyDrift(); len(got) != 0 || len(*calls) != 1 {
		t.Fatalf("repair without the account healed %q (calls %d)", got, len(*calls))
	}
	if len(skips) != 1 || skips[0]["path"] != path || !strings.Contains(skips[0]["reason"], "gateway service account") {
		t.Fatalf("skip lines %v, want one naming %s", skips, path)
	}
}

// The guardian heals all three files; Setup's capture leaves config.yaml to
// the run that owns it. Every heal line names the file.
func TestGAP2388RightsOnlyHealScope(t *testing.T) {
	managed.MarkStandaloneLifecycleProcess()
	t.Cleanup(managed.UnmarkStandaloneLifecycleProcess)
	claude, codex, config := windowsRightsOnlyHealClaude, windowsRightsOnlyHealCodex, windowsRightsOnlyHealConfig
	standalone, roots := hookcli.WindowsManagedLayout.Standalone, hookcli.WindowsManagedLayout.Roots
	t.Cleanup(func() {
		windowsRightsOnlyHealClaude, windowsRightsOnlyHealCodex, windowsRightsOnlyHealConfig = claude, codex, config
		hookcli.WindowsManagedLayout.Standalone, hookcli.WindowsManagedLayout.Roots = standalone, roots
	})
	state := t.TempDir()
	configPath := filepath.Join(state, "etc", "config.yaml")
	hookcli.WindowsManagedLayout.Roots = func(string) (winpath.EnterpriseRoots, error) {
		return winpath.EnterpriseRoots{StateRoot: state}, nil
	}
	hookcli.WindowsManagedLayout.Standalone = func() (managed.StandaloneLayout, error) {
		return managed.StandaloneLayout{ConfigPath: configPath, DataDir: filepath.Join(state, "runtime")}, nil
	}
	asked := map[string]int{}
	windowsRightsOnlyHealClaude = func() (bool, error) { asked["claude"]++; return true, nil }
	windowsRightsOnlyHealCodex = func(record string) (bool, error) {
		if record != filepath.Join(state, "install", "codex-requirements-ownership.json") {
			t.Errorf("Codex heal record %q", record)
		}
		asked["codex"]++
		return true, nil
	}
	windowsRightsOnlyHealConfig = func(path string, _ func() managedConfigOwnership) (bool, error) {
		if path != configPath {
			t.Errorf("config heal path %q, want %q", path, configPath)
		}
		asked["config"]++
		return true, nil
	}
	got := healWindowsStandaloneRightsOnlyDrift(windowsRightsOnlyHealScope{})
	if asked["claude"] != 1 || asked["codex"] != 1 || asked["config"] != 0 || len(got) != 2 {
		t.Fatalf("capture scope asked %v (lines %q), want the drop-in and requirements.toml only", asked, got)
	}
	for _, line := range got {
		if !strings.Contains(line, "administrator-only access list") {
			t.Fatalf("heal line %q does not say what changed", line)
		}
	}
	got = healWindowsStandaloneRightsOnlyDrift(windowsRightsOnlyHealScope{config: true})
	if asked["claude"] != 2 || asked["codex"] != 2 || asked["config"] != 1 || len(got) != 3 {
		t.Fatalf("guardian scope asked %v (lines %q), want all three once more", asked, got)
	}
}
