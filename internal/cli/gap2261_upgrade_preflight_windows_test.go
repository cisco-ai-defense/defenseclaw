// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// GAP-2261: the GAP-2245 preflight decided an HKLM Claude Code hooks table
// against the hook the installed bin launches. On an /ensure or upgrade with
// a newer Setup the guardian checks the table, after the payload swap,
// against the new release's launch image bin\hooks\<d16>, so a matrix
// exported from the installed release (it names the installed launch image)
// passed the preflight and the post-upgrade guardian refused it: the same
// wedge as GAP-2245 (1603, pending transaction, services stopped). The
// preflight now decides such a run against the launch image the payload
// lands in. It also checks the policy key's owner and DACL as the guardian
// does, so a key the guardian refuses is refused before anything changes.

func gap2261Digest(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// gap2261Image writes a launch set bin\hooks\<d16 of hookData> holding the
// hook and a guard with guardData, and returns the set with that hook.
func gap2261Image(t *testing.T, install gap2245Install, hookData, guardData []byte) gap2245Install {
	t.Helper()
	sum := sha256.Sum256(hookData)
	dir := filepath.Join(install.bin, "hooks", hex.EncodeToString(sum[:])[:16])
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	image := install
	image.hook = filepath.Join(dir, winpath.EnterpriseHookImageName)
	image.guard = filepath.Join(dir, winpath.EnterpriseHookGuardImageName)
	if err := os.WriteFile(image.hook, hookData, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(image.guard, guardData, 0o755); err != nil {
		t.Fatal(err)
	}
	return image
}

// gap2261Staged is the staged layout of every 1.0.10+ install: the
// transition image and the launch image of its digest.
func gap2261Staged(t *testing.T) (install, staged gap2245Install) {
	t.Helper()
	install = gap2245Installed(t)
	hookData, err := os.ReadFile(install.hook)
	if err != nil {
		t.Fatal(err)
	}
	guardData, err := os.ReadFile(install.guard)
	if err != nil {
		t.Fatal(err)
	}
	staged = gap2261Image(t, install, hookData, guardData)
	if got := windowsEnterpriseClaudeRegistryPolicyInstalledHook(); !strings.EqualFold(got, staged.hook) {
		t.Fatalf("preflight installed hook %s, want the staged launch image %s (%+v)", got, staged.hook,
			winpath.ResolveEnterpriseHookLaunchSet(install.bin))
	}
	return install, staged
}

// gap2261Payload writes the hook a newer Setup carries beside its
// installer and returns its path.
func gap2261Payload(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stage", winpath.EnterpriseHookImageName)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGAP2261UpgradePreflightDecidesAgainstTheLaunchImageThePayloadInstalls(t *testing.T) {
	install, staged := gap2261Staged(t)
	guardData, err := os.ReadFile(install.guard)
	if err != nil {
		t.Fatal(err)
	}
	nextData := []byte("MZ " + winpath.EnterpriseHookImageName + " next release")
	payload := gap2261Payload(t, nextData)
	// The launch set the new Setup stages; the guardian checks the table
	// with its hook after the swap.
	next := gap2261Image(t, install, nextData, guardData)
	if !strings.Contains(next.hook, gap2261Digest(t, payload)[:16]) {
		t.Fatalf("next launch image %s is not the payload's folder", next.hook)
	}
	before := gap2245GuardianOpts(staged.hook)
	after := gap2245GuardianOpts(next.hook)
	exported := gap2245Body(t, staged)

	refused := map[string]string{
		"matrix exported from the installed release":  exported,
		"exec form, installed launch image long path": gap2245ExecForm(t, exported, staged.hook),
		"exec form, installed launch image 8.3 alias": gap2245ExecForm(t, exported, gap2245Short(t, staged.hook)),
	}
	for name, value := range refused {
		t.Run("upgrade refused/"+name, func(t *testing.T) {
			if err := connector.ClaudeCodeOSAdminPolicyAdmitsManagedHooks(value, gap2245GuardianLabel, before); err != nil {
				t.Fatalf("the guardian of the installed release refuses this table, so it is not one it admits today: %v", err)
			}
			if err := connector.ClaudeCodeOSAdminPolicyAdmitsManagedHooks(value, gap2245GuardianLabel, after); err == nil {
				t.Fatal("the post-upgrade guardian admits this table, so the row is not one it refuses")
			}
			gap2245StubRegistry(t, value)
			err := windowsEnterpriseStandaloneClaudeRegistryPolicyPreflight(`C:\stage\config.yaml`, payload)
			if err == nil {
				t.Fatal("the upgrade preflight admits a table the post-upgrade guardian refuses: the run would stop and disable the services and end 1603")
			}
			for _, want := range []string{"claude_registry_policy:", "nothing was changed", "hook matrix", next.hook} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("refusal %q does not say %q", err, want)
				}
			}
		})
	}

	// Nothing the post-upgrade guardian admits is refused: the matrix for the
	// new launch image, in the forms Setup, policy export or an administrator
	// write for it.
	nextBody := gap2245Body(t, next)
	for name, value := range map[string]string{
		"matrix for the new launch image":             nextBody,
		"exec form, new launch image long path":       gap2245ExecForm(t, nextBody, next.hook),
		"exec form, new launch image forward slashes": gap2245ExecForm(t, nextBody, strings.ReplaceAll(next.hook, `\`, `/`)),
	} {
		t.Run("upgrade admitted/"+name, func(t *testing.T) {
			if err := connector.ClaudeCodeOSAdminPolicyAdmitsManagedHooks(value, gap2245GuardianLabel, after); err != nil {
				t.Skipf("the post-upgrade guardian refuses this spelling, so it is not an admitted row: %v", err)
			}
			gap2245StubRegistry(t, value)
			if err := windowsEnterpriseStandaloneClaudeRegistryPolicyPreflight(`C:\stage\config.yaml`, payload); err != nil {
				t.Fatalf("over-tightening: the upgrade preflight refuses a table the post-upgrade guardian admits: %v", err)
			}
		})
	}

	// A run that installs the installed hook again (same release) or names
	// no payload decides against the installed image, as GAP-2245 does.
	same := gap2261Payload(t, mustReadGAP2261(t, install.hook))
	for _, payloadHook := range []string{same, ""} {
		gap2245StubRegistry(t, exported)
		if err := windowsEnterpriseStandaloneClaudeRegistryPolicyPreflight(`C:\stage\config.yaml`, payloadHook); err != nil {
			t.Errorf("payload %q: the installed release's own matrix is refused: %v", payloadHook, err)
		}
	}
}

func mustReadGAP2261(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The hook this run installs is --hook-binary, else the defenseclaw-hook.exe
// beside the installer (the Setup and MDM payload layout).
func TestGAP2261PreflightPayloadHookIsTheHookThisRunInstalls(t *testing.T) {
	script := filepath.Join(filepath.Dir(gap2261Payload(t, []byte("MZ payload"))), "install-enterprise.ps1")
	beside := filepath.Join(filepath.Dir(script), winpath.EnterpriseHookImageName)
	if got := windowsEnterpriseClaudeRegistryPolicyPayloadHook(&windowsEnterpriseLifecycleOptions{}, script); got != beside {
		t.Errorf("payload hook %q, want the hook beside the installer %q", got, beside)
	}
	named := `D:\media\defenseclaw-hook.exe`
	if got := windowsEnterpriseClaudeRegistryPolicyPayloadHook(&windowsEnterpriseLifecycleOptions{hookBinary: named}, script); got != named {
		t.Errorf("payload hook %q, want --hook-binary %q", got, named)
	}
	if got := windowsEnterpriseClaudeRegistryPolicyPayloadHook(&windowsEnterpriseLifecycleOptions{}, filepath.Join(t.TempDir(), "x.ps1")); got != "" {
		t.Errorf("payload hook %q with no hook beside the installer", got)
	}
}

// R3: the guardian refuses a policy key whose owner or a write-capable allow
// ACE is not an administrator identity, even when Settings is empty; the
// preflight refuses it too, before anything changes.
func TestGAP2261PreflightRefusesAPolicyKeyTheGuardianRefuses(t *testing.T) {
	original := windowsEnterpriseClaudeRegistryPolicyKeyCheck
	t.Cleanup(func() { windowsEnterpriseClaudeRegistryPolicyKeyCheck = original })
	untrusted := errors.New("enterprise hooks: Claude Code HKLM policy key owner S-1-5-21-1-2-3-1001 is not trusted")
	for _, value := range []string{"", `{"managedSourcesBehavior":"merge"}`} {
		gap2245StubRegistry(t, value)
		windowsEnterpriseClaudeRegistryPolicyKeyCheck = func() error { return untrusted }
		err := windowsEnterpriseStandaloneClaudeRegistryPolicyPreflight(`C:\stage\config.yaml`, "")
		if err == nil {
			t.Fatalf("value %q: the preflight admits a policy key the guardian refuses", value)
		}
		for _, want := range []string{"claude_registry_policy:", windowsEnterpriseClaudeRegistryPolicyKeyPath, "nothing was changed", "is not trusted", "run the same command again"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("refusal %q does not say %q", err, want)
			}
		}
		windowsEnterpriseClaudeRegistryPolicyKeyCheck = func() error { return nil }
		if err := windowsEnterpriseStandaloneClaudeRegistryPolicyPreflight(`C:\stage\config.yaml`, ""); err != nil {
			t.Fatalf("value %q with a trusted key: %v", value, err)
		}
	}
	// A config that does not enrol Claude Code is not refused for the key.
	originalConnectors := windowsEnterpriseStagedConnectors
	t.Cleanup(func() { windowsEnterpriseStagedConnectors = originalConnectors })
	windowsEnterpriseStagedConnectors = func(string) ([]string, error) { return []string{"codex"}, nil }
	windowsEnterpriseClaudeRegistryPolicyKeyCheck = func() error { return untrusted }
	if err := windowsEnterpriseStandaloneClaudeRegistryPolicyPreflight(`C:\stage\config.yaml`, ""); err != nil {
		t.Fatalf("refused a config without Claude Code: %v", err)
	}
}
