// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"golang.org/x/sys/windows"

	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
)

// GAP-2245: the Setup preflight deferred every HKLM Claude Code hooks table
// that names a DefenseClaw hook (or carries its hook arguments) to the
// guardian, and the guardian refused the ones that are not DefenseClaw's hook
// matrix for the installed hook. /ensure then ran for about 5.5 minutes and
// ended 1603 with a pending transaction and the gateway and enumerator
// Stopped/Disabled. The preflight now decides such a table as the guardian
// does, against the installed hook, so it refuses up front what the guardian
// refuses and admits everything the guardian admits.

const gap2245GuardianLabel = `HKLM Settings policy (HKLM\SOFTWARE\Policies\ClaudeCode\Settings)`

type gap2245Install struct {
	programFiles, bin, hook, guard string
}

// gap2245Installed lays out an installed standalone bin under a Program
// Files the lifecycle is pointed at. It has no launch folders (the layout
// before the first staged image), so the hook the guardian checks a table
// against is bin\defenseclaw-hook.exe. Long names get 8.3 names where the
// volume makes them.
func gap2245Installed(t *testing.T) gap2245Install {
	t.Helper()
	programFiles := filepath.Join(t.TempDir(), "Program Files")
	bin := filepath.Join(programFiles, "Cisco", "DefenseClaw", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	install := gap2245Install{
		programFiles: programFiles,
		bin:          bin,
		hook:         filepath.Join(bin, "defenseclaw-hook.exe"),
		guard:        filepath.Join(bin, "defenseclaw-hook-guard.exe"),
	}
	for _, path := range []string{install.hook, install.guard} {
		if err := os.WriteFile(path, []byte("MZ "+filepath.Base(path)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	gap2245ProgramFiles(t, programFiles)
	return install
}

func gap2245ProgramFiles(t *testing.T, programFiles string) {
	t.Helper()
	original := windowsEnterpriseProgramFilesResolver
	t.Cleanup(func() { windowsEnterpriseProgramFilesResolver = original })
	windowsEnterpriseProgramFilesResolver = func() (string, error) { return programFiles, nil }
}

// gap2245Short is the 8.3 spelling of an existing path; it skips when the
// volume makes no short names.
func gap2245Short(t *testing.T, path string) string {
	t.Helper()
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(pointer, &buffer[0], uint32(len(buffer)))
	if err != nil || n == 0 || int(n) >= len(buffer) {
		t.Fatalf("GetShortPathName(%s): %v", path, err)
	}
	short := windows.UTF16ToString(buffer[:n])
	if !strings.Contains(short, "~") || strings.EqualFold(short, path) {
		t.Skipf("the volume of %s makes no 8.3 short names", path)
	}
	return short
}

// gap2245GuardianOpts is the setup the guardian checks the HKLM value with
// when it publishes the machine policy (EnsureWindowsStandaloneClaudeManagedPolicy).
func gap2245GuardianOpts(hook string) connector.SetupOpts {
	return connector.SetupOpts{
		APIAddr: "127.0.0.1:18970", HookFailMode: "closed", ManagedEnterprise: true,
		HookExecutable: hook, ClaudeAllowManagedHooksOnly: true,
	}
}

// gap2245Body is the guarded machine policy Setup publishes for the hook.
func gap2245Body(t *testing.T, install gap2245Install) string {
	t.Helper()
	body, err := connector.NewClaudeCodeConnector().ManagedHookPolicy(gap2245GuardianOpts(install.hook))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), gap2245JSON(install.guard)) {
		t.Fatalf("the published policy does not name the guard %s, so it is not the guarded form", install.guard)
	}
	return string(body)
}

func gap2245JSON(path string) string { return strings.ReplaceAll(path, `\`, `\\`) }

// gap2245Policy decodes a policy document and gives it to edit.
func gap2245Policy(t *testing.T, document string, edit func(hooks map[string]interface{})) string {
	t.Helper()
	var policy map[string]interface{}
	if err := json.Unmarshal([]byte(document), &policy); err != nil {
		t.Fatal(err)
	}
	hooks, ok := policy["hooks"].(map[string]interface{})
	if !ok {
		t.Fatalf("policy without a hooks table: %.200s", document)
	}
	edit(hooks)
	out, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// gap2245ExecForm is the policy with every handler in the exec form that
// names command (the form policy export --format claude-hklm-json renders).
func gap2245ExecForm(t *testing.T, body, command string) string {
	t.Helper()
	return gap2245Policy(t, body, func(hooks map[string]interface{}) {
		for _, raw := range hooks {
			entries, _ := raw.([]interface{})
			for _, rawEntry := range entries {
				entry, _ := rawEntry.(map[string]interface{})
				handlers, _ := entry["hooks"].([]interface{})
				for i, rawHandler := range handlers {
					old, _ := rawHandler.(map[string]interface{})
					exec := map[string]interface{}{
						"type": "command", "command": command,
						"args": []interface{}{"hook", "--connector", "claudecode", "--enterprise-managed"},
					}
					for _, key := range []string{"timeout", "async", "if"} {
						if value, ok := old[key]; ok {
							exec[key] = value
						}
					}
					handlers[i] = exec
				}
			}
		}
	})
}

func gap2245Replaced(t *testing.T, document string, pairs ...string) string {
	t.Helper()
	out := document
	for i := 0; i+1 < len(pairs); i += 2 {
		next := strings.ReplaceAll(out, gap2245JSON(pairs[i]), gap2245JSON(pairs[i+1]))
		if next == out {
			t.Fatalf("the policy does not name %s", pairs[i])
		}
		out = next
	}
	return out
}

func gap2245StubRegistry(t *testing.T, value string) {
	t.Helper()
	originalConnectors, originalValue := windowsEnterpriseStagedConnectors, windowsEnterpriseClaudeRegistryPolicyValue
	t.Cleanup(func() {
		windowsEnterpriseStagedConnectors, windowsEnterpriseClaudeRegistryPolicyValue = originalConnectors, originalValue
	})
	windowsEnterpriseStagedConnectors = func(string) ([]string, error) { return []string{"claudecode"}, nil }
	windowsEnterpriseClaudeRegistryPolicyValue = func() (string, error) { return value, nil }
}

// gap2245Tables are the HKLM values the guardian admits for the installed
// hook today (every form Setup, policy export or an administrator writes
// for it: long names, the exec form by the hook's 8.3 alias xs, the guarded
// form with its folder (wa1), every name (wa2) or the launcher (ws) by 8.3
// aliases) and values that name DefenseClaw but are not its hook matrix for
// that hook.
func gap2245Tables(t *testing.T, install gap2245Install) (admitted, refused map[string]string) {
	t.Helper()
	body := gap2245Body(t, install)
	shortHook, shortGuard, shortBin := gap2245Short(t, install.hook), gap2245Short(t, install.guard), gap2245Short(t, install.bin)
	execLong := gap2245ExecForm(t, body, install.hook)
	admitted = map[string]string{
		"baseline: the guarded policy Setup publishes": body,
		"exec form, long path":                         execLong,
		"xs: exec form by the hook's 8.3 alias":        gap2245ExecForm(t, body, shortHook),
		"wa1: guarded form, folder by its 8.3 alias":   gap2245Replaced(t, body, install.bin, shortBin),
		"wa2: guarded form, every name by 8.3 aliases": gap2245Replaced(t, body, install.guard, shortGuard, install.hook, shortHook),
		"ws: guarded form, launcher by its 8.3 alias":  gap2245Replaced(t, body, install.hook, shortHook),
	}
	other := filepath.Join(install.programFiles, "Cisco", "DefenseClaw Copy", "defenseclaw-hook.exe")
	if err := os.MkdirAll(filepath.Dir(other), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("MZ copy"), 0o755); err != nil {
		t.Fatal(err)
	}
	withoutManaged := strings.ReplaceAll(execLong, `,"--enterprise-managed"`, "")
	if withoutManaged == execLong {
		t.Fatal("the exec form carries no --enterprise-managed argument")
	}
	refused = map[string]string{
		"one row: PreToolUse only": gap2245Policy(t, execLong, func(hooks map[string]interface{}) {
			for event := range hooks {
				if event != "PreToolUse" {
					delete(hooks, event)
				}
			}
		}),
		"matrix without its Stop row": gap2245Policy(t, execLong, func(hooks map[string]interface{}) {
			if _, ok := hooks["Stop"]; !ok {
				t.Fatal("the matrix has no Stop row")
			}
			delete(hooks, "Stop")
		}),
		"exec form without --enterprise-managed": withoutManaged,
		"exec form naming a copy of the hook":    gap2245ExecForm(t, body, other),
	}
	return admitted, refused
}

func TestGAP2245PreflightAgreesWithTheGuardianOnHKLMHookTables(t *testing.T) {
	install := gap2245Installed(t)
	admitted, refused := gap2245Tables(t, install)
	guardian := gap2245GuardianOpts(install.hook)
	for name, value := range admitted {
		t.Run("admitted/"+name, func(t *testing.T) {
			if err := connector.ClaudeCodeOSAdminPolicyAdmitsManagedHooks(value, gap2245GuardianLabel, guardian); err != nil {
				t.Fatalf("the guardian refuses this form, so the row is not one it admits: %v", err)
			}
			gap2245StubRegistry(t, value)
			if err := windowsEnterpriseStandaloneClaudeRegistryPolicyPreflight(`C:\stage\config.yaml`, ""); err != nil {
				t.Fatalf("the preflight refuses a table the guardian admits: %v", err)
			}
		})
	}
	for name, value := range refused {
		t.Run("refused/"+name, func(t *testing.T) {
			if err := connector.ClaudeCodeOSAdminPolicyAdmitsManagedHooks(value, gap2245GuardianLabel, guardian); err == nil {
				t.Fatal("the guardian admits this table, so the row is not one it refuses")
			}
			gap2245StubRegistry(t, value)
			err := windowsEnterpriseStandaloneClaudeRegistryPolicyPreflight(`C:\stage\config.yaml`, "")
			if err == nil {
				t.Fatal("the preflight admits a table the guardian refuses: /ensure would stop and disable the services and end 1603")
			}
			for _, want := range []string{
				"claude_registry_policy:",
				`HKLM\SOFTWARE\Policies\ClaudeCode\Settings`,
				"nothing was changed",
				"hook matrix",
				install.hook,
			} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("refusal %q does not say %q", err, want)
				}
			}
		})
	}
	// A first install has no hook to check against: the table is admitted
	// and the guardian decides, as before.
	t.Run("first install", func(t *testing.T) {
		gap2245ProgramFiles(t, filepath.Join(t.TempDir(), "Program Files"))
		for name, value := range refused {
			gap2245StubRegistry(t, value)
			if err := windowsEnterpriseStandaloneClaudeRegistryPolicyPreflight(`C:\stage\config.yaml`, ""); err != nil {
				t.Errorf("%s: refused with no installed hook: %v", name, err)
			}
		}
	})
}

// The refusal of a table the guardian refuses changes nothing: the only
// installer run is the read-only status probe, so the gateway and the
// enumerator stay running and enabled.
func TestGAP2245RefusedHKLMTableLeavesTheServicesRunning(t *testing.T) {
	install := gap2245Installed(t)
	_, refused := gap2245Tables(t, install)
	gap2245StubRegistry(t, refused["one row: PreToolUse only"])
	cause := windowsEnterpriseStandaloneClaudeRegistryPolicyPreflight(`C:\stage\config.yaml`, "")
	if cause == nil {
		t.Fatal("the preflight admits a table the guardian refuses: /ensure would go on, stop and disable the gateway and the enumerator, and end 1603")
	}
	status := installedStatus("status")
	status["gateway_service"], status["gateway_service_state"] = "DefenseClawGateway", "running"
	status["enumerator_service"], status["enumerator_service_state"] = "DefenseClawHookEnumerator", "running"
	status["service_start_modes"] = map[string]any{"DefenseClawGateway": "auto", "DefenseClawHookEnumerator": "auto"}
	stub := &ensureStub{t: t, replies: []map[string]any{status}}
	stub.install(t)
	var stdout bytes.Buffer
	command := &cobra.Command{}
	command.SetOut(&stdout)
	command.SetErr(&bytes.Buffer{})
	if err := writeWindowsEnterpriseStandaloneConfigRefusal(context.Background(), command, "ensure", ensureTestOptions(),
		`C:\stage\install-enterprise.ps1`, cause); err == nil {
		t.Fatal("the refusal returned no error")
	}
	if calls := coworkEnsureCalls(stub); !reflect.DeepEqual(calls, []string{"Status"}) {
		t.Fatalf("installer runs %v, want only the read-only Status probe", calls)
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("decode %q: %v", stdout.String(), err)
	}
	if result.OK || len(result.Errors) != 1 || !strings.Contains(result.Errors[0].Message, "claude_registry_policy:") {
		t.Fatalf("result ok=%v errors %+v", result.OK, result.Errors)
	}
	seen := map[string]bool{}
	for _, service := range result.Services {
		if service.Name == "DefenseClawGateway" || service.Name == "DefenseClawHookEnumerator" {
			seen[service.Name] = true
			if service.State != "running" || strings.EqualFold(service.StartMode, "disabled") {
				t.Errorf("service %+v after the refusal", service)
			}
		}
	}
	if !seen["DefenseClawGateway"] || !seen["DefenseClawHookEnumerator"] {
		t.Fatalf("services %+v do not report the gateway and the enumerator", result.Services)
	}
}
