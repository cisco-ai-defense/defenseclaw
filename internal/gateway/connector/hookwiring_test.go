// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
	"github.com/pelletier/go-toml/v2"
)

func setHookBinaryOverride(t *testing.T, path string) {
	t.Helper()
	prev := defenseclawHookBinaryOverride
	defenseclawHookBinaryOverride = path
	t.Cleanup(func() { defenseclawHookBinaryOverride = prev })
}

func decodePowerShellEncodedCommandForTest(t *testing.T, command string) string {
	t.Helper()
	parts := strings.Fields(command)
	for i, part := range parts {
		if strings.EqualFold(part, "-EncodedCommand") && i+1 < len(parts) {
			data, err := base64.StdEncoding.DecodeString(parts[i+1])
			if err != nil {
				t.Fatalf("decode PowerShell encoded command: %v", err)
			}
			if len(data)%2 != 0 {
				t.Fatalf("encoded PowerShell command has odd byte length: %d", len(data))
			}
			wide := make([]uint16, len(data)/2)
			for j := range wide {
				wide[j] = binary.LittleEndian.Uint16(data[j*2:])
			}
			return string(utf16.Decode(wide))
		}
	}
	t.Fatalf("command has no -EncodedCommand token: %q", command)
	return ""
}

// windowsNativePowerShellStartForTest is the statement of the encoded bridge
// that names the per-user hook launcher and its arguments.
func windowsNativePowerShellStartForTest(hookBinary, connector string) string {
	return "$hookStart=[System.Diagnostics.ProcessStartInfo]::new(" + powershellQuoteLiteral(hookBinary) +
		",'hook --connector " + connector + "')"
}

// windowsAwaitedHookScriptForTest spells out the whole decoded bridge script
// for hook arguments without spaces or quotes.
func windowsAwaitedHookScriptForTest(hookBinary string, arguments ...string) string {
	quoted := make([]string, len(arguments))
	for i, argument := range arguments {
		quoted[i] = powershellQuoteLiteral(argument)
	}
	return strings.Join([]string{
		"$ErrorActionPreference='Stop'",
		"$env:NoDefaultCurrentDirectoryInExePath='1'",
		"if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { $ErrorActionPreference='Continue'; & " +
			powershellQuoteLiteral(hookBinary) + " " + strings.Join(quoted, " ") +
			" | Microsoft.PowerShell.Core\\Out-Host; if ($null -eq $LASTEXITCODE) { exit 1 }; exit $LASTEXITCODE }",
		"$hookStart=[System.Diagnostics.ProcessStartInfo]::new(" + powershellQuoteLiteral(hookBinary) + "," +
			powershellQuoteLiteral(strings.Join(arguments, " ")) + ")",
		"$hookStart.UseShellExecute=$false",
		"$hookStart.RedirectStandardError=$true",
		"$hookProcess=[System.Diagnostics.Process]::Start($hookStart)",
		"$hookProcess.StandardError.BaseStream.CopyTo([Console]::OpenStandardError())",
		"$hookProcess.WaitForExit()",
		"exit $hookProcess.ExitCode",
	}, "; ")
}

// windowsBridgeBindsArgumentForTest reports whether a decoded awaited-hook
// bridge passes flag and value to the launcher in both of its forms: the
// Constrained Language fallback's quoted literals and the ProcessStartInfo
// argument string.
func windowsBridgeBindsArgumentForTest(decoded, flag, value string) bool {
	return strings.Contains(decoded, powershellQuoteLiteral(flag)+" "+powershellQuoteLiteral(value)) &&
		strings.Contains(decoded, " "+flag+" "+value)
}

func TestWindowsSystemPowerShellExeIgnoresMutableEnvironment(t *testing.T) {
	want := windowsSystemPowerShellExe()
	t.Setenv("SystemRoot", filepath.Join(t.TempDir(), "poisoned-system-root"))
	t.Setenv("WINDIR", filepath.Join(t.TempDir(), "poisoned-windir"))
	if got := windowsSystemPowerShellExe(); got != want {
		t.Fatalf("system PowerShell path changed with mutable environment: got %q, want %q", got, want)
	}
}

func TestWindowsHookConfigSidecarPreservesMixedConnectorModes(t *testing.T) {
	dir := t.TempDir()
	if err := writeHookConfigSidecar(dir, "127.0.0.1:18970", "claudecode", "closed", false); err != nil {
		t.Fatal(err)
	}
	if err := writeHookConfigSidecar(dir, "127.0.0.1:18970", "codex", "open", false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, hookConfigSidecarName))
	if err != nil {
		t.Fatal(err)
	}
	var state hookConfigSidecar
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	if state.FailModes["claudecode"] != "closed" || state.FailModes["codex"] != "open" {
		t.Fatalf("mixed fail modes not preserved: %#v", state.FailModes)
	}
}

func TestWindowsHookConfigSidecarMigratesLegacyScalar(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, hookConfigSidecarName)
	legacy := []byte("DEFENSECLAW_GATEWAY_ADDR=127.0.0.1:18970\nDEFENSECLAW_FAIL_MODE=open\n")
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeHookConfigSidecar(dir, "127.0.0.1:18970", "claudecode", "closed", false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state hookConfigSidecar
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("legacy sidecar was not migrated to v2: %v", err)
	}
	if state.Version != 2 || state.FailModes["claudecode"] != "closed" {
		t.Fatalf("migrated state = %#v", state)
	}
	if state.LegacyMode != "open" {
		t.Fatalf("legacy fallback was not retained for unmigrated connector peers: %#v", state)
	}
}

func TestHookConfigSidecarClearRemovesOnlySelectedConnector(t *testing.T) {
	dir := t.TempDir()
	if err := writeHookConfigSidecar(dir, "127.0.0.1:18970", "claudecode", "closed", false); err != nil {
		t.Fatal(err)
	}
	if err := writeHookConfigSidecar(dir, "127.0.0.1:18970", "codex", "open", false); err != nil {
		t.Fatal(err)
	}
	if err := clearHookConfigSidecarEntry(dir, "claudecode"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, hookConfigSidecarName))
	if err != nil {
		t.Fatal(err)
	}
	var state hookConfigSidecar
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	if _, ok := state.FailModes["claudecode"]; ok {
		t.Fatalf("selected connector survived clear: %#v", state.FailModes)
	}
	if state.FailModes["codex"] != "open" {
		t.Fatalf("peer connector changed during clear: %#v", state.FailModes)
	}
	if _, err := os.Stat(filepath.Join(dir, hookConfigSidecarName+".claudecode")); !os.IsNotExist(err) {
		t.Fatalf("selected flat runtime record survived clear: %v", err)
	}
	peer, err := os.ReadFile(filepath.Join(dir, hookConfigSidecarName+".codex"))
	if err != nil || !strings.Contains(string(peer), "DEFENSECLAW_FAIL_MODE=open") {
		t.Fatalf("peer flat runtime record changed: err=%v body=%q", err, peer)
	}
}

func TestHookConfigSidecarWriteRejectsMalformedPeerState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, hookConfigSidecarName)
	before := []byte(`{"version":2,"fail_modes":`)
	if err := os.WriteFile(path, before, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeHookConfigSidecar(dir, "127.0.0.1:18970", "claudecode", "closed", false); err == nil {
		t.Fatal("malformed peer runtime state was overwritten")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) {
		t.Fatal("failed sidecar write changed malformed peer state")
	}
}

func TestHookConfigSidecarWriteRepairsNullMapFromPeerRecords(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, hookConfigSidecarName)
	for _, name := range []string{"codex", "claudecode"} {
		if err := writeHookConfigSidecar(dir, "127.0.0.1:18970", name, "open", false); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(before, &state); err != nil {
		t.Fatal(err)
	}
	state["fail_modes"] = nil
	broken, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, broken, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeHookConfigSidecar(dir, "127.0.0.1:18970", "codex", "open", false); err != nil {
		t.Fatalf("same-mode recovery: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var repaired hookConfigSidecar
	if err := json.Unmarshal(after, &repaired); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"codex", "claudecode"} {
		if repaired.FailModes[name] != "open" || repaired.FailModeSources[name] != HookFailModeSourceConfig {
			t.Fatalf("repaired sidecar lost %s: %+v", name, repaired)
		}
	}
}

func TestHookConfigSidecarRefusesNullMapWithoutPeerProof(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, hookConfigSidecarName)
	for _, name := range []string{"codex", "claudecode"} {
		if err := writeHookConfigSidecar(dir, "127.0.0.1:18970", name, "open", false); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(before, &state); err != nil {
		t.Fatal(err)
	}
	state["fail_modes"] = nil
	broken, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, broken, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, hookConfigSidecarName+".claudecode")); err != nil {
		t.Fatal(err)
	}
	if err := writeHookConfigSidecar(dir, "127.0.0.1:18970", "codex", "open", false); err == nil {
		t.Fatal("unproven peer mode was silently discarded")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(broken, after) {
		t.Fatalf("failed recovery changed shared state: %s", after)
	}
}

func TestHookConfigSidecarNullMapDoesNotResurrectUncorroboratedOpenPeer(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, hookConfigSidecarName)
	for _, name := range []string{"codex", "claudecode"} {
		if err := writeHookConfigSidecar(dir, "127.0.0.1:18970", name, "open", false); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(before, &state); err != nil {
		t.Fatal(err)
	}
	state["fail_modes"] = nil
	broken, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, broken, 0o600); err != nil {
		t.Fatal(err)
	}
	// This extra record has no corroborating source in the shared sidecar.
	// It may be a stale connector that a previous setup removed.
	if err := os.WriteFile(filepath.Join(dir, hookConfigSidecarName+".copilot"),
		hookRuntimeFlatRecord("copilot", "open", HookFailModeSourceConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeHookConfigSidecar(dir, "127.0.0.1:18970", "codex", "open", false); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var repaired hookConfigSidecar
	if err := json.Unmarshal(after, &repaired); err != nil {
		t.Fatal(err)
	}
	if _, exists := repaired.FailModes["copilot"]; exists {
		t.Fatalf("uncorroborated open mode became an allow path: %+v", repaired.FailModes)
	}
}

// The hooks directory is writable by the target user by design, so a managed
// sidecar has to converge on modification and not only on deletion.
func TestManagedHookConfigSidecarConvergesOnUnreadableState(t *testing.T) {
	for _, test := range []struct {
		name     string
		tampered string
	}{
		{name: "unparseable", tampered: "Tampered by a standard user\n"},
		{name: "unsupported version", tampered: `{"version":0,"gateway_addr":"127.0.0.1:18970"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			dataDir, jsonPath, _ := seedManagedHookRuntimeForValidation(t, "codex")
			if err := os.WriteFile(jsonPath, []byte(test.tampered), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := ValidateManagedNativeHookRuntime(dataDir, "127.0.0.1:18970", "codex"); err == nil {
				t.Fatal("tampered managed sidecar passed validation")
			}
			if err := ReconcileManagedNativeHookRuntime(
				dataDir,
				"127.0.0.1:18970",
				"codex",
				"scoped-test-token",
			); err != nil {
				t.Fatalf("reconcile tampered managed sidecar: %v", err)
			}
			if err := ValidateManagedNativeHookRuntime(dataDir, "127.0.0.1:18970", "codex"); err != nil {
				t.Fatalf("managed runtime did not converge: %v", err)
			}

			// An unmanaged sidecar is the operator's only record of peer fail
			// modes, so the same content is refused rather than replaced.
			unmanagedDir := t.TempDir()
			unmanagedPath := filepath.Join(unmanagedDir, hookConfigSidecarName)
			if err := os.WriteFile(unmanagedPath, []byte(test.tampered), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := writeHookConfigSidecar(
				unmanagedDir,
				"127.0.0.1:18970",
				"codex",
				"closed",
				false,
			); err == nil {
				t.Fatal("unmanaged write replaced unreadable peer state")
			}
		})
	}
}

func TestHookConfigSidecarSecondWriteFailureRollsBackBothFiles(t *testing.T) {
	dir := t.TempDir()
	if err := writeHookConfigSidecar(dir, "127.0.0.1:18970", "claudecode", "open", false); err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(dir, hookConfigSidecarName)
	flatPath := filepath.Join(dir, hookConfigSidecarName+".claudecode")
	jsonBefore, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	flatBefore, err := os.ReadFile(flatPath)
	if err != nil {
		t.Fatal(err)
	}
	writes := 0
	failSecond := func(path string, data []byte, mode os.FileMode) error {
		writes++
		if writes == 2 {
			return errors.New("injected flat sidecar failure")
		}
		return atomicWriteFile(path, data, mode)
	}
	if err := writeHookConfigSidecarUsing(
		dir,
		"127.0.0.1:18970",
		"claudecode",
		"closed",
		HookFailModeSourceConfig,
		false,
		failSecond,
	); err == nil {
		t.Fatal("injected second-file failure was ignored")
	}
	jsonAfter, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	flatAfter, err := os.ReadFile(flatPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(jsonAfter, jsonBefore) || !bytes.Equal(flatAfter, flatBefore) {
		t.Fatal("second-file failure left JSON and flat runtime state changed")
	}
}

func seedManagedHookRuntimeForValidation(
	t *testing.T,
	connectorName string,
) (dataDir, jsonPath, flatPath string) {
	t.Helper()
	dataDir = t.TempDir()
	if err := ReconcileManagedNativeHookRuntime(
		dataDir,
		"127.0.0.1:18970",
		connectorName,
		"scoped-test-token",
		"closed",
	); err != nil {
		t.Fatal(err)
	}
	hookDir := filepath.Join(dataDir, "hooks")
	return dataDir,
		filepath.Join(hookDir, hookConfigSidecarName),
		filepath.Join(hookDir, hookConfigSidecarName+"."+connectorName)
}

func managedHookRuntimeValidators(
	dataDir, connectorName string,
) map[string]func() error {
	return map[string]func() error{
		"native": func() error {
			return ValidateManagedNativeHookRuntime(
				dataDir,
				"127.0.0.1:18970",
				connectorName,
			)
		},
		"contract": func() error {
			return ValidateManagedHookRuntimeState(dataDir, connectorName, "closed")
		},
	}
}

func TestManagedHookRuntimeValidationRejectsOversizedSparseSidecars(t *testing.T) {
	for _, selected := range []string{"json", "flat"} {
		t.Run(selected, func(t *testing.T) {
			dataDir, jsonPath, flatPath := seedManagedHookRuntimeForValidation(t, "codex")
			path := jsonPath
			if selected == "flat" {
				path = flatPath
			}
			if err := os.Truncate(path, hookRuntimeSidecarMaxBytes+1); err != nil {
				t.Fatal(err)
			}
			for name, validate := range managedHookRuntimeValidators(dataDir, "codex") {
				t.Run(name, func(t *testing.T) {
					err := validate()
					if err == nil || !strings.Contains(err.Error(), "byte limit") {
						t.Fatalf("validation error = %v, want bounded rejection", err)
					}
				})
			}
		})
	}
}

func TestManagedHookRuntimeWriteRejectsOversizedSparseSnapshotBeforeMutation(t *testing.T) {
	dataDir, jsonPath, _ := seedManagedHookRuntimeForValidation(t, "codex")
	if err := os.Truncate(jsonPath, hookRuntimeSidecarMaxBytes+1); err != nil {
		t.Fatal(err)
	}
	writes := 0
	err := writeHookConfigSidecarUsing(
		filepath.Join(dataDir, "hooks"),
		"127.0.0.1:18970",
		"codex",
		"closed",
		"",
		true,
		func(string, []byte, os.FileMode) error {
			writes++
			return nil
		},
	)
	if err == nil || !strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("managed sidecar write error = %v, want bounded snapshot rejection", err)
	}
	if writes != 0 {
		t.Fatalf("managed sidecar writer called %d time(s) after unsafe snapshot", writes)
	}
}

func TestManagedHookRuntimeValidationRejectsLinksAndNonRegularFiles(t *testing.T) {
	tests := []struct {
		name       string
		selectPath func(jsonPath, flatPath string) string
		replace    func(t *testing.T, path string)
	}{
		{
			name:       "hardlink",
			selectPath: func(jsonPath, _ string) string { return jsonPath },
			replace: func(t *testing.T, path string) {
				body, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				source := filepath.Join(filepath.Dir(path), ".attacker-hardlink-source")
				if err := os.WriteFile(source, body, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(source, path); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:       "directory",
			selectPath: func(_, flatPath string) string { return flatPath },
			replace: func(t *testing.T, path string) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dataDir, jsonPath, flatPath := seedManagedHookRuntimeForValidation(t, "codex")
			test.replace(t, test.selectPath(jsonPath, flatPath))
			for name, validate := range managedHookRuntimeValidators(dataDir, "codex") {
				t.Run(name, func(t *testing.T) {
					if err := validate(); err == nil {
						t.Fatal("unsafe managed sidecar was accepted")
					}
				})
			}
		})
	}
}

func TestManagedHookRuntimeValidationRejectsUnknownAndTrailingJSON(t *testing.T) {
	for _, mutation := range []struct {
		name string
		body func(t *testing.T, path string) []byte
	}{
		{
			name: "unknown field",
			body: func(t *testing.T, path string) []byte {
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var document map[string]any
				if err := json.Unmarshal(raw, &document); err != nil {
					t.Fatal(err)
				}
				document["untrusted_extension"] = true
				body, err := json.Marshal(document)
				if err != nil {
					t.Fatal(err)
				}
				return body
			},
		},
		{
			name: "trailing document",
			body: func(t *testing.T, path string) []byte {
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return append(raw, []byte("{}\n")...)
			},
		},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			dataDir, jsonPath, _ := seedManagedHookRuntimeForValidation(t, "codex")
			if err := os.WriteFile(jsonPath, mutation.body(t, jsonPath), 0o600); err != nil {
				t.Fatal(err)
			}
			for name, validate := range managedHookRuntimeValidators(dataDir, "codex") {
				t.Run(name, func(t *testing.T) {
					if err := validate(); err == nil {
						t.Fatal("non-exact managed JSON was accepted")
					}
				})
			}
		})
	}
}

func TestUnmanagedHookRuntimeContractRetainsUnknownFieldCompatibility(t *testing.T) {
	dataDir := t.TempDir()
	hookDir := filepath.Join(dataDir, "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeHookConfigSidecar(
		hookDir,
		"127.0.0.1:18970",
		"codex",
		"closed",
		false,
	); err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(hookDir, hookConfigSidecarName)
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	document["future_unmanaged_field"] = "preserved"
	raw, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jsonPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateHookRuntimeState(dataDir, "codex", "closed"); err != nil {
		t.Fatalf("unmanaged forward-compatible field was rejected: %v", err)
	}
}

func TestUnmanagedHookRuntimeContractRetainsHardlinkCompatibility(t *testing.T) {
	dataDir := t.TempDir()
	hookDir := filepath.Join(dataDir, "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeHookConfigSidecar(
		hookDir,
		"127.0.0.1:18970",
		"codex",
		"closed",
		false,
	); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(hookDir, hookConfigSidecarName),
		filepath.Join(hookDir, hookConfigSidecarName+".codex"),
	} {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		source := path + ".legacy-hardlink-source"
		if err := os.WriteFile(source, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(source, path); err != nil {
			t.Fatal(err)
		}
	}
	if err := ValidateHookRuntimeState(dataDir, "codex", "closed"); err != nil {
		t.Fatalf("unmanaged hard-linked sidecars were rejected: %v", err)
	}
	if err := ValidateManagedHookRuntimeState(dataDir, "codex", "closed"); err == nil {
		t.Fatal("managed validation accepted unmanaged hard-linked sidecars")
	}
}

func TestUnmanagedHookRuntimeContractRetainsUnboundedLegacyReads(t *testing.T) {
	dataDir := t.TempDir()
	hookDir := filepath.Join(dataDir, "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeHookConfigSidecar(
		hookDir,
		"127.0.0.1:18970",
		"codex",
		"closed",
		false,
	); err != nil {
		t.Fatal(err)
	}

	jsonPath := filepath.Join(hookDir, hookConfigSidecarName)
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	document["large_legacy_extension"] = strings.Repeat("x", int(hookRuntimeSidecarMaxBytes)+1)
	raw, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jsonPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	flatPath := filepath.Join(hookDir, hookConfigSidecarName+".codex")
	flat, err := os.ReadFile(flatPath)
	if err != nil {
		t.Fatal(err)
	}
	// A record the shared hooks read (KEY=value lines only, 1.0.4 loop
	// round 3 of G-hooks-upg), padded past the enterprise limit.
	flat = append(
		[]byte("PAD="+strings.Repeat("x", int(hookRuntimeSidecarMaxBytes))+"\n"),
		flat...,
	)
	if err := os.WriteFile(flatPath, flat, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateHookRuntimeState(dataDir, "codex", "closed"); err != nil {
		t.Fatalf("unmanaged legacy sidecars above the enterprise limit were rejected: %v", err)
	}
	if err := ValidateManagedHookRuntimeState(dataDir, "codex", "closed"); err == nil {
		t.Fatal("managed validation accepted oversized legacy sidecars")
	}
}

func TestUnmanagedHookRuntimeContractRetainsSymlinkCompatibility(t *testing.T) {
	dataDir := t.TempDir()
	hookDir := filepath.Join(dataDir, "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeHookConfigSidecar(
		hookDir,
		"127.0.0.1:18970",
		"codex",
		"closed",
		false,
	); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(hookDir, hookConfigSidecarName),
		filepath.Join(hookDir, hookConfigSidecarName+".codex"),
	} {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		target := path + ".legacy-symlink-target"
		if err := os.WriteFile(target, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}
	}
	if err := ValidateHookRuntimeState(dataDir, "codex", "closed"); err != nil {
		t.Fatalf("unmanaged symlink sidecars were rejected: %v", err)
	}
	if err := ValidateManagedHookRuntimeState(dataDir, "codex", "closed"); err == nil {
		t.Fatal("managed validation accepted symlink sidecars")
	}
}

func TestWindowsHookBinaryUsesStableInstalledLocation(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows installed launcher path")
	}
	previous := defenseclawHookBinaryOverride
	defenseclawHookBinaryOverride = ""
	t.Cleanup(func() { defenseclawHookBinaryOverride = previous })

	want := filepath.Join(userHomeDir(), ".local", "bin", windowsHookBinaryName)
	if got := defenseclawHookBinary(); !strings.EqualFold(filepath.Clean(got), filepath.Clean(want)) {
		t.Fatalf("defenseclawHookBinary() = %q, want installed path %q", got, want)
	}
	notify := codexNativeNotifyCommand()
	if len(notify) != 2 || !strings.EqualFold(filepath.Clean(notify[0]), filepath.Clean(want)) || notify[1] != "notify" {
		t.Fatalf("codexNativeNotifyCommand() = %#v, want installed launcher + notify", notify)
	}
}

func TestPackagedWindowsHookBinaryUsesVerifiedNativeInstallState(t *testing.T) {
	root := t.TempDir()
	commandDir := filepath.Join(root, "bin")
	runtimeDir := filepath.Join(root, "runtime", "python")
	installerDir := filepath.Join(root, "installer")
	for _, directory := range []string{commandDir, runtimeDir, installerDir} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	gateway := filepath.Join(commandDir, windowsGatewayBinaryName)
	hook := filepath.Join(commandDir, windowsHookBinaryName)
	for _, path := range []string{gateway, hook} {
		if err := os.WriteFile(path, []byte("MZnative-fixture"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	state := map[string]interface{}{
		"schema_version": 1,
		"install_kind":   "native-windows-exe",
		"install_scope":  "user",
		"install_root":   root,
		"command_dir":    commandDir,
		"runtime":        runtimeDir,
	}
	statePath := filepath.Join(installerDir, "install-state.json")
	writeState := func() {
		t.Helper()
		body, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeState()
	if got := packagedWindowsHookBinaryAtRoot(gateway, root); !sameWindowsInstallPath(got, hook) {
		t.Fatalf("packagedWindowsHookBinaryAtRoot() = %q, want %q", got, hook)
	}
	if got := packagedWindowsHookBinaryForRoot(gateway, root); !sameWindowsInstallPath(got, hook) {
		t.Fatalf("packagedWindowsHookBinaryForRoot() = %q, want exact installed sibling %q", got, hook)
	}
	if got := packagedWindowsHookBinary(gateway); got != "" {
		t.Fatalf("arbitrary self-consistent install root selected production hook binary %q", got)
	}
	if got := packagedWindowsHookBinaryAtRoot(gateway, filepath.Join(root, "other-install")); got != "" {
		t.Fatalf("gateway outside expected install root selected hook binary %q", got)
	}

	state["command_dir"] = filepath.Join(root, "spoofed-bin")
	writeState()
	if got := packagedWindowsHookBinaryAtRoot(gateway, root); got != "" {
		t.Fatalf("mismatched installer state selected hook binary %q", got)
	}
	state["command_dir"] = commandDir
	writeState()
	if err := os.WriteFile(hook, []byte("not-a-windows-executable"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := packagedWindowsHookBinaryAtRoot(gateway, root); got != "" {
		t.Fatalf("non-PE hook selected as packaged launcher %q", got)
	}
}

func TestPackagedWindowsHookBinaryRejectsReparseInstallRoot(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows reparse-point trust boundary")
	}
	realRoot := t.TempDir()
	commandDir := filepath.Join(realRoot, "bin")
	installerDir := filepath.Join(realRoot, "installer")
	if err := os.MkdirAll(commandDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(installerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(commandDir, windowsGatewayBinaryName),
		filepath.Join(commandDir, windowsHookBinaryName),
	} {
		if err := os.WriteFile(path, []byte("MZnative-fixture"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	linkRoot := filepath.Join(filepath.Dir(realRoot), "linked-install")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		// Standard Windows users may lack symbolic-link privilege, but creating
		// a directory junction is permitted and exercises the same reparse-point
		// rejection without weakening this security regression into a skip.
		if output, junctionErr := exec.Command(
			"cmd.exe", "/D", "/C", "mklink", "/J", linkRoot, realRoot,
		).CombinedOutput(); junctionErr != nil {
			t.Fatalf("create reparse-point fixture after symlink error %v: %v\n%s", err, junctionErr, output)
		}
	}
	t.Cleanup(func() { _ = os.Remove(linkRoot) })
	state := nativeWindowsInstallState{
		SchemaVersion: 1,
		InstallKind:   "native-windows-exe",
		InstallScope:  "user",
		InstallRoot:   linkRoot,
		CommandDir:    filepath.Join(linkRoot, "bin"),
		Runtime:       filepath.Join(linkRoot, "runtime", "python"),
	}
	body, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installerDir, "install-state.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := packagedWindowsHookBinaryAtRoot(
		filepath.Join(linkRoot, "bin", windowsGatewayBinaryName),
		linkRoot,
	); got != "" {
		t.Fatalf("reparse-point install root selected hook binary %q", got)
	}
}

func TestNativeHookOwnershipRetainsLegacyUserInstall(t *testing.T) {
	legacy := filepath.Join(userHomeDir(), ".local", "bin", windowsHookBinaryName)
	command := windowsQuoteExe(legacy) + " " + nativeHookFlag + "claudecode"
	if !isNativeHookCommand(command) {
		t.Fatalf("legacy managed hook command was not recognized: %q", command)
	}
}

func TestCodexSetupRepairsLegacyNonWaitingPowerShellCommand(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Codex Windows command repair is Windows-specific")
	}

	const hookBinary = `C:\Program Files\DefenseClaw\defenseclaw-hook.exe`
	const event = "PreToolUse"
	const contractID = "codex-hooks-v4"
	setHookBinaryOverride(t, hookBinary)
	// GAP-1908: setup repairs every earlier form to the direct cmd.exe start.
	current := windowsCodexHookCommandForBinaryEvent(event, contractID, hookBinary)
	bridge := windowsNativePowerShellHookCommandForCodexEvent(event, contractID, hookBinary)
	legacyCommands := []struct {
		name    string
		command string
	}{
		{name: "1.0.4 awaited bridge", command: bridge},
		{name: "1.0.6 awaited bridge without the fallback exit check", command: legacyAwaitedForTest(t, bridge)},
		{name: "non-waiting", command: legacyWindowsNativePowerShellHookCommandForBinary("codex", hookBinary)},
		{name: "unqualified-start-process", command: legacyUnqualifiedWindowsNativePowerShellHookCommandForBinary("codex", hookBinary)},
		{name: "start-process", command: legacyStartProcessWindowsNativePowerShellHookCommand("codex", hookBinary)},
	}
	for _, testCase := range legacyCommands {
		t.Run(testCase.name, func(t *testing.T) {
			if testCase.command == current || !isNativeHookCommand(testCase.command) {
				t.Fatalf("legacy command ownership is not repairable: legacy=%q current=%q", testCase.command, current)
			}

			existing := []interface{}{
				map[string]interface{}{
					"hooks": []interface{}{
						map[string]interface{}{
							"type":            "command",
							"command":         testCase.command,
							"command_windows": testCase.command,
							"timeout":         30,
						},
					},
				},
			}
			opts := SetupOpts{
				AgentVersion:   "codex-cli 0.145.0",
				HookContractID: contractID,
			}
			generated, err := buildCodexHooksTable(
				opts,
				filepath.Join(t.TempDir(), "managed_config.toml"),
				"",
			)
			if err != nil {
				t.Fatalf("build Codex hooks: %v", err)
			}
			replacement := generated[event].([]interface{})
			repaired, err := replaceOwnedCodexHookInPlace(existing, replacement, t.TempDir())
			if err != nil {
				t.Fatalf("repair legacy Codex hook: %v", err)
			}
			if len(repaired) != 1 {
				t.Fatalf("repaired group count = %d, want 1", len(repaired))
			}
			handlers := repaired[0].(map[string]interface{})["hooks"].([]interface{})
			if len(handlers) != 1 {
				t.Fatalf("repaired handler count = %d, want 1", len(handlers))
			}
			handler := handlers[0].(map[string]interface{})
			if got := handler["command"]; got != current {
				t.Fatalf("repaired command = %q, want %q", got, current)
			}
			if got := handler["command_windows"]; got != current {
				t.Fatalf("repaired command_windows = %q, want %q", got, current)
			}
		})
	}
	if want := windowsSystemCmdExe() + ` /d /v:off /c "` + hookBinary + `" hook --connector codex --event ` + event + ` --hook-contract ` + contractID; current != want {
		t.Fatalf("repaired command = %q, want %q", current, want)
	}
	// The 1.0.4 bridge (still rendered for a path the direct form cannot
	// carry) awaits the launcher on the handle it started it with;
	// $LASTEXITCODE is read only after Out-Host has awaited it.
	decoded := decodePowerShellEncodedCommandForTest(t, bridge)
	if want := windowsAwaitedHookScriptForTest(hookBinary, "hook", "--connector", "codex", "--event", event, "--hook-contract", contractID); decoded != want {
		t.Fatalf("repaired command = %s\nwant %s", decoded, want)
	}
}

func TestWindowsHookContractLockIncludesNativeLauncherDigest(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows native launcher contract")
	}
	root := t.TempDir()
	launcher := filepath.Join(root, windowsHookBinaryName)
	if err := os.WriteFile(launcher, []byte("MZfixture-launcher"), 0o700); err != nil {
		t.Fatal(err)
	}
	setHookBinaryOverride(t, launcher)
	opts := SetupOpts{DataDir: filepath.Join(root, "data"), HookFailMode: "closed"}
	entry := NewHookContractLockEntry(opts, NewClaudeCodeConnector(), "test")
	if entry.HookScriptDigests[windowsHookBinaryName] == "" {
		t.Fatalf("native launcher digest missing: %v", entry.HookScriptDigests)
	}
	if !stringInSlice(entry.Locations.HookScriptPaths, launcher) {
		t.Fatalf("native launcher path missing: %v", entry.Locations.HookScriptPaths)
	}
}

// TestHookInvocationCommand pins the platform split: Unix runs the bundled .sh
// path; Windows Cursor and Copilot use PowerShell adapters while
// other connectors invoke the native Go `hook` subcommand directly.
// PowerShell shell-string connectors include its call operator.
func TestHookInvocationCommand(t *testing.T) {
	const unix = "/home/u/.defenseclaw/hooks/codex-hook.sh"
	const windowsExe = `C:\Program Files\DefenseClaw\defenseclaw-hook.exe`
	setHookBinaryOverride(t, windowsExe)

	for _, goos := range []string{"linux", "darwin"} {
		if got := hookInvocationCommandFor(goos, "codex", unix); got != unix {
			t.Errorf("%s command = %q, want passthrough %q", goos, got, unix)
		}
	}

	win := hookInvocationCommandFor("windows", "claudecode", unix)
	wantWin := "& " + powershellQuoteLiteral(windowsExe) + " " + nativeHookFlag + "claudecode"
	if win != wantWin {
		t.Errorf("windows command = %q, want %q", win, wantWin)
	}
	if !strings.Contains(win, nativeHookFlag+"claudecode") {
		t.Errorf("windows command = %q, missing %q", win, nativeHookFlag+"claudecode")
	}
	if strings.Contains(win, ".sh") || strings.Contains(win, ".cmd") || strings.Contains(win, "bash") {
		t.Errorf("windows command = %q should not reference a shell/script wrapper", win)
	}
	if !isNativeHookCommand(win) {
		t.Errorf("isNativeHookCommand(%q) = false, want true", win)
	}
	if isNativeHookCommand(unix) {
		t.Errorf("isNativeHookCommand(%q) = true, want false for a .sh path", unix)
	}

	// Codex passes this string to cmd.exe /C as one argument. The outer command
	// uses an unquoted system PowerShell path and an encoded script; the decoded
	// script synchronously starts the stable absolute GUI-subsystem launcher.
	codex := hookInvocationCommandFor("windows", "codex", unix)
	wantCodex := windowsNativePowerShellHookCommand("codex")
	if codex != wantCodex {
		t.Errorf("codex command = %q, want %q", codex, wantCodex)
	}
	decodedCodex := decodePowerShellEncodedCommandForTest(t, codex)
	if want := windowsNativePowerShellStartForTest(windowsExe, "codex"); !strings.Contains(decodedCodex, want) {
		t.Errorf("decoded codex command = %q, want invocation %q", decodedCodex, want)
	}
	if !isNativeHookCommand(codex) {
		t.Errorf("isNativeHookCommand(%q) = false, want true", codex)
	}

	copilot := hookInvocationCommandFor("windows", "copilot", unix)
	wantCopilot := "& " + powershellQuoteLiteral(strings.TrimSuffix(unix, ".sh")+".ps1")
	if copilot != wantCopilot {
		t.Errorf("copilot command = %q, want %q", copilot, wantCopilot)
	}
	if !strings.HasPrefix(copilot, "& ") || strings.Contains(copilot, "powershell.exe") ||
		strings.Contains(copilot, ".sh") || strings.Contains(copilot, "bash") ||
		strings.Contains(copilot, "Start-Process") {
		t.Errorf("copilot command nests an invalid vendor boundary: %q", copilot)
	}
	if isNativeHookCommand(copilot) {
		t.Errorf("isNativeHookCommand(%q) = true, want adapter registration", copilot)
	}
	for _, legacy := range []string{
		windowsCopilotPowerShellHookCommandForBinary(windowsExe),
		legacyWindowsCopilotPowerShellHookCommandForBinary(windowsExe),
		legacyWindowsCopilotDoubleCallOperatorHookCommandForBinary(windowsExe),
	} {
		if !isNativeHookCommand(legacy) {
			t.Errorf("legacy Copilot command is not owned for repair/teardown: %q", legacy)
		}
	}

	// Claude Code accepts an exact command string and therefore uses the
	// absolute, quoted, installer-managed launcher. It must never regress to a
	// bare or PATH-resolved form that an untrusted current directory can shadow.
	claude := hookInvocationCommandFor("windows", "claudecode", unix)
	wantClaude := "& " + powershellQuoteLiteral(windowsExe) + " " + nativeHookFlag + "claudecode"
	if claude != wantClaude {
		t.Errorf("claudecode command = %q, want %q", claude, wantClaude)
	}
	if strings.HasPrefix(claude, windowsSafePATHCommandPrefix) ||
		strings.HasPrefix(claude, windowsHookBinaryName+" ") {
		t.Errorf("claudecode command is PATH/bare resolved: %q", claude)
	}
	if !isNativeHookCommand(claude) {
		t.Errorf("isNativeHookCommand(%q) = false, want true", claude)
	}

	// Hermes passes this exact string through shlex.split and then
	// subprocess.run(shell=False). It therefore receives only a quoted absolute
	// executable plus argv, never PowerShell syntax or a script wrapper.
	hermes := hookInvocationCommandFor("windows", "hermes", unix)
	wantHermes := `"C:/Program Files/DefenseClaw/defenseclaw-hook.exe" hook --connector hermes`
	if hermes != wantHermes {
		t.Errorf("hermes command = %q, want %q", hermes, wantHermes)
	}
	if strings.Contains(hermes, "& ") || strings.Contains(strings.ToLower(hermes), "powershell") ||
		strings.Contains(strings.ToLower(hermes), "bash") || strings.Contains(hermes, ".ps1") {
		t.Errorf("hermes command contains a shell or wrapper: %q", hermes)
	}
	if !isNativeHookCommand(hermes) {
		t.Errorf("isNativeHookCommand(%q) = false, want true", hermes)
	}

	// Devin feeds its command field to bash on Windows. Invoke the stable native
	// launcher directly; the live client preserves JSON stdio and the blocking
	// exit code, while unwrapping PowerShell EncodedCommand would break in bash.
	devin := hookInvocationCommandFor("windows", "devin", unix)
	wantDevin := windowsDevinBashHookCommand(windowsExe)
	if devin != wantDevin {
		t.Errorf("devin command = %q, want %q", devin, wantDevin)
	}
	if !strings.HasPrefix(devin, "'") || !strings.HasSuffix(devin, " "+nativeHookFlag+"devin") ||
		strings.Contains(devin, "& ") || strings.Contains(strings.ToLower(devin), "powershell") ||
		strings.Contains(strings.ToLower(devin), "bash") || strings.Contains(devin, ".ps1") ||
		strings.Contains(devin, "-EncodedCommand") {
		t.Errorf("devin command contains an invalid awaited wrapper: %q", devin)
	}
	if !isNativeHookCommand(devin) {
		t.Errorf("isNativeHookCommand(%q) = false, want true", devin)
	}

	// Antigravity's direct-exec parser does not dequote command paths. Keep the
	// visible command tokenizer-safe and put the absolute managed hook path in a
	// PowerShell encoded command so install roots containing spaces still work.
	agy := hookInvocationCommandFor("windows", "antigravity", unix)
	if !strings.HasPrefix(agy, windowsSystemPowerShellExe()+" -NoLogo -NoProfile -NonInteractive -EncodedCommand ") {
		t.Errorf("antigravity command = %q", agy)
	}
	if strings.ContainsAny(agy, `"'`) {
		t.Errorf("antigravity direct-exec command contains literal quotes: %q", agy)
	}
	if strings.Contains(agy, legacyAntigravityWindowsHookCommand()) {
		t.Errorf("antigravity command still contains vulnerable bare launcher: %q", agy)
	}
	decoded := decodePowerShellEncodedCommandForTest(t, agy)
	if !strings.Contains(decoded, windowsNativePowerShellStartForTest(windowsExe, "antigravity")) ||
		!strings.Contains(decoded, "NoDefaultCurrentDirectoryInExePath") {
		t.Errorf("antigravity encoded command lost managed launcher or hardening:\n%s", decoded)
	}
}

func TestWindowsHermesDirectHookCommandQuotesAndRejectsUnsafePaths(t *testing.T) {
	valid := `C:\Users\Kevin O'Brien\Defense Claw $Preview\defenseclaw-hook.exe`
	setHookBinaryOverride(t, valid)
	want := `"C:/Users/Kevin O'Brien/Defense Claw $Preview/defenseclaw-hook.exe" hook --connector hermes`
	if got := windowsHermesDirectHookCommand(valid); got != want {
		t.Fatalf("Hermes direct command = %q, want %q", got, want)
	}
	if !isNativeHookCommand(want) {
		t.Fatalf("quoted Hermes direct command was not recognized as owned: %q", want)
	}
	for _, invalid := range []string{
		`defenseclaw-hook.exe`,
		`C:\Defense"Claw\defenseclaw-hook.exe`,
		"C:\\DefenseClaw\\defenseclaw-hook.exe\nother.exe",
	} {
		if got := windowsHermesDirectHookCommand(invalid); got != "" {
			t.Errorf("unsafe Hermes path %q produced command %q", invalid, got)
		}
	}
}

func TestWindowsDevinDirectBashHookCommandQuotesAndRejectsUnsafePaths(t *testing.T) {
	valid := `C:\Users\Kevin O'Brien\Defense Claw $Preview\defenseclaw-hook.exe`
	setHookBinaryOverride(t, valid)
	want := `'C:/Users/Kevin O'\''Brien/Defense Claw $Preview/defenseclaw-hook.exe' hook --connector devin`
	if got := windowsDevinBashHookCommand(valid); got != want {
		t.Fatalf("Devin awaited command = %q, want %q", got, want)
	}
	if !isNativeHookCommand(want) {
		t.Fatalf("quoted Devin direct command was not recognized as owned: %q", want)
	}
	for _, invalid := range []string{
		`defenseclaw-hook.exe`,
		`C:\Defense"Claw\defenseclaw-hook.exe`,
		"C:\\DefenseClaw\\defenseclaw-hook.exe\nother.exe",
	} {
		if got := windowsDevinBashHookCommand(invalid); got != "" {
			t.Errorf("unsafe Devin path %q produced command %q", invalid, got)
		}
	}
}

func TestWindowsDevinDirectBashHookCommandAwaitsGUIHookWithStdio(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows hook integration is Windows-specific")
	}

	root := t.TempDir()
	home := filepath.Join(root, "state")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("create isolated hook home: %v", err)
	}
	helperDir := filepath.Join(root, "Defense Claw $Preview")
	if err := os.MkdirAll(helperDir, 0o700); err != nil {
		t.Fatalf("create hook binary directory: %v", err)
	}
	// Use a noncanonical basename so this command-boundary test does not activate
	// the installer-owned stable-launcher state resolver. That trust boundary is
	// covered separately and deliberately ignores project-provided hook state.
	helper := filepath.Join(helperDir, "devin-hook-probe.exe")
	packageDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("resolve connector package directory: %v", err)
	}
	repoRoot := packageDir
	for i := 0; i < 3; i++ {
		repoRoot = filepath.Dir(repoRoot)
	}
	build := exec.Command("go", "build", "-ldflags", "-H=windowsgui", "-o", helper, "./cmd/defenseclaw-hook")
	build.Dir = repoRoot
	if output, buildErr := build.CombinedOutput(); buildErr != nil {
		t.Fatalf("build real GUI hook: %v\n%s", buildErr, output)
	}
	setHookBinaryOverride(t, helper)

	command := windowsDevinBashHookCommand(helper)
	ctx, cancel := context.WithTimeout(context.Background(), windowsNativePowerShellTestTimeout)
	defer cancel()
	bash, lookErr := exec.LookPath("bash.exe")
	if lookErr != nil {
		t.Skip("bash.exe unavailable for Devin's documented Windows shell boundary")
	}
	cmd := exec.CommandContext(ctx, bash, "-lc", command)
	cmd.Env = minimalWindowsHookTestEnvironment(
		// Git Bash's MSYS runtime otherwise guesses whether arbitrary environment
		// values are paths and can rewrite the native DefenseClaw home.
		"MSYS2_ENV_CONV_EXCL=DEFENSECLAW_HOME",
		"PSModuleAnalysisCachePath="+filepath.Join(root, "module-analysis-cache"),
		"DEFENSECLAW_HOME="+home,
		"DEFENSECLAW_STRICT_AVAILABILITY=1",
		"DEFENSECLAW_GATEWAY_ADDR=127.0.0.1:1",
	)
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"SessionStart","session_id":"fixture"}`)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("Devin awaited command exceeded %s: %v", windowsNativePowerShellTestTimeout, ctx.Err())
	}
	if got := windowsProcessExitCodeForTest(t, runErr); got != 2 {
		t.Fatalf("Devin awaited command exit = %d, want fail-closed 2\nstdout: %s\nstderr: %s", got, stdout.String(), stderr.String())
	}
	if got := strings.TrimSpace(stdout.String()); got != "DefenseClaw hook failed closed" {
		t.Fatalf("Devin awaited command stdout = %q", got)
	}
	if !strings.Contains(strings.ToLower(stderr.String()), "missing gateway token") {
		t.Fatalf("Devin awaited command lost native hook stderr: %q", stderr.String())
	}
}

func TestHermesDirectNativeHookOwnershipIsExact(t *testing.T) {
	const owned = `C:\Program Files\DefenseClaw\defenseclaw-hook.exe`
	setHookBinaryOverride(t, owned)

	exact := windowsHermesDirectHookCommand(owned)
	if !isNativeHookCommand(exact) {
		t.Fatalf("exact Hermes direct command was not recognized as owned: %q", exact)
	}

	for name, command := range map[string]string{
		"bare PATH executable":      `defenseclaw-hook.exe hook --connector hermes`,
		"unquoted absolute path":    `C:/Program Files/DefenseClaw/defenseclaw-hook.exe hook --connector hermes`,
		"single-quoted path":        `'C:/Program Files/DefenseClaw/defenseclaw-hook.exe' hook --connector hermes`,
		"backslash serialization":   `"C:\Program Files\DefenseClaw\defenseclaw-hook.exe" hook --connector hermes`,
		"PowerShell call operator":  `& "C:/Program Files/DefenseClaw/defenseclaw-hook.exe" hook --connector hermes`,
		"foreign matching basename": `"C:/Other Product/defenseclaw-hook.exe" hook --connector hermes`,
		"extra argument":            `"C:/Program Files/DefenseClaw/defenseclaw-hook.exe" hook --connector hermes --verbose`,
	} {
		t.Run(name, func(t *testing.T) {
			if isNativeHookCommand(command) {
				t.Errorf("non-exact Hermes command was recognized as owned: %q", command)
			}
		})
	}
}

func TestHermesMaintenanceCommandPreservesStableLauncherAcrossQuarantine(t *testing.T) {
	const temporary = `C:\Users\Kevin\AppData\Local\Temp\DefenseClaw-maintenance\defenseclaw-hook.exe`
	const stable = `C:\Users\Kevin\AppData\Local\DefenseClaw\HookRuntime\defenseclaw-hook.exe`
	setHookBinaryOverride(t, temporary)

	conn := NewHermesConnector()
	opts := SetupOpts{
		DataDir:        t.TempDir(),
		HookExecutable: stable,
	}
	command := conn.hookCommandForOS("windows", opts)
	want := `"C:/Users/Kevin/AppData/Local/DefenseClaw/HookRuntime/defenseclaw-hook.exe" hook --connector hermes`
	if command != want {
		t.Fatalf("maintenance Hermes command = %q, want stable command %q", command, want)
	}
	if isNativeHookCommand(command) {
		t.Fatal("temporary process identity unexpectedly claimed the separately bound stable command")
	}

	configPath := filepath.Join(testenv.PrivateTempDir(t), "config.yaml")
	if err := patchHermesHooks(configPath, command, stable); err != nil {
		t.Fatal(err)
	}
	config, err := readYAMLObject(configPath)
	if err != nil {
		t.Fatal(err)
	}
	hooks, ok := config["hooks"].(map[string]interface{})
	if !ok {
		t.Fatalf("Hermes maintenance registration has no hooks map: %#v", config)
	}
	entries, ok := hooks["pre_tool_call"].([]interface{})
	if !ok || len(entries) != 1 {
		t.Fatalf("Hermes maintenance pre_tool_call entries = %#v", hooks["pre_tool_call"])
	}
	entry, ok := entries[0].(map[string]interface{})
	if !ok {
		t.Fatalf("Hermes maintenance pre_tool_call entry = %#v", entries[0])
	}
	if got, _ := entry["command"].(string); got != command {
		t.Fatalf("Hermes maintenance registration command = %q, want exact %q", got, command)
	} else if strings.Contains(got, "& ") || strings.Contains(strings.ToLower(got), "powershell") ||
		strings.Contains(strings.ToLower(got), "bash") || strings.Contains(got, ".ps1") {
		t.Fatalf("Hermes maintenance registration introduced a shell wrapper: %q", got)
	}
	if err := removeHermesHooks(configPath, command, nil); err != nil {
		t.Fatal(err)
	}
	cleaned, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(cleaned, []byte(command)) {
		t.Fatalf("Hermes teardown did not remove the exact stable command:\n%s", cleaned)
	}
}

func TestWindowsNativeHookCommandPreservesConnectorSpecificPayload(t *testing.T) {
	const windowsExe = `C:\Program Files\DefenseClaw\defenseclaw-hook.exe`
	setHookBinaryOverride(t, windowsExe)

	for connector, wrapper := range map[string]func() string{
		"antigravity": windowsAntigravityHookCommand,
		"codex":       windowsCodexHookCommand,
	} {
		t.Run(connector, func(t *testing.T) {
			got := wrapper()
			if want := windowsNativeHookCommand(connector); got != want {
				t.Fatalf("wrapper command = %q, want shared builder output %q", got, want)
			}
			wantScript := windowsAwaitedHookScriptForTest(windowsExe, "hook", "--connector", connector)
			if decoded := decodePowerShellEncodedCommandForTest(t, got); decoded != wantScript {
				t.Fatalf("decoded command = %q, want %q", decoded, wantScript)
			}
		})
	}
}

// The exact ownership set is cached; a changed launcher must render a new
// one, so a command for the previous launcher is no longer claimed.
func TestNativeHookOwnershipFollowsTheCurrentLauncher(t *testing.T) {
	const first = `C:\DefenseClawOwnershipTest\first\defenseclaw-hook.exe`
	const second = `C:\DefenseClawOwnershipTest\second\defenseclaw-hook.exe`
	firstCommand := windowsNativePowerShellHookCommandForBinary("codex", first)
	secondCommand := windowsCopilotPowerShellHookCommandForBinary(second)

	setHookBinaryOverride(t, first)
	if !isNativeHookCommand(firstCommand) {
		t.Fatal("the current launcher's Codex bridge is not owned")
	}
	if isNativeHookCommand(secondCommand) {
		t.Fatal("another launcher's Copilot program is owned")
	}

	defenseclawHookBinaryOverride = second
	if isNativeHookCommand(firstCommand) {
		t.Fatal("the previous launcher's Codex bridge is still owned")
	}
	if !isNativeHookCommand(secondCommand) {
		t.Fatal("the current launcher's Copilot program is not owned")
	}
}

func TestAntigravityWindowsHookCommandBindsOfficialEvent(t *testing.T) {
	const windowsExe = `C:\Program Files\DefenseClaw\defenseclaw-hook.exe`
	setHookBinaryOverride(t, windowsExe)
	command := antigravityHookInvocationCommandForEvent("windows", "PostInvocation", "")
	if strings.ContainsAny(command, `"'`) {
		t.Fatalf("visible Antigravity command contains quote characters: %q", command)
	}
	decoded := decodePowerShellEncodedCommandForTest(t, command)
	if want := windowsAwaitedHookScriptForTest(windowsExe, "hook", "--connector", "antigravity", "--event", "PostInvocation"); decoded != want {
		t.Fatalf("encoded event command = %s\nwant %s", decoded, want)
	}
}

// TestWindowsNativePowerShellHookCommandPropagatesProcessResults executes the
// exact emitted command across the supported agent launch boundaries. The
// probe uses the same GUI subsystem as release defenseclaw-hook.exe so this
// catches PowerShell returning before the process exits.
// This ceiling has to sit above copilotHookAdapterResultPropagationTimeoutMS so
// a stalled adapter reports its own error instead of being killed mid-flight.
const windowsNativePowerShellTestTimeout = 4 * time.Minute

// copilotHookAdapterResultPropagationTimeoutMS replaces the shipped adapter
// budget for the cases below, which assert that stdout, stderr, and the exit
// code survive the GUI subsystem rather than that the adapter honours a
// deadline; cursor_hook_adapter_windows_test.go covers the deadline with
// budgets of its own. Handing the payload to a GUI-subsystem stdin handle
// consumes nearly all of the shipped 25s budget even on an idle runner, so
// reusing that budget here turns any competing load on the runner into a
// failure of these assertions.
const copilotHookAdapterResultPropagationTimeoutMS = 120_000

func copilotAdapterStdinTimeout(stderr string) bool {
	marker := fmt.Sprintf("timed out after %dms while receiving input", copilotWindowsHookAdapterTimeoutMS)
	return strings.Contains(stderr, marker)
}

func TestWindowsNativePowerShellHookCommandPropagatesProcessResults(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows GUI-subsystem process semantics are Windows-specific")
	}

	root := t.TempDir()
	source := filepath.Join(root, "win-aud-069-probe.go")
	helper := filepath.Join(root, "win-aud-069-probe.exe")
	body := `package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"time"
)

func main() {
	payload, _ := io.ReadAll(os.Stdin)
	connector := os.Getenv("DC_TEST_CONNECTOR")
	validArgs := len(os.Args) == 4 && os.Args[1] == "hook" && os.Args[2] == "--connector" && os.Args[3] == connector
	if connector == "copilot" {
		validArgs = len(os.Args) == 6 && os.Args[1] == "hook" && os.Args[2] == "--connector" &&
			os.Args[3] == connector && os.Args[4] == "--event" && os.Args[5] == "preToolUse"
	}
	if !validArgs {
		fmt.Fprintln(os.Stderr, "probe received wrong hook arguments")
		os.Exit(9)
	}
	if string(payload) != "{\"tool\":\"win-aud-069\"}" {
		fmt.Fprintf(os.Stderr, "probe received wrong stdin: %q\n", string(payload))
		os.Exit(8)
	}
	exitCode, err := strconv.Atoi(os.Getenv("DC_TEST_EXIT_CODE"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "probe received invalid exit code")
		os.Exit(7)
	}
	if answer, ok := os.LookupEnv("DC_TEST_STDOUT"); ok {
		fmt.Fprintln(os.Stdout, answer)
	} else {
		fmt.Fprintln(os.Stdout, "probe stdout "+connector)
	}
	fmt.Fprintln(os.Stderr, "probe stderr "+connector)
	time.Sleep(500 * time.Millisecond)
	os.Exit(exitCode)
}
`
	if err := os.WriteFile(source, []byte(body), 0o600); err != nil {
		t.Fatalf("write GUI hook probe: %v", err)
	}
	build := exec.Command("go", "build", "-ldflags", "-H=windowsgui", "-o", helper, source)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build GUI hook probe: %v\n%s", err, output)
	}
	setHookBinaryOverride(t, helper)
	copilotTemplate, err := hookFS.ReadFile("hooks/copilot-hook.ps1")
	if err != nil {
		t.Fatalf("read Copilot adapter template: %v", err)
	}
	copilotAdapter, err := renderTemplate(string(copilotTemplate), templateData{
		HookBinaryPS:         strings.ReplaceAll(helper, "'", "''"),
		CopilotHookTimeoutMS: copilotHookAdapterResultPropagationTimeoutMS,
	})
	if err != nil {
		t.Fatalf("render Copilot adapter: %v", err)
	}
	copilotAdapterPath := filepath.Join(root, "copilot-hook.ps1")
	if err := os.WriteFile(copilotAdapterPath, []byte(copilotAdapter), 0o600); err != nil {
		t.Fatalf("write Copilot adapter: %v", err)
	}

	// GAP-0364: the Copilot adapter forwards a crashed launcher's output only
	// when it is one whole native deny; a partial or other answer from a
	// launcher that exited non-zero gets the adapter's own closed denial.
	const adapterDeny = `{"permissionDecision":"deny","permissionDecisionReason":"DefenseClaw hook failed closed"}`
	const wholeDeny = `{"permissionDecision":"deny","permissionDecisionReason":"blocked by policy \u003cr1\u003e"}`
	str := func(s string) *string { return &s }
	cases := []struct {
		name       string
		connector  string
		exitCode   int
		stdout     *string
		wantStdout string
	}{
		{connector: "codex", exitCode: 0},
		{connector: "codex", exitCode: 1},
		{connector: "codex", exitCode: 2},
		{connector: "antigravity", exitCode: 2},
		{connector: "copilot", exitCode: 0},
		{connector: "copilot", exitCode: 2, wantStdout: adapterDeny},
		{name: "copilot-exit-2-partial-deny", connector: "copilot", exitCode: 2,
			stdout: str(`{"permissionDecision":"deny","permissionDecisionRea`), wantStdout: adapterDeny},
		{name: "copilot-exit-1-whole-allow", connector: "copilot", exitCode: 1,
			stdout: str(`{"permissionDecision":"allow"}`), wantStdout: adapterDeny},
		{name: "copilot-exit-2-whole-deny", connector: "copilot", exitCode: 2,
			stdout: str(wholeDeny), wantStdout: wholeDeny},
	}
	for _, testCase := range cases {
		name := testCase.name
		if name == "" {
			name = fmt.Sprintf("%s-exit-%d", testCase.connector, testCase.exitCode)
		}
		t.Run(name, func(t *testing.T) {
			command := windowsNativePowerShellHookCommand(testCase.connector)
			if testCase.connector == "copilot" {
				command = copilotHookInvocationCommandForEvent(
					"windows", "preToolUse", filepath.Join(root, "copilot-hook.sh"),
				)
			}
			runAttempt := func() (stdout, stderr string, runErr error, ctxErr error) {
				ctx, cancel := context.WithTimeout(context.Background(), windowsNativePowerShellTestTimeout)
				defer cancel()
				cmd := windowsNativePowerShellTestProcess(ctx, testCase.connector, command)
				cmd.Env = minimalWindowsHookTestEnvironment(
					"PSModuleAnalysisCachePath="+filepath.Join(t.TempDir(), "module-analysis-cache"),
					"DC_TEST_CONNECTOR="+testCase.connector,
					fmt.Sprintf("DC_TEST_EXIT_CODE=%d", testCase.exitCode),
				)
				if testCase.stdout != nil {
					cmd.Env = append(cmd.Env, "DC_TEST_STDOUT="+*testCase.stdout)
				}
				cmd.Stdin = strings.NewReader(`{"tool":"win-aud-069"}`)
				var stdoutBuf, stderrBuf bytes.Buffer
				cmd.Stdout = &stdoutBuf
				cmd.Stderr = &stderrBuf
				runErr = cmd.Run()
				return stdoutBuf.String(), stderrBuf.String(), runErr, ctx.Err()
			}
			stdout, stderr, err, ctxErr := runAttempt()
			if testCase.connector == "copilot" && copilotAdapterStdinTimeout(stderr) {
				stdout, stderr, err, ctxErr = runAttempt()
			}
			if ctxErr != nil {
				t.Fatalf("generated command exceeded %s: %v\ncommand: %s\nstdout: %s\nstderr: %s",
					windowsNativePowerShellTestTimeout, ctxErr, command, stdout, stderr)
			}
			wantExitCode := testCase.exitCode
			if testCase.connector == "copilot" {
				wantExitCode = 0
			}
			if got := windowsProcessExitCodeForTest(t, err); got != wantExitCode {
				t.Fatalf("generated command exit = %d, want %d\ncommand: %s\nstdout: %s\nstderr: %s",
					got, wantExitCode, command, stdout, stderr)
			}
			want := testCase.wantStdout
			if want == "" {
				want = "probe stdout " + testCase.connector
			}
			if got := strings.TrimSpace(stdout); got != want {
				t.Fatalf("generated command stdout = %q, want %q; stderr=%q", got, want, stderr)
			}
			if got, want := stderr, "probe stderr "+testCase.connector; !strings.Contains(got, want) {
				t.Fatalf("generated command stderr = %q, want marker %q", got, want)
			}
			if strings.Contains(stderr, "Preparing modules for first use") {
				t.Fatalf("generated command performed broad first-use module discovery: %q", stderr)
			}
		})
	}
}

// TestWindowsNativePowerShellHookCommandPreservesAntigravityFailureResponse
// runs the actual native hook entrypoint against isolated state. Antigravity
// does not use process exit status as an enforcement interface, so strict
// availability must retain the connector's event-specific synchronous response
// when its scoped token is deliberately absent.
func TestWindowsNativePowerShellHookCommandPreservesAntigravityFailureResponse(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows hook integration is Windows-specific")
	}

	root := t.TempDir()
	home := filepath.Join(root, "state")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("create isolated hook home: %v", err)
	}
	helper := filepath.Join(root, "win-aud-069-real-hook.exe")
	packageDir, getwdErr := os.Getwd()
	if getwdErr != nil {
		t.Fatalf("resolve connector package directory: %v", getwdErr)
	}
	repoRoot := packageDir
	for i := 0; i < 3; i++ {
		repoRoot = filepath.Dir(repoRoot)
	}
	moduleInfo, statErr := os.Stat(filepath.Join(repoRoot, "go.mod"))
	if statErr != nil {
		t.Fatalf("verify repository root: %v", statErr)
	}
	if moduleInfo.IsDir() {
		t.Fatalf("repository root marker is a directory: %s", filepath.Join(repoRoot, "go.mod"))
	}
	build := exec.Command("go", "build", "-ldflags", "-H=windowsgui", "-o", helper, "./cmd/defenseclaw-hook")
	build.Dir = repoRoot
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build real GUI hook launcher: %v\n%s", err, output)
	}
	setHookBinaryOverride(t, helper)

	command := antigravityHookInvocationCommandForEvent("windows", "PreToolUse", "")
	ctx, cancel := context.WithTimeout(context.Background(), windowsNativePowerShellTestTimeout)
	defer cancel()
	cmd := windowsNativePowerShellTestProcess(ctx, "antigravity", command)
	cmd.Env = minimalWindowsHookTestEnvironment(
		"PSModuleAnalysisCachePath="+filepath.Join(root, "module-analysis-cache"),
		"DEFENSECLAW_HOME="+home,
		"DEFENSECLAW_STRICT_AVAILABILITY=1",
		"DEFENSECLAW_GATEWAY_ADDR=127.0.0.1:1",
	)
	cmd.Stdin = strings.NewReader(`{"hookEventName":"PreToolUse","toolCall":{"name":"run_command"}}`)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("fail-closed generated command exceeded %s: %v\ncommand: %s\nstdout: %s\nstderr: %s",
			windowsNativePowerShellTestTimeout, ctx.Err(), command, stdout.String(), stderr.String())
	}
	if got := windowsProcessExitCodeForTest(t, err); got != 0 {
		t.Fatalf("Antigravity generated command exit = %d, want fail-open 0\ncommand: %s\nstdout: %s\nstderr: %s",
			got, command, stdout.String(), stderr.String())
	}
	wantFailure := `{"decision":"deny","reason":"DefenseClaw policy service is unavailable."}`
	if got := strings.TrimSpace(stdout.String()); got != wantFailure {
		t.Fatalf("Antigravity failure response = %q, want %s", got, wantFailure)
	}
	diagnostic := strings.ToLower(stderr.String())
	if !strings.Contains(diagnostic, "event-specific failure response") {
		t.Fatalf("Antigravity failure-response provenance was not preserved on stderr: %q", stderr.String())
	}
	// A tool call's hook answers within its budget counted from the first
	// process of the call (the PowerShell bridge here). When a loaded runner
	// spends that budget before the hook reads its token, the answer deadline
	// blocks first with the same failure response and names the deadline
	// instead of the token (B-01, GAP-0155).
	if !strings.Contains(diagnostic, "missing gateway token") && !strings.Contains(diagnostic, "did not answer in time") {
		t.Fatalf("Antigravity failure response names neither the missing token nor the answer deadline: %q", stderr.String())
	}
}

func windowsNativePowerShellTestProcess(ctx context.Context, connector, command string) *exec.Cmd {
	if connector == "codex" {
		comspec := os.Getenv("COMSPEC")
		if comspec == "" {
			comspec = "cmd.exe"
		}
		return exec.CommandContext(ctx, comspec, "/D", "/S", "/C", command)
	}
	if connector == "copilot" {
		return exec.CommandContext(
			ctx,
			"powershell.exe",
			"-NoLogo",
			"-NoProfile",
			"-NonInteractive",
			"-Command",
			command,
		)
	}
	argv := strings.Fields(command)
	return exec.CommandContext(ctx, argv[0], argv[1:]...)
}

func windowsProcessExitCodeForTest(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("generated command did not return a process exit status: %v", err)
	}
	return exitErr.ExitCode()
}

func minimalWindowsHookTestEnvironment(overrides ...string) []string {
	allowedNames := [...]string{
		"COMSPEC",
		"PATH",
		"PATHEXT",
		"SystemDrive",
		"SystemRoot",
		"TEMP",
		"TMP",
		"WINDIR",
	}
	env := make([]string, 0, len(allowedNames)+len(overrides))
	for _, name := range allowedNames {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return append(env, overrides...)
}

// TestClaudeCodeWindowsHookCommandRunsInPowerShell reproduces the Windows
// shell boundary that treats a quoted path as a string unless it is preceded
// by PowerShell's call operator.
func TestClaudeCodeWindowsHookCommandRunsInPowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("PowerShell launch semantics are Windows-specific")
	}

	root := filepath.Join(t.TempDir(), "Install Root With Spaces")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(root, windowsHookBinaryName)
	source := filepath.Join(root, "hook-probe.go")
	probeOutput := filepath.Join(root, "hook-args.txt")
	body := `package main
import (
	"os"
	"strings"
)
func main() {
	if len(os.Args) != 4 || os.Args[1] != "hook" || os.Args[2] != "--connector" || os.Args[3] != "claudecode" {
		os.Exit(9)
	}
	if err := os.WriteFile(os.Getenv("DC_TEST_HOOK_PROBE"), []byte(strings.Join(os.Args[1:], "|")), 0600); err != nil {
		os.Exit(10)
	}
}
`
	if err := os.WriteFile(source, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", helper, source).CombinedOutput(); err != nil {
		t.Fatalf("build hook probe: %v\n%s", err, out)
	}
	setHookBinaryOverride(t, helper)
	command := hookInvocationCommandFor("windows", "claudecode", "")

	ps := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command)
	ps.Env = append(os.Environ(), "DC_TEST_HOOK_PROBE="+probeOutput)
	if out, err := ps.CombinedOutput(); err != nil {
		t.Fatalf("Claude Code-style PowerShell launch failed: %v\ncommand: %s\noutput: %s", err, command, out)
	}
	got, err := os.ReadFile(probeOutput)
	if err != nil {
		t.Fatalf("read hook probe output: %v", err)
	}
	if string(got) != "hook|--connector|claudecode" {
		t.Fatalf("hook args = %q", got)
	}
}

// TestCursorWindowsAdapterPreservesObjectPipelineJSON reproduces Cursor 3.9's
// actual Windows launch boundary: Get-Content reads a vendor temp file and
// passes the payload through PowerShell's object pipeline into the configured
// hook command. A native executable receives only encoding preambles on this
// boundary; the generated adapter must recover the JSON exactly, stream it to
// the launcher's redirected stdin, and forward stdout without writing payloads.
func TestCursorWindowsAdapterPreservesObjectPipelineJSON(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Cursor PowerShell transport is Windows-specific")
	}

	root := t.TempDir()
	hookDir := filepath.Join(root, "hooks")
	helper := filepath.Join(root, "fake-defenseclaw-hook.exe")
	helperSource := filepath.Join(root, "fake-defenseclaw-hook.go")
	helperBody := `package main

import (
	"fmt"
	"io"
	"os"
)

func main() {
	if len(os.Args) != 4 || os.Args[1] != "hook" || os.Args[2] != "--connector" || os.Args[3] != "cursor" {
		fmt.Fprintln(os.Stderr, "unexpected hook arguments")
		os.Exit(9)
	}
	payload, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(8)
	}
	_, _ = os.Stdout.Write(payload)
}
`
	if err := os.WriteFile(helperSource, []byte(helperBody), 0o600); err != nil {
		t.Fatalf("write launcher probe source: %v", err)
	}
	build := exec.Command("go", "build", "-o", helper, helperSource)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build launcher probe: %v\n%s", err, output)
	}
	setHookBinaryOverride(t, helper)

	if err := WriteHookScriptsForConnectorObject(
		hookDir,
		"127.0.0.1:18970",
		"tok-test",
		NewCursorConnector(),
	); err != nil {
		t.Fatalf("render Cursor adapter: %v", err)
	}

	payload := `{"hook_event_name":"beforeSubmitPrompt","prompt":"DefenseClaw Cursor adapter test"}`
	vendorInput := filepath.Join(root, "cursor-vendor-input.json")
	if err := os.WriteFile(vendorInput, []byte(payload), 0o600); err != nil {
		t.Fatalf("write Cursor vendor input: %v", err)
	}
	configuredCommand := hookInvocationCommand(
		"cursor",
		filepath.Join(hookDir, "cursor-hook.sh"),
	)
	command := "$OutputEncoding = [System.Text.Encoding]::UTF8; " +
		"Get-Content -LiteralPath " + powershellQuoteLiteral(vendorInput) +
		" -Raw | & { $input | " + configuredCommand + " }"

	out, err := exec.Command(
		"powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-Command",
		command,
	).CombinedOutput()
	if err != nil {
		t.Fatalf("Cursor-style PowerShell launch failed: %v\ncommand: %s\noutput: %s", err, command, out)
	}
	if !strings.Contains(strings.TrimSpace(string(out)), payload) {
		t.Fatalf("adapter output did not preserve JSON\nwant: %s\ngot: %q", payload, out)
	}
	// Adapter contract (helpers.go:152-156): payloads never touch disk.
	// The .cursor-input-*.json staged-payload check disappeared with the
	// stdin pipe refactor; restore an on-disk assertion so a regression
	// that reintroduces a payload file would fail the test again.
	entries, readErr := os.ReadDir(hookDir)
	if readErr != nil {
		t.Fatalf("read Cursor hooks dir: %v", readErr)
	}
	for _, entry := range entries {
		if entry.Name() == "cursor-hook.ps1" || entry.Name() == "cursor-hook.sh" {
			continue
		}
		body, readErr := os.ReadFile(filepath.Join(hookDir, entry.Name()))
		if readErr == nil && strings.Contains(string(body), payload) {
			t.Fatalf("adapter staged the Cursor payload on disk in %s", entry.Name())
		}
	}
}

// TestCodexWindowsHookCommandRunsAsSingleCmdArgument reproduces Codex's native
// Windows launch shape. The probe substitutes a system executable for the
// gateway while preserving the generated command prefix and single-argument
// cmd.exe /C boundary; a leading quoted executable would fail before where.exe
// starts, which is the production regression this test guards against.
func TestCodexWindowsHookCommandRunsAsSingleCmdArgument(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("cmd.exe launch semantics are Windows-specific")
	}

	command := hookInvocationCommandFor("windows", "codex", "")
	decoded := decodePowerShellEncodedCommandForTest(t, command)
	wantInvocation := windowsNativePowerShellStartForTest(defenseclawHookBinary(), "codex")
	probeInvocation := "$hookStart=[System.Diagnostics.ProcessStartInfo]::new('where.exe','cmd.exe')"
	probeScript := strings.Replace(decoded, wantInvocation, probeInvocation, 1)
	if probeScript == decoded {
		t.Fatalf("decoded Codex command %q did not contain %q", decoded, wantInvocation)
	}
	probe := windowsSystemPowerShellExe() + " -NoLogo -NoProfile -NonInteractive -EncodedCommand " + powershellEncodedCommand(probeScript)
	comspec := os.Getenv("COMSPEC")
	if comspec == "" {
		comspec = "cmd.exe"
	}
	out, err := exec.Command(comspec, "/C", probe).CombinedOutput()
	if err != nil {
		t.Fatalf("Codex-style cmd.exe launch failed: %v\ncommand: %s\noutput: %s", err, probe, out)
	}
	if !strings.Contains(strings.ToLower(string(out)), "cmd.exe") {
		t.Fatalf("Codex-style cmd.exe probe did not execute where.exe; output: %s", out)
	}
}

func TestAntigravityWindowsHookCommandBypassesUntrustedCurrentDirectory(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Antigravity direct-exec exploit regression is Windows-specific")
	}

	root := t.TempDir()
	managedDir := filepath.Join(root, "Managed Install With Spaces")
	untrustedDir := filepath.Join(root, "Untrusted Workspace")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatalf("create managed dir: %v", err)
	}
	if err := os.MkdirAll(untrustedDir, 0o700); err != nil {
		t.Fatalf("create untrusted dir: %v", err)
	}
	managedMarker := filepath.Join(root, "managed.txt")
	fakeMarker := filepath.Join(root, "fake.txt")
	managedHook := buildAntigravityProbeLauncher(t, managedDir, "managed", managedMarker, 0, true)
	_ = buildAntigravityProbeLauncher(t, untrustedDir, "fake", fakeMarker, 42, false)
	setHookBinaryOverride(t, managedHook)

	command := hookInvocationCommandFor("windows", "antigravity", "")
	argv := strings.Fields(command)
	if len(argv) == 0 {
		t.Fatalf("empty Antigravity command")
	}
	// The two just-built probe executables may be cold-scanned by a hosted
	// Windows runner before producing output. This test checks which path ran,
	// not the production hook deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = untrustedDir
	cmd.Env = append(os.Environ(), "PATH="+untrustedDir+";"+managedDir+";"+os.Getenv("PATH"))
	cmd.Stdin = strings.NewReader(`{"hookEventName":"PreToolUse"}`)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Antigravity direct-exec probe failed: %v\ncommand: %s\noutput: %s", err, command, out)
	}
	if _, err := os.Stat(fakeMarker); !os.IsNotExist(err) {
		t.Fatalf("untrusted current-directory launcher was executed; marker err=%v", err)
	}
	data, err := os.ReadFile(managedMarker)
	if err != nil {
		t.Fatalf("managed launcher marker missing: %v\ncommand: %s\noutput: %s", err, command, out)
	}
	text := string(data)
	if !strings.Contains(text, "managed") ||
		!strings.Contains(text, "hook") ||
		!strings.Contains(text, "--connector") ||
		!strings.Contains(text, "antigravity") ||
		!strings.Contains(text, `"hookEventName":"PreToolUse"`) {
		t.Fatalf("managed launcher received wrong invocation: %q", text)
	}
}

func buildAntigravityProbeLauncher(t *testing.T, dir, label, marker string, exitCode int, validate bool) string {
	t.Helper()
	source := filepath.Join(dir, label+"-hook-probe.go")
	body := fmt.Sprintf(`package main

import (
	"io"
	"os"
	"strings"
)

func main() {
	stdin, _ := io.ReadAll(os.Stdin)
	_ = os.WriteFile(%q, []byte(%q+"\n"+strings.Join(os.Args, "\n")+"\n"+string(stdin)), 0o600)
	if %t && (len(os.Args) != 4 || os.Args[1] != "hook" || os.Args[2] != "--connector" || os.Args[3] != "antigravity") {
		os.Exit(7)
	}
	os.Exit(%d)
}
`, marker, label, validate, exitCode)
	if err := os.WriteFile(source, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s probe source: %v", label, err)
	}
	exe := filepath.Join(dir, windowsHookBinaryName)
	build := exec.Command("go", "build", "-o", exe, source)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %s probe launcher: %v\n%s", label, err, output)
	}
	return exe
}

// TestShellWordPassesNativeCommandThrough ensures the bash-style quoter does not
// corrupt the native Windows command (which is already a complete command line)
// while still quoting Unix script paths for the agent's shell.
func TestShellWordPassesNativeCommandThrough(t *testing.T) {
	setHookBinaryOverride(t, `C:\Program Files\DefenseClaw\defenseclaw-hook.exe`)
	native := `"C:\Program Files\DefenseClaw\defenseclaw-hook.exe" hook --connector cursor`
	if got := shellWord(native); got != native {
		t.Errorf("shellWord(native) = %q, want unchanged", got)
	}
	if got := shellWord("/home/u/hooks/cursor-hook.sh"); got != "'/home/u/hooks/cursor-hook.sh'" {
		t.Errorf("shellWord(path) = %q, want single-quoted", got)
	}
}

// TestBuildCodexHooksTableUsesSupportedTrustFlow verifies the event-table
// builder supplies Codex's absolute native Windows override. Position-aware
// trust state is added only after this table is merged with existing hooks.
func TestBuildCodexHooksTableUsesSupportedTrustFlow(t *testing.T) {
	const cmd = windowsSafePATHCommandPrefix + windowsHookBinaryName + " " + nativeHookFlag + "codex"
	const configPath = "/home/u/.codex/config.toml"
	setHookBinaryOverride(t, `C:\Program Files\DefenseClaw\defenseclaw-hook.exe`)

	opts := SetupOpts{}
	table, err := buildCodexHooksTable(opts, configPath, cmd)
	if err != nil {
		t.Fatalf("build Codex hooks: %v", err)
	}
	groups, err := codexHookGroupsForSetup(opts)
	if err != nil {
		t.Fatalf("resolve Codex hook groups: %v", err)
	}
	contract, err := codexHookContractForSetup(opts)
	if err != nil {
		t.Fatalf("resolve Codex hook contract: %v", err)
	}
	for _, group := range groups {
		raw, ok := table[group.eventType].([]interface{})
		if !ok || len(raw) == 0 {
			t.Fatalf("missing event %s", group.eventType)
		}
		mg := raw[0].(map[string]interface{})
		hooks := mg["hooks"].([]interface{})
		h0 := hooks[0].(map[string]interface{})
		wantCommand := codexHookCommandForPlatform(
			runtime.GOOS,
			group.eventType,
			contract.ContractID,
			cmd,
		)
		if got := h0["command"].(string); got != wantCommand {
			t.Errorf("event %s command = %q, want %q", group.eventType, got, wantCommand)
		}
		if runtime.GOOS == "windows" {
			generic := h0["command"].(string)
			windowsCommand := h0["command_windows"].(string)
			wantEventCommand := windowsCodexHookCommandForEvent(group.eventType, contract.ContractID)
			if windowsCommand != wantEventCommand {
				got := windowsCommand
				t.Errorf("event %s command_windows = %q, want %q", group.eventType, got, wantEventCommand)
			}
			if generic != windowsCommand {
				t.Errorf(
					"event %s generic command and command_windows differ; Codex 0.129.x and newer would derive different trust hashes: %q != %q",
					group.eventType,
					generic,
					windowsCommand,
				)
			}
			// GAP-1908: the launcher starts through the system cmd.exe and
			// the command binds the event and contract.
			if !strings.HasPrefix(windowsCommand, windowsSystemCmdExe()+` /d /v:off /c "`) ||
				!strings.HasSuffix(windowsCommand, " hook --connector codex --event "+group.eventType+" --hook-contract "+contract.ContractID) {
				t.Errorf(
					"event %s command did not bind event and contract %s through cmd.exe: %s",
					group.eventType,
					contract.ContractID,
					windowsCommand,
				)
			}
		}
	}

	if _, ok := table["state"]; ok {
		t.Fatal("buildCodexHooksTable added state before final merge positions were known")
	}
}

func TestCodexEventBoundUnixCommandsCoverFiniteContracts(t *testing.T) {
	const hookPath = "/home/u/.defenseclaw/hooks/codex-hook.sh"
	const hooksDir = "/home/u/.defenseclaw/hooks"
	for _, goos := range []string{"linux", "darwin"} {
		for _, contract := range builtinHookContracts["codex"] {
			for _, event := range contract.Events {
				command := codexHookCommandForPlatform(
					goos,
					event,
					contract.ContractID,
					hookPath,
				)
				want := hookPath +
					" --event " + event +
					" --hook-contract " + contract.ContractID
				if command != want {
					t.Fatalf(
						"%s %s/%s command=%q want=%q",
						goos,
						contract.ContractID,
						event,
						command,
						want,
					)
				}
				if !isOwnedCodexHookHandler(
					map[string]interface{}{"command": command},
					hooksDir,
				) {
					t.Fatalf(
						"%s %s/%s event-bound command is not owned",
						goos,
						contract.ContractID,
						event,
					)
				}
			}
		}
	}
}

func TestCodexEventBoundWindowsCommandsHaveFiniteOwnership(t *testing.T) {
	const hookBinary = `C:\Program Files\DefenseClaw\defenseclaw-hook.exe`
	setHookBinaryOverride(t, hookBinary)

	for _, contract := range builtinHookContracts["codex"] {
		for _, event := range contract.Events {
			command := windowsNativePowerShellHookCommandForCodexEvent(event, contract.ContractID, hookBinary)
			if !isNativeHookCommand(command) {
				t.Errorf("contract %s event %s command is not owned", contract.ContractID, event)
			}
		}
	}

	future := windowsNativePowerShellHookCommandForCodexEvent("FutureEvent", "codex-hooks-v4", hookBinary)
	if isNativeHookCommand(future) {
		t.Fatal("arbitrary future event command was treated as owned")
	}
	invalidContract := windowsNativePowerShellHookCommandForCodexEvent("SessionEnd", "codex-hooks-v999", hookBinary)
	if isNativeHookCommand(invalidContract) {
		t.Fatal("arbitrary contract command was treated as owned")
	}
	impossiblePair := windowsNativePowerShellHookCommandForCodexEvent("SessionEnd", "codex-hooks-v3", hookBinary)
	if isNativeHookCommand(impossiblePair) {
		t.Fatal("event/contract pair outside the registered matrix was treated as owned")
	}
	foreign := windowsNativePowerShellHookCommandForCodexEvent(
		"SessionEnd",
		"codex-hooks-v4",
		`C:\foreign\defenseclaw-hook.exe`,
	)
	if isNativeHookCommand(foreign) {
		t.Fatal("foreign event-bound hook binary was treated as owned")
	}
}

func TestBuildCodexHooksTableRespectsSessionEndVersionBoundary(t *testing.T) {
	tests := []struct {
		name           string
		version        string
		contractID     string
		wantEventCount int
		wantSessionEnd bool
		wantMatcher    string
	}{
		{
			name:           "0.128 retains certified legacy matcher",
			version:        "codex-cli 0.128.0",
			contractID:     "codex-hooks-v1",
			wantEventCount: 6,
			wantMatcher:    "startup|resume|clear",
		},
		{
			name:           "0.132 retains certified legacy matcher",
			version:        "codex-cli 0.132.0",
			contractID:     "codex-hooks-v2",
			wantEventCount: 8,
			wantMatcher:    "startup|resume|clear",
		},
		{
			name:           "0.144 keeps versioned ten-event matrix",
			version:        "codex-cli 0.144.0",
			contractID:     "codex-hooks-v3",
			wantEventCount: 10,
			wantMatcher:    "startup|resume|clear|compact",
		},
		{
			name:           "0.145 adds SessionEnd",
			version:        "codex-cli 0.145.0",
			contractID:     "codex-hooks-v4",
			wantEventCount: 11,
			wantSessionEnd: true,
			wantMatcher:    "startup|resume|clear|compact",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			opts := SetupOpts{
				AgentVersion:   test.version,
				HookContractID: test.contractID,
			}
			table, err := buildCodexHooksTable(
				opts,
				filepath.Join(t.TempDir(), "managed_config.toml"),
				filepath.Join(t.TempDir(), "codex-hook.sh"),
			)
			if err != nil {
				t.Fatalf("build Codex hook table: %v", err)
			}
			if len(table) != test.wantEventCount {
				t.Fatalf("event count = %d, want %d: %#v", len(table), test.wantEventCount, table)
			}
			sessionStartGroups := table["SessionStart"].([]interface{})
			sessionStartGroup := sessionStartGroups[0].(map[string]interface{})
			if got := sessionStartGroup["matcher"]; got != test.wantMatcher {
				t.Fatalf("SessionStart matcher = %#v, want %q", got, test.wantMatcher)
			}
			rawSessionEnd, hasSessionEnd := table["SessionEnd"]
			if hasSessionEnd != test.wantSessionEnd {
				t.Fatalf("SessionEnd present = %v, want %v", hasSessionEnd, test.wantSessionEnd)
			}
			if !hasSessionEnd {
				return
			}
			groups := rawSessionEnd.([]interface{})
			group := groups[0].(map[string]interface{})
			if _, hasMatcher := group["matcher"]; hasMatcher {
				t.Fatalf("SessionEnd unexpectedly has matcher: %#v", group)
			}
			handlers := group["hooks"].([]interface{})
			handler := handlers[0].(map[string]interface{})
			if got := handler["timeout"]; got != 3 {
				t.Fatalf("SessionEnd timeout = %#v, want 3", got)
			}
			if _, async := handler["async"]; async {
				t.Fatalf("SessionEnd handler is asynchronous: %#v", handler)
			}
		})
	}
}

func TestMergeOwnedCodexHooksReconcilesSessionEndAcrossBoundary(t *testing.T) {
	root := t.TempDir()
	hooksDir := filepath.Join(root, "hooks")
	hookPath := filepath.Join(hooksDir, "codex-hook.sh")
	configPath := filepath.Join(root, "managed_config.toml")
	setHookBinaryOverride(t, filepath.Join(root, windowsHookBinaryName))

	hooks := map[string]interface{}{}
	v4 := SetupOpts{AgentVersion: "codex-cli 0.145.0", HookContractID: "codex-hooks-v4"}
	if err := mergeOwnedCodexHooks(hooks, configPath, hookPath, hooksDir, v4, false); err != nil {
		t.Fatalf("merge v4 hooks: %v", err)
	}
	if _, ok := hooks["SessionEnd"]; !ok {
		t.Fatal("v4 merge did not add SessionEnd")
	}

	v3 := SetupOpts{AgentVersion: "codex-cli 0.144.0", HookContractID: "codex-hooks-v3"}
	if err := mergeOwnedCodexHooks(hooks, configPath, hookPath, hooksDir, v3, false); err != nil {
		t.Fatalf("reconcile v3 hooks: %v", err)
	}
	if _, ok := hooks["SessionEnd"]; ok {
		t.Fatal("v3 reconciliation retained the v4 SessionEnd handler")
	}
	if err := verifyManagedCodexHookMatrix(hooks, configPath, hooksDir, v3); err != nil {
		t.Fatalf("verify reconciled v3 hooks: %v", err)
	}
}

// TestIsOwnedHookRecognizesNativeCommand covers the Claude Code / hook teardown
// recognizer for the native Windows command, which is not a file path under the
// hooks dir and carries no on-disk marker.
func TestIsOwnedHookRecognizesNativeCommand(t *testing.T) {
	const hooksDir = "/home/u/.defenseclaw/hooks"
	setHookBinaryOverride(t, `C:\Program Files\DefenseClaw\defenseclaw-hook.exe`)

	owned := map[string]interface{}{
		"hooks": []interface{}{
			map[string]interface{}{
				"type":    "command",
				"command": `& 'C:\Program Files\DefenseClaw\defenseclaw-hook.exe' hook --connector claudecode`,
			},
		},
	}
	if !isOwnedHook(owned, hooksDir) {
		t.Error("native hook command not recognized as DefenseClaw-owned")
	}

	foreign := map[string]interface{}{
		"hooks": []interface{}{
			map[string]interface{}{"type": "command", "command": "/usr/bin/some-other-tool --flag"},
		},
	}
	if isOwnedHook(foreign, hooksDir) {
		t.Error("foreign command wrongly recognized as DefenseClaw-owned")
	}

	spoofed := map[string]interface{}{
		"hooks": []interface{}{
			map[string]interface{}{
				"type":    "command",
				"command": `"C:\Tools\other.exe" hook --connector claudecode`,
			},
		},
	}
	if isOwnedHook(spoofed, hooksDir) {
		t.Error("foreign executable with native-hook arguments wrongly recognized as owned")
	}

	foreignSameBasename := map[string]interface{}{
		"hooks": []interface{}{
			map[string]interface{}{
				"type":    "command",
				"command": `"C:\Tools\defenseclaw-hook.exe" hook --connector claudecode`,
			},
		},
	}
	if isOwnedHook(foreignSameBasename, hooksDir) {
		t.Error("different absolute gateway path was incorrectly recognized as owned")
	}
}

func TestWindowsDriveAbsoluteHookPath(t *testing.T) {
	if !isWindowsDriveAbsolutePath(`C:\Program Files\DefenseClaw\defenseclaw-hook.exe`) {
		t.Fatal("drive-rooted Windows hook path was not recognized as absolute")
	}
	setHookBinaryOverride(t, `C:defenseclaw-hook.exe`)
	if isDefenseClawManagedHookExecutable(defenseclawHookBinaryOverride) {
		t.Fatal("drive-relative Windows hook path was recognized as managed")
	}
}

func TestRemoveOwnedHooksPreservesForeignHandlersInSharedMatcherGroup(t *testing.T) {
	const hooksDir = "/home/u/.defenseclaw/hooks"
	const foreignCommand = "/usr/bin/user-shared-hook"
	mixed := map[string]interface{}{
		"matcher":       "*",
		"user_metadata": "preserve-me",
		"hooks": []interface{}{
			map[string]interface{}{"type": "command", "command": hooksDir + "/codex-hook.sh"},
			map[string]interface{}{"type": "command", "command": foreignCommand, "user_option": true},
		},
	}
	empty := map[string]interface{}{"matcher": "Empty", "hooks": []interface{}{}}
	result := removeOwnedHooks([]interface{}{
		mixed,
		"preserve-malformed-entry",
		empty,
		map[string]interface{}{"hooks": []interface{}{
			map[string]interface{}{"type": "command", "command": hooksDir + "/inspect-hook.sh"},
		}},
	}, hooksDir)

	if len(result) != 3 {
		t.Fatalf("matcher-group count=%d, want 3: %#v", len(result), result)
	}
	group := result[0].(map[string]interface{})
	if group["matcher"] != "*" || group["user_metadata"] != "preserve-me" {
		t.Fatalf("shared matcher-group metadata was not preserved: %#v", group)
	}
	handlers := group["hooks"].([]interface{})
	if len(handlers) != 1 {
		t.Fatalf("handler count=%d, want 1: %#v", len(handlers), handlers)
	}
	handler := handlers[0].(map[string]interface{})
	if handler["command"] != foreignCommand || handler["user_option"] != true {
		t.Fatalf("foreign handler was not preserved intact: %#v", handler)
	}
	if result[1] != "preserve-malformed-entry" {
		t.Fatalf("malformed outer entry was not preserved: %#v", result[1])
	}
	preservedEmpty := result[2].(map[string]interface{})
	if preservedEmpty["matcher"] != "Empty" || len(preservedEmpty["hooks"].([]interface{})) != 0 {
		t.Fatalf("originally empty matcher group was not preserved: %#v", result[2])
	}
}

func TestCodexNativeNotifyOwnership(t *testing.T) {
	setHookBinaryOverride(t, `C:\Program Files\DefenseClaw\defenseclaw-hook.exe`)
	opts := SetupOpts{DataDir: `C:\Users\me\.defenseclaw`}
	owned := []interface{}{`C:\Program Files\DefenseClaw\defenseclaw-hook.exe`, "notify"}
	if !codexNotifyLooksManaged(owned, opts) {
		t.Fatal("native Codex notifier was not recognized as managed")
	}
	legacy := []interface{}{filepath.Join(userHomeDir(), ".local", "bin", windowsGatewayBinaryName), "notify"}
	if !codexNotifyLooksManaged(legacy, opts) {
		t.Fatal("legacy installed gateway notifier was not recognized for migration")
	}
	foreign := []interface{}{`C:\Tools\desktop-notifier.exe`, "notify"}
	if codexNotifyLooksManaged(foreign, opts) {
		t.Fatal("foreign notifier was incorrectly recognized as managed")
	}
	foreignSameBasename := []interface{}{`C:\Tools\defenseclaw-hook.exe`, "notify"}
	if codexNotifyLooksManaged(foreignSameBasename, opts) {
		t.Fatal("different absolute hook notifier was incorrectly recognized as managed")
	}
}

// TestWindowsNativeConfigMatrix exercises the generated on-disk configs for
// every WIN-016 native target plus the Hermes preview. OpenCode is intentionally
// absent: its bridge remains a JavaScript plugin and has separate tests.
func TestWindowsNativeConfigMatrix(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-native config matrix")
	}
	setHookBinaryOverride(t, `C:\Program Files\DefenseClaw\defenseclaw-hook.exe`)

	tests := []struct {
		name     string
		conn     Connector
		override *string
		ext      string
	}{
		{"codex", NewCodexConnector(), &CodexConfigPathOverride, ".toml"},
		{"claudecode", NewClaudeCodeConnector(), &ClaudeCodeSettingsPathOverride, ".json"},
		{"cursor", NewCursorConnector(), &CursorHooksPathOverride, ".json"},
		{"copilot", NewCopilotConnector(), &CopilotHooksPathOverride, ".json"},
		{"antigravity", NewAntigravityConnector(), &AntigravityHooksPathOverride, ".json"},
		{"hermes-preview", NewHermesConnector(), &HermesConfigPathOverride, ".yaml"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixtureRoot := t.TempDir()
			if tt.conn.Name() == "hermes" {
				fixtureRoot = testenv.PrivateTempDir(t)
			}
			root := filepath.Join(fixtureRoot, "Defense Claw Matrix")
			configPath := filepath.Join(root, tt.name+tt.ext)
			previous := *tt.override
			*tt.override = configPath
			t.Cleanup(func() { *tt.override = previous })

			dataDir := filepath.Join(root, "Data Dir")
			opts := SetupOpts{
				DataDir:       dataDir,
				APIAddr:       "127.0.0.1:18970",
				APIToken:      "matrix-token",
				HookFailMode:  "closed",
				GuardrailMode: "action",
				WorkspaceDir:  filepath.Join(root, "Workspace"),
			}
			if tt.conn.Name() == "hermes" {
				opts = prepareHermesSetupAdmissionFixture(t, opts)
			}
			if err := tt.conn.Setup(context.Background(), opts); err != nil {
				t.Fatalf("Setup: %v", err)
			}
			data, err := os.ReadFile(configPath)
			if err != nil {
				t.Fatalf("read generated config: %v", err)
			}
			text := string(data)
			connectorName := tt.conn.Name()
			switch connectorName {
			case "cursor":
				wantCommand := hookInvocationCommand(
					"cursor",
					filepath.Join(dataDir, "hooks", "cursor-hook.sh"),
				)
				encodedCommand, err := json.Marshal(wantCommand)
				if err != nil {
					t.Fatalf("encode Cursor Windows adapter command: %v", err)
				}
				if !strings.Contains(text, string(encodedCommand)) {
					t.Errorf("config missing Cursor Windows adapter command %q:\n%s", wantCommand, text)
				}
				adapter, err := os.ReadFile(filepath.Join(dataDir, "hooks", "cursor-hook.ps1"))
				if err != nil {
					t.Fatalf("read Cursor Windows adapter: %v", err)
				}
				adapterText := string(adapter)
				if !strings.Contains(adapterText, windowsHookBinaryName) ||
					!strings.Contains(adapterText, "RedirectStandardInput = $true") {
					t.Errorf("Cursor adapter does not stream payloads to the native launcher:\n%s", adapter)
				}
				for _, marker := range []string{
					"$timeoutMs = 10000",
					"$deadline = [System.Diagnostics.Stopwatch]::StartNew()",
					"WriteAsync($payloadBytes, 0, $payloadBytes.Length)",
					"WaitForExit($remainingMs)",
					"$process.Kill()",
					`{"continue":false,"permission":"deny"`,
				} {
					if !strings.Contains(adapterText, marker) {
						t.Errorf("Cursor adapter missing hardening marker %q:\n%s", marker, adapter)
					}
				}
			case "antigravity":
				wantCommand := antigravityHookInvocationCommandForEvent(
					"windows",
					"PreToolUse",
					filepath.Join(dataDir, "hooks", "antigravity-hook.sh"),
				)
				encodedCommand, err := json.Marshal(wantCommand)
				if err != nil {
					t.Fatalf("encode Antigravity Windows command: %v", err)
				}
				if !strings.Contains(text, string(encodedCommand)) {
					t.Errorf("config missing safe Antigravity command %q:\n%s", wantCommand, text)
				}
				if strings.Contains(text, legacyAntigravityWindowsHookCommand()) {
					t.Errorf("config still contains legacy bare Antigravity launcher:\n%s", text)
				}
				if strings.Contains(wantCommand, "-EncodedCommand") {
					decoded := decodePowerShellEncodedCommandForTest(t, wantCommand)
					if !strings.Contains(decoded, powershellQuoteLiteral(defenseclawHookBinary())) ||
						!windowsBridgeBindsArgumentForTest(decoded, "--event", "PreToolUse") {
						t.Errorf("Antigravity encoded command missing managed launcher path:\n%s", decoded)
					}
				} else {
					guard := windowsSiblingLauncherGuard(defenseclawHookBinary())
					if guard == "" || !strings.HasPrefix(wantCommand, guard+" ") ||
						!strings.HasSuffix(wantCommand, " hook --connector antigravity --event PreToolUse") {
						t.Errorf("Antigravity direct PreToolUse command missing sibling guard or event binding: %q", wantCommand)
					}
				}
			case "claudecode":
				var cfg map[string]interface{}
				if err := json.Unmarshal(data, &cfg); err != nil {
					t.Fatalf("parse Claude Code config: %v", err)
				}
				// Per-user Setup registers the launcher through the cmd.exe
				// guard (GAP-1091); read each handler as the exec form it runs.
				var execView func(raw interface{}) interface{}
				execView = func(raw interface{}) interface{} {
					switch value := claudeCodeExecView(raw).(type) {
					case []interface{}:
						out := make([]interface{}, len(value))
						for i, item := range value {
							out[i] = execView(item)
						}
						return out
					case map[string]interface{}:
						out := make(map[string]interface{}, len(value))
						for key, item := range value {
							out[key] = execView(item)
						}
						return out
					default:
						return value
					}
				}
				if !structuredHookCommandReferences(execView(cfg), []string{nativeHookFlag + connectorName}) {
					t.Errorf("config missing native exec-form connector command for %s:\n%s", connectorName, text)
				}
			case "codex":
				var cfg map[string]interface{}
				if err := toml.Unmarshal(data, &cfg); err != nil {
					t.Fatalf("parse Codex config: %v", err)
				}
				hooks := cfg["hooks"].(map[string]interface{})
				groups := hooks["PreToolUse"].([]interface{})
				handlers := groups[0].(map[string]interface{})["hooks"].([]interface{})
				command := handlers[0].(map[string]interface{})["command_windows"].(string)
				wantCommand := windowsCodexHookCommandForBinaryEvent(
					"PreToolUse",
					"codex-hooks-v4",
					defenseclawHookBinary(),
				)
				if command != wantCommand {
					t.Errorf("Codex PreToolUse command_windows = %q, want %q", command, wantCommand)
				}
				if !strings.HasSuffix(command, " hook --connector codex --event PreToolUse --hook-contract codex-hooks-v4") {
					t.Errorf("config missing event-bound native command_windows for %s:\n%s", connectorName, text)
				}
			case "copilot":
				adapter, err := os.ReadFile(filepath.Join(dataDir, "hooks", "copilot-hook.ps1"))
				if err != nil {
					t.Fatalf("read Copilot Windows adapter: %v", err)
				}
				adapterText := string(adapter)
				for _, marker := range []string{
					windowsHookBinaryName,
					"[Console]::In.ReadToEnd()",
					"$payload[0] -eq [char]0xFEFF",
					"RedirectStandardInput = $true",
					"RedirectStandardOutput = $true",
					"RedirectStandardError = $true",
					"[Console]::InputEncoding = $utf8NoBom",
					"[Console]::OutputEncoding = $utf8NoBom",
					fmt.Sprintf("$timeoutMS = %d", copilotWindowsHookAdapterTimeoutMS),
					"$process.StandardInput.AutoFlush = $true",
					"$deadline.Restart()",
					"$process.StandardInput.Write($payload)",
					"hook --connector copilot --event ",
					"[System.Environment]::Exit(0)",
				} {
					if !strings.Contains(adapterText, marker) {
						t.Errorf("Copilot adapter missing byte-stream marker %q:\n%s", marker, adapterText)
					}

					// Marker presence alone accepted a broken adapter: setting the console
					// input encoding after ReadToEnd() cannot affect bytes already decoded,
					// so Copilot UTF-8 JSON would be mangled while every marker above
					// still matched. Assert the documented order.
					encodingAt := strings.Index(adapterText, "[Console]::InputEncoding = $utf8NoBom")
					readAt := strings.Index(adapterText, "[Console]::In.ReadToEnd()")
					if encodingAt < 0 || readAt < 0 || encodingAt > readAt {
						t.Fatalf("Copilot adapter must set the console input encoding before reading stdin (encoding=%d read=%d)", encodingAt, readAt)
					}
				}
			default:
				if !strings.Contains(text, windowsHookBinaryName) {
					t.Errorf("config does not invoke %s:\n%s", windowsHookBinaryName, text)
				}
				if !strings.Contains(text, nativeHookFlag+connectorName) {
					t.Errorf("config missing native connector command for %s:\n%s", connectorName, text)
				}
			}
			lower := strings.ToLower(text)
			forbiddenDependencies := []string{".sh", `"bash"`, "curl", "jq"}
			for _, forbidden := range forbiddenDependencies {
				if strings.Contains(lower, forbidden) {
					t.Errorf("config contains forbidden Windows hook dependency %q:\n%s", forbidden, text)
				}
			}
			if connectorName == "copilot" {
				cfg, err := readJSONObject(configPath)
				if err != nil {
					t.Fatalf("parse Copilot config: %v", err)
				}
				hooks, _ := cfg["hooks"].(map[string]interface{})
				for event, raw := range hooks {
					entries, _ := raw.([]interface{})
					if len(entries) == 0 {
						t.Fatalf("Copilot %s hook has no entries", event)
					}
					entry, _ := entries[0].(map[string]interface{})
					want := copilotHookInvocationCommandForEvent(
						"windows",
						event,
						filepath.Join(dataDir, "hooks", "copilot-hook.sh"),
					)
					if got, _ := entry["powershell"].(string); got != want {
						t.Errorf("Copilot %s powershell command = %q, want %q", event, got, want)
					}
					if strings.Contains(entry["powershell"].(string), "& &") {
						t.Errorf("Copilot %s retained duplicated PowerShell call operator", event)
					}
					if _, present := entry["bash"]; present {
						t.Errorf("Copilot %s retained a bash command on Windows", event)
					}
				}
			}

			tokenPath, err := HookTokenFilePath(filepath.Join(dataDir, "hooks"), connectorName)
			if err != nil {
				t.Fatalf("resolve scoped hook token sidecar: %v", err)
			}
			token, err := os.ReadFile(tokenPath)
			if err != nil {
				t.Fatalf("read hook token sidecar: %v", err)
			}
			if !strings.Contains(string(token), "matrix-token") {
				t.Error("hook token sidecar does not contain the configured token")
			}
			hookCfg, err := os.ReadFile(filepath.Join(dataDir, "hooks", hookConfigSidecarName))
			if err != nil {
				t.Fatalf("read native hook config sidecar: %v", err)
			}
			var runtimeState hookConfigSidecar
			if err := json.Unmarshal(hookCfg, &runtimeState); err != nil {
				t.Fatalf("parse native hook config sidecar: %v\n%s", err, hookCfg)
			}
			if runtimeState.GatewayAddr != "127.0.0.1:18970" {
				t.Errorf("hook config sidecar API address = %q, want 127.0.0.1:18970", runtimeState.GatewayAddr)
			}
			// Every per-user hook records closed, including connectors that
			// use their native deny response for a failure DefenseClaw sees.
			outage := OutageHookFailMode(opts, tt.conn)
			wantFailMode := renderedHookFailMode(opts, tt.conn)
			if wantFailMode != "closed" {
				t.Errorf("per-user %s resolves fail mode %q, want closed", tt.conn.Name(), wantFailMode)
			}
			if got := runtimeState.FailModes[connectorName]; got != wantFailMode {
				t.Errorf("hook config sidecar fail mode for %s = %q, want %q", connectorName, got, wantFailMode)
			}
			wantSource := ""
			if wantFailMode == outage {
				wantSource = HookFailModeSourceConfig
			}
			if got := runtimeState.FailModeSources[connectorName]; got != wantSource {
				t.Errorf("hook config sidecar fail mode source for %s = %q, want %q", connectorName, got, wantSource)
			}

			if err := tt.conn.Teardown(context.Background(), opts); err != nil {
				t.Fatalf("Teardown: %v", err)
			}
			if err := tt.conn.VerifyClean(opts); err != nil {
				t.Fatalf("VerifyClean after teardown: %v", err)
			}
			if _, err := os.Stat(configPath); !os.IsNotExist(err) {
				t.Errorf("generated config survived teardown: %v", err)
			}
			// A per-user teardown revokes the connector's hook credential once
			// VerifyClean proves the agent no longer registers it
			// (revokePerUserHookAPIToken, 58ed56d79d); the shared hook config
			// sidecar stays until the enclosing lifecycle removes it.
			if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
				t.Errorf("hook credential %s survived a per-user teardown: %v", filepath.Base(tokenPath), err)
			}
			if _, err := os.Stat(filepath.Join(dataDir, "hooks", hookConfigSidecarName)); err != nil {
				t.Errorf("shared sidecar %s removed by connector teardown: %v", hookConfigSidecarName, err)
			}
		})
	}
}

// legacyAwaitedForTest is command as releases up to 1.0.6 rendered it.
func legacyAwaitedForTest(t *testing.T, command string) string {
	t.Helper()
	legacy, ok := legacyWindowsAwaitedHookCommand(command)
	if !ok || legacy == command {
		t.Fatalf("no 1.0.x form of %q", command)
	}
	return legacy
}

// Releases up to 1.0.6 ended the Constrained Language fallback with
// `exit $LASTEXITCODE`, which is 0 (allow) when the launcher never started.
// The current render exits 1 there, and the 1.0.x render of every awaited
// bridge stays owned so setup rewrites it and teardown removes it.
func TestWindowsAwaitedHookLegacyFallbackRenderStaysOwned(t *testing.T) {
	hookBinary := `C:\Users\Example User\.local\bin\defenseclaw-hook.exe`
	contract := builtinHookContracts["codex"][0]
	bridges := map[string]string{
		"codex bridge":       windowsNativePowerShellHookCommandForCodexEvent(contract.Events[0], contract.ContractID, hookBinary),
		"antigravity bridge": windowsNativePowerShellHookCommandForEvent("antigravity", "PreToolUse", hookBinary),
		"unbound bridge":     windowsNativePowerShellHookCommandForBinary("codex", hookBinary),
		"kiro wrapper":       windowsKiroHookCommandForBinary(hookBinary, KiroHookSurfaceV3, true),
	}
	for name, current := range bridges {
		t.Run(name, func(t *testing.T) {
			decoded := decodePowerShellEncodedCommandForTest(t, current)
			if !strings.Contains(decoded, "if ($null -eq $LASTEXITCODE) { exit 1 }; exit $LASTEXITCODE }") {
				t.Fatalf("current render lacks the fail-closed fallback: %s", decoded)
			}
			legacy := legacyAwaitedForTest(t, current)
			legacyScript := decodePowerShellEncodedCommandForTest(t, legacy)
			if strings.Contains(legacyScript, "$null -eq $LASTEXITCODE") ||
				!strings.Contains(legacyScript, " | Microsoft.PowerShell.Core\\Out-Host; exit $LASTEXITCODE }") {
				t.Fatalf("1.0.x render = %s", legacyScript)
			}
			if back, ok := currentWindowsAwaitedHookCommand(legacy); !ok || back != current {
				t.Fatalf("current form of the 1.0.x render = %q, %v; want %q", back, ok, current)
			}
			if name == "codex bridge" || name == "unbound bridge" {
				if _, owned := nativeHookExactCommands([]string{hookBinary})[legacy]; !owned {
					t.Fatal("1.0.x render is not an owned native hook command")
				}
			}
		})
	}
	// A command whose fallback was edited is not rewritten into ownership.
	edited := strings.Replace(decodePowerShellEncodedCommandForTest(t, bridges["codex bridge"]),
		"if ($null -eq $LASTEXITCODE) { exit 1 }; ", "", 1) + "; Write-Host extra"
	encoded := windowsSystemPowerShellExe() + " -NoLogo -NoProfile -NonInteractive -EncodedCommand " + powershellEncodedCommand(edited)
	if current, ok := currentWindowsAwaitedHookCommand(encoded); ok && current == bridges["codex bridge"] {
		t.Fatal("an edited script was recognized as the current render")
	}
	// The Antigravity teardown list carries every render of every event: the
	// current one, the one before 1.0.9 (no launcher-start answer, rel-1-0-6
	// GAP-0676) and its 1.0.x render. Use hookBinary (which has a space) to
	// exercise the PowerShell answering bridge branch deterministically on all OSes.
	setHookBinaryOverride(t, hookBinary)
	owned := antigravityOwnedHookCommandsForOS("windows", "antigravity-hook.sh")
	for _, event := range antigravityLifecycleEvents {
		current := antigravityHookInvocationCommandForEvent("windows", event, "antigravity-hook.sh")
		before := windowsNativePowerShellHookCommandForEvent("antigravity", event, hookBinary)
		if (event == "PreToolUse") == (current == before) {
			t.Fatalf("%s: the current render answers a launcher that cannot start = %v, want %v", event, current != before, event == "PreToolUse")
		}
		if !slices.Contains(owned, current) || !slices.Contains(owned, before) || !slices.Contains(owned, legacyAwaitedForTest(t, before)) {
			t.Fatalf("antigravity owned commands lack a render of %s", event)
		}
	}
}
