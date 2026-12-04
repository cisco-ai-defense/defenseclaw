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

//go:build windows

package enterprisehooks

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// gap2328SetupRelaxedDirectorySDDL is the DACL the guardian's relax step puts
// on a hardened per-user folder for a connector setup.
const gap2328SetupRelaxedDirectorySDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)"

// GAP-2328: a Setup /ensure that removed Kiro for a connected account rolled
// back with 1603. Its hot config undo polls enterprise hooks readiness (a
// verify) while the guardian runs Kiro setup again under a setup relax; the
// verify put the managed DACL back on the relaxed connector_backups\kiro and
// the setup's next backup record failed with Access is denied. A verify must
// leave a folder alone while another process holds a live setup relax for the
// account, and report it unverified; with no such relax, or with this
// process's own, it repairs the folder as before.
func TestGAP2328VerifyLeavesAnotherProcessSetupRelax(t *testing.T) {
	requireElevatedManagedWindows(t)
	stubWindowsAuthorizedRepairIdentityChecks(t)
	fixture := newWindowsGenericCodexFixture(t)
	target := fixture.targetSID

	runtimeRoot := filepath.Join(t.TempDir(), "per-user-runtime")
	originalResolver := windowsPerUserManagedRuntimeDirResolver
	windowsPerUserManagedRuntimeDirResolver = func(name string) (string, error) {
		return filepath.Join(runtimeRoot, name), nil
	}
	t.Cleanup(func() { windowsPerUserManagedRuntimeDirResolver = originalResolver })
	if err := ensureWindowsManagedPolicyDirectory(runtimeRoot); err != nil {
		t.Fatal(err)
	}
	for _, name := range WindowsStandalonePerUserConnectorNames() {
		if err := ensureWindowsManagedPolicyDirectory(filepath.Join(runtimeRoot, name)); err != nil {
			t.Fatal(err)
		}
	}
	markerPath, err := windowsSetupRelaxMarkerPath("kiro", target)
	if err != nil {
		t.Fatal(err)
	}
	writeMarker := func(t *testing.T, pid uint32, start int64) {
		t.Helper()
		data, err := json.Marshal(windowsSetupRelaxMarker{
			SchemaVersion: windowsSetupRelaxMarkerSchema, SID: target.String(),
			ProcessID: pid, ProcessStart: start, Since: time.Now().UnixNano(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := writeWindowsManagedFile(markerPath, append(data, '\n'), true); err != nil {
			t.Fatal(err)
		}
		if err := setWindowsManagedPolicyProtection(markerPath, false, true); err != nil {
			t.Fatal(err)
		}
	}

	// A guardian in another process, holding its relax while it runs.
	guardian := exec.Command("ping.exe", "-n", "120", "127.0.0.1")
	if err := guardian.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = guardian.Process.Kill()
		_ = guardian.Wait()
	})
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(guardian.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	guardianStart, ok := windowsProcessStart(handle)
	_ = windows.CloseHandle(handle)
	if !ok {
		t.Fatal("read the other process's start time")
	}
	selfStart, ok := windowsProcessStart(windows.CurrentProcess())
	if !ok {
		t.Fatal("read this process's start time")
	}

	dataDir := filepath.Join(fixture.home, ".defenseclaw")
	backups := filepath.Join(dataDir, "connector_backups")
	for _, dir := range []string{dataDir, backups} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		setWindowsTestPathExactOwner(t, dir, target)
		if err := setWindowsUserPathProtection(dir, target, true); err != nil {
			t.Fatal(err)
		}
	}
	kiro := filepath.Join(backups, "kiro")
	record := filepath.Join(kiro, "settings-cli.json")
	verifyRecord := func() error {
		return prepareWindowsGenericPath(fixture.home, record, target, false, false, false, "footprint file")
	}

	for _, tc := range []struct {
		name      string
		pid       uint32
		start     int64
		wantKept  bool
		noMarker  bool
		wantError string
	}{
		{name: "relax held by another process", pid: uint32(guardian.Process.Pid), start: guardianStart, wantKept: true, wantError: "held by a connector setup"},
		{name: "relax held by this process", pid: windows.GetCurrentProcessId(), start: selfStart},
		{name: "no live relax", noMarker: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.RemoveAll(kiro)
			createWindowsManagedRuntimeTestHooksWithDACL(t, kiro, target, gap2328SetupRelaxedDirectorySDDL)
			if err := os.WriteFile(record, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			setWindowsTestPathExactOwner(t, record, target)
			if err := setWindowsUserPathProtection(record, target, false); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(markerPath)
			if !tc.noMarker {
				writeMarker(t, tc.pid, tc.start)
			}
			t.Cleanup(func() { _ = os.Remove(markerPath) })
			before := windowsRelaxTestDACL(t, kiro)
			err := verifyRecord()
			after := windowsRelaxTestDACL(t, kiro)
			if tc.wantKept {
				if after != before {
					t.Fatalf("verify re-hardened a folder another process's setup holds relaxed: %s -> %s", before, after)
				}
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("verify error = %v, want it to name the running setup", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if after == before || !strings.Contains(after, windowsGuardianHardenedOwnerRightsACE) {
				t.Fatalf("verify did not put the managed DACL back: %s -> %s", before, after)
			}
		})
	}
}
