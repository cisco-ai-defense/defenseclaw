//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/unixidentity"
)

// An agent CLI that exists for the user but prints no usable version used to
// read as "not installed": no row, no hook, and nothing in status.
func TestDiscoverUnixAgentVersionReportsAnInstalledAgentWithoutAVersion(t *testing.T) {
	origPrefixes := machinePrefixes
	machinePrefixes = func() []string { return nil }
	t.Cleanup(func() { machinePrefixes = origPrefixes })
	home := t.TempDir()
	bin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	silent := []byte("#!/bin/sh\nexit 0\n")
	for _, name := range []string{"opencode", "agent"} {
		if err := os.WriteFile(filepath.Join(bin, name), silent, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	version, reason := DiscoverUnixAgentVersion(context.Background(), home, "opencode", true)
	if version != "" || !UnixAgentInstalledWithoutVersion(reason) ||
		!strings.HasSuffix(reason, filepath.Join(bin, "opencode")+" (version probe: version command failed after retries)") {
		t.Fatalf("opencode = %q (%s), want an installed-without-version reason naming the binary", version, reason)
	}
	// "agent" is Cursor's generic alias; alone it is no evidence of Cursor.
	if _, reason := DiscoverUnixAgentVersion(context.Background(), home, "cursor", true); UnixAgentInstalledWithoutVersion(reason) {
		t.Fatalf("a generic alias must not count as a Cursor install: %s", reason)
	}
	if _, reason := DiscoverUnixAgentVersion(context.Background(), t.TempDir(), "opencode", true); UnixAgentInstalledWithoutVersion(reason) {
		t.Fatalf("an empty home reported an install: %s", reason)
	}
}

func TestEnumerateUnixReportsInstalledAgentsItCannotEnroll(t *testing.T) {
	root := trustedTestDir(t)
	homes := filepath.Join(root, "home")
	if err := os.MkdirAll(homes, 0o755); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	alice := makeHome(t, homes, "alice")
	resolver := &fakeResolver{
		accounts: map[string]unixidentity.Account{
			"alice": {Name: "alice", UID: uid, GID: gid, Home: alice, Shell: "/bin/bash"},
		},
		listed: []string{"alice"},
	}
	opts := UnixEnumerateOptions{
		Resolver:  resolver,
		HomeRoots: []string{homes},
		UIDMin:    uid, UIDMax: uid + 1,
		Discover: func(context.Context, unixidentity.Account, []string) (map[string]string, map[string]string, error) {
			return map[string]string{"codex": "0.150.0"}, map[string]string{
				"opencode": UnixAgentUnversionedReasonPrefix + filepath.Join(alice, ".local", "bin", "opencode"),
				"amp":      "no amp installation found for this user",
			}, nil
		},
	}
	manifest, report, err := EnumerateUnix(context.Background(), enumeratorConfig("codex", "opencode", "amp"), connector.NewDefaultRegistry(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Targets) != 1 || manifest.Targets[0].Connector != "codex" {
		t.Fatalf("rows = %+v, want only the versioned codex row", manifest.Targets)
	}
	if len(report.Unprotected) != 1 {
		t.Fatalf("unprotected = %+v, want the installed opencode only", report.Unprotected)
	}
	got := report.Unprotected[0]
	if got.User != "alice" || got.Connector != "opencode" || got.Code != UnprotectedCodeHookContractUnverified ||
		got.UID == nil || *got.UID != uid || !strings.Contains(got.Reason, "runs without DefenseClaw hooks") {
		t.Fatalf("unprotected entry = %+v", got)
	}
	if !strings.Contains(got.Message(), "opencode for user alice is not protected: installed, but its version could not be read") {
		t.Fatalf("status message = %q", got.Message())
	}
}

func TestUnixUnprotectedAgentsRecordRoundTrip(t *testing.T) {
	root := trustedTestDir(t)
	current := uint32(os.Getuid())
	previous := unixManifestTestOwnerAllowed
	unixManifestTestOwnerAllowed = func(uid uint32) bool { return uid == current }
	t.Cleanup(func() { unixManifestTestOwnerAllowed = previous })
	if err := validateRootOwnedDirChain(root); err != nil {
		t.Skipf("test directory chain cannot hold the record: %v", err)
	}
	path := UnprotectedAgentsPath(filepath.Join(root, "targets.yaml"))
	if path != filepath.Join(root, UnprotectedAgentsFileName) {
		t.Fatalf("record path %s", path)
	}
	agents := []UnprotectedAgent{
		{User: "bob", Connector: "amp", Reason: "version 9.9.9 is not verified against a known hook contract"},
		{User: "alice", Connector: "opencode", Code: UnprotectedCodeAgentUnprotected, Reason: "installed, but its version could not be read: /x\n"},
	}
	if err := WriteUnixUnprotectedAgents(path, agents); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("record mode: %v %v", info, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseUnprotectedAgents(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].User != "alice" || got[1].Code != UnprotectedCodeHookContractUnverified || strings.ContainsAny(got[0].Reason, "\n") {
		t.Fatalf("round trip = %+v", got)
	}
	// An unchanged set keeps its inode but refreshes evidence that a scan ran.
	before, _ := os.Stat(path)
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if err := WriteUnixUnprotectedAgents(path, agents); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(path); !os.SameFile(before, after) || !after.ModTime().After(old) {
		t.Fatal("an identical record was rewritten or its scan time was not refreshed")
	}
}

func TestKiroCLIAndIDESurfaceGapsBothSurviveTheStatusRecord(t *testing.T) {
	data, err := MarshalUnprotectedAgents([]UnprotectedAgent{
		{User: "alice", Connector: "kiro", Version: "2.24.1", Code: "kiro_cli_below_hook_floor",
			Reason: "kiro-cli 2.24.1 is below 2.27.1 and sends no headless hooks"},
		{User: "alice", Connector: "kiro", Version: "1.0.181", Code: UnprotectedCodeKiroIDEBelowGlobalHooksFloor,
			Reason: "Kiro IDE 1.0.181 cannot read global hooks"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseUnprotectedAgents(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Code == got[1].Code {
		t.Fatalf("status lost a Kiro product's uncovered surface: %+v", got)
	}
}

func TestKiroFloorReasonsGetSurfaceSpecificCodes(t *testing.T) {
	for _, tc := range []struct{ reason, want string }{
		{"kiro-cli 2.24.1 is below 2.27.1; no headless hooks", UnprotectedCodeKiroCLIBelowHookFloor},
		{"Kiro IDE version 1.0.181 is below the certified minimum 1.0.182", UnprotectedCodeKiroIDEBelowGlobalHooksFloor},
	} {
		if got := UnprotectedCodeForReason(tc.reason); got != tc.want {
			t.Fatalf("%q classified as %q, want %q", tc.reason, got, tc.want)
		}
	}
}

// GAP-0782: the enumerator announces a scan of a new config before it runs
// it. The announcement carries the previous agents and is never a result.
func TestScanStartedRecordKeepsThePreviousAgentsAndIsMarked(t *testing.T) {
	previous := []UnprotectedAgent{{User: "alice", Connector: "codex", Code: UnprotectedCodeAgentUnprotected, Reason: "no hook contract"}}
	data, err := MarshalUnprotectedAgentsScanStarted(previous, 7, "abc")
	if err != nil {
		t.Fatal(err)
	}
	if !UnprotectedAgentsRecordScanInProgress(data) || UnprotectedAgentsRecordConfigGeneration(data) != 7 ||
		UnprotectedAgentsRecordConfigSHA256(data) != "abc" || UnprotectedAgentsRecordGeneration(data) != UnprotectedAgentsGeneration() {
		t.Fatalf("scan-started record %s lacks its marker or stamp", data)
	}
	agents, err := ParseUnprotectedAgents(data)
	if err != nil || len(agents) != 1 || agents[0].Connector != "codex" {
		t.Fatalf("agents=%+v err=%v, want the previous agents kept", agents, err)
	}
	done, err := MarshalUnprotectedAgentsForConfig(previous, 7, "abc")
	if err != nil {
		t.Fatal(err)
	}
	if UnprotectedAgentsRecordScanInProgress(done) {
		t.Fatalf("a completed scan record %s carries the scan-in-progress marker", done)
	}
}

// The announcement is written only when the record on disk does not already
// name this build and config, so the cycles of an unchanged config never turn
// a complete record pending, and keeps what the old record reported.
func TestScanStartedRecordIsDueOnlyWhenTheRecordNamesAnotherConfig(t *testing.T) {
	agents := []UnprotectedAgent{{User: "alice", Connector: "codex", Code: UnprotectedCodeAgentUnprotected, Reason: "no hook contract"}}
	completed, err := MarshalUnprotectedAgentsForConfig(agents, 7, "abc")
	if err != nil {
		t.Fatal(err)
	}
	announced, err := MarshalUnprotectedAgentsScanStarted(agents, 7, "abc")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		current []byte
		gen     uint64
		sha     string
		want    bool
	}{
		{"no record", nil, 7, "abc", true},
		{"record of the previous generation", completed, 8, "def", true},
		{"same number, other digest", completed, 7, "def", true},
		{"unreadable record", []byte("{"), 7, "abc", true},
		{"completed scan of this config", completed, 7, "abc", false},
		{"announcement of this config", announced, 7, "abc", false},
		{"config without a generation", completed, 0, "", false},
		{"config without a digest", completed, 8, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := unprotectedScanStartedRecord(tc.current, tc.gen, tc.sha)
			if err != nil {
				t.Fatal(err)
			}
			if (data != nil) != tc.want {
				t.Fatalf("announcement due=%v, want %v", data != nil, tc.want)
			}
			if data == nil {
				return
			}
			if !UnprotectedAgentsRecordScanInProgress(data) || UnprotectedAgentsRecordConfigGeneration(data) != tc.gen {
				t.Fatalf("announcement %s is not marked or not stamped with %d", data, tc.gen)
			}
			if tc.current != nil && string(tc.current) == string(completed) {
				kept, err := ParseUnprotectedAgents(data)
				if err != nil || len(kept) != 1 {
					t.Fatalf("kept agents %+v err=%v, want the previous agents", kept, err)
				}
			}
		})
	}
}
