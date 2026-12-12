// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	enterprisehooks "github.com/defenseclaw/defenseclaw/internal/enterprisehooks/ehmanifest"
	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
)

func TestHelperRejectsUnscopedFileAccessOptIn(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	err := runHelper(logger, "", "", "", -1, "", false, "", "", "", true)
	if err == nil || !strings.Contains(err.Error(), "--enable-file-drop-access") {
		t.Fatalf("helper accepted an unscoped file-access opt-in: %v", err)
	}
}

func TestSensorConfigDocumentKeepsBaseScopeWhenOptionalRuntimeIsMalformed(t *testing.T) {
	for _, test := range []struct {
		name, runtime string
		wantRoots     bool
	}{
		{"unrelated setting", "poll_interval_s: invalid", true},
		{"invalid plane selection", "planes: a,b", false},
		{"valid scope", "planes: [c]", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := "enterprise:\n  enrollment:\n    mode: manifest\nai_discovery:\n  runtime:\n" +
				"    enabled: true\n    enable_host_plane: true\n    enable_file_drop_detection: true\n" +
				"    file_drop_roots: [/tmp/private]\n    " + test.runtime + "\n"
			var doc sensorConfigDocument
			if err := yaml.Unmarshal([]byte(body), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Enterprise.Enrollment.Mode != "manifest" {
				t.Fatalf("enrollment mode lost: %q", doc.Enterprise.Enrollment.Mode)
			}
			if got := len(doc.fileDropRoots()) != 0; got != test.wantRoots {
				t.Fatalf("file-drop roots = %q, want enabled %t", doc.fileDropRoots(), test.wantRoots)
			}
		})
	}
	for _, body := range []string{
		"enterprise:\n  enrollment:\n    mode: manifest\nai_discovery: invalid\n",
		"enterprise:\n  enrollment:\n    mode: manifest\nai_discovery:\n  runtime: invalid\n",
	} {
		var doc sensorConfigDocument
		if err := yaml.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Enterprise.Enrollment.Mode != "manifest" || !doc.invalidRuntimeScope || len(doc.fileDropRoots()) != 0 {
			t.Fatalf("malformed optional block changed base scope: %+v", doc)
		}
	}
}

func TestMissingManifestKeepsBaselineWhenOptionalConfigCannotParse(t *testing.T) {
	previous := sensorConfigFor
	sensorConfigFor = func(string) (sensorConfigDocument, bool, error) {
		return sensorConfigDocument{}, true, fmt.Errorf("%w: invalid YAML", errSensorConfigParse)
	}
	t.Cleanup(func() { sensorConfigFor = previous })
	homes, digest, err := manifestHomes(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil || len(homes) != 0 || digest != "" {
		t.Fatalf("missing manifest stopped baseline helper: homes=%v digest=%q err=%v", homes, digest, err)
	}
}

func TestManagedFileDropToggleInvalidatesHelperScopeWithoutExtraRoots(t *testing.T) {
	previousConfig, previousAccounts, previousTrust := sensorConfigFor, loadEligibleAccounts, validateManifestTrust
	defer func() {
		sensorConfigFor, loadEligibleAccounts, validateManifestTrust = previousConfig, previousAccounts, previousTrust
	}()
	loadEligibleAccounts = func(string) ([]enterprisehooks.UnixEligibleAccount, error) { return nil, nil }
	validateManifestTrust = func(string) error { return nil }
	enabled := false
	sensorConfigFor = func(string) (sensorConfigDocument, bool, error) {
		var doc sensorConfigDocument
		doc.AIDiscovery.Runtime.Enabled = true
		doc.AIDiscovery.Runtime.Planes = []string{"c"}
		doc.AIDiscovery.Runtime.EnableHostPlane = true
		doc.AIDiscovery.Runtime.EnableFileDropDetection = enabled
		return doc, true, nil
	}
	for _, test := range []struct {
		name   string
		exists bool
	}{{"no manifest", false}, {"manifest", true}} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "targets.yaml")
			if test.exists {
				if err := os.WriteFile(path, []byte("version: 1\ntargets: []\n"), 0o640); err != nil {
					t.Fatal(err)
				}
			}
			enabled = false
			_, before, err := manifestHomes(path)
			if err != nil {
				t.Fatal(err)
			}
			enabled = true
			_, after, err := manifestHomes(path)
			if err != nil {
				t.Fatal(err)
			}
			if before == after {
				t.Fatal("file-drop toggle without extra roots left helper digest unchanged")
			}
		})
	}
}

func TestManifestHomes(t *testing.T) {
	restore, restoreAccounts, restoreConfig := validateManifestTrust, loadEligibleAccounts, sensorConfigFor
	validateManifestTrust = func(string) error { return nil }
	var eligible []enterprisehooks.UnixEligibleAccount
	loadEligibleAccounts = func(string) ([]enterprisehooks.UnixEligibleAccount, error) { return eligible, nil }
	mode := ""
	fileDropOn := false
	sensorConfigFor = func(string) (sensorConfigDocument, bool, error) {
		var doc sensorConfigDocument
		doc.Enterprise.Enrollment.Mode = mode
		doc.AIDiscovery.Runtime.Enabled = true
		doc.AIDiscovery.Runtime.EnableHostPlane = true
		doc.AIDiscovery.Runtime.EnableFileDropDetection = fileDropOn
		doc.AIDiscovery.Runtime.FileDropRoots = []string{"/tmp/approved-scratch"}
		return doc, true, nil
	}
	defer func() {
		validateManifestTrust, loadEligibleAccounts, sensorConfigFor = restore, restoreAccounts, restoreConfig
	}()

	dir := t.TempDir()
	path := filepath.Join(dir, "targets.yaml")
	if homes, digest, err := manifestHomes(path); err != nil || homes != nil || digest != "" {
		t.Fatalf("missing manifest: %v %v %q", homes, err, digest)
	}
	fileDropOn = true
	if homes, digest, err := manifestHomes(path); err != nil || homes != nil || digest == "" {
		t.Fatalf("configured file-drop roots without a manifest: %v %v %q", homes, err, digest)
	}
	fileDropOn = false
	if _, digest, err := manifestHomes(path); err != nil || digest != "" {
		t.Fatalf("removed file-drop roots without a manifest: %v %q", err, digest)
	}
	body := `version: 1
targets:
  - user: alice
    user_home: /home/alice
    connector: codex
  - user: alice
    user_home: /home/alice/
    connector: claudecode
  - user: bob
    user_home: /home/bob
    connector: codex
    enabled: false
  - user: carol
    user_home: relative/path
    connector: codex
`
	if err := os.WriteFile(path, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
	homes, digest, err := manifestHomes(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(homes, []string{"/home/alice"}) || len(digest) != 64 {
		t.Fatalf("homes %v digest %q", homes, digest)
	}
	if roots, _, enabled, err := managedFileDropRoots(path); err != nil || enabled || len(roots) != 0 {
		t.Fatalf("inactive drop scope = %q, %v", roots, err)
	}
	fileDropOn = true
	if _, nextDigest, err := manifestHomes(path); err != nil || nextDigest == digest {
		t.Fatalf("enabled drop scope did not invalidate watcher digest: %v", err)
	}
	if roots, _, enabled, err := managedFileDropRoots(path); err != nil || !enabled || !reflect.DeepEqual(roots, []string{"/tmp/approved-scratch"}) {
		t.Fatalf("active drop scope = %q, %v", roots, err)
	}
	fileDropOn = false

	// Every agent on machine policy: no rows, yet the accounts the enumerator
	// found eligible are watched (GAP-1470). The excluded account never
	// reaches the record. Under manifest enrollment the record is stale and
	// adds no home a target does not enroll.
	machinePolicy := filepath.Join(dir, "machine-policy.yaml")
	if err := os.WriteFile(machinePolicy, []byte("version: 1\ntargets: []\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	eligible = []enterprisehooks.UnixEligibleAccount{
		{User: "zoe", UID: 1002, Home: "/Users/zoe"}, {User: "amy", UID: 1001, Home: "/Users/amy/"},
		{User: "amy", UID: 1001, Home: "/Users/amy"},
	}
	homes, eligibleDigest, err := manifestHomes(machinePolicy)
	if err != nil || !reflect.DeepEqual(homes, []string{"/Users/amy", "/Users/zoe"}) {
		t.Fatalf("machine-policy-only homes %v %v", homes, err)
	}
	mode = "manifest"
	if homes, staleDigest, err := manifestHomes(machinePolicy); err != nil || len(homes) != 0 || staleDigest == eligibleDigest {
		t.Fatalf("manifest enrollment homes %v %v (digest unchanged: %v)", homes, err, staleDigest == eligibleDigest)
	}
	// A target the administrator disabled enrolls nothing: the stale record
	// does not bring its home back (GAP-1488). The targets of alice do not
	// say, and an absent enabled means enabled.
	eligible = []enterprisehooks.UnixEligibleAccount{
		{User: "alice", UID: 1001, Home: "/home/alice"}, {User: "bob", UID: 1003, Home: "/home/bob"},
	}
	if homes, _, err := manifestHomes(path); err != nil || !reflect.DeepEqual(homes, []string{"/home/alice"}) {
		t.Fatalf("manifest enrollment with a disabled target: homes %v %v, want only /home/alice", homes, err)
	}
	mode, eligible = "", nil

	validateManifestTrust = func(string) error { return errors.New("untrusted") }
	if _, _, err := manifestHomes(path); err == nil {
		t.Fatal("untrusted manifest accepted")
	}
	validateManifestTrust = func(string) error { return nil }

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := watchManifest(context.Background(), path, digest, 10*time.Millisecond, logger)
	if err := os.WriteFile(path, []byte(body+"  - user: dave\n    user_home: /home/dave\n    connector: codex\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("manifest change did not end the helper context")
	}
}

func TestGAP4305RunHelperManagedFileDropConfig(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "manifest.yaml")
	if err := os.WriteFile(manifest, []byte("version: 1\ntargets:\n  - user: alice\n    user_home: /home/alice\n    connector: codex\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	origValidate, origAccounts, origConfig, origServe := validateManifestTrust, loadEligibleAccounts, sensorConfigFor, serveHelper
	defer func() {
		validateManifestTrust, loadEligibleAccounts, sensorConfigFor, serveHelper = origValidate, origAccounts, origConfig, origServe
	}()
	validateManifestTrust = func(string) error { return nil }
	loadEligibleAccounts = func(string) ([]enterprisehooks.UnixEligibleAccount, error) { return nil, nil }

	var gotRoots []string
	var gotEnabled bool
	serveHelper = func(_ context.Context, _ string, _ []int, _ int, _ []string, dropRoots []string, dropEnabled bool, _ *acquire.TetragonConfig, _ func(context.Context) (any, error), _ *slog.Logger) error {
		gotRoots, gotEnabled = dropRoots, dropEnabled
		return nil
	}

	fileDropOn := true
	sensorConfigFor = func(string) (sensorConfigDocument, bool, error) {
		var doc sensorConfigDocument
		doc.AIDiscovery.Runtime.Enabled = true
		doc.AIDiscovery.Runtime.EnableHostPlane = true
		doc.AIDiscovery.Runtime.EnableFileDropDetection = fileDropOn
		doc.AIDiscovery.Runtime.FileDropRoots = []string{"/tmp/approved"}
		return doc, true, nil
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sock := filepath.Join(dir, "h.sock")
	if err := runHelper(logger, sock, "", "1001", -1, "", false, "", manifest, "", false); err != nil {
		t.Fatalf("runHelper(enabled): %v", err)
	}
	if !gotEnabled || !reflect.DeepEqual(gotRoots, []string{"/tmp/approved"}) {
		t.Fatalf("managed enabled: got roots=%v enabled=%v, want [/tmp/approved] true", gotRoots, gotEnabled)
	}

	fileDropOn = false
	if err := runHelper(logger, sock, "", "1001", -1, "", false, "", manifest, "/tmp/cli", false); err != nil {
		t.Fatalf("runHelper(disabled): %v", err)
	}
	if gotEnabled || len(gotRoots) != 0 {
		t.Fatalf("managed disabled must override CLI flag: got roots=%v enabled=%v", gotRoots, gotEnabled)
	}
}

func TestGAP4305ServeForwardsFileDropConfig(t *testing.T) {
	origNew := newAcquireServer
	defer func() { newAcquireServer = origNew }()
	var got acquire.ServerConfig
	newAcquireServer = func(cfg acquire.ServerConfig) *acquire.Server {
		got = cfg
		return origNew(cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sock := filepath.Join(t.TempDir(), "sensor.sock")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	_ = serve(ctx, sock, []int{os.Getuid()}, -1, []string{"/home/alice"}, []string{"/tmp/approved"}, true, nil, nil, logger)
	if !got.FileDropEnabled || !reflect.DeepEqual(got.FileDropRoots, []string{"/tmp/approved"}) {
		t.Fatalf("serve did not forward file-drop config: got enabled=%v roots=%v", got.FileDropEnabled, got.FileDropRoots)
	}
}
