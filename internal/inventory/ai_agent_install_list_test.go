// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestFullManagedScanListsAgentInstallsOnlyWhenAsked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows bin folders are not listed by the gateway")
	}
	base := t.TempDir()
	home := filepath.Join(base, "home", "alice")
	machine := filepath.Join(base, "opt", "bin")
	restore := agentBinaryDirs
	t.Cleanup(func() { agentBinaryDirs = restore })
	agentBinaryDirs = func(h string) []string { return []string{filepath.Join(h, ".local", "bin"), machine} }
	real := filepath.Join(base, "cellar", "dc-test-agent")
	for _, path := range []string{real, filepath.Join(home, ".local", "bin", "dc-test-agent")} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(machine, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(machine, "dc-test-agent")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	extension := filepath.Join(home, ".vscode", "extensions", "dc.test-agent-1.2.3")
	if err := os.MkdirAll(extension, 0o700); err != nil {
		t.Fatal(err)
	}
	svc := NewContinuousDiscoveryServiceWithOptions(AIDiscoveryOptions{
		Enabled: true, Mode: "enhanced", DataDir: filepath.Join(home, "data"), HomeDir: home,
		HomeDirs: []string{home}, ManagedEnterprise: true, SecureClient: true,
	}, []AISignature{{
		ID: "codex", Vendor: "OpenAI", Category: SignalSupportedConnector, SupportedConnector: "codex",
		BinaryNames: []string{"dc-test-agent"}, ExtensionIDs: []string{"dc.test-agent"},
	}})
	cleanupPreparedDiscoveryService(t, svc)

	if svc.agentInstallCollectionOn() {
		t.Fatal("installs collected with no gate")
	}
	svc.SetAgentInstallCollection(func() bool { return false })
	if svc.agentInstallCollectionOn() {
		t.Fatal("installs collected with the gate off")
	}
	svc.SetAgentInstallCollection(func() bool { return true })
	if !svc.agentInstallCollectionOn() {
		t.Fatal("installs not collected with the gate on")
	}

	installs, complete := svc.collectAgentInstalls()
	if !complete {
		t.Fatal("expected a complete installation inventory")
	}
	byPath := map[string]AgentInstall{}
	for _, install := range installs {
		byPath[install.Path] = install
	}
	if got := byPath[link]; got.Path != link || got.Connector != "codex" || got.Kind != "binary" || got.Vendor != "OpenAI" {
		t.Fatalf("linked install = %+v (all %+v)", got, installs)
	}
	if got := byPath[filepath.Join(home, ".local", "bin", "dc-test-agent")]; got.Display != "~/.local/bin/dc-test-agent" {
		t.Fatalf("home install = %+v", got)
	}
	if got := byPath[extension]; got.Kind != "editor_extension" {
		t.Fatalf("extension install = %+v", got)
	}

	// The paths never leave the process: a clone keeps them, JSON drops them.
	report := AIDiscoveryReport{AgentInstalls: installs, AgentInstallsCollected: true}
	clone := cloneAIDiscoveryReport(report)
	if len(clone.AgentInstalls) != len(installs) || !clone.AgentInstallsCollected {
		t.Fatalf("clone dropped the installs: %+v", clone)
	}
}

func TestSecureClientAgentInstallScanIncludesProductExtensions(t *testing.T) {
	home := t.TempDir()
	cfg := &config.Config{DataDir: t.TempDir(), DeploymentMode: "managed_enterprise"}
	cfg.AIDiscovery.Enabled = true
	cfg.AIDiscovery.HomeDirs = []string{home}
	want := map[string]string{}
	for connector, extension := range postReleaseExtensionIDs {
		path := filepath.Join(home, ".vscode", "extensions", extension+"-1.0.0")
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		want[path] = connector
	}
	svc, err := NewContinuousDiscoveryService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cleanupPreparedDiscoveryService(t, svc)
	for _, sig := range svc.catalog {
		if id := postReleaseExtensionIDs[sig.ID]; id != "" && slices.Contains(sig.ExtensionIDs, id) {
			t.Fatalf("legacy signal catalog contains the product-only extension %s", id)
		}
	}
	installs, _ := svc.collectAgentInstalls()
	for _, install := range installs {
		if connector := want[install.Path]; connector != "" {
			if install.Connector != connector || install.Kind != "editor_extension" {
				t.Fatalf("invalid product extension inventory: %+v", install)
			}
			delete(want, install.Path)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing product extensions: %v", want)
	}
}

func TestAgentInstallScanDistinguishesLookupFailureAndRemoval(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture uses Unix executable permissions and symlinks")
	}
	oldBinaryDirs := agentBinaryDirs
	t.Cleanup(func() { agentBinaryDirs = oldBinaryDirs })
	for _, source := range []string{"PATH", "fallback", "agent bin"} {
		t.Run(source, func(t *testing.T) {
			root := t.TempDir()
			binDir := filepath.Join(root, "agent-bin")
			if err := os.MkdirAll(binDir, 0o700); err != nil {
				t.Fatal(err)
			}
			const bin = "dc-install-scan-fixture"
			binary := filepath.Join(binDir, bin)
			if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			fileEntry := filepath.Join(root, "not-a-directory")
			if err := os.WriteFile(fileEntry, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			dirEntry := filepath.Join(root, "contains-directory-candidate")
			if err := os.MkdirAll(filepath.Join(dirEntry, bin), 0o700); err != nil {
				t.Fatal(err)
			}
			// Both earlier candidates are conclusive misses. Keep them in
			// the search after the real candidate fails or disappears.
			dirs := []string{fileEntry, dirEntry, binDir}
			agentBinaryDirs = func(string) []string { return nil }
			t.Setenv("PATH", root)
			svc := NewContinuousDiscoveryServiceWithOptions(AIDiscoveryOptions{
				Enabled: true, DataDir: t.TempDir(), HomeDir: root, HomeDirs: []string{root},
				ManagedEnterprise: true, SecureClient: true,
			}, []AISignature{{ID: bin, SupportedConnector: "codex", BinaryNames: []string{bin}}})
			cleanupPreparedDiscoveryService(t, svc)
			svc.binaryFallbackDirs = []string{}
			switch source {
			case "PATH":
				t.Setenv("PATH", strings.Join(dirs, string(os.PathListSeparator)))
			case "fallback":
				svc.binaryFallbackDirs = dirs
			case "agent bin":
				agentBinaryDirs = func(string) []string { return dirs }
			}
			if installs, complete := svc.collectAgentInstalls(); !complete || len(installs) != 1 || installs[0].Path != binary {
				t.Fatalf("initial inventory installs=%+v complete=%t", installs, complete)
			}

			// A loop at the former candidate yields ELOOP independently of the
			// test user's privilege. The scan did not observe a removal.
			if err := os.Remove(binary); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(bin, binary); err != nil {
				t.Fatal(err)
			}
			if _, complete := svc.collectAgentInstalls(); complete {
				t.Fatal("lookup failure marked the snapshot complete")
			}
			if err := os.Remove(binary); err != nil {
				t.Fatal(err)
			}
			if installs, complete := svc.collectAgentInstalls(); !complete || len(installs) != 0 {
				t.Fatalf("removed binary installs=%+v complete=%t", installs, complete)
			}
		})
	}
}
