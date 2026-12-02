// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/windows"

	"github.com/defenseclaw/defenseclaw/internal/cliusage"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/daemon"
	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

func stubWindowsEnterpriseDeployments(t *testing.T, states map[string]winpath.EnterpriseDeploymentState) {
	t.Helper()
	original := windowsEnterpriseDeploymentInspector
	windowsEnterpriseDeploymentInspector = func(profile string) (winpath.EnterpriseDeployment, error) {
		state, ok := states[profile]
		if !ok {
			state = winpath.EnterpriseDeploymentAbsent
		}
		return winpath.EnterpriseDeployment{Profile: profile, State: state}, nil
	}
	// Keep the host's installed config (and its enterprise.trust) out of
	// profile resolution unless a test installs one.
	originalConfig := windowsEnterpriseInstalledConfigPath
	missing := filepath.Join(t.TempDir(), "installed-config.yaml")
	windowsEnterpriseInstalledConfigPath = func() (string, error) { return missing, nil }
	t.Cleanup(func() {
		windowsEnterpriseDeploymentInspector = original
		windowsEnterpriseInstalledConfigPath = originalConfig
	})
}

func TestWindowsEnterpriseProfileDefaultsToSecureClientWithUnchangedArguments(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, nil)
	opts := &windowsEnterpriseLifecycleOptions{gatewayBinary: `C:\p\defenseclaw-gateway.exe`, jsonOutput: true}
	before := windowsEnterprisePowerShellArgs("install", opts)
	if err := resolveWindowsEnterpriseLifecycleProfile("install", opts); err != nil {
		t.Fatal(err)
	}
	if opts.resolvedProfile != "secure_client" {
		t.Fatalf("resolved %q", opts.resolvedProfile)
	}
	after := windowsEnterprisePowerShellArgs("install", opts)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("Secure Client arguments changed:\n before %q\n after  %q", before, after)
	}
	for _, arg := range after {
		if strings.Contains(arg, "Profile") || strings.Contains(arg, "TrustMode") || arg == "-ProductVersion" {
			t.Fatalf("Secure Client arguments carry standalone flag %q", arg)
		}
	}
}

func TestWindowsEnterpriseProfileResolution(t *testing.T) {
	for _, tc := range []struct {
		name    string
		states  map[string]winpath.EnterpriseDeploymentState
		opts    windowsEnterpriseLifecycleOptions
		action  string
		want    string
		wantErr string
	}{
		{name: "flag standalone", opts: windowsEnterpriseLifecycleOptions{profile: "Standalone"}, action: "install", want: "standalone"},
		{name: "installed standalone", states: map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentInstalled}, action: "status", want: "standalone"},
		{name: "unreadable standalone", states: map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentUnknown}, action: "status", want: "standalone"},
		{name: "standalone tombstone with profile", states: map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentTombstone}, opts: windowsEnterpriseLifecycleOptions{profile: "standalone"}, action: "uninstall", want: "standalone"},
		// A standalone uninstall tombstone never redirects the unmodified
		// Secure Client Setup, which passes no --profile.
		{name: "standalone tombstone keeps secure client install", states: map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentTombstone}, opts: windowsEnterpriseLifecycleOptions{brokerBinary: `C:\stage\defenseclaw-cmid-broker.exe`}, action: "install", want: "secure_client"},
		{name: "standalone tombstone keeps secure client status", states: map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentTombstone}, action: "status", want: "secure_client"},
		{name: "standalone tombstone keeps secure client uninstall", states: map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentTombstone}, action: "uninstall", want: "secure_client"},
		{name: "secure client install next to standalone tombstone", states: map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentTombstone, "secure_client": winpath.EnterpriseDeploymentInstalled}, action: "upgrade", want: "secure_client"},
		{name: "secure client tombstone allows standalone", states: map[string]winpath.EnterpriseDeploymentState{"secure_client": winpath.EnterpriseDeploymentTombstone}, opts: windowsEnterpriseLifecycleOptions{profile: "standalone"}, action: "install", want: "standalone"},
		{name: "explicit secure client on standalone host", states: map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentInstalled}, opts: windowsEnterpriseLifecycleOptions{profile: "secure_client"}, action: "uninstall", wantErr: "profile_conflict"},
		{name: "standalone on secure client host", states: map[string]winpath.EnterpriseDeploymentState{"secure_client": winpath.EnterpriseDeploymentInstalled}, opts: windowsEnterpriseLifecycleOptions{profile: "standalone"}, action: "install", wantErr: "profile_conflict"},
		{name: "both installed", states: map[string]winpath.EnterpriseDeploymentState{"secure_client": winpath.EnterpriseDeploymentInstalled, "standalone": winpath.EnterpriseDeploymentInstalled}, action: "status", wantErr: "profile_conflict"},
		{name: "certification scope skips detection", states: map[string]winpath.EnterpriseDeploymentState{"secure_client": winpath.EnterpriseDeploymentInstalled}, opts: windowsEnterpriseLifecycleOptions{profile: "standalone", gatewayServiceName: "DefenseClawCertGateway_0a1b2c3d4e"}, action: "install", want: "standalone"},
		{name: "unknown profile", opts: windowsEnterpriseLifecycleOptions{profile: "cloud"}, action: "install", wantErr: "invalid arguments"},
		{name: "broker on standalone", opts: windowsEnterpriseLifecycleOptions{profile: "standalone", brokerBinary: `C:\b.exe`}, action: "install", wantErr: "no CMID credential broker"},
		{name: "trust mode on secure client", opts: windowsEnterpriseLifecycleOptions{trustMode: "hash_pinned"}, action: "install", wantErr: "apply only to the standalone profile"},
		{name: "hash pinned needs manifest", opts: windowsEnterpriseLifecycleOptions{profile: "standalone", trustMode: "hash_pinned"}, action: "install", wantErr: "requires --payload-manifest"},
		{name: "manifest needs hash pinned", opts: windowsEnterpriseLifecycleOptions{profile: "standalone", payloadManifest: `C:\m.json`}, action: "install", wantErr: "applies only to --trust-mode hash_pinned"},
		{name: "bad signer", opts: windowsEnterpriseLifecycleOptions{profile: "standalone", allowedSigners: []string{"abc"}}, action: "install", wantErr: "not a SHA-256"},
		{name: "ensure on secure client", action: "ensure", wantErr: "ensure is available only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubWindowsEnterpriseDeployments(t, tc.states)
			opts := tc.opts
			err := resolveWindowsEnterpriseLifecycleProfile(tc.action, &opts)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if opts.resolvedProfile != tc.want {
				t.Fatalf("resolved %q, want %q", opts.resolvedProfile, tc.want)
			}
		})
	}
}

func TestWindowsEnterpriseProfileFromConfig(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, nil)
	dir := t.TempDir()
	standalone := filepath.Join(dir, "standalone.yaml")
	if err := os.WriteFile(standalone, []byte("deployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := &windowsEnterpriseLifecycleOptions{configPath: standalone}
	if err := resolveWindowsEnterpriseLifecycleProfile("install", opts); err != nil {
		t.Fatal(err)
	}
	if opts.resolvedProfile != "standalone" {
		t.Fatalf("resolved %q", opts.resolvedProfile)
	}
	conflict := &windowsEnterpriseLifecycleOptions{configPath: standalone, profile: "secure_client"}
	if err := resolveWindowsEnterpriseLifecycleProfile("install", conflict); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("flag/config conflict: %v", err)
	}
	plain := filepath.Join(dir, "plain.yaml")
	if err := os.WriteFile(plain, []byte("deployment_mode: managed_enterprise\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts = &windowsEnterpriseLifecycleOptions{configPath: plain}
	if err := resolveWindowsEnterpriseLifecycleProfile("install", opts); err != nil || opts.resolvedProfile != "secure_client" {
		t.Fatalf("plain config resolved %q, %v", opts.resolvedProfile, err)
	}
	// GAP-0562, GAP-0571: a standalone config that is not UTF-8 (or not
	// YAML) is the administrator's to fix: invalid arguments (1639) with the
	// gateway compiler's explanation, not a 1603 YAML parser message.
	originalSource := windowsEnterpriseStandaloneConfigSource
	t.Cleanup(func() { windowsEnterpriseStandaloneConfigSource = originalSource })
	windowsEnterpriseStandaloneConfigSource = func(string) error { return nil }
	latin1 := filepath.Join(dir, "latin1.yaml")
	if err := os.WriteFile(latin1, []byte("# caf\xe9\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// An action that applies the file is refused later, once its installer
	// is trusted, so the refusal reports the running deployment (GAP-0103);
	// any other action is refused here.
	deferred := &windowsEnterpriseLifecycleOptions{configPath: latin1, profile: "standalone"}
	if err := resolveWindowsEnterpriseLifecycleProfile("ensure", deferred); err != nil || deferred.resolvedProfile != "standalone" ||
		!strings.Contains(fmt.Sprint(deferred.suppliedConfigRefusal), "save the file as UTF-8") {
		t.Fatalf("Latin-1 standalone config: %v, deferred refusal %v", err, deferred.suppliedConfigRefusal)
	}
	err := resolveWindowsEnterpriseLifecycleProfile("status", &windowsEnterpriseLifecycleOptions{configPath: latin1, profile: "standalone"})
	if !errors.Is(err, errWindowsEnterpriseInvalidArguments) || !strings.Contains(err.Error(), "save the file as UTF-8") {
		t.Fatalf("Latin-1 standalone config, status: %v", err)
	}
	// GAP-0607: a tab-indented config is refused 1639 (invalid arguments)
	// with the line, like every other config the gateway cannot load;
	// Secure Client keeps its result.
	tabbed := filepath.Join(dir, "tabbed.yaml")
	if err := os.WriteFile(tabbed, []byte("deployment_mode: managed_enterprise\nguardrail:\n\tconnectors: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deferred = &windowsEnterpriseLifecycleOptions{configPath: tabbed, profile: "standalone"}
	if err := resolveWindowsEnterpriseLifecycleProfile("ensure", deferred); err != nil ||
		!strings.Contains(fmt.Sprint(deferred.suppliedConfigRefusal), "line 3") {
		t.Fatalf("standalone tab-indented config: %v, deferred refusal %v", err, deferred.suppliedConfigRefusal)
	}
	if err := resolveWindowsEnterpriseLifecycleProfile("ensure", &windowsEnterpriseLifecycleOptions{configPath: tabbed}); err == nil ||
		errors.Is(err, errWindowsEnterpriseInvalidArguments) {
		t.Fatalf("Secure Client tab-indented config: %v", err)
	}
	// GAP-0103: without --profile, on a host that runs only the standalone
	// profile the file is that profile's refusal too (1639, not a 1603
	// Secure Client preflight failure); a Secure Client host keeps its result.
	stubWindowsEnterpriseDeployments(t, map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentInstalled})
	deferred = &windowsEnterpriseLifecycleOptions{configPath: tabbed}
	if err := resolveWindowsEnterpriseLifecycleProfile("ensure", deferred); err != nil || deferred.resolvedProfile != "standalone" ||
		!strings.Contains(fmt.Sprint(deferred.suppliedConfigRefusal), "line 3") {
		t.Fatalf("tab-indented config on a standalone host: %v, profile %q, deferred refusal %v", err, deferred.resolvedProfile, deferred.suppliedConfigRefusal)
	}
	stubWindowsEnterpriseDeployments(t, map[string]winpath.EnterpriseDeploymentState{"secure_client": winpath.EnterpriseDeploymentInstalled})
	if err := resolveWindowsEnterpriseLifecycleProfile("ensure", &windowsEnterpriseLifecycleOptions{configPath: tabbed}); err == nil ||
		errors.Is(err, errWindowsEnterpriseInvalidArguments) {
		t.Fatalf("tab-indented config on a Secure Client host: %v", err)
	}
}

func TestWindowsEnterpriseStandaloneArguments(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, nil)
	signer := strings.Repeat("AB", 32)
	opts := &windowsEnterpriseLifecycleOptions{
		profile:         "standalone",
		trustMode:       "HASH_PINNED",
		payloadManifest: `C:\stage\payload-trust.json`,
		allowedSigners:  []string{signer, strings.Repeat("cd", 32)},
		productVersion:  "1.4.0",
	}
	if err := resolveWindowsEnterpriseLifecycleProfile("install", opts); err != nil {
		t.Fatal(err)
	}
	args := windowsEnterprisePowerShellArgs("install", opts)
	want := []string{
		"-EnterpriseProfile", "Standalone",
		"-TrustMode", "HashPinned", "-PayloadManifest", `C:\stage\payload-trust.json`,
		"-AllowedSigners", strings.ToLower(signer) + "," + strings.Repeat("cd", 32),
		"-ProductVersion", "1.4.0",
	}
	if got := args[len(args)-len(want):]; !reflect.DeepEqual(got, want) {
		t.Fatalf("standalone tail %q, want %q", got, want)
	}
	defaulted := &windowsEnterpriseLifecycleOptions{profile: "standalone"}
	if err := resolveWindowsEnterpriseLifecycleProfile("status", defaulted); err != nil {
		t.Fatal(err)
	}
	if defaulted.trustMode != "authenticode" || defaulted.productVersion != strings.TrimSpace(appVersion) {
		t.Fatalf("defaults: trust %q version %q", defaulted.trustMode, defaulted.productVersion)
	}
}

func writeWindowsEnterpriseTrustConfig(t *testing.T, dir, name, trust string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	body := "deployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\n" + trust
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func windowsEnterpriseArgValue(args []string, name string) string {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == name {
			return args[index+1]
		}
	}
	return ""
}

// Without --config a mutation keeps the installed config's trust, so a Setup
// /ensure or a remediation run cannot drop the administrator's signer pin;
// read-only actions do not consult it.
func TestWindowsEnterpriseInstalledConfigTrustAppliesToMutations(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentInstalled})
	signer := strings.Repeat("ef", 32)
	installed := writeWindowsEnterpriseTrustConfig(t, t.TempDir(), "config.yaml",
		"  trust:\n    mode: authenticode\n    allowed_signers: ["+signer+"]\n")
	windowsEnterpriseInstalledConfigPath = func() (string, error) { return installed, nil }

	ensure := &windowsEnterpriseLifecycleOptions{profile: "standalone"}
	if err := resolveWindowsEnterpriseLifecycleProfile("ensure", ensure); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ensure.allowedSigners, []string{signer}) {
		t.Fatalf("ensure signers %q", ensure.allowedSigners)
	}
	status := &windowsEnterpriseLifecycleOptions{profile: "standalone"}
	if err := resolveWindowsEnterpriseLifecycleProfile("status", status); err != nil || len(status.allowedSigners) != 0 {
		t.Fatalf("status signers %q, %v", status.allowedSigners, err)
	}
	unsigned := &windowsEnterpriseLifecycleOptions{profile: "standalone", trustMode: "hash_pinned", payloadManifest: `C:\stage\payload-trust.json`}
	if err := resolveWindowsEnterpriseLifecycleProfile("ensure", unsigned); err == nil || !strings.Contains(err.Error(), "admits only Authenticode-signed payloads") {
		t.Fatalf("unsigned Setup over an authenticode config: %v", err)
	}
}

func TestParseWindowsEnterprisePayloadManifest(t *testing.T) {
	digest := strings.Repeat("0f", 32)
	pins, err := parseWindowsEnterprisePayloadManifest([]byte(`{"schema_version":1,"files":{"Install-Enterprise.ps1":"` + strings.ToUpper(digest) + `"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if pins["install-enterprise.ps1"] != digest {
		t.Fatalf("pins %v", pins)
	}
	for _, bad := range []string{
		`{"schema_version":2,"files":{"a.exe":"` + digest + `"}}`,
		`{"schema_version":1,"files":{}}`,
		`{"schema_version":1,"files":{"..\\a.exe":"` + digest + `"}}`,
		`{"schema_version":1,"files":{"a.exe":"xyz"}}`,
		`{"schema_version":1,"files":{"a.exe":"` + digest + `"},"extra":1}`,
	} {
		if _, err := parseWindowsEnterprisePayloadManifest([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestWindowsPowerShell7Selection(t *testing.T) {
	for value, ok := range map[string]bool{"7.4.6": true, "7.5.0": true, "8.0": true, "7.5.0-preview.3": false, "6.2.7": false, "": false, "7": false, "7.x": false} {
		if _, got := parseWindowsPowerShell7Version(value); got != ok {
			t.Fatalf("parse %q = %t", value, got)
		}
	}
	older, _ := parseWindowsPowerShell7Version("7.4.6")
	newer, _ := parseWindowsPowerShell7Version("7.10.0")
	if compareWindowsVersions(newer, older) <= 0 {
		t.Fatal("7.10.0 must sort after 7.4.6")
	}
	for location, want := range map[string]string{
		`C:\Program Files\PowerShell\7\`:  `C:\Program Files\PowerShell\7`,
		`c:\program files\PowerShell\7`:   `c:\program files\PowerShell\7`,
		`C:\Program Files`:                "",
		`C:\Users\x\PowerShell\7`:         "",
		`%ProgramFiles%\PowerShell\7`:     "",
		`C:\Program Files (x86)\PS\7`:     "",
		`C:\Program Files\..\Temp\pwsh\7`: "",
	} {
		got, ok := windowsPowerShell7Home(location, `C:\Program Files`)
		if (want == "") == ok || got != want {
			t.Fatalf("home(%q) = %q, %t; want %q", location, got, ok, want)
		}
	}
}

func TestCompareWindowsEnterpriseVersions(t *testing.T) {
	for _, tc := range []struct {
		left, right string
		want        int
	}{
		{"1.4.0", "1.4.0", 0},
		{"v1.4.1", "1.4.0", 1},
		{"1.4.0", "1.10.0", -1},
		{"1.4.0-rc.1", "1.4.0", -1},
		{"1.4.0+build.7", "1.4.0", 0},
		{"1.4.0", "", 1},
		{"dev", "1.4.0", 1},
	} {
		if got := compareWindowsEnterpriseVersions(tc.left, tc.right); got != tc.want {
			t.Fatalf("compare(%q, %q) = %d, want %d", tc.left, tc.right, got, tc.want)
		}
	}
}

func TestPlanWindowsEnterpriseEnsure(t *testing.T) {
	original := windowsEnterpriseEnsureDriftDetector
	drift := ""
	windowsEnterpriseEnsureDriftDetector = func(*windowsEnterpriseLifecycleOptions, string) (string, error) { return drift, nil }
	t.Cleanup(func() { windowsEnterpriseEnsureDriftDetector = original })
	full := windowsEnterpriseLifecycleOptions{
		profile: "standalone", resolvedProfile: "standalone", productVersion: "1.4.0",
		gatewayBinary: "g", acpBinary: "a", hookBinary: "h", hookGuardBinary: "hg", sensorHelperBinary: "s", configPath: "c",
	}
	for _, tc := range []struct {
		name    string
		status  windowsEnterpriseInstallerReport
		opts    windowsEnterpriseLifecycleOptions
		drift   string
		want    string
		wantErr string
	}{
		{name: "pending", status: windowsEnterpriseInstallerReport{Installed: true, TransactionPending: true}, opts: full, want: "repair"},
		{name: "absent", status: windowsEnterpriseInstallerReport{}, opts: full, want: "install"},
		{name: "absent without config", status: windowsEnterpriseInstallerReport{}, opts: windowsEnterpriseLifecycleOptions{productVersion: "1.4.0", gatewayBinary: "g"}, wantErr: "requires --config"},
		{name: "older", status: windowsEnterpriseInstallerReport{Installed: true, InstalledVersion: "1.3.9"}, opts: full, want: "upgrade"},
		{name: "newer", status: windowsEnterpriseInstallerReport{Installed: true, InstalledVersion: "1.5.0"}, opts: full, wantErr: "downgrade_refused"},
		{name: "drift", status: windowsEnterpriseInstallerReport{Installed: true, InstalledVersion: "1.4.0"}, opts: full, drift: "config", want: "upgrade"},
		{name: "compliant", status: windowsEnterpriseInstallerReport{Installed: true, InstalledVersion: "1.4.0"}, opts: full, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			drift = tc.drift
			opts := tc.opts
			plan, err := planWindowsEnterpriseEnsure(&tc.status, &opts, `C:\stage\install-enterprise.ps1`)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if plan.Action != tc.want {
				t.Fatalf("plan %+v, want %q", plan, tc.want)
			}
		})
	}
}

func TestWindowsEnterpriseCompilerDriftOnlyForFleetEnabled(t *testing.T) {
	directory := t.TempDir()
	compilerPath := filepath.Join(directory, "policy_compiler.py")
	if err := os.WriteFile(compilerPath, []byte("# trusted release compiler\n"), 0600); err != nil {
		t.Fatal(err)
	}
	digest, err := windowsEnterpriseFileSHA256(compilerPath)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(directory, "config.yaml")
	for _, tc := range []struct {
		name     string
		config   string
		recorded string
		want     bool
		wantErr  bool
	}{
		{"Fleet off, payload compiler absent from metadata", "config_version: 9\nfleet:\n  enabled: false\n", "", false, false},
		{"Fleet off, old compiler hash needs removal", "config_version: 9\nfleet:\n  enabled: false\n", strings.Repeat("0", 64), true, false},
		{"Fleet enabled, adopt missing hash", "config_version: 9\nfleet:\n  enabled: true\n", "", true, false},
		{"Fleet enabled, identical source", "config_version: 9\nfleet:\n  enabled: true\n", digest, false, false},
		{"Fleet enabled, changed source", "config_version: 9\nfleet:\n  enabled: true\n", strings.Repeat("0", 64), true, false},
		{"invalid Fleet flag is refused", "config_version: 9\nfleet:\n  enabled: 'true'\n", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(configPath, []byte(tc.config), 0600); err != nil {
				t.Fatal(err)
			}
			opts := &windowsEnterpriseLifecycleOptions{configPath: configPath}
			got, err := windowsEnterpriseCompilerSourceDrift(tc.recorded, compilerPath, opts, filepath.Join(directory, "missing-config.yaml"))
			if tc.wantErr {
				if err == nil {
					t.Fatal("invalid Fleet flag was accepted")
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("compiler drift = %t, %v; want %t", got, err, tc.want)
			}
		})
	}
	if err := os.WriteFile(configPath, []byte("config_version: 9\nfleet:\n  enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := windowsEnterpriseCompilerSourceDrift("", compilerPath, &windowsEnterpriseLifecycleOptions{}, configPath)
	if err != nil || !got {
		t.Fatalf("installed Fleet config fallback = %t, %v; want drift", got, err)
	}
}

func TestWindowsConfirmedBundleCompilerMetadataMatchesFleetMode(t *testing.T) {
	withCompiler := `{"hashes":{"gateway":"` + strings.Repeat("a", 64) + `","compiler":"` + strings.Repeat("b", 64) + `"}}`
	withoutCompiler := `{"hashes":{"gateway":"` + strings.Repeat("a", 64) + `"}}`
	for _, tc := range []struct {
		name, config, metadata string
		wantDrift, wantError   bool
	}{
		{"Fleet off without compiler", "config_version: 9\nfleet:\n  enabled: false\n", withoutCompiler, false, false},
		{"Fleet on with compiler", "config_version: 9\nfleet:\n  enabled: true\n", withCompiler, false, false},
		{"Fleet on missing compiler", "config_version: 9\nfleet:\n  enabled: true\n", withoutCompiler, true, false},
		{"Fleet off stale compiler", "config_version: 9\nfleet:\n  enabled: false\n", withCompiler, true, false},
		{"invalid Fleet flag", "config_version: 9\nfleet:\n  enabled: 'true'\n", `{"hashes":{}}`, false, true},
		{"missing hash map", "config_version: 9\n", `{}`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := windowsEnterpriseBundleCompilerDriftFromDocuments("bundle-config.yaml", []byte(tc.config), []byte(tc.metadata))
			if (err != nil) != tc.wantError || (!tc.wantError && got != tc.wantDrift) {
				t.Fatalf("compiler drift = %t, %v; want %t, error=%t", got, err, tc.wantDrift, tc.wantError)
			}
		})
	}
}

func TestWindowsEnterpriseStandaloneActionReportsSchemaTwo(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, nil)
	originalRunner := windowsEnterpriseStandaloneRunner
	originalObserver := windowsEnterpriseStandaloneObserver
	originalSC := windowsEnterpriseCommandRunner
	t.Cleanup(func() {
		windowsEnterpriseStandaloneRunner = originalRunner
		windowsEnterpriseStandaloneObserver = originalObserver
		windowsEnterpriseCommandRunner = originalSC
	})
	windowsEnterpriseCommandRunner = func(context.Context, *cobra.Command, string, []string) error {
		t.Fatal("the standalone profile must not use the Windows PowerShell runner")
		return nil
	}
	var gotArgs []string
	statusBody, _ := json.Marshal(map[string]any{
		"schema_version": 1, "ok": true, "action": "status", "installed": true,
		"gateway_service": "DefenseClawGateway", "gateway_service_state": "running",
		"guardian_service": "DefenseClawHookGuardian", "guardian_service_state": "running",
		"enumerator_service": "DefenseClawHookEnumerator", "enumerator_service_state": "running",
		"sensor_helper_service": "DefenseClawSensorHelper", "sensor_helper_service_state": "running",
		"gateway_ready": true, "guardian_ready": true, "security_complete": true,
		"installed_version": "1.4.0", "errors": []string{},
	})
	windowsEnterpriseStandaloneRunner = func(_ context.Context, _ *cobra.Command, _ string, args []string) (windowsEnterpriseStandaloneRun, error) {
		gotArgs = args
		return windowsEnterpriseStandaloneRun{Output: append([]byte("WARNING: noise\n"), statusBody...)}, nil
	}
	windowsEnterpriseStandaloneObserver = func(*enterprisestatus.Result, *windowsEnterpriseLifecycleOptions) string {
		return `C:\Windows\Logs\DefenseClaw\enterprise-lifecycle.log`
	}

	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&bytes.Buffer{})
	opts := &windowsEnterpriseLifecycleOptions{profile: "standalone", resolvedProfile: "standalone", productVersion: "1.4.0", jsonOutput: true, trustMode: "authenticode"}
	if err := runWindowsEnterpriseStandaloneAction(context.Background(), command, "status", opts, `C:\x\install-enterprise.ps1`, windowsEnterprisePowerShellArgs("status", opts)); err != nil {
		t.Fatal(err)
	}
	if !containsString(gotArgs, "-Json") || !containsString(gotArgs, "Standalone") {
		t.Fatalf("installer args %q", gotArgs)
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("decode %q: %v", stdout.String(), err)
	}
	if result.SchemaVersion != 2 || !result.OK || result.Profile != "standalone" || result.ExitCode != 0 ||
		len(result.Services) != 4 || !result.Readiness.Enumerator || result.InstalledVersion != "1.4.0" ||
		result.LogPath == "" {
		t.Fatalf("result %+v", result)
	}

	// A repair refused, or a verify that failed, before it read the host
	// reports the deployment as status reads it, with the failure as its
	// error, not as uninstalled.
	refusal := "deployment managed-hook activation evidence does not bind installed targets.yaml"
	for _, action := range []string{"repair", "verify"} {
		windowsEnterpriseStandaloneRunner = func(_ context.Context, _ *cobra.Command, _ string, args []string) (windowsEnterpriseStandaloneRun, error) {
			if containsString(args, "Status") {
				return windowsEnterpriseStandaloneRun{Output: statusBody}, nil
			}
			body, _ := json.Marshal(map[string]any{"schema_version": 1, "ok": false, "action": action, "error": refusal})
			return windowsEnterpriseStandaloneRun{Output: body, ExitCode: 1603}, nil
		}
		stdout.Reset()
		if err := runWindowsEnterpriseStandaloneAction(context.Background(), command, action, opts, `C:\x\install-enterprise.ps1`, windowsEnterprisePowerShellArgs(action, opts)); err == nil {
			t.Fatalf("a refused %s succeeded", action)
		}
		result = enterprisestatus.Result{}
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatalf("decode %q: %v", stdout.String(), err)
		}
		// Verify also reports this computer's own findings (an Amp machine
		// folder, for one), so look for the refusal among the errors.
		refused := false
		for _, message := range result.Errors {
			refused = refused || strings.Contains(message.Message, refusal)
		}
		if result.OK || !result.Installed || result.InstalledVersion != "1.4.0" || len(result.Services) != 4 ||
			!result.Readiness.Guardian || !refused {
			t.Fatalf("refused %s result %+v", action, result)
		}
	}
}

func TestWindowsEnterpriseStandaloneFailureCodes(t *testing.T) {
	for _, tc := range []struct {
		message string
		code    string
		exit    int
	}{
		{"another DefenseClaw enterprise lifecycle mutation holds the protected file lock for more than 30 seconds", "lifecycle_busy", 1618},
		{"invalid arguments: --profile must be secure_client or standalone", "invalid_arguments", 1639},
		{"powershell7_required: the standalone enterprise lifecycle requires PowerShell 7", "powershell7_required", 1603},
		{"profile_conflict: a Cisco Secure Client DefenseClaw deployment exists", "profile_conflict", 1603},
		{"state_invalid: managed state contains a reparse point: C:\\ProgramData\\Cisco\\DefenseClaw\\secrets", "state_invalid", 1603},
		{"Install requires -Config", "lifecycle_error", 1603},
	} {
		result := enterprisestatus.New("install", "standalone", "windows", "1.4.0")
		result.AddError(windowsEnterpriseMessageCode(tc.message, "lifecycle_error"), tc.message)
		if result.Errors[0].Code != tc.code {
			t.Fatalf("%q classified %q, want %q", tc.message, result.Errors[0].Code, tc.code)
		}
		if got := result.Finish("windows", windowsEnterpriseFailureCodeFor(result)); got != tc.exit {
			t.Fatalf("%q exit %d, want %d", tc.message, got, tc.exit)
		}
	}
}

func TestWindowsEnterpriseStandaloneUninstallOnCleanHostIsNoop(t *testing.T) {
	originalFootprint := windowsEnterpriseStandaloneFootprint
	originalRunner := windowsEnterpriseStandaloneRunner
	originalObserver := windowsEnterpriseStandaloneObserver
	t.Cleanup(func() {
		windowsEnterpriseStandaloneFootprint = originalFootprint
		windowsEnterpriseStandaloneRunner = originalRunner
		windowsEnterpriseStandaloneObserver = originalObserver
	})
	windowsEnterpriseStandaloneFootprint = func() (bool, error) { return false, nil }
	windowsEnterpriseStandaloneRunner = func(context.Context, *cobra.Command, string, []string) (windowsEnterpriseStandaloneRun, error) {
		return windowsEnterpriseStandaloneRun{}, errors.New("installer must not run on a clean host")
	}
	windowsEnterpriseStandaloneObserver = func(*enterprisestatus.Result, *windowsEnterpriseLifecycleOptions) string { return "" }
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	opts := &windowsEnterpriseLifecycleOptions{resolvedProfile: "standalone", jsonOutput: true}
	if err := runWindowsEnterpriseStandaloneAction(context.Background(), command, "uninstall", opts, `C:\x\install-enterprise.ps1`, nil); err != nil {
		t.Fatal(err)
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || !result.Noop || result.NoopReason != "not_installed" {
		t.Fatalf("result %+v", result)
	}
}

func TestWindowsEnterpriseStandaloneCLIUninstallUsesTransactionModule(t *testing.T) {
	originalFootprint := windowsEnterpriseStandaloneFootprint
	originalRunner := windowsEnterpriseStandaloneRunner
	t.Cleanup(func() {
		windowsEnterpriseStandaloneFootprint = originalFootprint
		windowsEnterpriseStandaloneRunner = originalRunner
	})
	windowsEnterpriseStandaloneFootprint = func() (bool, error) { return true, nil }
	var script string
	var args []string
	windowsEnterpriseStandaloneRunner = func(_ context.Context, _ *cobra.Command, path string, supplied []string) (windowsEnterpriseStandaloneRun, error) {
		script, args = path, append([]string(nil), supplied...)
		return windowsEnterpriseStandaloneRun{}, errors.New("stopped at the shared module boundary")
	}
	command := &cobra.Command{}
	command.SetOut(&bytes.Buffer{})
	command.SetErr(&bytes.Buffer{})
	opts := &windowsEnterpriseLifecycleOptions{resolvedProfile: "standalone", jsonOutput: true}
	installer := `C:\stage\install-enterprise.ps1`
	_ = runWindowsEnterpriseStandaloneAction(
		context.Background(), command, "uninstall", opts, installer,
		windowsEnterprisePowerShellArgs("uninstall", opts),
	)
	if script != installer || windowsEnterpriseInstallerAction(args) != "Uninstall" ||
		!containsString(args, "Standalone") {
		t.Fatalf("CLI uninstall bypassed the shared transaction module: script=%q args=%q", script, args)
	}
}

func TestWindowsEnterpriseEventMapping(t *testing.T) {
	for _, tc := range []struct {
		action string
		ok     bool
		noop   bool
		code   string
		id     uint32
		logged bool
	}{
		{action: "install", ok: true, id: 100, logged: true},
		{action: "upgrade", ok: true, id: 101, logged: true},
		{action: "repair", ok: true, id: 102, logged: true},
		{action: "uninstall", ok: true, id: 110, logged: true},
		{action: "ensure", ok: true, noop: true, id: 111, logged: true},
		{action: "ensure", ok: true, id: 112, logged: true},
		{action: "status", ok: true, logged: false},
		{action: "verify", ok: false, code: "not_ready", id: 120, logged: true},
		{action: "install", ok: false, code: "lifecycle_error", id: 130, logged: true},
		{action: "ensure", ok: false, code: "lifecycle_busy", id: 140, logged: true},
		{action: "install", ok: false, code: "powershell7_required", id: 150, logged: true},
	} {
		result := enterprisestatus.New(tc.action, "standalone", "windows", "1.4.0")
		result.Noop = tc.noop
		if tc.code != "" {
			result.AddError(tc.code, "x")
		}
		result.Finish("windows", 0)
		id, _, logged := windowsEnterpriseEventFor(result)
		if logged != tc.logged || id != tc.id {
			t.Fatalf("%+v: got id %d logged %t", tc, id, logged)
		}
	}
}

func TestValidateWindowsEnterpriseStandaloneHostRefusesEmulation(t *testing.T) {
	original := windowsEnterpriseNativeMachine
	t.Cleanup(func() { windowsEnterpriseNativeMachine = original })
	windowsEnterpriseNativeMachine = func() (uint16, error) { return 0xAA64, nil } // IMAGE_FILE_MACHINE_ARM64
	if err := validateWindowsEnterpriseStandaloneHost(); err == nil || !strings.HasPrefix(err.Error(), "unsupported_architecture:") {
		t.Fatalf("ARM64 host: %v", err)
	}
	windowsEnterpriseNativeMachine = func() (uint16, error) { return windowsImageFileMachineAMD64, nil }
	if err := validateWindowsEnterpriseStandaloneHost(); err != nil {
		t.Fatalf("x64 host: %v", err)
	}
}

func TestWindowsEnterpriseStderrCodeKeepsInstallerRefusals(t *testing.T) {
	for body, want := range map[string]string{
		"powershell7_required: the standalone enterprise lifecycle requires PowerShell 7\r\nAt line:1":    "powershell7_required: the standalone enterprise lifecycle requires PowerShell 7",
		"Exception: powershell_32bit_host: run the standalone enterprise lifecycle from a 64-bit process": "powershell_32bit_host: run the standalone enterprise lifecycle from a 64-bit process",
		"powershell_constrained_language: the standalone enterprise lifecycle compiles":                   "powershell_constrained_language: the standalone enterprise lifecycle compiles",
		"unrelated failure": "",
	} {
		if got := windowsEnterpriseStderrCode([]byte(body)); got != want {
			t.Fatalf("stderr %q: got %q, want %q", body, got, want)
		}
	}
	result := enterprisestatus.New("install", "standalone", "windows", "1.4.0")
	result.AddError(windowsEnterpriseMessageCode("powershell_constrained_language: requires FullLanguage (exit status 1)", "x"), "m")
	if result.Errors[0].Code != "powershell_constrained_language" {
		t.Fatalf("code %q", result.Errors[0].Code)
	}
}

func TestWindowsEnterpriseStandalonePreflightFailureIsSchemaTwo(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, nil)
	originalObserver := windowsEnterpriseStandaloneObserver
	t.Cleanup(func() { windowsEnterpriseStandaloneObserver = originalObserver })
	windowsEnterpriseStandaloneObserver = func(*enterprisestatus.Result, *windowsEnterpriseLifecycleOptions) string { return "" }
	for _, tc := range []struct {
		cause error
		code  string
		exit  int
	}{
		{windowsEnterpriseInvalidArguments("--trust-mode must be authenticode or hash_pinned"), "invalid_arguments", 1639},
		{errors.Join(errPowerShell7Required, errors.New("not registered")), "powershell7_required", 1603},
		{errors.New("profile_conflict: this host carries a secure_client enterprise deployment"), "profile_conflict", 1603},
	} {
		command := &cobra.Command{}
		var stdout bytes.Buffer
		command.SetOut(&stdout)
		err := writeWindowsEnterpriseStandalonePreflightFailure(command, "install", &windowsEnterpriseLifecycleOptions{jsonOutput: true}, tc.cause)
		if got := cliusage.ExitCode(err); got != tc.exit {
			t.Fatalf("%v: exit %d, want %d", tc.cause, got, tc.exit)
		}
		var result enterprisestatus.Result
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result.SchemaVersion != 2 || result.OK || len(result.Errors) != 1 || result.Errors[0].Code != tc.code || result.ExitCode != tc.exit {
			t.Fatalf("%v: result %+v", tc.cause, result)
		}
	}
}

// GAP-0181: an ensure or install refused for a config the gateway cannot load
// changed nothing, so its result describes the installed host as it is, not
// installed=false with every readiness flag false.
func TestWindowsEnterpriseConfigRefusalReportsTheInstalledHost(t *testing.T) {
	stub := &ensureStub{t: t, replies: []map[string]any{installedStatus("status")}}
	stub.install(t)
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	cause := fmt.Errorf("%w: %w", errWindowsEnterpriseInvalidArguments, errors.New("the gateway cannot load the config"))
	err := writeWindowsEnterpriseStandaloneConfigRefusal(context.Background(), command, "ensure", ensureTestOptions(), `C:\stage\install-enterprise.ps1`, cause)
	if cliusage.ExitCode(err) != 1639 || len(stub.calls) != 1 || !strings.EqualFold(stub.calls[0][1], "status") {
		t.Fatalf("exit %d, installer runs %q", cliusage.ExitCode(err), stub.calls)
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.OK || len(result.Errors) != 1 || result.Errors[0].Code != "invalid_arguments" ||
		!result.Installed || result.InstalledVersion != "1.4.0" || !result.Readiness.Gateway || !result.Readiness.Guardian {
		t.Fatalf("result = %+v", result)
	}
}

// GAP-0651: ensure on a host whose token or ACP credential folder another
// account can write names the folder with the exact commands, exits 1603 and
// runs nothing after the status probe; before it reported the host healthy.
func TestWindowsEnterpriseEnsureNamesARuntimeFolderAnotherAccountCanWrite(t *testing.T) {
	stub := &ensureStub{t: t, replies: []map[string]any{installedStatus("status")}}
	stub.install(t)
	refusal := `an untrusted principal can write or owns C:\ProgramData\Cisco\DefenseClaw\runtime\hooks: from an elevated prompt run icacls "C:\ProgramData\Cisco\DefenseClaw\runtime\hooks" /remove:g *S-1-5-32-545 and icacls "C:\ProgramData\Cisco\DefenseClaw\runtime\hooks" /setowner *S-1-5-32-544`
	windowsEnterpriseRuntimeFolderRefusal = func() string { return refusal }
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, ensureTestOptions(), `C:\stage\install-enterprise.ps1`)
	if got := cliusage.ExitCode(err); got != 1603 || len(stub.calls) != 1 {
		t.Fatalf("exit %d after %d installer runs (%v), want 1603 after the status probe only", got, len(stub.calls), err)
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.OK || len(result.Errors) != 1 || !strings.Contains(result.Errors[0].Message, "/remove:g *S-1-5-32-545") ||
		!strings.Contains(result.Errors[0].Message, "nothing was changed") {
		t.Fatalf("result %+v", result)
	}
}

// GAP-0723: Setup /install forwards a supplied config to this preflight.
// A connector Windows cannot enroll is a bad argument (1639), before the
// lifecycle can create a root or change hook wiring.
func TestWindowsEnterpriseInstallUnsupportedConnectorIsInvalidArguments(t *testing.T) {
	stub := &ensureStub{t: t, replies: []map[string]any{installedStatus("status")}}
	stub.install(t)
	previousSource, previousLayout := windowsEnterpriseStandaloneConfigSource, windowsEnterpriseStandaloneLayoutForPreflight
	t.Cleanup(func() {
		windowsEnterpriseStandaloneConfigSource, windowsEnterpriseStandaloneLayoutForPreflight = previousSource, previousLayout
	})
	windowsEnterpriseStandaloneConfigSource = func(string) error { return nil }
	windowsEnterpriseStandaloneLayoutForPreflight = func() (managed.StandaloneLayout, error) {
		return managed.StandaloneLayout{}, errors.New("no installed layout needed")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("guardrail:\n  connectors:\n    openhands: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := ensureTestOptions()
	opts.configPath = path
	opts.jsonOutput = true
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	refused, err := refuseWindowsEnterpriseStandaloneSuppliedConfig(context.Background(), command, "install", opts, `C:\stage\install-enterprise.ps1`)
	var result enterprisestatus.Result
	if decodeErr := json.Unmarshal(stdout.Bytes(), &result); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if !refused || cliusage.ExitCode(err) != 1639 || result.ExitCode != 1639 || result.OK ||
		len(result.Errors) != 1 || result.Errors[0].Code != "invalid_arguments" ||
		!strings.Contains(result.Errors[0].Message, "openhands") || len(stub.calls) != 1 || stub.calls[0][1] != "Status" {
		t.Fatalf("refused=%t err=%v result=%+v calls=%v", refused, err, result, stub.calls)
	}
}

// #1201 (GAP-0564 on Windows): the warnings of the installed host a config
// refusal reports, such as its security_incomplete advisory, are labelled as
// the running deployment's, so they do not read as the refused file's.
func TestWindowsEnterpriseConfigRefusalLabelsTheRunningDeploymentAdvisories(t *testing.T) {
	// The probe's report carries an advisory of the host.
	probe := installedStatus("status")
	probe["stale_lifecycle_journal_removed"] = "retire stopped at an untrusted folder"
	stub := &ensureStub{t: t, replies: []map[string]any{probe}}
	stub.install(t)
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	cause := fmt.Errorf("%w: %w", errWindowsEnterpriseInvalidArguments, errors.New("the gateway cannot load the config"))
	opts := ensureTestOptions()
	// An advisory the finish adds after the probe is labelled too: the
	// live refusal printed the finish's advisories unlabelled (GAP-0103).
	opts.localEnforcementEntriesIgnored = 2
	_ = writeWindowsEnterpriseStandaloneConfigRefusal(context.Background(), command, "ensure", opts, `C:\stage\install-enterprise.ps1`, cause)
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	labelled, finishLabelled := false, false
	var codes []string
	for _, warning := range result.Warnings {
		if !strings.HasPrefix(warning.Message, enterprisestatus.RunningDeploymentPrefix) {
			t.Fatalf("warning %s is not labelled as the running deployment's: %q", warning.Code, warning.Message)
		}
		codes = append(codes, warning.Code)
		labelled = labelled || warning.Code == "stale_lifecycle_journal_removed"
		finishLabelled = finishLabelled || warning.Code == config.LocalEnforcementEntriesIgnored
	}
	if !labelled || !finishLabelled || len(result.Errors) != 1 || strings.HasPrefix(result.Errors[0].Message, enterprisestatus.RunningDeploymentPrefix) {
		t.Fatalf("warnings %q (probe advisory labelled %v, finish advisory labelled %v), errors %+v", codes, labelled, finishLabelled, result.Errors)
	}
}

// GAP-0103: a config profile resolution found unparseable (a YAML syntax
// error) is refused with the gateway's reason it already has, after the
// status probe, so the refusal reports the running deployment like a refused
// config that parses: not the recorded deployment alone with
// health_not_checked, zero targets and no advisories.
func TestWindowsEnterpriseUnparseableConfigRefusalReportsTheRunningDeployment(t *testing.T) {
	stub := &ensureStub{t: t, replies: []map[string]any{installedStatus("status")}}
	stub.install(t)
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	opts := ensureTestOptions()
	opts.suppliedConfigRefusal = errors.New("the gateway cannot load bad.yaml at line 63: [yaml_syntax_invalid] invalid YAML")
	refused, err := refuseWindowsEnterpriseStandaloneSuppliedConfig(context.Background(), command, "ensure", opts, `C:\stage\install-enterprise.ps1`)
	if !refused || cliusage.ExitCode(err) != 1639 || len(stub.calls) != 1 || stub.calls[0][1] != "Status" {
		t.Fatalf("refused=%v exit %d, installer runs %q", refused, cliusage.ExitCode(err), stub.calls)
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.Installed || len(result.Errors) != 1 || result.Errors[0].Code != "invalid_arguments" ||
		!strings.Contains(result.Errors[0].Message, "yaml_syntax_invalid") ||
		windowsBundleHasCode(result.Warnings, windowsEnterpriseHealthNotChecked) {
		t.Fatalf("result %+v", result)
	}
	for _, warning := range result.Warnings {
		if !strings.HasPrefix(warning.Message, enterprisestatus.RunningDeploymentPrefix) {
			t.Fatalf("warning %s is not labelled as the running deployment's: %q", warning.Code, warning.Message)
		}
	}
}

// GAP-0537: a --config that does not exist is refused like one that does not
// parse, after the status probe, so the refusal reports the running
// deployment instead of health_not_checked and no enrollment. It stays a
// preflight failure (1603).
func TestWindowsEnterpriseMissingConfigRefusalReportsTheRunningDeployment(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentInstalled})
	// The running deployment enrolls one target.
	state := t.TempDir()
	layout := managed.StandaloneLayout{
		ConfigPath:      filepath.Join(state, "config.yaml"),
		ManifestPath:    filepath.Join(state, "targets.yaml"),
		DataDir:         filepath.Join(state, "runtime"),
		GuardianAuthDir: filepath.Join(state, "hook-guardian-state"),
	}
	if err := os.WriteFile(layout.ManifestPath, []byte("version: 1\ntargets:\n"+
		"  - {sid: S-1-12-1-1-2-3-1001, connector: cursor, enabled: true, deferred: true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	previousLayout := windowsEnterpriseHotConfigLayout
	t.Cleanup(func() { windowsEnterpriseHotConfigLayout = previousLayout })
	windowsEnterpriseHotConfigLayout = func() (managed.StandaloneLayout, error) { return layout, nil }
	opts := ensureTestOptions()
	opts.configPath = filepath.Join(t.TempDir(), "absent.yaml")
	if err := resolveWindowsEnterpriseLifecycleProfile("ensure", opts); err != nil || opts.suppliedConfigRefusal == nil {
		t.Fatalf("missing config: %v, deferred refusal %v", err, opts.suppliedConfigRefusal)
	}
	status := installedStatus("status")
	status["cursor_target_enabled"] = true
	stub := &ensureStub{t: t, replies: []map[string]any{status}}
	stub.install(t)
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	refused, err := refuseWindowsEnterpriseStandaloneSuppliedConfig(context.Background(), command, "ensure", opts, `C:\stage\install-enterprise.ps1`)
	if !refused || cliusage.ExitCode(err) != 1603 || len(stub.calls) != 1 || stub.calls[0][1] != "Status" {
		t.Fatalf("refused=%v exit %d, installer runs %q", refused, cliusage.ExitCode(err), stub.calls)
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.Installed || len(result.Errors) != 1 || result.Errors[0].Code != "preflight_failed" ||
		!strings.Contains(result.Errors[0].Message, "absent.yaml") ||
		windowsBundleHasCode(result.Warnings, windowsEnterpriseHealthNotChecked) {
		t.Fatalf("result %+v", result)
	}
	if result.Enrollment.Targets != 1 {
		t.Fatalf("enrollment %+v, want the running deployment's 1 target", result.Enrollment)
	}
	// The running deployment's advisory is reported, labelled as its own.
	if !windowsBundleHasCode(result.Warnings, "cursor_agent_prompt_hook_unavailable") {
		t.Fatalf("warnings %+v lack the running deployment's advisory", result.Warnings)
	}
	for _, warning := range result.Warnings {
		if !strings.HasPrefix(warning.Message, enterprisestatus.RunningDeploymentPrefix) {
			t.Fatalf("warning %s is not labelled as the running deployment's: %q", warning.Code, warning.Message)
		}
	}
}

// GAP-1433, GAP-0705: ensure, upgrade, and repair whose config is refused first recover a
// pending transaction with a repair that carries no sources, so the refusal
// reports the restored deployment instead of leaving the services stopped.
// Without a pending transaction only the refusal's status probe runs.
func TestWindowsEnterpriseConfigRefusalRecoversAPendingTransaction(t *testing.T) {
	configPath, _ := stubWindowsEnterpriseRulePackPreflight(t, func(string, string, string) error {
		return errors.New("a standard user can write to the pack")
	})
	originalPending := windowsEnterpriseStandaloneTransactionPending
	t.Cleanup(func() { windowsEnterpriseStandaloneTransactionPending = originalPending })
	for _, tc := range []struct {
		action  string
		pending bool
		runs    string
	}{
		{"ensure", true, "Repair Status"},
		{"upgrade", true, "Repair Status"},
		{"repair", true, "Recover Status"},
		{"ensure", false, "Status"},
		{"repair", false, "Status"},
	} {
		pending := tc.pending
		windowsEnterpriseStandaloneTransactionPending = func() bool { return pending }
		stub := &ensureStub{t: t, replies: []map[string]any{installedStatus("status")}}
		if pending {
			stub.replies = append([]map[string]any{installedStatus("repair")}, stub.replies...)
		}
		stub.install(t)
		command := &cobra.Command{}
		var stdout bytes.Buffer
		command.SetOut(&stdout)
		opts := ensureTestOptions()
		opts.configPath = configPath
		refused, err := refuseWindowsEnterpriseStandaloneSuppliedConfig(context.Background(), command, tc.action, opts, `C:\stage\install-enterprise.ps1`)
		var runs []string
		for _, call := range stub.calls {
			runs = append(runs, call[1])
		}
		if !refused || cliusage.ExitCode(err) != 1639 || strings.Join(runs, " ") != tc.runs ||
			(pending && strings.Contains(strings.Join(stub.calls[0], " "), configPath)) {
			t.Fatalf("%s pending=%v: refused=%v exit %d, installer runs %q", tc.action, pending, refused, cliusage.ExitCode(err), stub.calls)
		}
		var result enterprisestatus.Result
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if len(result.Errors) != 1 || result.Errors[0].Code != "invalid_arguments" || !result.Installed {
			t.Fatalf("%s pending=%v: result %+v", tc.action, pending, result)
		}
	}
	// An upgrade without CONFIG keeps config.yaml, but an interrupted older
	// transaction may have left a foreign candidate there. Its recovery owns
	// the first read of that file and restores the previous config.
	installed := filepath.Join(t.TempDir(), "config.yaml")
	foreign := "data_dir: /opt/cisco/defenseclaw/runtime\n" +
		strings.Replace(strings.Replace(standaloneGatewayCheckConfig, "config_version: 8", "config_version: 9", 1),
			"  rule_pack_dir: \"\"\n", "", 1)
	if err := os.WriteFile(installed, []byte(foreign), 0o600); err != nil {
		t.Fatal(err)
	}
	windowsEnterpriseStandaloneLayoutForPreflight = func() (managed.StandaloneLayout, error) {
		return managed.StandaloneLayout{
			GOOS: "windows", ConfigPath: installed, DataDir: filepath.Join(t.TempDir(), "runtime"),
			SecretsDir: filepath.Join(t.TempDir(), "secrets"), ServiceUser: `NT SERVICE\DefenseClawGateway`,
		}, nil
	}
	windowsEnterpriseStandaloneTransactionPending = func() bool { return false }
	if err := windowsEnterpriseStandaloneKeptConfigPreflight(); err == nil || !strings.Contains(err.Error(), "data_dir") {
		t.Fatalf("healthy upgrade did not refuse the foreign kept config: %v", err)
	}
	windowsEnterpriseStandaloneTransactionPending = func() bool { return true }
	if err := windowsEnterpriseStandaloneKeptConfigPreflight(); err != nil {
		t.Fatalf("upgrade with kept config refused before pending transaction recovery: %v", err)
	}
}

// On a host without the log folder the first run created it but still
// reported it missing, so a first install carried lifecycle_log_failed.
func TestWindowsEnterpriseLogDirectoryIsUsableOnFirstCreate(t *testing.T) {
	requireAdministratorTestToken(t, "the product writer, not the fixture, needs it: ensureWindowsEnterpriseLogDirectory creates the lifecycle log folder with its windowsEnterpriseLogSDDL descriptor (O:BA, an Administrators owner), which only an administrator token can set")
	directory := filepath.Join(t.TempDir(), "DefenseClaw")
	if err := ensureWindowsEnterpriseLogDirectory(directory); errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the log folder this call created is reported missing: %v", err)
	}
	if info, err := os.Stat(directory); err != nil || !info.IsDir() {
		t.Fatalf("the log folder was not created: %v", err)
	}
}

func TestWindowsEnterpriseLifecycleLogRotatesFiveGenerations(t *testing.T) {
	directory := t.TempDir()
	originalLimit := windowsEnterpriseLogLimit
	t.Cleanup(func() { windowsEnterpriseLogLimit = originalLimit })
	windowsEnterpriseLogLimit = 600
	for run := 0; run < 40; run++ {
		result := enterprisestatus.New("status", "standalone", "windows", "1.4.0")
		result.Finish("windows", 0)
		path, err := writeWindowsEnterpriseLifecycleLog(directory, result, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if path != filepath.Join(directory, windowsEnterpriseLogName) || result.LogPath != path {
			t.Fatalf("log path %q / %q", path, result.LogPath)
		}
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	want := []string{
		windowsEnterpriseLogName, windowsEnterpriseLogName + ".1", windowsEnterpriseLogName + ".2",
		windowsEnterpriseLogName + ".3", windowsEnterpriseLogName + ".4", windowsEnterpriseLastResult,
	}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("log files %q, want %q", names, want)
	}
	body, err := os.ReadFile(filepath.Join(directory, windowsEnterpriseLastResult))
	if err != nil {
		t.Fatal(err)
	}
	var last enterprisestatus.Result
	if err := json.Unmarshal(body, &last); err != nil || last.SchemaVersion != 2 || last.Action != "status" {
		t.Fatalf("last result %q: %v", body, err)
	}
}

func TestWindowsEnterpriseRecoveredFailedInstallIsRecognizedOnlyAlone(t *testing.T) {
	recovered := &windowsEnterpriseInstallerReport{
		Error: "Uninstall recovered a failed initial install; run Install to create a deployment",
	}
	if !windowsEnterpriseRecoveredFailedInstall(recovered) {
		t.Fatal("the rolled-back first install was not recognized")
	}
	for name, report := range map[string]*windowsEnterpriseInstallerReport{
		"ok":        {OK: true},
		"installed": {Installed: true, Error: recovered.Error},
		"pending":   {TransactionPending: true, Error: recovered.Error},
		"other":     {Errors: []string{recovered.Error, "service DefenseClawGateway failed to stop"}},
		"empty":     {},
	} {
		if windowsEnterpriseRecoveredFailedInstall(report) {
			t.Fatalf("%s report was treated as a recovered first install", name)
		}
	}
}

// Secure Client preflight documents keep their historical text exactly; only
// the standalone profile classifies --purge/--no-start misuse as invalid
// arguments (1639) and accepts --no-start with ensure.
func TestWindowsEnterpriseMisusePreflightKeepsSecureClientText(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, nil)
	originalObserver := windowsEnterpriseStandaloneObserver
	originalHost := windowsEnterpriseStandaloneHostValidator
	t.Cleanup(func() {
		windowsEnterpriseStandaloneObserver = originalObserver
		windowsEnterpriseStandaloneHostValidator = originalHost
	})
	windowsEnterpriseStandaloneObserver = func(*enterprisestatus.Result, *windowsEnterpriseLifecycleOptions) string { return "" }
	windowsEnterpriseStandaloneHostValidator = func() error { return nil }

	for _, tc := range []struct {
		name string
		opts windowsEnterpriseLifecycleOptions
		want string
	}{
		{"purge", windowsEnterpriseLifecycleOptions{purge: true, jsonOutput: true}, "--purge is valid only with enterprise windows uninstall"},
		{"no-start", windowsEnterpriseLifecycleOptions{noStart: true, jsonOutput: true}, "--no-start is valid only with install, upgrade, or repair"},
	} {
		t.Run("secure client "+tc.name, func(t *testing.T) {
			command := &cobra.Command{}
			var stdout bytes.Buffer
			command.SetOut(&stdout)
			opts := tc.opts
			if err := runWindowsEnterpriseLifecycle(context.Background(), command, "status", &opts); err == nil {
				t.Fatal("misuse accepted")
			}
			var report windowsEnterpriseLifecyclePreflightFailure
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatalf("decode %q: %v", stdout.String(), err)
			}
			if report.SchemaVersion != 1 || report.Error != tc.want || len(report.Errors) != 1 || report.Errors[0] != tc.want {
				t.Fatalf("Secure Client preflight changed: %+v", report)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		action string
		opts   windowsEnterpriseLifecycleOptions
	}{
		{"purge", "status", windowsEnterpriseLifecycleOptions{profile: "standalone", purge: true, jsonOutput: true}},
		{"no-start", "status", windowsEnterpriseLifecycleOptions{profile: "standalone", noStart: true, jsonOutput: true}},
	} {
		t.Run("standalone "+tc.name, func(t *testing.T) {
			command := &cobra.Command{}
			var stdout bytes.Buffer
			command.SetOut(&stdout)
			opts := tc.opts
			err := runWindowsEnterpriseLifecycle(context.Background(), command, tc.action, &opts)
			if got := cliusage.ExitCode(err); got != 1639 {
				t.Fatalf("exit %d (%v), want 1639", got, err)
			}
			var result enterprisestatus.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if len(result.Errors) != 1 || result.Errors[0].Code != "invalid_arguments" {
				t.Fatalf("result %+v", result)
			}
		})
	}
}

// ensureStub scripts the installer runs one ensure makes.
type ensureStub struct {
	t       *testing.T
	replies []map[string]any
	calls   [][]string
}

func (stub *ensureStub) install(t *testing.T) {
	t.Helper()
	originalRunner := windowsEnterpriseStandaloneRunner
	originalObserver := windowsEnterpriseStandaloneObserver
	originalDrift := windowsEnterpriseEnsureDriftDetector
	originalCompilerDrift := windowsEnterpriseConfirmedBundleCompilerDrift
	originalPolicy := windowsEnterprisePolicyDigest
	t.Cleanup(func() {
		windowsEnterpriseStandaloneRunner = originalRunner
		windowsEnterpriseStandaloneObserver = originalObserver
		windowsEnterpriseEnsureDriftDetector = originalDrift
		windowsEnterpriseConfirmedBundleCompilerDrift = originalCompilerDrift
		windowsEnterprisePolicyDigest = originalPolicy
	})
	originalHookRuntime := windowsEnterpriseHookRuntimeDir
	originalCopies := windowsEnterpriseRemoveReplacementCopies
	originalCowork := windowsEnterpriseCoworkEnsureDrift
	originalDataDir := windowsEnterpriseRepairDataDirBeforePlan
	t.Cleanup(func() {
		windowsEnterpriseHookRuntimeDir = originalHookRuntime
		windowsEnterpriseRemoveReplacementCopies = originalCopies
		windowsEnterpriseCoworkEnsureDrift = originalCowork
		windowsEnterpriseRepairDataDirBeforePlan = originalDataDir
	})
	windowsEnterpriseRepairDataDirBeforePlan = func() (string, string) { return "", "" }
	originalRuntimeFolders := windowsEnterpriseRuntimeFolderRefusal
	t.Cleanup(func() { windowsEnterpriseRuntimeFolderRefusal = originalRuntimeFolders })
	windowsEnterpriseRuntimeFolderRefusal = func() string { return "" }
	originalGuardianRepairs := windowsEnterpriseGuardianRepairsSinceLastRun
	t.Cleanup(func() { windowsEnterpriseGuardianRepairsSinceLastRun = originalGuardianRepairs })
	windowsEnterpriseGuardianRepairsSinceLastRun = func() []string { return nil }
	originalRuntimeState := windowsEnterpriseRuntimeFolderState
	t.Cleanup(func() { windowsEnterpriseRuntimeFolderState = originalRuntimeState })
	windowsEnterpriseRuntimeFolderState = func() (string, string, bool) { return "", "", false }
	// The host's real Cowork check stays out of scripted ensures; the
	// Cowork drift tests replace this after install.
	windowsEnterpriseCoworkEnsureDrift = func() (string, string) { return "", "" }
	windowsEnterpriseHookRuntimeDir = func() (string, error) { return "", nil }
	windowsEnterpriseRemoveReplacementCopies = func() []string { return nil }
	windowsEnterprisePolicyDigest = func(context.Context) ([]byte, error) { return nil, nil }
	windowsEnterpriseStandaloneObserver = func(*enterprisestatus.Result, *windowsEnterpriseLifecycleOptions) string { return "" }
	windowsEnterpriseEnsureDriftDetector = func(*windowsEnterpriseLifecycleOptions, string) (string, error) { return "", nil }
	windowsEnterpriseConfirmedBundleCompilerDrift = func(*windowsBundleRun) (bool, error) { return false, nil }
	windowsEnterpriseStandaloneRunner = func(_ context.Context, _ *cobra.Command, _ string, args []string) (windowsEnterpriseStandaloneRun, error) {
		stub.calls = append(stub.calls, args)
		if len(stub.replies) == 0 {
			stub.t.Fatalf("unexpected installer run %q", args)
		}
		reply := stub.replies[0]
		stub.replies = stub.replies[1:]
		body, _ := json.Marshal(reply)
		run := windowsEnterpriseStandaloneRun{Output: body}
		if ok, _ := reply["ok"].(bool); !ok {
			run.ExitCode = 1
		}
		return run, nil
	}
}

func ensureTestOptions() *windowsEnterpriseLifecycleOptions {
	return &windowsEnterpriseLifecycleOptions{
		profile: "standalone", resolvedProfile: "standalone", productVersion: "1.4.0", trustMode: "authenticode",
		gatewayBinary: `C:\stage\defenseclaw-gateway.exe`, acpBinary: `C:\stage\defenseclaw-acp.exe`,
		hookBinary: `C:\stage\defenseclaw-hook.exe`, hookGuardBinary: `C:\stage\defenseclaw-hook-guard.exe`, sensorHelperBinary: `C:\stage\defenseclaw-sensor-helper.exe`,
		policyCompiler: `C:\stage\policy_compiler.py`,
		configPath:     `C:\stage\config.yaml`, manifestPath: `C:\stage\targets.yaml`,
		noStart: true, jsonOutput: true,
	}
}

func installedStatus(action string) map[string]any {
	return map[string]any{
		"schema_version": 1, "ok": true, "action": action, "installed": true, "transaction_pending": false,
		"installed_version": "1.4.0", "gateway_ready": true, "guardian_ready": true, "errors": []string{},
	}
}

func TestWindowsEnterpriseConfirmedBundleVerifyFailureDetail(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report *windowsEnterpriseInstallerReport
		drift  string
		want   string
	}{
		{"verified ACL failure", &windowsEnterpriseInstallerReport{Installed: true, GatewayReady: true, Errors: []string{"managed ACL is invalid"}}, "", "managed ACL is invalid"},
		{"gateway unavailable", &windowsEnterpriseInstallerReport{Installed: true}, "", "the gateway is not ready"},
		{"pending transaction", &windowsEnterpriseInstallerReport{Installed: true, GatewayReady: true, TransactionPending: true}, "", "a lifecycle transaction is pending"},
		{"hook runtime permissions", &windowsEnterpriseInstallerReport{Installed: true, GatewayReady: true}, "machine policy summary ACL drift", "machine policy summary ACL drift"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := windowsEnterpriseVerifyFailureDetail(tc.report, tc.drift); got != tc.want {
				t.Fatalf("failure detail = %q, want %q", got, tc.want)
			}
		})
	}
}

// ensure's Status and Verify probes carry no mutation inputs: the installer
// refuses -NoStart, -Mode, and -Connector for them, and a refused probe must
// not be read as "not installed".
func TestWindowsEnterpriseEnsureProbesCarryNoMutationInputs(t *testing.T) {
	stub := &ensureStub{t: t, replies: []map[string]any{installedStatus("status"), installedStatus("verify")}}
	stub.install(t)
	opts := ensureTestOptions()
	opts.configPath, opts.manifestPath = "", ""
	opts.mode, opts.connector = "action", "codex"
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&bytes.Buffer{})
	if err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, opts, `C:\stage\install-enterprise.ps1`); err != nil {
		t.Fatalf("ensure on a compliant host: %v\n%s", err, stdout.String())
	}
	if len(stub.calls) != 2 {
		t.Fatalf("installer runs %q", stub.calls)
	}
	for _, args := range stub.calls {
		for _, forbidden := range []string{"-NoStart", "-Mode", "-Connector", "-Config", "-Manifest", "-GatewayBinary", "-HookBinary"} {
			if containsString(args, forbidden) {
				t.Fatalf("probe %s carries %s: %q", args[1], forbidden, args)
			}
		}
		if !containsString(args, "Standalone") || !containsString(args, "-ProductVersion") {
			t.Fatalf("probe lost its profile or trust arguments: %q", args)
		}
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || !result.Noop || result.NoopReason != "compliant" {
		t.Fatalf("result %+v", result)
	}

	// GAP-0573: a compliant ensure that put a drifted runtime folder ACL
	// back says so and is not a no-op.
	stub = &ensureStub{t: t, replies: []map[string]any{installedStatus("status"), installedStatus("verify")}}
	stub.install(t)
	windowsEnterpriseRepairDataDirBeforePlan = func() (string, string) {
		return `restored the access control of C:\ProgramData\Cisco\DefenseClaw\runtime, which had drifted (untrusted writer S-1-5-32-545)`, ""
	}
	stdout.Reset()
	if err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, opts, `C:\stage\install-enterprise.ps1`); err != nil {
		t.Fatalf("ensure after a runtime ACL repair: %v\n%s", err, stdout.String())
	}
	result = enterprisestatus.Result{}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Noop || result.NoopReason != "" || !strings.Contains(strings.Join(result.Changes, "\n"), `restored the access control of C:\ProgramData\Cisco\DefenseClaw\runtime`) {
		t.Fatalf("runtime ACL repair: result %+v", result)
	}
	// The guardian put it back first: ensure names that repair.
	stub = &ensureStub{t: t, replies: []map[string]any{installedStatus("status"), installedStatus("verify")}}
	stub.install(t)
	windowsEnterpriseGuardianRepairsSinceLastRun = func() []string {
		return []string{`C:\ProgramData\Cisco\DefenseClaw\runtime at 2026-11-05T03:40:24Z (untrusted principal S-1-5-32-545 has write access)`}
	}
	stdout.Reset()
	if err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, opts, `C:\stage\install-enterprise.ps1`); err != nil {
		t.Fatalf("ensure after a guardian repair: %v\n%s", err, stdout.String())
	}
	result = enterprisestatus.Result{}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Noop || !strings.Contains(fmt.Sprint(result.Warnings), "guardian_repaired_drift") {
		t.Fatalf("guardian repair: result %+v", result)
	}
	// REVIEW-2: the run's flag outlives a pass. The re-planned pass after a
	// concurrent install finds the drift already gone and must not make the
	// run a no-op or name the guardian repair twice.
	repaired := false
	passResult := newWindowsEnterpriseStandaloneResult("ensure", opts)
	noteWindowsEnterpriseEnsureDriftRepairs(passResult, &repaired, "")
	windowsEnterpriseGuardianRepairsSinceLastRun = func() []string { return nil }
	noteWindowsEnterpriseEnsureDriftRepairs(passResult, &repaired, "")
	windowsEnterpriseGuardianRepairsSinceLastRun = func() []string { return []string{"again"} }
	noteWindowsEnterpriseEnsureDriftRepairs(passResult, &repaired, "")
	count := 0
	for _, warning := range passResult.Warnings {
		if warning.Code == "guardian_repaired_drift" {
			count++
		}
	}
	if !repaired || count != 1 {
		t.Fatalf("drift flag across passes: repaired=%t guardian warnings=%d", repaired, count)
	}

	// The Enterprise Upgrade Lane race: the guardian put the drift back
	// during the status probe, just before it logged the repair, so the
	// repair before the plan found a canonical folder and the guardian log
	// had no line yet. The drift ensure saw at its start makes the run a
	// change, not a compliant no-op.
	stub = &ensureStub{t: t, replies: []map[string]any{installedStatus("status"), installedStatus("verify")}}
	stub.install(t)
	const runtimeDir = `C:\ProgramData\Cisco\DefenseClaw\runtime`
	stateCalls := 0
	windowsEnterpriseRuntimeFolderState = func() (string, string, bool) {
		stateCalls++
		if stateCalls == 1 {
			return runtimeDir, "extra entry S-1-5-32-545", false
		}
		return runtimeDir, "", true
	}
	stdout.Reset()
	if err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, opts, `C:\stage\install-enterprise.ps1`); err != nil {
		t.Fatalf("ensure after a silent guardian repair: %v\n%s", err, stdout.String())
	}
	result = enterprisestatus.Result{}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Noop || result.NoopReason != "" || !strings.Contains(strings.Join(result.Changes, "\n"),
		`the access control of `+runtimeDir+` had drifted (extra entry S-1-5-32-545) when ensure started and was put back while it ran`) {
		t.Fatalf("silent guardian repair: result %+v", result)
	}
	// Benign twin: a folder canonical at the start leaves a compliant
	// ensure a no-op.
	stub = &ensureStub{t: t, replies: []map[string]any{installedStatus("status"), installedStatus("verify")}}
	stub.install(t)
	windowsEnterpriseRuntimeFolderState = func() (string, string, bool) { return runtimeDir, "", true }
	stdout.Reset()
	if err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, opts, `C:\stage\install-enterprise.ps1`); err != nil {
		t.Fatalf("compliant ensure: %v\n%s", err, stdout.String())
	}
	result = enterprisestatus.Result{}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || !result.Noop || result.NoopReason != "compliant" || len(result.Changes) != 0 {
		t.Fatalf("compliant ensure with a canonical runtime folder: result %+v", result)
	}
}

// A compliant ensure runs the recorded Cursor correction once, and only after
// its Verify accepted the deployment (the repair's rule-pack preflight is
// TestWindowsEnsureRepairRefusesUnloadableRulePacksBeforeItStops).
func TestWindowsCompliantEnsureRunsRecordedCursorRepairOnce(t *testing.T) {
	originalPending, originalElevated := windowsEnterpriseCursorMigrationRepairPending, windowsEnterpriseIsElevated
	originalTransaction := windowsEnterpriseStandaloneTransactionPending
	t.Cleanup(func() {
		windowsEnterpriseCursorMigrationRepairPending, windowsEnterpriseIsElevated = originalPending, originalElevated
		windowsEnterpriseStandaloneTransactionPending = originalTransaction
	})
	stubWindowsEnterpriseRulePackPreflight(t, func(string, string, string) error { return nil })
	originalBuild := windowsEnterpriseStandaloneRulePackBuild
	t.Cleanup(func() { windowsEnterpriseStandaloneRulePackBuild = originalBuild })
	windowsEnterpriseStandaloneRulePackBuild = func(*config.Config) error { return nil }
	windowsEnterpriseStandaloneTransactionPending = func() bool { return false }
	windowsEnterpriseIsElevated = func() bool { return true }
	pending := true
	windowsEnterpriseCursorMigrationRepairPending = func() (bool, error) { return pending, nil }
	for _, tc := range []struct {
		calls []string
		noop  bool
	}{
		{calls: []string{"Status", "Verify", "Repair"}},
		{calls: []string{"Status", "Verify"}, noop: true},
	} {
		replies := make([]map[string]any, 0, len(tc.calls))
		for _, action := range tc.calls {
			replies = append(replies, installedStatus(strings.ToLower(action)))
		}
		stub := &ensureStub{t: t, replies: replies}
		stub.install(t)
		var stdout bytes.Buffer
		command := &cobra.Command{}
		command.SetOut(&stdout)
		opts := ensureTestOptions()
		opts.configPath, opts.manifestPath = "", ""
		if err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, opts, `C:\stage\install-enterprise.ps1`); err != nil {
			t.Fatal(err)
		}
		var calls []string
		for _, call := range stub.calls {
			calls = append(calls, call[1])
		}
		if !reflect.DeepEqual(calls, tc.calls) {
			t.Fatalf("installer calls %v, want %v", calls, tc.calls)
		}
		var result enterprisestatus.Result
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || !result.OK || result.Noop != tc.noop {
			t.Fatalf("ensure result %+v (%v)", result, err)
		}
		pending = false
	}
}

// Every repair ensure selects restarts the gateway on the installed config,
// so each one, the recorded Cursor correction included, is refused before
// anything stops when the gateway cannot load that config's rule packs
// (GAP-0672): the running gateway keeps its last good policy. Only Status and
// Verify run, with or without a supplied config.
func TestWindowsEnsureRepairRefusesUnloadableRulePacksBeforeItStops(t *testing.T) {
	originalPending, originalElevated := windowsEnterpriseCursorMigrationRepairPending, windowsEnterpriseIsElevated
	originalBuild, originalTransaction := windowsEnterpriseStandaloneRulePackBuild, windowsEnterpriseStandaloneTransactionPending
	t.Cleanup(func() {
		windowsEnterpriseCursorMigrationRepairPending, windowsEnterpriseIsElevated = originalPending, originalElevated
		windowsEnterpriseStandaloneRulePackBuild, windowsEnterpriseStandaloneTransactionPending = originalBuild, originalTransaction
	})
	stubWindowsEnterpriseRulePackPreflight(t, func(string, string, string) error { return nil })
	windowsEnterpriseStandaloneRulePackBuild = func(*config.Config) error {
		return errors.New("digest sha256:9760 does not match guardrail.custom_packs.acme.digest")
	}
	windowsEnterpriseStandaloneTransactionPending = func() bool { return false }
	windowsEnterpriseIsElevated = func() bool { return true }
	for _, tc := range []struct {
		name          string
		cursorPending bool
		verifyFails   bool
		withConfig    bool
	}{
		// A repair that supplies a config installs that config, whose own
		// preflight checks its packs; the packs only the installed config
		// selects do not block it (GAP-1194,
		// TestWindowsEnterpriseStandaloneRepairRulePackPreflight).
		{name: "recorded Cursor repair", cursorPending: true},
		{name: "failed verify with a recorded Cursor repair", cursorPending: true, verifyFails: true},
		{name: "failed verify", verifyFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			windowsEnterpriseCursorMigrationRepairPending = func() (bool, error) { return tc.cursorPending, nil }
			verify := installedStatus("verify")
			if tc.verifyFails {
				verify["ok"] = false
				verify["errors"] = []string{"managed ACL is invalid"}
			}
			stub := &ensureStub{t: t, replies: []map[string]any{installedStatus("status"), verify}}
			stub.install(t)
			var stdout bytes.Buffer
			command := &cobra.Command{}
			command.SetOut(&stdout)
			command.SetErr(&bytes.Buffer{})
			opts := ensureTestOptions()
			if !tc.withConfig {
				opts.configPath, opts.manifestPath = "", ""
			}
			err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, opts, `C:\stage\install-enterprise.ps1`)
			var calls []string
			for _, call := range stub.calls {
				calls = append(calls, call[1])
			}
			if !reflect.DeepEqual(calls, []string{"Status", "Verify"}) {
				t.Fatalf("installer calls %v, want Status and Verify only (no Repair)", calls)
			}
			if cliusage.ExitCode(err) == 0 {
				t.Fatalf("ensure = %v, want a failed exit", err)
			}
			var result enterprisestatus.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.OK || result.Noop || len(result.Errors) != 1 || result.Errors[0].Code != "preflight_failed" ||
				!strings.Contains(result.Errors[0].Message, "keeps its last good policy") {
				t.Fatalf("ensure result %+v, want the rule-pack refusal", result)
			}
		})
	}
}

func TestWindowsCursorRepairPlannerKeepsMigrationGuards(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	const key = "guardrail.connectors.cursor.hook_fail_mode"
	raw := []byte("config_version: 9\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\nguardrail:\n  mode: observe\n  connectors:\n    cursor:\n      hook_fail_mode: open\n")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	record := config.MigrationRecord{
		SchemaVersion: config.MigrationRecordSchemaVersion, FromVersion: 8, ToVersion: 9, Actor: "lifecycle",
		MigratedAt:   "2026-09-01T00:00:00Z",
		SourceSHA256: strings.Repeat("c", 64), ResultSHA256: configwrite.SHA256Hex(raw),
		Moved: []config.MigrationMove{{Source: "config", From: key, To: key, Value: "open"}},
	}
	if err := config.WriteMigrationRecord(path, record); err != nil {
		t.Fatal(err)
	}
	previousLayout, previousBundle := windowsEnterpriseHotConfigLayout, managedStandaloneBundleCurrent
	t.Cleanup(func() {
		windowsEnterpriseHotConfigLayout, managedStandaloneBundleCurrent = previousLayout, previousBundle
	})
	windowsEnterpriseHotConfigLayout = func() (managed.StandaloneLayout, error) {
		return managed.StandaloneLayout{ConfigPath: path}, nil
	}
	managedStandaloneBundleCurrent = func() (bool, error) { return false, nil }
	if pending, err := windowsEnterpriseCursorMigrationRepairPending(); err != nil || !pending {
		t.Fatalf("proven migration not planned: %v, %v", pending, err)
	}
	managedStandaloneBundleCurrent = func() (bool, error) { return true, nil }
	if pending, err := windowsEnterpriseCursorMigrationRepairPending(); err != nil || pending {
		t.Fatalf("bundle config planned for repair: %v, %v", pending, err)
	}
	managedStandaloneBundleCurrent = func() (bool, error) { return false, nil }
	if err := os.WriteFile(path, append(raw, '#'), 0o600); err != nil {
		t.Fatal(err)
	}
	if pending, err := windowsEnterpriseCursorMigrationRepairPending(); err != nil || pending {
		t.Fatalf("changed config planned for repair: %v, %v", pending, err)
	}
}

// GAP-0211: an elevated ensure that finds the deployment compliant asks its
// Verify (and only its Verify) to collect old managed runtime generations. It
// stays a no-op, keeps naming each per-user folder that is still untrusted,
// says how many copies it removed, and reports a collect that could not run
// as an informational warning. A standard account's ensure asks for nothing.
func TestWindowsEnterpriseCompliantEnsureCollectsOldRuntimeGenerations(t *testing.T) {
	const skipped = "claudecode generations of SID S-1-5-21-1-2-3-1119 (HOST\\lane): enterprise hooks: " +
		windowsEnterpriseUntrustedUserFolderText + `: enterprise hooks: managed Windows DACL on C:\Users\lane\.defenseclaw\hooks has 8 ACEs, expected 7`
	for _, tc := range []struct {
		name        string
		elevated    bool
		verify      map[string]any
		wantCollect bool
		wantWarning string
		wantChange  string
	}{
		{
			name: "still untrusted", elevated: true, wantCollect: true,
			verify:      map[string]any{"lifecycle_retire_skipped": []string{skipped}, "lifecycle_generations_collected": 3},
			wantWarning: windowsEnterpriseUntrustedUserFolderCode,
			wantChange:  "removed 3 old DefenseClaw hook runtime copies",
		},
		{
			name: "collect could not run", elevated: true, wantCollect: true,
			verify:      map[string]any{"lifecycle_collect_error": "lifecycle lock is held by another DefenseClaw lifecycle"},
			wantWarning: windowsEnterpriseGenerationsNotCollectedCode,
		},
		{name: "standard account", elevated: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &ensureStub{t: t}
			stub.install(t)
			originalElevated := windowsEnterpriseIsElevated
			t.Cleanup(func() { windowsEnterpriseIsElevated = originalElevated })
			windowsEnterpriseIsElevated = func() bool { return tc.elevated }
			verify := installedStatus("verify")
			for key, value := range tc.verify {
				verify[key] = value
			}
			replies := []map[string]any{installedStatus("status"), verify}
			requested := map[string]bool{}
			windowsEnterpriseStandaloneRunner = func(ctx context.Context, _ *cobra.Command, _ string, args []string) (windowsEnterpriseStandaloneRun, error) {
				requested[windowsEnterpriseInstallerAction(args)] = windowsEnterpriseCollectGenerationsRequested(ctx)
				reply := replies[0]
				replies = replies[1:]
				body, _ := json.Marshal(reply)
				return windowsEnterpriseStandaloneRun{Output: body}, nil
			}
			command := &cobra.Command{}
			var stdout bytes.Buffer
			command.SetOut(&stdout)
			command.SetErr(&bytes.Buffer{})
			if err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, ensureTestOptions(), `C:\stage\install-enterprise.ps1`); err != nil {
				t.Fatalf("ensure on a compliant host: %v\n%s", err, stdout.String())
			}
			if requested["Status"] || requested["Verify"] != tc.wantCollect {
				t.Fatalf("collect requested %v, want only the Verify to ask (%v)", requested, tc.wantCollect)
			}
			var result enterprisestatus.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if !result.OK || !result.Noop || result.NoopReason != "compliant" || len(result.Errors) != 0 {
				t.Fatalf("result %+v, want an ok compliant no-op", result)
			}
			found := tc.wantWarning == ""
			for _, warning := range result.Warnings {
				if warning.Code == tc.wantWarning {
					found = true
				}
			}
			if !found {
				t.Fatalf("warnings %+v, want %s", result.Warnings, tc.wantWarning)
			}
			if tc.wantWarning == windowsEnterpriseUntrustedUserFolderCode && !strings.Contains(stdout.String(), `HOST\\lane`) {
				t.Fatalf("the warning does not name the account: %s", stdout.String())
			}
			changed := tc.wantChange == ""
			for _, change := range result.Changes {
				if strings.Contains(change, tc.wantChange) && tc.wantChange != "" {
					changed = true
				}
			}
			if !changed {
				t.Fatalf("changes %q, want %q", result.Changes, tc.wantChange)
			}
		})
	}
}

func TestWindowsEnterpriseEnsureRefusesToPlanFromAFailedProbe(t *testing.T) {
	refusal := "DefenseClaw enterprise installer rejected its module before import: Authenticode signature is not valid (NotSigned)"
	stub := &ensureStub{t: t, replies: []map[string]any{
		{"schema_version": 1, "ok": false, "action": "status", "error": refusal, "errors": []string{refusal}},
	}}
	stub.install(t)
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&bytes.Buffer{})
	err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, ensureTestOptions(), `C:\stage\install-enterprise.ps1`)
	if got := cliusage.ExitCode(err); got != 1603 {
		t.Fatalf("exit %d (%v), want 1603", got, err)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("ensure ran the installer after a failed probe: %q", stub.calls)
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.OK || len(result.Errors) != 1 || result.Errors[0].Code != "status_failed" || !strings.Contains(result.Errors[0].Message, "NotSigned") {
		t.Fatalf("result %+v", result)
	}
}

func TestWindowsEnterpriseEnsureRecordOwnerMismatchNamesRecovery(t *testing.T) {
	record := `C:\ProgramData\Cisco\DefenseClaw\install\deployment.json`
	refusal := "managed path owner/group do not match the exact canonical descriptor after ACL replacement: " + record
	stub := &ensureStub{t: t, replies: []map[string]any{
		{"schema_version": 1, "ok": false, "action": "status", "error": refusal, "errors": []string{refusal}},
	}}
	stub.install(t)
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&bytes.Buffer{})
	err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, ensureTestOptions(), `C:\stage\install-enterprise.ps1`)
	if got := cliusage.ExitCode(err); got != 1603 {
		t.Fatalf("exit %d (%v), want 1603", got, err)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("ensure ran the installer after a failed probe: %q", stub.calls)
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.OK || len(result.Errors) != 1 || result.Errors[0].Code != "status_failed" {
		t.Fatalf("result %+v", result)
	}
	for _, want := range []string{
		record, "inspect the deployment record owner", "restore its expected owner",
		windowsEnterpriseSetupCommand("/uninstall", "FORCE=1", "PURGE=1", "JSON=1"), windowsEnterpriseSetupCommand("/ensure", "CONFIG=<config.yaml>", "JSON=1"), managed.WindowsSetupSource,
	} {
		if !strings.Contains(result.Errors[0].Message, want) {
			t.Fatalf("error %q does not name %q", result.Errors[0].Message, want)
		}
	}
}

func TestWindowsEnterpriseEnsureTimesOutAndRestoresServiceStartModes(t *testing.T) {
	previousTimeout := windowsEnterpriseEnsureTimeout
	previousRestore := windowsEnterpriseRestoreStartModes
	windowsEnterpriseEnsureTimeout = 30 * time.Millisecond
	t.Cleanup(func() {
		windowsEnterpriseEnsureTimeout = previousTimeout
		windowsEnterpriseRestoreStartModes = previousRestore
	})
	stub := &ensureStub{t: t}
	stub.install(t)
	restored := false
	windowsEnterpriseRestoreStartModes = func(report *windowsEnterpriseInstallerReport) error {
		restored = true
		if report.ServiceStartModes["DefenseClawGateway"] != "auto" ||
			report.ServiceStartModes["DefenseClawHookGuardian"] != "auto" ||
			report.ServiceStartModes["DefenseClawHookEnumerator"] != "auto" {
			t.Fatalf("lost service startup preimage: %+v", report.ServiceStartModes)
		}
		return errors.New("SCM refused startup-mode restore")
	}
	windowsEnterpriseStandaloneRunner = func(ctx context.Context, _ *cobra.Command, _ string, args []string) (windowsEnterpriseStandaloneRun, error) {
		if windowsEnterpriseInstallerAction(args) == "Status" {
			body, err := json.Marshal(map[string]any{
				"schema_version": 1, "ok": true, "action": "status", "installed": true,
				"transaction_pending": true, "gateway_service": "DefenseClawGateway",
				"guardian_service": "DefenseClawHookGuardian", "enumerator_service": "DefenseClawHookEnumerator",
				"service_start_modes": map[string]string{
					"DefenseClawGateway": "auto", "DefenseClawHookGuardian": "auto", "DefenseClawHookEnumerator": "auto",
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			return windowsEnterpriseStandaloneRun{Output: body}, nil
		}
		select {
		case <-ctx.Done():
			return windowsEnterpriseStandaloneRun{}, fmt.Errorf("lifecycle_timeout: repair exceeded ensure deadline: %w", ctx.Err())
		case <-time.After(250 * time.Millisecond):
			return windowsEnterpriseStandaloneRun{}, errors.New("installer did not receive an ensure deadline")
		}
	}
	command := &cobra.Command{}
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&bytes.Buffer{})
	started := time.Now()
	err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, ensureTestOptions(), `C:\stage\install-enterprise.ps1`)
	if elapsed := time.Since(started); elapsed >= 200*time.Millisecond {
		t.Fatalf("ensure exceeded its deadline: %s", elapsed)
	}
	if cliusage.ExitCode(err) != 1603 || !restored {
		t.Fatalf("ensure error = %v, restored = %v", err, restored)
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Errors) == 0 || result.Errors[0].Code != "lifecycle_timeout" {
		t.Fatalf("ensure result lacks timeout diagnostic: %+v", result.Errors)
	}
	if len(result.Errors) < 2 || result.Errors[1].Code != "startup_mode_restore_failed" ||
		!strings.Contains(result.Errors[1].Message, "SCM refused startup-mode restore") {
		t.Fatalf("ensure JSON lacks failed restore: %+v", result.Errors)
	}
}

// A bundle refusal that a retry of the same delivery cannot get past exits
// 1603 even with the bundle_apply_failed after it; a transient cause keeps
// 1618, so the MDM retries only what can still succeed.
func TestWindowsBundleApplyFailureExitFollowsItsCause(t *testing.T) {
	for _, tc := range []struct {
		cause string
		want  int
	}{
		{"fleet_setup_required", enterprisestatus.WindowsExitFailure},
		{"bundle_config_validation_failed", enterprisestatus.WindowsExitFailure},
		{"bundle_install_options_changed", enterprisestatus.WindowsExitFailure},
		{"bundle_hot_apply_unavailable", enterprisestatus.WindowsExitBusy},
		{"bundle_policy_not_adopted", enterprisestatus.WindowsExitBusy},
		{string(enterprisebundle.CodeNotConfirmed), enterprisestatus.WindowsExitBusy},
		{"lifecycle_busy", enterprisestatus.WindowsExitBusy},
	} {
		result := &enterprisestatus.Result{}
		result.AddError(tc.cause, "cause")
		result.AddError("bundle_apply_failed", "the policy bundle apply did not complete")
		if got := windowsEnterpriseFailureCodeFor(result); got != tc.want {
			t.Errorf("%s then bundle_apply_failed exits %d, want %d", tc.cause, got, tc.want)
		}
	}
}

// A pending-transaction repair that ends with a report, even a failed one,
// made its own decision about the services: a recovery that could not
// reactivate the restored release leaves it stopped and disabled on purpose.
// Only an installer that ended without a report (timed out or killed) has
// its startup modes put back.
func TestWindowsEnterpriseEnsureFailedRepairReportKeepsServiceStartModes(t *testing.T) {
	stub := &ensureStub{t: t}
	stub.install(t)
	previousRestore := windowsEnterpriseRestoreStartModes
	t.Cleanup(func() { windowsEnterpriseRestoreStartModes = previousRestore })
	windowsEnterpriseRestoreStartModes = func(*windowsEnterpriseInstallerReport) error {
		t.Fatal("a repair that returned its report had its service startup modes restored")
		return nil
	}
	repairs := 0
	windowsEnterpriseStandaloneRunner = func(_ context.Context, _ *cobra.Command, _ string, args []string) (windowsEnterpriseStandaloneRun, error) {
		reply := map[string]any{
			"schema_version": 1, "ok": true, "action": "status", "installed": true,
			"transaction_pending": true, "installed_version": "1.4.0", "gateway_service": "DefenseClawGateway",
			"service_start_modes": map[string]string{"DefenseClawGateway": "auto"},
		}
		run := windowsEnterpriseStandaloneRun{}
		if windowsEnterpriseInstallerAction(args) == "Repair" {
			repairs++
			reply = map[string]any{
				"schema_version": 1, "ok": false, "action": "repair", "transaction_pending": true,
				"error": "the restored release could not be reactivated", "errors": []string{"the restored release could not be reactivated"},
			}
			run.ExitCode = 1
		}
		body, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		run.Output = body
		return run, nil
	}
	command := &cobra.Command{}
	command.SetOut(&bytes.Buffer{})
	command.SetErr(&bytes.Buffer{})
	err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, ensureTestOptions(), `C:\stage\install-enterprise.ps1`)
	if err == nil || repairs != 1 {
		t.Fatalf("ensure error = %v after %d repairs, want a failed repair", err, repairs)
	}
}

func TestParseWindowsEnterpriseInstallerReportMarksStatelessFailures(t *testing.T) {
	for _, body := range []string{
		`{"schema_version":1,"ok":false,"action":"status","error":"x","errors":["x"]}`,
		// A refused standalone repair carries its recovery evidence, not the
		// deployment state.
		`{"schema_version":1,"ok":false,"action":"repair","transaction_pending":false,"error":"x","errors":["x"]}`,
	} {
		failure, err := parseWindowsEnterpriseInstallerReport([]byte(body))
		if err != nil || !failure.probeFailed {
			t.Fatalf("failure document %s: %+v, %v", body, failure, err)
		}
	}
	for _, body := range []string{
		`{"schema_version":1,"ok":false,"action":"status","installed":false,"transaction_pending":false,"errors":[]}`,
		`{"schema_version":1,"ok":true,"action":"status","installed":false,"transaction_pending":false,"errors":[]}`,
	} {
		report, err := parseWindowsEnterpriseInstallerReport([]byte(body))
		if err != nil || report.probeFailed {
			t.Fatalf("%s: %+v, %v", body, report, err)
		}
	}
}

// Two ensure runs overlap on a clean device: this one planned Install from a
// stale status and the lifecycle then found the host installed. It re-plans
// once instead of reporting a failed install on a healthy host.
func TestWindowsEnterpriseEnsureReplansAfterLosingAnInstallRace(t *testing.T) {
	absent := map[string]any{"schema_version": 1, "ok": true, "action": "status", "installed": false, "transaction_pending": false, "errors": []string{}}
	already := "DefenseClaw enterprise mode is already installed; use Upgrade or Repair"
	stub := &ensureStub{t: t, replies: []map[string]any{
		absent,
		{"schema_version": 1, "ok": false, "action": "install", "error": already, "errors": []string{already}},
		installedStatus("status"),
		installedStatus("verify"),
	}}
	stub.install(t)
	opts := ensureTestOptions()
	opts.noStart = false
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&bytes.Buffer{})
	if err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, opts, `C:\stage\install-enterprise.ps1`); err != nil {
		t.Fatalf("ensure after a lost install race: %v\n%s", err, stdout.String())
	}
	if len(stub.calls) != 4 || stub.calls[1][1] != "Install" || stub.calls[3][1] != "Verify" {
		t.Fatalf("installer runs %q", stub.calls)
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || !result.Noop || len(result.Errors) != 0 {
		t.Fatalf("result %+v", result)
	}
	found := false
	for _, warning := range result.Warnings {
		found = found || warning.Code == "concurrent_install"
	}
	if !found {
		t.Fatalf("warnings %+v", result.Warnings)
	}

	// A second loss is reported, not retried forever; the result reads the
	// deployment state with one status probe.
	stub = &ensureStub{t: t, replies: []map[string]any{
		absent,
		{"schema_version": 1, "ok": false, "action": "install", "error": already, "errors": []string{already}},
		absent,
		{"schema_version": 1, "ok": false, "action": "install", "error": already, "errors": []string{already}},
		installedStatus("status"),
	}}
	stub.install(t)
	stdout.Reset()
	err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, ensureTestOptions(), `C:\stage\install-enterprise.ps1`)
	if got := cliusage.ExitCode(err); got != 1603 || len(stub.calls) != 5 || stub.calls[4][1] != "Status" {
		t.Fatalf("exit %d after %d runs (%v)", got, len(stub.calls), err)
	}
}

// A standalone root a standard user created first cannot hold a deployment:
// ensure plans Install (which moves the tree aside) instead of failing every
// retry, and uninstall does not count the tree as a DefenseClaw footprint.
func TestWindowsEnterpriseEnsurePlansInstallOverASquattedRoot(t *testing.T) {
	original := windowsEnterpriseEnsureDriftDetector
	windowsEnterpriseEnsureDriftDetector = func(*windowsEnterpriseLifecycleOptions, string) (string, error) { return "", nil }
	t.Cleanup(func() { windowsEnterpriseEnsureDriftDetector = original })
	squat := `root_squatted: C:\ProgramData\Cisco is owned by S-1-5-21-1-2-3-1001, not an administrator; no DefenseClaw deployment can use it.`
	status, err := parseWindowsEnterpriseInstallerReport([]byte(`{"schema_version":1,"ok":false,"action":"status","error":` + strconvQuote(squat) + `,"errors":[` + strconvQuote(squat) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	opts := ensureTestOptions()
	plan, err := planWindowsEnterpriseEnsure(status, opts, `C:\stage\install-enterprise.ps1`)
	if err != nil || plan.Action != "install" || plan.Reason != "root_squatted" {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	opts.configPath = ""
	if _, err := planWindowsEnterpriseEnsure(status, opts, `C:\stage\install-enterprise.ps1`); err == nil || !strings.Contains(err.Error(), "requires --config") {
		t.Fatalf("squatted host without a config: %v", err)
	}
	// Any other stateless failure is still refused.
	other, _ := parseWindowsEnterpriseInstallerReport([]byte(`{"schema_version":1,"ok":false,"action":"status","error":"untrusted ancestor owner S-1-5-21-1-2-3-1001 can replace managed content through: C:\\ProgramData\\Cisco"}`))
	if _, err := planWindowsEnterpriseEnsure(other, ensureTestOptions(), `C:\stage\install-enterprise.ps1`); err == nil {
		t.Fatal("planned from a failed probe")
	}
}

// A deployment record or attestation another account can change makes the
// status probe fail with untrusted_record. Setup, which carries the payload,
// plans a repair that keeps the changed file aside and writes it again; the
// installed CLI, which carries none, refuses with the same text (GAP-0602).
func TestWindowsEnterpriseEnsurePlansARepairForAChangedRecord(t *testing.T) {
	original := windowsEnterpriseEnsureDriftDetector
	windowsEnterpriseEnsureDriftDetector = func(*windowsEnterpriseLifecycleOptions, string) (string, error) { return "", nil }
	t.Cleanup(func() { windowsEnterpriseEnsureDriftDetector = original })
	refusal := `untrusted_record: C:\ProgramData\Cisco\DefenseClaw\install\deployment.json can be changed by the account S-1-5-32-545, so Setup does not trust what is in it and changed nothing.`
	status, err := parseWindowsEnterpriseInstallerReport([]byte(`{"schema_version":1,"ok":false,"action":"status","error":` + strconvQuote(refusal) + `,"errors":[` + strconvQuote(refusal) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planWindowsEnterpriseEnsure(status, ensureTestOptions(), `C:\stage\install-enterprise.ps1`)
	if err != nil || plan.Action != "repair" || plan.Reason != "untrusted_record" {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	if code := windowsEnterpriseMessageCode(refusal, ""); code != "untrusted_record" {
		t.Fatalf("code %q", code)
	}
	// The installed CLI carries no payload: it refuses, naming the repair.
	bare := &windowsEnterpriseLifecycleOptions{}
	if _, err := planWindowsEnterpriseEnsure(status, bare, `C:\stage\install-enterprise.ps1`); err == nil || !strings.Contains(err.Error(), "untrusted_record: ") {
		t.Fatalf("a run without a payload planned past a changed record: %v", err)
	}
}

func TestWindowsEnterpriseFootprintIgnoresUserCreatedPaths(t *testing.T) {
	original := windowsEnterpriseFootprintOwner
	t.Cleanup(func() { windowsEnterpriseFootprintOwner = original })
	user, _ := windows.StringToSid("S-1-5-21-1111111111-2222222222-3333333333-1001")
	administrators, _ := windows.StringToSid("S-1-5-32-544")
	system, _ := windows.StringToSid("S-1-5-18")
	for _, tc := range []struct {
		owner *windows.SID
		err   error
		want  bool
	}{
		{owner: user, want: true},
		{owner: administrators, want: false},
		{owner: system, want: false},
		{err: windows.ERROR_ACCESS_DENIED, want: false},
	} {
		windowsEnterpriseFootprintOwner = func(string) (*windows.SID, error) { return tc.owner, tc.err }
		if got := windowsEnterpriseFootprintUserCreated(`C:\ProgramData\Cisco\DefenseClaw`); got != tc.want {
			t.Fatalf("owner %v err %v: user-created %t, want %t", tc.owner, tc.err, got, tc.want)
		}
	}
	windowsEnterpriseFootprintOwner = original
	path := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if owner, err := windowsEnterpriseFootprintOwner(path); err != nil || owner == nil || !owner.IsValid() {
		t.Fatalf("read owner: %v, %v", owner, err)
	}
}

func strconvQuote(value string) string {
	body, _ := json.Marshal(value)
	return string(body)
}

// GAP-1119: a repair that keeps an installed config.yaml which does not parse
// says so in a sentence with the line, and names the Setup run that heals
// it; the Go type the reader decodes into stays out of the message.
func TestWindowsEnterpriseUnparseableInstalledConfigMessage(t *testing.T) {
	stateRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(stateRoot, "etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateRoot, "etc", "config.yaml"), []byte("this is not YAML, only a sentence\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := readWindowsEnterpriseConfiguredTrust("repair", &windowsEnterpriseLifecycleOptions{stateRoot: stateRoot})
	if err == nil || !strings.Contains(err.Error(), "does not parse at line 1 (it holds text where a mapping of keys is expected)") ||
		!strings.Contains(err.Error(), windowsEnterpriseSetupCommand("/ensure", "CONFIG=<config.yaml>", "JSON=1")) || !strings.Contains(err.Error(), managed.WindowsSetupSource) ||
		strings.Contains(err.Error(), "struct {") {
		t.Fatalf("err = %v", err)
	}
}

// enterprise.trust in the supplied config is enforced for the standalone
// profile: it fills unset flags, and a disagreement with a flag is refused.
func TestWindowsEnterpriseConfigTrustIsApplied(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, nil)
	dir := t.TempDir()
	signerA, signerB := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	write := func(name, trust string) string {
		path := filepath.Join(dir, name)
		body := "deployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\n" + trust
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	signers := write("signers.yaml", "  trust:\n    mode: authenticode\n    allowed_signers: ["+strings.ToUpper(signerA)+", "+signerB+"]\n")
	pinned := write("pinned.yaml", "  trust:\n    mode: hash_pinned\n")
	for _, tc := range []struct {
		name        string
		opts        windowsEnterpriseLifecycleOptions
		wantErr     string
		wantMode    string
		wantSigners []string
	}{
		{name: "config signers pin authenticode", opts: windowsEnterpriseLifecycleOptions{configPath: signers}, wantMode: "authenticode", wantSigners: []string{signerA, signerB}},
		{name: "matching flag signers", opts: windowsEnterpriseLifecycleOptions{configPath: signers, allowedSigners: []string{signerB, signerA}}, wantMode: "authenticode", wantSigners: []string{signerB, signerA}},
		{name: "conflicting flag signers", opts: windowsEnterpriseLifecycleOptions{configPath: signers, allowedSigners: []string{signerA}}, wantErr: "conflicts with enterprise.trust.allowed_signers"},
		// The unsigned Setup always passes --trust-mode hash_pinned; a
		// config that requires authenticode refuses it and says how to
		// resolve it.
		{name: "unsigned Setup under an authenticode config", opts: windowsEnterpriseLifecycleOptions{configPath: signers, trustMode: "hash_pinned", payloadManifest: `C:\m.json`}, wantErr: "use a signed Setup or set enterprise.trust.mode hash_pinned"},
		// hash_pinned, like an unset mode, admits the unsigned payload by its
		// pins and still verifies a signed payload by its signature.
		{name: "signed run under a hash_pinned config", opts: windowsEnterpriseLifecycleOptions{configPath: pinned, trustMode: "authenticode"}, wantMode: "authenticode"},
		{name: "no flag under a hash_pinned config", opts: windowsEnterpriseLifecycleOptions{configPath: pinned}, wantMode: "authenticode"},
		{name: "unsigned Setup under a hash_pinned config", opts: windowsEnterpriseLifecycleOptions{configPath: pinned, trustMode: "hash_pinned", payloadManifest: `C:\m.json`}, wantMode: "hash_pinned"},
		{name: "unknown mode", opts: windowsEnterpriseLifecycleOptions{configPath: write("mode.yaml", "  trust:\n    mode: signed\n")}, wantErr: "enterprise.trust.mode"},
		{name: "malformed signer", opts: windowsEnterpriseLifecycleOptions{configPath: write("signer.yaml", "  trust:\n    allowed_signers: [abc]\n")}, wantErr: "not a SHA-256 certificate thumbprint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := tc.opts
			err := resolveWindowsEnterpriseLifecycleProfile("install", &opts)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !errors.Is(err, errWindowsEnterpriseInvalidArguments) {
					t.Fatalf("err = %v, want invalid arguments %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if opts.trustMode != tc.wantMode || (tc.wantSigners != nil && !reflect.DeepEqual(opts.allowedSigners, tc.wantSigners)) {
				t.Fatalf("trust %q signers %q", opts.trustMode, opts.allowedSigners)
			}
			if tc.wantSigners != nil && windowsEnterpriseArgValue(windowsEnterprisePowerShellArgs("install", &opts), "-AllowedSigners") != strings.Join(tc.wantSigners, ",") {
				t.Fatal("configured signers did not reach the installer")
			}
		})
	}
	// A Secure Client config is untouched by trust keys.
	secureClient := filepath.Join(dir, "secure-client.yaml")
	if err := os.WriteFile(secureClient, []byte("deployment_mode: managed_enterprise\nenterprise:\n  trust:\n    mode: hash_pinned\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := &windowsEnterpriseLifecycleOptions{configPath: secureClient}
	before := windowsEnterprisePowerShellArgs("install", opts)
	if err := resolveWindowsEnterpriseLifecycleProfile("install", opts); err != nil || opts.resolvedProfile != "secure_client" {
		t.Fatalf("Secure Client config: %q, %v", opts.resolvedProfile, err)
	}
	if after := windowsEnterprisePowerShellArgs("install", opts); !reflect.DeepEqual(before, after) {
		t.Fatalf("Secure Client arguments changed: %q -> %q", before, after)
	}

	// Without a payload manifest the installer re-admits a hash-pinned
	// deployment's payload by its recorded pins and keeps it hash-pinned, even
	// when --trust-mode is omitted or authenticode. mode authenticode therefore
	// refuses a mutation over such a deployment before any change, as it refuses
	// --trust-mode hash_pinned, whether the config is supplied or installed.
	t.Run("recorded hash-pinned deployment", func(t *testing.T) {
		stubWindowsEnterpriseDeployments(t, map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentInstalled})
		recorded := "hash_pinned"
		stubWindowsEnterpriseRecordedTrust(t, &recorded)
		dir := t.TempDir()
		authenticode := writeWindowsEnterpriseTrustConfig(t, dir, "authenticode.yaml", "  trust:\n    mode: authenticode\n")
		hashPinned := writeWindowsEnterpriseTrustConfig(t, dir, "hash.yaml", "  trust:\n    mode: hash_pinned\n")
		unset := writeWindowsEnterpriseTrustConfig(t, dir, "unset.yaml", "")
		refused := func(t *testing.T, action string, opts *windowsEnterpriseLifecycleOptions) {
			t.Helper()
			err := resolveWindowsEnterpriseLifecycleProfile(action, opts)
			if err == nil || !errors.Is(err, errWindowsEnterpriseInvalidArguments) ||
				!strings.Contains(err.Error(), "is hash_pinned") ||
				!strings.Contains(err.Error(), `install\deployment.json`) {
				t.Fatalf("%s: err = %v, want the recorded hash_pinned trust refused as invalid arguments", action, err)
			}
		}
		accepted := func(t *testing.T, action string, opts *windowsEnterpriseLifecycleOptions) {
			t.Helper()
			if err := resolveWindowsEnterpriseLifecycleProfile(action, opts); err != nil {
				t.Fatalf("%s: %v", action, err)
			}
		}

		for _, action := range []string{"install", "upgrade", "repair", "ensure"} {
			refused(t, action, &windowsEnterpriseLifecycleOptions{configPath: authenticode})
			refused(t, action, &windowsEnterpriseLifecycleOptions{configPath: authenticode, trustMode: "authenticode"})
		}
		// Read-only actions and uninstall bring no payload.
		for _, action := range []string{"status", "verify", "uninstall"} {
			accepted(t, action, &windowsEnterpriseLifecycleOptions{configPath: authenticode})
		}
		// A config that admits the hash-pinned deployment keeps working.
		accepted(t, "ensure", &windowsEnterpriseLifecycleOptions{configPath: hashPinned})
		accepted(t, "ensure", &windowsEnterpriseLifecycleOptions{configPath: unset})

		// The installed config applies to a remediation run without --config.
		windowsEnterpriseInstalledConfigPath = func() (string, error) { return authenticode, nil }
		refused(t, "ensure", &windowsEnterpriseLifecycleOptions{profile: "standalone"})
		refused(t, "repair", &windowsEnterpriseLifecycleOptions{profile: "standalone"})

		// An Authenticode deployment, or none recorded, is not refused.
		for _, trust := range []string{"authenticode", ""} {
			recorded = trust
			accepted(t, "ensure", &windowsEnterpriseLifecycleOptions{profile: "standalone"})
			accepted(t, "ensure", &windowsEnterpriseLifecycleOptions{configPath: authenticode})
		}
	})
}

// After a repair finished a pending transaction, a follow-up status probe
// that cannot read the host leaves the completed repair as the result.
func TestWindowsEnterpriseEnsureKeepsARepairWhenTheFollowUpProbeFails(t *testing.T) {
	pending := installedStatus("status")
	pending["transaction_pending"] = true
	refusal := "DefenseClaw enterprise installer rejected its module before import: transient"
	stub := &ensureStub{t: t, replies: []map[string]any{
		pending,
		installedStatus("repair"),
		{"schema_version": 1, "ok": false, "action": "status", "error": refusal, "errors": []string{refusal}},
	}}
	stub.install(t)
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&bytes.Buffer{})
	opts := ensureTestOptions()
	opts.noStart = false
	if err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, opts, `C:\stage\install-enterprise.ps1`); err != nil {
		t.Fatalf("ensure: %v\n%s", err, stdout.String())
	}
	if len(stub.calls) != 3 || stub.calls[1][1] != "Repair" {
		t.Fatalf("installer runs %q", stub.calls)
	}
}

// The marker's TrustMode describes the deployment, not the run's request:
// the MDM scripts demand an Authenticode signature on the installed CLI
// when it reads authenticode.
func TestWindowsEnterpriseMarkerTrustModeFollowsTheDeployment(t *testing.T) {
	for _, tc := range []struct {
		name, requested, recorded, want string
	}{
		{"recorded hash_pinned wins over the authenticode default", "authenticode", "hash_pinned", "hash_pinned"},
		{"recorded authenticode wins over a hash_pinned request", "hash_pinned", "authenticode", "authenticode"},
		{"recorded value is normalized", "authenticode", " Hash_Pinned ", "hash_pinned"},
		{"no record falls back to the request", "hash_pinned", "", "hash_pinned"},
		{"an unrecognized record falls back to the request", "hash_pinned", "signed", "hash_pinned"},
		{"nothing known is authenticode", "", "", "authenticode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := &windowsEnterpriseLifecycleOptions{trustMode: tc.requested, deploymentTrustMode: tc.recorded}
			if got := windowsEnterpriseMarkerTrustMode(opts); got != tc.want {
				t.Fatalf("marker TrustMode = %q, want %q", got, tc.want)
			}
		})
	}
	if got := windowsEnterpriseMarkerTrustMode(nil); got != "authenticode" {
		t.Fatalf("nil options: %q", got)
	}
}

// The installed CLI (Remediate-Fix, Add/Remove Programs, an administrator)
// runs ensure and repair with no --trust-mode, which defaults to
// authenticode. On a hash-pinned deployment the marker it rewrites after a
// successful run must stay hash_pinned, or every later detect, remediation
// and uninstall refuses the unsigned CLI with untrusted_install.
func TestWindowsEnterpriseInstalledCLIKeepsAHashPinnedMarker(t *testing.T) {
	pinned := func(action string) map[string]any {
		reply := installedStatus(action)
		reply["trust_mode"] = "hash_pinned"
		return reply
	}
	failedVerify := pinned("verify")
	failedVerify["ok"] = false
	failedVerify["gateway_ready"] = false
	failedVerify["errors"] = []string{"gateway is not ready"}
	for _, tc := range []struct {
		name     string
		action   string
		replies  []map[string]any
		wantRuns []string
	}{
		{name: "compliant ensure", action: "ensure", replies: []map[string]any{pinned("status"), pinned("verify")}, wantRuns: []string{"Status", "Verify"}},
		{name: "ensure repairs a failed verify", action: "ensure", replies: []map[string]any{pinned("status"), failedVerify, pinned("repair")}, wantRuns: []string{"Status", "Verify", "Repair"}},
		{name: "repair", action: "repair", replies: []map[string]any{pinned("repair")}, wantRuns: []string{"Repair"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &ensureStub{t: t, replies: tc.replies}
			stub.install(t)
			markerTrust := ""
			windowsEnterpriseStandaloneObserver = func(result *enterprisestatus.Result, opts *windowsEnterpriseLifecycleOptions) string {
				if result.OK && result.Installed {
					markerTrust = windowsEnterpriseMarkerTrustMode(opts)
				}
				return ""
			}
			command := &cobra.Command{}
			var stdout bytes.Buffer
			command.SetOut(&stdout)
			command.SetErr(&bytes.Buffer{})
			opts := &windowsEnterpriseLifecycleOptions{
				profile: "standalone", resolvedProfile: "standalone", productVersion: "1.4.0",
				trustMode: "authenticode", jsonOutput: true,
			}
			script := `C:\stage\install-enterprise.ps1`
			var err error
			if tc.action == "ensure" {
				err = runWindowsEnterpriseStandaloneEnsure(context.Background(), command, opts, script)
			} else {
				err = runWindowsEnterpriseStandaloneAction(context.Background(), command, tc.action, opts, script, windowsEnterprisePowerShellArgs(tc.action, opts))
			}
			if err != nil {
				t.Fatalf("%s: %v\n%s", tc.action, err, stdout.String())
			}
			var runs []string
			for _, call := range stub.calls {
				runs = append(runs, call[1])
			}
			if !reflect.DeepEqual(runs, tc.wantRuns) {
				t.Fatalf("installer runs %q, want %q", runs, tc.wantRuns)
			}
			if markerTrust != "hash_pinned" {
				t.Fatalf("marker TrustMode after %s = %q, want hash_pinned", tc.name, markerTrust)
			}
		})
	}
}

// A committed uninstall that could not act as some users (signed out, or not
// run as LocalSystem) says which DefenseClaw per-user registrations stay. A
// malformed forwarded value never hides the lifecycle's report.
func TestWindowsEnterpriseUninstallReportsTheUserRegistrationsItLeft(t *testing.T) {
	warnings := func(line string) []enterprisestatus.Message {
		t.Helper()
		report, err := parseWindowsEnterpriseInstallerReport([]byte(line))
		if err != nil {
			t.Fatalf("parse %s: %v", line, err)
		}
		result := enterprisestatus.New("uninstall", "standalone", "windows", "test")
		applyWindowsEnterpriseInstallerReport(result, nil, report, windowsEnterpriseStandaloneRun{})
		if len(result.Errors) != 0 {
			t.Fatalf("errors = %+v", result.Errors)
		}
		return result.Warnings
	}
	const base = `{"schema_version":1,"ok":true,"action":"Uninstall","installed":false,"transaction_pending":false`
	sid := "S-1-5-21-1000000000-2000000000-3000000000-1017"

	got := warnings(base + `,"user_registrations_removed":1,"user_registrations_pending":["devin/` + sid + `","hermes/` + sid +
		`"],"user_registrations_failed":["per-user registrations were not removed: requires the LocalSystem guardian service"]}`)
	// GAP-1568: no removal was attempted, so there is one warning, not a
	// second "removing ... failed" that repeats it.
	if len(got) != 1 || got[0].Code != "user_registrations_pending" {
		t.Fatalf("warnings = %+v", got)
	}
	// GAP-1074: the warning groups the registrations by account, says the
	// run was not LocalSystem, and names the next step.
	if !strings.Contains(got[0].Message, "2 user connector registration(s) because this uninstall did not run as LocalSystem") ||
		!strings.Contains(got[0].Message, sid+": devin, hermes") ||
		!strings.Contains(got[0].Message, windowsEnterpriseSetupCommand("/ensure")+" and then "+windowsEnterpriseSetupCommand("/uninstall")+", both as LocalSystem") ||
		!strings.Contains(got[0].Message, managed.WindowsSetupSource) {
		t.Fatalf("warnings = %+v", got)
	}
	// A removal that was attempted and failed is still reported.
	attempted := warnings(base + `,"user_registrations_pending":["amp/` + sid + `"],"user_registrations_failed":["kiro/` + sid +
		`: C:\\Users\\alice\\.kiro\\hooks\\defenseclaw.json still holds DefenseClaw's hook"]}`)
	if len(attempted) != 2 || attempted[1].Code != "user_registrations_failed" ||
		!strings.Contains(attempted[1].Message, `defenseclaw.json still holds`) ||
		// GAP-1932: a failed removal names a next step.
		!strings.Contains(attempted[1].Message, "remove the named DefenseClaw entries from those files as that user, or run "+windowsEnterpriseSetupCommand("/ensure")+" and then "+windowsEnterpriseSetupCommand("/uninstall")) {
		t.Fatalf("attempted-failure warnings = %+v", attempted)
	}
	failedReport, err := parseWindowsEnterpriseInstallerReport([]byte(base + `,"user_registrations_failed":["claudecode/` + sid + `: settings still holds DefenseClaw's hook"]}`))
	if err != nil {
		t.Fatal(err)
	}
	failedPurge := enterprisestatus.New("uninstall", "standalone", "windows", "test")
	applyWindowsEnterpriseInstallerReport(failedPurge, &windowsEnterpriseLifecycleOptions{purge: true}, failedReport, windowsEnterpriseStandaloneRun{})
	if len(failedPurge.Errors) != 1 || failedPurge.Errors[0].Code != "user_registrations_failed" {
		t.Fatalf("failed hook purge errors = %+v", failedPurge.Errors)
	}
	if code := failedPurge.Finish("windows", windowsEnterpriseFailureCodeFor(failedPurge)); failedPurge.OK || code == 0 {
		t.Fatalf("failed hook purge finished ok=%t exit %d", failedPurge.OK, code)
	}
	signedOut := warnings(base + `,"user_registrations_pending":["amp/` + sid + `"],"user_registrations_failed":[]}`)
	if len(signedOut) != 1 || !strings.Contains(signedOut[0].Message, "because those accounts had no active (connected) session (signed out, or signed in with a disconnected session)") {
		t.Fatalf("signed-out warnings = %+v", signedOut)
	}
	if labels := windowsEnterpriseRegistrationsByAccount([]string{"amp/S-1-5-18", "kiro/S-1-5-18", "orphan"}); len(labels) != 2 ||
		!strings.HasSuffix(labels[0], "SYSTEM (S-1-5-18): amp, kiro") || labels[1] != "orphan" {
		t.Fatalf("labels by account = %q", labels)
	}

	if got := warnings(base + `,"user_registrations_removed":2,"user_registrations_pending":[],"user_registrations_failed":[]}`); len(got) != 0 {
		t.Fatalf("a complete cleanup warned: %+v", got)
	}
	// A purge names the per-user folder each enrolled account keeps.
	purged, err := parseWindowsEnterpriseInstallerReport([]byte(base + `,"user_state_remaining":["alice (` + sid + `): C:\\Users\\alice\\.defenseclaw"]}`))
	if err != nil {
		t.Fatal(err)
	}
	purge := enterprisestatus.New("uninstall", "standalone", "windows", "test")
	applyWindowsEnterpriseInstallerReport(purge, &windowsEnterpriseLifecycleOptions{purge: true}, purged, windowsEnterpriseStandaloneRun{})
	if len(purge.Errors) != 1 || purge.Errors[0].Code != "per_user_state_remaining" ||
		!strings.Contains(purge.Errors[0].Message, `alice (`+sid+`): C:\Users\alice\.defenseclaw`) {
		t.Fatalf("purge errors = %+v", purge.Errors)
	}
	if code := purge.Finish("windows", windowsEnterpriseFailureCodeFor(purge)); purge.OK || code == 0 {
		t.Fatalf("incomplete purge finished ok=%t exit %d", purge.OK, code)
	}
	// GAP-1111: a purge that did not run as LocalSystem left every enrolled
	// account's data, so it fails and names the LocalSystem rerun.
	notSystem, err := parseWindowsEnterpriseInstallerReport([]byte(base + `,"user_state_remaining":["alice (` + sid + `): C:\\Users\\alice\\.defenseclaw: the uninstall did not run as LocalSystem"]}`))
	if err != nil {
		t.Fatal(err)
	}
	failed := enterprisestatus.New("uninstall", "standalone", "windows", "test")
	applyWindowsEnterpriseInstallerReport(failed, &windowsEnterpriseLifecycleOptions{purge: true}, notSystem, windowsEnterpriseStandaloneRun{})
	if len(failed.Errors) != 1 || failed.Errors[0].Code != "per_user_state_remaining" || len(failed.Warnings) != 0 ||
		!strings.Contains(failed.Errors[0].Message, "--purge did not run as LocalSystem") ||
		!strings.Contains(failed.Errors[0].Message, windowsEnterpriseLocalSystemRemedy("/uninstall PURGE=1")) ||
		!strings.HasSuffix(failed.Errors[0].Message, `Accounts: alice (`+sid+`): C:\Users\alice\.defenseclaw`) {
		t.Fatalf("not-LocalSystem purge: errors %+v warnings %+v", failed.Errors, failed.Warnings)
	}
	if code := failed.Finish("windows", windowsEnterpriseFailureCodeFor(failed)); failed.OK || code == 0 {
		t.Fatalf("not-LocalSystem purge finished ok=%t exit %d", failed.OK, code)
	}
	// GAP-2231: a signed-out account whose data and binaries went keeps only
	// its user Path entry: the documented warning, not a failed purge.
	signedOutPath, err := parseWindowsEnterpriseInstallerReport([]byte(base + `,"user_state_purged":["` + sid + `: C:\\Users\\carol\\.defenseclaw"],` +
		`"user_state_remaining":["` + sid + `: C:\\Users\\carol\\.defenseclaw: ` + strings.ReplaceAll(windowsManagedHooksSignedOutPathEntryReason, `\`, `\\`) + `"]}`))
	if err != nil {
		t.Fatal(err)
	}
	pathKept := enterprisestatus.New("uninstall", "standalone", "windows", "test")
	applyWindowsEnterpriseInstallerReport(pathKept, &windowsEnterpriseLifecycleOptions{purge: true}, signedOutPath, windowsEnterpriseStandaloneRun{})
	if len(pathKept.Errors) != 0 || len(pathKept.Warnings) != 1 || pathKept.Warnings[0].Code != "per_user_state_remaining" ||
		!strings.Contains(pathKept.Warnings[0].Message, "signed-out enrolled account(s)") ||
		!strings.HasSuffix(pathKept.Warnings[0].Message, `Accounts: `+sid+`: C:\Users\carol\.defenseclaw`) {
		t.Fatalf("signed-out Path entry purge: errors %+v warnings %+v", pathKept.Errors, pathKept.Warnings)
	}
	if code := pathKept.Finish("windows", windowsEnterpriseFailureCodeFor(pathKept)); !pathKept.OK || code != 0 {
		t.Fatalf("signed-out Path entry purge finished ok=%t exit %d", pathKept.OK, code)
	}
	// A purge names each account whose data and binaries went.
	gone, err := parseWindowsEnterpriseInstallerReport([]byte(base + `,"user_state_purged":["bob (` + sid + `): C:\\Users\\bob\\.defenseclaw"]}`))
	if err != nil {
		t.Fatal(err)
	}
	done := enterprisestatus.New("uninstall", "standalone", "windows", "test")
	applyWindowsEnterpriseInstallerReport(done, &windowsEnterpriseLifecycleOptions{purge: true}, gone, windowsEnterpriseStandaloneRun{})
	if len(done.Warnings) != 0 || len(done.Changes) != 1 ||
		!strings.Contains(done.Changes[0], `removed all DefenseClaw per-user data of bob (`+sid+`): C:\Users\bob\.defenseclaw`) ||
		!strings.Contains(done.Changes[0], `.local\bin`) {
		t.Fatalf("purged accounts: changes %+v warnings %+v", done.Changes, done.Warnings)
	}
	// GAP-1734: an uninstall names the machine folders it could not remove,
	// with or without --purge (the MDM default uninstall has none).
	machine, err := parseWindowsEnterpriseInstallerReport([]byte(base + `,"machine_state_remaining":["C:\\ProgramData\\DefenseClaw-PowerShell-` +
		strings.Repeat("a", 32) + `: access denied"]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, purge := range []bool{true, false} {
		left := enterprisestatus.New("uninstall", "standalone", "windows", "test")
		applyWindowsEnterpriseInstallerReport(left, &windowsEnterpriseLifecycleOptions{purge: purge}, machine, windowsEnterpriseStandaloneRun{})
		if len(left.Errors) != 0 || len(left.Warnings) != 1 || left.Warnings[0].Code != "machine_state_remaining" ||
			!strings.Contains(left.Warnings[0].Message, `the uninstall could not remove 1 DefenseClaw machine folder(s)`) ||
			!strings.Contains(left.Warnings[0].Message, `C:\ProgramData\DefenseClaw-PowerShell-`+strings.Repeat("a", 32)+`: access denied`) {
			t.Fatalf("machine leftovers (purge %v): errors %+v warnings %+v", purge, left.Errors, left.Warnings)
		}
	}
	// Two cleanup steps can report the same selector retained for another
	// deployment. It is not a removal failure and must appear only once.
	selector := `C:\\Program Files\\OpenAI\\Codex\\.defenseclaw-managed-runtime-selector.state: kept: it also holds runtime selections of another DefenseClaw deployment (1 target(s)); that deployment's uninstall removes them`
	mixed := warnings(base + `,"machine_state_remaining":["` + selector + `","` + selector + `","C:\\ProgramData\\DefenseClaw-PowerShell-x: access denied"]}`)
	if len(mixed) != 2 || mixed[0].Code != "machine_state_remaining" || mixed[1].Code != "machine_state_kept" ||
		!strings.Contains(mixed[0].Message, "could not remove 1 DefenseClaw machine folder(s)") ||
		strings.Contains(mixed[0].Message, "selector") ||
		!strings.Contains(mixed[1].Message, "kept 1 DefenseClaw machine file(s) or folder(s) on purpose") ||
		strings.Count(mixed[1].Message, "runtime-selector.state") != 1 {
		t.Fatalf("kept selector reported twice or as a failure: %+v", mixed)
	}
	if only := warnings(base + `,"machine_state_remaining":["` + selector + `","` + selector + `"]}`); len(only) != 1 ||
		only[0].Code != "machine_state_kept" || strings.Contains(only[0].Message, "could not remove") {
		t.Fatalf("a kept selector alone: %+v", only)
	}
	// A link a purge kept is named once, and only as kept (GAP-0773): the files
	// behind it are not "could not remove", and a kept folder below it is not
	// named again. A failure elsewhere is still reported.
	const keptLink = `: kept: a link sits here; DefenseClaw does not follow, change or remove it`
	linked := warnings(base + `,"machine_state_remaining":[` +
		`"C:\\Program Files\\ClaudeCode\\managed-settings.d\\90-defenseclaw.json: reparse points are not allowed in managed path: C:\\Program Files\\ClaudeCode",` +
		`"C:\\Program Files\\ClaudeCode\\managed-settings.d` + keptLink + `",` +
		`"C:\\Program Files\\ClaudeCode` + keptLink + `",` +
		`"C:\\Program Files\\ClaudeCode\\managed-settings.d\\.defenseclaw-managed-hooks.state: reparse points are not allowed in managed path: C:\\Program Files\\ClaudeCode",` +
		`"C:\\ProgramData\\OpenAI\\Codex` + keptLink + `",` +
		`"C:\\ProgramData\\DefenseClaw-PowerShell-x: access denied"]}`)
	if len(linked) != 2 || linked[0].Code != "machine_state_remaining" || linked[1].Code != "machine_state_kept" ||
		strings.Contains(linked[0].Message, "ClaudeCode") || strings.Contains(linked[0].Message, "Codex") ||
		!strings.Contains(linked[0].Message, "could not remove 1 DefenseClaw machine folder(s)") ||
		!strings.Contains(linked[1].Message, "kept 2 DefenseClaw machine file(s) or folder(s) on purpose") ||
		strings.Count(linked[1].Message, `a link sits here`) != 2 || strings.Contains(linked[1].Message, "managed-settings.d") ||
		strings.Count(linked[1].Message, `rmdir "C:\Program Files\ClaudeCode"`) != 1 ||
		strings.Count(linked[1].Message, `rmdir "C:\ProgramData\OpenAI\Codex"`) != 1 {
		t.Fatalf("a kept link listed twice, or as a failure: %+v", linked)
	}
	// The Codex entry carries the longer reason (the policy behind the link
	// was not checked) and is still one kept item.
	codex := warnings(base + `,"machine_state_remaining":["C:\\ProgramData\\OpenAI\\Codex: ` + windowsEnterpriseCodexKeptLinkReason + `"]}`)
	if len(codex) != 1 || codex[0].Code != "machine_state_kept" ||
		!strings.Contains(codex[0].Message, "may still name the DefenseClaw hook binary") {
		t.Fatalf("the Codex kept link: %+v", codex)
	}
	// The same link met first by a psm1 purge step (the short reason) is still
	// named with the longer Codex reason.
	for _, link := range []string{`C:\\ProgramData\\OpenAI\\Codex`, `C:\\ProgramData\\OpenAI`} {
		short := warnings(base + `,"machine_state_remaining":["` + link + keptLink + `"]}`)
		if len(short) != 1 || short[0].Code != "machine_state_kept" ||
			!strings.Contains(short[0].Message, "may still name the DefenseClaw hook binary") {
			t.Fatalf("the Codex link %s met by a purge step: %+v", link, short)
		}
	}
	other := warnings(base + `,"machine_state_remaining":["C:\\ProgramData\\Cursor` + keptLink + `"]}`)
	if len(other) != 1 || strings.Contains(other[0].Message, "hook binary") {
		t.Fatalf("a non-Codex kept link got the Codex reason: %+v", other)
	}
	if got := warnings(base + `}`); len(got) != 0 {
		t.Fatalf("a report without the cleanup fields warned: %+v", got)
	}
	if got := warnings(base + `,"user_registrations_pending":"amp/` + sid + `","user_registrations_failed":{"value":["x"],"Count":1}}`); len(got) != 1 ||
		!strings.Contains(got[0].Message, "1 user connector registration(s)") {
		t.Fatalf("lenient decoding: %+v", got)
	}

	many := make([]string, 25)
	for index := range many {
		many[index] = strconvQuote("opencode/" + sid + "-" + string(rune('a'+index)))
	}
	if got := warnings(base + `,"user_registrations_pending":[` + strings.Join(many, ",") + `]}`); len(got) != 1 ||
		!strings.Contains(got[0].Message, "25 user connector") || !strings.HasSuffix(got[0].Message, "; and 5 more") {
		t.Fatalf("bounded list: %+v", got)
	}
}

// A failed lifecycle that left its transaction pending names the exact
// recovery command, states a permission failure plainly (the internal detail
// stays in a lifecycle_diagnostic warning), and records which gateway the
// recovery ran and why.
func TestWindowsEnterpriseFailedLifecycleNamesTheRecoveryStep(t *testing.T) {
	// The host's own API listener is not part of this report.
	previousListeners := windowsEnterpriseAPIListeners
	t.Cleanup(func() { windowsEnterpriseAPIListeners = previousListeners })
	windowsEnterpriseAPIListeners = func(string, int) ([]daemon.Listener, error) { return nil, nil }
	internalDetail := `managed Windows DACL on C:\Users\alice\.defenseclaw\hooks has 2 ACEs, expected 7`
	failure := `managed-hook lifecycle snapshot retire failed: retire amp managed runtime generations for SID S-1-5-21-1-2-3-1017: ` + internalDetail
	document, err := json.Marshal(map[string]any{
		"schema_version": 1, "ok": false, "action": "repair",
		"error": failure, "errors": []string{failure},
		"transaction_pending": true,
		"recovery_gateway_refusal": map[string]string{
			"action": "retire", "code": "not_local_system", "message": "recovery runs the Setup gateway only as LocalSystem",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err := parseWindowsEnterpriseInstallerReport(document)
	if err != nil {
		t.Fatal(err)
	}
	result := enterprisestatus.New("ensure", "standalone", "windows", "1.0.42")
	opts := &windowsEnterpriseLifecycleOptions{configPath: `C:\Staging\config.yaml`}
	applyWindowsEnterpriseInstallerReport(result, opts, report, windowsEnterpriseStandaloneRun{ExitCode: 1})
	if !result.TransactionPending || len(result.Errors) != 1 {
		t.Fatalf("result = %+v", result)
	}
	message := result.Errors[0].Message
	for _, want := range []string{
		`the permissions on C:\Users\alice\.defenseclaw\hooks are not the ones DefenseClaw set`,
		"Next step: run the same Setup as LocalSystem",
		`& '.\DefenseClawSetup-Enterprise-Standalone-x64.exe' /ensure CONFIG=C:\Staging\config.yaml JSON=1`,
		managed.WindowsSetupSource,
	} {
		if !strings.Contains(message, want) {
			t.Fatalf("error %q does not contain %q", message, want)
		}
	}
	if strings.Contains(message, "ACEs") || strings.Contains(message, "DACL") {
		t.Fatalf("error repeats internal detail: %q", message)
	}
	codes := map[string]string{}
	for _, warning := range result.Warnings {
		codes[warning.Code] = warning.Message
	}
	if !strings.Contains(codes["lifecycle_diagnostic"], internalDetail) || codes["recovery_gateway_not_used"] == "" {
		t.Fatalf("warnings = %+v", result.Warnings)
	}

	// A successful recovery records the gateway it ran once, even when ensure
	// applies the same report twice.
	success, err := json.Marshal(map[string]any{
		"schema_version": 1, "ok": true, "action": "install", "installed": true, "transaction_pending": false,
		"errors": []string{},
		"recovery_gateway_runs": []map[string]string{{
			"action": "retire", "binary": `C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw-gateway.exe`,
			"source": `C:\ProgramData\DefenseClaw-Enterprise-Setup-0f\defenseclaw-gateway.exe`,
			"sha256": strings.Repeat("c", 64), "trust": "hash_pinned", "identity": `NT AUTHORITY\SYSTEM`,
			"staged_error": failure, "outcome": "succeeded",
		}},
		"rollback_leftovers": []string{
			"bob (S-1-5-21-1-2-3-1019) [codex, cursor]: DefenseClaw's agent registrations, because the account is not signed in",
			`bob (S-1-5-21-1-2-3-1019) [codex, cursor]: C:\Users\bob\.codex\hooks.json, which changed after DefenseClaw wrote it`,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err = parseWindowsEnterpriseInstallerReport(success)
	if err != nil {
		t.Fatal(err)
	}
	result = enterprisestatus.New("ensure", "standalone", "windows", "1.0.42")
	addWindowsEnterpriseRecoveryGatewayWarnings(result, report)
	applyWindowsEnterpriseInstallerReport(result, opts, report, windowsEnterpriseStandaloneRun{})
	fallbacks := 0
	for _, warning := range result.Warnings {
		if warning.Code == "recovery_gateway_fallback" {
			fallbacks++
			if !strings.Contains(warning.Message, `binary C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw-gateway.exe`) ||
				!strings.Contains(warning.Message, "trust hash_pinned") {
				t.Fatalf("fallback warning %q", warning.Message)
			}
		}
	}
	if fallbacks != 1 || len(result.Errors) != 0 {
		t.Fatalf("result = %+v", result)
	}
	var leftovers []string
	for _, warning := range result.Warnings {
		if warning.Code == "rollback_leftover" {
			leftovers = append(leftovers, warning.Message)
		}
	}
	if len(leftovers) != 2 ||
		!strings.Contains(leftovers[0], "bob (S-1-5-21-1-2-3-1019) [codex, cursor]: DefenseClaw's agent registrations, because the account is not signed in; to remove it, run "+windowsEnterpriseSetupCommand("/ensure")+" and then "+windowsEnterpriseSetupCommand("/uninstall")) ||
		!strings.HasSuffix(leftovers[1], `hooks.json, which changed after DefenseClaw wrote it; remove DefenseClaw's entries from that file by hand`) {
		t.Fatalf("rollback leftovers = %q", leftovers)
	}

	// Status and verify keep their full detail and get no recovery step.
	result = enterprisestatus.New("verify", "standalone", "windows", "1.0.42")
	report, _ = parseWindowsEnterpriseInstallerReport(document)
	applyWindowsEnterpriseInstallerReport(result, opts, report, windowsEnterpriseStandaloneRun{ExitCode: 1})
	if result.Errors[0].Message != failure {
		t.Fatalf("verify error rewritten: %q", result.Errors[0].Message)
	}
}

func TestWindowsNativeOTLPCaptureSkipWarning(t *testing.T) {
	path := `C:\Users\bob\.codex\config.toml`
	document, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"ok":             true,
		"action":         "upgrade",
		"user_native_otlp_capture_skipped": []string{
			path + ": linked file was not captured",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err := parseWindowsEnterpriseInstallerReport(document)
	if err != nil {
		t.Fatal(err)
	}
	result := enterprisestatus.New("ensure", "standalone", "windows", "1.0.4")
	addWindowsEnterpriseRecoveryGatewayWarnings(result, report)
	addWindowsEnterpriseRecoveryGatewayWarnings(result, report)
	if len(result.Errors) != 0 || len(result.Warnings) != 1 ||
		result.Warnings[0].Code != "user_native_otlp_capture_skipped" ||
		!strings.Contains(result.Warnings[0].Message, path) {
		t.Fatalf("linked capture skip was not reported once: %+v", result)
	}
}

// A failed restart-delete cancel reaches the standalone result once, as a
// warning that names the Repair after the restart.
func TestWindowsRestartDeleteCancelFailureWarning(t *testing.T) {
	document, err := json.Marshal(map[string]any{
		"schema_version":               1,
		"ok":                           true,
		"action":                       "install",
		"restart_delete_cancel_failed": "access to the registry key is denied",
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err := parseWindowsEnterpriseInstallerReport(document)
	if err != nil {
		t.Fatal(err)
	}
	result := enterprisestatus.New("ensure", "standalone", "windows", "1.0.4")
	addWindowsEnterpriseRecoveryGatewayWarnings(result, report)
	addWindowsEnterpriseRecoveryGatewayWarnings(result, report)
	if len(result.Errors) != 0 || len(result.Warnings) != 1 ||
		result.Warnings[0].Code != "restart_delete_cancel_failed" ||
		!strings.Contains(result.Warnings[0].Message, "access to the registry key is denied") ||
		!strings.Contains(result.Warnings[0].Message, windowsEnterpriseSetupCommand("/ensure")+" again after the restart ("+managed.WindowsSetupSource+")") {
		t.Fatalf("restart-delete cancel failure was not reported once: %+v", result)
	}
}

// WIN-R2-03: Setup run from an elevated prompt cannot act as the accounts the
// guardian registered, so the rollback names that cause and a remedy the
// administrator can run from that prompt.
func TestWindowsFirstInstallRollbackLeftoverNamesTheElevatedPrompt(t *testing.T) {
	account := "bob (S-1-5-21-1-2-3-1019) [copilot]"
	err := fmt.Errorf("restore: %w", enterprisehooks.ErrWindowsEnterpriseNotLocalSystem)
	leftover := windowsFirstInstallRollbackAccountLeftover(account, err)
	if leftover != account+": DefenseClaw's agent registrations, because Setup did not run as LocalSystem" {
		t.Fatalf("leftover = %q", leftover)
	}
	if got := windowsFirstInstallRollbackAccountLeftover(account, nil); got != "" {
		t.Fatalf("removed registrations reported as %q", got)
	}
	raw, _ := json.Marshal([]string{leftover})
	warnings := windowsEnterpriseRollbackLeftoverWarnings(raw)
	if len(warnings) != 1 || !strings.Contains(warnings[0].Message, "one-time scheduled task that runs as SYSTEM") {
		t.Fatalf("warnings = %+v", warnings)
	}
}

// GAP-1049: an uninstall reports security_incomplete only while a
// deployment is still installed or a transaction is pending. Once nothing
// is installed and nothing is pending (a completed uninstall, or a failed
// first install that rolled back) there is nothing left to secure.
func TestWindowsEnterpriseUninstallSecurityIncompleteOnlyWhileInstalled(t *testing.T) {
	// A published record with no unprotected agent: a missing record is
	// itself a warning (agent_install_scan_incomplete) that explains an
	// incomplete result, which would hide the reasons this test checks.
	stubWindowsUnprotectedAgents(t, []enterprisehooks.UnprotectedAgent{}, nil)
	previousAmp := windowsEnterpriseAmpMachineFolderProblems
	t.Cleanup(func() { windowsEnterpriseAmpMachineFolderProblems = previousAmp })
	windowsEnterpriseAmpMachineFolderProblems = func() []string { return nil }
	incomplete := func(action, line string) (string, []enterprisestatus.Message) {
		t.Helper()
		report, err := parseWindowsEnterpriseInstallerReport([]byte(line))
		if err != nil {
			t.Fatalf("parse %s: %v", line, err)
		}
		result := enterprisestatus.New(action, "standalone", "windows", "test")
		applyWindowsEnterpriseInstallerReport(result, nil, report, windowsEnterpriseStandaloneRun{})
		for _, warning := range result.Warnings {
			if warning.Code == "security_incomplete" {
				return warning.Message, result.Errors
			}
		}
		return "", result.Errors
	}
	if got, _ := incomplete("uninstall", `{"schema_version":1,"ok":true,"action":"Uninstall","installed":false,"transaction_pending":false}`); got != "" {
		t.Fatalf("a completed uninstall reported security_incomplete: %q", got)
	}
	got, errs := incomplete("install", `{"schema_version":1,"ok":false,"action":"Install","installed":false,"transaction_pending":false,"error":"install failed and rolled back"}`)
	if got != "" || len(errs) == 0 {
		t.Fatalf("a rolled-back install: security_incomplete %q, errors %+v", got, errs)
	}
	if got, _ := incomplete("uninstall", `{"schema_version":1,"ok":true,"action":"Uninstall","installed":false,"transaction_pending":true}`); !strings.Contains(got, "a lifecycle transaction is pending") {
		t.Fatalf("a pending uninstall: security_incomplete %q", got)
	}
	if got, _ := incomplete("uninstall", `{"schema_version":1,"ok":true,"action":"Uninstall","installed":true,"transaction_pending":false}`); got == "" {
		t.Fatal("an uninstall that left the deployment installed did not report security_incomplete")
	}
}

// GAP-1073: status and verify help list only the flags they read; the
// install-only flags stay accepted.
func TestWindowsEnterpriseInspectionHelpHidesInstallFlags(t *testing.T) {
	for _, action := range []string{"status", "verify", "install"} {
		cmd := newWindowsEnterpriseLifecycleCommand(action)
		usage := cmd.UsageString()
		hidden := action != "install"
		for _, name := range []string{"gateway-binary", "purge", "certification-codex-home", "mode", "install-root"} {
			if cmd.Flags().Lookup(name) == nil {
				t.Fatalf("%s: --%s is no longer accepted", action, name)
			}
			if strings.Contains(usage, "--"+name+" ") == hidden {
				t.Fatalf("%s help: --%s shown=%v\n%s", action, name, !hidden, usage)
			}
		}
		for _, name := range []string{"--json", "--profile", "--config"} {
			if !strings.Contains(usage, name+" ") {
				t.Fatalf("%s help lacks %s\n%s", action, name, usage)
			}
		}
	}
}

// An ensure whose install reported success while the host has no deployment
// fails: ok with exit 0 would tell an MDM the device is protected while
// nothing is installed (GAP-1079). This is the report the lifecycle returned
// when an Install finished an earlier installed-CLI purge instead of
// installing.
func TestWindowsEnterpriseEnsureFailsWhenInstallLeavesNothingInstalled(t *testing.T) {
	absent := map[string]any{"schema_version": 1, "ok": true, "action": "status", "installed": false, "transaction_pending": false, "errors": []string{}}
	stub := &ensureStub{t: t, replies: []map[string]any{
		absent,
		{"schema_version": 1, "ok": true, "action": "Uninstall", "installed": false, "transaction_pending": false, "purged": true, "errors": []string{}},
	}}
	stub.install(t)
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&bytes.Buffer{})
	err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, ensureTestOptions(), `C:\stage\install-enterprise.ps1`)
	if got := cliusage.ExitCode(err); got != 1603 || len(stub.calls) != 2 || stub.calls[1][1] != "Install" {
		t.Fatalf("exit %d after runs %q (%v)", got, stub.calls, err)
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.OK || result.Installed || len(result.Errors) != 1 || result.Errors[0].Code != "not_installed" ||
		!strings.Contains(result.Errors[0].Message, "nothing protects it") {
		t.Fatalf("result %+v", result)
	}
}

// The guardian writes DefenseClaw's Copilot VS Code Local hook file without
// a connector backup, so a failed first install's rollback left it in every
// profile, pointing at a removed hook (GAP-1287). It is removed for an
// account with a Copilot row, and a failure is a named leftover.
func TestRollbackWindowsFirstInstallAccountRemovesCopilotVSCodeHooks(t *testing.T) {
	originalRestorer := windowsFirstInstallRollbackUserConfigRestorer
	originalCopilot := windowsFirstInstallRollbackCopilotVSCodeRemover
	originalHomeGone := windowsFirstInstallRollbackHomeGone
	t.Cleanup(func() {
		windowsFirstInstallRollbackUserConfigRestorer = originalRestorer
		windowsFirstInstallRollbackCopilotVSCodeRemover = originalCopilot
		windowsFirstInstallRollbackHomeGone = originalHomeGone
	})
	windowsFirstInstallRollbackHomeGone = func(string) bool { return false }
	windowsFirstInstallRollbackUserConfigRestorer = func(string, string, string) ([]string, []string, error) {
		return nil, nil, nil
	}
	var removed []string
	removeErr := error(nil)
	windowsFirstInstallRollbackCopilotVSCodeRemover = func(home, sid string) error {
		removed = append(removed, home+"|"+sid)
		return removeErr
	}
	home, sid := `C:\Users\dcw-std1`, "S-1-5-21-1-2-3-1017"
	if got := rollbackWindowsFirstInstallAccount("dcw-std1", home, sid, home+`\.defenseclaw`, []string{"codex", "kiro"}); len(got) != 0 || len(removed) != 0 {
		t.Fatalf("no Copilot row: leftovers=%v removed=%v", got, removed)
	}
	if got := rollbackWindowsFirstInstallAccount("dcw-std1", home, sid, home+`\.defenseclaw`, []string{"copilot"}); len(got) != 0 ||
		len(removed) != 1 || removed[0] != home+"|"+sid {
		t.Fatalf("Copilot row: leftovers=%v removed=%v", got, removed)
	}
	removeErr = errors.New("access denied")
	got := rollbackWindowsFirstInstallAccount("dcw-std1", home, sid, home+`\.defenseclaw`, []string{"copilot"})
	if len(got) != 1 || !strings.Contains(got[0], "Copilot VS Code hooks") || !strings.Contains(got[0], "access denied") {
		t.Fatalf("failed Copilot removal leftovers = %v", got)
	}
}

// GAP-1618: an account deleted with its profile while a first install ran
// is not a rollback leftover; there is nothing left to remove and no remedy
// applies.
func TestRollbackWindowsFirstInstallAccountSkipsADeletedAccount(t *testing.T) {
	originalRestorer := windowsFirstInstallRollbackUserConfigRestorer
	originalCopilot := windowsFirstInstallRollbackCopilotVSCodeRemover
	t.Cleanup(func() {
		windowsFirstInstallRollbackUserConfigRestorer = originalRestorer
		windowsFirstInstallRollbackCopilotVSCodeRemover = originalCopilot
	})
	calls := 0
	windowsFirstInstallRollbackUserConfigRestorer = func(string, string, string) ([]string, []string, error) {
		calls++
		return nil, nil, errors.New("enterprise hooks: inspect user home: The system cannot find the file specified.")
	}
	windowsFirstInstallRollbackCopilotVSCodeRemover = func(string, string) error {
		calls++
		return errors.New("access denied")
	}
	present := t.TempDir()
	deleted := filepath.Join(present, "dcw-vwm")
	if got := rollbackWindowsFirstInstallAccount("dcw-vwm", deleted, "S-1-5-21-1-2-3-1035", deleted+`\.defenseclaw`, []string{"codex", "copilot"}); len(got) != 0 || calls != 0 {
		t.Fatalf("deleted account: leftovers=%v calls=%d", got, calls)
	}
	if got := rollbackWindowsFirstInstallAccount("dcw-std1", present, "S-1-5-21-1-2-3-1017", present+`\.defenseclaw`, []string{"codex"}); len(got) != 1 || calls != 1 {
		t.Fatalf("existing account: leftovers=%v calls=%d", got, calls)
	}
}

// GAP-2480: when the lifecycle capture writes the Cursor enterprise adapter
// back over a changed or deleted one, the result and lifecycle log say so.
func TestWindowsEnterpriseResultNamesRestoredCursorAdapter(t *testing.T) {
	for _, restored := range []bool{true, false} {
		document, err := json.Marshal(map[string]any{
			"schema_version": 1, "ok": true, "action": "repair", "installed": true, "transaction_pending": false,
			"errors": []string{}, "cursor_adapter_restored": restored,
		})
		if err != nil {
			t.Fatal(err)
		}
		report, err := parseWindowsEnterpriseInstallerReport(document)
		if err != nil {
			t.Fatal(err)
		}
		result := enterprisestatus.New("repair", "standalone", "windows", "1.0.46")
		addWindowsEnterpriseRecoveryGatewayWarnings(result, report)
		addWindowsEnterpriseRecoveryGatewayWarnings(result, report)
		var found []string
		for _, warning := range result.Warnings {
			if warning.Code == "cursor_adapter_restored" {
				found = append(found, warning.Message)
			}
		}
		want := 0
		if restored {
			want = 1
		}
		if len(found) != want || (restored && !strings.Contains(found[0], `C:\ProgramData\Cursor\defenseclaw-hook.ps1`)) {
			t.Fatalf("restored=%t warnings = %+v", restored, result.Warnings)
		}
	}
}

// #1105 (GAP-0781): an upgrade over a host where one account's DefenseClaw
// folder has permissions DefenseClaw cannot verify no longer rolls back. The
// result names the installed release's stopped retire with the remedy, and
// each account this release's retire skipped, once.
func TestWindowsEnterpriseResultNamesUntrustedUserRuntimeFolders(t *testing.T) {
	untrusted := `managed-hook lifecycle snapshot retire failed: retire claudecode managed runtime generations for SID S-1-5-21-1-2-3-1103: ` +
		`enterprise hooks: managed runtime generation directory is untrusted: C:\Users\stale\.defenseclaw\hooks: access denied`
	document, err := json.Marshal(map[string]any{
		"schema_version": 1, "ok": true, "action": "upgrade", "installed": true, "transaction_pending": false,
		"errors":                          []string{},
		"stale_lifecycle_journal_removed": untrusted,
		"lifecycle_retire_skipped": []string{
			`claudecode generations of SID S-1-5-21-1-2-3-1103: enterprise hooks: managed runtime generation directory is untrusted: C:\Users\stale\.defenseclaw\hooks: access denied`,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err := parseWindowsEnterpriseInstallerReport(document)
	if err != nil {
		t.Fatal(err)
	}
	result := enterprisestatus.New("ensure", "standalone", "windows", "1.0.42")
	addWindowsEnterpriseRecoveryGatewayWarnings(result, report)
	addWindowsEnterpriseRecoveryGatewayWarnings(result, report)
	var stale, skipped []string
	for _, warning := range result.Warnings {
		switch warning.Code {
		case "stale_lifecycle_journal_removed":
			stale = append(stale, warning.Message)
		case windowsEnterpriseUntrustedUserFolderCode:
			skipped = append(skipped, warning.Message)
		}
	}
	if len(stale) != 1 || !strings.Contains(stale[0], "reset its permissions or remove it") {
		t.Fatalf("stale journal warning = %q", stale)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "of 1 account(s)") ||
		!strings.Contains(skipped[0], `C:\Users\stale\.defenseclaw\hooks`) ||
		!strings.Contains(skipped[0], "run "+windowsEnterpriseAdminCommand("ensure")+" from an elevated PowerShell prompt again to remove the old copies") {
		t.Fatalf("skipped folder warning = %q", skipped)
	}
	if len(result.Errors) != 0 {
		t.Fatalf("a skipped folder became an error: %+v", result.Errors)
	}
}

// #1290, #1286: an uninstall result lists each Claude settings file it
// edited in changes, once, and warns about each DefenseClaw hook command
// left in users' settings, without failing. The warning, the JSON result and
// the lifecycle log name the file, the event and the launcher, never the
// command's arguments (here a synthetic credential).
func TestWindowsEnterpriseUninstallResultNamesEditedAndLeftoverClaudeSettings(t *testing.T) {
	const secret = "SYNTHETIC-B13-ARGUMENT-VALUE"
	edited := `removed 1 DefenseClaw hook command(s) from C:\Users\alice\.claude\settings.json`
	described, err := windowsClaudeHooksNamingDefenseClaw([]byte(
		`{"hooks":{"PreToolUse":[{"hooks":[{"command":"C:\\Users\\bob\\.local\\bin\\defenseclaw-hook.exe --token ` + secret + `"}]}]}}`))
	if err != nil || len(described) != 1 {
		t.Fatalf("described = %q (%v)", described, err)
	}
	left := `C:\Users\bob\.claude\settings.json: ` + described[0]
	document, err := json.Marshal(map[string]any{
		"schema_version": 1, "ok": true, "action": "uninstall", "installed": false, "transaction_pending": false,
		"errors":                   []string{},
		"user_settings_edited":     []string{edited},
		"user_settings_hooks_left": left,
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err := parseWindowsEnterpriseInstallerReport(document)
	if err != nil {
		t.Fatal(err)
	}
	result := enterprisestatus.New("uninstall", "standalone", "windows", "1.0.42")
	addWindowsEnterpriseUserSettingsChanges(result, report)
	addWindowsEnterpriseUserSettingsChanges(result, report)
	if len(result.Changes) != 1 || result.Changes[0] != edited {
		t.Fatalf("changes = %q", result.Changes)
	}
	if len(result.Warnings) != 1 || result.Warnings[0].Code != "claude_settings_hook_left" ||
		!strings.Contains(result.Warnings[0].Message, left) || len(result.Errors) != 0 {
		t.Fatalf("warnings = %+v errors = %+v", result.Warnings, result.Errors)
	}
	directory := t.TempDir()
	path, err := writeWindowsEnterpriseLifecycleLog(directory, result, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	printed, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "claude_settings_hook_left") ||
		strings.Contains(string(logged), secret) || strings.Contains(string(printed), secret) {
		t.Fatalf("the hook command's arguments reached the result or log:\n%s", logged)
	}
}

// GAP-1680: when the lifecycle removes a stale committed managed-hook
// lifecycle journal itself, the Setup result and lifecycle log say so.
func TestWindowsEnterpriseResultNamesRemovedStaleLifecycleJournal(t *testing.T) {
	document, err := json.Marshal(map[string]any{
		"schema_version": 1, "ok": true, "action": "upgrade", "installed": true, "transaction_pending": false,
		"errors":                          []string{},
		"stale_lifecycle_journal_removed": "managed-hook lifecycle snapshot retire failed: retire 2 managed runtime generations for SID S-1-5-21-1-2-3-1019: refusing to collect an invalid managed runtime bundle",
		// GAP-1041: the teardown journal a refused uninstall left.
		"stale_teardown_journal_removed": `C:\ProgramData\Cisco\DefenseClaw\install\managed-hooks-teardown-journal.json`,
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err := parseWindowsEnterpriseInstallerReport(document)
	if err != nil {
		t.Fatal(err)
	}
	result := enterprisestatus.New("ensure", "standalone", "windows", "1.0.42")
	addWindowsEnterpriseRecoveryGatewayWarnings(result, report)
	addWindowsEnterpriseRecoveryGatewayWarnings(result, report)
	var found []string
	for _, warning := range result.Warnings {
		if warning.Code == "stale_lifecycle_journal_removed" {
			found = append(found, warning.Message)
		}
	}
	if len(found) != 2 || !strings.Contains(found[0], "managed-hooks-lifecycle-journal.json") ||
		!strings.Contains(found[0], "refusing to collect an invalid managed runtime bundle") ||
		!strings.Contains(found[1], `install\managed-hooks-teardown-journal.json`) {
		t.Fatalf("warnings = %+v", result.Warnings)
	}
}

// GAP-1961: a standard account's repair cannot read the protected installed
// config; it gets the elevation_required refusal (exit 5) that status and
// verify give, not a raw "Access is denied" with exit 1603. GAP-1962: an
// unknown --profile exits 1639 (invalid arguments) like every other
// argument error; GAP-2040: as one line that claims no profile. GAP-2041:
// naming the Secure Client profile on a standalone computer is a caller
// error (1639) that names the profile to use, not a fatal install (1603).
// GAP-2113: its --json result reports the installed deployment.
func TestWindowsEnterpriseLifecycleCallerErrorsExitCodes(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentInstalled})
	originalObserver := windowsEnterpriseStandaloneObserver
	originalElevated := windowsEnterpriseIsElevated
	t.Cleanup(func() {
		windowsEnterpriseStandaloneObserver = originalObserver
		windowsEnterpriseIsElevated = originalElevated
	})
	windowsEnterpriseStandaloneObserver = func(*enterprisestatus.Result, *windowsEnterpriseLifecycleOptions) string { return "" }
	windowsEnterpriseIsElevated = func() bool { return false }
	originalServiceState := windowsEnterpriseServiceState
	t.Cleanup(func() { windowsEnterpriseServiceState = originalServiceState })
	windowsEnterpriseServiceState = func(name string) string {
		if name == "DefenseClawSensorHelper" {
			return "absent"
		}
		return "running"
	}

	// The installed config is readable only by administrators.
	installed := `C:\ProgramData\Cisco\DefenseClaw\etc\config.yaml`
	originalReader := windowsEnterpriseTrustConfigReader
	originalScriptFinder := windowsEnterpriseScriptFinder
	t.Cleanup(func() {
		windowsEnterpriseTrustConfigReader = originalReader
		windowsEnterpriseScriptFinder = originalScriptFinder
	})
	windowsEnterpriseTrustConfigReader = func(path string, _ int64) ([]byte, error) {
		return nil, &os.PathError{Op: "open", Path: path, Err: windows.ERROR_ACCESS_DENIED}
	}
	// Never reach a real lifecycle if the refusal regresses.
	windowsEnterpriseScriptFinder = func(string) (string, error) { return "", errors.New("test: no installer") }
	windowsEnterpriseInstalledConfigPath = func() (string, error) { return installed, nil }
	// GAP-2639: each standard-account refusal is reported for the managed
	// audit log; the argument error is not.
	var reported []string
	restoreReport := reportManagedCommandRefusal
	t.Cleanup(func() { reportManagedCommandRefusal = restoreReport })
	reportManagedCommandRefusal = func(command, reason string) { reported = append(reported, command+"/"+reason) }
	t.Cleanup(func() {
		want := "enterprise windows repair/elevation_required,enterprise windows repair/elevation_required," +
			"enterprise windows uninstall/elevation_required,enterprise windows uninstall/elevation_required," +
			"enterprise windows reconcile/elevation_required,enterprise windows reconcile/elevation_required," +
			"enterprise windows ensure/elevation_required,enterprise windows ensure/elevation_required"
		if got := strings.Join(reported, ","); got != want {
			t.Errorf("reported refusals %s, want %s", got, want)
		}
	})

	for _, tc := range []struct {
		action, profile, code, text, config string
		exit                                int
	}{
		{"repair", "standalone", "elevation_required", "a standard account cannot repair the managed deployment", "", 5},
		// GAP-0640: uninstall answers the same, before the module loads.
		{"uninstall", "standalone", "elevation_required", "a standard account cannot uninstall the managed deployment", "", 5},
		// GAP-0931: reconcile too, not 1603 with installed:false.
		{"reconcile", "standalone", "elevation_required", "a standard account cannot reconcile the managed deployment", "", 5},
		// GAP-0120: the refusal does not wait for --config to be read.
		{"ensure", "standalone", "elevation_required", "a standard account cannot ensure the managed deployment", `C:\Users\alice\does-not-compile.yaml`, 5},
		{"verify", "nope", "invalid_arguments", `invalid --profile "nope": use standalone or secure_client`, "", 1639},
	} {
		for _, jsonOutput := range []bool{false, true} {
			var stdout, stderr bytes.Buffer
			var err error
			command := &cobra.Command{Use: tc.action, SilenceUsage: true, RunE: func(c *cobra.Command, _ []string) error {
				err = runWindowsEnterpriseLifecycle(context.Background(), c, tc.action,
					&windowsEnterpriseLifecycleOptions{profile: tc.profile, jsonOutput: jsonOutput, configPath: tc.config})
				return err
			}}
			command.SetArgs([]string{})
			command.SetOut(&stdout)
			command.SetErr(&stderr)
			_ = command.Execute()
			if got := cliusage.ExitCode(err); got != tc.exit {
				t.Fatalf("%s --profile %s (json %t): exit %d, want %d (%v)", tc.action, tc.profile, jsonOutput, got, tc.exit, err)
			}
			// GAP-2445: --json prints only the JSON result, whose errors[]
			// carry the refusal; text mode prints the one Error line.
			if want := "Error: " + err.Error() + "\n"; (jsonOutput && stderr.Len() != 0) || (!jsonOutput && stderr.String() != want) {
				t.Fatalf("%s --profile %s (json %t): stderr %q", tc.action, tc.profile, jsonOutput, stderr.String())
			}
			if !jsonOutput && tc.profile == "nope" {
				if stdout.Len() != 0 || err.Error() != tc.text {
					t.Fatalf("%s --profile nope: output %q, error %q", tc.action, stdout.String(), err)
				}
				continue
			}
			if !jsonOutput {
				// GAP-2262: one refusal line, as status and verify give it:
				// no FAILED summary and no "repair failed: elevation_required".
				if stdout.Len() != 0 || !strings.HasPrefix(err.Error(), tc.text) || strings.Contains(err.Error(), tc.code) {
					t.Fatalf("%s: output %q, error %q", tc.action, stdout.String(), err)
				}
				if strings.Contains(err.Error(), "Access is denied") {
					t.Fatalf("%s: raw access error in %q", tc.action, err)
				}
				continue
			}
			var result enterprisestatus.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.OK || len(result.Errors) != 1 || result.Errors[0].Code != tc.code || result.ExitCode != tc.exit {
				t.Fatalf("%s: result %+v", tc.action, result)
			}
			// GAP-2113, GAP-2012: the refusal reports the installed
			// deployment, and stderr is the one line text mode prints.
			if !result.Installed || len(result.Services) != 3 || result.Services[0].State != "running" ||
				(tc.profile == "nope" && err.Error() != tc.text) {
				t.Fatalf("%s --profile %s --json: result %+v, error %q", tc.action, tc.profile, result, err)
			}
			// GAP-2161: readiness follows the service states where a state
			// decides it, and a warning names the checks that never ran.
			if !result.Readiness.Enumerator || result.Readiness.SensorHelper ||
				len(result.Warnings) != 1 || result.Warnings[0].Code != "health_not_checked" ||
				!strings.Contains(result.Warnings[0].Message, "enterprise windows verify --profile standalone --json") {
				t.Fatalf("%s --profile %s --json: readiness %+v, warnings %+v", tc.action, tc.profile, result.Readiness, result.Warnings)
			}
		}
	}

	err := runWindowsEnterpriseLifecycle(context.Background(), &cobra.Command{}, "verify",
		&windowsEnterpriseLifecycleOptions{profile: "secure_client"})
	if cliusage.ExitCode(err) != 1639 || !strings.Contains(fmt.Sprint(err), "This computer runs the standalone profile: use --profile standalone, or omit --profile") {
		t.Fatalf("verify --profile secure_client on a standalone host: exit %d, %v", cliusage.ExitCode(err), err)
	}
	// GAP-2445: with --json the preflight JSON is the whole answer; cobra's
	// "Error: profile_conflict: ..." line no longer follows it.
	for _, action := range []string{"verify", "status"} {
		var stdout, stderr bytes.Buffer
		command := &cobra.Command{Use: action, SilenceUsage: true, RunE: func(c *cobra.Command, _ []string) error {
			err = runWindowsEnterpriseLifecycle(context.Background(), c, action,
				&windowsEnterpriseLifecycleOptions{profile: "secure_client", jsonOutput: true})
			return err
		}}
		command.SetArgs([]string{})
		command.SetOut(&stdout)
		command.SetErr(&stderr)
		_ = command.Execute()
		var preflight windowsEnterpriseLifecyclePreflightFailure
		if jsonErr := json.Unmarshal(stdout.Bytes(), &preflight); jsonErr != nil || preflight.OK ||
			!strings.HasPrefix(preflight.Error, "profile_conflict: ") || cliusage.ExitCode(err) != 1639 || stderr.Len() != 0 {
			t.Fatalf("%s --profile secure_client --json: exit %d, stdout %q, stderr %q", action, cliusage.ExitCode(err), stdout.String(), stderr.String())
		}
	}

	// GAP-2011: the refusal hands the administrator the attestation too.
	refusal := resolveWindowsEnterpriseLifecycleProfile("repair",
		&windowsEnterpriseLifecycleOptions{profile: "standalone", attestClaudeEffectivePolicy: true})
	if refusal == nil || !strings.Contains(refusal.Error(), "enterprise windows repair --profile standalone --attest-claude-effective-policy`. Nothing was changed.") {
		t.Fatalf("attested repair refusal: %v", refusal)
	}

	// An administrator who cannot read the config still sees the real error.
	windowsEnterpriseIsElevated = func() bool { return true }
	err = resolveWindowsEnterpriseLifecycleProfile("repair", &windowsEnterpriseLifecycleOptions{profile: "standalone"})
	if err == nil || !strings.Contains(err.Error(), "read enterprise.trust from") {
		t.Fatalf("elevated repair: %v", err)
	}
}

// #1105 (GAP-0753, rel-1-0-2 GAP-0177): an administrator's verify that
// PowerShell 7 trust refuses before any check ran reports the recorded,
// running deployment and its services with health_not_checked, not
// installed:false, targets:0 for a deployment that keeps protecting users.
func TestWindowsEnterpriseRefusedPowerShellReportsRecordedDeployment(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentInstalled})
	originalRunner := windowsEnterpriseStandaloneRunner
	originalObserver := windowsEnterpriseStandaloneObserver
	originalElevated := windowsEnterpriseIsElevated
	originalServiceState := windowsEnterpriseServiceState
	t.Cleanup(func() {
		windowsEnterpriseStandaloneRunner = originalRunner
		windowsEnterpriseStandaloneObserver = originalObserver
		windowsEnterpriseIsElevated = originalElevated
		windowsEnterpriseServiceState = originalServiceState
	})
	windowsEnterpriseStandaloneRunner = func(context.Context, *cobra.Command, string, []string) (windowsEnterpriseStandaloneRun, error) {
		return windowsEnterpriseStandaloneRun{}, fmt.Errorf("%w: C:\\Program Files\\PowerShell\\7\\pwsh.exe is not a regular non-link file", errPowerShell7Untrusted)
	}
	windowsEnterpriseStandaloneObserver = func(*enterprisestatus.Result, *windowsEnterpriseLifecycleOptions) string { return "" }
	windowsEnterpriseIsElevated = func() bool { return true }
	windowsEnterpriseServiceState = func(string) string { return "running" }

	var stdout bytes.Buffer
	command := &cobra.Command{}
	command.SetOut(&stdout)
	opts := &windowsEnterpriseLifecycleOptions{resolvedProfile: "standalone", jsonOutput: true}
	err := runWindowsEnterpriseStandaloneAction(context.Background(), command, "verify", opts, `C:\x\install-enterprise.ps1`, nil)
	if err == nil {
		t.Fatal("a refused verify succeeded")
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("decode: %v: %s", err, stdout.String())
	}
	notChecked := false
	for _, warning := range result.Warnings {
		notChecked = notChecked || (warning.Code == windowsEnterpriseHealthNotChecked &&
			strings.Contains(warning.Message, "enrollment") && strings.Contains(warning.Message, "PowerShell 7") &&
			strings.Contains(warning.Message, "restore") && strings.Contains(warning.Message, "then"))
	}
	if !result.Installed || len(result.Services) != 4 || len(result.Errors) != 1 ||
		result.Errors[0].Code != "powershell7_untrusted" || !notChecked || result.Inspection.Local != "unknown" {
		t.Fatalf("refused verify result = %+v", result)
	}
}

// GAP-2162: a standard account's status or verify reports what any account
// can read (the recorded deployment, present but unreadable to it, and the
// service states) instead of installed=false with no services, and text
// mode is the one refusal line. Exit 5 stays.
func TestWindowsEnterpriseStandardUserStatusReportsRecordedDeployment(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, map[string]winpath.EnterpriseDeploymentState{"standalone": winpath.EnterpriseDeploymentUnknown})
	originalRunner := windowsEnterpriseStandaloneRunner
	originalObserver := windowsEnterpriseStandaloneObserver
	originalElevated := windowsEnterpriseIsElevated
	originalServiceState := windowsEnterpriseServiceState
	t.Cleanup(func() {
		windowsEnterpriseStandaloneRunner = originalRunner
		windowsEnterpriseStandaloneObserver = originalObserver
		windowsEnterpriseIsElevated = originalElevated
		windowsEnterpriseServiceState = originalServiceState
	})
	windowsEnterpriseStandaloneRunner = func(context.Context, *cobra.Command, string, []string) (windowsEnterpriseStandaloneRun, error) {
		return windowsEnterpriseStandaloneRun{
			Output:   []byte(`{"schema_version":1,"ok":false,"error":"the installer rejected its module before import"}`),
			ExitCode: 1603,
		}, nil
	}
	windowsEnterpriseStandaloneObserver = func(*enterprisestatus.Result, *windowsEnterpriseLifecycleOptions) string { return "" }
	windowsEnterpriseIsElevated = func() bool { return false }
	windowsEnterpriseServiceState = func(string) string { return "running" }

	for _, action := range []string{"status", "verify"} {
		for _, jsonOutput := range []bool{false, true} {
			var stdout bytes.Buffer
			command := &cobra.Command{}
			command.SetOut(&stdout)
			opts := &windowsEnterpriseLifecycleOptions{resolvedProfile: "standalone", jsonOutput: jsonOutput}
			err := runWindowsEnterpriseStandaloneAction(context.Background(), command, action, opts, `C:\x\install-enterprise.ps1`, nil)
			if cliusage.ExitCode(err) != 5 || strings.Contains(err.Error(), "the standalone enterprise") ||
				!strings.HasPrefix(err.Error(), "the managed deployment's "+action+" needs an elevated prompt") {
				t.Fatalf("%s (json %t): exit %d, error %v", action, jsonOutput, cliusage.ExitCode(err), err)
			}
			if !jsonOutput {
				if stdout.Len() != 0 {
					t.Fatalf("%s: text output %q, want only the refusal line", action, stdout.String())
				}
				continue
			}
			var result enterprisestatus.Result
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if !result.Installed || result.InstalledVersion != "" || len(result.Services) != 4 ||
				result.Errors[0].Code != "elevation_required" || result.ExitCode != 5 ||
				len(result.Warnings) != 1 || result.Warnings[0].Code != "health_not_checked" ||
				result.Inspection.Local != "unknown" || result.Readiness.Gateway || result.Readiness.Guardian {
				t.Fatalf("%s --json: result %+v", action, result)
			}
		}
	}
}

// GAP-2257: an uninstall (or any result of a host without a deployment)
// reports that nothing inspects verdicts, not the installed default.
func TestWindowsEnterpriseUninstalledResultReportsLocalInspectionDisabled(t *testing.T) {
	result := newWindowsEnterpriseStandaloneResult("uninstall", &windowsEnterpriseLifecycleOptions{})
	applyWindowsEnterpriseInstallerReport(result, nil, &windowsEnterpriseInstallerReport{Installed: false}, windowsEnterpriseStandaloneRun{})
	if result.Installed || result.Inspection.Local != "disabled" || result.Inspection.AIDefense != "disabled" {
		t.Fatalf("uninstalled result: installed=%v inspection=%+v", result.Installed, result.Inspection)
	}
}

// GAP-2285: with the deployment installed but the gateway stopped, nothing
// inspects verdicts, so local inspection is not reported as active.
func TestWindowsEnterpriseGatewayDownReportsLocalInspectionUnknown(t *testing.T) {
	stubWindowsUnprotectedAgents(t, nil, os.ErrNotExist)
	previousAmp := windowsEnterpriseAmpMachineFolderProblems
	t.Cleanup(func() { windowsEnterpriseAmpMachineFolderProblems = previousAmp })
	windowsEnterpriseAmpMachineFolderProblems = func() []string { return nil }
	for _, ready := range []bool{false, true} {
		result := newWindowsEnterpriseStandaloneResult("status", &windowsEnterpriseLifecycleOptions{})
		applyWindowsEnterpriseInstallerReport(result, nil, &windowsEnterpriseInstallerReport{Installed: true, GatewayReady: ready}, windowsEnterpriseStandaloneRun{})
		want := "unknown"
		if ready {
			want = "active"
		}
		if result.Inspection.Local != want || result.Readiness.Gateway != ready {
			t.Fatalf("gateway ready %v: inspection=%+v readiness=%+v, want local=%s", ready, result.Inspection, result.Readiness, want)
		}
	}
}

// The Windows result reports the effective policy as the Unix lifecycle does:
// applied when the gateway reports the computed digest, a policy_not_applied
// warning on a change action when it does not, and nothing while the gateway
// is not ready.
func TestWindowsEnterprisePolicyReportsWhetherTheGatewayAppliedIt(t *testing.T) {
	previous := windowsEnterprisePolicyDigest
	t.Cleanup(func() { windowsEnterprisePolicyDigest = previous })
	report := func(computed, reported string) {
		windowsEnterprisePolicyDigest = func(context.Context) ([]byte, error) {
			return []byte(`{"effective_digest":"` + computed + `","config_generation":6,"config_generation_recorded":true,"gateway_reported_digest":"` + reported + `"}`), nil
		}
	}
	run := func(action string, ready bool) *enterprisestatus.Result {
		result := newWindowsEnterpriseStandaloneResult(action, &windowsEnterpriseLifecycleOptions{})
		result.Installed, result.Readiness.Gateway = true, ready
		applyWindowsEnterprisePolicy(context.Background(), result)
		return result
	}

	report("sha256:aa", "sha256:aa")
	if result := run("ensure", true); result.Policy == nil || !result.Policy.Applied || result.Policy.ConfigGeneration != 6 || len(result.Warnings) != 0 {
		t.Fatalf("applied policy = %+v warnings=%+v", result.Policy, result.Warnings)
	}
	report("sha256:aa", "sha256:bb")
	if result := run("ensure", true); result.Policy == nil || result.Policy.Applied || !containsString(warningCodes(result), "policy_not_applied") {
		t.Fatalf("stale gateway policy = %+v warnings=%+v", result.Policy, result.Warnings)
	}
	if result := run("status", true); result.Policy == nil || !containsString(warningCodes(result), "policy_not_applied") {
		t.Fatalf("status does not warn about the stale gateway policy: %+v %+v", result.Policy, result.Warnings)
	}
	if result := run("ensure", false); result.Policy != nil {
		t.Fatalf("policy reported while the gateway is not ready: %+v", result.Policy)
	}
}

// A healthy installer report does not certify a policy the gateway has not
// applied: a gateway digest other than the installed one, or an equal digest
// with a reload error, clears security_complete for every action, warns on
// status and fails verify with the cause (rel-1-0-4 GAP-1329).
func TestWindowsEnterpriseVerifyFailsAPolicyTheGatewayHasNotApplied(t *testing.T) {
	previous := windowsEnterprisePolicyDigest
	t.Cleanup(func() { windowsEnterprisePolicyDigest = previous })
	for name, c := range map[string]struct {
		out  string
		code string
	}{
		"another digest": {out: `{"effective_digest":"sha256:aa","config_generation":6,"config_generation_recorded":true,"gateway_reported_digest":"sha256:bb"}`, code: "policy_not_applied"},
		"reload error":   {out: `{"effective_digest":"sha256:aa","config_generation":6,"config_generation_recorded":true,"gateway_reported_digest":"sha256:aa","gateway_last_reload_error":"rule pack p: digest mismatch"}`, code: "policy_reload_rejected"},
	} {
		t.Run(name, func(t *testing.T) {
			windowsEnterprisePolicyDigest = func(context.Context) ([]byte, error) { return []byte(c.out), nil }
			for _, action := range []string{"status", "verify", "ensure"} {
				result := newWindowsEnterpriseStandaloneResult(action, &windowsEnterpriseLifecycleOptions{})
				result.Installed, result.Readiness.Gateway, result.SecurityComplete = true, true, true
				applyWindowsEnterprisePolicy(t.Context(), result)
				if result.SecurityComplete {
					t.Fatalf("%s certified security_complete over an unapplied policy: %+v", action, result.Policy)
				}
				switch action {
				case "verify":
					if !containsMessageCode(result.Errors, c.code) {
						t.Fatalf("verify did not fail on %s: errors=%+v warnings=%+v", c.code, result.Errors, result.Warnings)
					}
					if result.Finish("windows", enterprisestatus.WindowsExitFailure) == 0 || result.OK {
						t.Fatalf("verify succeeded over an unapplied policy: %+v", result)
					}
				default:
					if len(result.Errors) != 0 || !containsMessageCode(result.Warnings, c.code) {
						t.Fatalf("%s: errors=%+v warnings=%+v, want a %s warning", action, result.Errors, result.Warnings, c.code)
					}
				}
			}
		})
	}
}

func containsMessageCode(messages []enterprisestatus.Message, code string) bool {
	for _, message := range messages {
		if message.Code == code {
			return true
		}
	}
	return false
}

// Status, verify and the change actions name a policy digest they could not
// read instead of omitting the policy block silently: the installed CLI the
// custody check refuses to run (rel-1-0-4 GAP-0594), a run that fails, and a
// report with no digest. A policy that cannot be built keeps its own warning.
func TestWindowsEnterprisePolicyNamesADigestItCouldNotRead(t *testing.T) {
	previous := windowsEnterprisePolicyDigest
	t.Cleanup(func() { windowsEnterprisePolicyDigest = previous })
	for name, c := range map[string]struct {
		out      string
		err      error
		code     string
		contains string
	}{
		"custody refused": {err: errors.New(`refuse to run the installed CLI: C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw.exe is writable by BUILTIN\Users`),
			code: "policy_unverified", contains: "refuse to run the installed CLI"},
		// GAP-0594: the custody refusal names the icacls fix.
		"custody refused writer": {err: errors.New(`refuse to run the installed CLI: C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw.exe: untrusted Windows principal S-1-5-32-545 has write-like access mask 0x1301bf`),
			code: "policy_unverified", contains: `Fix: icacls "C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw.exe" /remove:g *S-1-5-32-545`},
		"run failed":    {err: errors.New("exit status 1"), code: "policy_unverified", contains: "exit status 1"},
		"no digest":     {out: `{}`, code: "policy_unverified", contains: "no effective policy digest"},
		"not buildable": {out: `{"error":"rule pack \"p\": digest does not match","gateway_reported_digest":"sha256:aa"}`, code: "policy_not_buildable"},
	} {
		for _, action := range []string{"status", "verify", "ensure"} {
			t.Run(name+" "+action, func(t *testing.T) {
				windowsEnterprisePolicyDigest = func(context.Context) ([]byte, error) { return []byte(c.out), c.err }
				result := newWindowsEnterpriseStandaloneResult(action, &windowsEnterpriseLifecycleOptions{})
				result.Installed, result.Readiness.Gateway = true, true
				applyWindowsEnterprisePolicy(context.Background(), result)
				messages := result.Warnings
				if action == "verify" {
					messages = result.Errors
				}
				if result.Policy != nil || len(messages) != 1 || messages[0].Code != c.code ||
					!strings.Contains(messages[0].Message, c.contains) {
					t.Fatalf("policy=%+v warnings=%+v errors=%+v, want %s naming %q", result.Policy, result.Warnings, result.Errors, c.code, c.contains)
				}
			})
		}
	}
}

// A healthy installer report is only a starting point: verify must not keep
// its security_complete claim when the installed policy cannot be checked.
func TestWindowsEnterpriseVerifyCannotCertifyFailedPolicyCheck(t *testing.T) {
	previous := windowsEnterprisePolicyDigest
	t.Cleanup(func() { windowsEnterprisePolicyDigest = previous })
	messageOf := func(messages []enterprisestatus.Message, code string) string {
		for _, message := range messages {
			if message.Code == code {
				return message.Message
			}
		}
		return ""
	}
	for name, c := range map[string]struct {
		out, cause string
		err        error
		code       string
	}{
		"failed":        {err: errors.New("installed policy check failed"), cause: "installed policy check failed", code: "policy_unverified"},
		"timed out":     {err: context.DeadlineExceeded, cause: "context deadline exceeded", code: "policy_unverified"},
		"empty":         {out: `{}`, cause: "no effective policy digest", code: "policy_unverified"},
		"not buildable": {out: `{"error":"rule pack digest does not match"}`, cause: "rule pack digest does not match", code: "policy_not_buildable"},
	} {
		t.Run(name, func(t *testing.T) {
			windowsEnterprisePolicyDigest = func(context.Context) ([]byte, error) { return []byte(c.out), c.err }
			for _, action := range []string{"status", "verify", "ensure"} {
				result := newWindowsEnterpriseStandaloneResult(action, &windowsEnterpriseLifecycleOptions{})
				result.Installed, result.Readiness.Gateway, result.SecurityComplete = true, true, true
				applyWindowsEnterprisePolicy(t.Context(), result)
				if result.SecurityComplete || result.Policy != nil {
					t.Fatalf("%s certified failed policy check: security=%t policy=%+v", action, result.SecurityComplete, result.Policy)
				}
				if action == "verify" {
					if message := messageOf(result.Errors, c.code); !strings.Contains(message, c.cause) {
						t.Fatalf("verify omitted %s cause: errors=%+v warnings=%+v", c.code, result.Errors, result.Warnings)
					}
					if result.Finish("windows", enterprisestatus.WindowsExitFailure) == 0 || result.OK {
						t.Fatalf("verify succeeded after failed policy check: %+v", result)
					}
				} else if message := messageOf(result.Warnings, c.code); !strings.Contains(message, c.cause) {
					t.Fatalf("%s omitted %s cause: warnings=%+v", action, c.code, result.Warnings)
				}
			}
		})
	}
}

// An applied change action records policy-state.json beside deployment.json;
// status does not (GAP-0037).
func TestWindowsEnterprisePolicyStateIsRecordedBesideTheDeployment(t *testing.T) {
	directory := t.TempDir()
	metadata := filepath.Join(directory, "deployment.json")
	if err := os.WriteFile(metadata, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	previousDigest, previousInspector := windowsEnterprisePolicyDigest, windowsEnterpriseDeploymentInspector
	t.Cleanup(func() {
		windowsEnterprisePolicyDigest, windowsEnterpriseDeploymentInspector = previousDigest, previousInspector
	})
	windowsEnterprisePolicyDigest = func(context.Context) ([]byte, error) {
		return []byte(`{"effective_digest":"sha256:aa","config_generation":3,"config_generation_recorded":true,"gateway_reported_digest":"sha256:aa"}`), nil
	}
	windowsEnterpriseDeploymentInspector = func(string) (winpath.EnterpriseDeployment, error) {
		return winpath.EnterpriseDeployment{State: winpath.EnterpriseDeploymentInstalled, MetadataPath: metadata}, nil
	}
	run := func(action string) {
		result := newWindowsEnterpriseStandaloneResult(action, &windowsEnterpriseLifecycleOptions{})
		result.Installed, result.Readiness.Gateway = true, true
		applyWindowsEnterprisePolicy(context.Background(), result)
		if len(result.Warnings) != 0 {
			t.Fatalf("%s warnings = %+v", action, result.Warnings)
		}
	}
	state := filepath.Join(directory, enterprisestatus.PolicyStateFileName)
	run("status")
	if _, err := os.Stat(state); err == nil {
		t.Fatal("status recorded policy-state.json")
	}
	run("ensure")
	raw, err := os.ReadFile(state)
	if err != nil {
		t.Fatalf("ensure did not record policy-state.json: %v", err)
	}
	var record enterprisestatus.PolicyStateRecord
	if err := json.Unmarshal(raw, &record); err != nil || record.EffectiveDigest != "sha256:aa" || record.ConfigGeneration != 3 || record.AppliedAt == "" {
		t.Fatalf("policy-state.json = %s (%v)", raw, err)
	}
}

func warningCodes(result *enterprisestatus.Result) []string {
	codes := []string{}
	for _, warning := range result.Warnings {
		codes = append(codes, warning.Code)
	}
	return codes
}

// A lifecycle run whose config step migrated a config_version 8 config and
// left audit.db block/allow entries in place warns
// local_enforcement_entries_ignored with the count, as on Linux and macOS. A
// run that wrote no new migration record does not (GAP-0292).
func TestWindowsEnterpriseLifecycleReportsIgnoredLocalEnforcementEntries(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	// This test exercises migration reporting. A present TempDir is not a
	// trusted scanner runtime on Windows, especially under Administrator.
	runtimeDir := filepath.Join(t.TempDir(), "absent-scanner-runtime")
	layoutSeam, runnerSeam, scannerSeam := windowsEnterpriseHotConfigLayout, windowsEnterpriseStandaloneRunner, windowsScannerRuntimeDir
	t.Cleanup(func() {
		windowsEnterpriseHotConfigLayout, windowsEnterpriseStandaloneRunner, windowsScannerRuntimeDir = layoutSeam, runnerSeam, scannerSeam
	})
	windowsEnterpriseHotConfigLayout = func() (managed.StandaloneLayout, error) {
		return managed.StandaloneLayout{ConfigPath: configPath, ConfigDir: dir}, nil
	}
	windowsScannerRuntimeDir = func() (string, error) { return runtimeDir, nil }
	migrate := false
	windowsEnterpriseStandaloneRunner = func(context.Context, *cobra.Command, string, []string) (windowsEnterpriseStandaloneRun, error) {
		if migrate {
			record := `{"schema_version":1,"from_version":8,"to_version":9,"migrated_at":"2026-10-01T00:00:00Z","actor":"lifecycle","source_sha256":"` + strings.Repeat("a", 64) + `","result_sha256":"` + strings.Repeat("b", 64) + `","actions_rows_ignored":2}`
			if err := os.WriteFile(config.MigrationRecordPath(configPath), []byte(record), 0o600); err != nil {
				return windowsEnterpriseStandaloneRun{}, err
			}
		}
		return windowsEnterpriseStandaloneRun{Output: []byte(`{"schema_version":1,"ok":true,"action":"upgrade"}`)}, nil
	}
	var changes []string
	ignored := func() []enterprisestatus.Message {
		opts := &windowsEnterpriseLifecycleOptions{jsonOutput: true}
		if _, _, err := runWindowsEnterpriseStandaloneInstaller(context.Background(), &cobra.Command{}, opts,
			`C:\x\install-enterprise.ps1`, []string{"-Action", "Upgrade"}); err != nil {
			t.Fatal(err)
		}
		command := &cobra.Command{}
		command.SetOut(&bytes.Buffer{})
		result := newWindowsEnterpriseStandaloneResult("upgrade", opts)
		_ = finishWindowsEnterpriseStandalone(command, opts, result, 0)
		changes = result.Changes
		var found []enterprisestatus.Message
		for _, warning := range result.Warnings {
			if warning.Code == config.LocalEnforcementEntriesIgnored {
				found = append(found, warning)
			}
		}
		return found
	}
	migrate = true
	if got := ignored(); len(got) != 1 || !strings.HasPrefix(got[0].Message, "2 local block/allow entries in audit.db are ignored") {
		t.Fatalf("migrating run warnings = %+v", got)
	}
	// GAP-0472: the result says what the migration wrote, as on Linux.
	if len(changes) != 1 || !strings.HasPrefix(changes[0], "migrated "+configPath+" to config_version 9") {
		t.Fatalf("migrating run changes = %q", changes)
	}
	migrate = false
	if got := ignored(); len(got) != 0 || len(changes) != 0 {
		t.Fatalf("a run that migrated nothing warned %+v or changed %q", got, changes)
	}
}

// Secure Client keeps the historical ensure preflight even for a standard
// caller; the standalone elevation answer would direct the user to the
// wrong lifecycle profile.
func TestWindowsSecureClientEnsureKeepsHistoricalPreflight(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, map[string]winpath.EnterpriseDeploymentState{
		"secure_client": winpath.EnterpriseDeploymentInstalled,
	})
	originalElevated := windowsEnterpriseIsElevated
	windowsEnterpriseIsElevated = func() bool { return false }
	t.Cleanup(func() { windowsEnterpriseIsElevated = originalElevated })
	for _, profile := range []string{"", "secure_client"} {
		var stdout, stderr bytes.Buffer
		command := &cobra.Command{Use: "ensure"}
		command.SetOut(&stdout)
		command.SetErr(&stderr)
		err := runWindowsEnterpriseLifecycle(context.Background(), command, "ensure",
			&windowsEnterpriseLifecycleOptions{profile: profile})
		if err == nil || !strings.Contains(err.Error(), "ensure is available only for the standalone profile") ||
			strings.Contains(err.Error(), "elevation_required") {
			t.Fatalf("profile %q: error %v", profile, err)
		}
	}
}

// GAP-0660: a config that names a protected credential nobody stored gets a
// credential_missing warning in status, verify and the lifecycle results,
// naming the credential and the command that stores it; a stored one, and
// a run that did not read the deployment, get none.
func TestWindowsEnterpriseWarnsAboutAMissingProtectedCredential(t *testing.T) {
	dir := t.TempDir()
	secrets := filepath.Join(dir, "secrets")
	if err := os.Mkdir(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.yaml")
	body := "enterprise:\n  inspection:\n    llm:\n      credential: llm-judge\n    ai_defense:\n      enabled: true\n      credential: ai-defense-api-key\n"
	if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secrets, "ai-defense-api-key"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	seam := windowsEnterpriseHotConfigLayout
	t.Cleanup(func() { windowsEnterpriseHotConfigLayout = seam })
	windowsEnterpriseHotConfigLayout = func() (managed.StandaloneLayout, error) {
		return managed.StandaloneLayout{ConfigPath: configPath, ConfigDir: dir, SecretsDir: secrets}, nil
	}
	missing := func(action string, installed bool) []enterprisestatus.Message {
		result := enterprisestatus.New(action, managed.ProfileStandalone, "windows", "1.0.0")
		result.Installed = installed
		addWindowsEnterpriseMissingCredentialWarnings(result)
		var found []enterprisestatus.Message
		for _, warning := range result.Warnings {
			if warning.Code == "credential_missing" {
				found = append(found, warning)
			}
		}
		return found
	}
	for _, action := range []string{"status", "verify", "ensure"} {
		got := missing(action, true)
		if len(got) != 1 || !strings.Contains(got[0].Message, "llm-judge (enterprise.inspection.llm.credential)") ||
			!strings.Contains(got[0].Message, "enterprise secret set --name llm-judge") {
			t.Fatalf("%s warnings = %+v", action, got)
		}
	}
	if got := missing("status", false); len(got) != 0 {
		t.Fatalf("a host with nothing installed warned %+v", got)
	}
}

// A Secure Client deployment keeps its profile-conflict refusal for a
// standard user's explicit standalone repair request.
func TestWindowsEnterpriseStandardUserStandaloneRepairOnSecureClient(t *testing.T) {
	stubWindowsEnterpriseDeployments(t, map[string]winpath.EnterpriseDeploymentState{
		"secure_client": winpath.EnterpriseDeploymentInstalled,
	})
	originalElevated := windowsEnterpriseIsElevated
	windowsEnterpriseIsElevated = func() bool { return false }
	t.Cleanup(func() { windowsEnterpriseIsElevated = originalElevated })

	var output bytes.Buffer
	command := &cobra.Command{}
	command.SetOut(&output)
	err := runWindowsEnterpriseLifecycle(context.Background(), command, "repair",
		&windowsEnterpriseLifecycleOptions{profile: "standalone"})
	if err == nil || !strings.Contains(err.Error(), "profile_conflict") ||
		!strings.Contains(output.String(), "this host carries a secure_client enterprise deployment") ||
		strings.Contains(output.String(), "elevation_required") {
		t.Fatalf("repair --profile standalone: %v, output %q; want profile conflict", err, output.String())
	}
}

// GAP-0864: the verify JSON the Intune Detect script reads carries each
// service's start mode, as the Unix lifecycle reports it, so a stopped and
// disabled guardian reads "(start disabled)". The report line is the shape
// the lifecycle module prints for standalone status and verify.
func TestWindowsEnterpriseVerifyJSONCarriesServiceStartModes(t *testing.T) {
	line := `{"schema_version":1,"ok":false,"action":"verify","installed":true,"transaction_pending":false,` +
		`"gateway_service":"DefenseClawGateway","guardian_service":"DefenseClawHookGuardian",` +
		`"gateway_service_state":"running","guardian_service_state":"stopped",` +
		`"enumerator_service":"DefenseClawHookEnumerator","enumerator_service_state":"running",` +
		`"sensor_helper_service":"DefenseClawSensorHelper","sensor_helper_service_state":"running",` +
		`"service_start_modes":{"DefenseClawGateway":"auto","DefenseClawHookGuardian":"disabled",` +
		`"DefenseClawHookEnumerator":"auto","DefenseClawSensorHelper":"auto"},` +
		`"errors":["service DefenseClawHookGuardian startup mode drift: 4, expected 2"]}`
	report, err := parseWindowsEnterpriseInstallerReport([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	result := enterprisestatus.New("verify", "standalone", "windows", "test")
	applyWindowsEnterpriseInstallerReport(result, nil, report, windowsEnterpriseStandaloneRun{})
	body, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Services []struct {
			Name      string `json:"name"`
			State     string `json:"state"`
			StartMode string `json:"start_mode"`
		} `json:"services"`
	}
	if err := json.Unmarshal(body, &document); err != nil {
		t.Fatal(err)
	}
	modes := map[string]string{}
	for _, service := range document.Services {
		modes[service.Name] = service.State + "/" + service.StartMode
	}
	if modes["DefenseClawHookGuardian"] != "stopped/disabled" || modes["DefenseClawGateway"] != "running/auto" {
		t.Fatalf("services = %s", body)
	}
}

// GAP-0865: a config that moves gateway.api_port of an installed deployment
// is refused before ensure stops anything, with the installed port and the
// way to keep it.
func TestPlanWindowsEnterpriseEnsureRefusesAnAPIPortChange(t *testing.T) {
	original := windowsEnterpriseConfigAPIPort
	t.Cleanup(func() { windowsEnterpriseConfigAPIPort = original })
	windowsEnterpriseConfigAPIPort = func(path string) (int, error) {
		if path == "" {
			return 18970, nil
		}
		return 18971, nil
	}
	opts := windowsEnterpriseLifecycleOptions{
		profile: "standalone", resolvedProfile: "standalone", productVersion: "1.4.0", configPath: `C:\stage\config.yaml`,
	}
	status := windowsEnterpriseInstallerReport{OK: true, Installed: true, InstalledVersion: "1.4.0"}
	_, err := planWindowsEnterpriseEnsure(&status, &opts, `C:\stage\install-enterprise.ps1`)
	if err == nil || !errors.Is(err, errWindowsEnterpriseInvalidArguments) ||
		!strings.Contains(err.Error(), "gateway.api_port from 18970 to 18971") || !strings.Contains(err.Error(), "no service was stopped") {
		t.Fatalf("err = %v", err)
	}
}

// A direct upgrade checks the installed API port before starting the installer.
func TestWindowsEnterpriseDirectUpgradeRefusesAnAPIPortChange(t *testing.T) {
	originalPort, originalConnectors := windowsEnterpriseConfigAPIPort, windowsEnterpriseStagedConnectors
	originalRunner, originalObserver := windowsEnterpriseStandaloneRunner, windowsEnterpriseStandaloneObserver
	t.Cleanup(func() {
		windowsEnterpriseConfigAPIPort, windowsEnterpriseStagedConnectors = originalPort, originalConnectors
		windowsEnterpriseStandaloneRunner, windowsEnterpriseStandaloneObserver = originalRunner, originalObserver
	})
	windowsEnterpriseStagedConnectors = func(string) ([]string, error) { return []string{"codex"}, nil }
	windowsEnterpriseConfigAPIPort = func(path string) (int, error) {
		if path == "" {
			return 18970, nil
		}
		return 18971, nil
	}
	called := false
	windowsEnterpriseStandaloneRunner = func(context.Context, *cobra.Command, string, []string) (windowsEnterpriseStandaloneRun, error) {
		called = true
		return windowsEnterpriseStandaloneRun{}, nil
	}
	windowsEnterpriseStandaloneObserver = func(*enterprisestatus.Result, *windowsEnterpriseLifecycleOptions) string { return "" }
	opts := &windowsEnterpriseLifecycleOptions{profile: "standalone", resolvedProfile: "standalone", configPath: `C:\stage\config.yaml`, jsonOutput: true}
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	err := runWindowsEnterpriseStandaloneAction(context.Background(), command, "upgrade", opts, "installer.ps1", nil)
	if called || cliusage.ExitCode(err) != enterprisestatus.WindowsExitInvalidArgs {
		t.Fatalf("installer called = %v, refusal = %v", called, err)
	}
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Errors) != 1 || result.Errors[0].Code != "invalid_arguments" ||
		!strings.Contains(result.Errors[0].Message, "gateway.api_port from 18970 to 18971") {
		t.Fatalf("upgrade result errors = %+v", result.Errors)
	}
}

// GAP-0935: a verify that fails on the same release (an antivirus quarantine
// removed defenseclaw-hook.exe) repairs with this run's payload, which the
// planner found identical to the recorded one, so the missing file comes
// back; a pending-transaction repair still takes no sources.
func TestWindowsEnterpriseEnsureRepairAfterAFailedVerifyKeepsThePayload(t *testing.T) {
	originalRestore := windowsEnterpriseRestoreStartModes
	t.Cleanup(func() { windowsEnterpriseRestoreStartModes = originalRestore })
	windowsEnterpriseRestoreStartModes = func(*windowsEnterpriseInstallerReport) error {
		t.Fatal("committed repair must not restore pre-transaction service modes")
		return nil
	}
	failed := installedStatus("verify")
	failed["ok"] = false
	failed["errors"] = []string{`managed path is missing: C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw-hook.exe`}
	stub := &ensureStub{t: t, replies: []map[string]any{installedStatus("status"), failed, installedStatus("repair")}}
	stub.install(t)
	command := &cobra.Command{}
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&bytes.Buffer{})
	if err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, ensureTestOptions(), `C:\stage\install-enterprise.ps1`); err != nil {
		t.Fatalf("ensure: %v\n%s", err, stdout.String())
	}
	if len(stub.calls) != 3 || stub.calls[2][1] != "Repair" ||
		!strings.Contains(strings.Join(stub.calls[2], " "), `-HookBinary C:\stage\defenseclaw-hook.exe`) {
		t.Fatalf("installer runs %q", stub.calls)
	}
	// #1282: the repair warning names the check that failed.
	var result enterprisestatus.Result
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("decode result: %v: %s", err, stdout.String())
	}
	named := false
	for _, warning := range result.Warnings {
		named = named || warning.Code == "ensure_repair" &&
			strings.Contains(warning.Message, `verify_failed: managed path is missing: C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw-hook.exe`)
	}
	if !named {
		t.Fatalf("the repair did not name the failed verify check: %+v", result.Warnings)
	}
}

func TestWindowsEnterpriseEnsureRepairsMissingOrModifiedInstalledCompiler(t *testing.T) {
	for _, failure := range []string{"installed artifact recorded in metadata is missing: compiler", "installed artifact hash drift: compiler"} {
		t.Run(failure, func(t *testing.T) {
			failed := installedStatus("verify")
			failed["ok"] = false
			failed["errors"] = []string{failure}
			stub := &ensureStub{t: t, replies: []map[string]any{installedStatus("status"), failed, installedStatus("repair")}}
			stub.install(t)
			command := &cobra.Command{}
			command.SetOut(&bytes.Buffer{})
			command.SetErr(&bytes.Buffer{})
			if err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, ensureTestOptions(), `C:\stage\install-enterprise.ps1`); err != nil {
				t.Fatal(err)
			}
			if len(stub.calls) != 3 || stub.calls[2][1] != "Repair" ||
				!strings.Contains(strings.Join(stub.calls[2], " "), `-PolicyCompiler C:\stage\policy_compiler.py`) {
				t.Fatalf("Fleet compiler repair did not retain source: %q", stub.calls)
			}
		})
	}
}

// stubWindowsEnterpriseRulePackPreflight points the preflight at a test
// layout and a config that pins pack, and replaces the pack trust check.
func stubWindowsEnterpriseRulePackPreflight(t *testing.T, trust func(dir, label, account string) error) (configPath, pack string) {
	t.Helper()
	pack = t.TempDir()
	body := strings.Replace(strings.Replace(standaloneGatewayCheckConfig, "config_version: 8\n", "config_version: 9\n", 1),
		`  rule_pack_dir: ""`, "  rule_pack: acme\n  custom_packs:\n    acme:\n      path: '"+pack+"'\n      digest: sha256:"+strings.Repeat("0", 64), 1)
	configPath = writeStandaloneGatewayCheckConfig(t, body)
	dataDir := t.TempDir()
	originalLayout, originalSource, originalTrust := windowsEnterpriseStandaloneLayoutForPreflight, windowsEnterpriseStandaloneConfigSource, windowsEnterpriseStandaloneRulePackTrust
	t.Cleanup(func() {
		windowsEnterpriseStandaloneLayoutForPreflight = originalLayout
		windowsEnterpriseStandaloneConfigSource = originalSource
		windowsEnterpriseStandaloneRulePackTrust = originalTrust
	})
	windowsEnterpriseStandaloneLayoutForPreflight = func() (managed.StandaloneLayout, error) {
		return managed.StandaloneLayout{ConfigPath: configPath, DataDir: dataDir, SecretsDir: filepath.Join(dataDir, "secrets")}, nil
	}
	windowsEnterpriseStandaloneConfigSource = func(string) error { return nil }
	windowsEnterpriseStandaloneRulePackTrust = trust
	return configPath, pack
}

// GAP-0668, GAP-0672: a config that names a rule pack a standard user can
// change (here a file in its rules folder) is refused by the preflight,
// before anything is stopped, with the account, the file and the icacls fix.
func TestWindowsEnterpriseStandaloneConfigPreflightRefusesAWritableRulePack(t *testing.T) {
	var rules string
	configPath, pack := stubWindowsEnterpriseRulePackPreflight(t, func(dir, label, account string) error {
		rules = filepath.Join(dir, "rules", "markers.yaml")
		return &managed.UntrustedPrincipalError{Path: rules, SID: "S-1-5-11"}
	})
	err := windowsEnterpriseStandaloneConfigPreflight(configPath)
	if err == nil || !strings.Contains(err.Error(), "can write to "+rules) ||
		!strings.Contains(err.Error(), `icacls "`+pack+`" /remove:g "*S-1-5-11" /T /C`) ||
		!strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("preflight = %v, want the writable rules file and the icacls fix", err)
	}
}

// GAP-0672: a repair refuses, before it stops anything, an installed config
// whose rule packs the gateway would not load, so the running gateway keeps
// its last good policy; a pending transaction is left to its recovery.
func TestWindowsEnterpriseStandaloneRepairRulePackPreflight(t *testing.T) {
	stubWindowsEnterpriseRulePackPreflight(t, func(string, string, string) error { return nil })
	originalBuild, originalPending := windowsEnterpriseStandaloneRulePackBuild, windowsEnterpriseStandaloneTransactionPending
	t.Cleanup(func() {
		windowsEnterpriseStandaloneRulePackBuild = originalBuild
		windowsEnterpriseStandaloneTransactionPending = originalPending
	})
	windowsEnterpriseStandaloneRulePackBuild = func(*config.Config) error {
		return errors.New("digest sha256:9760 does not match guardrail.custom_packs.acme.digest")
	}
	windowsEnterpriseStandaloneTransactionPending = func() bool { return false }
	err := windowsEnterpriseStandaloneRepairRulePackPreflight("")
	if err == nil || !strings.Contains(err.Error(), "keeps its last good policy") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("repair preflight = %v, want a refusal that keeps the running gateway", err)
	}
	// GAP-1194: a repair that supplies a valid replacement config installs
	// that config; the pack only the old config selects does not block it.
	if err := windowsEnterpriseStandaloneRepairRulePackPreflight(`C:\stage\config.yaml`); err != nil {
		t.Fatalf("repair preflight with a supplied config = %v, want the old config's packs ignored", err)
	}
	windowsEnterpriseStandaloneTransactionPending = func() bool { return true }
	if err := windowsEnterpriseStandaloneRepairRulePackPreflight(""); err != nil {
		t.Fatalf("repair preflight with a pending transaction = %v, want it left to the recovery", err)
	}
}

// GAP-0741: a profile folder the install plan would refuse is refused by
// the preflight with the folder and the next step; other inspection
// failures are left to the install.
func TestWindowsEnterpriseProfilesPreflightRefusal(t *testing.T) {
	err := windowsEnterpriseProfilesPreflightRefusal(errors.New(`enterprise hooks: reject noncanonical managed runtime baseline: C:\Users\dcw-ch1\.defenseclaw: unexpected DACL`))
	if err == nil || !strings.Contains(err.Error(), `C:\Users\dcw-ch1\.defenseclaw`) ||
		!strings.Contains(err.Error(), "uninstall --all --binaries --yes") || !strings.Contains(err.Error(), "Nothing was changed") {
		t.Fatalf("refusal = %v", err)
	}
	if err := windowsEnterpriseProfilesPreflightRefusal(errors.New("enterprise hooks: resolve profile: not found")); err != nil {
		t.Fatalf("other inspection failure = %v, want it left to the install", err)
	}
}

// GAP-0920, GAP-1041: --force reaches the standalone installer as the
// environment request on its Uninstall run only, never as an installer
// parameter, so the Secure Client installer command line stays unchanged.
func TestWindowsEnterpriseStandaloneForceIsAnEnvironmentRequestOnUninstall(t *testing.T) {
	originalRunner := windowsEnterpriseStandaloneRunner
	t.Cleanup(func() { windowsEnterpriseStandaloneRunner = originalRunner })
	forced := map[string]bool{}
	windowsEnterpriseStandaloneRunner = func(ctx context.Context, _ *cobra.Command, _ string, args []string) (windowsEnterpriseStandaloneRun, error) {
		if containsString(args, "-Force") {
			t.Fatalf("installer args carry -Force: %q", args)
		}
		forced[windowsEnterpriseInstallerAction(args)] = windowsEnterpriseForcedUninstallRequested(ctx)
		body, _ := json.Marshal(map[string]any{"schema_version": 1, "ok": true, "action": "status"})
		return windowsEnterpriseStandaloneRun{Output: body}, nil
	}
	opts := &windowsEnterpriseLifecycleOptions{profile: "standalone", resolvedProfile: "standalone", force: true}
	for _, action := range []string{"status", "uninstall"} {
		if _, _, err := runWindowsEnterpriseStandaloneInstaller(context.Background(), &cobra.Command{}, opts, `C:\x\install-enterprise.ps1`, windowsEnterprisePowerShellArgs(action, opts)); err != nil {
			t.Fatalf("%s: %v", action, err)
		}
	}
	if !forced["Uninstall"] || forced["Status"] {
		t.Fatalf("forced uninstall request by action: %v", forced)
	}
}

// GAP-1214: Setup /ensure NOSTART=1 on a clean host exited 1603 with the
// guardian issues of a deployment whose services stay stopped as asked. The
// install now succeeds with one not_started warning and records the pending
// activation a later repair completes (GAP-1162); any other error still
// fails, and so do the same issues without --no-start.
func TestWindowsNoStartInstallSucceedsWithNotStartedWarning(t *testing.T) {
	metadata := filepath.Join(t.TempDir(), "deployment.json")
	if err := os.WriteFile(metadata, []byte(`{"installed":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	previousMetadata := windowsEnterpriseActivationMetadata
	t.Cleanup(func() { windowsEnterpriseActivationMetadata = previousMetadata })
	windowsEnterpriseActivationMetadata = func() (string, bool) { return metadata, true }
	guardian := []string{
		"guardian status: hook guardian has not completed a reconcile",
		"guardian status: protected hook guardian authorization is missing",
		"guardian status: protected hook guardian activation is missing",
	}
	run := func(opts *windowsEnterpriseLifecycleOptions, errs ...string) *enterprisestatus.Result {
		t.Helper()
		result := enterprisestatus.New("ensure", "standalone", "windows", "1.0.42")
		report := &windowsEnterpriseInstallerReport{OK: true, Action: "install", Installed: true, Errors: errs}
		applyWindowsEnterpriseInstallerReport(result, opts, report, windowsEnterpriseStandaloneRun{})
		applyWindowsEnterpriseAgentSessions(result, opts)
		result.Finish("windows", windowsEnterpriseFailureCodeFor(result))
		return result
	}
	staged := &windowsEnterpriseLifecycleOptions{noStart: true, activationStartedAt: time.Now().UTC()}
	result := run(staged, guardian...)
	notStarted := 0
	for _, warning := range result.Warnings {
		if warning.Code == "not_started" {
			notStarted++
		}
	}
	if !result.OK || result.ExitCode != 0 || notStarted != 1 {
		t.Fatalf("no-start install: ok=%v exit=%d errors=%+v warnings=%+v", result.OK, result.ExitCode, result.Errors, result.Warnings)
	}
	record := filepath.Join(filepath.Dir(metadata), windowsEnterpriseActivationFileName)
	if data, err := os.ReadFile(record); err != nil || !strings.Contains(string(data), `"pending":true`) {
		t.Fatalf("staged activation record = %q, err = %v", data, err)
	}
	if result := run(staged, append(guardian, "gateway config check failed")...); result.OK || len(result.Errors) != 1 {
		t.Fatalf("no-start install with another error: %+v", result.Errors)
	}
	if result := run(&windowsEnterpriseLifecycleOptions{}, guardian...); result.OK || len(result.Errors) != len(guardian) {
		t.Fatalf("install without --no-start: %+v", result.Errors)
	}
}

// GAP-1749: Setup /install without CONFIG= (a deferred-config install) as
// LocalSystem exited 1603 with the guardian issues of a deployment whose
// services stay stopped and disabled until the repair that brings its
// configuration. The install now succeeds in the waiting state with one
// deferred_config_pending warning and a pending activation record, so that
// repair records the activation; any other error still fails, and so do the
// same issues when the installer did not record the waiting state or the run
// was a normal install.
func TestWindowsDeferredConfigInstallWaitsForConfigurationGAP1749(t *testing.T) {
	metadata := filepath.Join(t.TempDir(), "deployment.json")
	if err := os.WriteFile(metadata, []byte(`{"installed":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	previousMetadata := windowsEnterpriseActivationMetadata
	t.Cleanup(func() { windowsEnterpriseActivationMetadata = previousMetadata })
	windowsEnterpriseActivationMetadata = func() (string, bool) { return metadata, true }
	guardian := []string{
		"guardian status: hook guardian has not completed a reconcile",
		"guardian status: protected hook guardian authorization is missing",
		"guardian status: protected hook guardian activation is missing",
	}
	run := func(opts *windowsEnterpriseLifecycleOptions, waiting bool, errs ...string) *enterprisestatus.Result {
		t.Helper()
		document, err := json.Marshal(map[string]any{
			"schema_version": 1, "ok": true, "action": "install", "installed": true, "transaction_pending": false,
			"deferred_config_pending": waiting, "errors": errs,
		})
		if err != nil {
			t.Fatal(err)
		}
		report, err := parseWindowsEnterpriseInstallerReport(document)
		if err != nil {
			t.Fatal(err)
		}
		result := enterprisestatus.New("install", "standalone", "windows", "1.0.42")
		applyWindowsEnterpriseInstallerReport(result, opts, report, windowsEnterpriseStandaloneRun{})
		applyWindowsEnterpriseAgentSessions(result, opts)
		result.Finish("windows", windowsEnterpriseFailureCodeFor(result))
		return result
	}
	deferred := &windowsEnterpriseLifecycleOptions{deferredConfig: true, activationStartedAt: time.Now().UTC()}
	result := run(deferred, true, guardian...)
	waitingWarnings, notStarted := 0, 0
	for _, warning := range result.Warnings {
		switch warning.Code {
		case "deferred_config_pending":
			waitingWarnings++
			// The completing repair is named in the forms that run on a
			// managed computer, where Setup is not installed.
			for _, want := range []string{
				"`" + managed.WindowsSetupCommand("/repair") + " CONFIG=<config.yaml> MANIFEST=<targets.yaml>`",
				windowsEnterpriseAdminCommand("repair", "--config", "<config.yaml>", "--manifest", "<targets.yaml>"),
				managed.WindowsSetupSource,
				"elevated PowerShell prompt",
			} {
				if !strings.Contains(warning.Message, want) {
					t.Errorf("deferred_config_pending warning %q does not name %q", warning.Message, want)
				}
			}
		case "not_started":
			notStarted++
		}
	}
	if !result.OK || result.ExitCode != 0 || len(result.Errors) != 0 || waitingWarnings != 1 || notStarted != 0 {
		t.Fatalf("deferred-config install: ok=%v exit=%d errors=%+v warnings=%+v", result.OK, result.ExitCode, result.Errors, result.Warnings)
	}
	record := filepath.Join(filepath.Dir(metadata), windowsEnterpriseActivationFileName)
	if data, err := os.ReadFile(record); err != nil || !strings.Contains(string(data), `"pending":true`) || strings.Contains(string(data), `"activated_at"`) {
		t.Fatalf("deferred-config activation record = %q, err = %v (want pending, not activated)", data, err)
	}
	if result := run(deferred, true, append(guardian, "gateway config check failed")...); result.OK || len(result.Errors) != 1 {
		t.Fatalf("deferred-config install with another error: %+v", result.Errors)
	}
	if result := run(deferred, false, guardian...); result.OK || len(result.Errors) != len(guardian) {
		t.Fatalf("deferred-config install the installer did not record as waiting: %+v", result.Errors)
	}
	if result := run(&windowsEnterpriseLifecycleOptions{}, true, guardian...); result.OK || len(result.Errors) != len(guardian) {
		t.Fatalf("install without --deferred-config: %+v", result.Errors)
	}
}

// #1105, GAP-0211: the upgrade from 1.0.2 went on without a signed-out
// account whose DefenseClaw folder is untrusted. The result names the
// account and the folder once, as the informational
// user_runtime_folder_untrusted warning, and no error.
func TestWindowsEnterpriseResultNamesSignedOutUntrustedFolders(t *testing.T) {
	entry := `DCFC\r103gb13-u1 (S-1-5-21-1-2-3-1123): C:\Users\r103gb13-u1\.defenseclaw\hooks`
	document, err := json.Marshal(map[string]any{
		"schema_version": 1, "ok": true, "action": "upgrade", "installed": true, "transaction_pending": false,
		"errors":                       []string{},
		"signed_out_untrusted_folders": []string{entry},
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err := parseWindowsEnterpriseInstallerReport(document)
	if err != nil {
		t.Fatal(err)
	}
	result := enterprisestatus.New("ensure", "standalone", "windows", "1.0.42")
	addWindowsEnterpriseRecoveryGatewayWarnings(result, report)
	addWindowsEnterpriseRecoveryGatewayWarnings(result, report)
	var found []string
	for _, warning := range result.Warnings {
		if warning.Code == windowsEnterpriseUntrustedUserFolderCode {
			found = append(found, warning.Message)
		}
	}
	if len(found) != 1 || !strings.Contains(found[0], "1 signed-out account(s)") ||
		!strings.Contains(found[0], entry) || !strings.Contains(found[0], "at their next sign-in") ||
		!strings.Contains(found[0], "reset its permissions") {
		t.Fatalf("signed-out untrusted folder warning = %q", found)
	}
	if len(result.Errors) != 0 || !enterpriseInformationalWarningCodes[windowsEnterpriseUntrustedUserFolderCode] {
		t.Fatalf("a signed-out untrusted folder became an error: %+v", result.Errors)
	}
}

// G-small loop 4, finding 2: only a missing migration-v9.json, or a config a
// signed bundle owns, means no recorded Cursor correction. A record that is
// there but cannot be read (more than the bound, not a file) or decoded is an
// error, as is a layout that names no config: ensure must not report the
// deployment compliant while the record may prove Cursor's fail mode
// rewritten to open.
func TestWindowsCursorRepairPlannerRefusesARecordItCannotRead(t *testing.T) {
	previousLayout, previousBundle := windowsEnterpriseHotConfigLayout, managedStandaloneBundleCurrent
	t.Cleanup(func() {
		windowsEnterpriseHotConfigLayout, managedStandaloneBundleCurrent = previousLayout, previousBundle
	})
	raw := []byte("config_version: 9\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\nguardrail:\n  mode: observe\n  connectors:\n    cursor:\n      hook_fail_mode: open\n")
	for _, tc := range []struct {
		name    string
		place   func(recordPath string) error
		bundle  bool
		wantErr bool
	}{
		{name: "no record", place: func(string) error { return nil }},
		{name: "undecodable", place: func(p string) error { return os.WriteFile(p, []byte(`{"moved":[`), 0o600) }, wantErr: true},
		// G-small loop round 2: a record that decodes without the fields
		// every migration writes is not "no correction".
		{name: "an empty object", place: func(p string) error { return os.WriteFile(p, []byte(`{}`), 0o600) }, wantErr: true},
		{name: "null", place: func(p string) error { return os.WriteFile(p, []byte(`null`), 0o600) }, wantErr: true},
		{name: "no result digest", place: func(p string) error {
			return os.WriteFile(p, []byte(`{"schema_version":1,"from_version":8,"to_version":9,"migrated_at":"2026-09-01T00:00:00Z","actor":"lifecycle","source_sha256":"`+strings.Repeat("c", 64)+`","moved":[{"source":"config","from":"guardrail.connectors.cursor.hook_fail_mode","to":"guardrail.connectors.cursor.hook_fail_mode","value":"open"}]}`), 0o600)
		}, wantErr: true},
		{name: "past the bound", place: func(p string) error {
			if err := os.WriteFile(p, []byte(`{"schema_version":1}`), 0o600); err != nil {
				return err
			}
			return os.Truncate(p, windowsEnterpriseHotConfigMaxBytes+1)
		}, wantErr: true},
		{name: "a directory", place: func(p string) error { return os.Mkdir(p, 0o700) }, wantErr: true},
		{name: "unreadable record, bundle config", place: func(p string) error { return os.Mkdir(p, 0o700) }, bundle: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := tc.place(config.MigrationRecordPath(path)); err != nil {
				t.Fatal(err)
			}
			windowsEnterpriseHotConfigLayout = func() (managed.StandaloneLayout, error) {
				return managed.StandaloneLayout{ConfigPath: path}, nil
			}
			managedStandaloneBundleCurrent = func() (bool, error) { return tc.bundle, nil }
			pending, err := windowsEnterpriseCursorMigrationRepairPending()
			if pending || (err != nil) != tc.wantErr {
				t.Fatalf("pending = %v, %v; want false with error=%v", pending, err, tc.wantErr)
			}
			if tc.wantErr && !strings.Contains(err.Error(), config.MigrationV9RecordFile) {
				t.Fatalf("error %q does not name %s", err, config.MigrationV9RecordFile)
			}
		})
	}
	// The rows above leave a bundle-owned config stubbed; a layout that
	// names no config is an error whoever owns the config.
	managedStandaloneBundleCurrent = func() (bool, error) { return false, nil }
	for name, layout := range map[string]func() (managed.StandaloneLayout, error){
		"layout failed": func() (managed.StandaloneLayout, error) {
			return managed.StandaloneLayout{}, errors.New("ProgramData is not trusted")
		},
		"no config named": func() (managed.StandaloneLayout, error) { return managed.StandaloneLayout{}, nil },
	} {
		windowsEnterpriseHotConfigLayout = layout
		if pending, err := windowsEnterpriseCursorMigrationRepairPending(); pending || err == nil {
			t.Fatalf("%s: pending = %v, %v; want an error", name, pending, err)
		}
	}
}

// G-small loop 4, finding 2: an elevated ensure that cannot tell whether the
// recorded Cursor correction is owed fails with preflight_failed, with or
// without a supplied config. It never reports compliance and runs no Repair.
func TestWindowsEnsureFailsWhenItCannotReadTheCursorRecord(t *testing.T) {
	originalPending, originalElevated := windowsEnterpriseCursorMigrationRepairPending, windowsEnterpriseIsElevated
	originalBuild, originalTransaction := windowsEnterpriseStandaloneRulePackBuild, windowsEnterpriseStandaloneTransactionPending
	t.Cleanup(func() {
		windowsEnterpriseCursorMigrationRepairPending, windowsEnterpriseIsElevated = originalPending, originalElevated
		windowsEnterpriseStandaloneRulePackBuild, windowsEnterpriseStandaloneTransactionPending = originalBuild, originalTransaction
	})
	stubWindowsEnterpriseRulePackPreflight(t, func(string, string, string) error { return nil })
	windowsEnterpriseStandaloneRulePackBuild = func(*config.Config) error { return nil }
	windowsEnterpriseStandaloneTransactionPending = func() bool { return false }
	windowsEnterpriseIsElevated = func() bool { return true }
	windowsEnterpriseCursorMigrationRepairPending = func() (bool, error) {
		return false, errors.New(`read C:\ProgramData\Cisco\DefenseClaw\etc\migration-v9.json: exceeds 4194304 bytes`)
	}
	for _, withConfig := range []bool{false, true} {
		stub := &ensureStub{t: t, replies: []map[string]any{installedStatus("status"), installedStatus("verify")}}
		stub.install(t)
		var stdout bytes.Buffer
		command := &cobra.Command{}
		command.SetOut(&stdout)
		command.SetErr(&bytes.Buffer{})
		opts := ensureTestOptions()
		if !withConfig {
			opts.configPath, opts.manifestPath = "", ""
		}
		err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, opts, `C:\stage\install-enterprise.ps1`)
		for _, call := range stub.calls {
			if call[1] != "Status" && call[1] != "Verify" {
				t.Fatalf("config=%v: installer calls %v, want no change action", withConfig, stub.calls)
			}
		}
		if cliusage.ExitCode(err) == 0 {
			t.Fatalf("config=%v: ensure = %v, want a failed exit", withConfig, err)
		}
		var result enterprisestatus.Result
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result.OK || result.Noop || len(result.Errors) != 1 || result.Errors[0].Code != "preflight_failed" ||
			!strings.Contains(result.Errors[0].Message, "recorded Cursor fail-mode repair") {
			t.Fatalf("config=%v: ensure result %+v, want preflight_failed", withConfig, result)
		}
	}
}

// G-small: a migration-v9.json that is a link, dangling or live, is an
// error for the Cursor repair planner, never no record: a dangling link read
// through its path looked missing, and ensure reported compliance while the
// recorded Cursor correction stayed unapplied.
func TestWindowsCursorRepairPlannerRefusesALinkedRecord(t *testing.T) {
	previousLayout, previousBundle := windowsEnterpriseHotConfigLayout, managedStandaloneBundleCurrent
	t.Cleanup(func() {
		windowsEnterpriseHotConfigLayout, managedStandaloneBundleCurrent = previousLayout, previousBundle
	})
	managedStandaloneBundleCurrent = func() (bool, error) { return false, nil }
	raw := []byte("config_version: 9\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\nguardrail:\n  mode: observe\n  connectors:\n    cursor:\n      hook_fail_mode: open\n")
	for _, live := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "record.json")
		if live {
			if err := os.WriteFile(target, []byte(`{"schema_version":1}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		testenv.Symlink(t, target, config.MigrationRecordPath(path))
		windowsEnterpriseHotConfigLayout = func() (managed.StandaloneLayout, error) {
			return managed.StandaloneLayout{ConfigPath: path}, nil
		}
		pending, err := windowsEnterpriseCursorMigrationRepairPending()
		if pending || err == nil || !strings.Contains(err.Error(), config.MigrationV9RecordFile) {
			t.Fatalf("live=%v: pending = %v, %v; want an error naming %s", live, pending, err, config.MigrationV9RecordFile)
		}
	}
}

// Review P2 (q-win-lifecycle loop round 3): a repair whose supplied config is
// refused recovers a pending transaction with the transaction recovery alone
// (Recover, the one Setup runs after a timeout), never with the full
// source-free repair, which went on past the recovery and changed services,
// access lists and hooks for a request it then refused. The recovery takes
// none of the repair's own switches, and the result reports what it
// changed: on the refusal, and for the repair that goes on once its config
// passes after the recovery.
func TestWindowsRepairConfigRefusalRunsOnlyTheTransactionRecovery(t *testing.T) {
	pending := true
	configPath, _ := stubWindowsEnterpriseRulePackPreflight(t, func(string, string, string) error {
		return errors.New("a standard user can write to the pack")
	})
	originalPending := windowsEnterpriseStandaloneTransactionPending
	t.Cleanup(func() { windowsEnterpriseStandaloneTransactionPending = originalPending })
	windowsEnterpriseStandaloneTransactionPending = func() bool { return pending }
	const recovered = "recovered the interrupted lifecycle transaction before checking the supplied config"
	for _, tc := range []struct {
		name             string
		settles, passes  bool
		replies          []map[string]any
		refused          bool
		changes, actions string
	}{
		{name: "recovered, config still refused", settles: true, refused: true, actions: "Recover Status",
			replies: []map[string]any{installedStatus("recover"), installedStatus("status")}, changes: recovered},
		{name: "recovery left the transaction pending", refused: true, actions: "Recover Status",
			replies: []map[string]any{{"schema_version": 1, "ok": false, "action": "recover", "error": "the lifecycle recovery is still pending"}, installedStatus("status")}},
		{name: "recovered, config passes", settles: true, passes: true, actions: "Recover",
			replies: []map[string]any{installedStatus("recover")}, changes: recovered},
	} {
		pending = true
		passes := tc.passes
		// The supplied config is refused until the recovery settles the
		// transaction; a config that passes then needs no compile here.
		windowsEnterpriseStandaloneConfigSource = func(string) error {
			if passes && !pending {
				return nil
			}
			return errors.New("a standard user can write to the config")
		}
		windowsEnterpriseStandaloneLayoutForPreflight = func() (managed.StandaloneLayout, error) {
			return managed.StandaloneLayout{}, errors.New("the test compiles no config")
		}
		stub := &ensureStub{t: t, replies: tc.replies}
		stub.install(t)
		recorded := windowsEnterpriseStandaloneRunner
		settles := tc.settles
		windowsEnterpriseStandaloneRunner = func(ctx context.Context, cmd *cobra.Command, script string, args []string) (windowsEnterpriseStandaloneRun, error) {
			run, err := recorded(ctx, cmd, script, args)
			if settles && windowsEnterpriseInstallerAction(args) == "Recover" {
				pending = false
			}
			return run, err
		}
		command := &cobra.Command{}
		var stdout bytes.Buffer
		command.SetOut(&stdout)
		opts := ensureTestOptions()
		opts.configPath, opts.noStart, opts.attestClaudeEffectivePolicy = configPath, true, true
		refused, err := refuseWindowsEnterpriseStandaloneSuppliedConfig(context.Background(), command, "repair", opts, `C:\stage\install-enterprise.ps1`)
		var actions []string
		for _, call := range stub.calls {
			actions = append(actions, windowsEnterpriseInstallerAction(call))
		}
		recovery := strings.Join(stub.calls[0], " ")
		if refused != tc.refused || strings.Join(actions, " ") != tc.actions ||
			strings.Contains(recovery, configPath) || strings.Contains(recovery, "-NoStart") || strings.Contains(recovery, "-AttestClaudeEffectivePolicy") {
			t.Fatalf("%s: refused=%v (%v), installer runs %q", tc.name, refused, err, stub.calls)
		}
		if got := strings.Join(opts.recoveryChanges, " | "); (tc.changes == "") != (got == "") || !strings.HasPrefix(got, tc.changes) ||
			strings.Contains(got, "without new sources") {
			t.Fatalf("%s: recovery changes %q", tc.name, got)
		}
		if !tc.refused {
			continue
		}
		var result enterprisestatus.Result
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if cliusage.ExitCode(err) != 1639 || len(result.Errors) != 1 || result.Errors[0].Code != "invalid_arguments" {
			t.Fatalf("%s: exit %d, result %+v", tc.name, cliusage.ExitCode(err), result)
		}
		if reported := strings.Join(result.Changes, " | "); (tc.changes == "") != (reported == "") || !strings.HasPrefix(reported, tc.changes) {
			t.Fatalf("%s: the refusal reports changes %q", tc.name, reported)
		}
	}
}

// GAP-2265: under Setup the ensure deadline is the --timeout-seconds Setup
// passes (its TIMEOUTSECONDS budget), not the fixed default; a value outside
// Setup's range is refused before anything runs.
func TestWindowsEnterpriseEnsureDeadlineFollowsSetupTimeoutSeconds(t *testing.T) {
	previousTimeout := windowsEnterpriseEnsureTimeout
	windowsEnterpriseEnsureTimeout = 30 * time.Millisecond
	t.Cleanup(func() { windowsEnterpriseEnsureTimeout = previousTimeout })
	stub := &ensureStub{t: t}
	stub.install(t)
	var remaining time.Duration
	windowsEnterpriseStandaloneRunner = func(ctx context.Context, _ *cobra.Command, _ string, _ []string) (windowsEnterpriseStandaloneRun, error) {
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Fatal("ensure ran its installer without a deadline")
		}
		remaining = time.Until(deadline)
		return windowsEnterpriseStandaloneRun{}, errors.New("stop after the deadline check")
	}
	command := &cobra.Command{}
	command.SetOut(&bytes.Buffer{})
	command.SetErr(&bytes.Buffer{})
	opts := ensureTestOptions()
	opts.timeoutSeconds = 1680
	_ = runWindowsEnterpriseStandaloneEnsure(context.Background(), command, opts, `C:\stage\install-enterprise.ps1`)
	if remaining < 1670*time.Second || remaining > 1680*time.Second {
		t.Fatalf("ensure deadline %s from now, want the 1680 s Setup passed", remaining)
	}

	for _, seconds := range []int{30, windowsEnterpriseEnsureMaximumTimeoutSeconds + 1} {
		called := false
		windowsEnterpriseStandaloneRunner = func(context.Context, *cobra.Command, string, []string) (windowsEnterpriseStandaloneRun, error) {
			called = true
			return windowsEnterpriseStandaloneRun{}, errors.New("must not run")
		}
		var output bytes.Buffer
		command.SetOut(&output)
		opts := ensureTestOptions()
		opts.timeoutSeconds = seconds
		err := runWindowsEnterpriseStandaloneEnsure(context.Background(), command, opts, `C:\stage\install-enterprise.ps1`)
		if called || cliusage.ExitCode(err) != enterprisestatus.WindowsExitInvalidArgs {
			t.Fatalf("--timeout-seconds %d: ran=%v exit=%d (%v)", seconds, called, cliusage.ExitCode(err), err)
		}
		var result enterprisestatus.Result
		if err := json.Unmarshal(output.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if len(result.Errors) != 1 || result.Errors[0].Code != "invalid_arguments" {
			t.Fatalf("--timeout-seconds %d result %+v", seconds, result.Errors)
		}
	}
}

// GAP-2307: a purge that removed the target manifest and then failed on a
// held per-user file must not advise a rerun that finds no account; it names
// the folders to delete by hand. While the manifest stays, the rerun advice
// stays.
func TestWindowsEnterprisePurgeUserStateRemainingAfterTheManifestWentNamesTheFoldersToDelete(t *testing.T) {
	restore := windowsEnterprisePurgeManifestExists
	t.Cleanup(func() { windowsEnterprisePurgeManifestExists = restore })
	stateRoot := filepath.Join(t.TempDir(), "DefenseClaw")
	remaining := json.RawMessage(`["S-1-5-21-1-2-3-1017: C:\\Users\\u1\\.defenseclaw: RemoveAll held.log: in use"]`)
	for _, tc := range []struct {
		name      string
		manifest  bool
		stateRoot string
		wantRerun bool
	}{
		{name: "manifest removed", manifest: false, stateRoot: stateRoot, wantRerun: false},
		{name: "manifest kept", manifest: true, stateRoot: stateRoot, wantRerun: true},
		{name: "no state root", manifest: false, stateRoot: "", wantRerun: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked string
			windowsEnterprisePurgeManifestExists = func(path string) bool { asked = path; return tc.manifest }
			result := enterprisestatus.Result{}
			report := &windowsEnterpriseInstallerReport{StateRoot: tc.stateRoot, UserStateRemaining: remaining}
			addWindowsEnterpriseUserStateWarning(&result, report)
			if len(result.Errors) != 1 || result.Errors[0].Code != "per_user_state_remaining" {
				t.Fatalf("errors = %+v", result.Errors)
			}
			message := result.Errors[0].Message
			rerun := strings.Contains(message, "then run /uninstall PURGE=1 again as LocalSystem")
			byHand := strings.Contains(message, "delete each folder named below by hand") &&
				strings.Contains(message, "no longer finds them") &&
				strings.Contains(message, "Do not delete a folder kept for the account's agent registrations")
			if rerun != tc.wantRerun || byHand == tc.wantRerun || !strings.Contains(message, `.defenseclaw`) {
				t.Fatalf("message = %q", message)
			}
			if tc.stateRoot != "" && asked != filepath.Join(stateRoot, "hook-guardian", "targets.yaml") {
				t.Fatalf("manifest probe = %q", asked)
			}
		})
	}
}

// rel-1-0-6:GAP-0369: a notice phase line (the hook-swap fallback) stays in
// the lifecycle log diagnostics even when many ordinary phases follow it;
// ordinary lines keep their last-12 window and 160-byte limit.
func TestWindowsEnterprisePhaseLinesKeepNoticesWhereverTheyFall(t *testing.T) {
	var stderr strings.Builder
	stderr.WriteString("plain stderr line\n")
	stderr.WriteString("DC_LIFECYCLE_PHASE: 2026-11-01T00:00:00Z notice: one-step swap refused for C:\\Program Files\\Cisco\\DefenseClaw\\bin\\defenseclaw-hook.exe (link:1); replacing it with File.Replace, so an agent starting it in that moment can get an error (GAP-0369)\r\n")
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&stderr, "DC_LIFECYCLE_PHASE: 2026-11-01T00:00:%02dZ native process wait %d\n", i, i)
	}
	stderr.WriteString("DC_LIFECYCLE_PHASE: 2026-11-01T00:01:00Z " + strings.Repeat("x", 200) + "\n")
	lines := windowsEnterprisePhaseLines([]byte(stderr.String()))
	if len(lines) != 13 {
		t.Fatalf("got %d lines, want the notice and the last 12 ordinary ones: %q", len(lines), lines)
	}
	if !strings.Contains(lines[0], "notice: one-step swap refused") || !strings.HasSuffix(lines[0], "(GAP-0369)") {
		t.Fatalf("the notice was not kept first and whole: %q", lines[0])
	}
	if lines[1] != "DC_LIFECYCLE_PHASE: 2026-11-01T00:00:28Z native process wait 28" ||
		lines[12] != "DC_LIFECYCLE_PHASE: 2026-11-01T00:00:39Z native process wait 39" {
		t.Fatalf("ordinary window changed: %q", lines[1:])
	}
	var many strings.Builder
	for i := 0; i < 30; i++ {
		fmt.Fprintf(&many, "DC_LIFECYCLE_PHASE: 2026-11-01T00:00:00Z notice: n%d\n", i)
	}
	many.WriteString("DC_LIFECYCLE_PHASE: 2026-11-01T00:00:00Z notice: " + strings.Repeat("y", 600) + "\n")
	if got := windowsEnterprisePhaseLines([]byte(many.String())); len(got) != windowsEnterpriseNoticePhaseLimit {
		t.Fatalf("kept %d notices, want the limit %d", len(got), windowsEnterpriseNoticePhaseLimit)
	}
	if windowsEnterpriseNoticePhaseLine("notice: without a timestamp") || !windowsEnterpriseNoticePhaseLine("2026-11-01T00:00:00Z notice: x") {
		t.Fatal("notice detection reads the stage after the timestamp")
	}
}

// GAP-0900: a kept link is named once in the uninstall result, with the command
// that removes only the link in the words status uses, and a folder DefenseClaw
// created at or below the link is not named again by created_folders_kept (its
// record stays). A kept folder that is not behind a link is still named.
func TestWindowsEnterpriseUninstallNamesAKeptLinkOnceWithItsFix(t *testing.T) {
	const base = `{"schema_version":1,"action":"uninstall","installed":false,"transaction_pending":false,"ok":true,"errors":[]`
	const keptLink = `: kept: a link sits here; DefenseClaw does not follow, change or remove it`
	for _, tc := range []struct{ name, link, report string }{
		{"cursor", `C:\ProgramData\Cursor`, base + `,"machine_state_remaining":["C:\\ProgramData\\Cursor` + keptLink + `"],` +
			`"created_folders_kept":["C:\\ProgramData\\Cursor: a folder DefenseClaw created stays, and so does its record: reparse points are not allowed in managed path: C:\\ProgramData\\Cursor",` +
			`"C:\\ProgramData\\Cisco: a folder DefenseClaw created stays, and so does its record: the lifecycle folder in it keeps the records of the folders that stayed"]}`},
		{"claude code", `C:\Program Files\ClaudeCode`, base + `,"machine_state_remaining":["C:\\Program Files\\ClaudeCode` + keptLink + `","C:\\Program Files\\ClaudeCode` + keptLink + `"],` +
			`"created_folders_kept":["C:\\Program Files\\ClaudeCode\\managed-settings.d: a folder DefenseClaw created stays, and so does its record: reparse points are not allowed in managed path: C:\\Program Files\\ClaudeCode",` +
			`"C:\\Program Files\\ClaudeCode: a folder DefenseClaw created stays, and so does its record: reparse points are not allowed in managed path: C:\\Program Files\\ClaudeCode"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := parseWindowsEnterpriseInstallerReport([]byte(tc.report))
			if err != nil {
				t.Fatal(err)
			}
			result := enterprisestatus.New("uninstall", "standalone", "windows", "test")
			applyWindowsEnterpriseInstallerReport(result, &windowsEnterpriseLifecycleOptions{purge: true}, report, windowsEnterpriseStandaloneRun{})
			named := 0
			for _, warning := range result.Warnings {
				named += strings.Count(warning.Message, tc.link)
				if warning.Code == "created_folders_kept" && strings.Contains(warning.Message, tc.link) {
					t.Fatalf("a folder at or below the kept link is named again: %q", warning.Message)
				}
			}
			var kept string
			for _, warning := range result.Warnings {
				if warning.Code == "machine_state_kept" {
					kept = warning.Message
				}
			}
			fix := windowsEnterpriseRemoveLinkFix(tc.link)
			if strings.Count(kept, "a link sits here") != 1 || strings.Count(kept, fix) != 1 || !strings.Contains(kept, `cmd /c rmdir "`+tc.link+`"`) {
				t.Fatalf("the kept link is not named once with its fix: %q", kept)
			}
			// The path occurs in the entry and in the command, nowhere else.
			if named != 2 {
				t.Fatalf("the link path occurs %d times in the warnings, want 2 (the entry and its command): %+v", named, result.Warnings)
			}
		})
	}
	// A kept folder that is not behind a link is still named.
	report, err := parseWindowsEnterpriseInstallerReport([]byte(base + `,"machine_state_remaining":["C:\\ProgramData\\Cursor` + keptLink + `"],` +
		`"created_folders_kept":["C:\\ProgramData\\Cisco: a folder DefenseClaw created stays, and so does its record: x"]}`))
	if err != nil {
		t.Fatal(err)
	}
	result := enterprisestatus.New("uninstall", "standalone", "windows", "test")
	applyWindowsEnterpriseInstallerReport(result, &windowsEnterpriseLifecycleOptions{purge: true}, report, windowsEnterpriseStandaloneRun{})
	folders := 0
	for _, warning := range result.Warnings {
		if warning.Code == "created_folders_kept" && strings.HasPrefix(warning.Message, `C:\ProgramData\Cisco:`) {
			folders++
		}
	}
	if folders != 1 {
		t.Fatalf("a kept folder beside the link was dropped: %+v", result.Warnings)
	}
}

// rel-1-0-10 GAP-2416: step lines are kept wherever they fall, so the
// minutes a compliant ensure spends between native calls can be placed. A
// run with more steps than the limit keeps its last ones (a slow last
// stretch is where the time went); the ordinary window still keeps its last
// 12 lines.
func TestWindowsEnterprisePhaseLinesKeepSteps(t *testing.T) {
	var stderr strings.Builder
	for i := 0; i < 30; i++ {
		fmt.Fprintf(&stderr, "DC_LIFECYCLE_PHASE: 2026-11-01T00:00:%02dZ step: deployment check: s%d\n", i, i)
		fmt.Fprintf(&stderr, "DC_LIFECYCLE_PHASE: 2026-11-01T00:00:%02dZ native process wait %d\n", i, i)
	}
	lines := windowsEnterprisePhaseLines([]byte(stderr.String()))
	if len(lines) != windowsEnterpriseStepPhaseLimit+12 {
		t.Fatalf("got %d lines, want %d steps and 12 ordinary lines: %q", len(lines), windowsEnterpriseStepPhaseLimit, lines)
	}
	if lines[0] != "DC_LIFECYCLE_PHASE: 2026-11-01T00:00:06Z step: deployment check: s6" ||
		lines[windowsEnterpriseStepPhaseLimit-1] != "DC_LIFECYCLE_PHASE: 2026-11-01T00:00:29Z step: deployment check: s29" ||
		lines[windowsEnterpriseStepPhaseLimit] != "DC_LIFECYCLE_PHASE: 2026-11-01T00:00:18Z native process wait 18" {
		t.Fatalf("steps or the ordinary window changed: %q", lines)
	}
	if windowsEnterpriseStepPhaseLine("step: without a timestamp") || !windowsEnterpriseStepPhaseLine("2026-11-01T00:00:00Z step: x") {
		t.Fatal("step detection reads the stage after the timestamp")
	}
}

// The deployment check marks each of its steps, so the lifecycle log places
// a slow one (GAP-2416).
func TestWindowsEnterpriseDeploymentCheckMarksItsSteps(t *testing.T) {
	module, err := os.ReadFile(filepath.Join("..", "..", "packaging", "windows", "DefenseClawEnterprise.psm1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{"metadata", "manifest adoption", "access lists", "installed artifacts", "services", "installed config", "guardian readiness"} {
		if !strings.Contains(string(module), "Write-DefenseClawLifecyclePhase -Stage 'step: deployment check: "+stage+"'") {
			t.Fatalf("the deployment check does not mark its %s step", stage)
		}
	}
}
