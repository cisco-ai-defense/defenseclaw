// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/cliusage"
	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
	"github.com/defenseclaw/defenseclaw/internal/hookcli"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

func TestRefusePerUserGatewayOnManagedHost(t *testing.T) {
	descriptor := filepath.Join(t.TempDir(), "managed-runtime.json")
	restore, restoreWindows, restoreTrust := hookcli.ManagedHostDescriptorPath, hookcli.ManagedHostWindowsStandalone, hookcli.ManagedHostRecordTrusted
	hookcli.ManagedHostDescriptorPath = func() string { return descriptor }
	hookcli.ManagedHostWindowsStandalone = func() (string, bool) { return "", false }
	hookcli.ManagedHostRecordTrusted = func(string) error { return nil }
	defer func() {
		hookcli.ManagedHostDescriptorPath, hookcli.ManagedHostWindowsStandalone, hookcli.ManagedHostRecordTrusted = restore, restoreWindows, restoreTrust
	}()
	t.Setenv(managed.DeploymentModeEnv, "")

	if err := refusePerUserGatewayOnManagedHost(); err != nil {
		t.Fatalf("unmanaged host refused: %v", err)
	}
	if err := os.WriteFile(descriptor, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := refusePerUserGatewayOnManagedHost()
	if err == nil || !strings.Contains(err.Error(), "managed by your organization") {
		t.Fatalf("managed host allowed a per-user gateway: %v", err)
	}
	t.Setenv(managed.DeploymentModeEnv, managed.DeploymentModeManagedEnterprise)
	if err := refusePerUserGatewayOnManagedHost(); err != nil {
		t.Fatalf("managed service refused: %v", err)
	}
}

func TestRefusePerUserGatewayOnWindowsStandaloneHost(t *testing.T) {
	restore, restoreWindows := hookcli.ManagedHostDescriptorPath, hookcli.ManagedHostWindowsStandalone
	hookcli.ManagedHostDescriptorPath = func() string { return "" }
	defer func() {
		hookcli.ManagedHostDescriptorPath, hookcli.ManagedHostWindowsStandalone = restore, restoreWindows
	}()
	t.Setenv(managed.DeploymentModeEnv, "")

	hookcli.ManagedHostWindowsStandalone = func() (string, bool) { return "", false }
	if err := refusePerUserGatewayOnManagedHost(); err != nil {
		t.Fatalf("a host without a standalone deployment refused: %v", err)
	}
	hookcli.ManagedHostWindowsStandalone = func() (string, bool) {
		return `C:\ProgramData\Cisco\DefenseClaw\install\deployment.json`, true
	}
	err := refusePerUserGatewayOnManagedHost()
	if err == nil || !strings.Contains(err.Error(), "enterprise windows status") {
		t.Fatalf("a Windows standalone host allowed a per-user gateway: %v", err)
	}
	t.Setenv(managed.DeploymentModeEnv, managed.DeploymentModeManagedEnterprise)
	if err := refusePerUserGatewayOnManagedHost(); err != nil {
		t.Fatalf("the managed gateway service refused: %v", err)
	}
}

// On a Windows standalone computer `defenseclaw setup rotate-token` was an
// unknown command; other hosts get no setup command.
func TestManagedWindowsSetupAnswer(t *testing.T) {
	restore := hookcli.ManagedHostWindowsStandalone
	defer func() { hookcli.ManagedHostWindowsStandalone = restore }()
	// The real root pre-run: the answer must not need a per-user config.
	root := &cobra.Command{Use: "defenseclaw", PersistentPreRunE: rootPersistentPreRunE}
	hookcli.ManagedHostWindowsStandalone = func() (string, bool) { return "", false }
	addManagedWindowsSetupAnswer(root)
	if len(root.Commands()) != 0 {
		t.Fatalf("a host without a standalone deployment got %v", root.Commands())
	}
	hookcli.ManagedHostWindowsStandalone = func() (string, bool) { return `HKLM\SOFTWARE\Cisco\DefenseClaw\Enterprise`, true }
	// GAP-2639: a refused writer is reported for the managed audit log; a
	// reader, a scan and help are not.
	var reported []string
	restoreReport := reportManagedCommandRefusal
	t.Cleanup(func() { reportManagedCommandRefusal = restoreReport })
	reportManagedCommandRefusal = func(command, reason string) { reported = append(reported, command+"/"+reason) }
	addManagedWindowsSetupAnswer(root)
	// The installed managed Windows binary answers the documented writer
	// commands before Cobra can fall through to generic usage.
	for _, tc := range []struct {
		parent *cobra.Command
		name   string
		args   []string
		detail string
	}{
		{configCmd, "set", []string{"guardrail.mode", "observe"}, "admin config"},
		{root, "skill", []string{"block", "dc-x"}, "asset_policy.skill"},
		// GAP-0523: the refusals name the administrator's view of the rules.
		{root, "skill", []string{"list"}, "defenseclaw.exe' policy show`. Nothing was changed."},
		{root, "mcp", []string{"allow", "x"}, "mcp allow did not change it. The admission policy"},
		{root, "plugin", []string{"scan", "--json", `C:\p`}, "an administrator scans a plugin from an elevated PowerShell prompt with `& '" + managedWindowsAdminCLI() +
			"' scan plugin <path>` (a folder outside the user profiles; copy it out first), which runs the gateway's plugin scanner"},
	} {
		child, _, err := tc.parent.Find([]string{tc.name})
		if err != nil || child == tc.parent {
			t.Fatalf("managed command %s not registered: %v", tc.name, err)
		}
		err = child.RunE(child, tc.args)
		if cliusage.ExitCode(err) != 3 || !strings.Contains(err.Error(), tc.detail) {
			t.Fatalf("managed %s refusal = %v", tc.name, err)
		}
	}
	root.SetArgs([]string{"setup", "rotate-token", "--yes"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "managed by your organization") ||
		!strings.Contains(err.Error(), "Rotating the credentials") {
		t.Fatalf("setup rotate-token on a managed Windows computer: %v", err)
	}
	// GAP-0551: every other setup subcommand also ended with the
	// credential-rotation sentence.
	for _, args := range [][]string{{"setup"}, {"setup", "claude-code"}, {"setup", "codex"}, {"setup", "guardrail", "--disable"}, {"setup", "llm"}, {"setup", "kiro"}, {"setup", "trusted-paths"}} {
		root.SetArgs(args)
		if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "per-user setup commands are not available") ||
			strings.Contains(err.Error(), "Rotating") || !strings.HasSuffix(err.Error(), "Nothing was changed.") ||
			!strings.Contains(err.Error(), "checks your account's connectors from an elevated PowerShell prompt with `& '") {
			t.Fatalf("%v on a managed Windows computer: %v", args, err)
		}
	}
	// GAP-0779: the MCP scanner named trusted-paths as a remedy, and the
	// refusal spoke of rotating credentials.
	root.SetArgs([]string{"setup", "trusted-paths", "add", `C:\Program Files\nodejs`})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "Program Files") || strings.Contains(err.Error(), "Rotating") {
		t.Fatalf("setup trusted-paths on a managed Windows computer: %v", err)
	}
	root.SetArgs([]string{"setup", "kiro"})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "managed by your organization") ||
		!strings.Contains(err.Error(), "guardrail.connectors.kiro") {
		t.Fatalf("setup kiro on a managed Windows computer: %v", err)
	}
	// `doctor` was an unknown command and `status` printed the raw missing
	// per-user config error (WIN-R1-23).
	root.SetArgs([]string{"doctor"})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "managed by your organization") ||
		!strings.Contains(err.Error(), "session-only HERMES_HOME is NOT COVERED") {
		t.Fatalf("doctor on a managed Windows computer: %v", err)
	}
	// GAP-0536: --help of an answer printed the refusal and exited 1; it
	// prints usage with the answer as the description and exits 0.
	for _, args := range [][]string{{"doctor", "--help"}, {"doctor", "-h"}, {"setup", "codex", "--help"}, {"skill", "list", "-h"}} {
		var out strings.Builder
		root.SetOut(&out)
		root.SetArgs(args)
		if err := root.Execute(); err != nil || !strings.Contains(out.String(), "Usage:") ||
			!strings.Contains(out.String(), "managed") {
			t.Fatalf("%v on a managed Windows computer: err %v, output %q", args, err, out.String())
		}
	}
	root.SetOut(io.Discard)
	reported = nil
	for _, args := range [][]string{
		{"guardrail", "disable"}, {"guardrail", "status"}, {"setup", "codex", "--yes"},
		{"skill", "block", "dc-x"}, {"skill", "list"}, {"plugin", "scan", `C:\p`}, {"doctor"}, {"doctor", "--help"},
	} {
		root.SetArgs(args)
		err := root.Execute()
		if args[0] == "guardrail" && (cliusage.ExitCode(err) != 3 || !strings.Contains(err.Error(), "This device is managed")) {
			t.Fatalf("%v on a managed Windows computer: %v", args, err)
		}
	}
	if set, _, err := configCmd.Find([]string{"set"}); err == nil {
		_ = set.RunE(set, []string{"guardrail.mode", "observe"})
	}
	if want := []string{"guardrail disable/", "setup/", "skill block/", "config set/"}; strings.Join(reported, ",") != strings.Join(want, ",") {
		t.Fatalf("reported refusals %v, want %v", reported, want)
	}
	// GAP-1719: `upgrade` was a bare unknown command.
	root.SetArgs([]string{"upgrade"})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "upgrades are installed by your organization") {
		t.Fatalf("upgrade on a managed Windows computer: %v", err)
	}
	// GAP-0099: so was `rollback`.
	root.SetArgs([]string{"rollback"})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "rollbacks are done by your organization") {
		t.Fatalf("rollback on a managed Windows computer: %v", err)
	}
	t.Setenv(managed.DeploymentModeEnv, "")
	t.Setenv(managed.ConfigPathEnv, "")
	missing := fmt.Errorf("read v8 config C:\\Users\\u\\.defenseclaw\\config.yaml: %w", fs.ErrNotExist)
	status := &cobra.Command{Use: "status"}
	root.AddCommand(status)
	if err := managedWindowsConfigLoadError(status, missing); err == missing ||
		!strings.Contains(err.Error(), "`status` has no per-user deployment") {
		t.Fatalf("status on a managed Windows computer: %v", err)
	}
}

// GAP-1317: status on a managed Linux/macOS host without a per-user config
// gave the raw "read v8 config ... no such file" error.
func TestManagedUnixConfigLoadErrorNamesTheManagedDeployment(t *testing.T) {
	descriptor := filepath.Join(t.TempDir(), "managed-runtime.json")
	restore, restoreWindows, restoreTrust := hookcli.ManagedHostDescriptorPath, hookcli.ManagedHostWindowsStandalone, hookcli.ManagedHostRecordTrusted
	hookcli.ManagedHostDescriptorPath = func() string { return descriptor }
	hookcli.ManagedHostWindowsStandalone = func() (string, bool) { return "", false }
	hookcli.ManagedHostRecordTrusted = func(string) error { return nil }
	defer func() {
		hookcli.ManagedHostDescriptorPath, hookcli.ManagedHostWindowsStandalone, hookcli.ManagedHostRecordTrusted = restore, restoreWindows, restoreTrust
	}()
	t.Setenv(managed.DeploymentModeEnv, "")
	t.Setenv(managed.ConfigPathEnv, "")
	root := &cobra.Command{Use: "defenseclaw-gateway"}
	status := &cobra.Command{Use: "status"}
	root.AddCommand(status)
	missing := fmt.Errorf("read v8 config /home/u/.defenseclaw/config.yaml: %w", fs.ErrNotExist)

	if err := managedWindowsConfigLoadError(status, missing); err != missing {
		t.Fatalf("an unmanaged host changed the error: %v", err)
	}
	if err := os.WriteFile(descriptor, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := managedWindowsConfigLoadError(status, missing)
	if err == missing || !strings.Contains(err.Error(), "managed by your organization ("+descriptor+")") ||
		!strings.Contains(err.Error(), "`status` has no per-user gateway") ||
		!strings.Contains(err.Error(), "enterprise ") {
		t.Fatalf("status on a managed unix host: %v", err)
	}
	// GAP-1196: audit export names its administrator form.
	audit := &cobra.Command{Use: "audit"}
	export := &cobra.Command{Use: "export"}
	root.AddCommand(audit)
	audit.AddCommand(export)
	err = managedWindowsConfigLoadError(export, missing)
	if err == missing || !strings.Contains(err.Error(), "`audit export` has no per-user gateway") ||
		!strings.Contains(err.Error(), "defenseclaw-gateway audit export`") {
		t.Fatalf("audit export on a managed unix host: %v", err)
	}
}

func TestRefusePerUserGatewayIgnoresAnUntrustedDescriptor(t *testing.T) {
	descriptor := filepath.Join(t.TempDir(), "managed-runtime.json")
	if err := os.WriteFile(descriptor, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	restore, restoreWindows, restoreTrust := hookcli.ManagedHostDescriptorPath, hookcli.ManagedHostWindowsStandalone, hookcli.ManagedHostRecordTrusted
	hookcli.ManagedHostDescriptorPath = func() string { return descriptor }
	hookcli.ManagedHostWindowsStandalone = func() (string, bool) { return "", false }
	var checked string
	hookcli.ManagedHostRecordTrusted = func(path string) error {
		checked = path
		return errors.New("owner is a standard user")
	}
	defer func() {
		hookcli.ManagedHostDescriptorPath, hookcli.ManagedHostWindowsStandalone, hookcli.ManagedHostRecordTrusted = restore, restoreWindows, restoreTrust
	}()
	t.Setenv(managed.DeploymentModeEnv, "")

	// A descriptor any user could have planted must not disable every other
	// user's per-user gateway.
	if err := refusePerUserGatewayOnManagedHost(); err != nil {
		t.Fatalf("an untrusted descriptor refused the per-user gateway: %v", err)
	}
	if checked != descriptor {
		t.Fatalf("trust check saw %q, want the descriptor %q", checked, descriptor)
	}
}

func TestManagedRecordTrustedNeedsAnAdministratorOnlyDirectory(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "pd")
	record := filepath.Join(root, "Cisco", "DefenseClaw", "install", "deployment.json")
	install := filepath.Dir(record)
	product := filepath.Dir(install)
	vendor := filepath.Dir(product)
	denied := &fs.PathError{Op: "inspect", Path: "x", Err: fs.ErrPermission}
	untrusted := errors.New("owner is a standard user")
	userWritable := errors.New("untrusted principal has write-like access")

	for _, test := range []struct {
		name    string
		file    error
		dirs    map[string]error // missing entry = denied
		trusted bool
	}{
		{name: "inspectable administrator record", file: nil, trusted: true},
		{name: "user-owned record", file: untrusted},
		{
			name: "standard user below an administrator-only product directory",
			file: denied, dirs: map[string]error{product: nil}, trusted: true,
		},
		{
			name: "standard user below an administrator-only vendor directory",
			file: denied, dirs: map[string]error{vendor: nil}, trusted: true,
		},
		{
			name: "locked record in a user-writable directory",
			file: denied, dirs: map[string]error{product: userWritable, vendor: nil},
		},
		{
			name: "locked record in a user-created directory",
			file: denied, dirs: map[string]error{install: untrusted, vendor: nil},
		},
		{name: "nothing inspectable below the data root", file: denied, dirs: map[string]error{root: nil}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var visited []string
			err := hookcli.ManagedRecordTrusted(record, root,
				func(path string) error {
					if path != record {
						t.Fatalf("file validator got %q", path)
					}
					return test.file
				},
				func(dir string) error {
					visited = append(visited, dir)
					if dir == root || !strings.HasPrefix(dir, root) {
						t.Fatalf("directory validator reached %q, at or above the data root", dir)
					}
					if result, ok := test.dirs[dir]; ok {
						return result
					}
					return fmt.Errorf("inspect %s: %w", dir, denied)
				},
			)
			if (err == nil) != test.trusted {
				t.Fatalf("managedRecordTrusted = %v (visited %v), want trusted=%t", err, visited, test.trusted)
			}
		})
	}
}

// standaloneGuardFixture models a Windows standalone host for the guard's
// decision: the deployment record, its ancestors below %ProgramData% and the
// gateway service the Service Control Manager reports.
type standaloneGuardFixture struct {
	root, record, vendor, gatewayPath string
}

func newStandaloneGuardFixture() standaloneGuardFixture {
	root := filepath.Join(string(filepath.Separator), "pd")
	return standaloneGuardFixture{
		root:        root,
		record:      filepath.Join(root, "Cisco", "DefenseClaw", "install", "deployment.json"),
		vendor:      filepath.Join(root, "Cisco"),
		gatewayPath: `C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw-gateway.exe`,
	}
}

// standardUserTrust is the walk a standard user makes on a real standalone
// host: the record and the administrator-only product directories hide their
// security settings, and the vendor directory decides with vendorErr.
func (f standaloneGuardFixture) standardUserTrust(vendorErr error) func(string) error {
	denied := &fs.PathError{Op: "inspect", Path: f.record, Err: fs.ErrPermission}
	return func(path string) error {
		return hookcli.ManagedRecordTrusted(path, f.root,
			func(string) error { return denied },
			func(dir string) error {
				if dir == f.vendor {
					return vendorErr
				}
				return fmt.Errorf("inspect %s: %w", dir, denied)
			})
	}
}

// service reports the gateway service registered with image, or registerErr.
func (f standaloneGuardFixture) service(image string, registerErr error) func() (string, error) {
	return func() (string, error) {
		if registerErr != nil {
			return "", registerErr
		}
		if err := hookcli.StandaloneGatewayServiceImageMatches(image, f.gatewayPath); err != nil {
			return "", err
		}
		return "service DefenseClawGateway runs " + f.gatewayPath, nil
	}
}

var (
	// errUserWritableVendorDirectory is what the strict check reports for a
	// vendor directory that keeps the ProgramData Users create-child grant,
	// as one created by Secure Client or another Cisco product does.
	errUserWritableVendorDirectory = errors.New(`C:\ProgramData\Cisco: untrusted Windows principal S-1-5-32-545 has write-like access mask 0x116`)
	// errGatewayServiceNotRegistered is the Windows service manager's own
	// text, which ends with a period.
	errGatewayServiceNotRegistered = userSentences("open service DefenseClawGateway: The specified service does not exist as an installed service.")
	standaloneGatewayImage         = `"C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw-gateway.exe"`
	secureClientGatewayImage       = `"C:\Program Files\Cisco\Cisco Secure Client\DefenseClaw\bin\defenseclaw-gateway.exe"`
)

func TestManagedStandaloneRecordCountsFallsBackToTheGatewayService(t *testing.T) {
	f := newStandaloneGuardFixture()
	planted := func(string) error { return errors.New("owner is a standard user") }
	for _, test := range []struct {
		name    string
		trust   func(string) error
		service func() (string, error)
		counts  bool
		where   string
	}{
		{
			name:  "administrator reads the record",
			trust: func(string) error { return nil }, service: f.service("", errGatewayServiceNotRegistered),
			counts: true, where: f.record,
		},
		{
			name:  "standard user below an administrator-only vendor directory",
			trust: f.standardUserTrust(nil), service: f.service("", errGatewayServiceNotRegistered),
			counts: true, where: f.record,
		},
		{
			name:  "standard user below a user-writable vendor directory on a standalone host",
			trust: f.standardUserTrust(errUserWritableVendorDirectory), service: f.service(standaloneGatewayImage, nil),
			counts: true, where: "service DefenseClawGateway runs " + f.gatewayPath,
		},
		{
			name:  "standard user below a user-writable vendor directory without the gateway service",
			trust: f.standardUserTrust(errUserWritableVendorDirectory), service: f.service("", errGatewayServiceNotRegistered),
		},
		{
			name:  "standard user below a user-writable vendor directory with the Secure Client gateway",
			trust: f.standardUserTrust(errUserWritableVendorDirectory), service: f.service(secureClientGatewayImage, nil),
		},
		{
			name:  "planted record without the gateway service",
			trust: planted, service: f.service("", errGatewayServiceNotRegistered),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			where, err := hookcli.ManagedStandaloneRecordCounts(f.record, test.trust, test.service)
			if (err == nil) != test.counts {
				t.Fatalf("managedStandaloneRecordCounts = %q, %v; want counts=%t", where, err, test.counts)
			}
			if where != test.where {
				t.Fatalf("where = %q, want %q", where, test.where)
			}
		})
	}
}

func TestStandaloneGatewayServiceImageMatches(t *testing.T) {
	gateway := `C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw-gateway.exe`
	for image, want := range map[string]bool{
		standaloneGatewayImage: true,
		`"c:\program files\cisco\defenseclaw\bin\DEFENSECLAW-GATEWAY.EXE"`:          true,
		`  "C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw-gateway.exe" --flag`: true,
		`C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw-gateway.exe`:            false,
		`"C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw-gateway.exe`:           false,
		`"C:\Program Files\Cisco\DefenseClaw-Cert\lab\bin\defenseclaw-gateway.exe"`: false,
		`"C:\Program Files\Cisco\DefenseClaw\bin\defenseclaw-gateway.exe.bak"`:      false,
		secureClientGatewayImage: false,
		``:                       false,
	} {
		if got := hookcli.StandaloneGatewayServiceImageMatches(image, gateway) == nil; got != want {
			t.Errorf("standaloneGatewayServiceImageMatches(%q) matched=%t, want %t", image, got, want)
		}
	}
	if hookcli.StandaloneGatewayServiceImageMatches(standaloneGatewayImage, "") == nil {
		t.Error("an empty gateway path must never match")
	}
}

// status and enterprise hooks status load the config without the root pre-run,
// and the managed Windows answer said "`this command`" instead of naming them.
func TestManagedWindowsConfigOnlyAnswerNamesTheCommand(t *testing.T) {
	restore, restoreAccount := hookcli.ManagedHostWindowsStandalone, managedHostCurrentAccount
	t.Cleanup(func() { hookcli.ManagedHostWindowsStandalone, managedHostCurrentAccount = restore, restoreAccount })
	hookcli.ManagedHostWindowsStandalone = func() (string, bool) { return `HKLM\SOFTWARE\Cisco\DefenseClaw\Enterprise`, true }
	managedHostCurrentAccount = func() string { return `HOST\std1` }
	t.Setenv(managed.DeploymentModeEnv, "")
	t.Setenv(managed.ConfigPathEnv, "")
	t.Setenv("DEFENSECLAW_HOME", filepath.Join(t.TempDir(), "absent"))
	err := loadGatewayCommandConfigFor(statusCmd)
	if err == nil || !strings.Contains(err.Error(), "`status` has no per-user deployment") ||
		!strings.Contains(err.Error(), "enterprise policy show --user std1`") {
		t.Fatalf("status on a managed Windows computer: %v", err)
	}
	// GAP-1183: the hints run as typed (the installed CLI, not a bare
	// defenseclaw-gateway that is not on PATH) and are an administrator's.
	for _, want := range []string{"your administrator can check", "elevated PowerShell prompt",
		"& '" + managedWindowsAdminCLI() + "' enterprise windows status --profile standalone"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("status answer lacks %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "`defenseclaw-gateway ") {
		t.Fatalf("status answer names a command that is not on PATH: %v", err)
	}
}

// cowork-1-0-8 GAP-0076: on managed Windows an elevated prompt (every prompt
// of the built-in Administrator) got only the administrator's checks from
// `status`, and Setup puts no DefenseClaw command on PATH. The answer names
// the user-facing status in full, and only for status.
func TestManagedWindowsStatusAnswerNamesTheStandardUserStatus(t *testing.T) {
	restoreAccount := managedHostCurrentAccount
	t.Cleanup(func() { managedHostCurrentAccount = restoreAccount })
	managedHostCurrentAccount = func() string { return `HOST\dcadmin` }
	where := `HKLM\SOFTWARE\Cisco\DefenseClaw\Enterprise`
	cli := managedWindowsAdminCLI()
	answer := managedWindowsAdminCommandAnswer(where, "status").Error()
	for _, want := range []string{
		"from an elevated PowerShell prompt with `& '" + cli + "' enterprise windows status --profile standalone`",
		"`& '" + cli + "' enterprise policy show --user dcadmin`",
		"sign in as that standard account and run `& '" + cli + "' status` in a PowerShell prompt that is not elevated",
		"every prompt of the built-in Administrator account",
	} {
		if !strings.Contains(answer, want) {
			t.Fatalf("status answer lacks %q: %s", want, answer)
		}
	}
	if !strings.HasSuffix(answer, " Nothing was changed.") {
		t.Fatalf("status answer does not end with Nothing was changed: %s", answer)
	}
	if other := managedWindowsAdminCommandAnswer(where, "doctor").Error(); strings.Contains(other, "' status`") {
		t.Fatalf("doctor answer names the standard user's status: %s", other)
	}
}

// managedWindowsCommandProblems lists what in text does not run as typed in
// PowerShell on a managed Windows computer: a bare `defenseclaw` or
// `defenseclaw-gateway` (Setup puts neither on PATH), a `& '<path>' ...`
// whose path is not the installed defenseclaw.exe or the
// defenseclaw-gateway.exe beside it or that has no arguments, an unbalanced
// backtick, and a `& '...'` command in text that does not say PowerShell
// (cmd.exe answers "& was unexpected at this time") or, when it says
// elevated, not an elevated PowerShell prompt (cowork-1-0-8 GAP-0076), and
// an instruction to run a subcommand that names no executable ("run
// `enterprise windows ensure ...`", g072 review 2 M3).
func managedWindowsCommandProblems(text string) []string {
	cli := managedWindowsAdminCLI()
	gateway := cli[:strings.LastIndexAny(cli, `/\`)+1] + "defenseclaw-gateway.exe"
	parts := strings.Split(text, "`")
	var problems []string
	if len(parts)%2 == 0 {
		problems = append(problems, "unbalanced backtick")
	}
	if strings.Contains(text, "& '") {
		switch {
		case !strings.Contains(text, "PowerShell"):
			problems = append(problems, "a PowerShell command in text that does not say PowerShell")
		case strings.Contains(text, "elevated") && !strings.Contains(text, "elevated PowerShell prompt"):
			problems = append(problems, "an elevated prompt that is not named an elevated PowerShell prompt")
		}
	}
	if managedWindowsVerbOnlyRun.MatchString(text) {
		problems = append(problems, "a run instruction without the executable")
	}
	for index := 1; index < len(parts); index += 2 {
		span := strings.TrimSpace(parts[index])
		first := strings.TrimSuffix(strings.ToLower(strings.Fields(span + " -")[0]), ".exe")
		switch {
		case strings.HasPrefix(span, "& '"):
			path, args, ok := strings.Cut(strings.TrimPrefix(span, "& '"), "' ")
			if !ok || (path != cli && path != gateway) || strings.TrimSpace(args) == "" {
				problems = append(problems, span)
			}
		case first == "defenseclaw" || first == "defenseclaw-gateway":
			problems = append(problems, span)
		}
	}
	return problems
}

// managedWindowsVerbOnlyRun is an instruction to run a DefenseClaw
// subcommand without the executable, the rule of
// managed.TestManagedWindowsCommandsComeFromTheRenderer.
var managedWindowsVerbOnlyRun = regexp.MustCompile("(?i)(\\b(?:re)?run:?\\s+[`'\"]?|\\b(?:with|by|or)\\s+`)enterprise\\s+[a-z]+\\s+[a-z]")

// cowork-1-0-8 GAP-0076, as a class: every managed Windows answer names the
// commands it hands on so they run as typed, and only the status answer,
// which an elevated prompt gets (every prompt of the built-in
// Administrator), names the user-facing status. Answers that hand on no
// command (the admin config is changed through MDM or the management plane)
// are listed in noCommand.
func TestManagedWindowsRefusalsNameRunnableCommands(t *testing.T) {
	where := `HKLM\SOFTWARE\Cisco\DefenseClaw\Enterprise`
	restore, restoreAccount, restoreReport := hookcli.ManagedHostWindowsStandalone, managedHostCurrentAccount, reportManagedCommandRefusal
	t.Cleanup(func() {
		hookcli.ManagedHostWindowsStandalone, managedHostCurrentAccount, reportManagedCommandRefusal = restore, restoreAccount, restoreReport
	})
	hookcli.ManagedHostWindowsStandalone = func() (string, bool) { return where, true }
	managedHostCurrentAccount = func() string { return `HOST\dcadmin` }
	reportManagedCommandRefusal = func(string, string) {}
	t.Setenv(managed.DeploymentModeEnv, "")
	t.Setenv(managed.ConfigPathEnv, "")

	answers := map[string]string{}
	for _, command := range []string{"status", "doctor", "audit export", "enterprise hooks status", "this command"} {
		answers["config-only "+command] = managedWindowsAdminCommandAnswer(where, command).Error()
	}
	answers["tui"] = managedWindowsTUIAnswer(where).Error()
	answers["upgrade"] = managedWindowsVersionChangeAnswer(where, "upgrade", "upgrades are installed").Error()
	answers["rollback"] = managedWindowsVersionChangeAnswer(where, "rollback", "rollbacks are done").Error()
	for _, args := range [][]string{nil, {"codex"}, {"rotate-token"}, {"kiro"}, {"trusted-paths", "add", "x"}} {
		answers["setup "+strings.Join(args, " ")] = managedWindowsSetupRefusal(where, args).Error()
	}
	answers["view policy"] = windowsManagedStandardUserViewAnswer("The admission policy", "policy", "show")
	answers["view sandbox"] = windowsManagedStandardUserViewAnswer("The sandbox registrations", "enterprise", "windows", "sandbox", "list", "--user", "dcadmin")
	answers["inspect status"] = windowsEnterpriseStandardUserInspectionAnswer("status")
	answers["inspect verify"] = windowsEnterpriseStandardUserInspectionAnswer("verify")
	answers["mutation repair"] = windowsEnterpriseStandardUserMutationAnswer("repair", "--attest-claude-effective-policy")
	answers["unchecked health"] = windowsEnterpriseUncheckedHealthMessage("standalone", false)
	answers["unchecked health untrusted pwsh"] = windowsEnterpriseUncheckedHealthMessage("standalone", true)
	answers["stopped service next step"] = windowsEnterpriseStoppedServiceNextStep([]enterprisestatus.Service{
		{Name: "DefenseClawHookGuardian", Kind: "guardian", State: "stopped", Required: true}})
	answers["not healthy"] = windowsEnterpriseNotHealthyMessage(nil, 1)
	answers["claude attestation"] = windowsClaudeAttestationHint()
	if text, ok := windowsEnterpriseInstallerBuildMismatchText("installer module SHA-256 does not match the pinned payload manifest", "uninstall", true); ok {
		answers["build mismatch"] = text
	}
	if err := refusePerUserGatewayOnManagedHost(); err != nil {
		answers["per-user gateway"] = err.Error()
	}
	missing := fmt.Errorf("read v8 config C:\\Users\\dcadmin\\.defenseclaw\\config.yaml: %w", fs.ErrNotExist)
	answers["status config load"] = managedWindowsConfigLoadError(statusCmd, missing).Error()

	// The answers the installed binary gives through its root.
	root := &cobra.Command{Use: "defenseclaw", PersistentPreRunE: rootPersistentPreRunE}
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	addManagedWindowsSetupAnswer(root)
	for _, args := range [][]string{
		{"skill", "scan", `C:\s`}, {"mcp", "scan", "https://example.test/mcp"}, {"plugin", "scan", "--json", `C:\p`},
		{"skill", "list"}, {"skill", "block", "x"}, {"mcp", "allow", "x"}, {"plugin", "unblock", "x"}, {"tool", "block", "x"},
		{"guardrail", "disable"}, {"guardrail", "status"}, {"setup", "codex", "--yes"}, {"tui"}, {"doctor"},
		{"upgrade"}, {"rollback"},
	} {
		root.SetArgs(args)
		if err := root.Execute(); err != nil {
			answers["root "+strings.Join(args, " ")] = err.Error()
		} else {
			t.Fatalf("%v on a managed Windows computer gave no answer", args)
		}
	}
	noCommand := map[string]bool{"root guardrail disable": true}

	for name, answer := range answers {
		if problems := managedWindowsCommandProblems(answer); len(problems) > 0 {
			t.Errorf("%s names commands that do not run as typed %q: %s", name, problems, answer)
		}
		if !noCommand[name] && !strings.Contains(answer, "& '"+strings.TrimSuffix(managedWindowsAdminCLI(), "defenseclaw.exe")) {
			t.Errorf("%s names no command to run: %s", name, answer)
		}
		userStatus := strings.Contains(answer, "`& '"+managedWindowsAdminCLI()+"' status` in a PowerShell prompt that is not elevated")
		if wantUserStatus := name == "config-only status" || name == "status config load"; userStatus != wantUserStatus {
			t.Errorf("%s names the standard user's status: %t, want %t: %s", name, userStatus, wantUserStatus, answer)
		}
	}
	// The managed root help names the administrator's check as typed too.
	help := &cobra.Command{Use: "defenseclaw"}
	help.AddCommand(&cobra.Command{Use: "status"}, &cobra.Command{Use: "enterprise"})
	if !applyManagedHostHelp(help) || !strings.Contains(help.Long, "& '"+managedWindowsAdminCLI()+"' enterprise windows status --profile standalone") {
		t.Fatalf("managed root help = %q", help.Long)
	}
	// The checker itself: a bare command, a wrong path, a path with no
	// arguments and a command without its shell are problems; the installed
	// CLI and gateway in PowerShell are not.
	gateway := strings.TrimSuffix(managedWindowsAdminCLI(), "defenseclaw.exe") + "defenseclaw-gateway.exe"
	for text, want := range map[string]int{
		"run `defenseclaw status`":                                                             1,
		"run `defenseclaw-gateway.exe enterprise windows status`":                              1,
		"in PowerShell run `& 'C:\\Tools\\defenseclaw.exe' status`":                            1,
		"in PowerShell run `& '" + managedWindowsAdminCLI() + "'`":                             1,
		"in PowerShell run `& '" + managedWindowsAdminCLI() + "' status`":                      0,
		"in PowerShell run `& '" + gateway + "' enterprise windows sandbox list`":              0,
		"run `& '" + managedWindowsAdminCLI() + "' status`":                                    1,
		"from an elevated prompt run `& '" + managedWindowsAdminCLI() + "' status`":            1,
		"from an elevated PowerShell prompt run `& '" + managedWindowsAdminCLI() + "' x`":      0,
		"so `status` has no per-user deployment":                                               0,
		"an `unbalanced span":                                                                  1,
		"run `enterprise windows ensure --profile standalone` first":                           1,
		"; run enterprise windows repair, or Setup /repair":                                    1,
		"or `enterprise windows repair --profile standalone --attest-claude-effective-policy`": 1,
		"store its key with `enterprise secret set`":                                           1,
		"`enterprise windows status` reports the deployment":                                   0,
	} {
		if got := len(managedWindowsCommandProblems(text)); got != want {
			t.Errorf("managedWindowsCommandProblems(%q) = %d problems, want %d", text, got, want)
		}
	}
}

// cowork-1-0-8 GAP-0076: the skill, mcp and plugin scan answer named a
// command the people who get it cannot run: a standard account is refused,
// the gateway service refuses a folder inside a user profile, and cmd.exe
// cannot run the `&` form. It says an administrator runs it from an elevated
// PowerShell prompt, on a copy outside the user profiles, and names an MCP
// server as one.
func TestManagedWindowsScanAnswerNamesTheElevatedPowerShellPrompt(t *testing.T) {
	restore, restoreAccount, restoreReport := hookcli.ManagedHostWindowsStandalone, managedHostCurrentAccount, reportManagedCommandRefusal
	t.Cleanup(func() {
		hookcli.ManagedHostWindowsStandalone, managedHostCurrentAccount, reportManagedCommandRefusal = restore, restoreAccount, restoreReport
	})
	hookcli.ManagedHostWindowsStandalone = func() (string, bool) { return `HKLM\SOFTWARE\Cisco\DefenseClaw\Enterprise`, true }
	reportManagedCommandRefusal = func(string, string) {}
	t.Setenv(managed.DeploymentModeEnv, "")
	t.Setenv(managed.ConfigPathEnv, "")
	cli := managedWindowsAdminCLI()
	for _, account := range []string{`HOST\std1`, `HOST\dcadmin`} {
		managedHostCurrentAccount = func() string { return account }
		root := &cobra.Command{Use: "defenseclaw", PersistentPreRunE: rootPersistentPreRunE}
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		addManagedWindowsSetupAnswer(root)
		for _, row := range []struct {
			args []string
			want []string
		}{
			{[]string{"skill", "scan", `C:\Users\std1\.claude\skills\x`}, []string{
				"an administrator scans a skill from an elevated PowerShell prompt with `& '" + cli + "' scan skill <path>`",
				"(a folder outside the user profiles; copy it out first), which runs the gateway's skill scanner"}},
			{[]string{"plugin", "scan", "--json", `C:\p`}, []string{
				"an administrator scans a plugin from an elevated PowerShell prompt with `& '" + cli + "' scan plugin <path>`",
				"(a folder outside the user profiles; copy it out first), which runs the gateway's plugin scanner"}},
			{[]string{"mcp", "scan", "https://example.test/mcp"}, []string{
				"an administrator scans an MCP server from an elevated PowerShell prompt with `& '" + cli + "' scan mcp <url>`, which runs the gateway's MCP scanner"}},
		} {
			root.SetArgs(row.args)
			err := root.Execute()
			if err == nil || cliusage.ExitCode(err) != 3 {
				t.Fatalf("%s: %v gave %v, want the exit 3 answer", account, row.args, err)
			}
			for _, want := range row.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s: %v answer lacks %q: %s", account, row.args, want, err)
				}
			}
			if problems := managedWindowsCommandProblems(err.Error()); len(problems) > 0 || strings.Contains(err.Error(), "a mcp") {
				t.Errorf("%s: %v answer %q: %s", account, row.args, problems, err)
			}
		}
	}
}

// cowork-1-0-8 GAP-0076: the account a managed Windows answer names in its
// command is one PowerShell argument, as typed: "John Smith" was two
// arguments, "O'Brien" broke the quoting and "svc$" expanded as a variable.
func TestManagedWindowsAnswersQuoteTheAccount(t *testing.T) {
	restoreAccount := managedHostCurrentAccount
	t.Cleanup(func() { managedHostCurrentAccount = restoreAccount })
	where := `HKLM\SOFTWARE\Cisco\DefenseClaw\Enterprise`
	for account, want := range map[string]string{
		`HOST\John Smith`: "--user 'John Smith'`",
		`HOST\O'Brien`:    "--user 'O''Brien'`",
		`HOST\svc$`:       "--user 'svc$'`",
		`HOST\dcadmin`:    "--user dcadmin`",
	} {
		managedHostCurrentAccount = func() string { return account }
		for name, answer := range map[string]string{
			"status":  managedWindowsAdminCommandAnswer(where, "status").Error(),
			"tui":     managedWindowsTUIAnswer(where).Error(),
			"inspect": windowsEnterpriseStandardUserInspectionAnswer("verify"),
			"sandbox": windowsManagedStandardUserViewAnswer("The sandbox registrations", "enterprise", "windows", "sandbox", "list", "--user", managedHostCurrentAccountName()),
		} {
			if !strings.Contains(answer, want) {
				t.Errorf("%s: %s answer lacks %q: %s", account, name, want, answer)
			}
			if problems := managedWindowsCommandProblems(answer); len(problems) > 0 {
				t.Errorf("%s: %s answer %q: %s", account, name, problems, answer)
			}
		}
	}
}

// GAP-1182, GAP-1192: --help on a managed computer describes the managed
// gateway and hides the per-user daemon commands it refuses.
func TestManagedHostHelpDescribesTheManagedGateway(t *testing.T) {
	restore := hookcli.ManagedHostWindowsStandalone
	t.Cleanup(func() { hookcli.ManagedHostWindowsStandalone = restore })
	t.Setenv(managed.DeploymentModeEnv, "")
	newRoot := func() *cobra.Command {
		root := &cobra.Command{Use: "defenseclaw-gateway", Long: "per-user sidecar"}
		for _, name := range []string{"start", "stop", "restart", "watchdog", "sandbox", "status", "enterprise", "audit", "connector"} {
			root.AddCommand(&cobra.Command{Use: name, Run: func(*cobra.Command, []string) {}})
		}
		for _, command := range root.Commands() {
			switch command.Name() {
			case "connector":
				command.PersistentFlags().String("connector", "", "resolved from guardrail.connector / openclaw")
			case "enterprise":
				for _, platform := range []string{"linux", "macos", "windows", "policy"} {
					command.AddCommand(&cobra.Command{Use: platform, Run: func(*cobra.Command, []string) {}})
				}
			}
		}
		return root
	}

	hookcli.ManagedHostWindowsStandalone = func() (string, bool) { return "", false }
	restoreDescriptor := hookcli.ManagedHostDescriptorPath
	t.Cleanup(func() { hookcli.ManagedHostDescriptorPath = restoreDescriptor })
	hookcli.ManagedHostDescriptorPath = func() string { return filepath.Join(t.TempDir(), "absent.json") }
	plain := newRoot()
	if applyManagedHostHelp(plain) || plain.Long != "per-user sidecar" {
		t.Fatalf("an unmanaged host changed the help: %q", plain.Long)
	}

	hookcli.ManagedHostWindowsStandalone = func() (string, bool) { return `HKLM\SOFTWARE\Cisco\DefenseClaw\Enterprise`, true }
	root := newRoot()
	if !applyManagedHostHelp(root) {
		t.Fatal("a managed host kept the per-user help")
	}
	for _, want := range []string{"managed gateway", "not available here", "enterprise windows status --profile standalone"} {
		if !strings.Contains(root.Long, want) {
			t.Fatalf("managed help lacks %q:\n%s", want, root.Long)
		}
	}
	if strings.Contains(root.Long, "Run without arguments") || strings.Contains(root.Long, "Python CLI") {
		t.Fatalf("managed help still describes the per-user daemon:\n%s", root.Long)
	}
	for _, command := range root.Commands() {
		if command.Hidden != managedHostPerUserDaemonCommands[command.Name()] {
			t.Fatalf("command %s hidden=%t", command.Name(), command.Hidden)
		}
		if command.Name() == "status" && command.Short != managedHostStatusShort {
			t.Fatalf("managed status row = %q", command.Short)
		}
	}
	// GAP-1719: the subcommand help describes the managed deployment too.
	sub := map[string]*cobra.Command{}
	for _, command := range root.Commands() {
		sub[command.Name()] = command
	}
	// Each user's sandbox daemon serves `sandbox` on a managed computer.
	if sub["sandbox"].Hidden || strings.Contains(root.Long, "watchdog, sandbox") {
		t.Fatalf("managed help hides or refuses sandbox:\n%s", root.Long)
	}
	for _, name := range []string{"status", "enterprise"} {
		if !strings.Contains(sub[name].Long, "enterprise windows status --profile standalone") ||
			strings.Contains(sub[name].Long, "sidecar") || strings.Contains(sub[name].Long, "root/MDM/systemd") {
			t.Fatalf("managed %s help:\n%s", name, sub[name].Long)
		}
	}
	for _, unwanted := range []string{"defenseclaw setup", "defenseclaw.yaml", "openclaw", "S7"} {
		if strings.Contains(sub["connector"].Long, unwanted) {
			t.Fatalf("managed connector help mentions %q:\n%s", unwanted, sub["connector"].Long)
		}
	}
	if flag := sub["connector"].PersistentFlags().Lookup("connector"); strings.Contains(flag.Usage, "openclaw") {
		t.Fatalf("managed --connector usage = %q", flag.Usage)
	}
	for _, platform := range sub["enterprise"].Commands() {
		if platform.Hidden != managedHostOtherPlatforms()[platform.Name()] {
			t.Fatalf("enterprise %s hidden=%t on %s", platform.Name(), platform.Hidden, runtime.GOOS)
		}
	}
	// GAP-1359: the record path is on a line of its own, and the prose
	// wraps at the usual width.
	if !strings.Contains(root.Long, "\n  HKLM\\SOFTWARE\\Cisco\\DefenseClaw\\Enterprise\n") {
		t.Fatalf("record path is not on its own line:\n%s", root.Long)
	}
	for _, line := range strings.Split(root.Long, "\n") {
		if !strings.HasPrefix(line, "  ") && len(line) > 80 {
			t.Fatalf("description line is %d columns: %q", len(line), line)
		}
	}
}
