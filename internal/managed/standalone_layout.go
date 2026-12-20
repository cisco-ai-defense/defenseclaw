// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package managed

import (
	"fmt"
	"path"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/productlayout"
)

// Standalone service identities. The gateway never runs as root or
// LocalSystem in the standalone profile.
const (
	StandaloneLinuxServiceUser  = "defenseclaw"
	StandaloneDarwinServiceUser = "_defenseclaw"
	StandaloneWindowsGatewaySvc = "DefenseClawGateway"

	// StandaloneAPIAddr is the loopback address every standalone gateway
	// listens on. Hooks verify the listener's owner before sending bytes.
	StandaloneAPIAddr = "127.0.0.1:18970"
)

// StandaloneLayout is the fixed filesystem layout of a standalone managed
// deployment. The lifecycle installers, the services, the hook runtime and
// the MDM scripts all derive paths from this one definition, so an
// installer cannot place state where the runtime does not look for it.
//
// Every path is absolute. Unix layouts use forward slashes; the Windows
// layout uses the trusted Program Files and ProgramData roots.
type StandaloneLayout struct {
	GOOS string

	// Administrator-owned, never writable by a service identity.
	InstallRoot string // parent of BinDir
	BinDir      string // gateway, hook, sensor helper, acp binaries
	ConfigDir   string
	ConfigPath  string
	PolicyDir   string // administrator policy inputs (custom rule packs, Rego)
	// VendorPolicyDir holds the default policies and rule packs the product
	// ships. The lifecycle replaces it on every upgrade; administrators point
	// policy_dir or rule_pack_dir at PolicyDir to customize instead.
	VendorPolicyDir string
	SecretsDir      string // AI Defense / judge credentials
	ManifestPath    string // guardian target manifest (enumerator output)
	DescriptorPath  string // public, non-secret runtime descriptor for hooks
	LifecycleDir    string // transaction state, snapshots, preimages, persistent lock
	// LifecycleMarkerPath (Linux and macOS) exists while a lifecycle run
	// holds the lifecycle lock, so from before the run can stop or restart
	// the gateway until the gateway it started is ready. It is in the
	// root-only /run (/var/run on macOS): no account can make or remove it,
	// and every account can see it. A managed hook answers a gateway it
	// cannot reach closed while it exists, whatever the administrator chose
	// for an outage (GAP-1074). Windows has none: there the gateway
	// service's start type is the marker (it is automatic only outside a
	// lifecycle transaction).
	LifecycleMarkerPath string

	// Emergency Stop state paths. EmergencyStopDir sits in Z3 (root writes,
	// gateway service reads); EmergencyStopLockPath is a dedicated lock inside
	// LifecycleDir (never shared with the lifecycle lock);
	// EmergencyStopLatchPath is the zero-PII public outage latch that survives
	// reboot; EmergencyStopContainedPath records guardian-frozen PIDs.
	EmergencyStopDir           string
	EmergencyStopLockPath      string
	EmergencyStopLatchPath     string
	EmergencyStopContainedPath string

	// Service-owned runtime state.
	DataDir         string // gateway state (audit DB, runtime tokens)
	GuardianAuthDir string // root-owned authorization ledger, readable by the gateway
	LogDir          string

	// Local IPC endpoints. The directories are writable only by root or
	// the service identity so a standard user cannot pre-create an
	// impostor socket.
	HookSocketDir string
	// HookRuntimeDir (Windows only) holds the user-readable, administrator-
	// written hook runtime state: the per-user connector enrollments and
	// runtime selectors and the public machine policy summary. The state
	// root is not readable by standard users, so it cannot live there.
	HookRuntimeDir  string
	HookSocketPath  string
	SensorSocketDir string

	ServiceUser  string // unix gateway account; Windows virtual account name
	ServiceGroup string
	APIAddr      string
}

// StandaloneLayoutFor returns the unix standalone layout for goos
// ("linux" or "darwin"). Use StandaloneWindowsLayout for Windows, which
// resolves the protected machine roots at runtime.
// The sandbox state a non-purge uninstall of a Linux or macOS deployment
// keeps while an account keeps sandboxes: the gateway's sandbox registration
// store and its correlation key below DataDir, and the lifecycle's root-only
// record of the sandbox setup below LifecycleDir.
const (
	StandaloneSandboxStoreDirName    = "sandbox"
	StandaloneCorrelationKeyFileName = "redaction-correlation.key"
	StandaloneKeptOpenShellStateFile = "openshell-state.kept.json"
)

// KeptSandboxStatePaths are the paths of that state in a Linux or macOS
// layout.
func (l StandaloneLayout) KeptSandboxStatePaths() (store, key, record string) {
	return path.Join(l.DataDir, StandaloneSandboxStoreDirName),
		path.Join(l.DataDir, StandaloneCorrelationKeyFileName),
		path.Join(l.LifecycleDir, StandaloneKeptOpenShellStateFile)
}

// StandaloneGatewayBinary is the file name of the standalone gateway in a
// layout's BinDir.
const StandaloneGatewayBinary = "defenseclaw-gateway"

// StandaloneGatewayPath is the gateway of a Linux or macOS standalone install
// by its absolute path, as an administrator types it. It is not on the PATH,
// and sudo's secure_path leaves out the install directory, so a hint that
// names it bare ends in "command not found" (cowork-1-0-8 GAP-0081). For any
// other goos, which has no Unix layout, it is the bare name.
func StandaloneGatewayPath(goos string) string {
	layout, err := StandaloneLayoutFor(goos)
	if err != nil {
		return StandaloneGatewayBinary
	}
	return layout.BinDir + "/" + StandaloneGatewayBinary
}

func StandaloneLayoutFor(goos string) (StandaloneLayout, error) {
	switch goos {
	case "linux":
		return StandaloneLayout{
			GOOS:            goos,
			InstallRoot:     "/opt/defenseclaw",
			BinDir:          "/opt/defenseclaw/bin",
			ConfigDir:       "/etc/defenseclaw",
			ConfigPath:      "/etc/defenseclaw/config.yaml",
			PolicyDir:       "/etc/defenseclaw/policies",
			VendorPolicyDir: "/opt/defenseclaw/share/policies",
			SecretsDir:      "/etc/defenseclaw/secrets",
			ManifestPath:    "/etc/defenseclaw/hook-guardian/targets.yaml",
			DescriptorPath:  "/etc/defenseclaw/managed-runtime.json",
			LifecycleDir:    "/var/lib/defenseclaw-enterprise",
			DataDir:         "/var/lib/defenseclaw",
			GuardianAuthDir: "/var/lib/defenseclaw-hook-guardian",
			LogDir:          "/var/log/defenseclaw",
			HookSocketDir:   "/run/defenseclaw-hook",
			HookSocketPath:  "/run/defenseclaw-hook/hook.sock",
			SensorSocketDir: "/run/defenseclaw-sensor",
			ServiceUser:     StandaloneLinuxServiceUser,
			ServiceGroup:    StandaloneLinuxServiceUser,
			APIAddr:         StandaloneAPIAddr,

			LifecycleMarkerPath:        "/run/defenseclaw-lifecycle.active",
			EmergencyStopDir:           "/etc/defenseclaw/emergency-stop",
			EmergencyStopLockPath:      "/var/lib/defenseclaw-enterprise/emergency-stop.lock",
			EmergencyStopLatchPath:     "/etc/defenseclaw/emergency-stop-latch",
			EmergencyStopContainedPath: "/var/lib/defenseclaw-hook-guardian/emergency-contained.json",
		}, nil
	case "darwin":
		const root = "/opt/cisco/defenseclaw"
		return StandaloneLayout{
			GOOS:            goos,
			InstallRoot:     root,
			BinDir:          root + "/bin",
			ConfigDir:       root + "/etc",
			ConfigPath:      root + "/etc/config.yaml",
			PolicyDir:       root + "/etc/policies",
			VendorPolicyDir: root + "/share/policies",
			SecretsDir:      root + "/etc/secrets",
			ManifestPath:    root + "/etc/hook-guardian/targets.yaml",
			DescriptorPath:  root + "/etc/managed-runtime.json",
			LifecycleDir:    root + "/lifecycle",
			DataDir:         root + "/runtime",
			GuardianAuthDir: root + "/hook-guardian-state",
			LogDir:          "/Library/Logs/Cisco/DefenseClaw",
			// macOS clears /var/run at boot and launchd socket hand-off
			// needs cgo, so the gateway binds the hook socket itself in a
			// lifecycle-created directory that only _defenseclaw can write.
			HookSocketDir:   root + "/run",
			HookSocketPath:  root + "/run/hook.sock",
			SensorSocketDir: "/var/run/defenseclaw-sensor",
			ServiceUser:     StandaloneDarwinServiceUser,
			ServiceGroup:    StandaloneDarwinServiceUser,
			APIAddr:         StandaloneAPIAddr,

			LifecycleMarkerPath:        "/var/run/defenseclaw-lifecycle.active",
			EmergencyStopDir:           root + "/etc/emergency-stop",
			EmergencyStopLockPath:      root + "/lifecycle/emergency-stop.lock",
			EmergencyStopLatchPath:     root + "/etc/emergency-stop-latch",
			EmergencyStopContainedPath: root + "/lifecycle/emergency-contained.json",
		}, nil
	default:
		return StandaloneLayout{}, fmt.Errorf("no unix standalone layout for %q", goos)
	}
}

// StandaloneWindowsLayoutForRoots builds the Windows standalone layout from
// already-trusted Program Files and ProgramData roots. It is pure so it can
// be tested on every platform; production callers use
// StandaloneWindowsLayout, which resolves the roots from protected HKLM
// registration rather than the caller's environment.
func StandaloneWindowsLayoutForRoots(programFiles, programData string) (StandaloneLayout, error) {
	programFiles = strings.TrimRight(strings.TrimSpace(programFiles), `\`)
	programData = strings.TrimRight(strings.TrimSpace(programData), `\`)
	if !windowsDriveAbsolute(programFiles) || !windowsDriveAbsolute(programData) {
		return StandaloneLayout{}, fmt.Errorf("standalone Windows roots must be absolute drive paths: %q, %q", programFiles, programData)
	}
	install := programFiles + `\Cisco\DefenseClaw`
	state := programData + `\Cisco\DefenseClaw`
	return StandaloneLayout{
		GOOS:                       "windows",
		InstallRoot:                install,
		BinDir:                     install + `\bin`,
		ConfigDir:                  state + `\etc`,
		ConfigPath:                 state + `\etc\config.yaml`,
		PolicyDir:                  state + `\policies`,
		VendorPolicyDir:            install + `\share\policies`,
		SecretsDir:                 state + `\secrets`,
		ManifestPath:               state + `\hook-guardian\targets.yaml`,
		DescriptorPath:             state + `\etc\managed-runtime.json`,
		LifecycleDir:               state + `\install`,
		DataDir:                    state + `\runtime`,
		GuardianAuthDir:            state + `\hook-guardian-state`,
		LogDir:                     state + `\logs`,
		HookSocketDir:              install + `\ipc`,
		HookSocketPath:             "",
		HookRuntimeDir:             programData + `\Cisco\` + StandaloneWindowsHookRuntimeDirName,
		SensorSocketDir:            install + `\ipc`,
		ServiceUser:                `NT SERVICE\` + StandaloneWindowsGatewaySvc,
		ServiceGroup:               "",
		APIAddr:                    StandaloneAPIAddr,
		EmergencyStopDir:           state + `\etc\emergency-stop`,
		EmergencyStopLockPath:      state + `\install\emergency-stop.lock`,
		EmergencyStopLatchPath:     programData + `\Cisco\` + StandaloneWindowsHookRuntimeDirName + `\.defenseclaw-emergency-stop`,
		EmergencyStopContainedPath: state + `\install\emergency-contained.json`,
	}, nil
}

// StandaloneWindowsScannerRuntimeDirForRoot is where the standalone Windows
// lifecycle installs the scanner runtime (defenseclaw-scanners.exe and the
// Python runtime it unpacks): its own administrator-owned root beside the
// state root, so the lifecycle's retained-runtime and install-tree checks
// never walk its thousands of files. Only LocalSystem and Administrators
// write it; the gateway service reads and runs it.
func StandaloneWindowsScannerRuntimeDirForRoot(programData string) string {
	return strings.TrimRight(strings.TrimSpace(programData), `\`) + `\Cisco\` + productlayout.WindowsScannerRuntimeFolder
}

// StandaloneWindowsShippedRulePacksDirForRoot is where the standalone Windows
// lifecycle keeps the strict and permissive rule packs the release ships
// (#1445): its own administrator-owned root beside the state root, like the
// scanner runtime, so the installer module's install-tree and state-root
// checks never walk it. Each release writes its copy to a subfolder named
// by its digest (policyassets.ShippedRulePackFolderName) and reads only
// that one, so a rollback needs no file restored. Only LocalSystem and
// Administrators write it; services read it.
func StandaloneWindowsShippedRulePacksDirForRoot(programData string) string {
	return strings.TrimRight(strings.TrimSpace(programData), `\`) + `\Cisco\` + productlayout.WindowsRulePacksFolder
}

// StandaloneWindowsShippedRulePacksDir resolves that root from the trusted
// ProgramData registration; off Windows there is none and it fails.
func StandaloneWindowsShippedRulePacksDir() (string, error) {
	_, programData, err := TrustedStandaloneWindowsRoots()
	if err != nil {
		return "", err
	}
	return StandaloneWindowsShippedRulePacksDirForRoot(programData), nil
}

// StandaloneWindowsHookRuntimeDirName is the Windows HookRuntimeDir folder name.
const StandaloneWindowsHookRuntimeDirName = productlayout.WindowsHookRuntimeFolder

// StandaloneWindowsScannerRuntimeName is the scanner runtime executable.
const StandaloneWindowsScannerRuntimeName = "defenseclaw-scanners.exe"

// StandaloneSecretsDirForConfig derives the protected secrets directory from
// the trusted managed config path, so certification roots and production
// roots resolve the same way: <config dir>/secrets on unix and
// <state root>\secrets (the parent of etc\) on Windows.
func StandaloneSecretsDirForConfig(goos, configPath string) string {
	configPath = strings.TrimSpace(configPath)
	if configPath == "" {
		return ""
	}
	if goos == "windows" {
		configDir := windowsParent(configPath)
		return windowsParent(configDir) + `\secrets`
	}
	return path.Join(path.Dir(path.Clean(configPath)), "secrets")
}

func windowsParent(value string) string {
	value = strings.TrimRight(value, `\`)
	if index := strings.LastIndex(value, `\`); index > 0 {
		return value[:index]
	}
	return value
}

func windowsDriveAbsolute(value string) bool {
	if len(value) < 3 {
		return false
	}
	drive := value[0]
	if !((drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')) {
		return false
	}
	return value[1] == ':' && value[2] == '\\' && !strings.Contains(value, "/")
}

// Validate checks that every unix path in the layout is absolute and
// clean, so a hand-built layout cannot smuggle relative components into
// the installers.
func (l StandaloneLayout) Validate() error {
	if l.GOOS == "windows" {
		for _, value := range []string{l.InstallRoot, l.BinDir, l.ConfigDir, l.ConfigPath, l.DataDir, l.LogDir} {
			if !windowsDriveAbsolute(value) {
				return fmt.Errorf("standalone layout path %q is not an absolute Windows path", value)
			}
		}
		return nil
	}
	for _, value := range []string{
		l.InstallRoot, l.BinDir, l.ConfigDir, l.ConfigPath, l.PolicyDir, l.VendorPolicyDir, l.SecretsDir,
		l.ManifestPath, l.DescriptorPath, l.LifecycleDir, l.DataDir, l.GuardianAuthDir,
		l.LogDir, l.HookSocketDir, l.HookSocketPath, l.SensorSocketDir,
		l.EmergencyStopDir, l.EmergencyStopLockPath, l.EmergencyStopLatchPath, l.EmergencyStopContainedPath,
	} {
		if value == "" || !path.IsAbs(value) || path.Clean(value) != value {
			return fmt.Errorf("standalone layout path %q is not absolute and clean", value)
		}
	}
	return nil
}
