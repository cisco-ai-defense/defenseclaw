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

package openshell

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	toml "github.com/pelletier/go-toml/v2"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

// Local gateway service and configuration files, as the 0.1.1 package
// installs them.
const (
	// GatewayTOMLFile is read by openshell-gateway through XDG discovery.
	GatewayTOMLFile = "gateway.toml"
	// GatewayFallbackTOMLFile is the rendered docker configuration a
	// managed Linux user's gateway starts with when the MicroVM driver is
	// wanted, KVM does not work for the user and driver_fallback is docker.
	GatewayFallbackTOMLFile = "gateway-docker.toml"
	// GatewayEnvFile is the systemd unit's EnvironmentFile; the Homebrew
	// service's wrapper sources it too.
	GatewayEnvFile = "gateway.env"
	// GatewayService is the systemd user unit.
	GatewayService = "openshell-gateway"
	// GatewayFormula is the Homebrew formula whose service runs the
	// gateway on macOS.
	GatewayFormula = "nvidia/openshell/openshell"
	// GatewayBinary validates configuration (`config preflight`).
	GatewayBinary = "openshell-gateway"
	// GatewayConfigVersion is the gateway.toml schema version 0.1.x reads.
	GatewayConfigVersion = 2

	// EnvTelemetryEnabled switches OpenShell's anonymous usage telemetry.
	EnvTelemetryEnabled = "OPENSHELL_TELEMETRY_ENABLED"
	// envGatewayConfig points the gateway at a different gateway.toml.
	envGatewayConfig = "OPENSHELL_GATEWAY_CONFIG"

	// Gateway settings that decide who can reach the gateway. The
	// variables override their gateway.toml counterparts.
	envDisableTLS     = "OPENSHELL_DISABLE_TLS"
	envEnableMTLSAuth = "OPENSHELL_ENABLE_MTLS_AUTH"
	envOIDCIssuer     = "OPENSHELL_OIDC_ISSUER"
	envBindAddress    = "OPENSHELL_BIND_ADDRESS"
	envServerPort     = "OPENSHELL_SERVER_PORT"
	// defaultGatewayPort is where the package gateway listens.
	defaultGatewayPort = 17670

	// Gateway settings that select the compute driver and shape the
	// MicroVM (vm) driver's sandboxes. The variables override their
	// gateway.toml counterparts.
	envComputeDriver    = "OPENSHELL_COMPUTE_DRIVER"
	envVMSandboxUID     = "OPENSHELL_VM_SANDBOX_UID"
	envVMSandboxGID     = "OPENSHELL_VM_SANDBOX_GID"
	envVMVCPUs          = "OPENSHELL_VM_DRIVER_VCPUS"
	envVMMemMiB         = "OPENSHELL_VM_DRIVER_MEM_MIB"
	envVMOverlayDiskMiB = "OPENSHELL_VM_OVERLAY_DISK_MIB"
	envVMStateDir       = "OPENSHELL_VM_DRIVER_STATE_DIR"

	// restartPendingFile marks configuration DefenseClaw wrote that the
	// gateway has not been restarted on yet. It lives in the config
	// directory and survives a crash between the write and the restart.
	restartPendingFile = ".defenseclaw-restart-pending"
	// releaseRestartFile records a restart of the gateway service that
	// left a gateway of another release than the CLI (the doctor's
	// Gateway fix, releaseRestart), which the doctor does not offer again.
	releaseRestartFile = ".defenseclaw-release-restart"

	maxGatewayFileBytes = 1 << 20
)

// Gateway configuration errors.
var (
	// ErrConfigChanged means a file changed between Plan and Apply.
	ErrConfigChanged = errors.New("openshell: gateway configuration changed since it was planned")
	// ErrPreflight means `openshell-gateway config preflight` rejected the
	// configuration. Nothing was written.
	ErrPreflight = errors.New("openshell: gateway configuration failed preflight")
	// ErrGatewayMismatch means the gateway service is not the one
	// DefenseClaw configures: the service reads another gateway.env or
	// gateway.toml than DefenseClaw would edit (XDG_CONFIG_HOME differs
	// between this process and the systemd user manager, for instance), or
	// the registration reaches another port than the service listens on.
	ErrGatewayMismatch = errors.New("openshell: the gateway service does not match DefenseClaw's view of it")
	// ErrNoGatewayService means the service manager has no gateway
	// service to restart the gateway through: the gateway, where one
	// runs, runs another way (by hand, say), and its operator restarts it
	// on a change (Write). Rollback returns it once it has restored the
	// files.
	ErrNoGatewayService = errors.New("openshell: no gateway service runs the gateway")
	// ErrGatewayServiceStopped means the gateway service is installed but
	// not running. Rollback returns it once it has restored the files,
	// without the restart, which would start the service: it loads them when
	// it starts. With another account's gateway on the port, a restart left
	// the service restarting forever (GAP-0149).
	ErrGatewayServiceStopped = errors.New("openshell: the gateway service is not running")
)

// What the MicroVM (vm) driver gives every sandbox when
// [openshell.drivers.vm] and gateway.env do not say (OpenShell 0.1.1).
const (
	DefaultVMSandboxUID     = 1000
	DefaultVMSandboxGID     = 1000
	DefaultVMVCPUs          = 2
	DefaultVMMemMiB         = 2048
	DefaultVMOverlayDiskMiB = 4096
)

var (
	gatewayTable           = []string{"openshell", "gateway"}
	dockerDriverTable      = []string{"openshell", "drivers", "docker"}
	resourceAdmissionTable = []string{"openshell", "drivers", "docker", "resource_admission"}
	vmDriverTable          = []string{"openshell", "drivers", "vm"}
)

// bindMountSettings let the docker driver honor the bind mounts DefenseClaw
// requests through SandboxTemplate.DriverConfig. Resource admission is off
// because 0.1.1 admission rejects driver-config mounts.
var bindMountSettings = []tomlSetting{
	{Table: dockerDriverTable, Key: "allow_driver_config", Value: true},
	{Table: dockerDriverTable, Key: "enable_bind_mounts", Value: true},
	{Table: resourceAdmissionTable, Key: "enabled", Value: false},
}

// GatewayConfigurator reads and changes the local gateway's configuration
// and restarts its service. Changes follow plan, consent, apply: Plan
// computes the exact new file contents, the caller shows them and asks,
// and Apply validates, backs up, writes, restarts and verifies, rolling
// everything back when the restarted gateway does not come up healthy.
type GatewayConfigurator struct {
	// Dir is the OpenShell user config directory (default UserConfigDir).
	// The first call replaces it with the directory it resolves to, so a
	// symlinked config directory works and every file, backup and
	// preflight copy lives in the real one.
	Dir string
	// GOOS selects the service manager (default runtime.GOOS).
	GOOS   string
	Runner Runner
	// Gateway is the openshell-gateway binary that preflights gateway.toml
	// (default gatewayExecutable: the one on PATH, else the one next to the
	// OpenShell CLI).
	Gateway string
	// CLI is the OpenShell CLI (default DefaultBinary), whose directory
	// holds the gateway of an OpenShell whose prefix is not on PATH.
	CLI string
	// LookPath finds executables on PATH (default exec.LookPath).
	LookPath func(string) (string, error)
	// Discover selects the registration that must be usable before bind
	// mounts are enabled and that VerifyGateway checks. Its ConfigDir
	// defaults to Dir.
	Discover DiscoverOptions
	// VerifyGateway waits for the restarted gateway (default
	// WaitForGateway with RestartWait).
	VerifyGateway func(context.Context) error
	// ProbeClientAuth checks that the gateway refuses a client without a
	// certificate, before bind mounts are enabled and again once the
	// gateway runs with them (default ProbeClientAuth).
	ProbeClientAuth func(context.Context, *Registration) error
	RestartWait     time.Duration
	Now             func() time.Time
	// BrewFormulaInstalled reports whether Homebrew holds GatewayFormula
	// (default brewFormulaInstalled). ServiceState asks brew about the
	// service only then: `brew services info` can take most of a minute,
	// and a formula that is not installed has no service to report.
	BrewFormulaInstalled func() bool
	// BrewPrefix is the Homebrew prefix whose var/openshell holds the
	// Homebrew service's own gateway.env and gateway.toml, which it reads
	// when Dir has none (macOS; default homebrewPrefix).
	BrewPrefix string
	// RunningDriver asks the gateway which compute driver it runs, which
	// Apply checks after a restart that switches it (default: discover the
	// Discover registration, dial it and read GetGatewayInfo).
	RunningDriver func(context.Context) (Driver, error)
	// CheckStopped runs right before every restart, which stops every
	// sandbox on the gateway, under the lifecycle lock: an error refuses
	// the restart, and where the running driver's stop keeps nothing the
	// workload has not synced (the MicroVM driver) it refuses unless
	// OpenShell reports every sandbox on the gateway stopped (default:
	// discover the Discover registration, dial it and
	// CheckSandboxesStopped, with CountMicroVMs for a gateway it cannot
	// read).
	CheckStopped func(context.Context) error
	// CountMicroVMs counts the MicroVMs that run as this account, which
	// CheckStopped's default trusts only when it cannot read the gateway's
	// sandboxes (default CountMicroVMs with Runner).
	CountMicroVMs VMCount
	// LockLifecycle takes the lifecycle lock that keeps DefenseClaw from
	// creating or starting a sandbox from CheckStopped's check to the
	// healthy gateway after the restart (default: LockGatewayLifecycle on
	// Dir).
	LockLifecycle func(context.Context) (unlock func(), err error)
	// ServiceDockerGroupMissing reports that the systemd user manager that
	// runs the gateway service lacks the user's docker group, which a
	// restarted gateway that does not come up names (Linux; default
	// ServiceManagerMissesDockerGroup).
	ServiceDockerGroupMissing func() bool
	// Rendered, when set, is the root-owned configuration a managed
	// enterprise lifecycle rendered: the configurator reads it in place of
	// Dir's gateway.toml and gateway.env and refuses every change
	// (ErrRenderedGateway). Drift compares what runs against it.
	Rendered *RenderedPaths
	// Managed marks a host the administrator's DefenseClaw lifecycle
	// manages: what the MicroVM driver lacks is the administrator's to
	// provide, so fix hints name enterprise.sandbox.openshell, not Homebrew. A
	// Rendered configuration implies it.
	Managed bool
	// AccountVM, with Rendered, is the identity the account's gateway runs
	// MicroVM workloads as: the exec shim starts it with AccountVMEnvironment,
	// which overrides the rendered file, so Read reports it in place of the
	// file's (GAP-0254).
	AccountVM *VMIdentity
	// StopSync is the ExecStop of the systemd gateway service that syncs
	// each running MicroVM before the gateway stops (EnsureStopSync): setup
	// gives it, and every restart makes sure the service has it first, so a
	// gateway set up before it existed gets it too (GAP-1927). nil: none.
	StopSync *StopSync
	// StopSyncWritten hears of a stop sync a restart wrote, which teardown
	// removes (the setup receipt).
	StopSyncWritten func(*GatewayApplyResult)
	// SyncSandboxes syncs each running MicroVM right before a restart of a
	// service without the stop sync, the Homebrew launchd service's for one,
	// which launchd then stops at once (GAP-1928, GAP-2003; default
	// SyncGatewaySandboxes on Discover).
	SyncSandboxes func(context.Context, io.Writer) error
	// LaunchAgentsDir is the account's LaunchAgents folder, where `brew
	// services start` puts the gateway service's plist (default
	// ~/Library/LaunchAgents; macOS only).
	LaunchAgentsDir string
	// Out hears which MicroVMs a sync before a restart synced or could not
	// (default: nowhere).
	Out io.Writer
	// restartStopSync is the stop sync the last restart wrote.
	restartStopSync *GatewayApplyResult
	// rollingBack marks Rollback's restart, whose stop sync Rollback
	// removes again (StopSyncWritten hears of it only when it stays).
	rollingBack bool
}

// managedHost reports whether the gateway belongs to a managed host.
func (g *GatewayConfigurator) managedHost() bool { return g != nil && (g.Managed || g.Rendered != nil) }

// gatewayExecutable is the openshell-gateway that preflights gateway.toml:
// the one on PATH (its bare name, as an install puts it there), else the
// one next to the OpenShell CLI cli, the only one to find for an OpenShell
// run by hand from a prefix that is not on PATH.
func gatewayExecutable(lookPath func(string) (string, error), cli string) string {
	if _, err := lookPath(GatewayBinary); err == nil {
		return GatewayBinary
	}
	if path, err := lookPath(cli); err == nil {
		next := filepath.Join(filepath.Dir(path), GatewayBinary)
		if info, err := os.Stat(next); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return next
		}
	}
	return GatewayBinary
}

// brewPrefixOfCLI is the Homebrew prefix that holds the OpenShell CLI cli
// (sandbox.openshell.binary): a per-user Homebrew whose brew is not on PATH is still
// the one the CLI was installed by (GAP-0286). "" when cli is not a formula
// link of a prefix.
func brewPrefixOfCLI(lookPath func(string) (string, error), cli string) string {
	found, err := lookPath(cli)
	if err != nil || !filepath.IsAbs(found) {
		return ""
	}
	candidates := []string{found}
	if real, err := filepath.EvalSymlinks(found); err == nil {
		candidates = append(candidates, real)
	}
	for _, c := range candidates {
		if prefix := filepath.Dir(filepath.Dir(c)); formulaKegInstalled(prefix) {
			return prefix
		}
	}
	return ""
}

// BrewCommand uses the Homebrew installation that holds the configured
// OpenShell CLI, even when another brew is on PATH.
func (g *GatewayConfigurator) BrewCommand() string {
	if g.BrewPrefix != "" {
		own := filepath.Join(g.BrewPrefix, "bin", "brew")
		if info, err := os.Stat(own); err == nil && info.Mode().IsRegular() {
			return own
		}
	}
	return "brew"
}

func (g *GatewayConfigurator) defaults() error {
	dir := g.Dir
	if dir == "" {
		var err error
		if dir, err = UserConfigDir(); err != nil {
			return err
		}
	}
	dir, err := resolveConfigDir(dir)
	if err != nil {
		return err
	}
	g.Dir = dir
	if g.Discover.ConfigDir == "" {
		g.Discover.ConfigDir = g.Dir
	}
	if g.GOOS == "" {
		g.GOOS = runtime.GOOS
	}
	if g.Runner == nil {
		g.Runner = ExecRunner{}
	}
	if g.CLI == "" {
		g.CLI = DefaultBinary
	}
	if g.LookPath == nil {
		g.LookPath = exec.LookPath
	}
	if g.Gateway == "" {
		g.Gateway = gatewayExecutable(g.LookPath, g.CLI)
	}
	if g.RestartWait <= 0 {
		g.RestartWait = 90 * time.Second
	}
	if g.VerifyGateway == nil {
		g.VerifyGateway = func(ctx context.Context) error { return WaitForGateway(ctx, g.Discover, g.RestartWait) }
	}
	if g.ProbeClientAuth == nil {
		g.ProbeClientAuth = ProbeClientAuth
	}
	if g.Now == nil {
		g.Now = time.Now
	}
	if g.BrewPrefix == "" && g.GOOS == "darwin" {
		if g.BrewPrefix = brewPrefixOfCLI(g.LookPath, g.CLI); g.BrewPrefix == "" {
			g.BrewPrefix = homebrewPrefix()
		}
	}
	if g.BrewFormulaInstalled == nil {
		g.BrewFormulaInstalled = func() bool {
			return brewFormulaInstalled() || (g.BrewPrefix != "" && formulaKegInstalled(g.BrewPrefix))
		}
	}
	if g.RunningDriver == nil {
		g.RunningDriver = func(ctx context.Context) (Driver, error) { return runningDriver(ctx, g.Discover) }
	}
	if g.CountMicroVMs == nil {
		g.CountMicroVMs = func(ctx context.Context) (int, error) { return CountMicroVMs(ctx, g.Runner) }
	}
	if g.CheckStopped == nil {
		g.CheckStopped = func(ctx context.Context) error { return checkGatewaySandboxesStopped(ctx, g.Discover, g.CountMicroVMs) }
	}
	if g.LockLifecycle == nil {
		g.LockLifecycle = func(ctx context.Context) (func(), error) { return LockGatewayLifecycle(ctx, g.Dir) }
	}
	return nil
}

// EnvPath is the gateway.env the service reads: Dir's. On macOS the
// Homebrew service's wrapper sources Dir's when it exists, else the one
// under the Homebrew prefix; with neither, a new file goes to Dir.
func (g *GatewayConfigurator) EnvPath() (string, error) {
	if err := g.defaults(); err != nil {
		return "", err
	}
	if g.Rendered != nil {
		return g.Rendered.Env, nil
	}
	return g.homebrewFallback(filepath.Join(g.Dir, GatewayEnvFile), GatewayEnvFile)
}

// TOMLPath is the gateway.toml the service reads: OPENSHELL_GATEWAY_CONFIG
// from gateway.env when it names an absolute path (its directory
// resolved like Dir), else Dir/gateway.toml. On macOS the Homebrew
// service's wrapper starts the gateway on the one under the Homebrew
// prefix when Dir has none and the prefix has.
func (g *GatewayConfigurator) TOMLPath() (string, error) {
	envPath, err := g.EnvPath()
	if err != nil {
		return "", err
	}
	if g.Rendered != nil {
		return g.Rendered.TOML, nil
	}
	data, _, _, err := g.readConfigFile(envPath)
	if err != nil {
		return "", err
	}
	if p := parseEnvFile(data)[envGatewayConfig]; p != "" && filepath.IsAbs(p) {
		return resolveFilePath(filepath.Clean(p))
	}
	return g.homebrewFallback(filepath.Join(g.Dir, GatewayTOMLFile), GatewayTOMLFile)
}

// homebrewFile is the Homebrew service's own copy of a gateway file, under
// the prefix's var/openshell ("" off macOS).
func (g *GatewayConfigurator) homebrewFile(name string) (string, error) {
	if g.GOOS != "darwin" || g.BrewPrefix == "" {
		return "", nil
	}
	return resolveFilePath(filepath.Join(g.BrewPrefix, "var", "openshell", name))
}

// homebrewFallback is the file the service reads in place of dirFile, one
// of Dir's: on macOS the Homebrew prefix's copy when dirFile does not
// exist and that copy does, as the formula's wrapper decides. A dirFile
// that exists in any form is the one read, so a link or a directory
// there is refused rather than passed over.
func (g *GatewayConfigurator) homebrewFallback(dirFile, name string) (string, error) {
	prefixFile, err := g.homebrewFile(name)
	if err != nil || prefixFile == "" {
		return dirFile, err
	}
	if _, err := os.Lstat(dirFile); !errors.Is(err, fs.ErrNotExist) {
		return dirFile, nil
	}
	if _, err := os.Lstat(prefixFile); err == nil {
		return prefixFile, nil
	}
	return dirFile, nil
}

// readConfigFile reads one of the service's files like readGatewayFile.
// foreign marks the Homebrew prefix's copy when another user owns it (a
// prefix several macOS accounts share): it is read, never written, and a
// change goes to a copy in Dir, which the service reads from then on.
func (g *GatewayConfigurator) readConfigFile(path string) (data []byte, info fs.FileInfo, foreign bool, err error) {
	if g.Rendered != nil && (path == g.Rendered.TOML || path == g.Rendered.Env) {
		data, info, err = readRenderedFile(path)
		return data, info, false, err
	}
	data, info, err = readGatewayFile(path)
	if !errors.Is(err, errForeignGatewayFile) {
		return data, info, false, err
	}
	for _, name := range []string{GatewayEnvFile, GatewayTOMLFile} {
		if prefixFile, perr := g.homebrewFile(name); perr == nil && prefixFile != "" && prefixFile == path {
			data, info, err = readGatewayFileOf(path, true)
			return data, info, err == nil && info != nil, err
		}
	}
	return nil, nil, false, err
}

// BindMounts is the docker driver's bind-mount configuration.
type BindMounts struct {
	AllowDriverConfig bool `json:"allow_driver_config"`
	EnableBindMounts  bool `json:"enable_bind_mounts"`
	// ResourceAdmission is the resource_admission.enabled flag; OpenShell
	// enables it by default.
	ResourceAdmission bool `json:"resource_admission"`
}

// Enabled reports whether sandboxes can be created with bind mounts.
func (b BindMounts) Enabled() bool {
	return b.AllowDriverConfig && b.EnableBindMounts && !b.ResourceAdmission
}

// GatewayConfigState is the gateway's on-disk configuration.
type GatewayConfigState struct {
	TOMLPath    string            `json:"toml_path"`
	TOMLExists  bool              `json:"toml_exists"`
	TOMLModTime time.Time         `json:"toml_mtime"`
	BindMounts  BindMounts        `json:"bind_mounts"`
	EnvPath     string            `json:"env_path"`
	EnvExists   bool              `json:"env_exists"`
	EnvModTime  time.Time         `json:"env_mtime"`
	Env         map[string]string `json:"env"`
	// RestartPendingSince is when DefenseClaw wrote configuration the
	// gateway has not been restarted on (zero: none).
	RestartPendingSince time.Time `json:"restart_pending_since"`
	// ComputeDriver is the compute driver the configuration selects:
	// OPENSHELL_COMPUTE_DRIVER from gateway.env, else [openshell.gateway]
	// compute_driver. Empty when neither names one: the gateway then
	// detects one, which is never vm.
	ComputeDriver ComputeDriver `json:"compute_driver,omitempty"`
	// DockerNamespace is [openshell.drivers.docker] sandbox_label, the
	// sandbox namespace of the docker driver's containers and volumes; empty
	// when unset, which OpenShell reads as DefaultDockerNamespace.
	DockerNamespace string `json:"docker_namespace,omitempty"`
	// VM is the MicroVM (vm) driver's configuration.
	VM VMConfig `json:"vm"`
	// server holds the gateway.toml listener and authentication settings.
	server gatewayServer
	// docker holds the images the docker driver starts with
	// (RuntimeImages).
	docker dockerRuntime
}

// dockerRuntime is what [openshell.drivers.docker] in gateway.toml says
// about the images OpenShell's docker driver starts with: each one set
// replaces a default image of the gateway's release.
type dockerRuntime struct {
	// SupervisorImage is supervisor_image, SandboxRuntimeImage
	// sandbox_runtime_image and SupervisorBin supervisor_bin.
	DefaultImage, SupervisorImage, SandboxRuntimeImage, SupervisorBin, ImagePullPolicy string
}

// DockerImageSettings are the image inputs the Docker gateway actually reads.
type DockerImageSettings struct {
	DefaultImage, SupervisorImage, SandboxRuntimeImage, SupervisorBin, ImagePullPolicy string
}

func (s *GatewayConfigState) DockerImageSettings() DockerImageSettings {
	if s == nil {
		return DockerImageSettings{}
	}
	return DockerImageSettings{DefaultImage: s.docker.DefaultImage, SupervisorImage: s.docker.SupervisorImage,
		SandboxRuntimeImage: s.docker.SandboxRuntimeImage, SupervisorBin: s.docker.SupervisorBin, ImagePullPolicy: s.docker.ImagePullPolicy}
}

// Driver is the compute driver the configuration selects, and false when
// DefenseClaw does not drive it. No driver named is docker.
func (s *GatewayConfigState) Driver() (Driver, bool) {
	return LookupDriver(string(s.ComputeDriver))
}

// VMConfig is [openshell.drivers.vm] in gateway.toml with the gateway.env
// variables that override it. A nil setting is unset: the driver's
// default applies. The settings hold for every MicroVM on the gateway.
type VMConfig struct {
	SandboxUID     *int64 `json:"sandbox_uid,omitempty"`
	SandboxGID     *int64 `json:"sandbox_gid,omitempty"`
	VCPUs          *int64 `json:"vcpus,omitempty"`
	MemMiB         *int64 `json:"mem_mib,omitempty"`
	OverlayDiskMiB *int64 `json:"overlay_disk_mib,omitempty"`
	// StateDir holds the driver's prepared images and sandboxes (empty:
	// ~/.local/state/openshell/vm-driver).
	StateDir string `json:"state_dir,omitempty"`
	// DriverDir is where the gateway finds the openshell-driver-vm binary
	// (empty: its own search).
	DriverDir string `json:"driver_dir,omitempty"`
}

// VMIdentity is the uid and gid the MicroVM driver runs every sandbox's
// workload as.
type VMIdentity struct {
	UID int64 `json:"uid"`
	GID int64 `json:"gid"`
}

func (id VMIdentity) String() string { return fmt.Sprintf("%d:%d", id.UID, id.GID) }

// VMResources is what the MicroVM driver gives every sandbox. In a
// change, a zero field is left alone.
type VMResources struct {
	VCPUs          int64 `json:"vcpus,omitempty"`
	MemMiB         int64 `json:"mem_mib,omitempty"`
	OverlayDiskMiB int64 `json:"overlay_disk_mib,omitempty"`
}

// Identity is the uid and gid sandboxes run as.
func (v VMConfig) Identity() VMIdentity {
	return VMIdentity{UID: orDefault(v.SandboxUID, DefaultVMSandboxUID), GID: orDefault(v.SandboxGID, DefaultVMSandboxGID)}
}

// Resources is what every MicroVM gets.
func (v VMConfig) Resources() VMResources {
	return VMResources{VCPUs: orDefault(v.VCPUs, DefaultVMVCPUs), MemMiB: orDefault(v.MemMiB, DefaultVMMemMiB),
		OverlayDiskMiB: orDefault(v.OverlayDiskMiB, DefaultVMOverlayDiskMiB)}
}

// Unset is want without the settings v already makes, so that a change
// written with it leaves the user's own values alone.
func (v VMConfig) Unset(want VMResources) VMResources {
	if v.VCPUs != nil {
		want.VCPUs = 0
	}
	if v.MemMiB != nil {
		want.MemMiB = 0
	}
	if v.OverlayDiskMiB != nil {
		want.OverlayDiskMiB = 0
	}
	return want
}

func orDefault(v *int64, def int64) int64 {
	if v == nil {
		return def
	}
	return *v
}

// RecommendedVMResources is what DefenseClaw sets up every MicroVM with,
// above the driver's 2 vCPUs, 2 GiB and 4 GiB overlay, which an agent
// building code outgrows: 4 vCPUs, 4 GiB of memory (a quarter of a
// smaller Mac's, at least the driver's 2 GiB; hostMemory 0 is unknown)
// and a 16 GiB overlay, which is sparse on the host and costs nothing
// until used.
func RecommendedVMResources(hostMemory uint64) VMResources {
	mem := int64(4096)
	if quarter := int64(hostMemory>>20) / 4 / 256 * 256; hostMemory > 0 && quarter < mem {
		mem = max(quarter, DefaultVMMemMiB)
	}
	return VMResources{VCPUs: 4, MemMiB: mem, OverlayDiskMiB: 16384}
}

// Within is v lowered to an organization's openshell.admin.max_resources
// (maxCPUMillis and maxMemoryBytes; 0 is no maximum). Every MicroVM gets
// the gateway-wide values, so a value above the maximum refuses every
// create. A maximum below one vCPU or one MiB leaves that field zero,
// which a change leaves alone.
func (v VMResources) Within(maxCPUMillis, maxMemoryBytes int64) VMResources {
	if maxCPUMillis > 0 {
		v.VCPUs = min(v.VCPUs, maxCPUMillis/1000)
	}
	if maxMemoryBytes > 0 {
		v.MemMiB = min(v.MemMiB, maxMemoryBytes>>20)
	}
	return v
}

// gatewayServer is the [openshell.gateway] part of gateway.toml that
// decides who can reach the gateway, and the compute driver it runs.
type gatewayServer struct {
	ComputeDriver string `toml:"compute_driver"`
	// BindAddress is "ip:port".
	BindAddress string `toml:"bind_address"`
	DisableTLS  *bool  `toml:"disable_tls"`
	MTLSAuth    struct {
		Enabled *bool `toml:"enabled"`
	} `toml:"mtls_auth"`
	OIDC struct {
		Issuer string `toml:"issuer"`
	} `toml:"oidc"`
	Auth struct {
		AllowUnauthenticatedUsers *bool `toml:"allow_unauthenticated_users"`
	} `toml:"auth"`
}

// TelemetryEnabled reports whether OpenShell's usage telemetry is on (the
// upstream default unless gateway.env turns it off).
func (s *GatewayConfigState) TelemetryEnabled() bool {
	v, ok := s.Env[EnvTelemetryEnabled]
	if !ok {
		return true
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	return err != nil || b
}

// Read loads gateway.toml and gateway.env. Missing files are not errors.
func (g *GatewayConfigurator) Read() (*GatewayConfigState, error) {
	envPath, err := g.EnvPath()
	if err != nil {
		return nil, err
	}
	tomlPath, err := g.TOMLPath()
	if err != nil {
		return nil, err
	}
	st := &GatewayConfigState{TOMLPath: tomlPath, EnvPath: envPath, BindMounts: BindMounts{ResourceAdmission: true}}
	envData, envInfo, _, err := g.readConfigFile(envPath)
	if err != nil {
		return nil, err
	}
	st.Env = parseEnvFile(envData)
	if envInfo != nil {
		st.EnvExists, st.EnvModTime = true, envInfo.ModTime()
	}
	if info, err := os.Lstat(g.restartPendingPath()); err == nil && info.Mode().IsRegular() {
		st.RestartPendingSince = info.ModTime()
	}
	tomlData, tomlInfo, _, err := g.readConfigFile(tomlPath)
	if err != nil {
		return nil, err
	}
	if tomlInfo != nil {
		st.TOMLExists, st.TOMLModTime = true, tomlInfo.ModTime()
		var doc struct {
			OpenShell struct {
				Gateway gatewayServer `toml:"gateway"`
				Drivers struct {
					Docker struct {
						AllowDriverConfig bool `toml:"allow_driver_config"`
						EnableBindMounts  bool `toml:"enable_bind_mounts"`
						ResourceAdmission struct {
							Enabled *bool `toml:"enabled"`
						} `toml:"resource_admission"`
						SupervisorImage     string `toml:"supervisor_image"`
						DefaultImage        string `toml:"default_image"`
						SandboxRuntimeImage string `toml:"sandbox_runtime_image"`
						ImagePullPolicy     string `toml:"image_pull_policy"`
						SupervisorBin       string `toml:"supervisor_bin"`
						SandboxLabel        string `toml:"sandbox_label"`
					} `toml:"docker"`
					VM struct {
						SandboxUID     *int64 `toml:"sandbox_uid"`
						SandboxGID     *int64 `toml:"sandbox_gid"`
						VCPUs          *int64 `toml:"vcpus"`
						MemMiB         *int64 `toml:"mem_mib"`
						OverlayDiskMiB *int64 `toml:"overlay_disk_mib"`
						StateDir       string `toml:"state_dir"`
						DriverDir      string `toml:"driver_dir"`
					} `toml:"vm"`
				} `toml:"drivers"`
			} `toml:"openshell"`
		}
		if err := toml.Unmarshal(tomlData, &doc); err != nil {
			return st, fmt.Errorf("openshell: parse %s: %w", tomlPath, err)
		}
		st.server = doc.OpenShell.Gateway
		st.ComputeDriver = ComputeDriver(strings.TrimSpace(st.server.ComputeDriver))
		d := doc.OpenShell.Drivers.Docker
		st.BindMounts = BindMounts{AllowDriverConfig: d.AllowDriverConfig, EnableBindMounts: d.EnableBindMounts, ResourceAdmission: true}
		if d.ResourceAdmission.Enabled != nil {
			st.BindMounts.ResourceAdmission = *d.ResourceAdmission.Enabled
		}
		st.docker = dockerRuntime{DefaultImage: d.DefaultImage, SupervisorImage: d.SupervisorImage, SandboxRuntimeImage: d.SandboxRuntimeImage, SupervisorBin: d.SupervisorBin, ImagePullPolicy: d.ImagePullPolicy}
		st.DockerNamespace = strings.TrimSpace(d.SandboxLabel)
		st.VM = VMConfig(doc.OpenShell.Drivers.VM)
	}
	st.overrideFromEnv()
	if g.Rendered != nil && g.AccountVM != nil {
		uid, gid := g.AccountVM.UID, g.AccountVM.GID
		st.VM.SandboxUID, st.VM.SandboxGID = &uid, &gid
	}
	return st, nil
}

// overrideFromEnv applies the gateway.env variables that override the
// compute driver settings of gateway.toml. An empty variable counts as
// unset, and one that is not a number is left to the gateway to refuse.
func (s *GatewayConfigState) overrideFromEnv() {
	if v := strings.TrimSpace(s.Env[envComputeDriver]); v != "" {
		s.ComputeDriver = ComputeDriver(v)
	}
	for key, field := range map[string]**int64{envVMSandboxUID: &s.VM.SandboxUID, envVMSandboxGID: &s.VM.SandboxGID,
		envVMVCPUs: &s.VM.VCPUs, envVMMemMiB: &s.VM.MemMiB, envVMOverlayDiskMiB: &s.VM.OverlayDiskMiB} {
		if n, err := strconv.ParseInt(strings.TrimSpace(s.Env[key]), 10, 64); err == nil {
			*field = &n
		}
	}
	if v := strings.TrimSpace(s.Env[envVMStateDir]); v != "" {
		s.VM.StateDir = v
	}
}

// GatewayChanges are the configuration changes setup asks for.
type GatewayChanges struct {
	// EnableBindMounts turns on docker-driver bind mounts. They let a
	// sandbox mount any host path through the gateway's root Docker
	// daemon, so Plan and Apply refuse them unless only the caller, over
	// mTLS, can reach the gateway: the registration passes Discover and
	// reaches the service's port, the service's settings keep TLS client
	// authentication on and the listener on loopback, and the gateway
	// turns away a client without a certificate (ProbeClientAuth).
	EnableBindMounts bool
	// ComputeDriver selects the gateway's compute driver ([openshell.gateway]
	// compute_driver); empty leaves it. One gateway runs one driver, so
	// the other driver's sandboxes cannot start after a switch.
	ComputeDriver ComputeDriver
	// VMIdentity sets the uid and gid the MicroVM driver runs every
	// sandbox's workload as ([openshell.drivers.vm] sandbox_uid and
	// sandbox_gid), gateway-wide: sandboxes made outside DefenseClaw run
	// as them too. Neither may be root's.
	VMIdentity *VMIdentity
	// VMResources sets what the MicroVM driver gives every sandbox
	// ([openshell.drivers.vm] vcpus, mem_mib, overlay_disk_mib); zero
	// fields are left alone.
	VMResources *VMResources
	// ServiceUMask gives the gateway service this umask ("0022") through a
	// systemd drop-in of its user unit, whichever file the unit is (the
	// package's under /usr/lib/systemd/user, or one of the user's that
	// shadows it in ~/.config/systemd/user), for the MicroVM driver on
	// Linux (see ServiceUMask). Nothing is planned without a unit
	// (systemd only).
	ServiceUMask string
	// Env sets gateway.env entries (e.g. EnvTelemetryEnabled=false). The
	// plan summary prints the values, so they must not be secrets.
	Env map[string]string
	// UnsetEnv removes gateway.env entries.
	UnsetEnv []string
	// DockerNamespace sets the docker driver's sandbox namespace
	// ([openshell.drivers.docker] sandbox_label; AccountDockerNamespace).
	// The gateway lists only its namespace's sandboxes, so it is set only
	// on a gateway without sandboxes in the namespace it leaves.
	DockerNamespace string
	// DockerImages writes explicitly configured local Docker image inputs.
	DockerImages *DockerImageSettings
}

// tomlSettings are the gateway.toml assignments the changes make. Where
// gateway.env overrides one with another value, Plan sets it there too.
func (ch GatewayChanges) tomlSettings() ([]tomlSetting, error) {
	var out []tomlSetting
	if ch.EnableBindMounts {
		out = append(out, bindMountSettings...)
	}
	if ch.ComputeDriver != "" {
		out = append(out, tomlSetting{Table: gatewayTable, Key: "compute_driver", Value: string(ch.ComputeDriver)})
	}
	if ns := ch.DockerNamespace; ns != "" {
		if !validDockerNamespace(ns) {
			return nil, fmt.Errorf("openshell: %q is not a docker sandbox namespace (lowercase letters, digits, '.', '_' and '-')", ns)
		}
		out = append(out, tomlSetting{Table: dockerDriverTable, Key: "sandbox_label", Value: ns})
	}
	if im := ch.DockerImages; im != nil {
		if im.ImagePullPolicy != "" && im.ImagePullPolicy != "if_not_present" && im.ImagePullPolicy != "never" {
			return nil, fmt.Errorf("openshell: image_pull_policy %q is unsafe for local sandbox overlays", im.ImagePullPolicy)
		}
		for _, setting := range []tomlSetting{
			{Table: dockerDriverTable, Key: "default_image", Value: im.DefaultImage},
			{Table: dockerDriverTable, Key: "supervisor_image", Value: im.SupervisorImage},
			{Table: dockerDriverTable, Key: "sandbox_runtime_image", Value: im.SandboxRuntimeImage},
			{Table: dockerDriverTable, Key: "image_pull_policy", Value: im.ImagePullPolicy},
		} {
			if setting.Value == "" {
				setting.Delete = true
			}
			out = append(out, setting)
		}
	}
	if id := ch.VMIdentity; id != nil {
		if id.UID <= 0 || id.GID <= 0 {
			return nil, fmt.Errorf("openshell: refusing to run MicroVM sandboxes as uid %d, gid %d: DefenseClaw runs them as your own user, never as root", id.UID, id.GID)
		}
		out = append(out, tomlSetting{Table: vmDriverTable, Key: "sandbox_uid", Value: id.UID},
			tomlSetting{Table: vmDriverTable, Key: "sandbox_gid", Value: id.GID})
	}
	if r := ch.VMResources; r != nil {
		for _, s := range []tomlSetting{{Key: "vcpus", Value: r.VCPUs}, {Key: "mem_mib", Value: r.MemMiB}, {Key: "overlay_disk_mib", Value: r.OverlayDiskMiB}} {
			switch n := s.Value.(int64); {
			case n < 0:
				return nil, fmt.Errorf("openshell: [openshell.drivers.vm] %s = %d is not a size", s.Key, n)
			case n > 0:
				s.Table = vmDriverTable
				out = append(out, s)
			}
		}
	}
	return out, nil
}

// vmEnvSettings are the gateway.env variables standing for the compute
// driver settings of the changes, with the values the changes give them.
func (ch GatewayChanges) vmEnvSettings() map[string]string {
	out := map[string]string{}
	if ch.ComputeDriver != "" {
		out[envComputeDriver] = string(ch.ComputeDriver)
	}
	if id := ch.VMIdentity; id != nil {
		out[envVMSandboxUID], out[envVMSandboxGID] = strconv.FormatInt(id.UID, 10), strconv.FormatInt(id.GID, 10)
	}
	if r := ch.VMResources; r != nil {
		for key, n := range map[string]int64{envVMVCPUs: r.VCPUs, envVMMemMiB: r.MemMiB, envVMOverlayDiskMiB: r.OverlayDiskMiB} {
			if n > 0 {
				out[key] = strconv.FormatInt(n, 10)
			}
		}
	}
	return out
}

// FileChange is one file's planned content.
type FileChange struct {
	Path string `json:"path"`
	// Before is nil when the file does not exist yet.
	Before []byte `json:"-"`
	After  []byte `json:"-"`
	// TOML marks gateway.toml, which is preflighted before it is written.
	TOML bool `json:"toml"`
	// Summary lists the settings changed.
	Summary []string `json:"summary"`
	// SeededFrom is the Homebrew prefix's copy, owned by another user,
	// that Path is created from with the change: the service reads Path
	// from then on, and the other user's file is left alone. Apply checks
	// that it has not changed since (SeedBefore).
	SeededFrom string `json:"seeded_from,omitempty"`
	SeedBefore []byte `json:"-"`
}

// GatewayPlan is exactly what Apply will write. Files that would not
// change are left out; an empty plan needs neither consent nor a restart.
type GatewayPlan struct {
	Files []*FileChange `json:"files"`
	// Restart names how the gateway will be restarted.
	Restart string `json:"restart"`
	// BindMounts marks a plan that enables docker-driver bind mounts: Apply
	// checks again, against the restarted gateway, that only the caller can
	// reach it.
	BindMounts bool `json:"bind_mounts,omitempty"`
	// ComputeDriver is the compute driver the plan configures, which
	// Apply checks the restarted gateway runs; FromDriver is the one the
	// configuration selected before (docker when it named none).
	ComputeDriver ComputeDriver `json:"compute_driver,omitempty"`
	FromDriver    ComputeDriver `json:"from_driver,omitempty"`
	// ServiceUMask is the umask the plan gives the gateway service (a
	// drop-in): Apply checks that the restarted service runs with it.
	ServiceUMask string `json:"service_umask,omitempty"`
	// Manual marks a plan for a gateway that no gateway service runs
	// (DoctorReport.GatewayUnmanaged), which the caller sets: Write writes
	// it, and the gateway loads it once its operator restarts it.
	Manual bool `json:"manual,omitempty"`
}

// manualRestartFlushFirst is what to do before restarting by hand a
// gateway on the MicroVM driver that no gateway service runs (a Manual
// plan): the restart stops its sandboxes, which DefenseClaw's own restarts
// refuse to do unless OpenShell reports them stopped (CheckStopped), and
// DefenseClaw's stop requests a disk sync; raw OpenShell stop requests a
// guest flush starting with OpenShell 0.1.5.
const manualRestartFlushFirst = "save or sync each MicroVM guest's work first, then stop the sandboxes running on it with `defenseclaw sandbox stop NAME` for DefenseClaw sandboxes or, for raw OpenShell sandboxes, save work outside the guest first on a gateway older than 0.1.5 because raw stop may not flush it, then `openshell sandbox stop NAME`; " +
	"DefenseClaw's stop requests a disk sync; raw OpenShell stop on a gateway running 0.1.5 or later requests a guest flush before a planned stop; if a flush fails, changes after the last successful disk sync may be lost"

// switchesDriver reports whether the plan moves the gateway to another
// compute driver.
func (p *GatewayPlan) switchesDriver() bool {
	return p.ComputeDriver != "" && p.ComputeDriver != p.FromDriver
}

// Empty reports whether nothing would change.
func (p *GatewayPlan) Empty() bool { return p == nil || len(p.Files) == 0 }

// String renders the plan with a line diff of each file.
func (p *GatewayPlan) String() string {
	if p.Empty() {
		return "OpenShell gateway configuration is already up to date\n"
	}
	var b strings.Builder
	b.WriteString("OpenShell gateway configuration changes\n")
	for _, f := range p.Files {
		switch {
		case f.SeededFrom != "":
			fmt.Fprintf(&b, "  create %s from %s, which another user owns and is left alone; the gateway reads the new file from then on\n", f.Path, f.SeededFrom)
		case f.Before == nil:
			fmt.Fprintf(&b, "  create %s\n", f.Path)
		default:
			fmt.Fprintf(&b, "  edit %s (a timestamped backup is kept)\n", f.Path)
		}
		for _, s := range f.Summary {
			fmt.Fprintf(&b, "    %s\n", summaryLine(s))
		}
		if !f.TOML {
			// gateway.env may hold credentials: show only the summary.
			continue
		}
		for _, l := range lineDiff(string(f.Before), string(f.After)) {
			fmt.Fprintf(&b, "      %s\n", strings.TrimRight(l, " "))
		}
	}
	// The restart of a gateway no service runs is its user's: DefenseClaw
	// cannot flush the MicroVM sandboxes first, which a stop without a
	// flush empties of what they wrote since their last sync.
	flushFirst := ""
	if p.FromDriver == DriverVM {
		flushFirst = ": " + manualRestartFlushFirst
	}
	switch {
	case p.Manual && p.switchesDriver():
		fmt.Fprintf(&b, "  then you restart the gateway, the way you started it, on the %s compute driver (DefenseClaw cannot restart it), which stops every sandbox on it%s; "+
			"sandboxes made on the %s driver cannot start again (one gateway runs one driver), and OpenShell drops them a few minutes later with any work not brought back\n", p.ComputeDriver, flushFirst, p.FromDriver)
	case p.Manual:
		b.WriteString("  then you restart the gateway, the way you started it, so it loads the change (DefenseClaw cannot restart it); restarting it stops every sandbox on it" +
			flushFirst + "\n")
	case p.switchesDriver():
		fmt.Fprintf(&b, "  then restart the gateway (%s) on the %s compute driver; running sandboxes stop, and sandboxes "+
			"made on the %s driver cannot start again (one gateway runs one driver), and OpenShell drops them a few minutes later with any work not brought back\n", p.Restart, p.ComputeDriver, p.FromDriver)
	default:
		fmt.Fprintf(&b, "  then restart the gateway (%s); running sandboxes restart with it\n", p.Restart)
	}
	return b.String()
}

// summaryLine is one change of a plan's file: "set KEY = VALUE", or
// "remove KEY" for a gateway.env variable it drops (editEnvFile's
// "unset KEY"), saying what that leaves.
func summaryLine(s string) string {
	k, ok := strings.CutPrefix(s, "unset ")
	switch {
	case !ok:
		return "set " + s
	case k == EnvTelemetryEnabled:
		return "remove " + k + " (OpenShell's usage telemetry stays on, its default)"
	}
	return "remove " + k
}

// Plan computes the changes without touching anything. On Linux it first
// checks that the gateway service reads the files it would edit; without
// the service (a gateway run another way, whose environment is not known)
// it plans the files DefenseClaw reads.
func (g *GatewayConfigurator) Plan(ctx context.Context, ch GatewayChanges) (*GatewayPlan, error) {
	if err := g.defaults(); err != nil {
		return nil, err
	}
	if g.Rendered != nil {
		return nil, ErrRenderedGateway
	}
	plan := &GatewayPlan{Restart: strings.Join(g.restartCommand().argv(), " ")}
	settings, err := ch.tomlSettings()
	if err != nil {
		return nil, err
	}
	if len(settings) == 0 && len(ch.Env) == 0 && len(ch.UnsetEnv) == 0 && ch.ServiceUMask == "" {
		return plan, nil
	}
	env, err := g.serviceEnvironment(ctx)
	if err != nil && !errors.Is(err, ErrNoGatewayService) {
		return nil, err
	}
	envSet := ch.Env
	var overrides []string
	if len(settings) > 0 {
		st, err := g.Read()
		if err != nil {
			return nil, err
		}
		if ch.EnableBindMounts {
			// Bind mounts are the docker driver's: refuse them for a driver
			// that mounts no host folders, rather than write settings it
			// never reads.
			driver := st.ComputeDriver
			if ch.ComputeDriver != "" {
				driver = ch.ComputeDriver
			}
			if d, known := LookupDriver(string(driver)); known && !d.HostMounts {
				return nil, fmt.Errorf("%w: %s", ErrBindMountsRefused, d.MountRefusal)
			}
		}
		if ch.ComputeDriver != "" {
			plan.ComputeDriver, plan.FromDriver = ch.ComputeDriver, st.ComputeDriver
			if plan.FromDriver == "" {
				plan.FromDriver = DriverDocker
			}
		}
		// gateway.env overrides gateway.toml: a variable there that says
		// otherwise is set to match, or the change would not take.
		for key, want := range ch.vmEnvSettings() {
			if have := strings.TrimSpace(st.Env[key]); have != "" && have != want {
				if _, clash := ch.Env[key]; clash || slices.Contains(ch.UnsetEnv, key) {
					return nil, fmt.Errorf("openshell: %s is both a compute driver setting and a gateway.env change", key)
				}
				if len(overrides) == 0 {
					envSet = maps.Clone(ch.Env)
					if envSet == nil {
						envSet = map[string]string{}
					}
				}
				envSet[key] = want
				overrides = append(overrides, key)
			}
		}
	}
	if ch.EnableBindMounts {
		if err := g.requirePrivateGateway(ctx, env); err != nil {
			return nil, err
		}
	}
	if len(settings) > 0 {
		fc, err := g.planTOML(settings)
		if err != nil {
			return nil, err
		}
		if fc != nil {
			plan.Files = append(plan.Files, fc)
			plan.BindMounts = ch.EnableBindMounts
		}
	}
	if len(envSet) > 0 || len(ch.UnsetEnv) > 0 {
		fc, err := g.planEnv(envSet, ch.UnsetEnv, overrides)
		if err != nil {
			return nil, err
		}
		if fc != nil {
			plan.Files = append(plan.Files, fc)
		}
	}
	if ch.ServiceUMask != "" {
		fc, err := g.planUnitUMask(ctx, ch.ServiceUMask)
		if err != nil {
			return nil, err
		}
		if fc != nil {
			plan.Files = append(plan.Files, fc)
			plan.ServiceUMask = ch.ServiceUMask
		}
	}
	if plan.Empty() {
		plan.ComputeDriver, plan.FromDriver = "", ""
	}
	return plan, nil
}

// unitUMask is a umask as systemd's UMask= takes it.
var unitUMask = lazyregexp.New(`^0?[0-7]{3}$`)

// unitDropInPath is the drop-in DefenseClaw gives the gateway's user unit
// (the unit file itself is left alone, wherever it is: the package's
// /usr/lib/systemd/user/openshell-gateway.service, or a copy of the user's
// in ~/.config/systemd/user that shadows it, which a drop-in applies to
// either way).
func (g *GatewayConfigurator) unitDropInPath() string {
	return filepath.Join(filepath.Dir(g.Dir), "systemd", "user", GatewayService+".service.d", vmUnitDropIn)
}

// unitDropInSuffix marks a path as a systemd drop-in directory's file.
const unitDropInSuffix = ".service.d"

// planUnitUMask plans the drop-in that gives the gateway service umask;
// nil when it already has it, or when no service exists to give it to.
//
// Side effect to document: with 0022, everything the gateway creates under
// the user's state directory is group- and other-readable by default (the
// directory holding it stays as private as the home: 0700 on RHEL, 0750 on
// Ubuntu). It is the workaround for NVIDIA/OpenShell#4014, which makes the
// driver's guest directories follow the service umask.
func (g *GatewayConfigurator) planUnitUMask(ctx context.Context, umask string) (*FileChange, error) {
	if g.GOOS != "linux" {
		return nil, fmt.Errorf("openshell: a service umask is a systemd setting, and this host's service manager is %s's", g.GOOS)
	}
	if !unitUMask.MatchString(umask) {
		return nil, fmt.Errorf("openshell: %q is not a umask (an octal number such as 0022)", umask)
	}
	if g.NoService(ctx) {
		return nil, nil
	}
	path := g.unitDropInPath()
	before, info, err := readGatewayFile(path)
	if err != nil {
		return nil, err
	}
	if info == nil {
		before = nil
	}
	after := []byte("# Written by DefenseClaw. The OpenShell MicroVM driver builds each guest's root disk from directories\n" +
		"# created with the gateway's umask; a stricter one than 0022 makes every MicroVM fail to start.\n" +
		"[Service]\nUMask=" + umask + "\n")
	if info != nil && bytes.Equal(before, after) {
		return nil, nil
	}
	return &FileChange{Path: path, Before: before, After: after, Summary: []string{"UMask=" + umask + " for the " + GatewayService + " service (a systemd drop-in)"}}, nil
}

// checkServiceUMask checks that the restarted service runs with umask.
func (g *GatewayConfigurator) checkServiceUMask(ctx context.Context, umask string) error {
	st, err := g.ServiceState(ctx)
	if err != nil {
		return err
	}
	// A looser umask than planned (0002 for 0022) hides nothing from the
	// guest; only a stricter one fails. A umask that is not reported is not
	// wrong either: the plan cannot be told apart from a manager that does
	// not print it.
	if !UMaskTooStrict(st.UMask) {
		return nil
	}
	return fmt.Errorf("openshell: the restarted %s service runs with umask %s, not %s: another setting overrides the drop-in (drop-ins applied: %s)",
		GatewayService, st.UMask, umask, strings.Join(st.DropIns, ", "))
}

// reloadUnits tells the systemd user manager to read the unit files again
// when files include a drop-in of a unit (a restart does not).
func (g *GatewayConfigurator) reloadUnits(ctx context.Context, files []AppliedFile) error {
	for _, f := range files {
		if strings.HasSuffix(filepath.Base(filepath.Dir(f.Path)), unitDropInSuffix) {
			if out, err := g.Runner.Output(ctx, Command{Name: "systemctl", Args: []string{"--user", "daemon-reload"}, Timeout: 30 * time.Second}); err != nil {
				return fmt.Errorf("openshell: systemctl --user daemon-reload: %v: %s", err, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}
	return nil
}

// newGatewayTOML starts a gateway.toml that does not exist yet.
var newGatewayTOML = fmt.Sprintf("# OpenShell gateway configuration.\n\n[openshell]\nversion = %d\n", GatewayConfigVersion)

// planTOML plans settings in the gateway.toml the service reads; nil when
// nothing would change.
func (g *GatewayConfigurator) planTOML(settings []tomlSetting) (*FileChange, error) {
	path, err := g.TOMLPath()
	if err != nil {
		return nil, err
	}
	before, info, foreign, err := g.readConfigFile(path)
	if err != nil {
		return nil, err
	}
	src := before
	if info == nil {
		before, src = nil, []byte(newGatewayTOML)
	}
	after, err := editTOML(src, settings)
	if err != nil {
		return nil, fmt.Errorf("openshell: %s: %w", path, err)
	}
	if info != nil && bytes.Equal(before, after) {
		return nil, nil
	}
	fc := &FileChange{Path: path, Before: before, After: after, TOML: true}
	if foreign {
		fc.Path, fc.Before, fc.SeededFrom, fc.SeedBefore = filepath.Join(g.Dir, GatewayTOMLFile), nil, path, before
	}
	var current map[string]any
	_ = toml.Unmarshal(src, &current)
	for _, s := range settings {
		if v, ok := lookupTOML(current, s.Table, s.Key); !ok || v != s.Value {
			fc.Summary = append(fc.Summary, s.String())
		}
	}
	return fc, nil
}

// planEnv plans gateway.env entries; nil when nothing would change.
// overrides are the variables set because they override a gateway.toml
// setting the plan makes, which the summary says.
func (g *GatewayConfigurator) planEnv(set map[string]string, unset, overrides []string) (*FileChange, error) {
	path, err := g.EnvPath()
	if err != nil {
		return nil, err
	}
	before, info, foreign, err := g.readConfigFile(path)
	if err != nil {
		return nil, err
	}
	if info == nil {
		before = nil
	}
	after, summary, err := editEnvFile(before, set, unset)
	if err != nil {
		return nil, fmt.Errorf("openshell: %s: %w", path, err)
	}
	if bytes.Equal(before, after) {
		return nil, nil
	}
	for i, s := range summary {
		if k, _, _ := strings.Cut(s, "="); slices.Contains(overrides, k) {
			summary[i] = s + " (it overrides gateway.toml)"
		}
	}
	fc := &FileChange{Path: path, Before: before, After: after, Summary: summary}
	if foreign {
		fc.Path, fc.Before, fc.SeededFrom, fc.SeedBefore = filepath.Join(g.Dir, GatewayEnvFile), nil, path, before
	}
	return fc, nil
}

// AppliedFile records one written file for Rollback.
type AppliedFile struct {
	Path string `json:"path"`
	// Backup holds the previous content; empty when the file was created.
	Backup string `json:"backup,omitempty"`
}

// GatewayApplyResult reports what Apply did.
type GatewayApplyResult struct {
	Files     []AppliedFile `json:"files"`
	Restarted bool          `json:"restarted"`
}

// Apply writes the plan, restarts the gateway and waits for it. A file
// that changed since Plan, a TOML preflight failure, an unsafe path or a
// gateway that fails Plan's checks aborts before anything is written. A
// sandbox that OpenShell does not report stopped before the restart
// (CheckStopped) restores the previous files without a restart. From
// the check to the healthy gateway it holds the lifecycle lock
// (LockLifecycle), so DefenseClaw starts no sandbox meanwhile.
// When the restart or the health check fails, the restarted gateway with
// bind mounts no longer turns away a client without a certificate, or it
// does not run the compute driver the plan configures, the previous files
// are restored and the gateway restarted again.
func (g *GatewayConfigurator) Apply(ctx context.Context, plan *GatewayPlan) (*GatewayApplyResult, error) {
	if err := g.defaults(); err != nil {
		return nil, err
	}
	if g.Rendered != nil {
		return nil, ErrRenderedGateway
	}
	res := &GatewayApplyResult{}
	if plan.Empty() {
		return res, nil
	}
	env, err := g.serviceEnvironment(ctx)
	if err != nil {
		return nil, err
	}
	if err := g.checkPlan(ctx, plan, env); err != nil {
		return nil, err
	}
	unlock, err := g.LockLifecycle(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := g.markRestartPending(); err != nil {
		return nil, err
	}
	if err := g.writeFiles(res, plan); err != nil {
		return res, g.rollbackAfter(ctx, res, plan, err, beforeRestart)
	}
	if err := g.reloadUnits(ctx, res.Files); err != nil {
		return res, g.rollbackAfter(ctx, res, plan, err, beforeRestart)
	}
	// The restart stops every sandbox on the gateway: where its driver's
	// stop would not keep what they wrote, one that OpenShell does not
	// report stopped refuses it. Checked last, right before the restart,
	// under the lifecycle lock.
	if err := g.CheckStopped(ctx); err != nil {
		return res, g.rollbackAfter(ctx, res, plan, err, beforeRestart)
	}
	if err := g.restart(ctx); err != nil {
		return res, g.rollbackAfter(ctx, res, plan, err, restartFailed)
	}
	if plan.BindMounts {
		// Check again against the gateway that now honours bind mounts.
		if err := g.requirePrivateGateway(ctx, env); err != nil {
			return res, g.rollbackAfter(ctx, res, plan, err, restarted)
		}
	}
	if plan.ServiceUMask != "" {
		// A later drop-in (or a unit setting systemd applies after ours) can
		// still set another UMask=: the service must run with ours.
		if err := g.checkServiceUMask(ctx, plan.ServiceUMask); err != nil {
			return res, g.rollbackAfter(ctx, res, plan, err, restarted)
		}
	}
	if plan.ComputeDriver != "" {
		// A gateway.env the plan did not see (launchd's own environment,
		// for one) could still select another driver.
		d, err := g.restartedDriver(ctx)
		if err == nil && d.Name != plan.ComputeDriver {
			err = fmt.Errorf("openshell: the restarted gateway runs the %s compute driver, not %s; something else in its environment selects it", d.Name, plan.ComputeDriver)
		}
		if err != nil {
			return res, g.rollbackAfter(ctx, res, plan, err, restarted)
		}
	}
	res.Restarted = true
	return res, nil
}

// Write writes without restarting. A gateway that no service runs
// (GatewayPlan.Manual) relies on its operator to restart it. An installer
// may also use Write under the lifecycle lock before its own restart.
// Write leaves no pending-restart mark, which that restart clears. It checks what
// Apply checks before it writes, bind mounts against the gateway that
// answers, and restores the previous files when a write fails.
func (g *GatewayConfigurator) Write(ctx context.Context, plan *GatewayPlan) (*GatewayApplyResult, error) {
	if err := g.defaults(); err != nil {
		return nil, err
	}
	if g.Rendered != nil {
		return nil, ErrRenderedGateway
	}
	res := &GatewayApplyResult{}
	if plan.Empty() {
		return res, nil
	}
	env, err := g.serviceEnvironment(ctx)
	if err != nil && !errors.Is(err, ErrNoGatewayService) {
		return nil, err
	}
	if err := g.checkPlan(ctx, plan, env); err != nil {
		return nil, err
	}
	if err := g.writeFiles(res, plan); err != nil {
		if rerr := g.restore(ctx, res); rerr != nil {
			return res, fmt.Errorf("%w; restoring the previous configuration also failed: %v", err, rerr)
		}
		return res, fmt.Errorf("%w (the previous configuration was restored)", err)
	}
	return res, nil
}

// checkPlan refuses a plan whose files changed since Plan, whose
// gateway.toml fails preflight, or that enables bind mounts on a gateway
// others can reach (env: the service's environment, nil when unknown).
func (g *GatewayConfigurator) checkPlan(ctx context.Context, plan *GatewayPlan, env map[string]string) error {
	if plan.BindMounts {
		if err := g.requirePrivateGateway(ctx, env); err != nil {
			return err
		}
	}
	for _, f := range plan.Files {
		current, info, err := readGatewayFile(f.Path)
		if err != nil {
			return err
		}
		if (info == nil) != (f.Before == nil) || (info != nil && !bytes.Equal(current, f.Before)) {
			return fmt.Errorf("%w: %s", ErrConfigChanged, f.Path)
		}
		if f.SeededFrom != "" {
			if seed, _, _, err := g.readConfigFile(f.SeededFrom); err != nil || !bytes.Equal(seed, f.SeedBefore) {
				return fmt.Errorf("%w: %s", ErrConfigChanged, f.SeededFrom)
			}
		}
		if f.TOML {
			if err := g.preflight(ctx, f); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeFiles backs up and writes the plan's files, recording each in res
// for a restore.
func (g *GatewayConfigurator) writeFiles(res *GatewayApplyResult, plan *GatewayPlan) error {
	for _, f := range plan.Files {
		applied := AppliedFile{Path: f.Path}
		if f.Before != nil {
			backup, err := g.backup(f.Path, f.Before)
			if err != nil {
				return err
			}
			applied.Backup = backup
		}
		if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
			return fmt.Errorf("openshell: create %s: %w", filepath.Dir(f.Path), err)
		}
		if err := safefile.Write(f.Path, f.After); err != nil {
			return fmt.Errorf("openshell: write %s: %w", f.Path, err)
		}
		res.Files = append(res.Files, applied)
	}
	return nil
}

// restartedDriver asks the restarted gateway which compute driver it runs
// until it says, within RestartWait: a gateway can answer its health check
// before it answers GetGatewayInfo, or before its driver has connected
// and it has one to report. A driver it names is a definite answer; only
// the last error of a gateway that never names one is returned.
func (g *GatewayConfigurator) restartedDriver(ctx context.Context) (Driver, error) {
	interval := min(2*time.Second, max(g.RestartWait/20, time.Millisecond))
	deadline := time.Now().Add(g.RestartWait)
	for {
		d, err := g.RunningDriver(ctx)
		if err == nil || !time.Now().Before(deadline) {
			return d, err
		}
		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return d, err
		case <-t.C:
		}
	}
}

// ErrBindMountsRefused means bind mounts were not enabled because someone
// other than the caller might reach the gateway: its registration is
// unusable (a plaintext gateway, files other users can change), points at
// another gateway than the service DefenseClaw configures, or the
// service's settings or a probe show that it lets in clients without the
// registration's certificate.
var ErrBindMountsRefused = errors.New("openshell: refusing to enable bind mounts")

// requirePrivateGateway refuses bind mounts unless only the caller can
// drive the gateway. env is the service's environment (nil when unknown).
func (g *GatewayConfigurator) requirePrivateGateway(ctx context.Context, env map[string]string) error {
	refuse := func(err error) error {
		return fmt.Errorf("%w: the gateway must be reachable only by you over mTLS: %w", ErrBindMountsRefused, err)
	}
	reg, err := Discover(g.Discover)
	if err != nil {
		return refuse(err)
	}
	st, err := g.Read()
	if err != nil {
		// A check that cannot be made is not passed: after Apply's restart
		// the files that enable bind mounts are then not kept either.
		return fmt.Errorf("%w: cannot read the gateway configuration to check who can reach it: %w", ErrBindMountsRefused, err)
	}
	if err := gatewayExposure(reg, st, env, env == nil && g.NoService(ctx)); err != nil {
		return refuse(err)
	}
	if err := g.ProbeClientAuth(ctx, reg); err != nil {
		return refuse(err)
	}
	return nil
}

// gatewayExposure checks the settings the gateway service starts with:
// env (the service's environment, nil when unknown) overrides gateway.toml,
// as it does for the gateway. It returns ErrGatewayExposed for settings
// that let in clients without the registration's certificate or listen
// beyond loopback, and ErrGatewayMismatch when the registration reaches
// another port than the service listens on (gateway.toml, or the
// service's environment). With no gateway service (noService, env nil)
// the ports are not compared: a gateway run by hand takes its port from an
// environment of its own.
func gatewayExposure(reg *Registration, st *GatewayConfigState, env map[string]string, noService bool) error {
	s := st.server
	var issues []string
	if v, ok := env[envDisableTLS]; ok && envFlag(v) || !ok && s.DisableTLS != nil && *s.DisableTLS {
		issues = append(issues, "TLS is disabled ("+envDisableTLS+" or disable_tls)")
	}
	if v, ok := env[envEnableMTLSAuth]; ok && strings.EqualFold(strings.TrimSpace(v), "false") || !ok && s.MTLSAuth.Enabled != nil && !*s.MTLSAuth.Enabled {
		issues = append(issues, "client certificate authentication is off ("+envEnableMTLSAuth+" or [openshell.gateway.mtls_auth] enabled)")
	}
	if v := strings.TrimSpace(env[envOIDCIssuer]); v != "" || s.OIDC.Issuer != "" {
		issues = append(issues, "OIDC authentication is configured ("+envOIDCIssuer+" or [openshell.gateway.oidc] issuer)")
	}
	if a := s.Auth.AllowUnauthenticatedUsers; a != nil && *a {
		issues = append(issues, "[openshell.gateway.auth] allow_unauthenticated_users is on")
	}
	host, port, err := st.listenAddress(env)
	if err != nil {
		return err
	}
	if !isLoopbackHost(host) {
		issues = append(issues, fmt.Sprintf("the gateway listens on %q, beyond this machine", host))
	}
	if len(issues) > 0 {
		return fmt.Errorf("%w: %s", ErrGatewayExposed, strings.Join(issues, "; "))
	}
	if env == nil && noService {
		// No gateway service, so no environment to say where the gateway
		// listens (one run by hand takes OPENSHELL_SERVER_PORT from its
		// own): the registration and the client-auth probe of the gateway
		// it reaches decide. A service whose environment cannot be read
		// (Homebrew's, through launchd) is still compared with the
		// registration, or the probe would judge another gateway than the
		// one DefenseClaw edits.
		return nil
	}
	if _, regPort, err := net.SplitHostPort(reg.Target()); err != nil || regPort != port {
		return fmt.Errorf("%w: registration %s reaches %s, but the %s service listens on port %s", ErrGatewayMismatch, reg.Name, reg.Endpoint, GatewayService, port)
	}
	return nil
}

// listenAddress is where the gateway listens: gateway.toml's bind_address
// (default 127.0.0.1:17670), then OPENSHELL_BIND_ADDRESS and
// OPENSHELL_SERVER_PORT in env.
func (s *GatewayConfigState) listenAddress(env map[string]string) (host, port string, err error) {
	host, port = "127.0.0.1", strconv.Itoa(defaultGatewayPort)
	if b := s.server.BindAddress; b != "" {
		if host, port, err = net.SplitHostPort(b); err != nil {
			return "", "", fmt.Errorf("%w: bind_address %q in %s is not ip:port", ErrGatewayMismatch, b, s.TOMLPath)
		}
	}
	// An empty variable counts as unset, as it does for the gateway.
	if v := strings.TrimSpace(env[envBindAddress]); v != "" {
		host = v
	}
	if v := strings.TrimSpace(env[envServerPort]); v != "" {
		port = v
	}
	return host, port, nil
}

// envFlag reads a boolean flag variable the way the gateway's command
// line parser does: anything but an empty or false-like value is true.
func envFlag(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "f", "false", "n", "no", "off":
		return false
	}
	return true
}

// applyStage is how far Apply got with the new files when it rolls back.
type applyStage int

const (
	// beforeRestart: the gateway never saw the new files.
	beforeRestart applyStage = iota
	// restartFailed: the restart onto them failed (the service manager
	// refused it, or the gateway did not come back healthy), so the
	// gateway may run them, the previous ones or nothing, and no check of
	// the restarted gateway passed.
	restartFailed
	// restarted: the gateway runs them, and a check of it failed.
	restarted
)

// rollbackAfter restores what Apply wrote after cause, restarting the
// gateway again when a restart onto the new files was made or tried. That
// second restart makes the same check as the first (CheckStopped), still
// under Apply's lifecycle lock. If another OpenShell client started a
// sandbox, keep the active gateway files and refuse the second restart,
// unless they are files that enable bind mounts and the restarted gateway
// did not pass the security check: it failed it (ErrBindMountsRefused: it
// lets in clients without the registration's certificate while it honours
// bind mounts, or the check could not be made), or the restart failed
// before it could run. Such files are never kept and such a gateway never
// keeps running: the previous files stay restored and it is restarted on
// them all the same (a raw OpenShell start during Apply is unsupported).
// When that restart fails, the restart stays pending and the error says
// the gateway may still run that configuration. The restart stays pending
// too when the active files are kept after the service manager refused the
// restart onto them: the gateway may still run the previous ones.
func (g *GatewayConfigurator) rollbackAfter(ctx context.Context, res *GatewayApplyResult, plan *GatewayPlan, cause error, stage applyStage) error {
	var activeFiles []gatewayFileState
	if stage != beforeRestart {
		var err error
		activeFiles, err = g.snapshotGatewayFiles(res)
		if err != nil {
			return fmt.Errorf("%w; the active gateway files could not be saved before rollback: %v", cause, err)
		}
	}
	if err := g.restore(ctx, res); err != nil {
		return fmt.Errorf("%w; restoring the previous configuration also failed: %v", cause, err)
	}
	if stage != beforeRestart {
		// The restarted gateway runs the new files, which its restart
		// cleared the mark of: the restored ones wait for a restart until
		// one succeeds.
		_ = g.markRestartPending()
		failedCheck := errors.Is(cause, ErrBindMountsRefused)
		unchecked := failedCheck || stage == restartFailed && plan.BindMounts
		if err := g.CheckStopped(ctx); err != nil && unchecked {
			what, kept := "the configuration that failed the check, reachable without the registration's certificate", "a gateway that failed the security check"
			if !failedCheck {
				what, kept = "the configuration that enables bind mounts, which no check of the restarted gateway passed", "a gateway on bind mounts that no security check passed"
			}
			if restartErr := g.restart(ctx); restartErr != nil {
				return fmt.Errorf("%w; the previous configuration was restored, but the gateway could not be restarted on it (%v), so it may still run %s: restart it with `%s` before you use a sandbox", cause, restartErr, what, g.restartCommand())
			}
			return fmt.Errorf("%w; the previous configuration was restored and the gateway restarted on it although OpenShell did not report every sandbox stopped (%v): %s is never kept running", cause, err, kept)
		} else if err != nil {
			if restoreErr := g.restoreGatewayFiles(ctx, activeFiles, res); restoreErr != nil {
				return fmt.Errorf("%w; the rollback was refused (%v) and restoring the active gateway files failed: %v", cause, err, restoreErr)
			}
			if stage == restartFailed && errors.Is(cause, errRestartCommand) {
				// The service manager refused the restart: the gateway may
				// still run the previous files.
				return fmt.Errorf("%w; the rollback was refused and the active gateway files were kept without another restart, which stays pending: restart the gateway with `%s` once OpenShell reports its sandboxes stopped: %w", cause, g.restartCommand(), err)
			}
			g.clearRestartPending()
			return fmt.Errorf("%w; the rollback was refused and the active gateway files were kept without another restart: %w", cause, err)
		}
		if err := g.restart(ctx); err != nil {
			// The service manager refused both restarts (brew services
			// without the formula, for one): the gateway may never have
			// stopped. Only one that does not answer is down.
			if errors.Is(cause, errRestartCommand) && errors.Is(err, errRestartCommand) && g.answers(ctx) {
				return fmt.Errorf("%w; the gateway could not be restarted, so it still runs on its old configuration (the previous files were restored)", cause)
			}
			return fmt.Errorf("%w; the previous configuration was restored but the gateway did not come back: %v", cause, err)
		}
	} else {
		// The gateway never saw the new files; the restored ones are what it runs.
		g.clearRestartPending()
	}
	return fmt.Errorf("%w (the previous configuration was restored)", cause)
}

// Rollback restores the files an Apply (or a Write) wrote and restarts the
// gateway. With no gateway service to restart it through, it restores the
// files and returns ErrNoGatewayService: the gateway, run another way,
// loads them once its operator restarts it. With a service that is not
// running, it restores them and returns ErrGatewayServiceStopped.
func (g *GatewayConfigurator) Rollback(ctx context.Context, res *GatewayApplyResult) error {
	if err := g.defaults(); err != nil {
		return err
	}
	if res == nil || len(res.Files) == 0 {
		return nil
	}
	// Hold the account's rollback lock for every rollback path, including a
	// stopped or externally managed gateway, until its files are settled.
	unlock, err := g.LockLifecycle(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	// The stop sync is removed last, after the restart onto the restored
	// files, which it syncs the MicroVMs of (with one that restart gave the
	// service: restartStopSync); alone, a daemon-reload undoes it with no
	// restart (GAP-0380).
	all := res
	res, stopSync := splitStopSync(all)
	if len(res.Files) == 0 {
		return g.restore(ctx, stopSync)
	}
	if g.NoService(ctx) {
		if err := g.restore(ctx, all); err != nil {
			return err
		}
		return ErrNoGatewayService
	}
	// A stopped systemd service starts on the restored files (Homebrew's
	// state is not asked: `brew services info` is slow).
	if g.GOOS != "darwin" {
		svc, err := g.ServiceState(ctx)
		switch {
		case err == nil && svc.Installed && !svc.Active:
			if err := g.restore(ctx, all); err != nil {
				return err
			}
			g.clearRestartPending()
			return ErrGatewayServiceStopped
		case noUserManager(err):
			// No systemd user manager runs for this account (it is signed
			// out and has no linger), so neither does its gateway service,
			// and there is nothing to restart it through: the restart
			// failed and stopped the per-user uninstall half done
			// (GAP-0369). The files go back; the service loads them when it
			// next starts.
			if err := g.restore(ctx, all); err != nil {
				return err
			}
			g.clearRestartPending()
			return fmt.Errorf("%w: this session reaches no systemd user manager", ErrGatewayServiceStopped)
		}
	}
	// Before anything changes: a sandbox that OpenShell does not report
	// stopped refuses the restart.
	if err := g.CheckStopped(ctx); err != nil {
		return err
	}
	activeFiles, err := g.snapshotGatewayFiles(res)
	if err != nil {
		return err
	}
	pending := g.pendingMark()
	if err := g.markRestartPending(); err != nil {
		return err
	}
	if err := g.restore(ctx, res); err != nil {
		return err
	}
	// The final check, under the lifecycle lock, after the file and unit
	// work and right before the restart. DefenseClaw starts and attaches
	// nothing meanwhile (every DefenseClaw path holds this lock shared), but
	// a raw `openshell` client takes no DefenseClaw lock: one that started a
	// sandbox since the first check aborts the rollback here, with the
	// gateway left on the files it runs and the restart mark as it was. One
	// that starts a sandbox after this check cannot be fenced from here,
	// which is why a raw start during a rollback is unsupported.
	if err := g.CheckStopped(ctx); err != nil {
		if restoreErr := g.restoreGatewayFiles(ctx, activeFiles, res); restoreErr != nil {
			return fmt.Errorf("%w; restoring the active gateway files after the refused rollback failed: %v", err, restoreErr)
		}
		pending.putBack(g)
		return fmt.Errorf("%w (the rollback was aborted: the active gateway files were kept and the gateway was not restarted)", err)
	}
	// A stop sync this restart writes goes again right after it, so it is
	// reported (and recorded for teardown) only when it stays (GAP-2004).
	g.rollingBack = true
	err = g.restart(ctx)
	g.rollingBack = false
	written := g.restartStopSync
	if err == nil {
		if written != nil {
			stopSync.Files = append(stopSync.Files, written.Files...)
		}
		err = g.restore(ctx, stopSync)
	}
	if err != nil && written != nil && g.StopSyncWritten != nil {
		g.StopSyncWritten(written)
	}
	return err
}

// restartMark is the pending-restart mark as it was before a rollback
// wrote its own (pendingMark): a rollback that aborts puts it back, so a
// restart that was pending before it stays pending, and one that was not
// is not reported.
// One that could not be read stays marked: doctor then reports a restart
// pending rather than none.
type restartMark struct {
	data    []byte
	exists  bool
	unknown bool
}

func (g *GatewayConfigurator) pendingMark() restartMark {
	data, err := safefile.ReadRegularFileBounded(g.restartPendingPath(), 4<<10)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return restartMark{}
	case err != nil:
		return restartMark{unknown: true}
	}
	return restartMark{data: data, exists: true}
}

func (m restartMark) putBack(g *GatewayConfigurator) {
	switch {
	case m.unknown:
	case !m.exists:
		g.clearRestartPending()
	default:
		_ = safefile.Write(g.restartPendingPath(), m.data)
	}
}

// noUserManager reports a `systemctl --user` failure that means this
// session reaches no systemd user manager: systemctl says "Failed to
// connect to bus" (No such file or directory, No medium found) or, since
// systemd 248, "Failed to connect to user scope bus".
func noUserManager(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "Failed to connect to bus") || strings.Contains(msg, "Failed to connect to user scope bus")
}

// NoService reports that the service manager has no gateway service
// (ErrNoGatewayService), so the gateway, where one runs, is its user's to
// restart: on a Mac the formula is not installed (a file system check,
// without the slow `brew services info`), on Linux systemd does not know
// the user unit. An unknown state is not a missing service.
func (g *GatewayConfigurator) NoService(ctx context.Context) bool {
	if err := g.defaults(); err != nil {
		return false
	}
	if g.GOOS == "darwin" {
		return !g.BrewFormulaInstalled()
	}
	svc, err := g.ServiceState(ctx)
	return err == nil && !svc.Installed
}

func (g *GatewayConfigurator) restartPendingPath() string {
	return filepath.Join(g.Dir, restartPendingFile)
}

// markRestartPending records, before configuration is written, that the
// gateway must be restarted on it; Restart clears the mark. Doctor reads
// it on every platform, including Homebrew, which reports no start time.
func (g *GatewayConfigurator) markRestartPending() error {
	if err := os.MkdirAll(g.Dir, 0o700); err != nil {
		return fmt.Errorf("openshell: create %s: %w", g.Dir, err)
	}
	stamp := g.Now().UTC().Format(time.RFC3339Nano) + "\n"
	if err := safefile.Write(g.restartPendingPath(), []byte(stamp)); err != nil {
		return fmt.Errorf("openshell: record the pending gateway restart: %w", err)
	}
	return nil
}

func (g *GatewayConfigurator) clearRestartPending() {
	_ = os.Remove(g.restartPendingPath())
}

func (g *GatewayConfigurator) restore(ctx context.Context, res *GatewayApplyResult) error {
	var errs []error
	defer func() {
		// A systemd drop-in put back is not read until the manager reloads.
		_ = g.reloadUnits(ctx, res.Files)
	}()
	for i := len(res.Files) - 1; i >= 0; i-- {
		f := res.Files[i]
		if f.Backup == "" {
			if err := os.Remove(f.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		data, err := safefile.ReadRegularFileBounded(f.Backup, maxGatewayFileBytes)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := safefile.Write(f.Path, data); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// gatewayFileState is the active configuration before an older one is
// restored. A raw OpenShell start during rollback leaves the gateway
// running, so a refused restart must leave these files active too.
type gatewayFileState struct {
	path   string
	data   []byte
	exists bool
}

func (g *GatewayConfigurator) snapshotGatewayFiles(res *GatewayApplyResult) ([]gatewayFileState, error) {
	states := make([]gatewayFileState, 0, len(res.Files))
	for _, file := range res.Files {
		data, err := safefile.ReadRegularFileBounded(file.Path, maxGatewayFileBytes)
		if errors.Is(err, fs.ErrNotExist) {
			states = append(states, gatewayFileState{path: file.Path})
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("openshell: read the active gateway file %s before rollback: %w", file.Path, err)
		}
		states = append(states, gatewayFileState{path: file.Path, data: data, exists: true})
	}
	return states, nil
}

func (g *GatewayConfigurator) restoreGatewayFiles(ctx context.Context, states []gatewayFileState, res *GatewayApplyResult) error {
	var errs []error
	for _, state := range states {
		if state.exists {
			errs = append(errs, safefile.Write(state.path, state.data))
		} else if err := os.Remove(state.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	errs = append(errs, g.reloadUnits(ctx, res.Files))
	return errors.Join(errs...)
}

// preflight validates the candidate gateway.toml with the gateway's own
// parser, from a private temporary file next to the target.
func (g *GatewayConfigurator) preflight(ctx context.Context, f *FileChange) error {
	dir := filepath.Dir(f.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("openshell: create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".defenseclaw-preflight-*.toml")
	if err != nil {
		return fmt.Errorf("openshell: preflight: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(f.After); err != nil {
		tmp.Close()
		return fmt.Errorf("openshell: preflight: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("openshell: preflight: %w", err)
	}
	out, err := g.Runner.Output(ctx, Command{Name: g.Gateway, Args: []string{"config", "preflight", "--path", name}, Timeout: time.Minute})
	if err == nil {
		return nil
	}
	detail := strings.TrimSpace(string(out))
	if f.Before != nil {
		if _, origErr := g.Runner.Output(ctx, Command{Name: g.Gateway, Args: []string{"config", "preflight", "--path", f.Path}, Timeout: time.Minute}); origErr != nil {
			return fmt.Errorf("%w: %s already fails preflight before DefenseClaw's change; fix or migrate it first: %s", ErrPreflight, f.Path, detail)
		}
	}
	return fmt.Errorf("%w: DefenseClaw's change to %s: %s (%v)", ErrPreflight, f.Path, detail, err)
}

func (g *GatewayConfigurator) backup(path string, data []byte) (string, error) {
	stamp := g.Now().UTC().Format("20060102T150405Z")
	for i := 0; i < 100; i++ {
		name := fmt.Sprintf("%s.defenseclaw-%s.bak", path, stamp)
		if i > 0 {
			name = fmt.Sprintf("%s.defenseclaw-%s-%d.bak", path, stamp, i)
		}
		f, err := safefile.CreateExclusive(name)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("openshell: back up %s: %w", path, err)
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			return "", fmt.Errorf("openshell: back up %s: %w", path, err)
		}
		if err := f.Close(); err != nil {
			return "", fmt.Errorf("openshell: back up %s: %w", path, err)
		}
		return name, nil
	}
	return "", fmt.Errorf("openshell: back up %s: too many backups this second", path)
}

type serviceCommand struct {
	name string
	args []string
}

func (c serviceCommand) argv() []string { return append([]string{c.name}, c.args...) }

func (g *GatewayConfigurator) restartCommand() serviceCommand {
	if g.GOOS == "darwin" {
		return serviceCommand{g.BrewCommand(), []string{"services", "restart", GatewayFormula}}
	}
	return serviceCommand{"systemctl", []string{"--user", "restart", GatewayService}}
}

// errRestartCommand marks a restart the service manager refused, which
// may have left the gateway running as it was.
var errRestartCommand = errors.New("openshell: restart the gateway")

// answers reports whether the gateway is healthy within a short wait.
func (g *GatewayConfigurator) answers(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return g.VerifyGateway(ctx) == nil
}

// Restart restarts the gateway service and waits until it is healthy,
// holding the lifecycle lock throughout (LockLifecycle). Where the
// driver's stop of the restart would not keep what the sandboxes wrote, a
// sandbox that OpenShell does not report stopped refuses the restart
// (CheckStopped), which checks right before it.
func (g *GatewayConfigurator) Restart(ctx context.Context) error {
	if err := g.defaults(); err != nil {
		return err
	}
	unlock, err := g.LockLifecycle(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := g.CheckStopped(ctx); err != nil {
		return err
	}
	return g.restart(ctx)
}

// restart restarts the gateway service and waits until it is healthy,
// with each running MicroVM's disk synced before it ends (syncBeforeRestart).
// On macOS launchd stops the gateway right after that sync and Homebrew
// starts it again (stopLaunchdGateway), so no slow brew run sits between
// the sync and the stop (GAP-2003).
func (g *GatewayConfigurator) restart(ctx context.Context) error {
	g.syncBeforeRestart(ctx)
	c := g.restartCommand()
	job := g.stopLaunchdGateway(ctx)
	if job != nil {
		c = serviceCommand{g.BrewCommand(), []string{"services", "start", GatewayFormula}}
	}
	if out, err := g.Runner.Output(ctx, Command{Name: c.name, Args: c.args, Timeout: 2 * time.Minute}); err != nil {
		if job == nil {
			return fmt.Errorf("%w: %v: %s", errRestartCommand, err, strings.TrimSpace(string(out)))
		}
		if aerr := g.startLaunchdGatewayAgain(ctx, job); aerr != nil {
			return fmt.Errorf("%w: %v: %s; launchd did not start the gateway again either (%v): run `brew services start %s` in a terminal of this account's login session",
				errRestartCommand, err, strings.TrimSpace(string(out)), aerr, GatewayFormula)
		}
		fmt.Fprintf(g.out(), "`brew services start %s` failed (%v); launchd started the gateway again from %s\n", GatewayFormula, err, job.plist)
	}
	if err := g.VerifyGateway(ctx); err != nil {
		missing := g.ServiceDockerGroupMissing
		if missing == nil {
			missing = ServiceManagerMissesDockerGroup
		}
		if g.GOOS == "linux" && missing() {
			return fmt.Errorf("openshell: the restarted gateway is not healthy: %w; %s", err, serviceManagerDockerGroupHint())
		}
		return fmt.Errorf("openshell: the restarted gateway is not healthy: %w", err)
	}
	g.clearRestartPending()
	return nil
}

// ErrUnflushed means the gateway was not restarted: OpenShell did not
// report every sandbox on it stopped (CheckSandboxesStopped).
var ErrUnflushed = errors.New("openshell: the gateway was not restarted: a restart stops every MicroVM on it with no flush, " +
	"so DefenseClaw restarts it only once OpenShell reports each sandbox on it stopped")

// CheckSandboxesStopped is the check of the sandboxes of the gateway c
// talks to that every gateway restart DefenseClaw makes runs right before
// it restarts, holding the lifecycle lock (LockGatewayLifecycle), so
// DefenseClaw starts no sandbox between the two. A restart stops every
// sandbox on the gateway, and on a compute driver whose stop does not keep
// what a workload has not synced (Driver.StopFlushes: the MicroVM driver,
// whose VMs end with the gateway) that loses what each wrote since its
// last flush (OpenShell 0.1.1). So on such a driver it refuses
// (ErrUnflushed, naming each with the exact way to stop it: StopWayOn)
// unless OpenShell reports every sandbox on the gateway stopped, deleting,
// or in the error state with its VM gone (HoldsGateway): a ready one, one
// that is starting, provisioning or stopping, completed, in any other
// error state, or in a phase OpenShell does not name refuses. It stops
// nothing itself and infers nothing from time: the user's `defenseclaw
// sandbox stop` stops a ready MicroVM with its disk flushed, and the
// restart is tried again after.
//
// One that answers but whose sandboxes could not be listed fails with
// ErrUnflushed. A gateway whose driver is not known, because
// GetGatewayInfo failed, is judged like one on the vm driver: one failed
// call (a timeout on a busy host, a gateway that answers Health before
// GetGatewayInfo) does not mean that nothing runs on it. A list that times
// out is a gateway that took the call and was slow, a busy host whose
// MicroVMs still run, so it refuses the restart like any other failure.
//
// A gateway that refuses both calls (Unavailable) cannot say what runs on
// it either: one whose registration or certificates broke still runs its
// MicroVMs. It refuses too, unless vms shows that no MicroVM runs as this
// account (unreachableRefusal).
func CheckSandboxesStopped(ctx context.Context, c Client, vms VMCount) error {
	info, infoErr := c.GatewayInfo(ctx)
	if infoErr == nil {
		if d, err := GatewayDriver(info); err == nil && d.StopFlushes {
			return nil
		}
	}
	list, err := c.ListSandboxes(ctx, nil)
	if err != nil {
		if infoErr != nil && ctx.Err() == nil && IsUnavailable(err) {
			return unreachableRefusal(ctx, ErrUnflushed, err, vms, "try again")
		}
		return fmt.Errorf("%w (the sandboxes on it could not be listed: %v); try again", ErrUnflushed, err)
	}
	return stoppedRefusal(ErrUnflushed, list, func() string { return restartGatewayRelease(ctx, c) }, "try again")
}

// checkGatewaySandboxesStopped is CheckSandboxesStopped on the gateway of
// opts. One DefenseClaw finds no registration of, or cannot connect to,
// refuses unless vms shows that no MicroVM runs as this account
// (unreachableRefusal).
func checkGatewaySandboxesStopped(ctx context.Context, opts DiscoverOptions, vms VMCount) error {
	reg, err := Discover(opts)
	if err != nil {
		return unreachableRefusal(ctx, ErrUnflushed, fmt.Errorf("no usable registration: %w", err), vms, "try again")
	}
	c, err := Dial(reg, ClientOptions{RPCTimeout: 10 * time.Second})
	if err != nil {
		return unreachableRefusal(ctx, ErrUnflushed, fmt.Errorf("no connection: %w", err), vms, "try again")
	}
	defer c.Close()
	return CheckSandboxesStopped(ctx, c, vms)
}

// ServiceState is the gateway service as its manager reports it.
type ServiceState struct {
	Manager string `json:"manager"`
	Unit    string `json:"unit"`
	// Installed is false when the manager does not know the service.
	Installed bool `json:"installed"`
	Active    bool `json:"active"`
	// Enabled reports whether the service starts at login. A unit that is
	// only linked, or enabled until the next reboot, does not.
	Enabled bool   `json:"enabled"`
	Status  string `json:"status"`
	// StartedAt is when the service last became active, to the
	// microsecond (zero: unknown, as under Homebrew).
	StartedAt time.Time `json:"started_at"`
	// EnvironmentFiles are the files systemd loads the service's
	// environment from, in order (systemd only).
	EnvironmentFiles []string `json:"environment_files,omitempty"`
	// UMask is the umask the service runs with, as systemd prints it
	// ("0022"; empty: not reported). A MicroVM gateway needs one no
	// stricter than 0022 (systemd only).
	UMask string `json:"umask,omitempty"`
	// DropIns are the unit's drop-in files, in the order systemd applies
	// them (systemd only).
	DropIns []string `json:"drop_ins,omitempty"`
	// Environment is what the service starts with before its
	// EnvironmentFiles: the user manager's environment overlaid with the
	// unit's Environment= settings, limited to HOME, XDG_CONFIG_HOME and
	// OPENSHELL_* (systemd only). Values may be sensitive.
	Environment map[string]string `json:"-"`
}

// systemdTimestamp is how `systemctl show --timestamp=us+utc` prints a
// time.
const systemdTimestamp = "Mon 2006-01-02 15:04:05.000000 MST"

// ServiceState asks systemd (Linux) or Homebrew (macOS) about the gateway.
func (g *GatewayConfigurator) ServiceState(ctx context.Context) (*ServiceState, error) {
	if err := g.defaults(); err != nil {
		return nil, err
	}
	if g.GOOS == "darwin" {
		return g.brewServiceState(ctx)
	}
	st := &ServiceState{Manager: "systemd", Unit: GatewayService}
	out, err := g.Runner.Output(ctx, Command{Name: "systemctl", Args: []string{"--user", "show", GatewayService, "--timestamp=us+utc",
		"-p", "LoadState,ActiveState,SubState,UnitFileState,ActiveEnterTimestamp,Environment,EnvironmentFiles,UMask,DropInPaths"}, Timeout: 30 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("openshell: systemctl --user show %s: %v: %s", GatewayService, err, strings.TrimSpace(string(out)))
	}
	props := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if k == "EnvironmentFiles" {
			// One line per file: "<path> (ignore_errors=yes)".
			if p, _, _ := strings.Cut(v, " (ignore_errors="); p != "" {
				st.EnvironmentFiles = append(st.EnvironmentFiles, p)
			}
			continue
		}
		props[k] = v
	}
	st.Installed = props["LoadState"] == "loaded"
	st.Active = props["ActiveState"] == "active"
	// Only "enabled" survives a reboot: "linked" units have no Wants
	// symlink, and "enabled-runtime" ones lose theirs with /run.
	st.Enabled = props["UnitFileState"] == "enabled"
	st.UMask = props["UMask"]
	st.DropIns = strings.Fields(props["DropInPaths"])
	st.Status = strings.TrimSpace(props["ActiveState"] + " (" + props["SubState"] + ")")
	if t, err := time.Parse(systemdTimestamp, props["ActiveEnterTimestamp"]); err == nil {
		st.StartedAt = t
	}
	if st.Environment, err = g.managerEnvironment(ctx); err != nil {
		return nil, err
	}
	for _, kv := range splitSystemdWords(props["Environment"]) {
		if k, v, ok := strings.Cut(kv, "="); ok && serviceEnvKey(k) {
			st.Environment[k] = v
		}
	}
	return st, nil
}

// managerEnvironment reads the systemd user manager's environment, which
// every user service inherits.
func (g *GatewayConfigurator) managerEnvironment(ctx context.Context) (map[string]string, error) {
	out, err := g.Runner.Output(ctx, Command{Name: "systemctl", Args: []string{"--user", "show-environment"}, Timeout: 30 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("openshell: systemctl --user show-environment: %v: %s", err, strings.TrimSpace(string(out)))
	}
	env := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && serviceEnvKey(k) {
			env[k] = unquoteSystemdValue(v)
		}
	}
	return env, nil
}

// serviceEnvKey selects the variables that locate or configure the
// gateway.
func serviceEnvKey(k string) bool {
	return k == "HOME" || k == "XDG_CONFIG_HOME" || strings.HasPrefix(k, "OPENSHELL_")
}

// unquoteSystemdValue undoes the $'...' quoting show-environment applies
// to values with special characters.
func unquoteSystemdValue(v string) string {
	if len(v) < 3 || !strings.HasPrefix(v, "$'") || !strings.HasSuffix(v, "'") {
		return v
	}
	inner := v[2 : len(v)-1]
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '\\' && i+1 < len(inner) {
			i++
			switch inner[i] {
			case 'n':
				c = '\n'
			case 't':
				c = '\t'
			default:
				c = inner[i]
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// splitSystemdWords splits a `systemctl show` string list: words are
// separated by spaces and double-quoted, with backslash escapes, when they
// contain special characters.
func splitSystemdWords(s string) []string {
	var words []string
	var b strings.Builder
	inWord, quoted := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && quoted && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case c == '"':
			quoted, inWord = !quoted, true
		case c == ' ' && !quoted:
			if inWord {
				words = append(words, b.String())
				b.Reset()
				inWord = false
			}
		default:
			b.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		words = append(words, b.String())
	}
	return words
}

// serviceEnvironment checks that the gateway service reads the files
// DefenseClaw edits and returns the environment it starts with. Under
// Homebrew it returns nil: the service's wrapper sources a gateway.env
// (XDG, else the one under the Homebrew prefix), but launchd cannot be
// asked which.
func (g *GatewayConfigurator) serviceEnvironment(ctx context.Context) (map[string]string, error) {
	if g.GOOS == "darwin" {
		return nil, nil
	}
	svc, err := g.ServiceState(ctx)
	if err != nil {
		return nil, err
	}
	return g.serviceEnv(svc)
}

// serviceEnv merges the service's environment the way systemd does (the
// manager's, then Environment=, then each EnvironmentFile in order) and
// returns ErrGatewayMismatch unless the unit reads EnvPath and resolves
// gateway.toml to TOMLPath.
func (g *GatewayConfigurator) serviceEnv(svc *ServiceState) (map[string]string, error) {
	if err := g.defaults(); err != nil {
		return nil, err
	}
	if g.GOOS == "darwin" {
		return nil, nil
	}
	if svc == nil {
		return nil, errors.New("openshell: the gateway service's state is unknown")
	}
	if !svc.Installed {
		return nil, fmt.Errorf("%w: the %s user service is not installed", ErrNoGatewayService, GatewayService)
	}
	envPath, err := g.EnvPath()
	if err != nil {
		return nil, err
	}
	env := map[string]string{}
	for k, v := range svc.Environment {
		env[k] = v
	}
	reads := false
	for _, file := range svc.EnvironmentFiles {
		path, err := resolveFilePath(file)
		if err != nil {
			return nil, err
		}
		var data []byte
		if path == envPath {
			reads = true
			data, _, err = readGatewayFile(path)
		} else if data, err = safefile.ReadRegularFileBounded(path, maxGatewayFileBytes); errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
			// The user manager cannot read it either.
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("openshell: the %s service's environment file: %w", GatewayService, err)
		}
		for k, v := range parseEnvFile(data) {
			env[k] = v
		}
	}
	if !reads {
		files := "no file"
		if len(svc.EnvironmentFiles) > 0 {
			files = strings.Join(svc.EnvironmentFiles, ", ")
		}
		return nil, fmt.Errorf("%w: the %s service reads its environment from %s, not %s; run DefenseClaw with the XDG_CONFIG_HOME the systemd user manager uses",
			ErrGatewayMismatch, GatewayService, files, envPath)
	}
	tomlPath, err := g.TOMLPath()
	if err != nil {
		return nil, err
	}
	serviceTOML, err := serviceTOMLPath(env)
	if err != nil {
		return nil, err
	}
	if serviceTOML != tomlPath {
		return nil, fmt.Errorf("%w: the %s service reads %s, not %s; set %s in %s or run DefenseClaw with the XDG_CONFIG_HOME the systemd user manager uses",
			ErrGatewayMismatch, GatewayService, serviceTOML, tomlPath, envGatewayConfig, envPath)
	}
	return env, nil
}

// serviceTOMLPath is the gateway.toml the service loads: the absolute
// OPENSHELL_GATEWAY_CONFIG, else XDG discovery in its environment.
func serviceTOMLPath(env map[string]string) (string, error) {
	if p := env[envGatewayConfig]; p != "" && filepath.IsAbs(p) {
		return resolveFilePath(filepath.Clean(p))
	}
	base := env["XDG_CONFIG_HOME"]
	if !filepath.IsAbs(base) {
		home := env["HOME"]
		if !filepath.IsAbs(home) {
			return "", fmt.Errorf("openshell: the systemd user manager has no absolute HOME or XDG_CONFIG_HOME, so the %s service's gateway.toml is unknown", GatewayService)
		}
		base = filepath.Join(home, ".config")
	}
	return resolveFilePath(filepath.Join(base, "openshell", GatewayTOMLFile))
}

// resolveFilePath resolves the links in a file's directory.
func resolveFilePath(p string) (string, error) {
	dir, err := resolveConfigDir(filepath.Dir(p))
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(p)), nil
}

func (g *GatewayConfigurator) brewServiceState(ctx context.Context) (*ServiceState, error) {
	st := &ServiceState{Manager: "brew", Unit: GatewayFormula}
	if !g.BrewFormulaInstalled() {
		return st, nil
	}
	out, err := g.Runner.Output(ctx, Command{Name: g.BrewCommand(), Args: []string{"services", "info", GatewayFormula, "--json"}, Env: brewQuietEnv, Timeout: time.Minute})
	if err != nil {
		return nil, brewServicesError(err, out)
	}
	var infos []struct {
		Running    bool   `json:"running"`
		Loaded     bool   `json:"loaded"`
		Status     string `json:"status"`
		File       string `json:"file"`
		Registered bool   `json:"registered"`
	}
	// Homebrew may print warnings and hints first ("Warning: running
	// through sudo, using user/* instead of gui/* domain!" in a shell from
	// sudo -iu): the answer is the JSON array after them.
	if err := json.NewDecoder(bytes.NewReader(jsonArrayStart(out))).Decode(&infos); err != nil || len(infos) == 0 {
		return nil, fmt.Errorf("openshell: brew services info %s: unexpected output %q", GatewayFormula, strings.TrimSpace(string(out)))
	}
	i := infos[0]
	st.Installed = i.File != "" || i.Loaded || i.Registered
	st.Active, st.Enabled, st.Status = i.Running, i.Loaded || i.Registered, brewStatusText(i.Status)
	return st, nil
}

// ErrBrewServicesTmux marks `brew services` refusing to run in a tmux
// session that has no access to the account's macOS login session (a tmux
// server started over ssh, for one): Homebrew checks that with pbpaste.
var ErrBrewServicesTmux = errors.New("`brew services` refuses to run in a tmux session that has no access to this account's macOS login session")

// brewQuietEnv turns off the warning Homebrew prints before the JSON of
// `brew services info --json` when it runs through sudo (an administrator
// who switched to the user with sudo -u) and its environment hints.
var brewQuietEnv = []string{"HOMEBREW_SERVICES_NO_DOMAIN_WARNING=1", "HOMEBREW_NO_ENV_HINTS=1"}

// brewServicesError is a failed `brew services info` in one line:
// Homebrew's own "Error:" line, not the usage text it prints first
// (GAP-0192).
func brewServicesError(err error, out []byte) error {
	msg := strings.TrimSpace(string(out))
	for _, line := range strings.Split(msg, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Error:"); ok {
			msg = strings.TrimSpace(rest)
		}
	}
	if strings.Contains(msg, "cannot run under tmux") {
		return fmt.Errorf("openshell: brew services info %s: %w", GatewayFormula, ErrBrewServicesTmux)
	}
	return fmt.Errorf("openshell: brew services info %s: %v: %s", GatewayFormula, err, msg)
}

// brewStatusText says a `brew services` status in words: "none" is a
// service launchd has not loaded, so not running.
func brewStatusText(status string) string {
	switch status {
	case "none", "":
		return "not running (not loaded)"
	case "error":
		return "failing (see `brew services info " + GatewayFormula + "`)"
	}
	return status
}

// jsonArrayStart is out from its first line that starts a JSON array (all
// of out when none does).
func jsonArrayStart(out []byte) []byte {
	for i := 0; i < len(out); {
		line := out[i:]
		if j := bytes.IndexByte(line, '\n'); j >= 0 {
			line = line[:j+1]
		}
		if t := bytes.TrimLeft(line, " \t"); len(t) > 0 && t[0] == '[' {
			return out[i:]
		}
		i += len(line)
	}
	return out
}

// brewFormulaInstalled reports whether GatewayFormula has a keg under a
// Homebrew prefix: HOMEBREW_PREFIX (which `brew shellenv` sets) or the one
// of the brew on PATH. It reads the file system and runs nothing.
func brewFormulaInstalled() bool {
	prefixes := []string{os.Getenv("HOMEBREW_PREFIX")}
	if brew, err := exec.LookPath("brew"); err == nil {
		prefixes = append(prefixes, filepath.Dir(filepath.Dir(brew)))
		// A brew linked from elsewhere (~/bin/brew) names its prefix
		// through the link.
		if real, err := filepath.EvalSymlinks(brew); err == nil {
			prefixes = append(prefixes, filepath.Dir(filepath.Dir(real)))
		}
	}
	for _, p := range prefixes {
		if filepath.IsAbs(p) && formulaKegInstalled(p) {
			return true
		}
	}
	return false
}

// homebrewPrefix is the Homebrew prefix, found once like `brew --prefix`
// without running brew: HOMEBREW_PREFIX (which `brew shellenv` sets),
// else the prefix of the brew on PATH (the one holding a Cellar, through
// its link when it has none), else /opt/homebrew, Apple silicon's.
var homebrewPrefix = sync.OnceValue(func() string { return findHomebrewPrefix(os.Getenv, exec.LookPath) })

// runningDriver asks the gateway of opts which compute driver it runs.
func runningDriver(ctx context.Context, opts DiscoverOptions) (Driver, error) {
	reg, err := Discover(opts)
	if err != nil {
		return Driver{}, err
	}
	c, err := Dial(reg, ClientOptions{RPCTimeout: 10 * time.Second})
	if err != nil {
		return Driver{}, err
	}
	defer c.Close()
	info, err := c.GatewayInfo(ctx)
	if err != nil {
		return Driver{}, fmt.Errorf("openshell: gateway info: %w", err)
	}
	return GatewayDriver(info)
}

// errForeignGatewayFile marks a configuration file another user owns.
var errForeignGatewayFile = errors.New("is owned by another user")

// gatewayFileOwned reports whether a configuration file is the caller's
// (tests stand in for a file another user owns).
var gatewayFileOwned = ownedByCaller

// readGatewayFile reads a configuration file. A missing file returns nil
// data and nil info. Symlinks, non-regular files and files owned by
// another user are refused: the gateway runs as the caller, and editing
// through a link could redirect a write.
func readGatewayFile(path string) ([]byte, fs.FileInfo, error) {
	return readGatewayFileOf(path, false)
}

// readGatewayFileOf is readGatewayFile that, with foreign, also reads a
// file another user owns (to copy it, never to write it).
func readGatewayFileOf(path string, foreign bool) ([]byte, fs.FileInfo, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("openshell: %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("openshell: %s is not a regular file", path)
	}
	if !foreign && !gatewayFileOwned(info) {
		return nil, nil, fmt.Errorf("openshell: %s %w", path, errForeignGatewayFile)
	}
	data, err := safefile.ReadRegularFileBounded(path, maxGatewayFileBytes)
	if foreign && errors.Is(err, fs.ErrPermission) {
		// The Homebrew prefix's copy of the account that set the prefix
		// up, private to it (GAP-0191): its gateway is that account's.
		owner := ownerName(info)
		if owner == "" {
			owner = "another account"
		}
		return nil, nil, fmt.Errorf("openshell: %s belongs to %s: %w", path, owner, ErrForeignGatewayConfig)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("openshell: read %s: %w", path, err)
	}
	return data, info, nil
}

// ErrForeignGatewayConfig marks a gateway configuration of another account
// that this one may not read: on a Mac whose Homebrew prefix that account
// set up, the gateway (one runs on a machine) is that account's.
var ErrForeignGatewayConfig = errors.New("this account may not read another account's gateway configuration")

var envAssignment = lazyregexp.New(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$`)

// parseEnvFile reads systemd EnvironmentFile syntax: KEY=VALUE lines,
// '#' and ';' comments, optional single or double quotes. Later
// assignments win, as they do for systemd.
func parseEnvFile(data []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		m := envAssignment.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		out[m[1]] = unquoteEnvValue(strings.TrimSpace(m[2]))
	}
	return out
}

func unquoteEnvValue(v string) string {
	if len(v) >= 2 {
		switch {
		case v[0] == '\'' && v[len(v)-1] == '\'':
			return v[1 : len(v)-1]
		case v[0] == '"' && v[len(v)-1] == '"':
			var b strings.Builder
			inner := v[1 : len(v)-1]
			for i := 0; i < len(inner); i++ {
				if inner[i] == '\\' && i+1 < len(inner) {
					i++
				}
				b.WriteByte(inner[i])
			}
			return b.String()
		}
	}
	return v
}

var plainEnvValue = lazyregexp.New(`^[A-Za-z0-9_./:,@%+=-]*$`)

func quoteEnvValue(v string) string {
	if plainEnvValue.MatchString(v) {
		return v
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(v) + `"`
}

// editEnvFile sets and unsets keys, keeping comments, order and unrelated
// lines. Every assignment of a set key is rewritten; unset keys lose all
// their assignments; new keys are appended.
func editEnvFile(src []byte, set map[string]string, unset []string) ([]byte, []string, error) {
	for k, v := range set {
		if !envKeyPattern.MatchString(k) {
			return nil, nil, fmt.Errorf("invalid variable name %q", k)
		}
		if strings.ContainsAny(v, "\x00\n\r") {
			return nil, nil, fmt.Errorf("variable %s contains a control character", k)
		}
	}
	drop := map[string]bool{}
	for _, k := range unset {
		if !envKeyPattern.MatchString(k) {
			return nil, nil, fmt.Errorf("invalid variable name %q", k)
		}
		if _, ok := set[k]; ok {
			return nil, nil, fmt.Errorf("variable %s is both set and unset", k)
		}
		drop[k] = true
	}
	current := parseEnvFile(src)
	var summary []string
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if old, ok := current[k]; !ok || old != set[k] {
			summary = append(summary, fmt.Sprintf("%s=%s", k, quoteEnvValue(set[k])))
		}
	}
	for _, k := range unset {
		if _, ok := current[k]; ok {
			summary = append(summary, "unset "+k)
		}
	}

	var lines []string
	if len(src) > 0 {
		lines = strings.Split(strings.TrimSuffix(string(src), "\n"), "\n")
	}
	seen := map[string]bool{}
	out := lines[:0]
	for _, line := range lines {
		m := envAssignment.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m != nil {
			if drop[m[1]] {
				continue
			}
			if v, ok := set[m[1]]; ok {
				line = m[1] + "=" + quoteEnvValue(v)
				seen[m[1]] = true
			}
		}
		out = append(out, line)
	}
	for _, k := range keys {
		if !seen[k] {
			out = append(out, k+"="+quoteEnvValue(set[k]))
		}
	}
	if len(out) == 0 {
		return []byte{}, summary, nil
	}
	return []byte(strings.Join(out, "\n") + "\n"), summary, nil
}

// lineDiff is a minimal LCS line diff ("- removed" before "+ added"),
// with unchanged lines omitted.
func lineDiff(a, b string) []string {
	x, y := splitLines(a), splitLines(b)
	n, m := len(x), len(y)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && x[i] == y[j]:
			i++
			j++
		case i < n && (j == m || lcs[i+1][j] >= lcs[i][j+1]):
			out = append(out, "- "+x[i])
			i++
		default:
			out = append(out, "+ "+y[j])
			j++
		}
	}
	return out
}

func splitLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, "\r")
	}
	return lines
}
