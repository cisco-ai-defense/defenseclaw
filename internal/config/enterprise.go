// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	gatewayconnector "github.com/defenseclaw/defenseclaw/internal/gateway/connector/connectormeta"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/netguard"
	kernel "github.com/defenseclaw/defenseclaw/policies/kernel"
)

// EnterpriseConfig selects and tunes the managed_enterprise profile. It is
// administrator-owned like the rest of a managed config; an enterprise
// block in a non-managed config is rejected.
type EnterpriseConfig struct {
	Profile       string                        `mapstructure:"profile"        yaml:"profile,omitempty"`
	Inspection    EnterpriseInspectionConfig    `mapstructure:"inspection"     yaml:"inspection,omitempty"`
	Enrollment    EnterpriseEnrollmentConfig    `mapstructure:"enrollment"     yaml:"enrollment,omitempty"`
	MachinePolicy EnterpriseMachinePolicyConfig `mapstructure:"machine_policy" yaml:"machine_policy,omitempty"`
	Trust         EnterpriseTrustConfig         `mapstructure:"trust"          yaml:"trust,omitempty"`
	Coexistence   EnterpriseCoexistenceConfig   `mapstructure:"coexistence"    yaml:"coexistence,omitempty"`
	Network       EnterpriseNetworkConfig       `mapstructure:"network"        yaml:"network,omitempty"`
	// Tetragon is the old name of Kernel, accepted through 1.1.x and
	// removed in 1.2.0: a config that writes only enterprise.tetragon runs
	// as that enterprise.kernel block (KernelBlock). Writing both is
	// refused.
	Tetragon EnterpriseTetragonConfig `mapstructure:"tetragon" yaml:"tetragon,omitempty"`
	// Kernel is how the managed Linux sensor helper uses a kernel backend
	// (Tetragon, or Shirudo as Preview) for DefenseClaw's kernel controls.
	Kernel EnterpriseKernelConfig `mapstructure:"kernel" yaml:"kernel,omitempty"`
	// Sandbox is enterprise.sandbox: how the lifecycle provides and pins
	// each sandbox backend for managed sandboxes. Every key is lifecycle
	// (restart-required).
	Sandbox EnterpriseSandboxConfig `mapstructure:"sandbox" yaml:"sandbox,omitempty"`
	// Identity names trusted connectors (trusted_connectors.go). Lifecycle
	// (restart-required); honoured only from a signed bundle.
	Identity EnterpriseIdentityConfig `mapstructure:"identity" yaml:"identity,omitempty"`
	// AccountJoin turns the account join key on (account_join.go).
	// Standalone only; off when absent.
	AccountJoin EnterpriseAccountJoinConfig `mapstructure:"account_join" yaml:"account_join,omitempty"`
	// CoworkVMSensor delivers a release-matched VM sensor from the standalone
	// host. It is off when absent and never applies to Secure Client.
	CoworkVMSensor EnterpriseCoworkVMSensorConfig `mapstructure:"cowork_vm_sensor" yaml:"cowork_vm_sensor,omitempty"`
	// OwnerSelection picks the machine-level settings from the profile of
	// the enrolled users that ranks highest (guardrail_profile_priority.go).
	// Standalone and signed bundles only; off when absent.
	OwnerSelection EnterpriseOwnerSelectionConfig `mapstructure:"owner_selection" yaml:"owner_selection,omitempty"`
}

// EnterpriseCoworkVMSensorConfig is the administrator's host delivery request.
// SourceDir is a protected directory staged by the enterprise release kit.
// The lifecycle selects the package matching the host architecture.
type EnterpriseCoworkVMSensorConfig struct {
	Mode            string `mapstructure:"mode" yaml:"mode,omitempty"`
	Tenant          string `mapstructure:"tenant" yaml:"tenant,omitempty"`
	Device          string `mapstructure:"device" yaml:"device,omitempty"`
	Collector       string `mapstructure:"collector" yaml:"collector,omitempty"`
	Vendor          string `mapstructure:"vendor" yaml:"vendor,omitempty"`
	SourceDir       string `mapstructure:"source_dir" yaml:"source_dir,omitempty"`
	PackageSHA256   string `mapstructure:"package_sha256" yaml:"package_sha256,omitempty"`
	SignatureSHA256 string `mapstructure:"signature_sha256" yaml:"signature_sha256,omitempty"`
}

// enterprise.sandbox.openshell values.
const (
	// EnterpriseOpenShellInstallPrerequisite: the administrator installs
	// OpenShell; DefenseClaw verifies it (the default).
	EnterpriseOpenShellInstallPrerequisite = "prerequisite"
	// EnterpriseOpenShellInstallSetup: the user's sandbox daemon installs
	// the pinned NVIDIA release into the user's home at first use.
	EnterpriseOpenShellInstallSetup = "setup"

	EnterpriseOpenShellDriverDocker = "docker"
	EnterpriseOpenShellDriverVM     = "vm"
	// EnterpriseOpenShellDriverAuto: the MicroVM driver where the per-user
	// KVM probe passes at sandbox start, else docker (Linux; vm on macOS).
	EnterpriseOpenShellDriverAuto = "auto"

	// enterprise.sandbox.openshell.driver_fallback (and the tighten-only
	// sandbox.admin / profile sandbox key of the same name): what a Linux
	// sandbox gets when the MicroVM driver is wanted and KVM is not
	// available for the user. docker (the default) falls back to the docker
	// driver with every profile floor unchanged; none refuses the sandbox.
	EnterpriseOpenShellFallbackDocker = "docker"
	EnterpriseOpenShellFallbackNone   = "none"

	// DefaultEnterpriseOpenShellGatewayPort is the OpenShell gateway's
	// default bind port.
	DefaultEnterpriseOpenShellGatewayPort = 17670
)

// EnterpriseSandboxConfig is enterprise.sandbox: one block per sandbox
// backend. config_version 9 held the OpenShell block as enterprise.openshell.
type EnterpriseSandboxConfig struct {
	OpenShell EnterpriseOpenShellConfig `mapstructure:"openshell" yaml:"openshell,omitempty"`
}

// EnterpriseOpenShellConfig is enterprise.sandbox.openshell. DefenseClaw
// never ships OpenShell: Install chooses who installs it.
type EnterpriseOpenShellConfig struct {
	// Install is prerequisite or setup ("" = prerequisite).
	Install string `mapstructure:"install" yaml:"install,omitempty"`
	// Driver is docker, vm or auto ("" = vm on macOS, docker on Linux). auto
	// is vm where the user's KVM probe passes at sandbox start, else docker;
	// on macOS every value but docker is the MicroVM driver.
	Driver string `mapstructure:"driver" yaml:"driver,omitempty"`
	// DriverFallback is docker or none ("" = docker): what a Linux sandbox
	// gets when driver is vm or auto and KVM is not available for the user.
	// none refuses the sandbox with the reason and the request-access
	// contact. A profile's sandbox.driver_fallback: none tightens it per
	// user; nothing loosens none.
	DriverFallback string `mapstructure:"driver_fallback" yaml:"driver_fallback,omitempty"`
	// Version is an exact version or a range inside ">=0.1.1 <0.2.0";
	// setup needs an exact pin. Managed ensure applies the OpenShell floor.
	Version string `mapstructure:"version" yaml:"version,omitempty"`
	// GatewayPort is the OpenShell gateway's bind port (0 =
	// DefaultEnterpriseOpenShellGatewayPort).
	GatewayPort int `mapstructure:"gateway_port" yaml:"gateway_port,omitempty"`
	// E2fsprogsDir is the administrator's e2fsprogs directory (macOS only;
	// absolute, with a root-owned chain).
	E2fsprogsDir string `mapstructure:"e2fsprogs_dir" yaml:"e2fsprogs_dir,omitempty"`
	// AllowDowngrade lets ensure apply a setup-mode version below a release
	// an account already ran. OpenShell has no down migration: such an
	// account's sandboxes start only after its gateway database is moved
	// aside, and ensure warns for each one (rel-1-0-10:GAP-1781).
	AllowDowngrade bool `mapstructure:"allow_downgrade" yaml:"allow_downgrade,omitempty"`
}

// EnterpriseInspectionConfig chooses the optional remote inspection of a
// standalone deployment. Secure Client deployments always use CMID.
type EnterpriseInspectionConfig struct {
	AIDefense EnterpriseAIDefenseConfig `mapstructure:"ai_defense" yaml:"ai_defense,omitempty"`
	LLM       EnterpriseLLMConfig       `mapstructure:"llm"        yaml:"llm,omitempty"`
	// CodeAST is inherit (the default: guardrail.cascade.lanes.code_ast
	// decides) or off, which switches the code syntax-tree lane off on the
	// device whatever the lane says. Read through EffectiveCodeASTMode.
	CodeAST string `mapstructure:"code_ast" yaml:"code_ast,omitempty"`
}

// enterprise.inspection.code_ast values.
const (
	EnterpriseInspectionCodeASTInherit = "inherit"
	EnterpriseInspectionCodeASTOff     = "off"
)

// EnterpriseLLMConfig names the protected credential that carries the API
// key of the llm: block on a standalone deployment. The LLM judge and the
// scanners' LLM analyzers read it, through ResolveLLM, instead of
// llm.api_key, api_key_env or the data-dir .env: the gateway service account
// has no user's environment, so this is how a managed gateway gets an LLM key
// (for example a Bedrock API key). The key itself never appears in config.
type EnterpriseLLMConfig struct {
	Credential string `mapstructure:"credential" yaml:"credential,omitempty"`
}

// EnterpriseAIDefenseConfig names the protected credential that carries the
// Cisco AI Defense API key. The key itself never appears in config.
type EnterpriseAIDefenseConfig struct {
	Enabled    bool   `mapstructure:"enabled"    yaml:"enabled,omitempty"`
	Credential string `mapstructure:"credential" yaml:"credential,omitempty"`
}

// Enrollment modes and policies.
const (
	EnterpriseEnrollmentAuto     = "auto"
	EnterpriseEnrollmentManifest = "manifest"

	EnterpriseUnenrolledInspect = "inspect"
	EnterpriseUnenrolledDeny    = "deny"

	EnterpriseRootInspect = "inspect"
	EnterpriseRootDeny    = "deny"
	EnterpriseRootExempt  = "exempt"

	// enterprise.enrollment.unverified_versions: what enrollment does with
	// an app or extension surface whose hook delivery has not been
	// live-verified. report (the default) enrolls it when its engine
	// version resolves a hook contract and reports it; refuse keeps it
	// unenrolled and refuses its hook calls where the route allows.
	EnterpriseUnverifiedReport = "report"
	EnterpriseUnverifiedRefuse = "refuse"
)

// EnterpriseEnrollmentConfig controls which local users the enumerator
// enrolls and how the gateway treats users it has not enrolled.
type EnterpriseEnrollmentConfig struct {
	Mode            string   `mapstructure:"mode"             yaml:"mode,omitempty"`
	IncludeUsers    []string `mapstructure:"include_users"    yaml:"include_users,omitempty"`
	ExcludeUsers    []string `mapstructure:"exclude_users"    yaml:"exclude_users,omitempty"`
	IncludeGroups   []string `mapstructure:"include_groups"   yaml:"include_groups,omitempty"`
	ExcludeGroups   []string `mapstructure:"exclude_groups"   yaml:"exclude_groups,omitempty"`
	ExemptUsers     []string `mapstructure:"exempt_users"     yaml:"exempt_users,omitempty"`
	UnenrolledUsers string   `mapstructure:"unenrolled_users" yaml:"unenrolled_users,omitempty"`
	Root            string   `mapstructure:"root"             yaml:"root,omitempty"`
	// UIDMin overrides the unix login.defs UID_MIN; 0 means "read it".
	UIDMin int `mapstructure:"uid_min" yaml:"uid_min,omitempty"`
	// UIDMax, when set, is the highest uid enrolled on Linux and macOS,
	// for local and directory accounts alike. 0 bounds only local
	// (/etc/passwd) accounts by login.defs UID_MAX: directory, SSSD
	// id-mapped, FreeIPA and systemd-homed uids routinely sit above it.
	UIDMax int `mapstructure:"uid_max" yaml:"uid_max,omitempty"`
	// HomeRoots lists extra home parents (e.g. /srv/home) the guardian may
	// write under. The lifecycle widens the guardian unit to exactly these.
	HomeRoots []string `mapstructure:"home_roots" yaml:"home_roots,omitempty"`
	// AgentPrefixes lists extra administrator-owned install prefixes (for
	// example an npm prefix such as /opt/tools) where agent CLIs live. The
	// enumerator and guardian discover agents only in known locations, so
	// agents installed elsewhere are not enrolled without this.
	AgentPrefixes []string `mapstructure:"agent_prefixes" yaml:"agent_prefixes,omitempty"`
	// UnverifiedVersions is report (default) or refuse; see
	// EnterpriseUnverifiedReport. UnverifiedVersionsByConnector overrides
	// it per connector.
	UnverifiedVersions            string            `mapstructure:"unverified_versions"              yaml:"unverified_versions,omitempty"`
	UnverifiedVersionsByConnector map[string]string `mapstructure:"unverified_versions_by_connector" yaml:"unverified_versions_by_connector,omitempty"`
}

// UnverifiedVersionsFor is the unverified-version policy for connector:
// its override, else unverified_versions, else report.
func (e EnterpriseEnrollmentConfig) UnverifiedVersionsFor(connector string) string {
	connector = strings.ToLower(strings.TrimSpace(connector))
	for name, value := range e.UnverifiedVersionsByConnector {
		if strings.ToLower(strings.TrimSpace(name)) == connector && strings.TrimSpace(value) != "" {
			return strings.ToLower(strings.TrimSpace(value))
		}
	}
	if value := strings.ToLower(strings.TrimSpace(e.UnverifiedVersions)); value != "" {
		return value
	}
	return EnterpriseUnverifiedReport
}

// Machine policy knobs.
const (
	MachinePolicyOwnershipMerge      = "merge"
	MachinePolicyOwnershipVerifyOnly = "verify_only"
	MachinePolicyOwnershipOff        = "off"

	ManagedHooksOnlyEnforce  = "enforce"
	ManagedHooksOnlyPreserve = "preserve"

	ForeignHooksRemove = "remove"
	ForeignHooksReport = "report"
	ForeignHooksAllow  = "allow"

	HigherPrecedenceFail = "fail"
	HigherPrecedenceWarn = "warn"

	// Claude Code version floor modes
	// (enterprise.machine_policy.connectors.claudecode.version_floor).
	ClaudeVersionFloorEnforce = "enforce"
	ClaudeVersionFloorReport  = "report"
	ClaudeVersionFloorOff     = "off"

	// GitHub Copilot in VS Code harness knobs
	// (enterprise.machine_policy.connectors.copilot).
	CopilotHarnessPreferenceSDK       = "sdk"
	CopilotHarnessPreferenceUnmanaged = "unmanaged"
	CopilotLocalHarnessGovern         = "govern"
	CopilotLocalHarnessRetire         = "retire"

	// Windows WSL knobs (enterprise.machine_policy.windows_wsl).
	WSLAgentSessionsBlock = "block"
	WSLAgentSessionsAllow = "allow"

	WSLPlatformLeave   = "leave"
	WSLPlatformDisable = "disable"

	WSLEditorSettingsRepair = "repair"
	WSLEditorSettingsReport = "report"
	WSLEditorSettingsAllow  = "allow"

	WSLClaudeDesktopKeyMerge  = "merge"
	WSLClaudeDesktopKeyCreate = "create"
)

// EnterpriseConnectorPolicy is one connector's machine policy settings. An
// empty field inherits from the default block, then from the built-in
// secure defaults.
type EnterpriseConnectorPolicy struct {
	Ownership               string   `mapstructure:"ownership"                 yaml:"ownership,omitempty"`
	ManagedHooksOnly        string   `mapstructure:"managed_hooks_only"        yaml:"managed_hooks_only,omitempty"`
	ForeignHooks            string   `mapstructure:"foreign_hooks"             yaml:"foreign_hooks,omitempty"`
	HigherPrecedenceSources string   `mapstructure:"higher_precedence_sources" yaml:"higher_precedence_sources,omitempty"`
	AllowedHooks            []string `mapstructure:"allowed_hooks"             yaml:"allowed_hooks,omitempty"`
	// VersionFloor is valid only in connectors.claudecode (validation
	// refuses it in default and in any other connector). It controls
	// DefenseClaw's requiredMinimumVersion drop-in
	// (managed-settings.d/00-defenseclaw-version-floor.json), which sets the
	// lowest verified hook contract as the minimum. Claude Code reads the
	// setting only from 2.1.163, so older builds ignore it. enforce
	// (default) writes it while no administrator source
	// sets requiredMinimumVersion; report only reports; off does neither.
	// It does not inherit from default.
	VersionFloor string `mapstructure:"version_floor" yaml:"version_floor,omitempty"`
	// HarnessPreference and LocalHarness are valid only in
	// connectors.copilot and do not inherit from default. They govern
	// GitHub Copilot in VS Code. HarnessPreference: sdk (default) sets the
	// VS Code policy ChatEditorPreferCopilotHarness so new editor chats
	// open on the Copilot SDK harness, which reads policy.d; unmanaged
	// leaves the harness choice to VS Code and removes a value DefenseClaw
	// set. LocalHarness: govern (default) governs the Local harness with
	// the DefenseClaw plugin and user hook file; retire also sets the
	// Copilot managed setting sandbox.enabled, which keeps agent sessions
	// on sandboxed harnesses.
	HarnessPreference string `mapstructure:"harness_preference" yaml:"harness_preference,omitempty"`
	LocalHarness      string `mapstructure:"local_harness"      yaml:"local_harness,omitempty"`
}

// versionFloorConnector is the only connector with a version_floor key.
const versionFloorConnector = "claudecode"

// copilotHarnessConnector is the only connector with harness_preference and
// local_harness keys.
const copilotHarnessConnector = "copilot"

// CopilotHarnessPreference returns the effective harness_preference of
// connectors.copilot (sdk unless set).
func (m EnterpriseMachinePolicyConfig) CopilotHarnessPreference() string {
	if value := strings.ToLower(strings.TrimSpace(m.Connectors[copilotHarnessConnector].HarnessPreference)); value != "" {
		return value
	}
	return CopilotHarnessPreferenceSDK
}

// CopilotLocalHarness returns the effective local_harness of
// connectors.copilot (govern unless set).
func (m EnterpriseMachinePolicyConfig) CopilotLocalHarness() string {
	if value := strings.ToLower(strings.TrimSpace(m.Connectors[copilotHarnessConnector].LocalHarness)); value != "" {
		return value
	}
	return CopilotLocalHarnessGovern
}

// EnterpriseMachinePolicyConfig holds the default connector policy and
// per-connector overrides.
type EnterpriseMachinePolicyConfig struct {
	Default    EnterpriseConnectorPolicy            `mapstructure:"default"     yaml:"default,omitempty"`
	Connectors map[string]EnterpriseConnectorPolicy `mapstructure:"connectors"  yaml:"connectors,omitempty"`
	WindowsWSL EnterpriseWindowsWSLPolicy           `mapstructure:"windows_wsl" yaml:"windows_wsl,omitempty"`
}

// EnterpriseWindowsWSLPolicy governs agent sessions that run inside a WSL 2
// distribution on a Windows standalone deployment, where Windows machine
// policy does not reach. Other operating systems ignore it.
type EnterpriseWindowsWSLPolicy struct {
	// AgentSessions: block (default) keeps Claude Desktop WSL sessions off
	// through HKLM\SOFTWARE\Policies\Claude\disableWslSessions; allow
	// accepts them running without DefenseClaw.
	AgentSessions string `mapstructure:"agent_sessions" yaml:"agent_sessions,omitempty"`
	// Platform: leave (default), or disable, which sets
	// HKLM\SOFTWARE\Policies\WSL\AllowWSL=0 and turns WSL off for every
	// account (it also stops other WSL tooling, such as Docker Desktop's
	// WSL backend).
	Platform string `mapstructure:"platform" yaml:"platform,omitempty"`
	// EditorSettings: repair (default) resets the Codex IDE extension's
	// chatgpt.runCodexInWindowsSubsystemForLinux to false in each enrolled
	// user's VS Code, VS Code Insiders and Cursor user settings; report
	// only reports it; allow ignores it.
	EditorSettings string `mapstructure:"editor_settings" yaml:"editor_settings,omitempty"`
	// ClaudeDesktopKey: merge (default) adds disableWslSessions only when
	// HKLM\SOFTWARE\Policies\Claude already holds machine policy; create
	// also writes it into an empty key. Any value there makes Claude Desktop
	// ignore every user's HKCU policy and local third-party configuration,
	// so creating it is the administrator's explicit choice.
	ClaudeDesktopKey string `mapstructure:"claude_desktop_key" yaml:"claude_desktop_key,omitempty"`
}

// WSL returns the effective Windows WSL policy with the defaults filled in.
func (m EnterpriseMachinePolicyConfig) WSL() EnterpriseWindowsWSLPolicy {
	pick := func(value, fallback string) string {
		if value = strings.ToLower(strings.TrimSpace(value)); value != "" {
			return value
		}
		return fallback
	}
	w := m.WindowsWSL
	return EnterpriseWindowsWSLPolicy{
		AgentSessions:    pick(w.AgentSessions, WSLAgentSessionsBlock),
		Platform:         pick(w.Platform, WSLPlatformLeave),
		EditorSettings:   pick(w.EditorSettings, WSLEditorSettingsRepair),
		ClaudeDesktopKey: pick(w.ClaudeDesktopKey, WSLClaudeDesktopKeyMerge),
	}
}

// ClaudeVersionFloor returns the effective Claude Code version floor mode
// (enterprise.machine_policy.connectors.claudecode.version_floor).
func (m EnterpriseMachinePolicyConfig) ClaudeVersionFloor() string {
	if value := strings.ToLower(strings.TrimSpace(m.Connectors[versionFloorConnector].VersionFloor)); value != "" {
		return value
	}
	return ClaudeVersionFloorEnforce
}

// Trust modes for Windows standalone payload verification.
const (
	EnterpriseTrustAuthenticode = "authenticode"
	EnterpriseTrustHashPinned   = "hash_pinned"
)

// EnterpriseTrustConfig chooses how the lifecycle trusts payload files.
type EnterpriseTrustConfig struct {
	Mode           string   `mapstructure:"mode"            yaml:"mode,omitempty"`
	AllowedSigners []string `mapstructure:"allowed_signers" yaml:"allowed_signers,omitempty"`
}

// Coexistence with per-user installs.
const (
	PerUserInstallMigrate = "migrate"
	PerUserInstallBlock   = "block"
	PerUserInstallIgnore  = "ignore"
)

// EnterpriseCoexistenceConfig controls how a managed deployment treats an
// existing per-user DefenseClaw install.
type EnterpriseCoexistenceConfig struct {
	PerUserInstall    string `mapstructure:"per_user_install"    yaml:"per_user_install,omitempty"`
	DisableSelfUpdate *bool  `mapstructure:"disable_self_update" yaml:"disable_self_update,omitempty"`
}

// EnterpriseNetworkConfig is the gateway's egress proxy.
type EnterpriseNetworkConfig struct {
	HTTPSProxy string `mapstructure:"https_proxy" yaml:"https_proxy,omitempty"`
	NoProxy    string `mapstructure:"no_proxy"    yaml:"no_proxy,omitempty"`
}

// Tetragon modes (enterprise.tetragon.mode).
const (
	// TetragonModeOff: the sensor helper never connects to Tetragon (after
	// retiring the policies its own state recorded) and uses cn_proc.
	TetragonModeOff = "off"
	// TetragonModeConsume (default): the helper reads Tetragon's process
	// events and loads no policy.
	TetragonModeConsume = "consume"
	// TetragonModeObserve: the helper also loads DefenseClaw's built-in
	// kernel controls in monitor mode.
	TetragonModeObserve = "observe"
	// TetragonModeEnforce: the controls deny for burned-in users once
	// enforce_ack equals the helper's kernel_policy digest.
	TetragonModeEnforce = "enforce"
)

// enterprise.tetragon.burn_in: 0 (skip the burn-in, with a status warning for
// as long as enforcement runs) or whole hours from MinTetragonBurnIn to
// MaxTetragonBurnIn.
const (
	DefaultTetragonBurnIn = 168 * time.Hour
	MinTetragonBurnIn     = 24 * time.Hour
	MaxTetragonBurnIn     = 2160 * time.Hour
)

// Status reasons of the Tetragon caps TetragonMode applies. The helper adds
// the caps that need its own state (a missing or stale enforce_ack, the
// Tetragon version, keep-sensors-on-exit).
const (
	TetragonReasonPlaneCOff     = "tetragon_plane_c_off"
	TetragonReasonNotApplicable = "tetragon_not_applicable"
)

// enterprise.tetragon.customer_events: what the sensor helper does with the
// kprobe and LSM events of the customer's own Tetragon policies. It never
// manages, changes or deletes those policies in either case.
const (
	// TetragonCustomerEventsAgent (default) forwards the events that fall
	// under an AI agent's process lineage, attributed to the agent, the user
	// and the hook decision; every other event is only counted.
	TetragonCustomerEventsAgent = "agent"
	// TetragonCustomerEventsOff forwards none; the per-policy counts and the
	// policy summary stay.
	TetragonCustomerEventsOff = "off"
)

// MaxTetragonEnforceAcks bounds the list form of enterprise.tetragon.
// enforce_ack: the old and the new build's digest during a ring upgrade, with
// room for a skipped release.
const MaxTetragonEnforceAcks = 4

var (
	tetragonBurnInPattern     = lazyregexp.New(`^[0-9]{1,4}h$`)
	tetragonEnforceAckPattern = lazyregexp.New(`^sha256:[0-9a-f]{12}$`)
)

// TetragonEnforceAcks is enterprise.tetragon.enforce_ack: the kernel_policy
// digests the administrator approved. YAML takes one digest as a string ("" for
// none) or a list of at most MaxTetragonEnforceAcks, so a ring upgrade can
// approve the old and the new build at once. A one-item list and the string
// mean the same and marshal the same, as the string.
type TetragonEnforceAcks []string

// UnmarshalYAML accepts a string or a list of strings.
func (a *TetragonEnforceAcks) UnmarshalYAML(node *yaml.Node) error {
	switch {
	case node.Kind == yaml.ScalarNode && node.ShortTag() == "!!null":
		*a = nil
	case node.Kind == yaml.ScalarNode:
		*a = TetragonEnforceAcks{node.Value}
	case node.Kind == yaml.SequenceNode:
		items := make([]string, 0, len(node.Content))
		for _, item := range node.Content {
			if item.Kind != yaml.ScalarNode {
				return fmt.Errorf("config: enterprise.tetragon.enforce_ack must be a digest or a list of digests")
			}
			items = append(items, item.Value)
		}
		*a = items
	default:
		return fmt.Errorf("config: enterprise.tetragon.enforce_ack must be a digest or a list of digests")
	}
	return nil
}

// MarshalYAML writes one digest as a string and several as a list.
func (a TetragonEnforceAcks) MarshalYAML() (any, error) {
	if len(a) == 1 {
		return a[0], nil
	}
	return []string(a), nil
}

// Canonical is the list trimmed, without empty items or repeats, in the order
// written; nil when it approves nothing.
func (a TetragonEnforceAcks) Canonical() TetragonEnforceAcks {
	var out TetragonEnforceAcks
	for _, item := range a {
		item = strings.TrimSpace(item)
		if item != "" && !slices.Contains(out, item) {
			out = append(out, item)
		}
	}
	return out
}

// Approves reports whether the list approves digest.
func (a TetragonEnforceAcks) Approves(digest string) bool {
	return digest != "" && slices.Contains(a.Canonical(), digest)
}

// String is the canonical list joined by commas: the drop-in's value.
func (a TetragonEnforceAcks) String() string { return strings.Join(a.Canonical(), ",") }

// EnterpriseTetragonConfig is enterprise.tetragon: how the managed Linux
// sensor helper uses the Tetragon the host already runs. It applies to the
// Linux standalone profile only: macOS and Windows accept and ignore it, and
// the enterprise-block rule refuses it in every unmanaged or Secure Client
// config. The lifecycle renders the effective values into the helper's
// systemd drop-in; the helper never reads config.yaml.
//
// Validation checks only the format. Every semantic condition (Plane C off,
// a missing or stale enforce_ack, a connector whose guardrail is not in
// action mode) caps the mode at run time with a status reason instead: a
// rejected push reverts the whole config on a managed host and blocks
// unrelated changes.
type EnterpriseTetragonConfig struct {
	// Mode is off, consume (the default), observe or enforce.
	Mode string `mapstructure:"mode" yaml:"mode,omitempty"`
	// BurnIn is the covered agent time each enrolled user needs before its
	// uid is enforced: "0" or whole hours from 24h to 2160h (default 168h).
	BurnIn string `mapstructure:"burn_in" yaml:"burn_in,omitempty"`
	// EnforceAck are the kernel_policy digests the administrator approved,
	// each "sha256:" and 12 lowercase hex digits as `enterprise linux
	// tetragon verify --ready-for enforce` prints them: one, or at most
	// MaxTetragonEnforceAcks during a ring upgrade. Only mode enforce reads
	// it; with any other mode it is kept but inert.
	EnforceAck TetragonEnforceAcks `mapstructure:"enforce_ack" yaml:"enforce_ack,omitempty"`
	// CustomerEvents is agent (the default: forward the kprobe and LSM
	// events of the customer's own Tetragon policies that fall under an AI
	// agent) or off (count them only).
	CustomerEvents string `mapstructure:"customer_events" yaml:"customer_events,omitempty"`
}

// Effective returns the block with the defaults filled in and every value in
// canonical form: mode lowercased (consume when unset, or for a value that is
// not a mode), burn_in as whole hours ("168h" when unset or malformed, "0"
// for no burn-in), enforce_ack trimmed without empty items or repeats (nil
// for none) and customer_events lowercased (agent when unset or malformed).
// Two blocks with the same Effective value configure the helper identically,
// so an absent block and one that spells out the defaults are the same intent.
func (t EnterpriseTetragonConfig) Effective() EnterpriseTetragonConfig {
	k := t.kernel().Effective()
	return EnterpriseTetragonConfig{Mode: k.Mode, BurnIn: k.BurnIn, EnforceAck: k.EnforceAck, CustomerEvents: k.CustomerEvents}
}

// kernel is the old block under its new name. It has no backend key, so it
// runs with the default, auto, which uses the host's Tetragon. So an upgraded
// host renders the same drop-in and runs the same way it did.
func (t EnterpriseTetragonConfig) kernel() EnterpriseKernelConfig {
	return EnterpriseKernelConfig{Mode: t.Mode, BurnIn: t.BurnIn, EnforceAck: t.EnforceAck, CustomerEvents: t.CustomerEvents}
}

// Kernel backends (enterprise.kernel.backend).
const (
	// KernelBackendAuto (default) uses the host's Tetragon in this release.
	KernelBackendAuto = "auto"
	// KernelBackendTetragon uses the host's Tetragon 1.7.x only.
	KernelBackendTetragon = "tetragon"
	// KernelBackendShirudo uses a Shirudo-enforcing host only (Preview).
	KernelBackendShirudo = "shirudo"
	// KernelBackendNative uses cn_proc and fanotify only: observation, never
	// a kernel deny.
	KernelBackendNative = "native"
)

// EnterpriseKernelConfig is enterprise.kernel: how the managed Linux sensor
// helper uses a kernel backend for DefenseClaw's kernel controls. It applies
// to the Linux standalone profile only, like enterprise.tetragon, its old
// name: every key but backend means what it meant there. The lifecycle
// renders the effective values into the helper's systemd drop-in; the helper
// never reads config.yaml.
//
// Validation checks only the format. Every semantic condition (Plane C off,
// a missing or stale enforce_ack, an absent backend) caps the mode at run
// time with a status reason instead.
type EnterpriseKernelConfig struct {
	// Mode is off, consume (the default), observe or enforce.
	Mode string `mapstructure:"mode" yaml:"mode,omitempty"`
	// Backend is auto (the default), tetragon, shirudo or native. A named
	// backend that the host does not have is never replaced by another one:
	// the mode is capped at consume with a reason.
	Backend string `mapstructure:"backend" yaml:"backend,omitempty"`
	// BurnIn, EnforceAck and CustomerEvents are as in
	// EnterpriseTetragonConfig. An enforce_ack approves the digest of the
	// built-in controls plus the opt-in Controls turned on.
	BurnIn         string              `mapstructure:"burn_in" yaml:"burn_in,omitempty"`
	EnforceAck     TetragonEnforceAcks `mapstructure:"enforce_ack" yaml:"enforce_ack,omitempty"`
	CustomerEvents string              `mapstructure:"customer_events" yaml:"customer_events,omitempty"`
	// Controls turns on opt-in kernel controls (Preview, off by default):
	// kernel.credential_file_read (or one of its kernel.credential_file_read.*
	// ids) and kernel.agent_hook_config_write. They deny for the processes an
	// agent starts, never the agent itself. Any of them changes the
	// kernel_policy digest, so enforce_ack must approve the new value and a
	// new burn-in starts. It can only add denials, never remove one.
	Controls []string `mapstructure:"controls" yaml:"controls,omitempty"`
}

// Effective returns the block with the defaults filled in and every value in
// canonical form, as EnterpriseTetragonConfig.Effective does, and backend
// lowercased (auto when unset or not a backend).
func (k EnterpriseKernelConfig) Effective() EnterpriseKernelConfig {
	mode := strings.ToLower(strings.TrimSpace(k.Mode))
	switch mode {
	case TetragonModeOff, TetragonModeConsume, TetragonModeObserve, TetragonModeEnforce:
	default:
		mode = TetragonModeConsume
	}
	backend := strings.ToLower(strings.TrimSpace(k.Backend))
	switch backend {
	case KernelBackendTetragon, KernelBackendShirudo, KernelBackendNative:
	default:
		backend = KernelBackendAuto
	}
	events := strings.ToLower(strings.TrimSpace(k.CustomerEvents))
	if events != TetragonCustomerEventsOff {
		events = TetragonCustomerEventsAgent
	}
	// A list that does not expand selects none: the narrower side.
	controls, err := kernel.Expand(k.Controls)
	if err != nil || len(controls) == 0 {
		controls = nil
	}
	return EnterpriseKernelConfig{
		Mode:           mode,
		Backend:        backend,
		BurnIn:         formatTetragonBurnIn(k.BurnInDuration()),
		EnforceAck:     k.EnforceAck.Canonical(),
		CustomerEvents: events,
		Controls:       controls,
	}
}

// BurnInDuration is the effective burn_in: DefaultTetragonBurnIn when unset
// or malformed, 0 when the burn-in is skipped.
func (k EnterpriseKernelConfig) BurnInDuration() time.Duration {
	burnIn, err := parseTetragonBurnIn(k.BurnIn)
	if err != nil {
		return DefaultTetragonBurnIn
	}
	return burnIn
}

// BurnInDuration is the effective burn_in of the old block.
func (t EnterpriseTetragonConfig) BurnInDuration() time.Duration { return t.kernel().BurnInDuration() }

// IsDefault reports whether the block configures the helper exactly as an
// absent block does.
func (k EnterpriseKernelConfig) IsDefault() bool {
	effective, defaults := k.Effective(), EnterpriseKernelConfig{}.Effective()
	return effective.Mode == defaults.Mode && effective.Backend == defaults.Backend && effective.BurnIn == defaults.BurnIn &&
		len(effective.EnforceAck) == 0 && effective.CustomerEvents == defaults.CustomerEvents && len(effective.Controls) == 0
}

// Written reports whether the block sets any key.
func (k EnterpriseKernelConfig) Written() bool { return !kernelEmpty(k) }

// KernelBlock is the kernel block the sensor helper runs: enterprise.kernel,
// or, when only the old enterprise.tetragon block is written, that block
// under the new name. validateEnterpriseKernel refuses a config that writes
// both, so this never merges two blocks.
func (e EnterpriseConfig) KernelBlock() EnterpriseKernelConfig {
	if kernelEmpty(e.Kernel) && !tetragonEmpty(e.Tetragon) {
		return e.Tetragon.kernel()
	}
	return e.Kernel
}

// KernelBlockKey is the config path the kernel block is read from:
// enterprise.tetragon when only the old name is written, else
// enterprise.kernel. Status and verify name it in their fixes.
func (e EnterpriseConfig) KernelBlockKey() string {
	if kernelEmpty(e.Kernel) && !tetragonEmpty(e.Tetragon) {
		return "enterprise.tetragon"
	}
	return "enterprise.kernel"
}

// IsDefault reports whether the old block configures the helper exactly as
// an absent block does.
func (t EnterpriseTetragonConfig) IsDefault() bool {
	effective, defaults := t.Effective(), EnterpriseTetragonConfig{}.Effective()
	return effective.Mode == defaults.Mode && effective.BurnIn == defaults.BurnIn &&
		len(effective.EnforceAck) == 0 && effective.CustomerEvents == defaults.CustomerEvents
}

func parseTetragonBurnIn(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	switch {
	case value == "":
		return DefaultTetragonBurnIn, nil
	case value == "0":
		return 0, nil
	case !tetragonBurnInPattern.MatchString(value):
		return 0, fmt.Errorf("not 0 or whole hours")
	}
	hours, err := strconv.Atoi(strings.TrimSuffix(value, "h"))
	if err != nil {
		return 0, err
	}
	burnIn := time.Duration(hours) * time.Hour
	if burnIn != 0 && (burnIn < MinTetragonBurnIn || burnIn > MaxTetragonBurnIn) {
		return 0, fmt.Errorf("outside %s to %s", formatTetragonBurnIn(MinTetragonBurnIn), formatTetragonBurnIn(MaxTetragonBurnIn))
	}
	return burnIn, nil
}

func formatTetragonBurnIn(burnIn time.Duration) string {
	if burnIn <= 0 {
		return "0"
	}
	return strconv.FormatInt(int64(burnIn/time.Hour), 10) + "h"
}

func tetragonEmpty(t EnterpriseTetragonConfig) bool {
	return strings.TrimSpace(t.Mode) == "" && strings.TrimSpace(t.BurnIn) == "" &&
		len(t.EnforceAck.Canonical()) == 0 && strings.TrimSpace(t.CustomerEvents) == ""
}

func kernelEmpty(k EnterpriseKernelConfig) bool {
	return strings.TrimSpace(k.Mode) == "" && strings.TrimSpace(k.Backend) == "" && strings.TrimSpace(k.BurnIn) == "" &&
		len(k.EnforceAck.Canonical()) == 0 && strings.TrimSpace(k.CustomerEvents) == "" && len(k.Controls) == 0
}

// TetragonMode is the Tetragon mode the managed sensor helper runs with on
// goos: enterprise.tetragon.mode (consume by default), capped at off where the
// helper does not use Tetragon. reason is the status code of a cap that
// overrides what the administrator wrote, "" otherwise:
//
//   - not Linux: tetragon_not_applicable whenever the block is set (macOS and
//     Windows accept and ignore it);
//   - not a managed standalone deployment: off with no reason (no helper reads
//     Tetragon there, and the enterprise-block rule refuses the block);
//   - Plane C not selected (the runtime planes disabled, or EffectivePlanes
//     without c): tetragon_plane_c_off for a written mode other than off,
//     because kernel controls whose events nobody records are pointless.
func (c *Config) TetragonMode(goos string) (mode, reason string) {
	if c == nil {
		return TetragonModeOff, ""
	}
	block := c.Enterprise.KernelBlock()
	written := !kernelEmpty(block)
	configured := block.Effective().Mode
	if goos != "linux" {
		if written {
			return TetragonModeOff, TetragonReasonNotApplicable
		}
		return TetragonModeOff, ""
	}
	if !c.StandaloneEnterprise() {
		return TetragonModeOff, ""
	}
	if !c.PlaneCSelected() {
		if written && configured != TetragonModeOff {
			return TetragonModeOff, TetragonReasonPlaneCOff
		}
		return TetragonModeOff, ""
	}
	return configured, ""
}

// PlaneCSelected reports whether AI Discovery Plane C runs: the runtime
// planes are enabled and EffectivePlanes contains c. Without it the managed
// sensor helper runs with Tetragon off.
func (c *Config) PlaneCSelected() bool {
	return c != nil && c.AIDiscovery.Runtime.Enabled && planeCSelected(c.AIDiscovery.Runtime)
}

func planeCSelected(runtime AIRuntimeConfig) bool {
	for _, plane := range runtime.EffectivePlanes() {
		if plane == "c" {
			return true
		}
	}
	return false
}

// validateEnterpriseKernel checks enterprise.kernel and its old name
// enterprise.tetragon on every OS (one config may serve Linux, macOS and
// Windows hosts). Writing both is refused: the old name is an alias, never a
// second source to merge.
func validateEnterpriseKernel(e EnterpriseConfig) error {
	if !kernelEmpty(e.Kernel) && !tetragonEmpty(e.Tetragon) {
		return errKernelBothSet
	}
	if !tetragonEmpty(e.Tetragon) {
		return validateEnterpriseKernelBlock("enterprise.tetragon", e.Tetragon.kernel(), false)
	}
	return validateEnterpriseKernelBlock("enterprise.kernel", e.Kernel, true)
}

// validateEnterpriseKernelBlock checks one block's format under its key.
// The old block has no backend key.
func validateEnterpriseKernelBlock(key string, t EnterpriseKernelConfig, hasBackend bool) error {
	if hasBackend {
		if err := oneOf(key+".backend", t.Backend,
			KernelBackendAuto, KernelBackendTetragon, KernelBackendShirudo, KernelBackendNative); err != nil {
			return err
		}
		if _, err := kernel.Expand(t.Controls); err != nil {
			return fmt.Errorf("config: %s.controls: %w", key, err)
		}
	}
	if err := oneOf(key+".mode", t.Mode,
		TetragonModeOff, TetragonModeConsume, TetragonModeObserve, TetragonModeEnforce); err != nil {
		return err
	}
	if strings.TrimSpace(t.BurnIn) != "" {
		if _, err := parseTetragonBurnIn(t.BurnIn); err != nil {
			return fmt.Errorf("config: %s.burn_in %q must be 0 or whole hours from 24h to 2160h", key, t.BurnIn)
		}
	}
	acks := t.EnforceAck.Canonical()
	if len(acks) > MaxTetragonEnforceAcks {
		return fmt.Errorf("config: %s.enforce_ack lists %d digests; list at most %d (the builds a ring upgrade runs at once)", key, len(acks), MaxTetragonEnforceAcks)
	}
	for _, ack := range acks {
		if !tetragonEnforceAckPattern.MatchString(ack) {
			return fmt.Errorf("config: %s.enforce_ack %q must be sha256: and 12 lowercase hex digits, the kernel_policy digest that `sudo %s enterprise linux kernel verify --ready-for enforce` prints", key, ack, managed.StandaloneGatewayPath("linux"))
		}
	}
	if err := oneOf(key+".customer_events", t.CustomerEvents,
		TetragonCustomerEventsAgent, TetragonCustomerEventsOff); err != nil {
		return err
	}
	return nil
}

// ResolvedConnectorPolicy is a connector's effective machine policy.
type ResolvedConnectorPolicy struct {
	Connector               string
	Ownership               string
	ManagedHooksOnly        string
	ForeignHooks            string
	HigherPrecedenceSources string
	AllowedHooks            []string
}

// builtinConnectorPolicy is the secure default: DefenseClaw merges its own
// entries, locks the agent to managed hooks where the vendor supports it,
// removes foreign user-level hooks that could rewrite input, and refuses
// to claim coverage under a higher-precedence policy source it cannot see.
var builtinConnectorPolicy = EnterpriseConnectorPolicy{
	Ownership:               MachinePolicyOwnershipMerge,
	ManagedHooksOnly:        ManagedHooksOnlyEnforce,
	ForeignHooks:            ForeignHooksRemove,
	HigherPrecedenceSources: HigherPrecedenceFail,
}

// PolicyFor returns connector's effective policy: connector override, then
// the default block, then the built-in secure defaults.
func (m EnterpriseMachinePolicyConfig) PolicyFor(connector string) ResolvedConnectorPolicy {
	connector = strings.ToLower(strings.TrimSpace(connector))
	pick := func(values ...string) string {
		for _, value := range values {
			if value = strings.ToLower(strings.TrimSpace(value)); value != "" {
				return value
			}
		}
		return ""
	}
	override := m.Connectors[connector]
	resolved := ResolvedConnectorPolicy{
		Connector:               connector,
		Ownership:               pick(override.Ownership, m.Default.Ownership, builtinConnectorPolicy.Ownership),
		ManagedHooksOnly:        pick(override.ManagedHooksOnly, m.Default.ManagedHooksOnly, builtinConnectorPolicy.ManagedHooksOnly),
		ForeignHooks:            pick(override.ForeignHooks, m.Default.ForeignHooks, builtinConnectorPolicy.ForeignHooks),
		HigherPrecedenceSources: pick(override.HigherPrecedenceSources, m.Default.HigherPrecedenceSources, builtinConnectorPolicy.HigherPrecedenceSources),
	}
	allowed := append([]string{}, m.Default.AllowedHooks...)
	allowed = append(allowed, override.AllowedHooks...)
	resolved.AllowedHooks = normalizeHookDigests(allowed)
	return resolved
}

func normalizeHookDigests(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		value = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(value), "sha256:"))
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

// EnterpriseProfile is the effective profile of a managed deployment, or ""
// when the deployment is not managed. The loader resolves the per-OS
// default and stores it; a managed Config built without the loader keeps
// the historical Secure Client posture, so no code path silently gains or
// loses local detectors because it skipped resolution.
func (c *Config) EnterpriseProfile() string {
	if c == nil || !managed.IsManagedEnterprise(c.DeploymentMode) {
		return ""
	}
	if profile := managed.NormalizeEnterpriseProfile(c.Enterprise.Profile); profile != "" {
		return profile
	}
	return managed.ProfileSecureClient
}

// ManagedAIDOnly reports the Secure Client decision posture: Cisco AI
// Defense (CMID) is the only decision-maker and local detectors are off.
func (c *Config) ManagedAIDOnly() bool {
	return managed.IsSecureClientProfile(c.EnterpriseProfile())
}

// SecureClientIntegration reports whether the Secure Client integration
// surfaces (GUI IPC, env_config overlay, CMID telemetry sink) are active.
func (c *Config) SecureClientIntegration() bool {
	return managed.IsSecureClientProfile(c.EnterpriseProfile())
}

// resolvesToSecureClientOn reports whether a config the loader has just
// decoded resolves to the Secure Client profile on host, from the inputs
// resolveEnterpriseConfig reads later in the same load: the deployment mode
// and its pin, the profile pin, enterprise.profile and the OS default. A
// config whose profile does not resolve fails there.
func resolvesToSecureClientOn(host v8ProfileHost, cfg *Config, pinnedDeploymentMode string) bool {
	mode := normalizeDeploymentMode(cfg.DeploymentMode)
	if pinnedDeploymentMode != "" {
		mode = pinnedDeploymentMode
	}
	profile, err := managed.ResolveEnterpriseProfile(host.goos, mode, host.getenv(managed.EnterpriseProfileEnv), cfg.Enterprise.Profile)
	return err == nil && managed.IsSecureClientProfile(profile)
}

// StandaloneEnterprise reports a managed deployment on the standalone
// profile, where the local policy engine decides.
func (c *Config) StandaloneEnterprise() bool {
	return managed.IsStandaloneProfile(c.EnterpriseProfile())
}

// SelfUpdateDisabled reports whether a managed deployment turns off the
// per-user installers and update notices (default true).
func (e EnterpriseCoexistenceConfig) SelfUpdateDisabled() bool {
	return e.DisableSelfUpdate == nil || *e.DisableSelfUpdate
}

var (
	enterpriseConnectorNamePattern = lazyregexp.New(`^[a-z][a-z0-9_-]{0,63}$`)
	enterpriseSHA256Pattern        = lazyregexp.New(`^[0-9a-f]{64}$`)
)

const secureClientFleetUnsupported = "fleet.enabled is unsupported for the Secure Client enterprise profile: its managed installers do not ship the Fleet policy compiler and Python runtime; disable Fleet or deploy the standalone profile on a separate host"

// StandaloneFleetSourceEnabled answers the signed Windows standalone
// installer's question "does this config opt into Fleet?". requireTrusted
// (the admin-protected path check) runs only for a Fleet opt-in: a Fleet-off
// answer installs nothing, and a config that never mentions Fleet must not
// gain a new refusal on its 1.0.1 to 1.0.2 upgrade.
func StandaloneFleetSourceEnabled(source string, raw []byte, requireTrusted func() error) (bool, error) {
	enabled, err := FleetEnabledFromSource(source, raw)
	if err != nil || !enabled {
		return false, err
	}
	if err := requireTrusted(); err != nil {
		return false, err
	}
	return true, nil
}

// FleetEnabledFromSource inspects only the Fleet opt-in bit with the bounded,
// duplicate-key rejecting parser used for gateway config. Managed installers
// use it before deciding whether to materialize the optional compiler.
func FleetEnabledFromSource(source string, raw []byte) (bool, error) {
	document, err := ParseV8YAML(source, raw)
	if err != nil {
		return false, err
	}
	rawFleet, exists := document.Plain["fleet"]
	if !exists {
		return false, nil
	}
	fleet, ok := rawFleet.(map[string]any)
	if !ok {
		return false, fmt.Errorf("config: fleet must be a mapping")
	}
	rawEnabled, exists := fleet["enabled"]
	if !exists {
		return false, nil
	}
	enabled, ok := rawEnabled.(bool)
	if !ok {
		return false, fmt.Errorf("config: fleet.enabled must be a boolean")
	}
	return enabled, nil
}

// ValidEnterpriseCredentialName reports whether name is a safe protected
// credential name (it becomes a file name under the secrets directory).
func ValidEnterpriseCredentialName(name string) bool {
	return managed.ValidCredentialName(name)
}

// gatewayCredentialRefusal refuses a credential the gateway is to read
// (field names the setting) when the gateway is not given it: the account
// join tenant secrets (managed.GatewayReadsCredential, rel-1-0-6:GAP-0301).
// "" for any other name.
func gatewayCredentialRefusal(field, name string) string {
	if name = strings.TrimSpace(name); name == "" || managed.GatewayReadsCredential(name) {
		return ""
	}
	return fmt.Sprintf("%s %q names an account join tenant secret, which the gateway is not given; store the key under another credential name", field, name)
}

// resolveEnterpriseConfig resolves the profile against the service pin and
// validates the enterprise block. goos is injected for tests.
func resolveEnterpriseConfig(cfg *Config, goos, pinnedProfile string) error {
	declared := managed.NormalizeEnterpriseProfile(cfg.Enterprise.Profile)
	profile, err := managed.ResolveEnterpriseProfile(goos, cfg.DeploymentMode, pinnedProfile, cfg.Enterprise.Profile)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if !managed.IsManagedEnterprise(cfg.DeploymentMode) {
		if !enterpriseBlockEmpty(cfg.Enterprise) {
			// Typed, so validation names the block and the way out instead of
			// "could not be compiled safely" at $ (GAP-0044): an administrator
			// may paste a managed snippet into a per-user config.
			return &V8SemanticError{
				Path:     "$.enterprise",
				Summary:  "the enterprise block requires deployment_mode " + managed.DeploymentModeManagedEnterprise,
				Expected: "no enterprise block in a per-user configuration",
				Action:   "remove the enterprise block (enterprise settings apply to a managed enterprise deployment only)",
			}
		}
		return nil
	}
	if err := requireDeclaredStandaloneProfile(goos, pinnedProfile, declared); err != nil {
		return err
	}
	cfg.declaredEnterpriseProfile = declared
	cfg.Enterprise.Profile = profile
	if cfg.SecureClientIntegration() && cfg.Fleet.Enabled {
		return fmt.Errorf("config: %s", secureClientFleetUnsupported)
	}
	if cfg.SecureClientIntegration() {
		// Secure Client keeps exact-range hook contract gating: an agent
		// version newer than every tested range stays unknown there.
		gatewayconnector.SetStrictHookContractResolution(true)
	}
	if cfg.StandaloneEnterprise() {
		standalonePolicyDirDefault(cfg, cfg.DataDir, goos)
		standaloneRulePackDefault(cfg, cfg.DataDir, goos)
		if !cfg.openShellPackDirDeclared {
			// The loader's default was set before the file's data_dir was
			// read (a staged candidate's own folder); re-base it on that
			// data_dir, as the installed config gets it, so validate and
			// ensure find the same packs folder (GAP-0049).
			cfg.Sandbox.PackDir = joinPathForPlatform(goos, cfg.DataDir, "policies", DefaultOpenShellPackDirName)
			standaloneOpenShellPackDirDefault(cfg, cfg.DataDir, goos)
		}
	}
	if err := validateEnterpriseConfig(cfg); err != nil {
		return enterpriseSettingError(err)
	}
	// The schema takes only the lowercase values; every reader compares them
	// exactly, so a loader without the schema keeps them lowercase too.
	o := &cfg.Enterprise.Sandbox.OpenShell
	o.Install, o.Driver = strings.ToLower(strings.TrimSpace(o.Install)), strings.ToLower(strings.TrimSpace(o.Driver))
	o.DriverFallback = strings.ToLower(strings.TrimSpace(o.DriverFallback))
	return enterpriseSettingError(validateEnterpriseOpenShell(cfg, goos))
}

var (
	enterpriseOpenShellExactVersion = lazyregexp.New(`^([0-9]+)\.([0-9]+)\.([0-9]+)$`)
	enterpriseOpenShellVersionRange = lazyregexp.New(`^>=([0-9]+\.[0-9]+\.[0-9]+)(?: <([0-9]+\.[0-9]+\.[0-9]+))?$`)
)

// validateEnterpriseOpenShell checks enterprise.sandbox.openshell (standalone only;
// Secure Client refuses the key with the rest of the block). Whether the
// host meets the mode, driver and version is judged by ensure and the
// sandbox daemon, not here: driver vm with install prerequisite on Linux is
// accepted.
func validateEnterpriseOpenShell(cfg *Config, goos string) error {
	o := cfg.Enterprise.Sandbox.OpenShell
	if err := oneOf(EnterpriseSandboxOpenShellKey+".install", o.Install, EnterpriseOpenShellInstallPrerequisite, EnterpriseOpenShellInstallSetup); err != nil {
		return err
	}
	if err := oneOf(EnterpriseSandboxOpenShellKey+".driver", o.Driver, EnterpriseOpenShellDriverDocker, EnterpriseOpenShellDriverVM, EnterpriseOpenShellDriverAuto); err != nil {
		return err
	}
	if err := oneOf(EnterpriseSandboxOpenShellKey+".driver_fallback", o.DriverFallback, EnterpriseOpenShellFallbackDocker, EnterpriseOpenShellFallbackNone); err != nil {
		return err
	}
	if v := strings.TrimSpace(o.Version); v != "" {
		exact := enterpriseOpenShellExactVersion.MatchString(v)
		bounds := enterpriseOpenShellVersionRange.FindStringSubmatch(v)
		switch {
		case !exact && bounds == nil:
			return fmt.Errorf("config: enterprise.sandbox.openshell.version %q must be an exact version or a range with a lower bound and optional upper bound", o.Version)
		case bounds != nil && bounds[2] != "" && compareDottedVersions(bounds[1], bounds[2]) >= 0:
			return fmt.Errorf("config: enterprise.sandbox.openshell.version %q is an empty range", o.Version)
		case bounds != nil && o.Install == EnterpriseOpenShellInstallSetup:
			return fmt.Errorf("config: enterprise.sandbox.openshell.version %q is a range; install: setup needs an exact version", o.Version)
		}
	}
	if dir := o.E2fsprogsDir; dir != "" {
		if goos != "darwin" {
			return fmt.Errorf("config: enterprise.sandbox.openshell.e2fsprogs_dir applies to macOS only")
		}
		// A macOS path, judged as one on whatever host validates the config.
		if !path.IsAbs(dir) || path.Clean(dir) != dir {
			return fmt.Errorf("config: enterprise.sandbox.openshell.e2fsprogs_dir %q must be a clean absolute path", dir)
		}
	}
	port, note := o.GatewayPort, ""
	if port == 0 && cfg.StandaloneEnterprise() {
		// The gateway binds the default port on every standalone host.
		port, note = DefaultEnterpriseOpenShellGatewayPort, " (the default; set enterprise.sandbox.openshell.gateway_port)"
	}
	if port != 0 {
		if port < 1024 || port > 65535 {
			return fmt.Errorf("config: enterprise.sandbox.openshell.gateway_port %d must be between 1024 and 65535", port)
		}
		for _, other := range []struct {
			name string
			port int
		}{
			{"gateway.api_port", effectiveAPIPort(cfg.Gateway.APIPort)}, {"guardrail.port", cfg.Guardrail.Port},
			{SandboxKey + ".ingress_port", cfg.OpenShellIngressPort()}, {SandboxOpenShellKey + ".egress_port", cfg.OpenShellEgressPort()},
		} {
			if other.port == port {
				return fmt.Errorf("config: enterprise.sandbox.openshell.gateway_port %d collides with %s%s", port, other.name, note)
			}
		}
	}
	return nil
}

// SandboxDriver is the compute driver managed sandboxes want on goos:
// enterprise.sandbox.openshell.driver, else vm on macOS and docker on Linux. macOS
// resolves auto to vm; an explicit docker setting remains docker. On Linux auto stays
// auto (the per-user KVM probe at sandbox start decides).
func (o EnterpriseOpenShellConfig) SandboxDriver(goos string) string {
	driver := strings.ToLower(strings.TrimSpace(o.Driver))
	switch {
	case driver == "" && goos == "darwin", driver == EnterpriseOpenShellDriverAuto && goos == "darwin":
		return EnterpriseOpenShellDriverVM
	case driver == "":
		return EnterpriseOpenShellDriverDocker
	}
	return driver
}

// SandboxDriverFallback is the fallback a user with floor F gets on goos
// when the MicroVM driver is wanted and KVM is not available for them:
// docker or none, the stricter of enterprise.sandbox.openshell.driver_fallback
// (default docker) and F's driver_fallback (a profile may only tighten it to
// none). It is "" where no fallback applies: macOS and the
// docker driver.
func (o EnterpriseOpenShellConfig) SandboxDriverFallback(goos string, floor SandboxAdminConfig) string {
	if goos == "darwin" || o.SandboxDriver(goos) == EnterpriseOpenShellDriverDocker {
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(o.DriverFallback), EnterpriseOpenShellFallbackNone) ||
		strings.EqualFold(strings.TrimSpace(floor.DriverFallback), EnterpriseOpenShellFallbackNone) {
		return EnterpriseOpenShellFallbackNone
	}
	return EnterpriseOpenShellFallbackDocker
}

// compareDottedVersions compares two "x.y.z" versions numerically.
func compareDottedVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range pa {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// requireDeclaredStandaloneProfile refuses a standalone-pinned load of a
// config that leaves enterprise.profile unset on an OS whose default is
// secure_client. The services would run standalone, but every process that
// reads the same file without the pin (hooks, admin shells, status) would
// resolve secure_client and reject the standalone settings, so the tools
// and the services on the host would disagree about the profile.
func requireDeclaredStandaloneProfile(goos, pinnedProfile, declared string) error {
	if !managed.IsStandaloneProfile(pinnedProfile) || declared != "" ||
		managed.DefaultEnterpriseProfile(goos) == managed.ProfileStandalone {
		return nil
	}
	return fmt.Errorf(
		"config: enterprise.profile must be set to %s: on %s a process that reads this config without the %s service pin treats an unset profile as %s",
		managed.ProfileStandalone, goos, managed.EnterpriseProfileEnv, managed.DefaultEnterpriseProfile(goos),
	)
}

// DeclaredEnterpriseProfile returns enterprise.profile as the config source
// declared it (normalized), before the service pin or the per-OS default
// filled it in. It is "" when the source leaves it unset or when the Config
// was not built by the loader.
func (c *Config) DeclaredEnterpriseProfile() string {
	if c == nil {
		return ""
	}
	return c.declaredEnterpriseProfile
}

// standaloneRulePackDefault moves the loader's implicit rule pack out of
// data_dir, which the standalone gateway service can write. The pack a
// per-user install would seed in policy_dir wins when policy_dir is outside
// data_dir. For a config read from the Linux or macOS standalone layout's
// config path, where the lifecycle installs the vendor rule packs, the
// implicit pack is the vendor default pack when that policy_dir folder does
// not exist or policy_dir is inside data_dir, so leaving rule_pack_dir unset
// always names a pack that exists. On Windows nothing stages a pack under
// data_dir (the Setup ships none), so there the implicit default selects the
// gateway's embedded rule packs instead of a directory that never exists,
// unless an administrator's own policy_dir is outside data_dir.
// An explicit rule_pack_dir is kept as written; on Windows one that equals
// the implicit data_dir path also selects the embedded packs.
func standaloneRulePackDefault(cfg *Config, dataDir, goos string) {
	standaloneRulePackDefaultWithExists(cfg, dataDir, goos, func(name string) (bool, error) {
		_, err := os.Stat(name)
		return err == nil, err
	})
}

// standaloneRulePackDefaultWithExists resolves target-platform paths without
// consulting the host filesystem. The caller supplies the policy-pack probe.
func standaloneRulePackDefaultWithExists(cfg *Config, dataDir, goos string, exists func(string) (bool, error)) {
	implicit := joinPathForPlatform(goos, dataDir, "policies", "guardrail", "default")
	if cfg.Guardrail.RulePackDir != implicit {
		return
	}
	policyPack := ""
	if policyDir := strings.TrimSpace(cfg.PolicyDir); policyDir != "" &&
		joinPathForPlatform(goos, policyDir) != joinPathForPlatform(goos, dataDir, "policies") {
		policyPack = joinPathForPlatform(goos, policyDir, "guardrail", "default")
	}
	layout, onLayout := standaloneUnixLayoutForConfig(cfg.ConfigFilePath)
	if !onLayout {
		if policyPack != "" {
			cfg.Guardrail.RulePackDir = policyPack
		} else if goos == "windows" {
			cfg.Guardrail.RulePackDir = ""
		}
		return
	}
	if cfg.rulePackDirDeclared {
		// An explicit value that happens to equal the implicit path stays
		// for the lifecycle to refuse (it is inside data_dir).
		return
	}
	if strings.TrimSpace(cfg.Guardrail.RulePack) != "" {
		// guardrail.rule_pack names the pack, so the implicit rule_pack_dir
		// loads nothing, but it is part of the config and guardrail policy
		// digests. A standard account cannot stat the root-only policy_dir
		// pack, kept it, and computed another digest than root for the same
		// signed bundle (GAP-1003). It no longer depends on what the caller
		// may read.
		cfg.Guardrail.RulePackDir = path.Join(layout.VendorPolicyDir, "guardrail", "default")
		return
	}
	if policyPack != "" {
		// Only a folder known to be absent falls back: any other stat
		// error keeps the policy_dir pack, which the trust checks report.
		present, err := exists(policyPack)
		if present || (err != nil && !errors.Is(err, fs.ErrNotExist)) {
			cfg.Guardrail.RulePackDir = policyPack
			return
		}
	}
	cfg.Guardrail.RulePackDir = path.Join(layout.VendorPolicyDir, "guardrail", "default")
}

// standaloneOpenShellPackDirDefault moves the loader's implicit sandbox
// packs folder (<data_dir>/policies/sandbox, which the standalone gateway
// service can write) to <policy_dir>/sandbox: the administrator-owned folder
// ensure and verify check (enterpriseunix sandboxPackDir), the docs stage
// packs in, and validateManagedSandboxPack requires a custom required pack
// to be in (GAP-0099). Callers keep an explicit sandbox.pack_dir. A host
// upgraded from a release that read its packs from the old folder keeps
// reading them there while that folder holds entries and <policy_dir>/sandbox
// is known to be absent, so an upgrade loses no staged pack;
// OpenShellPackDirAdvisory asks the administrator to move them.
func standaloneOpenShellPackDirDefault(cfg *Config, dataDir, goos string) {
	cfg.legacyOpenShellPackDir = ""
	implicit := joinPathForPlatform(goos, dataDir, "policies", DefaultOpenShellPackDirName)
	policyDir := strings.TrimSpace(cfg.PolicyDir)
	if policyDir == "" || joinPathForPlatform(goos, strings.TrimSpace(cfg.Sandbox.PackDir)) != implicit {
		return
	}
	packDir := joinPathForPlatform(goos, policyDir, DefaultOpenShellPackDirName)
	if packDir == implicit {
		return
	}
	if !cfg.offlineInspection && goos == runtime.GOOS {
		if entries, err := os.ReadDir(implicit); err == nil && len(entries) > 0 {
			if _, err := os.Lstat(packDir); errors.Is(err, fs.ErrNotExist) {
				cfg.legacyOpenShellPackDir = implicit
				return
			}
		}
	}
	cfg.Sandbox.PackDir = packDir
}

// OpenShellPackDirForDigest uses the declared default when a live upgraded
// device still reads its implicit legacy folder. Runtime keeps that folder
// until an administrator moves its packs.
func (c *Config) OpenShellPackDirForDigest() string {
	if c == nil {
		return ""
	}
	if c.legacyOpenShellPackDir != "" && c.Sandbox.PackDir == c.legacyOpenShellPackDir {
		return joinPathForPlatform(runtime.GOOS, c.PolicyDir, DefaultOpenShellPackDirName)
	}
	return c.Sandbox.PackDir
}

// OpenShellPackDirAdvisory is the status and verify warning of a managed
// standalone host that still reads its sandbox packs from the folder releases
// before 1.0.2 used (standaloneOpenShellPackDirDefault), or "".
func (c *Config) OpenShellPackDirAdvisory() string {
	if c == nil || c.legacyOpenShellPackDir == "" || c.Sandbox.PackDir != c.legacyOpenShellPackDir {
		return ""
	}
	packDir := filepath.Join(c.PolicyDir, DefaultOpenShellPackDirName)
	return fmt.Sprintf("the sandbox packs are read from %s, their folder before 1.0.2, because %s does not exist; "+
		"move them to %s (root and the DefenseClaw service group, folders 0750, files 0640): the gateway reads it once it exists, "+
		"and ensure and verify check it", c.legacyOpenShellPackDir, packDir, packDir)
}

// standalonePolicyDirDefault clears a Windows standalone policy_dir that
// names the data_dir policies folder. The Setup ships no Rego bundle and the
// gateway service can write data_dir, so that folder never holds
// administrator policy: the gateway uses its built-in policy instead of
// reporting a missing data.json on every start. Like rule_pack_dir, an
// explicit value equal to the implicit path is treated the same way.
func standalonePolicyDirDefault(cfg *Config, dataDir, goos string) {
	if goos != "windows" || strings.TrimSpace(dataDir) == "" {
		return
	}
	if _, onLayout := standaloneUnixLayoutForConfig(cfg.ConfigFilePath); onLayout {
		return
	}
	if policyDir := strings.TrimSpace(cfg.PolicyDir); policyDir != "" &&
		filepath.Clean(policyDir) == filepath.Join(dataDir, "policies") {
		cfg.PolicyDir = ""
	}
}

// standaloneUnixLayoutForConfig returns the Linux or macOS standalone layout
// whose fixed config path is configFile. The services read the deployment's
// config there and the lifecycle validates a staged config under that path,
// so every process that loads it resolves the same layout, including a
// lifecycle plan checked on a host of another OS. A Windows path never
// matches.
func standaloneUnixLayoutForConfig(configFile string) (managed.StandaloneLayout, bool) {
	configFile = strings.TrimSpace(configFile)
	if !strings.HasPrefix(configFile, "/") {
		return managed.StandaloneLayout{}, false
	}
	clean := path.Clean(configFile)
	for _, goos := range []string{"linux", "darwin"} {
		if layout, err := managed.StandaloneLayoutFor(goos); err == nil && layout.ConfigPath == clean {
			return layout, true
		}
	}
	return managed.StandaloneLayout{}, false
}

// standaloneLayoutDataDir returns the layout's data directory for a managed
// standalone config read from a Linux or macOS standalone layout config path
// that leaves data_dir unset. The service sandbox lets the gateway write only
// there and the service units already point DEFENSECLAW_HOME at it, so it is
// the only value the lifecycle accepts; without this default the loader
// would use the config's own folder and the lifecycle would refuse the
// config. An explicit data_dir, even a wrong one, is kept so the lifecycle
// can refuse it.
func standaloneLayoutDataDir(configFile string, document *yaml.Node) (string, bool) {
	layout, ok := standaloneUnixLayoutForConfig(configFile)
	if !ok {
		return "", false
	}
	root := v8DocumentRoot(document)
	if root == nil || root.Kind != yaml.MappingNode || v8YAMLMapValue(root, "data_dir") != nil {
		return "", false
	}
	if !standaloneManagedDocument(layout.GOOS, root) {
		return "", false
	}
	return layout.DataDir, true
}

// resolveStandaloneLLMCredential reads a protected credential; tests replace
// it because a trusted credential file needs an administrator-owned path.
var resolveStandaloneLLMCredential = func(name, secretsDir string) ([]byte, error) {
	value, _, err := managed.ResolveServiceCredential(name, secretsDir)
	return value, err
}

// standaloneLLMKey returns the llm: API key of a standalone deployment that
// names enterprise.inspection.llm.credential. configured is true whenever the
// credential is named: a missing or untrusted credential then yields no key,
// never the environment or .env key.
func (c *Config) standaloneLLMKey() (key string, configured bool) {
	if c == nil || !c.StandaloneEnterprise() {
		return "", false
	}
	name := strings.TrimSpace(c.Enterprise.Inspection.LLM.Credential)
	if name == "" {
		return "", false
	}
	value, err := resolveStandaloneLLMCredential(name, managed.StandaloneSecretsDirForConfig(runtime.GOOS, c.ConfigFilePath))
	if err != nil {
		return "", true
	}
	return string(value), true
}

// ObservabilityCredentialsDir is where the observability credential
// references of a loaded standalone enterprise config resolve, the same
// secrets directory as the AI Defense key. Other deployments resolve none.
func (c *Config) ObservabilityCredentialsDir() string {
	if c == nil || !c.StandaloneEnterprise() {
		return ""
	}
	return managed.StandaloneSecretsDirForConfig(runtime.GOOS, c.ConfigFilePath)
}

// standaloneManagedDocument reports whether a v8 source root resolves, with
// the service pins, to the standalone managed-enterprise profile on goos.
func standaloneManagedDocument(goos string, root *yaml.Node) bool {
	profile, ok := managedDocumentProfile(goos, root)
	return ok && managed.IsStandaloneProfile(profile)
}

// secureClientManagedDocument reports whether a v8 source document resolves
// to the Secure Client profile.
func secureClientManagedDocument(goos string, root *yaml.Node) bool {
	profile, ok := managedDocumentProfile(goos, root)
	return ok && managed.IsSecureClientProfile(profile)
}

// managedDocumentProfile resolves the enterprise profile of a
// managed-enterprise v8 source document from its deployment mode (the
// pinned one first), the pinned profile, enterprise.profile and the OS
// default. ok is false for any other document.
func managedDocumentProfile(goos string, root *yaml.Node) (string, bool) {
	if root == nil || root.Kind != yaml.MappingNode {
		return "", false
	}
	mode := normalizeDeploymentMode(os.Getenv(managed.DeploymentModeEnv))
	if mode == "" {
		mode = normalizeDeploymentMode(yamlScalarValue(v8YAMLMapValue(root, "deployment_mode")))
	}
	if !managed.IsManagedEnterprise(mode) {
		return "", false
	}
	declared := yamlScalarValue(v8YAMLMapValue(v8YAMLMapValue(root, "enterprise"), "profile"))
	profile, err := managed.ResolveEnterpriseProfile(goos, mode, os.Getenv(managed.EnterpriseProfileEnv), declared)
	return profile, err == nil
}

// standaloneCredentialsDir is where the observability credential references
// of a standalone managed-enterprise source resolve: the secrets directory
// next to it, as for the AI Defense key. Any other source resolves none.
func standaloneCredentialsDir(configFile string, document *yaml.Node) string {
	root := v8DocumentRoot(document)
	if !filepath.IsAbs(strings.TrimSpace(configFile)) || root == nil || root.Kind != yaml.MappingNode ||
		!standaloneManagedDocument(runtime.GOOS, root) {
		return ""
	}
	return managed.StandaloneSecretsDirForConfig(runtime.GOOS, configFile)
}

// standaloneLayoutDataDirForSource applies standaloneLayoutDataDir to the
// source bytes the loader is about to decode. A parse error returns false;
// the loader reports it itself.
func standaloneLayoutDataDirForSource(configFile string, sourceBytes []byte) (string, bool) {
	if _, ok := standaloneUnixLayoutForConfig(configFile); !ok {
		return "", false
	}
	document, err := sourceYAMLNode(sourceBytes)
	if err != nil {
		return "", false
	}
	return standaloneLayoutDataDir(configFile, document)
}

func yamlScalarValue(node *yaml.Node) string {
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	return node.Value
}

func enterpriseBlockEmpty(e EnterpriseConfig) bool {
	return strings.TrimSpace(e.Profile) == "" &&
		!e.Inspection.AIDefense.Enabled && strings.TrimSpace(e.Inspection.AIDefense.Credential) == "" &&
		strings.TrimSpace(e.Inspection.LLM.Credential) == "" && e.Inspection.CodeAST == "" &&
		enrollmentEmpty(e.Enrollment) &&
		machinePolicyEmpty(e.MachinePolicy) &&
		strings.TrimSpace(e.Trust.Mode) == "" && len(e.Trust.AllowedSigners) == 0 &&
		strings.TrimSpace(e.Coexistence.PerUserInstall) == "" && e.Coexistence.DisableSelfUpdate == nil &&
		strings.TrimSpace(e.Network.HTTPSProxy) == "" && strings.TrimSpace(e.Network.NoProxy) == "" &&
		tetragonEmpty(e.Tetragon) && kernelEmpty(e.Kernel) &&
		e.Sandbox.OpenShell == (EnterpriseOpenShellConfig{}) &&
		len(e.Identity.TrustedConnectors) == 0 &&
		accountJoinEmpty(e.AccountJoin) &&
		e.CoworkVMSensor == (EnterpriseCoworkVMSensorConfig{}) &&
		e.OwnerSelection.Empty()
}

// standaloneInlineSecrets lists the inline secret keys cfg sets.
func standaloneInlineSecrets(cfg *Config) []string {
	var inline []string
	for _, field := range []struct{ key, value string }{
		{"llm.api_key", cfg.LLM.APIKey},
		{"guardrail.llm.api_key", cfg.Guardrail.LLM.APIKey},
		{"guardrail.judge.llm.api_key", cfg.Guardrail.Judge.LLM.APIKey},
		{"scanners.mcp_scanner.llm.api_key", cfg.Scanners.MCPScanner.LLM.APIKey},
		{"scanners.skill_scanner.llm.api_key", cfg.Scanners.SkillScanner.LLM.APIKey},
		{"scanners.plugin_llm.api_key", cfg.Scanners.PluginScannerLLM.APIKey},
		{"cisco_ai_defense.api_key", cfg.CiscoAIDefense.APIKey},
		{"gateway.token", cfg.Gateway.Token},
	} {
		if strings.TrimSpace(field.value) != "" {
			inline = append(inline, field.key)
		}
	}
	return inline
}

// managedCredentialHeader identifies literal authentication headers without
// repeating their values in an error or log.
func managedCredentialHeader(name, value string) bool {
	normalized := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "_", "-"))
	for _, part := range []string{"authorization", "api-key", "apikey", "token", "secret", "password", "cookie", "auth"} {
		if strings.Contains(normalized, part) {
			return true
		}
	}
	parts := strings.Fields(value)
	return len(parts) > 1 && (strings.EqualFold(parts[0], "bearer") || strings.EqualFold(parts[0], "basic"))
}

// ManagedStandaloneLiteralPaths names credentials introduced by 1.0.3's
// candidate rule. Installed 1.0.2 configs may still contain these values;
// callers use the same paths for an upgrade advisory instead of rejecting a
// runtime load. Webhook URLs have no reference form, so they are advisory only.
func ManagedStandaloneLiteralPaths(cfg *Config, raw []byte) []string {
	if cfg == nil || !cfg.StandaloneEnterprise() {
		return nil
	}
	var paths []string
	if strings.TrimSpace(cfg.InspectLLM.APIKey) != "" {
		paths = append(paths, "inspect_llm.api_key")
	}
	for _, block := range []struct {
		path string
		llm  LLMConfig
	}{
		{"llm", cfg.LLM},
		{"guardrail.llm", cfg.Guardrail.LLM},
		{"guardrail.judge.llm", cfg.Guardrail.Judge.LLM},
		{"scanners.mcp_scanner.llm", cfg.Scanners.MCPScanner.LLM},
		{"scanners.skill_scanner.llm", cfg.Scanners.SkillScanner.LLM},
		{"scanners.plugin_llm", cfg.Scanners.PluginScannerLLM},
	} {
		for name, value := range block.llm.ExtraHeaders {
			if managedCredentialHeader(name, value) {
				paths = append(paths, block.path+".extra_headers")
				break
			}
		}
	}
	var envelope observabilityV8ConfigEnvelope
	if err := yaml.Unmarshal(raw, &envelope); err == nil && envelope.Observability != nil {
		for index, destination := range envelope.Observability.Destinations {
			for name, header := range destination.Headers {
				if header.Static != nil && managedCredentialHeader(name, *header.Static) {
					paths = append(paths, fmt.Sprintf("observability.destinations[%d].headers", index))
					break
				}
			}
		}
	}
	return paths
}

// ManagedStandaloneUpgradeAdvisories includes literal webhook URLs, which
// remain supported until a URL reference form exists.
func ManagedStandaloneUpgradeAdvisories(cfg *Config, raw []byte) []string {
	paths := ManagedStandaloneLiteralPaths(cfg, raw)
	if cfg != nil && cfg.StandaloneEnterprise() {
		for index, webhook := range cfg.Webhooks {
			if strings.TrimSpace(webhook.URL) != "" {
				paths = append(paths, fmt.Sprintf("webhooks[%d].url", index))
			}
		}
	}
	return paths
}

// ValidateManagedStandaloneLiteralCandidate applies the new rule only before
// administrator input is installed. Runtime readers retain the upgrade path.
func ValidateManagedStandaloneLiteralCandidate(cfg *Config, raw []byte) error {
	paths := ManagedStandaloneLiteralPaths(cfg, raw)
	if len(paths) == 0 {
		return nil
	}
	return &V8SemanticError{
		Path:    "$." + paths[0],
		Summary: "a managed standalone candidate holds a literal credential at " + strings.Join(paths, ", "),
		Action:  "use {credential: NAME} or {env: NAME} where supported; store provider keys as protected credentials",
	}
}

func enrollmentEmpty(e EnterpriseEnrollmentConfig) bool {
	return strings.TrimSpace(e.Mode) == "" && len(e.IncludeUsers) == 0 && len(e.ExcludeUsers) == 0 &&
		len(e.IncludeGroups) == 0 && len(e.ExcludeGroups) == 0 && len(e.ExemptUsers) == 0 &&
		strings.TrimSpace(e.UnenrolledUsers) == "" && strings.TrimSpace(e.Root) == "" &&
		e.UIDMin == 0 && e.UIDMax == 0 && len(e.HomeRoots) == 0 && len(e.AgentPrefixes) == 0 &&
		strings.TrimSpace(e.UnverifiedVersions) == "" && len(e.UnverifiedVersionsByConnector) == 0
}

func machinePolicyEmpty(m EnterpriseMachinePolicyConfig) bool {
	return connectorPolicyEmpty(m.Default) && len(m.Connectors) == 0 && m.WindowsWSL == (EnterpriseWindowsWSLPolicy{})
}

func connectorPolicyEmpty(p EnterpriseConnectorPolicy) bool {
	return strings.TrimSpace(p.Ownership) == "" && strings.TrimSpace(p.ManagedHooksOnly) == "" &&
		strings.TrimSpace(p.ForeignHooks) == "" && strings.TrimSpace(p.HigherPrecedenceSources) == "" &&
		len(p.AllowedHooks) == 0 && strings.TrimSpace(p.VersionFloor) == "" &&
		strings.TrimSpace(p.HarnessPreference) == "" && strings.TrimSpace(p.LocalHarness) == ""
}

// validateEnterpriseConfig checks a managed deployment's enterprise block.
// Secure Client deployments may only carry the profile itself: every other
// knob belongs to the standalone profile, so a Secure Client config keeps
// its exact pre-existing behavior.
func validateEnterpriseConfig(cfg *Config) error {
	e := cfg.Enterprise
	if managed.IsSecureClientProfile(e.Profile) {
		rest := e
		rest.Profile = ""
		if !enterpriseBlockEmpty(rest) {
			return fmt.Errorf("config: enterprise settings other than profile apply only to the %s profile", managed.ProfileStandalone)
		}
		return nil
	}
	if err := validateAccountJoin(e.AccountJoin); err != nil {
		return err
	}
	if err := validateCoworkVMSensor(e.CoworkVMSensor); err != nil {
		return err
	}
	// Judge trace logs raw prompts and model responses; a managed device
	// never writes them.
	if cfg.Guardrail.Judge.Trace {
		return fmt.Errorf("config: guardrail.judge.trace is not allowed on a managed device")
	}
	ai := e.Inspection.AIDefense
	if ai.Enabled {
		if !ValidEnterpriseCredentialName(ai.Credential) {
			return fmt.Errorf("config: enterprise.inspection.ai_defense.credential %q must be a protected credential name (lowercase letters, digits and dashes)", ai.Credential)
		}
	} else if strings.TrimSpace(ai.Credential) != "" && !ValidEnterpriseCredentialName(ai.Credential) {
		return fmt.Errorf("config: enterprise.inspection.ai_defense.credential %q is not a valid credential name", ai.Credential)
	}
	if name := strings.TrimSpace(e.Inspection.LLM.Credential); name != "" && !ValidEnterpriseCredentialName(name) {
		return fmt.Errorf("config: enterprise.inspection.llm.credential %q must be a protected credential name (lowercase letters, digits and dashes)", name)
	}
	if err := oneOf("enterprise.inspection.code_ast", e.Inspection.CodeAST, EnterpriseInspectionCodeASTInherit, EnterpriseInspectionCodeASTOff); err != nil {
		return err
	}
	for _, ref := range [][2]string{
		{"enterprise.inspection.ai_defense.credential", ai.Credential},
		{"enterprise.inspection.llm.credential", e.Inspection.LLM.Credential},
		{"decision_model.credential", cfg.DecisionModel.Credential},
	} {
		if refusal := gatewayCredentialRefusal(ref[0], ref[1]); refusal != "" {
			return fmt.Errorf("config: %s", refusal)
		}
	}
	// Secrets never live in config: the gateway reads the keys from the
	// named protected credentials (it ignores cisco_ai_defense.api_key_env)
	// and the lifecycle provisions the gateway token. Every inline secret is
	// named, never its value: Windows Setup reported such a config only as
	// "could not be compiled safely" at $ (GAP-0932).
	if inline := standaloneInlineSecrets(cfg); len(inline) > 0 {
		return &V8SemanticError{
			Path:    "$." + inline[0],
			Summary: "a managed standalone config holds no secrets; remove " + strings.Join(inline, ", "),
			Action: "replace literal secrets with {credential: NAME} or {env: NAME} references where supported; " +
				"store keys as protected credentials with `enterprise secret set --name <name>` and name them in " +
				"enterprise.inspection.llm.credential (the LLM key) or enterprise.inspection.ai_defense.credential " +
				"(the AI Defense key); the lifecycle provisions the gateway token",
		}
	}
	if err := ValidateTrustedConnectors(e.Identity); err != nil {
		return err
	}
	en := e.Enrollment
	if err := oneOf("enterprise.enrollment.mode", en.Mode, EnterpriseEnrollmentAuto, EnterpriseEnrollmentManifest); err != nil {
		return err
	}
	if err := oneOf("enterprise.enrollment.unenrolled_users", en.UnenrolledUsers, EnterpriseUnenrolledInspect, EnterpriseUnenrolledDeny); err != nil {
		return err
	}
	if err := oneOf("enterprise.enrollment.root", en.Root, EnterpriseRootInspect, EnterpriseRootDeny, EnterpriseRootExempt); err != nil {
		return err
	}
	if err := oneOf("enterprise.enrollment.unverified_versions", en.UnverifiedVersions, EnterpriseUnverifiedReport, EnterpriseUnverifiedRefuse); err != nil {
		return err
	}
	for name, value := range en.UnverifiedVersionsByConnector {
		if !enterpriseConnectorNamePattern.MatchString(name) {
			return fmt.Errorf("config: enterprise.enrollment.unverified_versions_by_connector key %q is not a connector name", name)
		}
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("config: enterprise.enrollment.unverified_versions_by_connector.%s must be report or refuse", name)
		}
		if err := oneOf("enterprise.enrollment.unverified_versions_by_connector."+name, value, EnterpriseUnverifiedReport, EnterpriseUnverifiedRefuse); err != nil {
			return err
		}
	}
	if en.UIDMin < 0 {
		return fmt.Errorf("config: enterprise.enrollment.uid_min must not be negative")
	}
	if en.UIDMax < 0 {
		return fmt.Errorf("config: enterprise.enrollment.uid_max must not be negative")
	}
	if en.UIDMax > 0 && en.UIDMax < en.UIDMin {
		return fmt.Errorf("config: enterprise.enrollment.uid_max must not be below uid_min")
	}
	for _, root := range en.HomeRoots {
		if err := validateEnterpriseHomeRoot(root); err != nil {
			return err
		}
	}
	for _, prefix := range en.AgentPrefixes {
		if err := validateEnterpriseAgentPrefix(prefix); err != nil {
			return err
		}
	}
	for _, list := range []struct {
		name   string
		values []string
	}{
		{"include_users", en.IncludeUsers}, {"exclude_users", en.ExcludeUsers},
		{"include_groups", en.IncludeGroups}, {"exclude_groups", en.ExcludeGroups},
		{"exempt_users", en.ExemptUsers},
	} {
		for _, value := range list.values {
			if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\x00\r\n") {
				return fmt.Errorf("config: enterprise.enrollment.%s contains an empty or malformed entry", list.name)
			}
		}
	}
	if err := validateConnectorPolicy("enterprise.machine_policy.default", e.MachinePolicy.Default); err != nil {
		return err
	}
	for name, policy := range e.MachinePolicy.Connectors {
		if !enterpriseConnectorNamePattern.MatchString(name) {
			return fmt.Errorf("config: enterprise.machine_policy.connectors key %q is not a connector name", name)
		}
		if err := validateConnectorPolicy("enterprise.machine_policy.connectors."+name, policy); err != nil {
			return err
		}
	}
	wsl := e.MachinePolicy.WindowsWSL
	for _, knob := range []struct {
		name, value string
		allowed     []string
	}{
		{"agent_sessions", wsl.AgentSessions, []string{WSLAgentSessionsBlock, WSLAgentSessionsAllow}},
		{"platform", wsl.Platform, []string{WSLPlatformLeave, WSLPlatformDisable}},
		{"editor_settings", wsl.EditorSettings, []string{WSLEditorSettingsRepair, WSLEditorSettingsReport, WSLEditorSettingsAllow}},
		{"claude_desktop_key", wsl.ClaudeDesktopKey, []string{WSLClaudeDesktopKeyMerge, WSLClaudeDesktopKeyCreate}},
	} {
		if err := oneOf("enterprise.machine_policy.windows_wsl."+knob.name, knob.value, knob.allowed...); err != nil {
			return err
		}
	}
	if err := oneOf("enterprise.trust.mode", e.Trust.Mode, EnterpriseTrustAuthenticode, EnterpriseTrustHashPinned); err != nil {
		return err
	}
	for _, signer := range e.Trust.AllowedSigners {
		if !enterpriseSHA256Pattern.MatchString(strings.ToLower(strings.TrimSpace(signer))) {
			return fmt.Errorf("config: enterprise.trust.allowed_signers entry %q must be a SHA-256 certificate thumbprint", signer)
		}
	}
	if err := oneOf("enterprise.coexistence.per_user_install", e.Coexistence.PerUserInstall, PerUserInstallMigrate, PerUserInstallBlock, PerUserInstallIgnore); err != nil {
		return err
	}
	for _, proxy := range []struct{ name, value string }{
		{"https_proxy", e.Network.HTTPSProxy}, {"no_proxy", e.Network.NoProxy},
	} {
		if strings.ContainsAny(proxy.value, "\x00\r\n") {
			return fmt.Errorf("config: enterprise.network.%s is malformed", proxy.name)
		}
	}
	if strings.TrimSpace(e.Network.HTTPSProxy) != "" {
		if _, err := netguard.ParseEgressProxyURL(e.Network.HTTPSProxy); err != nil {
			// Typed, so validation states the rule: the text names the
			// scheme at most, never the configured URL (r103.GAP-0088).
			return &V8SemanticError{
				Path:    "$.enterprise.network.https_proxy",
				Summary: err.Error(),
				Action:  netguard.ProxyURLAdviceFor(err),
				cause:   err,
			}
		}
	}
	return validateEnterpriseKernel(e)
}

// EgressProxy returns the administrator's outbound proxy for this managed
// deployment (enterprise.network). The zero value keeps the
// process-environment proxy behavior.
func (e EnterpriseConfig) EgressProxy() netguard.EgressProxy {
	return netguard.EgressProxy{
		HTTPSProxy: strings.TrimSpace(e.Network.HTTPSProxy),
		NoProxy:    strings.TrimSpace(e.Network.NoProxy),
	}
}

func validateConnectorPolicy(prefix string, p EnterpriseConnectorPolicy) error {
	if err := oneOf(prefix+".ownership", p.Ownership, MachinePolicyOwnershipMerge, MachinePolicyOwnershipVerifyOnly, MachinePolicyOwnershipOff); err != nil {
		return err
	}
	if err := oneOf(prefix+".managed_hooks_only", p.ManagedHooksOnly, ManagedHooksOnlyEnforce, ManagedHooksOnlyPreserve); err != nil {
		return err
	}
	if err := oneOf(prefix+".foreign_hooks", p.ForeignHooks, ForeignHooksRemove, ForeignHooksReport, ForeignHooksAllow); err != nil {
		return err
	}
	if err := oneOf(prefix+".higher_precedence_sources", p.HigherPrecedenceSources, HigherPrecedenceFail, HigherPrecedenceWarn); err != nil {
		return err
	}
	for _, digest := range p.AllowedHooks {
		value := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(digest), "sha256:"))
		if !enterpriseSHA256Pattern.MatchString(value) {
			return fmt.Errorf("config: %s.allowed_hooks entry %q must be a SHA-256 digest", prefix, digest)
		}
	}
	floorPrefix := "enterprise.machine_policy.connectors." + versionFloorConnector
	if prefix != floorPrefix && strings.TrimSpace(p.VersionFloor) != "" {
		return fmt.Errorf("config: %s.version_floor is not a setting; the Claude Code version floor is %s.version_floor", prefix, floorPrefix)
	}
	if err := oneOf(prefix+".version_floor", p.VersionFloor, ClaudeVersionFloorEnforce, ClaudeVersionFloorReport, ClaudeVersionFloorOff); err != nil {
		return err
	}
	harnessPrefix := "enterprise.machine_policy.connectors." + copilotHarnessConnector
	for _, knob := range [][2]string{{"harness_preference", p.HarnessPreference}, {"local_harness", p.LocalHarness}} {
		if prefix != harnessPrefix && strings.TrimSpace(knob[1]) != "" {
			return fmt.Errorf("config: %s.%s is not a setting; the GitHub Copilot in VS Code setting is %s.%s", prefix, knob[0], harnessPrefix, knob[0])
		}
	}
	if err := oneOf(prefix+".harness_preference", p.HarnessPreference, CopilotHarnessPreferenceSDK, CopilotHarnessPreferenceUnmanaged); err != nil {
		return err
	}
	return oneOf(prefix+".local_harness", p.LocalHarness, CopilotLocalHarnessGovern, CopilotLocalHarnessRetire)
}

// validateEnterpriseAgentPrefix accepts an absolute, administrator-style
// install prefix. User-writable trees are refused: an agent binary found
// there could be anything a user put there. The key applies to Linux and
// macOS only, so it is checked with Unix path semantics on every OS: a config
// shared with Windows hosts loads there too.
func validateEnterpriseAgentPrefix(prefix string) error {
	clean := strings.TrimSpace(prefix)
	if clean == "" || !strings.HasPrefix(clean, "/") || strings.Contains(clean, "..") ||
		strings.ContainsAny(clean, ":\x00\r\n") || path.Clean(clean) != clean {
		return fmt.Errorf("config: enterprise.enrollment.agent_prefixes entry %q must be a clean absolute path", prefix)
	}
	if clean == "/" {
		return fmt.Errorf("config: enterprise.enrollment.agent_prefixes entry %q is not an install prefix", prefix)
	}
	for _, forbidden := range []string{"/home", "/Users", "/tmp", "/var/tmp", "/dev/shm", "/private/tmp", "/root", "/var/root"} {
		if clean == forbidden || strings.HasPrefix(clean, forbidden+"/") {
			return fmt.Errorf("config: enterprise.enrollment.agent_prefixes entry %q is inside %s, which users can write", prefix, forbidden)
		}
	}
	return nil
}

func validateEnterpriseHomeRoot(root string) error {
	clean := strings.TrimSpace(root)
	if clean == "" || !strings.HasPrefix(clean, "/") || strings.Contains(clean, "..") || strings.ContainsAny(clean, "\x00\r\n") {
		return fmt.Errorf("config: enterprise.enrollment.home_roots entry %q must be an absolute path", root)
	}
	for _, forbidden := range []string{"/", "/tmp", "/var/tmp", "/dev/shm", "/etc", "/usr", "/bin", "/sbin", "/lib", "/opt", "/proc", "/sys", "/run", "/var"} {
		if strings.TrimRight(clean, "/") == forbidden || clean == forbidden {
			return fmt.Errorf("config: enterprise.enrollment.home_roots entry %q is not an allowed home parent", root)
		}
	}
	return nil
}

// policyInputInspectError words a policy input the gateway cannot even
// stat. A folder above it that the gateway's account cannot traverse (a
// custom pack folder made with mkdir -p under a umask 077 root shell is 0700)
// failed every later reload with a bare "lstat ...: permission denied" that
// named neither the folder nor the fix (GAP-0757); it now names the folder,
// its mode and the chmod that fixes it, as ensure does.
func policyInputInspectError(label, dir string, err error) error {
	if runtime.GOOS != "windows" && errors.Is(err, os.ErrPermission) {
		if folder, mode, ok := untraversableAncestor(dir); ok {
			return fmt.Errorf("config: inspect %s %s: %s is %04o, so the gateway cannot reach the folders below it; "+
				"make it traversable (for example: chmod o+x %s): %w", label, dir, folder, mode.Perm(), folder, os.ErrPermission)
		}
	}
	return fmt.Errorf("config: inspect %s %s: %w", label, dir, err)
}

// untraversableAncestor returns the deepest folder above path that this
// process can stat but not pass through: stat of its child fails with
// permission denied.
func untraversableAncestor(path string) (string, os.FileMode, bool) {
	path = filepath.Clean(path)
	var chain []string
	for current := path; ; {
		chain = append(chain, current)
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	for i := len(chain) - 1; i > 0; i-- {
		folder, child := chain[i], chain[i-1]
		info, err := os.Lstat(folder)
		if err != nil || !info.IsDir() {
			return "", 0, false
		}
		if _, err := os.Lstat(child); err != nil {
			if errors.Is(err, os.ErrPermission) {
				return folder, info.Mode(), true
			}
			return "", 0, false
		}
	}
	return "", 0, false
}

// validateManagedStandalonePolicyInputs requires every policy input the
// standalone local engine reads to be unwritable by standard users. The
// Secure Client profile never consults these (its local detectors are off),
// so the check applies only to standalone. Absent directories are fine:
// the engine falls back to its embedded rule packs.
func validateManagedStandalonePolicyInputs(cfg *Config) error {
	if cfg == nil || !cfg.StandaloneEnterprise() {
		return nil
	}
	serviceAccount := os.Getenv(managed.WindowsServiceAccountEnv)
	seen := map[string]bool{}
	check := func(label, dir string, validate func(path, label, serviceAccount string) error) error {
		dir = strings.TrimSpace(dir)
		if dir == "" || seen[dir] {
			return nil
		}
		seen[dir] = true
		if _, err := os.Lstat(dir); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return policyInputInspectError(label, dir, err)
		}
		if err := validate(dir, label, serviceAccount); err != nil {
			return fmt.Errorf("config: managed standalone %s is not administrator-controlled: %w", label, err)
		}
		if err := managed.ValidateServiceCanReadTree(dir, label, serviceAccount); err != nil {
			return fmt.Errorf("config: managed standalone %w", err)
		}
		return nil
	}
	// Every pack the gateway can load: the v9 rule_pack and custom_packs
	// selections, profile packs and the v8 rule_pack_dir alike.
	dirs := cfg.ReferencedRulePackDirs()
	// The Rego modules in policy_dir are enforcement policy too, so the
	// whole tree is checked, not only the folder (GAP-1499), except the
	// rule pack folders under <policy_dir>/guardrail that no setting names:
	// the gateway never loads them, and one a standard user could write
	// failed every admin command and the gateway's reload (GAP-1694).
	var referenced []string
	for _, dir := range dirs {
		if dir = strings.TrimSpace(dir); dir != "" {
			referenced = append(referenced, filepath.Clean(dir))
		}
	}
	policyTree := func(root, label, serviceAccount string) error {
		return validatePolicyTree(root, label, serviceAccount, referenced, managedPolicyTreeChecks)
	}
	if err := check("policy_dir", cfg.PolicyDir, policyTree); err != nil {
		return err
	}
	for _, label := range RulePackCheckOrder(dirs) {
		if err := check(label, dirs[label], managed.ValidateTrustedServiceRuntimeDirStandalone); err != nil {
			return err
		}
	}
	return nil
}

// policyTreeChecks are the trust checks of validatePolicyTree: a folder
// alone, a folder with everything below it, and a file.
type policyTreeChecks struct {
	dir, tree, file func(path, label, serviceAccount string) error
}

// managedPolicyTreeChecks are the checks of a managed standalone policy_dir
// tree (a test replaces them: the real ones need root-owned folders). They
// are the standalone validators: these checks can run without the standalone
// process pin, and the Secure Client drift acceptances never apply to them.
var managedPolicyTreeChecks = policyTreeChecks{
	dir:  managed.ValidateTrustedServiceRuntimeDirStandalone,
	tree: managed.ValidateTrustedServiceRuntimeTreeStandalone,
	file: managed.ValidateTrustedServiceRuntimeFilePathStandalone,
}

// ValidateManagedPolicyDir is the trust check of a managed standalone
// policy_dir: dir and everything below it, except the rule pack folders
// under <dir>/guardrail that no setting of cfg names. The config validation
// and the gateway's policy build both use it, so a folder the CLI accepts
// is one the gateway loads: the gateway kept its own whole-tree check and
// refused to start on an unreferenced 0777 folder the CLI accepted
// (GAP-1694).
func ValidateManagedPolicyDir(cfg *Config, dir, serviceAccount string) error {
	var referenced []string
	for _, pack := range cfg.ReferencedRulePackDirs() {
		if pack = strings.TrimSpace(pack); pack != "" {
			referenced = append(referenced, filepath.Clean(pack))
		}
	}
	return validatePolicyTree(dir, "policy_dir", serviceAccount, referenced, managedPolicyTreeChecks)
}

// validatePolicyTree checks root and everything below it, except the
// folders directly under <root>/guardrail that hold none of the referenced
// rule pack directories.
func validatePolicyTree(root, label, serviceAccount string, referenced []string, checks policyTreeChecks) error {
	if err := checks.dir(root, label, serviceAccount); err != nil {
		return err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return managed.UnreadableServiceFolder(root, label, err)
	}
	for _, entry := range entries {
		path := filepath.Join(root, entry.Name())
		if !entry.IsDir() {
			if err := checks.file(path, label, serviceAccount); err != nil {
				return err
			}
			continue
		}
		if entry.Name() != "guardrail" {
			if err := checks.tree(path, label, serviceAccount); err != nil {
				return err
			}
			continue
		}
		if err := checks.dir(path, label, serviceAccount); err != nil {
			return err
		}
		packs, err := os.ReadDir(path)
		if err != nil {
			// A guardrail folder made under umask 077 is 0700 and the
			// gateway service account cannot list it (GAP-2432).
			return managed.UnreadableServiceFolder(path, label, err)
		}
		for _, pack := range packs {
			packPath := filepath.Join(path, pack.Name())
			switch {
			case !pack.IsDir():
				err = checks.file(packPath, label, serviceAccount)
			case PathHoldsAny(packPath, referenced):
				err = checks.tree(packPath, label, serviceAccount)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// PathHoldsAny reports whether dir is one of paths or a folder above one.
// On macOS and Windows, whose volumes ignore case, a path spelled with
// another case names the same folder: a referenced pack "guardrail/Strict"
// is the folder "strict", which must keep its full check (GAP-1802).
func PathHoldsAny(dir string, paths []string) bool {
	return pathHoldsAny(runtime.GOOS, dir, paths)
}

func pathHoldsAny(goos, dir string, paths []string) bool {
	fold := goos == "darwin" || goos == "windows"
	if fold {
		dir = strings.ToLower(dir)
	}
	for _, p := range paths {
		if fold {
			p = strings.ToLower(p)
		}
		if p == dir || strings.HasPrefix(p, dir+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func oneOf(name, value string, allowed ...string) error {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return nil
	}
	for _, candidate := range allowed {
		if value == candidate {
			return nil
		}
	}
	return fmt.Errorf("config: %s=%q is not one of %s", name, value, strings.Join(allowed, ", "))
}
