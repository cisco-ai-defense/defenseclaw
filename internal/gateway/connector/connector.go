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

// Package connector defines the adapter layer between agent frameworks and
// DefenseClaw's guardrail proxy. Each connector owns all security surfaces
// for its agent: LLM traffic routing, tool call inspection, agent hook events,
// component scanning, CodeGuard file scanning, and subprocess enforcement.
package connector

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"strings"

	acpcatalog "github.com/defenseclaw/defenseclaw/internal/acp"
)

// ToolInspectionMode describes how a connector monitors tool calls.
type ToolInspectionMode string

const (
	ToolModePreExecution ToolInspectionMode = "pre-execution"
	ToolModeResponseScan ToolInspectionMode = "response-scan"
	ToolModeBoth         ToolInspectionMode = "both"
)

// SubprocessPolicy declares how the connector restricts subprocess execution.
type SubprocessPolicy string

const (
	// SubprocessSandbox is retained for inventory/telemetry schema stability.
	// The legacy openshell-sandbox tier it named was removed; no connector
	// reports it and ResolveSubprocessPolicy maps it to shims.
	SubprocessSandbox SubprocessPolicy = "sandbox"
	SubprocessShims   SubprocessPolicy = "shims"
	SubprocessNone    SubprocessPolicy = "none"
)

// ConnectorSignals holds the raw, unresolved signals extracted by a connector
// from the inbound HTTP request. The proxy core resolves these into a concrete
// provider using the existing inferProviderFromURL / splitModel / inferProvider
// chain. From ConnectorSignals onwards, the pipeline is fully agent-agnostic.
type ConnectorSignals struct {
	RawAPIKey       string
	RawModel        string
	RawUpstream     string
	RawBody         []byte
	Stream          bool
	PassthroughMode bool
	ConnectorName   string
	StripHeaders    []string
	ExtraHeaders    map[string]string
}

// SetupOpts is passed to Setup/Teardown during `defenseclaw setup`.
type SetupOpts struct {
	DataDir string // ~/.defenseclaw/
	// RouteOnly is the route-only rendering of this connector (nil = not
	// routed; an earlier render is removed).
	RouteOnly *RouteOnlySetup
	// pendingHookScriptDigests is scoped to one install read-back. It is never
	// persisted or accepted by ordinary verification and gateway readers.
	pendingHookScriptDigests map[string]string
	CodexOtelEnvironment     string // connector-local tag shared with the live sidecar
	ProxyAddr                string // 127.0.0.1:4000 (guardrail proxy — LLM traffic)
	APIAddr                  string // 127.0.0.1:18970 (API server — inspection endpoints)
	APIToken                 string // gateway bearer token; written to the hook token file, never into a script
	// ConfigHome is the exact installer-validated user configuration root used
	// by hidden native-maintenance commands. Ordinary setup leaves it empty and
	// uses each vendor's documented discovery rules.
	ConfigHome string
	// OpenClawHome and OpenClawConfigPath are claw.home_dir and the
	// openclaw.json config.yaml names (config.OpenClawHome,
	// config.OpenClawConfigPath). Empty means the connector keeps the
	// layout it last saw, else ~/.openclaw of the process account.
	OpenClawHome       string
	OpenClawConfigPath string
	// OpenClawPluginDir is connectors.openclaw.plugin_dir when plugin_install
	// is external: an administrator-installed plugin the connector verifies
	// and registers but never writes or deletes. Empty means the managed
	// plugin under <OpenClawHome>/extensions/defenseclaw.
	OpenClawPluginDir string
	// OpenClawPluginAccount, OpenClawPluginTokenFile and
	// OpenClawPluginTokenGroup are the separate-user layout
	// (connectors.openclaw.plugin_account, plugin_token_file,
	// plugin_token_group): OpenClaw runs as another account, owns
	// openclaw.json, and reads the plugin credential from the token file.
	OpenClawPluginAccount string
	// OpenClawHooksMode is connectors.openclaw.hooks.mode (auto or proxy);
	// Setup resolves it with the OpenClaw version (ResolveOpenClawHookMode).
	OpenClawHooksMode string
	// OpenClawPromptGate is connectors.openclaw.hooks.prompt_gate.
	OpenClawPromptGate       bool
	OpenClawPluginTokenFile  string
	OpenClawPluginTokenGroup string
	// OpenClawInstallPolicy is connectors.openclaw.install_policy resolved
	// (config.OpenClawInstallPolicyOn): setup registers DefenseClaw as
	// OpenClaw security.installPolicy. OpenClawInstallPolicyTimeoutMs is the
	// exec timeout it writes and OpenClawInstallPolicyFailsClosed the answer
	// on a gateway outage, which the separate-user block carries because the
	// OpenClaw account cannot read config.yaml there.
	OpenClawInstallPolicy            bool
	OpenClawInstallPolicyTimeoutMs   int
	OpenClawInstallPolicyFailsClosed bool
	// HookAPIToken is the least-privilege credential written beside generated
	// hook artifacts. Proxy connectors keep APIToken as the master credential
	// for their in-process/plugin integration while their generic shell hooks
	// receive this connector-scoped token instead.
	HookAPIToken       string
	HookAPITokenScoped bool
	// OTLPPathToken is a connector-scoped credential embedded only in the
	// loopback /otlp/<connector>/<token>/v1/<signal> namespace. It must never
	// be reused as a general API or hook bearer.
	OTLPPathToken string
	// GatewayToken is the install's gateway master credential. Setup never
	// writes it into an agent config; it is known here only so that an OTLP
	// route that carries it counts as DefenseClaw's and is removed, never kept
	// as an operator collector (GAP-0035).
	GatewayToken string
	Interactive  bool
	// ManagedEnterprise marks hook scripts installed by the privileged
	// enterprise guardian. Managed scripts ignore user-controlled home and
	// disable-sentinel overrides and derive their data directory from the
	// verified script location instead.
	ManagedEnterprise bool
	// sandboxNativeOTLP selects the isolated OpenShell artifact renderer. It
	// cannot be set by a host setup caller or a configuration file.
	sandboxNativeOTLP bool
	// knownCredentials are further product credentials the native OTLP
	// residue check knows (UserNativeOTLPWithout recovers them from the
	// configuration it judges by their digests). Never set by a caller.
	knownCredentials []string
	// ManagedMarkedOrphanExporters is set by the managed Windows native OTLP
	// take-back and Verify only (never host setup): an exporter in the
	// account's own agent config with the exact shape a pre-1.0.4 per-user
	// render wrote (both x-defenseclaw markers, a loopback port
	// ManagedServedAddrs does not name) is the product's (GAP-0836,
	// native_otlp_marked_orphan.go).
	ManagedMarkedOrphanExporters bool
	// ManagedServedAddrs are the host:port addresses the managed gateway
	// serves (API, guardrail proxy).
	ManagedServedAddrs []string
	// ManagedHookSocket is the standalone gateway's peer-authorized unix
	// hook socket (from the root-owned runtime descriptor). When set on a
	// unix host, in-agent plugins (OpenCode, Amp) and connector shell hooks
	// send hook traffic to it instead of the TCP API, and only after
	// checking that the socket and its directory belong to root or
	// ManagedServiceUID; the gateway then identifies the caller by
	// kernel-verified uid, so no bearer token leaves the hook. Empty keeps
	// the TCP transport (per-user installs and the Secure Client profile).
	ManagedHookSocket string
	// ManagedServiceUID is the standalone gateway's service uid, trusted
	// alongside root as the hook socket owner. Ignored unless
	// ManagedHookSocket is set.
	ManagedServiceUID int
	// HookCredentialIdentity is the OS identity (uid) the standalone
	// guardian bound APIToken and OTLPPathToken to. The hook contract lock
	// records it with a digest of those credentials (never the credentials
	// themselves) so verification can tell hooks rendered with the
	// connector-scoped credential, another user's or an older key's
	// credentials apart and have them repaired. Empty for every other
	// install, whose locks are unchanged.
	HookCredentialIdentity string
	// ForeignHookGuardBinary is the administrator-owned hook binary a
	// standalone managed in-agent plugin (Amp, OpenCode) runs before each
	// tool call to evaluate the enterprise foreign-hook guard: those
	// plugins call the gateway directly and never run `defenseclaw hook`.
	// Empty (per-user installs, Secure Client) keeps the plugin unchanged.
	ForeignHookGuardBinary string
	// ManagedHookBinary is the administrator-owned hook binary of a
	// standalone managed Unix install. A connector shell hook with a hook
	// socket runs it as `hook session-facts` for what a shell cannot read,
	// the user's Kerberos credential cache, because a managed user has no
	// per-user gateway binary to ask (GAP-0194). Empty (per-user installs,
	// Secure Client, Windows) keeps every hook unchanged.
	ManagedHookBinary string
	// ManagedInstallMarker is an administrator-owned directory that exists
	// exactly while the managed deployment rendering an in-agent plugin
	// (OpenCode, Amp) is installed; the Windows standalone guardian passes
	// its hook runtime directory, which uninstall removes last. Uninstall
	// cannot remove the plugin from a signed-out user's own profile, so when
	// the gateway is unreachable or the credential is gone and this marker no
	// longer exists, the plugin treats the deployment as uninstalled and
	// stops failing closed. Ignored unless ManagedEnterprise is set and the
	// path is absolute; empty keeps the fail mode unconditional.
	ManagedInstallMarker string
	// ManagedListenerProof makes a managed in-agent plugin (OpenCode, Amp)
	// that keeps the loopback TCP transport ask the listener to prove it can
	// derive the plugin's per-user hook credential before the plugin sends
	// that credential or any hook payload (UserScopedListenerProof): a local
	// user who holds the port while the gateway restarts then receives
	// nothing to replay and cannot answer with a verdict. The Windows
	// standalone guardian sets it; per-user installs, the Secure Client
	// profile and the unix hook socket leave it false.
	ManagedListenerProof bool
	// ClaudeAllowManagedHooksOnly adds "allowManagedHooksOnly": true to the
	// Claude Code managed hook policy, so Claude Code runs only managed hooks
	// and a user or project hook cannot rewrite tool input (updatedInput)
	// after DefenseClaw inspected it. The Windows standalone lifecycle sets
	// it when the claudecode machine policy is managed_hooks_only: enforce
	// (the default), as the Unix drop-in does. The Secure Client profile and
	// per-user installs leave it false, so their policy bytes are unchanged.
	ClaudeAllowManagedHooksOnly bool
	// WorkspaceDir is the project/workspace root for connectors whose
	// hook configuration is intentionally repository-scoped (for
	// example Copilot CLI's .github/hooks/*.json files). When empty,
	// connectors fall back to the process working directory.
	WorkspaceDir string
	// HermesProfiles are the Hermes named profiles (connectors.hermes.profiles,
	// sorted) the Hermes connector guards besides the default profile
	// (Preview, GitHub #1472). Empty keeps the default-profile connector.
	// Setup records what it applied (hermes-home-setup.json); Verify checks
	// the union of this list and that record, so a caller that leaves it
	// empty checks more homes, never fewer.
	HermesProfiles []string

	// HookFailMode is the hook outage mode supplied to setup
	// (cfg.EffectiveHookOutageFailModeForConnector, config.HookOutageFailMode).
	// A managed administrator may select open for an outage, and Secure
	// Client may default open. A per-user render records it as the mode its
	// hooks follow while the gateway is down (open in the default and
	// permissive tiers, closed in strict) and bakes closed for every other
	// failure. Profile-only callers may omit it; an empty or invalid value is
	// closed. DEFENSECLAW_STRICT_AVAILABILITY remains an unconditional
	// force-closed override in generated hooks.
	HookFailMode string

	// CodeASTScriptBodiesDisabled is the managed Windows runtime
	// generation's record that the code_ast lane is off
	// (enterprisehooks.CodeASTScriptBodiesDisabled). No rendered hook or
	// other install reads it.
	CodeASTScriptBodiesDisabled bool

	// PolicyTier is the connector's policy tier
	// (cfg.HookPolicyTierForConnector: strict, default or permissive). The
	// strict tier refuses agent settings that stop shell-form hooks from
	// running (hook_shell_env.go); the other tiers warn. Empty is default.
	PolicyTier string

	// SecureClientHookDelivery selects the Secure Client delivery contract
	// (#1163): an unset HookFailMode renders open and an explicit value wins
	// for every connector, Cursor included. Callers set it from
	// cfg.SecureClientIntegration() (the enterprise guardian from its
	// profile). Every other install leaves it false and keeps fail-closed hooks.
	SecureClientHookDelivery bool

	// GuardrailMode is the effective connector policy mode. Cursor uses it to
	// render blocking decisions in action and would-block decisions in observe.
	// Its standalone registration closes hook-process failure in both modes;
	// per-user hook failures stay closed.
	GuardrailMode string

	// HILTEnabled tells connectors with native approval surfaces to wire
	// their host approval delivery path. For OpenClaw this enables plugin
	// approval forwarding so approval prompts can reach chat-origin
	// sessions instead of living only in the native approval queue.
	HILTEnabled bool

	// InstallCodeGuard enables explicit, opt-in native Project CodeGuard
	// bootstrapping for connectors that have their own extension mechanism.
	// The sidecar default is false; CLI startup/init/setup must not flip it
	// implicitly. Server-side CodeGuard scanning remains independent from
	// native skill/rule/plugin installation.
	InstallCodeGuard bool

	// AgentVersion is the raw local agent CLI version observed by trusted
	// discovery (`<agent> --version`). HookProfile resolution treats this as
	// audit/debug input, normalizes it locally, and maps it to a deterministic
	// HookContract. Empty means "not probed"; it never implies latest.
	AgentVersion string

	// AgentExecutable is the absolute local agent binary selected by trusted
	// discovery. Connectors use it only for passive, bounded inspection of the
	// agent's own effective policy surface (for example Codex app-server's
	// configRequirements/read RPC). Keeping the selected path beside the
	// observed version prevents a stale or poisoned PATH entry from changing
	// which client Setup validates.
	AgentExecutable string

	// HookExecutable pins an independently trusted native hook launcher.
	// Managed policy deployment supplies its administrator-owned launcher.
	// Native Windows Setup also supplies the stable HookRuntime launcher during
	// maintenance so a quarantined/temporary gateway can reproduce the exact
	// Hermes command originally registered. Ordinary per-user setup leaves this
	// empty and resolves the packaged launcher through installed-state.
	HookExecutable string
	// RollbackTargetVersion is the release a rollback returns to (connector
	// prepare-rollback --to-version). The rollback converters write the hook
	// form that release owns (rel-1-0-10:GAP-0275); "" means unknown, which
	// gets the form every 1.0.x release owns.
	RollbackTargetVersion string

	// ClaudeSettingsOverride is the exact file path or inline JSON supplied to
	// Claude Code through --settings for the invocation being inspected. An
	// empty value means no command-line settings source is part of that
	// invocation. The passive guardian cannot infer flags for future processes;
	// callers validating a concrete launch must pass the value explicitly.
	// Test seam: no production caller sets it, so no product check covers
	// a --settings source.
	ClaudeSettingsOverride string

	// HookContractID optionally pins setup/profile resolution to a specific
	// known contract. A non-empty value that does not match the resolved
	// contract marks the profile incompatible instead of silently using a
	// different hook surface.
	HookContractID string

	// GOOS is the operating system the agent runs on when that is not this
	// host, such as "linux" for a harness inside an OpenShell sandbox.
	// HookProfile then resolves hook contracts and OS-specific profile
	// surfaces for it instead of runtime.GOOS. Empty means this host. Setup
	// and hook-writing paths ignore it: they always configure this host.
	GOOS string

	// CodexEnforcement signals that the operator turned on hard
	// enforcement for the codex connector (see avarice F-0681).
	// When true, an empty HookFailMode upgrades to "closed" instead
	// of using the legacy "open" default — without overriding an
	// explicit operator-supplied value.
	CodexEnforcement bool

	// ClaudeCodeEnforcement is the parallel flag for claudecode.
	ClaudeCodeEnforcement bool

	// AcceptPriorReleaseRender makes a read-only verification accept the render
	// an earlier release wrote of a Windows awaited hook bridge (the
	// Constrained Language fallback end of legacyWindowsAwaitedHookCommand) as
	// the current one, where a connector's registration is compared with its
	// render. Only the Windows enterprise guardian sets it, to prove that a
	// signed-out account's only difference from this release is the render of
	// an earlier one (GAP-0980). It never reaches a write.
	AcceptPriorReleaseRender bool
	// ManagedTargetSID is set only by the Windows enterprise guardian when it
	// sets up or verifies one per-user target: the target account's SID.
	// Custody checks then trust that account the way they trust the current
	// user under its own token (the guardian verifies signed-out users
	// without one), and setup never launches the user's agent executable
	// from the guardian process. Empty everywhere else.
	ManagedTargetSID string

	// FailedSetupFailClosed is set on the Teardown that rolls back a Setup
	// the gateway could not finish for a fail-closed connector. The connector
	// is still configured, so a cached hook path keeps blocking and names the
	// failed start instead of exiting 0 unguarded (GAP-0367).
	FailedSetupFailClosed bool

	// SetupRollback is set on the Teardown that rolls back a Setup the
	// gateway could not finish. What tells the operator how to finish that
	// setup stays: the block to merge of the OpenClaw separate-user layout
	// (rel-1-0-10 GAP-0081). Every other teardown removes it (GAP-1130).
	SetupRollback bool

	// ClaudeManagedGuardTexts109 renders the managed Windows Claude Code guard
	// wrapper with the texts 1.0.9 Setup wrote instead of this release's
	// (rel-1-0-10 GAP-0119). The guardian's recorded-policy renders set it,
	// so a drop-in 1.0.9 published still reads as this deployment's and an
	// upgrade replaces it with the current form; without it the 1.0.10
	// guardian refused that drop-in as an unrecognized registered command and
	// every Setup /ensure upgrade from 1.0.9 ended 1603 (rel-1-0-10
	// GAP-1495). The standalone machine policy also sets it while the launch
	// folders are retired, so the 1.0.9 guardian of a rollback recognizes the
	// drop-in (GAP-1540). Remove when 1.0.9 stops being a supported upgrade
	// source and rollback target.
	ClaudeManagedGuardTexts109 bool

	// ReclaimOwnHooksOnly is set on the Teardown of a connector that is not
	// configured (the boot reclaim of an unguarded connector, connector
	// prune-orphans). The agent files are shared by every DefenseClaw data
	// folder of the account, and a connector that proves ownership per file
	// (Kiro, orphanedHookFiles) then removes only the entries that run one of
	// this install's exact commands, in the files that hold them, so another
	// install's live hooks stay (review P2 of rel-1-0-10 GAP-1092). The
	// teardown of a configured connector leaves it false.
	ReclaimOwnHooksOnly bool

	// ReportUnreadableResidue is set by `connector teardown` and `connector
	// verify`, the native steps of uninstall and of an operator's removal. A
	// leftover the connector cannot clean and that guards nothing fails them
	// and names the file to fix (Kiro: a file only a backup record names that
	// is not a JSON object, which Kiro cannot load either, rel-1-0-10
	// GAP-1298). The gateway's boot teardowns (guardrail disabled, a removed
	// connector, the lock-only orphan reconcile, the unguarded reclaim) leave
	// it false: they log the file and go on, as their failure came back on
	// every start until the file was fixed, and the boot reclaim finishes
	// the cleanup once it can be read (rel-1-0-10 GAP-1304).
	ReportUnreadableResidue bool

	// RollbackSavedDataDir is the saved data folder of the newer install a
	// rollback just left (`connector prune-orphans --rollback-backups-dir`,
	// which the installers run with that release's gateway after the data
	// swap). A connector that proves ownership of an account-wide command by
	// what a data folder holds (Kiro on Windows, kiroDataDirSetUpKiro) also
	// takes the proof from this folder: the install that set the connector
	// up is the one the rollback left, and the restored folder never held
	// it, so the hooks it left stayed after the rollback and Kiro failed
	// closed without its token (rel-1-0-10 GAP-1221). Empty everywhere else.
	RollbackSavedDataDir string
}

// ManagedHookPolicyProvider renders and verifies connector-owned settings for
// a vendor's administrator policy tier. It is deliberately separate from
// Setup: user-scoped configuration and machine-managed policy have different
// ownership, rollback, and precedence contracts.
type ManagedHookPolicyProvider interface {
	ManagedHookPolicy(SetupOpts) ([]byte, error)
	VerifyManagedHookPolicy([]byte, SetupOpts) error
}

// Connector is the contract every agent framework adapter implements.
type Connector interface {
	Name() string
	Description() string
	ToolInspectionMode() ToolInspectionMode
	SubprocessPolicy() SubprocessPolicy

	Setup(ctx context.Context, opts SetupOpts) error
	Teardown(ctx context.Context, opts SetupOpts) error

	Authenticate(r *http.Request) bool
	Route(r *http.Request, body []byte) (*ConnectorSignals, error)

	// SetCredentials injects the gateway token at sidecar
	// boot. Every connector must implement this so that a missing
	// implementation causes a compile-time error rather than a silent
	// runtime auth bypass via the old type-assertion path.
	SetCredentials(gatewayToken string)

	// VerifyClean checks that the connector's teardown left no stale
	// artifacts (hooks, env files, config patches, shims). Returns nil
	// when the agent framework's configuration is free of DefenseClaw
	// state; returns a descriptive error listing residual artifacts.
	// Called after Teardown and before a new connector's Setup to
	// guarantee a clean handoff.
	VerifyClean(opts SetupOpts) error
}

// HookEndpoint — optional, connectors that receive lifecycle events
// from agents declare which API path they need. The gateway registers
// the route dynamically at boot instead of hardcoding paths in api.go.
type HookEndpoint interface {
	HookAPIPath() string
}

// NotifyEndpoint is implemented by connectors that install an auxiliary
// notification bridge alongside their primary lifecycle hook. Keeping the
// path on the connector contract lets rotation readiness verify every scoped
// route without hard-coding connector identities in the CLI.
type NotifyEndpoint interface {
	NotifyAPIPath() string
}

// HookConfigStub describes the bytes + mode a connector wants written
// when its native hook config file is absent on a fresh target (the
// agent binary was never launched by this user, so its default config
// file doesn't exist yet). DefenseClaw is a customer endpoint product —
// fresh Macs where the user hasn't opened Cursor / launched Claude Code
// still need hooks wired at pkg-install time. Without a bootstrap the
// guardian's per-target Install would refuse with
// "hook config file missing" and enforcement never engages until the
// user happens to launch each agent once.
//
// The stub bytes must be the minimal-valid config the agent will
// accept unchanged. The connector's Setup() will subsequently patch
// the DefenseClaw-owned entries in — the stub is only enough for the
// installer's validateActivationSurfaces check to pass.
//
// Empty ContentPath signals "no bootstrap for this connector" — the
// installer falls back to the strict "must exist" precondition.
type HookConfigStub struct {
	ContentPath string      // absolute path (must be one HookConfigPathsForConnector returned)
	Contents    []byte      // minimal-valid config bytes
	Mode        os.FileMode // file mode after write (typically 0o600)
}

// HookConfigBootstrap is the optional Connector-side hook. When a
// connector implements it the installer calls DefaultHookConfigStub
// under withOwnerCredentials, so the stub is written as the target
// user with the correct uid/gid. Connectors that don't implement it
// fall back to whatever DefaultHookConfigStubForConnector resolves in
// the installer package (kept there so the three shipped connectors
// don't each need a near-identical method).
type HookConfigBootstrap interface {
	DefaultHookConfigStub(opts SetupOpts) HookConfigStub
}

// HookCapability describes the actual lifecycle hook controls a connector
// can exercise. This is intentionally surface-specific: native human approval
// is not inferred from a connector name, and "confirm" decisions must consult
// AskEvents before being rendered as an agent-native ask.
type HookCapability struct {
	CanBlock           bool     `json:"can_block"`
	CanAskNative       bool     `json:"can_ask_native"`
	AskEvents          []string `json:"ask_events,omitempty"`
	BlockEvents        []string `json:"block_events,omitempty"`
	SupportsFailClosed bool     `json:"supports_fail_closed"`
	Scope              string   `json:"scope"`
	ConfigPath         string   `json:"config_path,omitempty"`
}

// SurfaceCapability describes an installable/readable connector surface other
// than hook verdict delivery. These surfaces are deliberately modeled
// separately from enforcement/HILT so setup can install MCP servers, skills,
// rules, plugins, or agents without implying the connector can block or ask.
type SurfaceCapability struct {
	Supported       bool     `json:"supported"`
	Scope           string   `json:"scope,omitempty"`
	ConfigPaths     []string `json:"config_paths,omitempty"`
	ReadPaths       []string `json:"read_paths,omitempty"`
	WritePaths      []string `json:"write_paths,omitempty"`
	InstallTargets  []string `json:"install_targets,omitempty"`
	DiscoveryOnly   bool     `json:"discovery_only,omitempty"`
	RequiresOptIn   bool     `json:"requires_opt_in,omitempty"`
	SupportsBackup  bool     `json:"supports_backup,omitempty"`
	SupportsRestore bool     `json:"supports_restore,omitempty"`
	Notes           []string `json:"notes,omitempty"`
}

// SurfaceLocations is the resolved, on-this-machine path manifest for a
// connector surface. It is derived from SurfaceCapability and SetupOpts so
// diagnostics can distinguish static capability ("Cursor supports skills")
// from the concrete path being watched in this workspace.
type SurfaceLocations struct {
	Supported      bool     `json:"supported"`
	Scope          string   `json:"scope,omitempty"`
	ConfigPaths    []string `json:"config_paths,omitempty"`
	ReadPaths      []string `json:"read_paths,omitempty"`
	WritePaths     []string `json:"write_paths,omitempty"`
	InstallTargets []string `json:"install_targets,omitempty"`
	DiscoveryOnly  bool     `json:"discovery_only,omitempty"`
	RequiresOptIn  bool     `json:"requires_opt_in,omitempty"`
	Notes          []string `json:"notes,omitempty"`
}

// ConnectorLocations is the resolved connector path contract captured into
// hook_contract_lock.json and exposed by connector metadata. Static hook
// contracts say what protocol DefenseClaw supports; this manifest says where
// DefenseClaw installed hooks and where it will discover MCP servers, skills,
// plugins, rules, and agents for the selected workspace.
type ConnectorLocations struct {
	WorkspaceDir         string                      `json:"workspace_dir,omitempty"`
	HookConfigPaths      []string                    `json:"hook_config_paths,omitempty"`
	HookScriptPaths      []string                    `json:"hook_script_paths,omitempty"`
	TelemetryConfigPaths []string                    `json:"telemetry_config_paths,omitempty"`
	Surfaces             map[string]SurfaceLocations `json:"surfaces,omitempty"`
}

// CodeGuardCapability models native Project CodeGuard asset installation for
// a connector. Server-side CodeGuard scanning remains independent from this:
// these flags only describe optional skill/rule/plugin assets placed into the
// agent's own configuration directories.
type CodeGuardCapability struct {
	Supported      bool     `json:"supported"`
	InstallTargets []string `json:"install_targets,omitempty"`
	OptInOnly      bool     `json:"opt_in_only"`
	AutoInstall    bool     `json:"auto_install"`
	Idempotent     bool     `json:"idempotent"`
	ConflictSafe   bool     `json:"conflict_safe"`
	Notes          []string `json:"notes,omitempty"`
}

// TelemetryCapability advertises native and hook-generated telemetry channels
// for a connector. Native OTLP means the vendor CLI can emit OTLP directly to
// DefenseClaw; hook telemetry is synthesized by DefenseClaw hook handlers.
type TelemetryCapability struct {
	NativeOTLP       bool             `json:"native_otlp"`
	NativeSignals    []string         `json:"native_signals,omitempty"`
	HookSignals      []string         `json:"hook_signals,omitempty"`
	ConfigPaths      []string         `json:"config_paths,omitempty"`
	Env              []EnvRequirement `json:"env,omitempty"`
	AuthMode         string           `json:"auth_mode,omitempty"`
	EndpointTemplate string           `json:"endpoint_template,omitempty"`
	SourceModes      []string         `json:"source_modes,omitempty"`
	Notes            []string         `json:"notes,omitempty"`
}

// ACPCapability advertises whether a connector can run as an ACP agent or
// client. ACP is a transport boundary, not an executable registry: EntryPoint
// is descriptive argv selected from DefenseClaw's separately validated ACP
// catalog and is never executed through a shell.
type ACPCapability struct {
	Agent          bool     `json:"agent"`
	Client         bool     `json:"client"`
	Kind           string   `json:"kind,omitempty"`
	EntryPoint     []string `json:"entry_point,omitempty"`
	Support        string   `json:"support,omitempty"`
	GuardedBy      string   `json:"guarded_by,omitempty"`
	ProtocolSchema string   `json:"protocol_schema,omitempty"`
}

// ConnectorCapabilities is the first-class capability matrix used by setup,
// doctor, API metadata, and future installer flows. HookCapabilityProvider
// remains as a compatibility shim for the verdict mapper.
type ConnectorCapabilities struct {
	// LLMTrafficMode states whether DefenseClaw sits in the agent's LLM
	// data path ("proxy") or only attaches to lifecycle hooks
	// ("hooks-only"). It is the single honest signal for what a custom
	// provider actually does when bound to this connector: on a proxy
	// connector a custom provider can be the agent's enforced upstream
	// model; on a hooks-only connector it can only be DefenseClaw's
	// judge/aux model — the agent's own model traffic is never seen.
	LLMTrafficMode string              `json:"llm_traffic_mode"`
	Hooks          HookCapability      `json:"hooks"`
	MCP            SurfaceCapability   `json:"mcp"`
	Skills         SurfaceCapability   `json:"skills"`
	Rules          SurfaceCapability   `json:"rules"`
	Plugins        SurfaceCapability   `json:"plugins"`
	Agents         SurfaceCapability   `json:"agents"`
	CodeGuard      CodeGuardCapability `json:"codeguard"`
	Telemetry      TelemetryCapability `json:"telemetry"`
	ACP            ACPCapability       `json:"acp"`
}

func ACPAgentCapabilityForConnector(name string) ACPCapability {
	connectorName := normalizeConnectorName(name)
	for _, agent := range acpcatalog.BuiltinCatalog().Agents {
		if agent.ConnectorID != connectorName {
			continue
		}
		entryPoint := append([]string{agent.Command}, agent.Args...)
		return ACPCapability{
			Agent: true, Kind: agent.Kind, EntryPoint: entryPoint, Support: string(agent.Support),
			GuardedBy: "defenseclaw-acp", ProtocolSchema: acpcatalog.SchemaVersion,
		}
	}
	return ACPCapability{}
}

// LLMTrafficModeProxy / LLMTrafficModeHooksOnly are the two values of
// ConnectorCapabilities.LLMTrafficMode.
const (
	LLMTrafficModeProxy     = "proxy"
	LLMTrafficModeHooksOnly = "hooks-only"
)

// LLMTrafficModeForConnector returns the traffic mode for a connector
// name: "proxy" for the proxy/chat connectors (OpenClaw, ZeptoClaw)
// that interpose on the LLM data path on this host, "hooks-only" for every
// hook connector and for OpenClaw in native mode (Windows). This is the authoritative classifier the API and CLI use
// to describe custom-provider enforcement per connector.
func LLMTrafficModeForConnector(name string) string {
	if UsesGuardrailProxy(normalizeConnectorName(name)) {
		return LLMTrafficModeProxy
	}
	return LLMTrafficModeHooksOnly
}

// ConnectorCapabilityProvider — optional, connectors that can describe their
// installable/readable local surfaces implement this richer matrix.
type ConnectorCapabilityProvider interface {
	Capabilities(opts SetupOpts) ConnectorCapabilities
}

// HookCapabilityProvider — optional, connectors that install native agent
// hooks expose their exact action/approval surface here. The gateway decision
// mapper uses this matrix to avoid treating unsupported "confirm" verdicts as
// native HITL.
type HookCapabilityProvider interface {
	HookCapabilities(opts SetupOpts) HookCapability
}

// ContentEnvelope is the one nested payload object a connector puts hook
// content in, with the field inside it that holds each event's content.
type ContentEnvelope struct {
	// Key is the payload key of the nested object, "" for none.
	Key string
	// Fields maps a hook event name, as the agent sends it, to the one
	// field inside Key that holds the event's content.
	Fields map[string]string
}

// Field returns the envelope field holding event's content, "" when the
// envelope declares none for it.
func (e ContentEnvelope) Field(event string) string {
	if e.Key == "" {
		return ""
	}
	return e.Fields[strings.TrimSpace(event)]
}

func (e ContentEnvelope) clone() ContentEnvelope {
	if e.Key == "" {
		return ContentEnvelope{}
	}
	return ContentEnvelope{Key: e.Key, Fields: maps.Clone(e.Fields)}
}

// HookProfile is the declarative description a connector returns to
// the unified hook collector. handleAgentHook is the sole entry point
// for every connector hook route; connector-specific differences live
// behind HookProfile callbacks and the gateway-side profile-runtime
// registry. The HookProfile fields drive route registration
// (HookAPIPath), trace-propagation (SupportsTraceparent), native OTLP
// shape (NativeOTLP), versioned hook contracts, and the declarative
// Decode / MapVerdict / Respond callbacks the connector-side tooling
// can read without depending on gateway-private request types.
//
// Fields:
//
//   - Name: the connector's short name (matches Connector.Name()).
//   - Capabilities: existing HookCapability (CanBlock, CanAskNative, AskEvents).
//   - SupportsTraceparent: true when the connector's hook scripts forward
//     W3C traceparent / tracestate headers from DEFENSECLAW_TRACEPARENT. The
//     gateway uses this to decide whether to expect a propagated trace
//     context vs. mint a fresh root span. v6-managed hooks set this true.
//   - NativeOTLP: optional descriptor for the connector's native OTLP
//     emission. nil on host Codex and Claude Code installs because their
//     native exporters cannot verify the loopback listener's owner. Their
//     isolated sandbox renderers keep a private native receiver.
//   - Decode: optional decoder for connector-specific event/content/tool
//     wire shape. Identity fields returned by Decode are advisory only and
//     MUST NOT override Correlation bindings; the gateway accepts correlation
//     identity exclusively from the resolved versioned CorrelationSpec.
//     nil = caller uses the generic content decoder.
//   - MapVerdict: optional verdict mapper for connectors whose mode →
//     action translation deviates from the generic mapHookAction (codex
//     never enforces alert; claudecode's "can enforce" gate covers
//     non-blockable events with rawAction=block + wouldBlock=true). nil =
//     caller uses mapHookAction directly.
//   - Respond: optional response shaper that produces the connector-
//     specific top-level output map plus its JSON field name
//     ("hook_output", "codex_output", "claude_code_output"). nil =
//     caller uses hookOutputFor and the "hook_output" field.
type HookProfile struct {
	Name                string
	Capabilities        HookCapability
	SupportsTraceparent bool
	NativeOTLP          *NativeOTLPSpec
	// Correlation is the versioned, connector-scoped identity map used by
	// the unified hook normalizer. A zero/unknown profile intentionally falls
	// back to exact canonical keys only; it never enables vendor-field
	// guessing. ConnectorInstanceID is setup/authentication-owned and is not
	// part of this payload mapping.
	Correlation             CorrelationSpec
	ContractID              string
	HookScriptVersion       string
	HookConfigPathTemplates []string
	ResponseFieldName       string
	SupportedEvents         []string
	AIDSurfaces             []string
	// AIDWireVersion is the resolved contract's AID encoding; empty when no
	// contract resolved or the contract sends nothing to AID.
	AIDWireVersion         string
	AgentVersion           string
	NormalizedAgentVersion string
	CompatibilityStatus    string
	CompatibilityReason    string
	// ToolCallLifecycle is the resolved, versioned routing and trust contract
	// for structured tool proposals, result content, and lifecycle audit
	// events. A zero value means the experimental stateful path is disabled.
	ToolCallLifecycle ToolCallLifecycleContract

	// ContentEnvelope names the one nested payload object this connector
	// puts inspectable content in (Hermes: the prompt, tool result and
	// model response under "extra"). When every top-level content lookup
	// misses, the generic decoder reads exactly the one field the
	// envelope declares for the event, never a recursive scan or a
	// shared key list: tool inputs and results carry attacker-influenced
	// nested JSON, and one Hermes event carries several text fields
	// (post_llm_call has both user_message and assistant_response). Zero
	// for flat-payload connectors, which never take that path.
	ContentEnvelope ContentEnvelope

	// DecodeToolArgs extracts the exact structured tool-argument value from
	// the original request body when a connector nests it outside the shared
	// hook vocabulary. The callback must return a valid JSON object or nil. A
	// non-nil callback owns the projection completely: a nil result means the
	// connector envelope was absent or ambiguous, and the gateway normalizes it
	// to an empty object rather than treating the opaque payload as arguments.
	DecodeToolArgs func(rawPayload []byte) json.RawMessage

	// Profile-driven dispatch callbacks. All optional — the
	// unified dispatch helper consults these fields when present
	// (codex / claudecode set them today); generic connectors leave
	// them nil and the unified handler falls through to the inlined
	// generic evaluator.
	Decode     func(payload map[string]interface{}) HookProfileRequest
	MapVerdict func(in HookVerdictInput) HookVerdictOutput
	Respond    func(in HookRespondInput) HookRespondOutput
}

// ExperimentalToolLifecycleEligible reports whether the resolved upstream
// schema is trusted for stateful enforcement. Unversioned connectors use their
// explicitly reviewed default contract; a known version mismatch never does.
func (profile HookProfile) ExperimentalToolLifecycleEligible() bool {
	if profile.ToolCallLifecycle.Version != ToolCallLifecycleContractVersion {
		return false
	}
	switch profile.CompatibilityStatus {
	case HookCompatibilityKnown, HookCompatibilityUnversioned:
		return true
	default:
		return false
	}
}

// HookProfileRequest is the shared representation of a decoded hook
// request used by the unified collector. Connector-specific payload
// fields (codex's tool_response, claudecode's permission_mode,
// command_args, etc.) live in Payload so connector-aware evaluators
// can recover them without forcing the unified handler to know about
// every vendor schema.
//
// Decode implementations MUST populate at least HookEventName and
// Payload; other fields are populated when the corresponding payload
// keys are present. The unified collector treats empty fields as
// "not provided" and falls back to generic-extraction helpers.
type HookProfileRequest struct {
	ConnectorName             string
	HookEventName             string
	SemanticEventID           string
	LogicalEventID            string
	ConnectorInstanceID       string
	SessionID                 string
	ThreadID                  string
	TurnID                    string
	MessageID                 string
	AgentID                   string
	AgentName                 string
	AgentType                 string
	RootAgentID               string
	ParentAgentID             string
	ChildAgentID              string
	RootSessionID             string
	ParentSessionID           string
	ChildSessionID            string
	ToolInvocationID          string
	ModelRequestID            string
	ModelResponseID           string
	SourceEventID             string
	SourceSequence            string
	SourceTimestamp           string
	SourceNamespace           string
	SourceIDKind              string
	ExecutionID               string
	StepID                    string
	CorrelationProfileVersion CorrelationProfileVersion
	CorrelationCompleteness   CorrelationCompleteness
	CorrelationSurface        CorrelationSurface
	CorrelationOrigins        map[CorrelationTarget]CorrelationOrigin
	CorrelationValues         map[CorrelationTarget]CorrelationValue
	CorrelationIdentifiers    []CorrelationValue
	SuppressCorrelationEmit   bool
	CWD                       string
	ToolName                  string
	// ToolNameIsLabel marks ToolName as a placeholder the decoder filled in
	// for logs and spans because the payload named no tool.
	ToolNameIsLabel bool
	ToolArgs        json.RawMessage
	// ToolArgsAuthoritative distinguishes a deliberately empty/fail-closed
	// connector projection from a decoder that does not own tool arguments.
	ToolArgsAuthoritative bool
	// ToolCallUnparsed is set by a decoder that owns the tool call when the
	// payload holds no tool call it can read (no name or no argument
	// object). A tool-call event with it set is refused: an unread call
	// cannot be shown safe (fail closed, GAP-0337).
	ToolCallUnparsed bool
	Content          string
	Direction        string
	Model            string
	Payload          map[string]interface{}
	// ManagedWatch is set on a managed (service-account) gateway: the watch
	// paths of a Claude Code answer belong to the verified caller, never to
	// the gateway service account (GAP-0066). WatchHome is that caller's
	// home, empty when it could not be resolved (no home paths then), and
	// WatchCWD the caller project the watch paths name.
	ManagedWatch bool
	WatchHome    string
	WatchCWD     string
}

// HookVerdictInput is the mode-mapping context fed to a profile's
// MapVerdict. RawAction is the normalized upstream verdict
// ("allow", "block", "alert", "confirm"), Event is the hook event
// name, Mode is the connector-resolved guardrail mode
// ("observe" or "action"), Caps is the connector's hook capability
// matrix, and Payload is the original hook payload when an event's
// enforceability depends on request metadata. MapVerdict returns the
// final action plus a would_block flag.
type HookVerdictInput struct {
	RawAction string
	Event     string
	Mode      string
	Caps      HookCapability
	Payload   map[string]interface{}
}

// HookVerdictOutput is MapVerdict's return value. Action is the
// final agent-visible decision ("allow", "block", "alert",
// "confirm"); WouldBlock is true when the mapping demoted a block
// because the connector cannot enforce on this event/mode.
type HookVerdictOutput struct {
	Action     string
	WouldBlock bool
}

// HookRespondInput carries the rendered verdict and surrounding
// context a profile's Respond uses to build the connector-specific
// top-level output map. Tool / event / mode are duplicated from the
// request so Respond does not need to keep a pointer to the original
// HookProfileRequest.
type HookRespondInput struct {
	Req               HookProfileRequest
	Action            string
	RawAction         string
	Reason            string
	AdditionalContext string
	Caps              HookCapability
}

// HookRespondOutput is Respond's return value. FieldName is the JSON
// field name of the output map in the final response body
// ("hook_output", "codex_output", "claude_code_output"). Output is
// the map itself; a nil map means "omit the field entirely" (matches
// the existing omitempty behavior on agentHookResponse.HookOutput).
type HookRespondOutput struct {
	FieldName string
	Output    map[string]interface{}
}

// HookProfileProvider — optional, connectors that participate in the
// unified hook collector declare their profile here. Connectors that do
// not implement this interface continue to flow through the legacy
// per-connector handlers and the HookCapabilityProvider path; the unified
// collector falls back to a zero-value profile for them.
type HookProfileProvider interface {
	HookProfile(opts SetupOpts) HookProfile
}

// AllowedHostsProvider — optional. Connectors that depend on
// connector-specific upstream hostnames (e.g. ZeptoClaw → openrouter.ai
// when the user has BYOK'd against OpenRouter; Codex → its update
// channel) implement this so the firewall default-deny config can
// fold them into the allow-list at boot. Without it,
// firewall.DefaultFirewallConfig only knows the OpenClaw / OpenAI /
// Anthropic baseline and a ZeptoClaw user gets every chat blocked
// at L4. The list returned here is treated as additive over the
// firewall's static defaults — connectors should not return their
// only required host (api.openai.com, api.anthropic.com) since
// those are already in the static list. See S3.3 / F26.
//
// Hostnames must be plain DNS names (no scheme, no path, no
// wildcards). The firewall layer does its own validation; returning
// an invalid host is logged and that host is dropped.
type AllowedHostsProvider interface {
	AllowedHosts() []string
}

// ComponentScanner — optional, connectors that support scanning
// agent-specific skills, plugins, MCP servers implement this.
type ComponentScanner interface {
	ComponentTargets(cwd string) map[string][]string
	SupportsComponentScanning() bool
}

// StopScanner — optional, connectors that scan git-changed files
// at session stop implement this.
type StopScanner interface {
	SupportsStopScan() bool
}

// AgentPaths describes the on-disk filesystem footprint that a
// connector touches at Setup/Teardown time. It is informational
// metadata used by the CLI / `defenseclaw doctor` / install.sh to:
//
//   - preview what files Setup will modify before the operator runs it
//   - audit what Teardown is responsible for removing
//   - surface a friendlier "you need write access to <list>" error
//     than letting Setup fail mid-write
//
// All paths are absolute. Empty slices are valid (a connector may have
// no patched files, e.g. a pure proxy connector with no on-disk
// integration).
type AgentPaths struct {
	// PatchedFiles are agent-owned files DefenseClaw modifies in
	// place during Setup and restores during Teardown (e.g.
	// ~/.codex/config.toml, ~/.zeptoclaw/config.json,
	// ~/.claude/settings.json, ~/.openclaw/openclaw.json).
	PatchedFiles []string

	// BackupFiles are DefenseClaw-owned files written under
	// opts.DataDir at Setup so Teardown can restore PatchedFiles.
	// Clobbering these strands the user — they should be excluded
	// from any cleanup that isn't a full Teardown.
	BackupFiles []string

	// HookScripts are executable scripts written under
	// <opts.DataDir>/hooks/ at Setup that the agent invokes at
	// runtime (PreToolUse, PostToolUse, etc.). Path semantics match
	// PatchedFiles.
	HookScripts []string

	// GeneratedFiles are DefenseClaw-owned non-executable files written
	// under opts.DataDir at Setup time that are not backups. They are
	// declared separately so privileged enterprise repair can preflight
	// an existing file before writing through it.
	GeneratedFiles []string

	// GeneratedExecutables are DefenseClaw-owned executable files written
	// under opts.DataDir at Setup time that are not native hook scripts
	// under hooks/. For example Codex's notify bridge is invoked by
	// Codex's notify integration, not by the hook event bus, but still
	// carries hook credentials and must be preflighted/hardened.
	GeneratedExecutables []string

	// CreatedDirs are directories the connector creates and owns
	// (e.g. ~/.openclaw/extensions/defenseclaw/). Distinct from
	// PatchedFiles because the entire directory is owned by
	// DefenseClaw, not just edited.
	CreatedDirs []string
}

// AgentPathProvider — optional, connectors that touch on-disk agent
// configuration expose the paths they will patch / back up / write
// here. This is metadata only: implementing it does not change
// Setup/Teardown behavior, it just makes the connector inspectable
// before / after those phases run. Unimplemented = "unknown
// footprint" (the CLI falls back to a generic warning).
type AgentPathProvider interface {
	AgentPaths(opts SetupOpts) AgentPaths
}

// EnvScope describes where an environment variable needs to be set
// for the connector's routing to take effect. DefenseClaw never
// writes to user shell rc files; this enum is documentation for the
// operator surfaced by `defenseclaw doctor`.
type EnvScope string

const (
	// EnvScopeProcess — variable must be set in the agent's process
	// env at launch time. The connector typically achieves this by
	// patching an agent-specific config file that the agent reads at
	// startup (e.g. config.toml for codex), so the operator usually
	// does not need to do anything.
	EnvScopeProcess EnvScope = "process"
	// EnvScopeShell — variable must be set in the user's shell rc.
	// DefenseClaw will not write the rc file; the operator must do
	// it manually. Surfaced as a doctor warning when unset.
	EnvScopeShell EnvScope = "shell"
	// EnvScopeNone — no env var required (native binary configured
	// entirely via on-disk config files).
	EnvScopeNone EnvScope = "none"
)

// EnvRequirement describes a single env var the connector relies on
// for the agent → proxy hop to work. It is informational metadata
// surfaced by the CLI; a connector that needs no env vars implements
// EnvRequirementsProvider returning an empty slice.
type EnvRequirement struct {
	// Name of the env var, e.g. "ANTHROPIC_BASE_URL".
	Name string
	// Scope describes where the var needs to be set.
	Scope EnvScope
	// Required is true when the connector cannot route the agent
	// through the proxy without this var. False = ergonomic
	// (e.g. helps debugging) but not required for routing.
	Required bool
	// Description explains why the var matters and how the
	// connector uses it. Surfaced verbatim by `defenseclaw doctor`.
	Description string
}

// EnvRequirementsProvider — optional, connectors that depend on env
// vars (or document the absence of any) implement this so the CLI
// can surface clear preflight diagnostics.
type EnvRequirementsProvider interface {
	RequiredEnv() []EnvRequirement
}

// HookScriptProvider — optional, connectors that own one or more
// hook scripts at runtime expose their absolute on-disk paths here.
// This is a thin convenience wrapper over AgentPaths.HookScripts so a
// connector can advertise hook scripts without committing to the
// rest of the AgentPaths shape.
type HookScriptProvider interface {
	HookScripts(opts SetupOpts) []string
}

// HookRuntimeArtifactProvider is implemented by connectors whose installed
// hook runtime is not made up of the generic shell scripts. The returned
// absolute paths are persisted in the hook-contract lock and hashed for drift
// detection. This keeps policy modules, import shims, and similar runtime
// artifacts visible to doctor without asking the generic hook writer to own
// them.
type HookRuntimeArtifactProvider interface {
	HookRuntimeArtifacts(opts SetupOpts) []string
}

// HookScriptOwner — plan C2 / S2.5: optional, connectors that own a
// per-vendor hook template implement this to advertise the BASENAMES
// (not absolute paths) of the scripts they need written into hookDir.
// Used by WriteHookScriptsForConnector to collect the union of
// generic + per-connector scripts without consulting a package-level
// map. A connector that does not own any vendor hook (openclaw,
// zeptoclaw) should NOT implement this interface — the empty case
// flows through the no-extra-scripts branch.
//
// The returned slice MUST contain only base filenames, no path
// separators; the embed FS at hooks/<name> is the single source of
// truth for the file body. Returning a name that doesn't exist in
// the embed FS produces an explicit error at write time so a typo
// never silently no-ops.
type HookScriptOwner interface {
	HookScriptNames(opts SetupOpts) []string
}

// HookConfigReferenceOwner is implemented by connectors whose managed hook
// runtime is a policy module or other non-shell artifact. The returned values
// are exact references written into the connector's native config and are used
// by the enterprise guardian to verify and repair that integration without
// pretending the connector owns a shell script.
type HookConfigReferenceOwner interface {
	HookConfigReferenceNeedles(opts SetupOpts) []string
}

// HookRollbackConverter is implemented by a connector whose hook entries have
// a shape that an earlier release's teardown does not own. The installers run
// it through 'defenseclaw-gateway connector prepare-rollback' before a
// rollback restores an older install, so that release's uninstall still
// removes them. It returns how many entries it rewrote. See the hook-shape
// compatibility rule next to the Claude Code launcher guard (GAP-1284).
type HookRollbackConverter interface {
	ConvertHooksForRollback(opts SetupOpts) (int, error)
}

// HookRollbackRestorer reverses only an authenticated conversion when a
// rollback aborts while this release still owns the installation. It must not
// run Setup or change connector selection or credentials.
type HookRollbackRestorer interface {
	RestoreHooksAfterRollback(opts SetupOpts) (int, error)
}

// ScopedHookTokenRequirement is implemented by connector runtimes that depend
// on a connector-scoped bearer credential. Such connectors must fail setup if
// the least-privilege sidecar cannot be established; they may never fall back
// to exposing the gateway master token to a host-agent runtime.
type ScopedHookTokenRequirement interface {
	RequiresScopedHookToken() bool
}

// ManagedPluginArtifactOwner identifies connector-managed plugin files that
// host agents auto-load directly. Unlike shell hooks, these artifacts are
// owner-readable policy/config files: they may be absent before first install,
// remain mode 0600 as DefenseClaw-owned policy bridges, and are exclusively
// written by DefenseClaw. Scoped credentials live in separate sidecars.
type ManagedPluginArtifactOwner interface {
	ManagedPluginArtifacts(opts SetupOpts) []string
}

// BundledPluginChecker is implemented by connectors that install DefenseClaw's
// own plugin into the agent's plugin directory (OpenClaw). The install watcher
// skips scanning that plugin while it is byte-identical to the shipped copy.
type BundledPluginChecker interface {
	IsBundledPlugin(path string) bool
	// BundledPluginDir is where Setup writes that plugin. Setup rewrites it on
	// every gateway start, so a stale copy there is about to be replaced.
	BundledPluginDir() string
}

// ManagedPluginArtifacts returns the connector's auto-loaded managed plugin
// files, if any. The normalized list lets privileged installers distinguish a
// plugin artifact from an executable hook even when legacy AgentPaths reports
// the same file in HookScripts for lifecycle compatibility.
func ManagedPluginArtifacts(conn Connector, opts SetupOpts) []string {
	if conn == nil {
		return nil
	}
	owner, ok := conn.(ManagedPluginArtifactOwner)
	if !ok {
		return nil
	}
	return uniqueNonEmptyStrings(owner.ManagedPluginArtifacts(opts))
}

// RequiresScopedHookToken reports whether conn must have a connector-scoped
// credential before its managed runtime can be installed.
func RequiresScopedHookToken(conn Connector) bool {
	requirement, ok := conn.(ScopedHookTokenRequirement)
	return ok && requirement.RequiresScopedHookToken()
}

// OwnsManagedHookRuntime reports whether the enterprise guardian can install
// and verify this connector's native enforcement surface.
func OwnsManagedHookRuntime(conn Connector) bool {
	if conn == nil {
		return false
	}
	if _, ok := conn.(HookScriptOwner); ok {
		return true
	}
	_, ok := conn.(HookConfigReferenceOwner)
	return ok
}

// ProviderProbe — optional, connectors that can self-diagnose whether
// at least one usable upstream provider is configured implement this.
// The sidecar boot path calls HasUsableProviders() right after Setup
// and refuses to start (returns an error from Run) when count == 0,
// preventing the gateway from accepting traffic with no LLM upstream
// to forward to (S0.12 / plan A4).
//
// Implementations must be cheap (no network I/O, no blocking).
// Returning a non-nil error short-circuits the count check and is
// logged as the boot-time refusal reason.
//
// The cfg.Guardrail.AllowEmptyProviders flag bypasses the refusal —
// CI test harnesses that intentionally run with stub upstreams opt
// in via that flag.
type ProviderProbe interface {
	HasUsableProviders() (count int, err error)
}
