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

package config

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// OpenShell sandbox profiles, from loosest to strictest. They name the
// network posture the policy renderer produces: open (DefenseClaw egress proxy
// allow-by-default with the blocklist), balanced (proxy allowlist, triaged
// approvals) and strict (provider hosts only, manual approvals).
const (
	OpenShellProfileOpen     = "open"
	OpenShellProfileBalanced = "balanced"
	OpenShellProfileStrict   = "strict"
)

// Workspace modes: the live bind mount of the launch folder, or a sanitized
// copy that comes back as a patch or branch.
const (
	OpenShellWorkdirMount = "mount"
	OpenShellWorkdirCopy  = "copy"
)

// What `sandbox run` does with the agent's changes when the session ends.
const (
	OpenShellOnExitAsk  = "ask"
	OpenShellOnExitKeep = "keep"
	OpenShellOnExitUndo = "undo"
)

// Egress blocklist feed selectors for sandbox.egress.feed.
const (
	OpenShellFeedBuiltin = "builtin"
	OpenShellFeedNone    = "none"
)

// How a sandbox receives its ingress binding token: as an OpenShell provider
// credential (the agent only ever sees a placeholder) or as a plain env var.
const (
	OpenShellTokenDeliveryProvider = "provider"
	OpenShellTokenDeliveryEnv      = "env"
)

// The model credential a sandbox run shares (sandbox.llm, and `sandbox run
// --llm`, which overrides it for one run): auto takes the first one found for
// the harness, none shares none, and a provider shares that one only.
const (
	OpenShellLLMAuto        = "auto"
	OpenShellLLMNone        = "none"
	OpenShellLLMAnthropic   = "anthropic"
	OpenShellLLMClaudeOAuth = "claude-oauth"
	OpenShellLLMOpenAI      = "openai"
	OpenShellLLMBedrock     = "bedrock"
	OpenShellLLMGemini      = "gemini"
)

// OpenShellLLMChoices are the values sandbox.llm and `sandbox run --llm`
// take.
var OpenShellLLMChoices = []string{
	OpenShellLLMAuto, OpenShellLLMNone, OpenShellLLMAnthropic, OpenShellLLMClaudeOAuth,
	OpenShellLLMOpenAI, OpenShellLLMBedrock, OpenShellLLMGemini,
}

// Loader defaults for the openshell section. Keys the sandbox policy pack
// governs (profile, yolo, workdir mode, upload caps, egress lists, MCP import)
// have no loader default: an unset key inherits the pack's value.
const (
	DefaultOpenShellBinary             = "openshell"
	DefaultOpenShellApprovalDebounceMs = 3000
	DefaultOpenShellGitDepth           = 200
	DefaultOpenShellOnExit             = OpenShellOnExitAsk
	DefaultOpenShellTokenDelivery      = OpenShellTokenDeliveryProvider
	DefaultOpenShellLLM                = OpenShellLLMAuto
	// DefaultOpenShellUndoIgnoredMaxMB caps the copies of
	// sandbox.workdir.undo_ignored, in MiB.
	DefaultOpenShellUndoIgnoredMaxMB = 500
	// DefaultOpenShellPackDirName is the directory under <policy_dir> that
	// holds custom sandbox policy packs (<name>/pack.yaml), mirroring the
	// repository's policies/sandbox layout.
	DefaultOpenShellPackDirName = "sandbox"
)

// DefaultOpenShellUndoIgnoredDirs are the directories
// sandbox.workdir.undo_ignored keeps a copy of when it names none: the
// installed-package directories whose files run on this machine.
var DefaultOpenShellUndoIgnoredDirs = []string{"node_modules", ".venv", "venv"}

// OpenShellLockableKeys are the openshell keys an administrator can list in
// openshell.admin.locked so `sandbox run` flags cannot loosen them.
var OpenShellLockableKeys = []string{
	"mcp.host_ports",
	"mcp.import",
	"pack",
	"profile",
	"resources",
	"workdir.mode",
	"workdir.unmask",
	"yolo",
}

// SandboxConfig is the sandbox block (`defenseclaw sandbox …`): the keys
// every sandbox backend shares, with each backend's own keys one level
// down. config_version 10 writes it as sandbox:; an older document's
// openshell: block is mapped onto it in memory when it is read
// (MapLegacySandboxSource), so the model is the same for every version.
//
// The sandbox posture is layered: the selected policy pack supplies every
// default, the keys below override it, `sandbox run` flags override those, and
// Admin clamps the result (see internal/sandbox/packs). Pack-governed keys
// therefore stay unset (empty, zero, or nil) unless the operator sets them.
//
// The legacy openshell-sandbox (0.0.x) sub-keys policy_dir, mode, version,
// sandbox_home, auto_pair and host_networking are still accepted by the v8
// schema (a 0.8.x config holds them) and ignored. The config_version 9
// migration drops all six and resets the addresses a standalone install
// pointed at its sandbox's veth link (migrateRetiredStandaloneSandbox).
type SandboxConfig struct {
	// Enabled turns on the sandbox ingress and egress listeners and the
	// sandbox API. Off by default.
	Enabled bool `mapstructure:"enabled" yaml:"enabled,omitempty"`
	// Backend is the sandbox backend new sandboxes use (a name of
	// sandboxbackend; `--backend` overrides it per command). A
	// config_version 9 file has none: it is OpenShell.
	Backend string `mapstructure:"backend" yaml:"backend,omitempty"`
	// IngressPort is the sandbox hook ingress listener; 0 means api_port+1.
	// Every backend's hooks post to it.
	IngressPort int `mapstructure:"ingress_port" yaml:"ingress_port,omitempty"`
	// Pack selects the sandbox policy pack: a built-in name (open, balanced,
	// strict), a custom pack name under PackDir, or an absolute path to a
	// pack.yaml or its directory. Empty selects the default pack (open).
	Pack string `mapstructure:"pack" yaml:"pack,omitempty"`
	// PackDir holds custom packs as <name>/pack.yaml: an absolute path or one
	// starting with "~/" (the v8 schema refuses a relative one, which the pack
	// loader would refuse for every custom pack name). Defaults to
	// <data_dir>/policies/sandbox; an explicit empty value means no custom
	// packs.
	PackDir string `mapstructure:"pack_dir" yaml:"pack_dir,omitempty"`
	// Profile overrides the pack's network profile (open|balanced|strict).
	Profile string `mapstructure:"profile" yaml:"profile,omitempty"`
	// Yolo overrides the pack's skip-permissions default for the harness.
	Yolo *bool `mapstructure:"yolo" yaml:"yolo,omitempty"`
	// LLM is the model credential a run shares with its sandbox
	// (OpenShellLLMChoices): the default of `sandbox run --llm`, so the runs
	// the shell wrappers, the TUI and the macOS app start, which pass no
	// --llm, take it too. Empty means auto.
	LLM       string                 `mapstructure:"llm" yaml:"llm,omitempty"`
	Workdir   SandboxWorkdirConfig   `mapstructure:"workdir"   yaml:"workdir,omitempty"`
	Egress    SandboxEgressConfig    `mapstructure:"egress"    yaml:"egress,omitempty"`
	Approvals SandboxApprovalsConfig `mapstructure:"approvals" yaml:"approvals,omitempty"`
	Vault     SandboxVaultConfig     `mapstructure:"vault"     yaml:"vault,omitempty"`
	Resources SandboxResourcesConfig `mapstructure:"resources" yaml:"resources,omitempty"`
	Harnesses []string               `mapstructure:"harnesses" yaml:"harnesses,omitempty"`
	Wrappers  []string               `mapstructure:"wrappers"  yaml:"wrappers,omitempty"`
	MCP       SandboxMCPConfig       `mapstructure:"mcp"       yaml:"mcp,omitempty"`
	// Admin holds the administrator's constraints. In managed_enterprise the
	// config file is administrator-owned and Admin is authoritative;
	// elsewhere it is still enforced, but the user owns the file.
	Admin SandboxAdminConfig `mapstructure:"admin" yaml:"admin,omitempty"`
	// OpenShell holds the keys only the NVIDIA OpenShell 0.1.x backend reads
	// (sandbox.openshell).
	OpenShell SandboxOpenShellConfig `mapstructure:"openshell" yaml:"openshell,omitempty"`
	// Box holds the keys only the Strands Box backend reads. These keys have
	// no config_version 9 representation.
	Box SandboxBoxConfig `mapstructure:"box" yaml:"box,omitempty"`
}

// SandboxBoxConfig is sandbox.box in a config_version 10 document. Neither
// the configured binary nor the data dir grants an agent access by itself:
// setup and every launch verify the release pin and private path boundaries.
type SandboxBoxConfig struct {
	Binary      string                      `mapstructure:"binary" yaml:"binary,omitempty"`
	DataDir     string                      `mapstructure:"data_dir" yaml:"data_dir,omitempty"`
	DecisionLog SandboxBoxDecisionLogConfig `mapstructure:"decision_log" yaml:"decision_log,omitempty"`
}

// SandboxBoxDecisionLogConfig controls optional Box allow records; denies
// are always recorded and cannot be switched off.
type SandboxBoxDecisionLogConfig struct {
	Allows bool `mapstructure:"allows" yaml:"allows,omitempty"`
}

// SandboxOpenShellConfig is sandbox.openshell: the keys only the OpenShell
// backend reads. config_version 9 held them directly under openshell:.
type SandboxOpenShellConfig struct {
	// Binary is the upstream `openshell` CLI used for terminal attach, file
	// transfer, port forwarding and gateway registration: a command name
	// looked up on PATH or an absolute path.
	Binary  string                 `mapstructure:"binary"  yaml:"binary,omitempty"`
	Gateway OpenShellGatewayConfig `mapstructure:"gateway" yaml:"gateway,omitempty"`
	// EgressPort is the DefenseClaw egress proxy; 0 means api_port+2. Only
	// OpenShell sandboxes leave through it.
	EgressPort int `mapstructure:"egress_port" yaml:"egress_port,omitempty"`
	// KeepHeadless keeps the sandbox a one-prompt `sandbox run --prompt` (or
	// a harness print mode, such as the shell wrapper's `claude -p`) creates
	// in the foreground, as `sandbox run --keep` does for one run. By default
	// that sandbox is deleted when the run ends and nothing is left in it to
	// bring back or undo, by the rules of --rm.
	KeepHeadless bool                 `mapstructure:"keep_headless" yaml:"keep_headless,omitempty"`
	Image        OpenShellImageConfig `mapstructure:"image"         yaml:"image,omitempty"`
	// UpstreamTelemetry lets OpenShell send its own usage telemetry. Other
	// backends' phone-home is always off.
	UpstreamTelemetry bool   `mapstructure:"upstream_telemetry" yaml:"upstream_telemetry,omitempty"`
	TokenDelivery     string `mapstructure:"token_delivery"     yaml:"token_delivery,omitempty"`
	// TrustedCABundle names a PEM file of CA certificates sandboxes trust
	// besides the image's public roots: the root of a TLS-inspecting proxy
	// that re-signs provider certificates (#1296). Every overlay image
	// built while it is set carries them in its system store, and the
	// sandbox shells point every runtime's CA variable (SSL_CERT_FILE,
	// NODE_EXTRA_CA_CERTS, ...) at OpenShell's bundle plus them. An absolute
	// path or one starting with "~/"; in managed_enterprise an absolute
	// path to an administrator-owned file. Nothing is imported from the
	// host's own store.
	TrustedCABundle string `mapstructure:"trusted_ca_bundle" yaml:"trusted_ca_bundle,omitempty"`
	// TrustedCAPEM and TrustedCAError are runtime only: the trusted CAs a
	// managed computer's sandbox daemon got from the managed gateway (the
	// administrator's sandbox.openshell.trusted_ca_bundle, read there), or
	// why the gateway could not read them. Never read from or written to a
	// file.
	TrustedCAPEM   string `mapstructure:"-" yaml:"-" json:"-"`
	TrustedCAError string `mapstructure:"-" yaml:"-" json:"-"`
}

// OpenShellGatewayConfig selects the local OpenShell gateway registration and
// workspace (tenant). Empty values mean the active registration and the
// "default" workspace.
type OpenShellGatewayConfig struct {
	Name      string `mapstructure:"name"      yaml:"name,omitempty"`
	Workspace string `mapstructure:"workspace" yaml:"workspace,omitempty"`
}

// OpenShellWorkdirConfig controls how the project folder reaches the sandbox.
type SandboxWorkdirConfig struct {
	// Mode overrides the pack's workspace mode (mount|copy).
	Mode string `mapstructure:"mode" yaml:"mode,omitempty"`
	// Masks adds secret-file globs to the pack's masks.
	Masks []string `mapstructure:"masks" yaml:"masks,omitempty"`
	// Unmask lists project paths that stay visible despite a mask.
	Unmask []string `mapstructure:"unmask" yaml:"unmask,omitempty"`
	// MaxUploadMB overrides the pack's copy-mode upload cap; 0 inherits.
	MaxUploadMB int    `mapstructure:"max_upload_mb" yaml:"max_upload_mb,omitempty"`
	GitDepth    int    `mapstructure:"git_depth"     yaml:"git_depth,omitempty"`
	OnExit      string `mapstructure:"on_exit"       yaml:"on_exit,omitempty"`
	// UndoIgnored keeps, with a mounted project's undo point, a copy of the
	// dependency directories git ignores, so `sandbox undo` restores them.
	UndoIgnored SandboxUndoIgnoredConfig `mapstructure:"undo_ignored" yaml:"undo_ignored,omitempty"`
}

// OpenShellUndoIgnoredConfig is sandbox.workdir.undo_ignored. The undo
// point of a mounted project (Linux mount mode) holds no copy of what git
// ignores, so undo only reports what a session changed in node_modules or
// .venv; with Enabled, each undo point keeps a copy of the directories named
// Dirs (at any depth), as file clones where the filesystem supports them and
// byte copies otherwise, up to MaxMB of file content, and undo restores
// them. A directory whose copy would pass the cap is reported as before.
// Copy mode, every sandbox on a Mac, has no undo point and is unaffected.
type SandboxUndoIgnoredConfig struct {
	Enabled bool `mapstructure:"enabled" yaml:"enabled,omitempty"`
	// MaxMB caps the copies of one undo point, in MiB; 0 means
	// DefaultOpenShellUndoIgnoredMaxMB.
	MaxMB int `mapstructure:"max_mb" yaml:"max_mb,omitempty"`
	// Dirs are directory names ("node_modules"); empty means
	// DefaultOpenShellUndoIgnoredDirs.
	Dirs []string `mapstructure:"dirs" yaml:"dirs,omitempty"`
}

// EffectiveMaxBytes is the cap on the copies, in bytes.
func (u SandboxUndoIgnoredConfig) EffectiveMaxBytes() int64 {
	mb := u.MaxMB
	if mb <= 0 {
		mb = DefaultOpenShellUndoIgnoredMaxMB
	}
	return int64(mb) << 20
}

// EffectiveDirs are the directory names kept.
func (u SandboxUndoIgnoredConfig) EffectiveDirs() []string {
	var out []string
	for _, d := range u.Dirs {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), DefaultOpenShellUndoIgnoredDirs...)
	}
	return out
}

// openShellUndoIgnoredDir is one path segment that is not "." or "..":
// a directory name matched at any depth.
var openShellUndoIgnoredDir = lazyregexp.New(`^\.?[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$`)

func validateOpenShellUndoIgnored(u SandboxUndoIgnoredConfig) error {
	if u.MaxMB < 0 || u.MaxMB > 1<<20 {
		return fmt.Errorf("workdir.undo_ignored.max_mb %d must be between 0 and %d", u.MaxMB, 1<<20)
	}
	for i, d := range u.Dirs {
		if !openShellUndoIgnoredDir.MatchString(d) || d == ".git" {
			return fmt.Errorf("workdir.undo_ignored.dirs[%d]: %q must be a directory name such as node_modules or .venv (not .git, no \"/\")", i, d)
		}
	}
	return nil
}

// OpenShellEgressConfig adds to the pack's egress posture.
type SandboxEgressConfig struct {
	Block []string `mapstructure:"block" yaml:"block,omitempty"`
	Allow []string `mapstructure:"allow" yaml:"allow,omitempty"`
	// Ports replaces the pack's proxy port list when non-empty.
	Ports []int `mapstructure:"ports" yaml:"ports,omitempty"`
	// LargeUploadMB overrides the pack's first-seen-host upload alert
	// threshold; 0 inherits.
	LargeUploadMB int `mapstructure:"large_upload_mb" yaml:"large_upload_mb,omitempty"`
	// BlockLargeUploads also cuts the upload that crosses that threshold
	// and refuses later requests to the destination, for every sandbox;
	// false follows the pack's egress.block_large_uploads. An unblock of
	// the destination, or an allow entry naming it, lifts the block.
	BlockLargeUploads bool `mapstructure:"block_large_uploads" yaml:"block_large_uploads,omitempty"`
	// Feed is "" (the pack's feeds), "builtin", or "none".
	Feed string `mapstructure:"feed" yaml:"feed,omitempty"`
	// Unblocked are the destinations the user unblocked or approved for
	// every sandbox ("always" decisions, written by the daemon). Unlike
	// Allow, which is operator configuration and may open a private address
	// a listed name resolves to, an unblock only lifts blocklist-feed and
	// allowlist refusals: the private-address guard still applies.
	Unblocked []string `mapstructure:"unblocked" yaml:"unblocked,omitempty"`
}

// OpenShellImageConfig pins the overlay image inputs. An empty Base selects the
// digest-pinned NVIDIA community base DefenseClaw ships with. A local image
// ID is also accepted because docker save/load does not retain RepoDigests.
type OpenShellImageConfig struct {
	Base            string            `mapstructure:"base"             yaml:"base,omitempty"`
	Supervisor      string            `mapstructure:"supervisor"       yaml:"supervisor,omitempty"`
	SandboxRuntime  string            `mapstructure:"sandbox_runtime"  yaml:"sandbox_runtime,omitempty"`
	PullPolicy      string            `mapstructure:"pull_policy"      yaml:"pull_policy,omitempty"`
	RegistryPrefix  string            `mapstructure:"registry_prefix"  yaml:"registry_prefix,omitempty"`
	HarnessVersions map[string]string `mapstructure:"harness_versions" yaml:"harness_versions,omitempty"`
}

// ResolveRef uses an explicit image reference first; otherwise an internal
// registry mirror of the pinned upstream reference, then the upstream ref.
// RegistryPrefix is a repository prefix, without a scheme or credentials.
func (i OpenShellImageConfig) ResolveRef(explicit, upstream string) string {
	if explicit != "" {
		return explicit
	}
	if i.RegistryPrefix == "" {
		return upstream
	}
	return strings.TrimSuffix(i.RegistryPrefix, "/") + "/" + strings.TrimPrefix(upstream, "ghcr.io/")
}

// EffectivePullPolicy is OpenShell's Docker policy; never prevents any
// runtime registry access and requires all images to be staged first.
func (i OpenShellImageConfig) EffectivePullPolicy() string {
	if i.PullPolicy != "" {
		return i.PullPolicy
	}
	return "if_not_present"
}

// HasRuntimeRefSelection reports whether this configuration selects a
// supervisor or sandbox runtime image, including through a registry mirror.
func (i OpenShellImageConfig) HasRuntimeRefSelection() bool {
	return i.Supervisor != "" || i.SandboxRuntime != "" || i.RegistryPrefix != ""
}

// ResolvedRuntimeImages keeps the gateway settings separate from the images
// OpenShell will use when a setting is empty. Release guards compare Effective;
// gateway writes use Gateway so OpenShell keeps its release defaults.
type ResolvedRuntimeImages struct {
	Gateway, Effective openshell.DockerImageSettings
	Configured         bool
}

// RuntimeImageRef names an image that the Docker gateway starts.
type RuntimeImageRef struct {
	Field, Label, Ref string
}

func imageRelease(version string) string {
	if parsed, err := openshell.ParseVersion(version); err == nil {
		return parsed.String()
	}
	return ""
}

// ResolveEffectiveRuntimeImages is the common image selection for the managed
// renderer, setup, pre-pull and upgrade staging. original is the saved
// pre-configuration state, current supplies supervisor_bin, runningRelease
// supplies OpenShell's defaults, and versionPin selects generated mirror refs.
func ResolveEffectiveRuntimeImages(i OpenShellImageConfig, original, current openshell.DockerImageSettings, runningRelease, versionPin string) ResolvedRuntimeImages {
	running := imageRelease(runningRelease)
	refRelease := running
	if refRelease == "" {
		refRelease = openshell.InstallerVersion
	}
	if _, err := openshell.ParseVersion(versionPin); err == nil {
		refRelease = imageRelease(versionPin)
	}
	gateway := original
	gateway.SupervisorBin = current.SupervisorBin
	if i.Base != "" || i.RegistryPrefix != "" {
		gateway.DefaultImage = i.ResolveRef(i.Base, openshell.DefaultBaseImage)
	}
	if i.Supervisor != "" || i.RegistryPrefix != "" {
		gateway.SupervisorImage = i.ResolveRef(i.Supervisor, "ghcr.io/nvidia/openshell/supervisor:"+refRelease)
	}
	if i.SandboxRuntime != "" || i.RegistryPrefix != "" {
		gateway.SandboxRuntimeImage = i.ResolveRef(i.SandboxRuntime, "ghcr.io/nvidia/openshell/sandbox:"+refRelease)
	}
	if i.PullPolicy != "" {
		gateway.ImagePullPolicy = i.PullPolicy
	}
	effective := gateway
	if effective.DefaultImage == "" {
		effective.DefaultImage = openshell.DefaultBaseImage
	}
	if effective.SupervisorImage == "" && running != "" {
		effective.SupervisorImage = "ghcr.io/nvidia/openshell/supervisor:" + running
	}
	if effective.SandboxRuntimeImage == "" && running != "" {
		effective.SandboxRuntimeImage = "ghcr.io/nvidia/openshell/sandbox:" + running
	}
	if effective.ImagePullPolicy == "" {
		effective.ImagePullPolicy = i.EffectivePullPolicy()
	}
	return ResolvedRuntimeImages{Gateway: gateway, Effective: effective,
		Configured: i.Base != "" || i.Supervisor != "" || i.SandboxRuntime != "" || i.RegistryPrefix != "" || i.PullPolicy != ""}
}

// RuntimeRefs returns only the images this Docker gateway starts. A custom
// supervisor binary replaces the sandbox runtime image.
func (r ResolvedRuntimeImages) RuntimeRefs() []RuntimeImageRef {
	refs := []RuntimeImageRef{{Field: "supervisor", Label: "supervisor", Ref: r.Effective.SupervisorImage}}
	if r.Gateway.SupervisorBin == "" {
		refs = append(refs, RuntimeImageRef{Field: "sandbox_runtime", Label: "sandbox runtime", Ref: r.Effective.SandboxRuntimeImage})
	}
	return refs
}

// ReusedRuntimeRef names the first image this target would reuse from before.
func (r ResolvedRuntimeImages) ReusedRuntimeRef(before ResolvedRuntimeImages) *RuntimeImageRef {
	old := before.RuntimeRefs()
	for _, next := range r.RuntimeRefs() {
		for _, previous := range old {
			if next.Field == previous.Field && next.Ref != "" && next.Ref == previous.Ref {
				return &next
			}
		}
	}
	return nil
}

// ChangesRuntimeRefs reports whether applying the target settings would
// change any image the running gateway uses.
func (r ResolvedRuntimeImages) ChangesRuntimeRefs(before ResolvedRuntimeImages) bool {
	next, old := r.RuntimeRefs(), before.RuntimeRefs()
	if len(next) != len(old) {
		return true
	}
	for n := range next {
		if next[n] != old[n] {
			return true
		}
	}
	return false
}

// OpenShellApprovalsConfig tunes OpenShell draft-proposal handling.
type SandboxApprovalsConfig struct {
	// DebounceMs batches approvals until hooks have been quiet this long,
	// because every OpenShell policy reload closes open connections.
	DebounceMs int `mapstructure:"debounce_ms" yaml:"debounce_ms,omitempty"`
	// AgentProposals lets the agent submit its own policy proposals; nil
	// means true.
	AgentProposals *bool `mapstructure:"agent_proposals" yaml:"agent_proposals,omitempty"`
}

// AgentProposalsEnabled reports whether agent-submitted proposals are
// accepted for triage (default true).
func (a SandboxApprovalsConfig) AgentProposalsEnabled() bool {
	return a.AgentProposals == nil || *a.AgentProposals
}

// OpenShellVaultConfig tunes the sandbox credential vault.
type SandboxVaultConfig struct {
	// AutoCapture moves a secret with a well-known issuer shape that shows
	// up in a sandboxed agent's hook call (a prompt, a tool call, a tool's
	// output, the agent's reply) into the account's vault and answers the
	// call with the strongest answer its event has; nil means true.
	AutoCapture *bool `mapstructure:"auto_capture" yaml:"auto_capture,omitempty"`
}

// AutoCaptureEnabled reports whether sandbox hook calls capture secrets
// into the vault (default true).
func (v SandboxVaultConfig) AutoCaptureEnabled() bool {
	return v.AutoCapture == nil || *v.AutoCapture
}

// OpenShellResourcesConfig is a sandbox resource request (or, under Admin, a
// ceiling). CPU is cores or millicores ("2", "1.5", "500m"); Memory is bytes
// with an optional binary or decimal suffix ("512Mi", "4Gi", "2G"). Empty
// means unlimited.
type SandboxResourcesConfig struct {
	CPU    string `mapstructure:"cpu"    yaml:"cpu,omitempty"`
	Memory string `mapstructure:"memory" yaml:"memory,omitempty"`
}

// OpenShellMCPConfig controls how the harness's MCP servers come along.
type SandboxMCPConfig struct {
	// Import overrides the pack's MCP import default.
	Import *bool `mapstructure:"import" yaml:"import,omitempty"`
	// HostPorts are host localhost ports the user consented to open for
	// host-side MCP servers.
	HostPorts []int `mapstructure:"host_ports" yaml:"host_ports,omitempty"`
}

// SandboxAdminConfig is the administrator's sandbox policy. Every field is
// optional; an unset field imposes no constraint. The Allow* switches are
// tri-state so an absent key never reads as "false".
//
// It is runtime-neutral: OpenShell sandboxes read it from sandbox.admin
// and guardrail.profiles.<p>.sandbox, and Agent Substrate actors take the
// same floor. The YAML keys and the Python mirror's field names are
// unchanged.
type SandboxAdminConfig struct {
	// RequiredPack forces the pack (name or absolute path) and makes its
	// posture a floor: user keys and run flags may tighten its profile,
	// skip-permissions default, workspace mode, MCP import, blocklist feeds
	// and proxy ports, but not loosen them. In managed_enterprise a custom
	// required pack must be an administrator-owned file users cannot modify.
	RequiredPack string `mapstructure:"required_pack" yaml:"required_pack,omitempty"`
	// RequiredPackDigest pins RequiredPack's content ("sha256:<hex>", the
	// pack digest `defenseclaw sandbox pack show` reports, or on a managed
	// computer `defenseclaw-gateway enterprise <os> sandbox pack-digest`);
	// a pack with any other content refuses to run.
	RequiredPackDigest string `mapstructure:"required_pack_digest" yaml:"required_pack_digest,omitempty"`
	// MinProfile is the loosest profile allowed (strict > balanced > open).
	MinProfile     string `mapstructure:"min_profile"      yaml:"min_profile,omitempty"`
	AllowYolo      *bool  `mapstructure:"allow_yolo"       yaml:"allow_yolo,omitempty"`
	AllowMount     *bool  `mapstructure:"allow_mount"      yaml:"allow_mount,omitempty"`
	AllowHostPorts *bool  `mapstructure:"allow_host_ports" yaml:"allow_host_ports,omitempty"`
	// AllowUnblock governs one-click unblocks, approve-always, user allow
	// entries and turning the blocklist feed off.
	AllowUnblock   *bool `mapstructure:"allow_unblock"    yaml:"allow_unblock,omitempty"`
	AllowLearnMode *bool `mapstructure:"allow_learn_mode" yaml:"allow_learn_mode,omitempty"`
	// AllowedHarnesses limits which harnesses may run; empty allows all.
	AllowedHarnesses []string `mapstructure:"allowed_harnesses" yaml:"allowed_harnesses,omitempty"`
	// EgressBlock is always merged into the blocklist and cannot be
	// unblocked. A host name on it also blocks every subdomain
	// (OpenShellAdminBlockPatterns).
	EgressBlock []string `mapstructure:"egress_block" yaml:"egress_block,omitempty"`
	// EgressAllowOnly forces allowlist mode: no destination outside these
	// host globs is reachable. Its entries match exactly: a host name
	// admits that host only.
	EgressAllowOnly []string `mapstructure:"egress_allow_only" yaml:"egress_allow_only,omitempty"`
	// BlockLargeUploads turns the large-upload block on for every sandbox
	// whatever its pack and the user's keys say
	// (sandbox.egress.block_large_uploads), and keeps the report it acts
	// on from being turned off: a pack's large_upload_mb of 0 takes the
	// default threshold. False imposes nothing.
	BlockLargeUploads bool `mapstructure:"block_large_uploads" yaml:"block_large_uploads,omitempty"`
	// RequireCopyFor lists project path globs that must use copy mode.
	RequireCopyFor []string               `mapstructure:"require_copy_for" yaml:"require_copy_for,omitempty"`
	MaxResources   SandboxResourcesConfig `mapstructure:"max_resources"    yaml:"max_resources,omitempty"`
	// Locked lists openshell keys (OpenShellLockableKeys) that `sandbox run`
	// flags may not loosen. Flags that only tighten a locked key (--safe,
	// --copy, --no-mcp, a stricter --pack or --profile, a smaller resource
	// request) still apply.
	Locked []string `mapstructure:"locked" yaml:"locked,omitempty"`

	// The keys below serve managed identity-based sandboxes. The same type
	// is sandbox.admin (the organization floor: the loosest anyone gets)
	// and guardrail.profiles.<p>.sandbox (a tighten-only overlay, combined
	// by TightenSandboxAdmin). Intersect lists (AllowedHarnesses,
	// AllowedCredentials, EgressAllowOnly, RequiredFor) are unset = no
	// constraint; the schema refuses an explicit empty list.

	// Allowed false refuses sandboxes for the subject; nil allows them.
	Allowed *bool `mapstructure:"allowed" yaml:"allowed,omitempty"`
	// RequiredFor lists connectors refused on the host: they run only in a
	// sandbox.
	RequiredFor []string `mapstructure:"required_for" yaml:"required_for,omitempty"`
	// WhenUnavailable is what a RequiredFor host run does where sandboxes
	// can't run: refuse (OpenShellWhenUnavailableRefuse, also "") or alert.
	WhenUnavailable string `mapstructure:"when_unavailable" yaml:"when_unavailable,omitempty"`
	// UserApprovals is none or session; "" leaves approvals to
	// AllowUnblock.
	UserApprovals string `mapstructure:"user_approvals" yaml:"user_approvals,omitempty"`
	// AllowedCredentials lists the provider names a sandbox may receive, or
	// [none] (exclusive) for no credentials.
	AllowedCredentials []string `mapstructure:"allowed_credentials" yaml:"allowed_credentials,omitempty"`
	// OnSilence (stop or alert) and MaxSilenceAfter (a Go duration, at
	// least a minute) bind user-tier harnesses whose hooks fall silent.
	OnSilence       string `mapstructure:"on_silence"        yaml:"on_silence,omitempty"`
	MaxSilenceAfter string `mapstructure:"max_silence_after" yaml:"max_silence_after,omitempty"`
	// ProcessTree true turns the process tree on for every sandbox.
	ProcessTree *bool `mapstructure:"process_tree" yaml:"process_tree,omitempty"`
	// ForeignSandboxes is stop or alert for sandboxes on the user's
	// OpenShell gateway that DefenseClaw did not register ("" = stop when
	// managed).
	ForeignSandboxes string `mapstructure:"foreign_sandboxes" yaml:"foreign_sandboxes,omitempty"`
	// AllowUpstreamTelemetry lets OpenShell's own telemetry on (nil = false
	// when managed).
	AllowUpstreamTelemetry *bool `mapstructure:"allow_upstream_telemetry" yaml:"allow_upstream_telemetry,omitempty"`
	// DeleteStoppedAfter deletes a sandbox stopped this long (a Go
	// duration or Nd, at least an hour).
	DeleteStoppedAfter string `mapstructure:"delete_stopped_after" yaml:"delete_stopped_after,omitempty"`
	// RequestAccess is the contact refusals end with (at most 512
	// printable bytes). A profile's non-empty value replaces the base's.
	RequestAccess string `mapstructure:"request_access" yaml:"request_access,omitempty"`
	// DriverFallback is none or docker ("" = unset): none refuses a Linux
	// sandbox that wants the MicroVM driver where KVM is not available for
	// the user, instead of the host's enterprise.sandbox.openshell.driver_fallback
	// (docker by default). none wins; docker never loosens a none.
	DriverFallback string `mapstructure:"driver_fallback" yaml:"driver_fallback,omitempty"`

	// The runtime keys (PLAN §7.3, sandbox_runtime_keys.go). Runtimes
	// applies on computers and in clusters; the others are Agent Substrate
	// keys that sandbox.admin refuses. Their JSON names are omitted when
	// unset, so the floor digest of a floor without them is unchanged.

	// Runtimes lists the sandbox runtimes the subject's agents may use:
	// openshell or box (sandboxes on the computer) and substrate (an Agent
	// Substrate actor). Unset allows every registered runtime; profiles intersect it. With
	// required_for, runtimes: [substrate] points a refused host run to
	// `defenseclaw substrate run` and refuses an OpenShell sandbox.
	Runtimes []string `mapstructure:"runtimes" yaml:"runtimes,omitempty" json:",omitempty"`
	// SandboxClass is the weakest isolation an actor may run in: gvisor or
	// microvm (microvm wins; "" = the cluster's default_sandbox_class).
	SandboxClass string `mapstructure:"sandbox_class" yaml:"sandbox_class,omitempty" json:",omitempty"`
	// IdleSuspendAfter (a Go duration, at least 1m) replaces the cluster's
	// substrate.idle_suspend_after for the actor; the shortest wins.
	IdleSuspendAfter string `mapstructure:"idle_suspend_after" yaml:"idle_suspend_after,omitempty" json:",omitempty"`
	// IdleSuspendTasks opts a running --task or --batch run into idle
	// suspend; by default such a run is exempt (a silent long job is not an
	// idle one). Any layer that sets it true opts in (GAP-0498).
	IdleSuspendTasks *bool `mapstructure:"idle_suspend_tasks" yaml:"idle_suspend_tasks,omitempty" json:",omitempty"`
	// UnattendedAsks is deny or queue (D12): what an ask of an unattended
	// actor does, over substrate.unattended.asks; deny wins.
	UnattendedAsks string `mapstructure:"unattended_asks" yaml:"unattended_asks,omitempty" json:",omitempty"`
	// GitPush is allow, ask or deny (B2 2.4): whether `substrate pull
	// --push-branch` may push an actor's work to its origin. deny wins over
	// ask, ask over allow, between substrate.admin and the profiles; unset
	// follows substrate.git.push_branch, and push_branch: deny wins over all.
	GitPush string `mapstructure:"git_push" yaml:"git_push,omitempty" json:",omitempty"`
	// AskTimeout (a Go duration, 1m to 24h) is how long a queued ask waits
	// before it is denied, over substrate.unattended.ask_timeout; the
	// shortest wins.
	AskTimeout string `mapstructure:"ask_timeout" yaml:"ask_timeout,omitempty" json:",omitempty"`
	// ActorSecrets names the values a program inside the actor may read
	// (PLAN §7.2): keys of the callout's actor-secrets Secret, marked
	// exposed, with exact-value DLP on prompts and egress. Unset exposes
	// none; profiles intersect it.
	ActorSecrets []string `mapstructure:"actor_secrets" yaml:"actor_secrets,omitempty" json:",omitempty"`
	// AskHosts are allowed hosts an actor reaches only after a person
	// approves (GAP-0171): the egress callout raises an ask. Host names
	// or "*.<host>"; profiles add to them. They never open a host the
	// actor's EgressPolicy does not allow.
	AskHosts []string `mapstructure:"ask_hosts" yaml:"ask_hosts,omitempty" json:",omitempty"`
	// URLRules refuse (deny) or ask for (ask) requests to a host by method
	// and path prefix, at the egress callout; profiles add to them.
	URLRules []SandboxURLRule `mapstructure:"url_rules" yaml:"url_rules,omitempty" json:",omitempty"`
}

// Values of the managed sandbox floor keys of SandboxAdminConfig.
const (
	OpenShellWhenUnavailableRefuse = "refuse"
	OpenShellWhenUnavailableAlert  = "alert"

	OpenShellUserApprovalsNone    = "none"
	OpenShellUserApprovalsSession = "session"

	OpenShellOnSilenceStop  = "stop"
	OpenShellOnSilenceAlert = "alert"

	OpenShellForeignSandboxesStop  = "stop"
	OpenShellForeignSandboxesAlert = "alert"

	// OpenShellCredentialsNone, alone in AllowedCredentials, allows no
	// credentials.
	OpenShellCredentialsNone = "none"

	// OpenShellRequestAccessMaxBytes bounds RequestAccess.
	OpenShellRequestAccessMaxBytes = 512
	// OpenShellRequestAccessFallback is the contact text when no
	// RequestAccess is configured.
	OpenShellRequestAccessFallback = "contact your IT help desk"
)

// IsZero reports whether no administrator constraint is configured.
func (a SandboxAdminConfig) IsZero() bool {
	return a.RequiredPack == "" && a.RequiredPackDigest == "" && a.MinProfile == "" && a.AllowYolo == nil &&
		a.AllowMount == nil && a.AllowHostPorts == nil && a.AllowUnblock == nil &&
		a.AllowLearnMode == nil && len(a.AllowedHarnesses) == 0 &&
		len(a.EgressBlock) == 0 && len(a.EgressAllowOnly) == 0 && !a.BlockLargeUploads &&
		len(a.RequireCopyFor) == 0 && a.MaxResources == (SandboxResourcesConfig{}) &&
		len(a.Locked) == 0 &&
		a.Allowed == nil && len(a.RequiredFor) == 0 && a.WhenUnavailable == "" && a.UserApprovals == "" &&
		len(a.AllowedCredentials) == 0 && a.OnSilence == "" && a.MaxSilenceAfter == "" &&
		a.ProcessTree == nil && a.ForeignSandboxes == "" && a.AllowUpstreamTelemetry == nil &&
		a.DeleteStoppedAfter == "" && a.RequestAccess == "" && a.DriverFallback == "" &&
		a.Runtimes == nil && a.SandboxClass == "" && a.IdleSuspendAfter == "" && a.IdleSuspendTasks == nil && a.UnattendedAsks == "" && a.GitPush == "" &&
		a.AskTimeout == "" && a.ActorSecrets == nil && a.AskHosts == nil && a.URLRules == nil
}

// IsLocked reports whether key is listed in Locked.
func (a SandboxAdminConfig) IsLocked(key string) bool {
	for _, locked := range a.Locked {
		if strings.TrimSpace(locked) == key {
			return true
		}
	}
	return false
}

// EffectiveBinary returns the openshell CLI to run.
func (o *SandboxOpenShellConfig) EffectiveBinary() string {
	if b := strings.TrimSpace(o.Binary); b != "" {
		return b
	}
	return DefaultOpenShellBinary
}

// EffectiveIngressPort returns the sandbox hook ingress port for a gateway
// API port (0 selects the default API port).
func (o *SandboxConfig) EffectiveIngressPort(apiPort int) int {
	if o.IngressPort > 0 {
		return o.IngressPort
	}
	return effectiveAPIPort(apiPort) + 1
}

// EffectiveEgressPort returns the egress proxy port for a gateway API port.
func (o *SandboxOpenShellConfig) EffectiveEgressPort(apiPort int) int {
	if o.EgressPort > 0 {
		return o.EgressPort
	}
	return effectiveAPIPort(apiPort) + 2
}

// OpenShellIngressPort returns the sandbox hook ingress port of this config.
func (c *Config) OpenShellIngressPort() int {
	return c.Sandbox.EffectiveIngressPort(c.Gateway.APIPort)
}

// OpenShellEgressPort returns the egress proxy port of this config.
func (c *Config) OpenShellEgressPort() int {
	return c.Sandbox.OpenShell.EffectiveEgressPort(c.Gateway.APIPort)
}

func effectiveAPIPort(apiPort int) int {
	if apiPort > 0 {
		return apiPort
	}
	return DefaultGatewayAPIPort
}

// PolicyConnectors returns the connectors whose rule packs and hook
// configuration DefenseClaw serves: the active host connectors plus every
// harness enabled for OpenShell sandboxes (sandbox.harnesses), which can run
// in a sandbox without being installed on the host. The result is normalized,
// deduplicated and sorted. Use it for rule packs and hook config only; roster,
// status and inventory surfaces keep using ActiveConnectors.
func (c *Config) PolicyConnectors() []string {
	if c == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var names []string
	add := func(raw string) {
		name := normalizeConnectorKey(raw)
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	for _, name := range c.ActiveConnectors() {
		add(name)
	}
	for _, name := range c.Sandbox.Harnesses {
		add(name)
	}
	sort.Strings(names)
	return names
}

// NormalizeConnectorName canonicalizes a connector or harness name the way
// every connector-keyed config lookup does ("claude-code" → "claudecode").
func NormalizeConnectorName(name string) string {
	return normalizeConnectorKey(name)
}

// OpenShellProfileRank orders profiles from loosest (0) to strictest (2). An
// unknown profile returns -1.
func OpenShellProfileRank(profile string) int {
	switch profile {
	case OpenShellProfileOpen:
		return 0
	case OpenShellProfileBalanced:
		return 1
	case OpenShellProfileStrict:
		return 2
	default:
		return -1
	}
}

var (
	openShellNamePattern      = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	openShellHostLabel        = lazyregexp.New(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
	openShellCPUPattern       = lazyregexp.New(`^([0-9]{1,6})(\.[0-9]{1,3})?$|^([0-9]{1,9})m$`)
	openShellMemoryPattern    = lazyregexp.New(`^([0-9]{1,15})(Ki|Mi|Gi|Ti|k|K|M|G|T)?$`)
	openShellPackDigest       = lazyregexp.New(`^sha256:[0-9a-f]{64}$`)
	openShellImageID          = lazyregexp.New(`^sha256:[0-9a-f]{64}$`)
	openShellRegistryPrefix   = lazyregexp.New(`^[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$`)
	openShellMemoryMultiplier = map[string]int64{
		"": 1, "k": 1000, "K": 1000, "M": 1000 * 1000, "G": 1000 * 1000 * 1000,
		"T": 1000 * 1000 * 1000 * 1000, "Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30, "Ti": 1 << 40,
	}
)

// openShellHarnessVersionKey is openShellNamePattern without ".": the config
// loader (viper) reads a dotted image.harness_versions key as a key path, so
// such a key never loads.
var openShellHarnessVersionKey = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

// ParseOpenShellCPU parses a CPU quantity ("2", "1.5", "500m") into
// millicores.
func ParseOpenShellCPU(value string) (int64, error) {
	value = strings.TrimSpace(value)
	match := openShellCPUPattern.FindStringSubmatch(value)
	if match == nil {
		return 0, fmt.Errorf("cpu %q must be cores (\"2\", \"1.5\") or millicores (\"500m\")", value)
	}
	if match[3] != "" {
		milli, err := strconv.ParseInt(match[3], 10, 64)
		if err != nil || milli <= 0 {
			return 0, fmt.Errorf("cpu %q must be positive", value)
		}
		return milli, nil
	}
	whole, err := strconv.ParseInt(match[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("cpu %q is out of range", value)
	}
	milli := whole * 1000
	if frac := strings.TrimPrefix(match[2], "."); frac != "" {
		for len(frac) < 3 {
			frac += "0"
		}
		part, _ := strconv.ParseInt(frac, 10, 64)
		milli += part
	}
	if milli <= 0 {
		return 0, fmt.Errorf("cpu %q must be positive", value)
	}
	return milli, nil
}

// ParseOpenShellMemory parses a memory quantity ("512Mi", "4Gi", "2G",
// "1073741824") into bytes.
func ParseOpenShellMemory(value string) (int64, error) {
	value = strings.TrimSpace(value)
	match := openShellMemoryPattern.FindStringSubmatch(value)
	if match == nil {
		return 0, fmt.Errorf("memory %q must be bytes with an optional Ki/Mi/Gi/Ti or k/M/G/T suffix", value)
	}
	number, err := strconv.ParseInt(match[1], 10, 64)
	if err != nil || number <= 0 {
		return 0, fmt.Errorf("memory %q must be positive", value)
	}
	multiplier := openShellMemoryMultiplier[match[2]]
	if number > math.MaxInt64/multiplier {
		return 0, fmt.Errorf("memory %q is out of range", value)
	}
	return number * multiplier, nil
}

// OpenShellEgressPattern is a parsed egress host pattern: an exact host name,
// "*.<host>" (every subdomain at any depth, not the apex), an IP address or a
// CIDR prefix. It is the grammar of the DefenseClaw egress proxy's block and
// allow lists (internal/sandbox/egress), so every list the configuration or
// a sandbox policy pack hands the proxy parses there too.
type OpenShellEgressPattern struct {
	// Host is the DNS name of an exact or wildcard pattern: lower case,
	// without a trailing dot.
	Host string
	// Wildcard reports a "*.<Host>" pattern.
	Wildcard bool
	// Prefix is set for an IP address (a single-address prefix) or a CIDR
	// prefix: masked, with an IPv4-mapped IPv6 address or prefix unmapped to
	// its IPv4 form, so every spelling of an address compares equal.
	Prefix netip.Prefix
}

// String returns the pattern's canonical spelling: "example.com",
// "*.example.com", "192.0.2.1", "2001:db8::1" or "10.0.0.0/8".
func (p OpenShellEgressPattern) String() string {
	switch {
	case p.Prefix.IsValid() && p.Prefix.IsSingleIP():
		return p.Prefix.Addr().String()
	case p.Prefix.IsValid():
		return p.Prefix.String()
	case p.Wildcard:
		return "*." + p.Host
	default:
		return p.Host
	}
}

// Matches reports whether a destination matches the pattern: an IP pattern
// matches the IP destinations it contains, a name pattern matches names only.
// host and addr are what NormalizeOpenShellHost returns.
func (p OpenShellEgressPattern) Matches(host string, addr netip.Addr) bool {
	switch {
	case p.Prefix.IsValid():
		return addr.IsValid() && p.Prefix.Contains(addr.Unmap().WithZone(""))
	case addr.IsValid() || p.Host == "":
		return false
	case p.Wildcard:
		return strings.HasSuffix(host, "."+p.Host)
	default:
		return host == p.Host
	}
}

// Covers reports whether every destination inner matches also matches p.
func (p OpenShellEgressPattern) Covers(inner OpenShellEgressPattern) bool {
	switch {
	case p.Prefix.IsValid() || inner.Prefix.IsValid():
		return p.Prefix.IsValid() && inner.Prefix.IsValid() &&
			p.Prefix.Bits() <= inner.Prefix.Bits() && p.Prefix.Contains(inner.Prefix.Addr())
	case p.Wildcard:
		return inner.Wildcard && inner.Host == p.Host || strings.HasSuffix(inner.Host, "."+p.Host)
	default:
		return !inner.Wildcard && inner.Host == p.Host
	}
}

// openShellPrefixBits is a CIDR prefix length without leading zeros.
var openShellPrefixBits = lazyregexp.New(`^(0|[1-9][0-9]{0,2})$`)

// ParseOpenShellEgressPattern parses an egress host pattern (see
// OpenShellEgressPattern). Surrounding space and case are ignored, a host
// name may end in one dot, and an IP address may be bracketed. Refused:
//   - "*" and inner wildcards: allowing or blocking every host is a network
//     mode, not a list entry (the open profile allows by default, strict
//     turns the web off);
//   - schemes, ports, paths, zoned IPv6 addresses and bracketed prefixes;
//   - host names whose labels are not 1-63 letters, digits, "_" or inner
//     "-", or that are longer than 253 characters;
//   - names whose last label does not start with a letter ("127.1",
//     "2130706433", "0x7f000001", "01.2.3.4"): resolvers read those as IPv4
//     addresses, which would slip past every name comparison.
func ParseOpenShellEgressPattern(pattern string) (OpenShellEgressPattern, error) {
	p := strings.ToLower(strings.TrimSpace(pattern))
	invalid := func() (OpenShellEgressPattern, error) {
		return OpenShellEgressPattern{}, fmt.Errorf(
			"egress pattern %q must be a host name, \"*.<host>\", an IP address or a CIDR prefix", pattern)
	}
	switch {
	case p == "":
		return OpenShellEgressPattern{}, errors.New("egress pattern is empty")
	case p == "*":
		return OpenShellEgressPattern{}, errors.New(`egress pattern "*" matches every host; choose the profile instead ` +
			`(open allows by default, strict turns the web off)`)
	case strings.HasPrefix(p, "*."):
		host, ok := openShellEgressHostName(p[2:])
		if !ok {
			return invalid()
		}
		return OpenShellEgressPattern{Host: host, Wildcard: true}, nil
	case strings.Contains(p, "*"):
		return invalid()
	case strings.Contains(p, "/"):
		addrPart, bits, _ := strings.Cut(p, "/")
		addr, err := netip.ParseAddr(addrPart)
		if err != nil || addr.Zone() != "" || !openShellPrefixBits.MatchString(bits) {
			return invalid()
		}
		n, _ := strconv.Atoi(bits)
		if n > addr.BitLen() {
			return invalid()
		}
		if addr.Is4In6() {
			if n < 96 {
				return OpenShellEgressPattern{}, fmt.Errorf("egress pattern %q: an IPv4-mapped prefix must be at least /96", pattern)
			}
			addr, n = addr.Unmap(), n-96
		}
		return OpenShellEgressPattern{Prefix: netip.PrefixFrom(addr, n).Masked()}, nil
	}
	if addr, ok := parseOpenShellAddr(p); ok {
		if addr.Zone() != "" {
			return OpenShellEgressPattern{}, fmt.Errorf("egress pattern %q: zoned IPv6 addresses are not destinations", pattern)
		}
		return OpenShellEgressPattern{Prefix: netip.PrefixFrom(addr, addr.BitLen())}, nil
	}
	host, ok := openShellEgressHostName(p)
	if !ok {
		return invalid()
	}
	return OpenShellEgressPattern{Host: host}, nil
}

// ValidateOpenShellEgressPattern checks one egress host pattern
// (ParseOpenShellEgressPattern).
func ValidateOpenShellEgressPattern(pattern string) error {
	_, err := ParseOpenShellEgressPattern(pattern)
	return err
}

// NormalizeOpenShellEgressPattern returns a pattern's canonical spelling
// (OpenShellEgressPattern.String), or, for a pattern that does not parse, the
// pattern lowercased and trimmed.
func NormalizeOpenShellEgressPattern(pattern string) string {
	if parsed, err := ParseOpenShellEgressPattern(pattern); err == nil {
		return parsed.String()
	}
	return strings.ToLower(strings.TrimSpace(pattern))
}

// OpenShellAdminBlockPatterns returns the egress patterns an
// openshell.admin.egress_block list enforces, canonically spelled and
// without duplicates. A host name blocks the host and every subdomain:
// "example.net" also yields "*.example.net", since an administrator who
// blocks a domain means all of it. Wildcards, IP addresses and CIDR
// prefixes stay as they are, and an entry that does not parse is kept
// lowercased and trimmed (validation refuses it).
//
// Only the administrator's block list widens so: sandbox.egress.block and
// the packs' block lists, and openshell.admin.egress_allow_only, match
// exactly (widening an allow-only list would open more than it names).
func OpenShellAdminBlockPatterns(entries []string) []string {
	out := []string{}
	add := func(p string) {
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, entry := range entries {
		p, err := ParseOpenShellEgressPattern(entry)
		switch {
		case err != nil:
			add(strings.ToLower(strings.TrimSpace(entry)))
		case p.Prefix.IsValid() || p.Wildcard:
			add(p.String())
		default:
			add(p.String())
			add("*." + p.Host)
		}
	}
	return out
}

// NormalizeOpenShellHost canonicalizes a destination host the way egress
// patterns are: an IP address (optionally bracketed) in canonical form, an
// IPv4-mapped IPv6 address unmapped and a zone dropped, and also returned as
// addr; anything else lowercased and trimmed, without one trailing dot. It
// does not validate the host.
func NormalizeOpenShellHost(host string) (string, netip.Addr) {
	h := strings.TrimSpace(host)
	if addr, ok := parseOpenShellAddr(h); ok {
		addr = addr.WithZone("")
		return addr.String(), addr
	}
	return strings.TrimSuffix(strings.ToLower(h), "."), netip.Addr{}
}

// parseOpenShellAddr parses an IP address, optionally in brackets, and
// unmaps an IPv4-mapped IPv6 address.
func parseOpenShellAddr(s string) (netip.Addr, bool) {
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		s = s[1 : len(s)-1]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// openShellEgressHostName validates the lowercased DNS name of an egress
// pattern and strips one trailing dot.
func openShellEgressHostName(name string) (string, bool) {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return "", false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if !openShellHostLabel.MatchString(label) {
			return "", false
		}
	}
	if last := labels[len(labels)-1]; last[0] < 'a' || last[0] > 'z' {
		return "", false
	}
	return name, true
}

// MaxOpenShellProjectGlobBytes bounds one project-relative glob.
const MaxOpenShellProjectGlobBytes = 4096

// ValidateOpenShellProjectGlob accepts a project-relative glob (workdir masks
// and unmask entries, `sandbox run --unmask`, and a sandbox pack's masks and
// review globs): not empty, at most MaxOpenShellProjectGlobBytes, no NUL byte,
// forward slashes only, and neither absolute ("/…", "~…", "C:…") nor escaping
// the project through a ".." segment.
func ValidateOpenShellProjectGlob(glob string) error {
	g := strings.TrimSpace(glob)
	switch {
	case g == "":
		return errors.New("project glob is empty")
	case len(g) > MaxOpenShellProjectGlobBytes:
		return fmt.Errorf("project glob is longer than %d bytes", MaxOpenShellProjectGlobBytes)
	case strings.ContainsRune(g, 0):
		return errors.New("project glob contains a NUL byte")
	case strings.HasPrefix(g, "/") || strings.HasPrefix(g, "~") || strings.Contains(g, `\`) || hasDriveLetter(g):
		return fmt.Errorf("%q must be a project-relative glob with forward slashes", glob)
	}
	for _, segment := range strings.Split(g, "/") {
		if segment == ".." {
			return fmt.Errorf("%q must not contain \"..\"", glob)
		}
	}
	return nil
}

func hasDriveLetter(p string) bool {
	return len(p) >= 2 && p[1] == ':' && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z'))
}

// ValidateOpenShellCopyPattern accepts an openshell.admin.require_copy_for
// entry: an absolute path glob ("/src/customer-*", or "C:/src/*" with a drive
// letter), one under the home directory ("~" or "~/…"), or one that matches
// at any depth ("**" or "**/customer-*"; since any folder may hold a match
// below it, such a pattern covers every mount). A relative pattern such as
// "customer-*" is refused: it would be matched from the filesystem root and
// silently cover nothing. "*", "?" and "[…]" work within a path segment, and
// every segment must be a well-formed glob (path.Match).
func ValidateOpenShellCopyPattern(pattern string) error {
	p := strings.TrimSpace(pattern)
	switch {
	case p == "":
		return errors.New("pattern is empty")
	case strings.ContainsRune(p, 0):
		return errors.New("pattern contains a NUL byte")
	case !strings.HasPrefix(p, "/") && p != "~" && !strings.HasPrefix(p, "~/") && p != "**" &&
		!strings.HasPrefix(p, "**/") && ((!(hasDriveLetter(p)) || len(p) <= 2) || (p[2] != '/' && p[2] != '\\')):
		return fmt.Errorf("%q must be an absolute path glob or start with \"~/\"; a relative pattern would never match", pattern)
	}
	for _, segment := range strings.Split(p, "/") {
		if _, err := path.Match(segment, ""); err != nil {
			return fmt.Errorf("%q has a malformed glob segment %q", pattern, segment)
		}
	}
	return nil
}

// ValidateOpenShell checks the openshell section (OpenShellConfig.Validate)
// and, when the sandbox integration is enabled, that its effective listener
// ports are usable and collide neither with each other nor with DefenseClaw's
// API and guardrail proxy. A disabled integration binds nothing, so its derived
// ports are not checked.
func (c *Config) ValidateOpenShell() error {
	if c == nil {
		return nil
	}
	if err := c.Sandbox.Validate(); err != nil {
		return err
	}
	if err := c.validateBoxDataDir(); err != nil {
		return err
	}
	if err := c.validateSecureClientOpenShell(); err != nil {
		return err
	}
	if err := c.validateManagedTrustedCABundle(); err != nil {
		return err
	}
	if err := c.validateManagedSandboxPack("admin", c.Sandbox.Admin.RequiredPack); err != nil {
		return err
	}
	if !c.Sandbox.Enabled {
		return nil
	}
	return c.validateOpenShellListeners()
}

func (c *Config) validateBoxDataDir() error {
	dir := c.Sandbox.Box.DataDir
	if dir == "" {
		return nil
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return fmt.Errorf("sandbox.box.data_dir must be a clean absolute path")
	}
	if err := boxDataDirNoLinks(dir); err != nil {
		return fmt.Errorf("sandbox.box.data_dir must not contain a symbolic link or junction and must be readable: %w", err)
	}
	if err := safefile.ValidatePrivateDirectory(dir); err != nil {
		return fmt.Errorf("sandbox.box.data_dir must be an existing private directory: %w", err)
	}
	dataRoot := c.DataDir
	if dataRoot == "" {
		dataRoot = DefaultDataPath()
	}
	dataRoot, err := filepath.Abs(dataRoot)
	if err != nil {
		return fmt.Errorf("sandbox.box.data_dir: resolve the data directory: %w", err)
	}
	boxBin := filepath.Join(dataRoot, "sandbox", "box-bin")
	for _, resolve := range winpath.DenySenseResolvers() {
		resolvedBox, resolveErr := resolve(dir)
		if resolveErr != nil {
			return fmt.Errorf("sandbox.box.data_dir: resolve the Box directory: %w", resolveErr)
		}
		resolvedBin, resolveErr := boxResolveExistingPrefix(resolve, boxBin)
		if resolveErr != nil {
			return fmt.Errorf("sandbox.box.data_dir: resolve the data directory: %w", resolveErr)
		}
		if !boxLocalVolumeSpelling(resolvedBox) || !boxLocalVolumeSpelling(resolvedBin) {
			return fmt.Errorf("sandbox.box.data_dir and the Box binary directory must resolve to local drive paths")
		}
		if boxPathContains(resolvedBox, resolvedBin) || boxPathContains(resolvedBin, resolvedBox) {
			return fmt.Errorf("sandbox.box.data_dir must not overlap the Box binary directory")
		}
	}
	return nil
}

func boxResolveExistingPrefix(resolve func(string) (string, error), path string) (string, error) {
	var missing []string
	for {
		resolved, err := resolve(path)
		if err == nil {
			return filepath.Join(append([]string{resolved}, missing...)...), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(path)
		if parent == path {
			return "", err
		}
		missing = append([]string{filepath.Base(path)}, missing...)
		path = parent
	}
}

func boxPathContains(parent, child string) bool {
	if runtime.GOOS == "windows" {
		if winpath.SameWindowsPath(parent, child) {
			return true
		}
		_, err := winpath.ElementsBelow(parent, child)
		return err == nil
	}
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (c *Config) validateOpenShellListeners() error {
	apiPort := effectiveAPIPort(c.Gateway.APIPort)
	listeners := []struct {
		key  string
		port int
	}{
		{"ingress_port", c.OpenShellIngressPort()},
		{"egress_port", c.OpenShellEgressPort()},
	}
	var errs []error
	for _, l := range listeners {
		if l.port > 65535 {
			errs = append(errs, fmt.Errorf("%s: gateway.api_port %d leaves no room for the derived port %d; set openshell.%s",
				l.key, apiPort, l.port, l.key))
			continue
		}
		if l.port == apiPort {
			errs = append(errs, fmt.Errorf("%s %d collides with gateway.api_port", l.key, l.port))
		}
		if c.Guardrail.Port > 0 && l.port == c.Guardrail.Port {
			errs = append(errs, fmt.Errorf("%s %d collides with guardrail.port", l.key, l.port))
		}
	}
	if in, eg := listeners[0].port, listeners[1].port; in == eg {
		errs = append(errs, fmt.Errorf("ingress_port and egress_port resolve to the same port %d", in))
	}
	return errors.Join(errs...)
}

// validateOpenShellTrustedCABundle checks the shape of
// sandbox.openshell.trusted_ca_bundle; the file itself is read when an image is
// built and by `sandbox doctor`.
func validateOpenShellTrustedCABundle(p string) error {
	switch {
	case p == "":
		return nil
	case len(p) > 4096:
		return errors.New("trusted_ca_bundle is longer than 4096 bytes")
	case strings.TrimSpace(p) != p || strings.ContainsAny(p, "\x00\n\r"):
		return fmt.Errorf("trusted_ca_bundle %q has surrounding spaces or control characters", p)
	case !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "~/"):
		return fmt.Errorf("trusted_ca_bundle %q must be an absolute path or start with ~/", p)
	}
	return nil
}

// validateManagedTrustedCABundle: an administrator's
// sandbox.openshell.trusted_ca_bundle names a file by absolute path (the gateway's
// service account has no home of the user's).
func (c *Config) validateManagedTrustedCABundle() error {
	if p := c.Sandbox.OpenShell.TrustedCABundle; p != "" && managed.IsManagedEnterprise(c.DeploymentMode) && !strings.HasPrefix(p, "/") {
		return fmt.Errorf("trusted_ca_bundle %q: a managed configuration needs an absolute path to an administrator-owned file", p)
	}
	return nil
}

// Validate checks the openshell section's values and relationships. The v8
// schema owns shape; this also protects programmatic configs and checks what
// the schema cannot express (quantities, distinct ports, known lockable keys).
// Config.ValidateOpenShell adds the checks that need the rest of the config.
func (o *SandboxConfig) Validate() error {
	if o == nil {
		return nil
	}
	var errs []error
	check := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	check(validateOpenShellBinary(o.OpenShell.Binary))
	check(validateOpenShellImage(o.OpenShell.Image))
	for _, p := range []struct{ name, value string }{{"box.binary", o.Box.Binary}, {"box.data_dir", o.Box.DataDir}} {
		if p.value != "" && (!filepath.IsAbs(p.value) || filepath.Clean(p.value) != p.value) {
			check(fmt.Errorf("%s must be an absolute, clean path", p.name))
		}
	}
	check(validateOpenShellTrustedCABundle(o.OpenShell.TrustedCABundle))
	check(validateOpenShellPort("ingress_port", o.IngressPort, true))
	check(validateOpenShellPort("egress_port", o.OpenShell.EgressPort, true))
	if o.IngressPort != 0 && o.IngressPort == o.OpenShell.EgressPort {
		check(fmt.Errorf("ingress_port and egress_port must differ (both %d)", o.IngressPort))
	}
	check(validateOpenShellEnum("profile", o.Profile, true,
		OpenShellProfileOpen, OpenShellProfileBalanced, OpenShellProfileStrict))
	check(validateOpenShellEnum("workdir.mode", o.Workdir.Mode, true,
		OpenShellWorkdirMount, OpenShellWorkdirCopy))
	check(validateOpenShellEnum("workdir.on_exit", o.Workdir.OnExit, true,
		OpenShellOnExitAsk, OpenShellOnExitKeep, OpenShellOnExitUndo))
	check(validateOpenShellEnum("egress.feed", o.Egress.Feed, true,
		OpenShellFeedBuiltin, OpenShellFeedNone))
	check(validateOpenShellEnum("token_delivery", o.OpenShell.TokenDelivery, true,
		OpenShellTokenDeliveryProvider, OpenShellTokenDeliveryEnv))
	check(validateOpenShellEnum("llm", o.LLM, true, OpenShellLLMChoices...))
	check(validateOpenShellEnum("backend", o.Backend, true, sandboxbackend.Names()...))
	check(validateOpenShellNonNegative("workdir.max_upload_mb", o.Workdir.MaxUploadMB))
	check(validateOpenShellNonNegative("workdir.git_depth", o.Workdir.GitDepth))
	check(validateOpenShellUndoIgnored(o.Workdir.UndoIgnored))
	check(validateOpenShellNonNegative("egress.large_upload_mb", o.Egress.LargeUploadMB))
	check(validateOpenShellNonNegative("approvals.debounce_ms", o.Approvals.DebounceMs))
	for i, port := range o.Egress.Ports {
		check(validateOpenShellPort(fmt.Sprintf("egress.ports[%d]", i), port, false))
	}
	for i, port := range o.MCP.HostPorts {
		check(validateOpenShellPort(fmt.Sprintf("mcp.host_ports[%d]", i), port, false))
	}
	check(ValidateOpenShellProjectGlobs("workdir.masks", o.Workdir.Masks))
	check(ValidateOpenShellProjectGlobs("workdir.unmask", o.Workdir.Unmask))
	check(validateOpenShellEgressPatterns("egress.block", o.Egress.Block))
	check(validateOpenShellEgressPatterns("egress.allow", o.Egress.Allow))
	check(validateOpenShellEgressPatterns("egress.unblocked", o.Egress.Unblocked))
	check(validateOpenShellNames("harnesses", o.Harnesses))
	check(validateOpenShellNames("wrappers", o.Wrappers))
	for name := range o.OpenShell.Image.HarnessVersions {
		if !openShellHarnessVersionKey.MatchString(name) {
			check(fmt.Errorf("image.harness_versions: invalid harness name %q (use letters, digits, \"_\" and \"-\")", name))
		}
	}
	check(validateOpenShellResources("resources", o.Resources))
	check(o.Admin.validateAs("admin"))
	check(o.Admin.hostScopeError("admin"))
	return errors.Join(errs...)
}

func validateOpenShellImage(i OpenShellImageConfig) error {
	if i.PullPolicy != "" && i.PullPolicy != "if_not_present" && i.PullPolicy != "never" {
		return fmt.Errorf("image.pull_policy %q must be if_not_present or never (always would fetch locally built sandbox overlays)", i.PullPolicy)
	}
	for name, ref := range map[string]string{"supervisor": i.Supervisor, "sandbox_runtime": i.SandboxRuntime} {
		if ref != "" && (strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, " \t\r\n") || (strings.Contains(ref, "@") && !strings.Contains(ref, "@sha256:"))) {
			return fmt.Errorf("image.%s must be a Docker image tag or digest reference", name)
		}
	}
	if i.PullPolicy == "never" {
		for name, ref := range map[string]string{"base": i.Base, "supervisor": i.Supervisor, "sandbox_runtime": i.SandboxRuntime} {
			if !openShellImageID.MatchString(ref) {
				return fmt.Errorf("image.%s must be an immutable local sha256 image ID when image.pull_policy is never", name)
			}
		}
	}
	if p := i.RegistryPrefix; p != "" {
		host, _, _ := strings.Cut(p, "/")
		if !openShellRegistryPrefix.MatchString(p) || strings.Contains(p, "..") ||
			(!strings.ContainsAny(host, ".:") && host != "localhost") {
			return errors.New("image.registry_prefix must be a registry/repository prefix without a scheme or credentials")
		}
	}
	return nil
}

// validateAs checks one floor section: sandbox.admin (prefix "admin") or a
// profile's sandbox section (prefix "sandbox", the same type).
func (a *SandboxAdminConfig) validateAs(prefix string) error {
	a.foldEnumCase()
	var errs []error
	check := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	if a.RequiredPackDigest != "" {
		if !openShellPackDigest.MatchString(a.RequiredPackDigest) {
			check(fmt.Errorf("%s.required_pack_digest %q must be sha256:<64 lowercase hex digits>", prefix, a.RequiredPackDigest))
		}
		if strings.TrimSpace(a.RequiredPack) == "" {
			check(fmt.Errorf("%s.required_pack_digest needs %s.required_pack", prefix, prefix))
		}
	}
	check(validateOpenShellEnum(prefix+".min_profile", a.MinProfile, true,
		OpenShellProfileOpen, OpenShellProfileBalanced, OpenShellProfileStrict))
	check(validateOpenShellNames(prefix+".allowed_harnesses", a.AllowedHarnesses))
	check(validateOpenShellEgressPatterns(prefix+".egress_block", a.EgressBlock))
	check(validateOpenShellEgressPatterns(prefix+".egress_allow_only", a.EgressAllowOnly))
	for i, pattern := range a.RequireCopyFor {
		if err := ValidateOpenShellCopyPattern(pattern); err != nil {
			check(fmt.Errorf("%s.require_copy_for[%d]: %w", prefix, i, err))
		}
	}
	check(validateOpenShellResources(prefix+".max_resources", a.MaxResources))
	for i, key := range a.Locked {
		if !isOpenShellLockableKey(strings.TrimSpace(key)) {
			check(fmt.Errorf("%s.locked[%d]: %q is not a lockable key (want one of %s)",
				prefix, i, key, strings.Join(OpenShellLockableKeys, ", ")))
		}
	}
	check(a.validateManagedFloor(prefix))
	check(a.validateRuntimeKeys(prefix))
	check(a.validateAskKeys(prefix))
	return errors.Join(errs...)
}

func isOpenShellLockableKey(key string) bool {
	for _, known := range OpenShellLockableKeys {
		if key == known {
			return true
		}
	}
	return false
}

// validateOpenShellBinary accepts the default (empty), a command name looked
// up on PATH, or an absolute path. A relative path with a separator
// ("bin/openshell", "./openshell", "~/bin/openshell": nothing expands "~")
// would run from the working directory: for `sandbox run` and `sandbox
// connect` that is the project folder, which may be an untrusted repository.
func validateOpenShellBinary(binary string) error {
	b := strings.TrimSpace(binary)
	if b == "" || filepath.IsAbs(b) || !strings.ContainsAny(b, `/\`) {
		return nil
	}
	return fmt.Errorf("binary %q must be a command name on PATH or an absolute path", binary)
}

func validateOpenShellPort(field string, port int, zeroOK bool) error {
	if port == 0 && zeroOK {
		return nil
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("%s %d must be between 1 and 65535", field, port)
	}
	return nil
}

func validateOpenShellNonNegative(field string, value int) error {
	if value < 0 {
		return fmt.Errorf("%s must not be negative", field)
	}
	return nil
}

// openShellAdminEnumKeys are the floor settings (sandbox.admin and a
// guardrail profile's sandbox section) whose values are lowercase words.
var openShellAdminEnumKeys = []string{"when_unavailable", "user_approvals", "on_silence", "foreign_sandboxes", "driver_fallback", "min_profile",
	"sandbox_class", "unattended_asks", "git_push"}

// foldOpenShellEnumCase lowercases, in a parsed config document, the string
// values of the administrator's OpenShell settings whose values are
// lowercase words (enterprise.sandbox.openshell and the sandbox floors): a value in
// any letter case means the same (#1226). The schema lists only the
// lowercase words, so `install: Prerequisite`, `driver: VM` or
// `foreign_sandboxes: Alert` were refused by config validate and ensure
// while the loader folded the agent names next to them (GAP-0691). The
// schema check, the typed decode and the plain projection read the folded
// value; the loader folds the same floor settings (foldEnumCase), and the
// file itself is not changed. The user's own openshell settings, which the
// Python writer checks the same way (testdata/openshell
// config_validation_cases.yaml), keep their exact words.
func foldOpenShellEnumCase(root *yaml.Node) {
	lower := func(mapping *yaml.Node, keys ...string) {
		for _, key := range keys {
			if v := v8YAMLMapValue(mapping, key); v != nil && v.Kind == yaml.ScalarNode && v.ShortTag() == "!!str" {
				v.Value = strings.ToLower(v.Value)
			}
		}
	}
	lower(enterpriseOpenShellNode(root), "install", "driver", "driver_fallback")
	lower(v8YAMLMapValue(sandboxSectionNode(root), "admin"), openShellAdminEnumKeys...)
	if profiles := v8YAMLMapValue(v8YAMLMapValue(root, "guardrail"), "profiles"); profiles != nil && profiles.Kind == yaml.MappingNode {
		for i := 1; i < len(profiles.Content); i += 2 {
			lower(v8YAMLMapValue(profiles.Content[i], "sandbox"), openShellAdminEnumKeys...)
		}
	}
}

// foldEnumCase lowercases a floor's settings that openShellAdminEnumKeys
// name, for a configuration the loader decoded from the file itself
// (foldOpenShellEnumCase folds the same in the document).
func (a *SandboxAdminConfig) foldEnumCase() {
	for _, v := range []*string{&a.WhenUnavailable, &a.UserApprovals, &a.OnSilence, &a.ForeignSandboxes, &a.DriverFallback, &a.MinProfile,
		&a.SandboxClass, &a.UnattendedAsks, &a.GitPush} {
		*v = strings.ToLower(*v)
	}
}

func validateOpenShellEnum(field, value string, emptyOK bool, allowed ...string) error {
	if value == "" && emptyOK {
		return nil
	}
	for _, candidate := range allowed {
		if value == candidate {
			return nil
		}
	}
	return fmt.Errorf("%s %q must be one of %s", field, value, strings.Join(allowed, ", "))
}

func validateOpenShellNames(field string, names []string) error {
	for i, name := range names {
		if !openShellNamePattern.MatchString(strings.TrimSpace(name)) {
			return fmt.Errorf("%s[%d]: invalid name %q", field, i, name)
		}
	}
	return nil
}

// ValidateOpenShellProjectGlobs checks every entry of a project glob list
// (ValidateOpenShellProjectGlob) and names the first bad one by index.
func ValidateOpenShellProjectGlobs(field string, globs []string) error {
	for i, glob := range globs {
		if err := ValidateOpenShellProjectGlob(glob); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}
	}
	return nil
}

func validateOpenShellEgressPatterns(field string, patterns []string) error {
	for i, pattern := range patterns {
		if err := ValidateOpenShellEgressPattern(pattern); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}
	}
	return nil
}

func validateOpenShellResources(field string, r SandboxResourcesConfig) error {
	if r.CPU != "" {
		if _, err := ParseOpenShellCPU(r.CPU); err != nil {
			return fmt.Errorf("%s.%w", field, err)
		}
	}
	if r.Memory != "" {
		if _, err := ParseOpenShellMemory(r.Memory); err != nil {
			return fmt.Errorf("%s.%w", field, err)
		}
	}
	return nil
}
