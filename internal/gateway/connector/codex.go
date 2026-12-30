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

package connector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/envvars"
	"github.com/defenseclaw/defenseclaw/internal/pathidentity"
	"github.com/pelletier/go-toml/v2"
)

// CodexConnector is the hook-only security surface for OpenAI Codex.
// It does not interpose on chat traffic; codex-cli talks directly to
// its native upstream (api.openai.com or the ChatGPT backend). The
// connector wires hooks and agent-turn notifications into
// ~/.codex/config.toml:
//   - codex-hook.sh under [hooks] for tool-call inspection
//   - notify-bridge.sh wired to `notify` for agent-turn events
//
// Host installs do not configure native OTLP: Codex cannot prove who owns a
// replaced loopback listener before exporting. Isolated sandbox rendering
// keeps its own receiver within the sandbox boundary.
//
// Implements ComponentScanner, StopScanner.
type CodexConnector struct {
	gatewayToken string

	// Emit a single `[SECURITY]` warning per process the first time
	// the loopback bypass is exercised while a gateway token is
	// configured. The native-binary loopback carve-out is intentional
	// (see Authenticate), but operators must see it surfaced at least
	// once so they know a non-token-authed path is live.
	loopbackWarn sync.Once

	// Provider snapshot recorded at setup time (avarice F-1365). Used
	// by Authenticate to accept loopback callers that present a
	// Bearer token matching one of the operator-configured codex
	// provider keys — this is how the native codex CLI continues to
	// authenticate without an X-DC-Auth header.
	snapshotMu sync.RWMutex
	providers  map[string]CodexProviderEntry
}

// CodexProviderEntry mirrors the fields the codex Authenticate path
// reads off ~/.codex/config.toml's [model_providers.*] table. Only
// APIKey is consulted today; the struct is exported so test code can
// inject a snapshot via SetProviderSnapshot.
type CodexProviderEntry struct {
	APIKey string
}

// SetProviderSnapshot replaces the operator-recorded codex provider
// list. Called by the sidecar after parsing config.toml; tests inject
// directly. Safe to call concurrently with Authenticate.
func (c *CodexConnector) SetProviderSnapshot(providers map[string]CodexProviderEntry) {
	if c == nil {
		return
	}
	c.snapshotMu.Lock()
	defer c.snapshotMu.Unlock()
	c.providers = providers
}

// NewCodexConnector creates a new Codex connector.
func NewCodexConnector() *CodexConnector {
	return &CodexConnector{}
}

// codexLifecycleMu complements the cross-process lifecycle lock. File-lock
// semantics for separately opened descriptors differ across supported Unix
// variants, so the process-local mutex is required as well.
var codexLifecycleMu sync.Mutex

func withCodexLifecycleTransaction(opts SetupOpts, fn func() error) error {
	if strings.TrimSpace(opts.DataDir) == "" {
		return fmt.Errorf("codex lifecycle transaction: empty data dir")
	}
	// Keep the lifecycle lock at the already-selected data root. Creating the
	// hooks directory before native executable/policy validation would leave a
	// false installation artifact after a fail-closed discovery refusal.
	lockDir := opts.DataDir
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return fmt.Errorf("codex lifecycle transaction: create lock dir: %w", err)
	}

	codexLifecycleMu.Lock()
	defer codexLifecycleMu.Unlock()
	return withOwnedFileLock(filepath.Join(lockDir, codexLifecycleLockName), fn)
}

type codexSetupRuntimeSnapshot struct {
	hookDir        string
	hookDirExisted bool
	files          []codexSetupRuntimeFileSnapshot
}

type codexSetupRuntimeFileSnapshot struct {
	path    string
	existed bool
	data    []byte
	perm    os.FileMode
}

var codexWriteHookScriptsForSetup = WriteHookScriptsForConnectorObjectWithOpts

func snapshotCodexSetupRuntime(opts SetupOpts, connector *CodexConnector) (codexSetupRuntimeSnapshot, error) {
	var snapshot codexSetupRuntimeSnapshot
	hookDir := filepath.Join(opts.DataDir, "hooks")
	snapshot.hookDir = hookDir
	if info, err := os.Lstat(hookDir); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return snapshot, fmt.Errorf("Codex hook runtime path is not an ordinary directory: %s", hookDir) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
		snapshot.hookDirExisted = true
	} else if !os.IsNotExist(err) {
		return snapshot, fmt.Errorf("inspect Codex hook runtime directory: %w", err)
	}

	paths := make(map[string]os.FileMode)
	for _, path := range hookScriptPathsForConnector(opts, connector) {
		paths[path] = 0o700
	}
	for _, name := range hookHelperScripts {
		paths[filepath.Join(hookDir, name)] = 0o600
	}
	for _, path := range []string{
		filepath.Join(hookDir, ".token"),
		// The per-user hook writer records the gateway helper path here; a
		// failed Setup puts it back as found like every other runtime file.
		filepath.Join(hookDir, ".gateway-helper"),
		filepath.Join(hookDir, hookConfigSidecarName),
		filepath.Join(hookDir, hookConfigSidecarName+".lock"),
		filepath.Join(hookDir, hookConfigSidecarName+".codex"),
	} {
		paths[path] = 0o600
	}
	hookTokenPath, err := HookTokenFilePath(hookDir, connector.Name())
	if err != nil {
		return snapshot, fmt.Errorf("resolve Codex hook token path for setup snapshot: %w", err)
	}
	paths[hookTokenPath] = 0o600
	otlpTokenPath, err := OTLPPathTokenFilePath(opts.DataDir, OTLPScopeCodex)
	if err != nil {
		return snapshot, fmt.Errorf("resolve Codex OTLP token path for setup snapshot: %w", err)
	}
	paths[otlpTokenPath] = 0o600
	paths[otlpTokenPath+".lock"] = 0o600
	for _, path := range []string{
		filepath.Join(opts.DataDir, "codex_config_backup.json"),
		managedFileBackupPath(opts.DataDir, connector.Name(), "config.toml"),
		managedFileBackupPath(
			opts.DataDir,
			connector.Name(),
			codexManagedConfigLogicalName,
		),
	} {
		paths[path] = 0o600
	}
	if codexDotEnvSupported() {
		// A symlinked .env (dotfile managers) is edited through the link by
		// the atomic transform and is not snapshotted here.
		dotEnvPath := codexDotEnvPath()
		if info, err := os.Lstat(dotEnvPath); os.IsNotExist(err) || (err == nil && info.Mode().IsRegular()) {
			paths[dotEnvPath] = codexDotEnvPerm(dotEnvPath)
		}
	}

	for path, perm := range paths {
		fileSnapshot := codexSetupRuntimeFileSnapshot{path: path, perm: perm}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			snapshot.files = append(snapshot.files, fileSnapshot)
			continue
		}
		if err != nil {
			return snapshot, fmt.Errorf("inspect Codex setup runtime artifact %s: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return snapshot, fmt.Errorf("Codex setup runtime artifact is not a regular file: %s", path) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
		data, ok := readStableNativeWindowsFile(path, nativeCodeGuardFileMaxBytes)
		if !ok {
			return snapshot, fmt.Errorf("Codex setup runtime artifact is unsafe or changing: %s", path) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
		fileSnapshot.existed = true
		fileSnapshot.data = data
		snapshot.files = append(snapshot.files, fileSnapshot)
	}
	return snapshot, nil
}

func restoreCodexSetupRuntime(snapshot codexSetupRuntimeSnapshot) error {
	var restoreErrors []error
	for _, file := range snapshot.files {
		if err := atomicTransformValidateNoReparsePathPlatform(file.path); err != nil {
			restoreErrors = append(
				restoreErrors,
				fmt.Errorf("validate Codex setup runtime rollback path %s: %w", file.path, err),
			)
			continue
		}
		if file.existed {
			if err := atomicWriteFile(file.path, file.data, file.perm); err != nil {
				restoreErrors = append(
					restoreErrors,
					fmt.Errorf("restore Codex setup runtime artifact %s: %w", file.path, err),
				)
			}
			continue
		}
		if info, err := os.Lstat(file.path); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				restoreErrors = append(
					restoreErrors,
					fmt.Errorf("refuse to remove replaced Codex setup runtime artifact %s", file.path),
				)
				continue
			}
			if err := os.Remove(file.path); err != nil {
				restoreErrors = append(
					restoreErrors,
					fmt.Errorf("remove new Codex setup runtime artifact %s: %w", file.path, err),
				)
			}
		} else if !os.IsNotExist(err) {
			restoreErrors = append(
				restoreErrors,
				fmt.Errorf("inspect new Codex setup runtime artifact %s: %w", file.path, err),
			)
		}
	}
	if !snapshot.hookDirExisted {
		hookDir := snapshot.hookDir
		if hookDir != "" {
			entries, err := os.ReadDir(hookDir)
			if err == nil && len(entries) == 0 {
				if err := os.Remove(hookDir); err != nil && !os.IsNotExist(err) {
					restoreErrors = append(
						restoreErrors,
						fmt.Errorf("remove new empty Codex hook runtime directory: %w", err),
					)
				}
			} else if err != nil && !os.IsNotExist(err) {
				restoreErrors = append(
					restoreErrors,
					fmt.Errorf("inspect new Codex hook runtime directory: %w", err),
				)
			}
		}
	}
	return errors.Join(restoreErrors...)
}

func (c *CodexConnector) rollbackSetupAfterSnapshot(
	opts SetupOpts,
	snapshot codexSetupRuntimeSnapshot,
	primary error,
	restoreConfig bool,
	restoreManagedHooks bool,
) error {
	rollbackErrors := []error{primary}
	if restoreConfig {
		if err := c.restoreCodexConfig(opts); err != nil {
			rollbackErrors = append(
				rollbackErrors,
				fmt.Errorf("codex config rollback after setup failure: %w", err),
			)
		}
	}
	if restoreManagedHooks {
		if err := c.restoreCodexManagedHooks(opts); err != nil {
			rollbackErrors = append(
				rollbackErrors,
				fmt.Errorf("codex managed hook rollback after setup failure: %w", err),
			)
		}
	}
	if err := restoreCodexSetupRuntime(snapshot); err != nil {
		rollbackErrors = append(
			rollbackErrors,
			fmt.Errorf("codex runtime rollback after setup failure: %w", err),
		)
	}
	return errors.Join(rollbackErrors...)
}

func (c *CodexConnector) Name() string        { return "codex" }
func (c *CodexConnector) HookAPIPath() string { return "/api/v1/codex/hook" }

func (c *CodexConnector) NotifyAPIPath() string { return "/api/v1/codex/notify" }

// HookScriptNames implements HookScriptOwner (plan C2 / S2.5). Codex
// owns codex-hook.sh; the generic inspect-* scripts come from the
// shared list maintained by WriteHookScriptsForConnector. Including
// a non-existent template name here produces an explicit write
// error rather than a silent skip — the embed FS is authoritative.
func (c *CodexConnector) HookScriptNames(SetupOpts) []string {
	return []string{"codex-hook.sh"}
}
func (c *CodexConnector) Description() string {
	return "config.toml hooks, otel and notify patch + versioned hook matrix (6-11 events, component scanning); optional route-only model_providers entry"
}
func (c *CodexConnector) ToolInspectionMode() ToolInspectionMode { return ToolModeBoth }
func (c *CodexConnector) SubprocessPolicy() SubprocessPolicy     { return SubprocessNone }

func (c *CodexConnector) Setup(ctx context.Context, opts SetupOpts) error {
	if runtime.GOOS == "windows" && opts.ManagedEnterprise {
		return errors.New("managed Windows Codex hooks require the administrator-owned machine requirements installer")
	}
	if opts.CodexNativeReview != nil {
		contract, err := codexHookContractForSetup(opts)
		if err != nil {
			return err
		}
		if err := validateCodexNativeReviewSetup(opts, contract); err != nil {
			return err
		}
	}
	return withCodexLifecycleTransaction(opts, func() error {
		if err := c.checkAgentSettings(opts); err != nil {
			return err
		}
		if previous, err := codexPreviousSetupRoot(opts.DataDir); err != nil {
			return err
		} else if previous != "" {
			// Moving the hooks tears down the earlier home before the policy
			// check of setupLocked refuses a Codex that updated in place.
			// Refuse it first, so the refusal still changed nothing and a
			// gateway start keeps the earlier hooks (GAP-0249).
			if err := refuseChangedCodexExecutable(opts); err != nil {
				return err
			}
			selected := codexHomeDir()
			if err := os.Setenv("CODEX_HOME", previous); err != nil {
				return err
			}
			defer os.Setenv("CODEX_HOME", selected)
			if err := c.teardownLocked(ctx, opts); err != nil {
				return fmt.Errorf("move Codex hooks from %s: %w", previous, err)
			}
			if err := os.Setenv("CODEX_HOME", selected); err != nil {
				return err
			}
			if err := c.setupLocked(ctx, opts); err != nil {
				_ = os.Setenv("CODEX_HOME", previous)
				restoreErr := c.setupLocked(ctx, opts)
				_ = os.Setenv("CODEX_HOME", selected)
				if restoreErr != nil {
					return fmt.Errorf("set up Codex under %s: %w; previous home restoration: %v", selected, err, restoreErr)
				}
				return fmt.Errorf("set up Codex under %s: %w; previous home restored", selected, err)
			}
			return nil
		}
		return c.setupLocked(ctx, opts)
	})
}

// refuseChangedCodexExecutable returns the refusal setupLocked would give a
// Windows Codex whose executable no longer matches the evidence setup sealed,
// and nil for anything else (setupLocked reports that itself).
func refuseChangedCodexExecutable(opts SetupOpts) error {
	if runtime.GOOS != "windows" || strings.TrimSpace(opts.AgentExecutable) == "" {
		return nil
	}
	if _, err := validateCodexPolicyExecutable(opts); AgentExecutableChangedBeforeChange(err) {
		return fmt.Errorf("inspect effective Codex managed requirements: %w", err)
	}
	return nil
}

// checkAgentSettings refuses, before Setup changes anything, a per-user
// config.toml that Setup must not rewrite: one that turns Codex hooks off
// (the user's choice, GAP-1094), that does not parse, or whose hooks the merge
// Setup runs cannot read (a hooks table or event of the wrong type). The earlier hooks and
// the user's setting stay as they are, and a gateway start keeps the other
// connectors (GAP-0578). Managed installs keep their hooks in protected
// requirements, so their patch decides.
func (c *CodexConnector) checkAgentSettings(opts SetupOpts) error {
	if opts.ManagedEnterprise {
		return nil
	}
	path := codexConfigPath()
	// The config writer refuses a Codex home through a link on Windows; say so
	// before Setup moves the hooks from an earlier home (GAP-2339).
	if err := codexHomeLinkRefusal(filepath.Dir(path)); err != nil {
		return err
	}
	// Match the writer's boundary: an OSS account may keep its dotfiles on a
	// user-owned volume, while an enterprise per-user home binding is confined.
	if home := activeUserHomeOverride(); home != "" && runtime.GOOS != "windows" {
		target, outside, err := AgentConfigOutsideHome(home, path)
		if err != nil {
			return refuseForAgentConfig(fmt.Errorf("inspect Codex config %s: %w; fix the link, then run: defenseclaw-gateway restart", path, err)) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
		}
		if outside {
			return refuseForAgentConfig(&AgentConfigOutsideHomeError{Path: path, Target: target})
		}
	}
	if _, err := userOwnedSettingsReadPath(path); err != nil {
		return refuseForAgentConfig(fmt.Errorf("inspect Codex config %s: %w; fix the link, then run: defenseclaw-gateway restart", path, err)) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil // only an absent config can be created by Setup
	}
	if err != nil {
		return refuseForAgentConfig(fmt.Errorf("inspect Codex config %s: %w; fix the file, then run: defenseclaw-gateway restart", path, err)) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return refuseForAgentConfig(fmt.Errorf("Codex config %s cannot be read: %w; fix the file, then run: defenseclaw-gateway restart", path, err)) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	cfg := map[string]interface{}{}
	if err := parseCodexTOML(data, &cfg); err != nil {
		return refuseForAgentConfig(fmt.Errorf("Codex config %s does not parse (%v); fix the file, then run: defenseclaw-gateway restart", codexTOMLErrorLocation(path, err), err)) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
	}
	if raw, exists := cfg["hooks"]; exists {
		if _, ok := raw.(map[string]interface{}); !ok {
			return refuseForAgentConfig(fmt.Errorf("Codex hooks configuration in %s has unsupported type %T; refusing to replace it; fix the file, then run: defenseclaw-gateway restart", path, raw)) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
	}
	features, _ := cfg["features"].(map[string]interface{})
	for _, key := range []string{"hooks", "codex_hooks"} {
		if enabled, ok := features[key].(bool); ok && !enabled {
			return refuseForAgentConfig(fmt.Errorf( //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
				"Codex hooks are turned off in %s ([features] %s = false), so Codex runs no DefenseClaw hook; turn them back on with: codex features enable hooks, then run: defenseclaw-gateway restart",
				path, key,
			))
		}
	}
	// Setup cannot rewrite a DefenseClaw handler that shares a matcher group
	// with other handlers in two layouts: a second DefenseClaw handler there
	// (GAP-1983, GAP-2007), and DefenseClaw's handler in a group whose
	// matcher is not DefenseClaw's (GAP-2007). Run Setup's own hook merge on
	// the file as read and refuse them here, before Setup changes anything:
	// `defenseclaw setup` asks this before it restarts the gateway, so the
	// running gateway keeps its registration, and a gateway start keeps every
	// other connector instead of failing.
	if hooks, ok := cfg["hooks"].(map[string]interface{}); ok && strings.TrimSpace(opts.DataDir) != "" {
		hooksDir := filepath.Join(opts.DataDir, "hooks")
		hookScript := filepath.ToSlash(filepath.Join(hooksDir, "codex-hook.sh"))
		// A hook contract Setup cannot build for this Codex is the install's
		// problem, not the file's: Setup reports it its own way, so the check
		// leaves it alone. Past that point every merge error comes from the
		// file as read (a hooks table or event of the wrong type, trust state
		// that does not read), Setup would hit the same one, and the check
		// refuses it before anything changes (GAP-2115).
		if _, contractErr := codexHookContractForSetup(opts); contractErr != nil {
			return nil
		}
		if err := mergeOwnedCodexHooks(hooks, path, hookScript, hooksDir, opts, true); err != nil {
			var repair *codexHookRepairError
			if errors.As(err, &repair) {
				return refuseForAgentConfig(err)
			}
			return refuseForAgentConfig(fmt.Errorf("Codex config %s cannot be updated: %w; fix the file, then run: defenseclaw-gateway restart", path, err)) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
	}
	return nil
}

func codexPreviousSetupRoot(dataDir string) (string, error) {
	if codexExplicitSetupTarget() == "" {
		return "", nil
	}
	backup, err := loadManagedFileBackupPath(managedFileBackupPath(dataDir, "codex", "config.toml"))
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read previous Codex setup: %w", err)
	}
	if backup.Connector != "codex" || backup.LogicalName != "config.toml" {
		return "", fmt.Errorf("previous Codex setup has invalid backup identity")
	}
	previous, err := normalizeManagedTargetPath(backup.Path)
	if err != nil {
		return "", err
	}
	if filepath.Base(previous) != "config.toml" {
		return "", fmt.Errorf("previous Codex setup has invalid config target")
	}
	if !sameManagedTargetPath(previous, filepath.Join(codexHomeDir(), "config.toml")) {
		return filepath.Dir(previous), nil
	}
	return "", nil
}

func (c *CodexConnector) setupLocked(ctx context.Context, opts SetupOpts) error {
	// Inspect Codex's effective requirements before creating tokens, hook
	// scripts, backups, or touching config.toml. A managed-only deployment
	// ignores user hooks, so proceeding would report a protected install while
	// Codex silently bypasses every DefenseClaw handler.
	if err := enforceCodexUserHookPolicy(ctx, opts); err != nil {
		return err
	}
	runtimeSnapshot, err := snapshotCodexSetupRuntime(opts, c)
	if err != nil {
		return fmt.Errorf("snapshot Codex setup runtime: %w", err)
	}

	// Hook-only connector: patchCodexConfig wires hooks, OTel, and the
	// notify bridge without rewriting provider URLs or exporting a
	// global OPENAI_BASE_URL. The legacy LLM-proxy surface has been
	// removed — Codex talks directly to its native upstream and
	// DefenseClaw observes host sessions through hooks.

	if opts.sandboxNativeOTLP {
		otlpToken, tokenErr := resolveSetupOTLPPathToken(opts.DataDir, OTLPScopeCodex, opts.OTLPPathToken)
		if tokenErr != nil {
			return c.rollbackSetupAfterSnapshot(
				opts, runtimeSnapshot, fmt.Errorf("codex scoped OTLP token: %w", tokenErr), false, false,
			)
		}
		opts.OTLPPathToken = otlpToken
	}

	hookDir := filepath.Join(opts.DataDir, "hooks")
	// Plan C2: HookScriptOwner-driven. codex_hook.sh ships from the
	// connector method; generic inspect-* scripts come from the
	// shared list inside writeHookScriptsCommon.
	if err := codexWriteHookScriptsForSetup(hookDir, opts, c); err != nil {
		return c.rollbackSetupAfterSnapshot(
			opts,
			runtimeSnapshot,
			fmt.Errorf("codex hook script: %w", err),
			false,
			false,
		)
	}

	hookScript := filepath.Join(hookDir, "codex-hook.sh")
	if runtime.GOOS == "windows" {
		// Current Codex ignores CODEX_HOME/managed_config.toml on Windows, so a
		// per-user install registers its matrix in config.toml (below) and
		// removes the one an earlier release left in the ignored layer.
		if err := c.migrateCodexManagedHooks(opts); err != nil {
			return c.rollbackSetupAfterSnapshot(
				opts,
				runtimeSnapshot,
				fmt.Errorf("codex managed_config.toml hook migration: %w", err),
				false,
				false,
			)
		}
	}
	// A config.toml that went missing after DefenseClaw managed it gets the
	// account's settings back before the hooks go in (GAP-0581). The
	// runtime snapshot was taken before, so a rollback removes it again.
	if err := seedMissingPerUserSettings(c.Name(), opts); err != nil {
		return c.rollbackSetupAfterSnapshot(
			opts, runtimeSnapshot, fmt.Errorf("codex config.toml put back: %w", err), false, false,
		)
	}
	if err := c.patchCodexConfig(opts, hookScript); err != nil {
		return c.rollbackSetupAfterSnapshot(
			opts,
			runtimeSnapshot,
			fmt.Errorf("codex config.toml patch: %w", err),
			false,
			false,
		)
	}
	// Route-only provider entry from config.yaml (removed when not routed).
	if err := c.ApplyRouteOnly(opts, opts.RouteOnly); err != nil {
		return c.rollbackSetupAfterSnapshot(
			opts,
			runtimeSnapshot,
			fmt.Errorf("codex route-only: %w", err),
			false,
			false,
		)
	}
	if !opts.sandboxNativeOTLP {
		if err := RemoveOTLPPathToken(opts.DataDir, OTLPScopeCodex); err != nil {
			return fmt.Errorf("revoke obsolete Codex native OTLP credential: %w", err)
		}
	}
	if opts.ManagedEnterprise {
		// Keep native exports and their bearer off HTTP(S)_PROXY.
		if err := ensureCodexDotEnvProxyBypass(opts); err != nil {
			return c.rollbackSetupAfterSnapshot(
				opts, runtimeSnapshot, fmt.Errorf("codex .env loopback NO_PROXY: %w", err), true, false,
			)
		}
	}

	if opts.InstallCodeGuard {
		if err := ensureCodexCodeGuardSkill(ctx, opts); err != nil {
			return c.rollbackSetupAfterSnapshot(
				opts,
				runtimeSnapshot,
				fmt.Errorf("codex CodeGuard skill install: %w", err),
				true,
				false,
			)
		}
	}
	// The file as it is now is the last known good copy.
	recordPerUserSettingsCopy(c.Name(), opts)

	return nil
}

func (c *CodexConnector) Teardown(ctx context.Context, opts SetupOpts) error {
	return withCodexLifecycleTransaction(opts, func() error {
		return c.teardownLocked(ctx, opts)
	})
}

func (c *CodexConnector) teardownLocked(ctx context.Context, opts SetupOpts) error {
	// The model provider goes back first: a dead route-only URL would break
	// every Codex turn (DESIGN 7.4).
	if err := c.ApplyRouteOnly(opts, nil); err != nil {
		return fmt.Errorf("codex teardown: route-only: %w", err)
	}
	if err := c.restoreCodexConfig(opts); err != nil {
		// Keep the scoped OTLP credential valid while config.toml may still
		// reference it. Revoking first would strand a partially restored Codex
		// config on a permanently unauthorized endpoint.
		return fmt.Errorf("codex teardown: config restore: %w", err)
	}
	if err := removeCodexDotEnvProxyBypass(opts); err != nil {
		return fmt.Errorf("codex teardown: .env loopback NO_PROXY: %w", err)
	}
	if runtime.GOOS == "windows" {
		if err := c.restoreCodexManagedHooks(opts); err != nil {
			return fmt.Errorf("codex teardown: managed hook restore: %w", err)
		}
	}
	if err := teardownCodexCodeGuardSkill(opts); err != nil {
		return fmt.Errorf("codex teardown: CodeGuard skill restore: %w", err)
	}

	if err := TeardownSubprocessEnforcement(opts); err != nil {
		return fmt.Errorf("codex teardown: subprocess enforcement: %w", err)
	}
	// Cached-PID safety: long-lived Codex sessions cache the absolute
	// hook path at startup. We replace codex-hook.sh in place with the
	// shared v0 tombstone (atomic rename, no ENOENT window) instead of
	// deleting it — see writeDisabledHookTombstone for the full
	// contract.
	if err := writeDisabledHookTombstone(opts, "codex-hook.sh", "Codex"); err != nil {
		return fmt.Errorf("codex teardown: disabled hook: %w", err)
	}
	if err := c.VerifyClean(opts); err != nil {
		return fmt.Errorf("codex teardown: verify clean before token revocation: %w", err)
	}
	if err := revokePerUserHookAPIToken(opts, c.Name()); err != nil {
		return fmt.Errorf("codex teardown: %w", err)
	}
	if err := RemoveOTLPPathToken(opts.DataDir, OTLPScopeCodex); err != nil {
		return fmt.Errorf("codex teardown: revoke scoped OTLP token: %w", err)
	}
	if err := removePerUserSettingsCopies(c.Name(), opts.DataDir); err != nil {
		return fmt.Errorf("codex teardown: remove the config copy: %w", err)
	}
	return nil
}

func (c *CodexConnector) VerifyClean(opts SetupOpts) error {
	var residual []string

	shimDir := filepath.Join(opts.DataDir, "shims")
	if entries, err := os.ReadDir(shimDir); err == nil && len(entries) > 0 {
		residual = append(residual, fmt.Sprintf("shims/ still has %d entries", len(entries)))
	}

	configPath := codexConfigPath()
	if data, err := os.ReadFile(configPath); err == nil {
		cfg := map[string]interface{}{}
		if err := parseCodexTOML(data, &cfg); err != nil {
			return fmt.Errorf("parse codex config while verifying cleanup: %w", err)
		} else {
			hooksDir := filepath.Join(opts.DataDir, "hooks")
			if hooks, ok := cfg["hooks"].(map[string]interface{}); ok {
				for eventType, val := range hooks {
					list, _ := val.([]interface{})
					for _, entry := range list {
						if isOwnedCodexHookGroup(entry, hooksDir) {
							residual = append(residual, fmt.Sprintf("config.toml hooks[%s] still contains defenseclaw hook", eventType))
							break
						}
					}
				}
			} else if _, exists := cfg["hooks"]; exists {
				return fmt.Errorf("verify Codex hooks: unsupported config.toml hooks type %T", cfg["hooks"])
			}
			residual = append(residual, codexOtelResidueFields(cfg["otel"], opts)...)
			if codexNotifyLooksManaged(cfg["notify"], opts) {
				residual = append(residual, "config.toml notify still points at defenseclaw bridge")
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read codex config while verifying cleanup: %w", err)
	}
	residual = append(residual, codexDotEnvResidue()...)
	if runtime.GOOS == "windows" {
		managedPath := codexManagedConfigPath()
		if data, err := os.ReadFile(managedPath); err == nil {
			cfg := map[string]interface{}{}
			if err := parseCodexTOML(data, &cfg); err != nil {
				return fmt.Errorf("parse Codex managed config while verifying cleanup: %w", err)
			}
			if hooks, ok := cfg["hooks"].(map[string]interface{}); ok {
				for eventType, val := range hooks {
					if eventType == "state" {
						continue
					}
					list, _ := val.([]interface{})
					for _, entry := range list {
						if isOwnedHook(entry, filepath.Join(opts.DataDir, "hooks")) {
							residual = append(residual, fmt.Sprintf("managed_config.toml hooks[%s] still contains defenseclaw hook", eventType))
							break
						}
					}
				}
			} else if _, exists := cfg["hooks"]; exists {
				return fmt.Errorf("verify Codex managed hooks: unsupported managed_config.toml hooks type %T", cfg["hooks"])
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("read Codex managed config while verifying cleanup: %w", err)
		}
	}
	if _, exists, err := loadCodexCodeGuardReceipt(
		opts,
		filepath.Join(codexPersonalSkillsDir(), nativeCodeGuardCodexSkillName),
	); err != nil {
		return fmt.Errorf("verify Codex CodeGuard cleanup: %w", err)
	} else if exists {
		residual = append(residual, "owned Codex CodeGuard skill receipt still exists")
	}
	if err := inspectCodexHooksJSON(opts, func(eventType string) {
		residual = append(residual, fmt.Sprintf("hooks.json hooks[%s] still contains defenseclaw hook", eventType))
	}); err != nil {
		return err
	}

	if len(residual) > 0 {
		return fmt.Errorf("codex teardown incomplete: %s", strings.Join(residual, "; "))
	}
	return nil
}

// Authenticate trusts loopback callers unconditionally because
// codex-cli is a native Rust binary with no fetch interceptor: it
// sends the upstream provider API key in the Authorization header and
// cannot inject X-DC-Auth. Denying loopback when a gateway token is
// configured would make codex fundamentally unroutable — every request
// would 401 and no guardrail would ever execute.
//
// Non-loopback callers (bridge / remote deployments) are still gated
// on X-DC-Auth. The gateway token exists to protect
// those paths, not to break the local-only native binary path.
//
// SECURITY: the loopback carve-out is routed through
// AcceptLoopbackWithWarning so the [SECURITY] log line stays
// consistent across the (currently single) set of connectors that need
// the exception, and so any future caller has to opt in explicitly
// rather than slip the same pattern in via copy-paste. Audit any new
// loopback consumer against the threat model documented on
// AcceptLoopbackWithWarning itself.
func (c *CodexConnector) Authenticate(r *http.Request) bool {
	if dcAuth := r.Header.Get("X-DC-Auth"); dcAuth != "" {
		token := strings.TrimPrefix(dcAuth, "Bearer ")
		if c.gatewayToken != "" && SecureTokenMatch(token, c.gatewayToken) {
			return true
		}
	}

	if IsLoopback(r) {
		// No gateway token configured → preserve legacy local-only
		// behavior (any loopback caller is trusted).
		if c.gatewayToken == "" {
			return true
		}
		// Avarice F-1365: with a token configured, require proof
		// that the loopback caller possesses either the gateway
		// token (X-DC-Auth, handled above) or a known
		// codex provider key. The native codex CLI authenticates
		// via the last path because it already sends
		// Authorization: Bearer <provider-key>.
		if c.matchesKnownProviderKey(r) {
			return true
		}
		// Operator escape hatch: DEFENSECLAW_CODEX_LOOPBACK_TRUST=1
		// restores the legacy "trust any loopback" behavior for
		// single-user dev hosts that haven't recorded a provider
		// snapshot yet.
		if strings.TrimSpace(envvars.Getenv("DEFENSECLAW_CODEX_LOOPBACK_TRUST")) == "1" {
			AcceptLoopbackWithWarning(r, c.gatewayToken, "codex",
				"DEFENSECLAW_CODEX_LOOPBACK_TRUST=1 — trusting loopback /c/codex/* requests without proof of credential possession",
				&c.loopbackWarn)
			return true
		}
		c.loopbackWarn.Do(func() {
			fmt.Fprintln(os.Stderr,
				"[SECURITY] codex: rejecting loopback /c/codex/* request — "+
					"no X-DC-Auth and no recognized "+
					"provider Authorization header. Set "+
					"DEFENSECLAW_CODEX_LOOPBACK_TRUST=1 to opt back into "+
					"the legacy loose behavior on a single-user host (F-1365).")
		})
		return false
	}

	return false
}

// matchesKnownProviderKey returns true if r's Authorization Bearer
// matches any operator-recorded codex provider api_key. This is how
// the native codex Rust binary authenticates loopback calls under
// the F-1365 hardening: it already sends the provider key, so
// possession of that key is accepted as authentication.
func (c *CodexConnector) matchesKnownProviderKey(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return false
	}
	token := strings.TrimPrefix(auth, "Bearer ")
	if token == "" {
		return false
	}
	c.snapshotMu.RLock()
	defer c.snapshotMu.RUnlock()
	for _, p := range c.providers {
		if p.APIKey == "" {
			continue
		}
		if SecureTokenMatch(token, p.APIKey) {
			return true
		}
	}
	return false
}

func (c *CodexConnector) SetCredentials(gatewayToken string) {
	c.gatewayToken = gatewayToken
}

func (c *CodexConnector) Route(r *http.Request, body []byte) (*ConnectorSignals, error) {
	return &ConnectorSignals{
		ConnectorName:   "codex",
		RawBody:         body,
		RawModel:        ParseModelFromBody(body),
		Stream:          ParseStreamFromBody(body),
		PassthroughMode: !isChatPath(r.URL.Path),
	}, nil
}

// --- AgentPathProvider / EnvRequirementsProvider / HookScriptProvider ---

// AgentPaths reports the on-disk footprint Codex's connector
// touches. The canonical scoped routing primitive is the patch
// applied to ~/.codex/config.toml's [model_providers.*].base_url,
// backed up via managed + legacy backup files. Older releases also
// wrote codex_env.sh / codex.env into <DataDir>; those are still
// surfaced here so tools that audit DefenseClaw's footprint find
// them and Teardown can remove them.
func (c *CodexConnector) AgentPaths(opts SetupOpts) AgentPaths {
	patchedFiles := []string{codexConfigPath()}
	backupFiles := []string{
		managedFileBackupPath(opts.DataDir, c.Name(), "config.toml"),
		filepath.Join(opts.DataDir, "codex_config_backup.json"),
		filepath.Join(opts.DataDir, "codex_backup.json"),
	}
	if runtime.GOOS == "windows" {
		patchedFiles = append(patchedFiles, codexManagedConfigPath())
		backupFiles = append(backupFiles, managedFileBackupPath(opts.DataDir, c.Name(), codexManagedConfigLogicalName))
	}
	return AgentPaths{
		PatchedFiles:         patchedFiles,
		BackupFiles:          backupFiles,
		HookScripts:          hookScriptPathsForConnector(opts, c),
		GeneratedFiles:       []string{filepath.Join(opts.DataDir, "hooks", otlpPathTokenFileName(OTLPScopeCodex))},
		GeneratedExecutables: []string{filepath.Join(opts.DataDir, "notify-bridge.sh")},
	}
}

func (c *CodexConnector) HookScripts(opts SetupOpts) []string {
	return c.AgentPaths(opts).HookScripts
}

// RequiredEnv reports Codex's env requirements. Codex picks its
// model provider via [model_providers.*].base_url in config.toml,
// which Setup patches directly — so the connector does not require
// the operator to set OPENAI_BASE_URL in their shell. Older
// releases wrote a codex_env.sh that exported it globally; that
// path is being retired (see PR-H / S8.1) because it bleeds into
// non-Codex OpenAI SDK clients. Documenting both the canonical
// scoped path and the legacy var here gives `defenseclaw doctor`
// enough context to flag mis-configurations.
func (c *CodexConnector) RequiredEnv() []EnvRequirement {
	return []EnvRequirement{
		{
			Name:        "OPENAI_BASE_URL",
			Scope:       EnvScopeProcess,
			Required:    false,
			Description: "Optional. Codex's primary routing surface is the [model_providers.openai].base_url patch in ~/.codex/config.toml. Setting OPENAI_BASE_URL globally is discouraged because it also redirects unrelated OpenAI SDK clients.",
		},
	}
}

// HookCapabilities declares the Codex hook surface for the unified
// hook collector and the agent_hook verdict mapper. The shape is
// derived from the events `evaluateCodexHook` and `codexOutput`
// handle today and the event-specific JSON envelopes Codex accepts.
//
// CanBlock=true: Codex's PreToolUse / PermissionRequest hookSpecific outputs
// honour deny decisions. UserPromptSubmit can block submission. PostToolUse
// cannot undo an executed tool: block replaces the result flow with feedback
// (and rejects the tool promise in code mode). Stop decision=block continues
// Codex with a new continuation prompt; SubagentStop similarly continues the
// subagent flow. SessionStart, PreCompact, and PostCompact honour continue=false
// with event-specific turn/compaction effects. SessionEnd remains advisory and
// is intentionally absent.
//
// CanAskNative=false: Codex does not surface a native HITL ask channel
// from a hook decision today. confirm verdicts fall back to alert in
// action mode (see evaluateCodexHook). When a future Codex release
// exposes a native ask surface this should flip to true and AskEvents
// populated.
//
// ConfigPath surfaces the on-disk config the operator inspects to
// audit hook wiring.
func (c *CodexConnector) HookCapabilities(opts SetupOpts) HookCapability {
	return HookCapability{
		CanBlock:     true,
		CanAskNative: false,
		BlockEvents: []string{
			"SessionStart",
			"UserPromptSubmit",
			"PreToolUse",
			"PermissionRequest",
			"PostToolUse",
			"SubagentStop",
			"PreCompact",
			"PostCompact",
			"Stop",
		},
		SupportsFailClosed: true,
		Scope:              "user",
		ConfigPath:         codexConfigPath(),
	}
}

// Capabilities implements ConnectorCapabilityProvider. Inventory paths come
// from ComponentTargets so API metadata, connector-state locks, and the
// continuous component scanner describe the same Codex project layers.
// Writable paths are intentionally narrower than discovery: DefenseClaw can
// manage MCP registrations and opt-in skills, but it only inventories Codex
// rules, custom agents, and marketplace/plugin caches.
func (c *CodexConnector) Capabilities(opts SetupOpts) ConnectorCapabilities {
	targets := c.ComponentTargets(opts.WorkspaceDir)
	profile := c.HookProfile(opts)

	mcpWritePaths := uniqueNonEmptyStrings([]string{
		workspacePath(opts, ".codex", "config.toml"),
		codexConfigPath(),
	})
	skillWritePaths := uniqueNonEmptyStrings([]string{
		workspacePath(opts, ".agents", "skills"),
		CodexPersonalSkillsPath(),
	})
	skillScope := "workspace,user"
	if runtime.GOOS != "windows" {
		skillScope += ",system"
	}
	telemetryEndpoint := ""
	if profile.NativeOTLP != nil {
		telemetryEndpoint = profile.NativeOTLP.Endpoint
	}
	nativeSignals := []string(nil)
	sourceModes := []string{"hook"}
	telemetryAuth := ""
	telemetryNote := "Host Codex telemetry uses hooks; native export to an unverified loopback listener is disabled."
	if profile.NativeOTLP != nil {
		nativeSignals = []string{"logs", "metrics", "traces"}
		sourceModes = []string{"native", "hook"}
		telemetryAuth = "header-token"
		telemetryNote = "Isolated sandbox Codex native OTLP uses a connector-scoped Authorization header; hooks are a separate channel."
	}

	return ConnectorCapabilities{
		LLMTrafficMode: LLMTrafficModeForConnector(c.Name()),
		ACP:            ACPAgentCapabilityForConnector(c.Name()),
		Hooks:          c.HookCapabilities(opts),
		MCP: SurfaceCapability{
			Supported:       true,
			Scope:           "workspace,user",
			ConfigPaths:     uniqueNonEmptyStrings(targets["mcp"]),
			ReadPaths:       uniqueNonEmptyStrings(targets["mcp"]),
			WritePaths:      mcpWritePaths,
			SupportsBackup:  true,
			SupportsRestore: true,
			Notes: []string{
				"Codex MCP servers are read from trusted project .codex/config.toml layers followed by the user config; DefenseClaw writes only the explicitly selected workspace layer or user config.",
				"Filesystem discovery does not infer Codex's private project-trust decision.",
			},
		},
		Skills: SurfaceCapability{
			Supported:      true,
			Scope:          skillScope,
			ReadPaths:      uniqueNonEmptyStrings(targets["skill"]),
			WritePaths:     skillWritePaths,
			InstallTargets: []string{"skill"},
			RequiresOptIn:  true,
			Notes: []string{
				"Codex Agent Skills are discovered from project and personal .agents/skills roots; /etc/codex/skills is additionally read-only on Unix.",
			},
		},
		Rules: SurfaceCapability{
			Supported:     true,
			Scope:         "workspace,user",
			ReadPaths:     uniqueNonEmptyStrings(targets["rule"]),
			DiscoveryOnly: true,
			Notes: []string{
				"Codex *.rules files are inventoried beside candidate active config layers; DefenseClaw does not create or modify general Codex rules.",
			},
		},
		Plugins: SurfaceCapability{
			Supported:     true,
			Scope:         "workspace,user,cache",
			ReadPaths:     uniqueNonEmptyStrings(targets["plugin"]),
			DiscoveryOnly: true,
			Notes: []string{
				"Codex plugin inventory follows declared local marketplace sources and observed installed cache entries; DefenseClaw does not claim activation or custody of those plugin roots.",
			},
		},
		Agents: SurfaceCapability{
			Supported:     true,
			Scope:         "workspace,user",
			ReadPaths:     uniqueNonEmptyStrings(targets["agent"]),
			DiscoveryOnly: true,
			Notes: []string{
				"Codex custom-agent TOML files are inventory-only and project entries still require Codex project trust.",
			},
		},
		CodeGuard: CodeGuardCapability{
			Supported:      true,
			InstallTargets: []string{"skill"},
			OptInOnly:      true,
			AutoInstall:    false,
			Idempotent:     true,
			ConflictSafe:   true,
			Notes: []string{
				"Explicit CodeGuard setup installs the managed software-security skill under the personal .agents/skills root and records an ownership receipt for safe teardown.",
			},
		},
		Telemetry: TelemetryCapability{
			NativeOTLP:       profile.NativeOTLP != nil,
			NativeSignals:    nativeSignals,
			HookSignals:      []string{"logs", "metrics", "traces"},
			ConfigPaths:      []string{codexConfigPath()},
			AuthMode:         telemetryAuth,
			EndpointTemplate: telemetryEndpoint,
			SourceModes:      sourceModes,
			Notes:            []string{telemetryNote},
		},
	}
}

// HookProfile implements HookProfileProvider. The profile is the
// single declarative description of the connector consumed by:
//   - the unified hook collector (Decode/MapVerdict/Respond callbacks
//     below) for /api/v1/codex/hook;
//   - the setup-only Codex OTLP renderer for ~/.codex/config.toml; and
//   - operator-visible doctor reports.
//
// The native spec exists only for isolated sandbox artifact rendering. Host
// installs have no direct native destination. When present,
// its endpoint is the gateway's standard loopback OTLP receiver. Codex supports
// arbitrary exporter headers, so its connector-scoped credential is carried
// as an Authorization bearer instead of appearing in the URL. The gateway
// binds that bearer to x-defenseclaw-source=codex; it cannot authenticate the
// management API or Claude traffic.
//
// ServiceName / ResourceAttributes are intentionally omitted —
// codex's documented [otel] schema doesn't accept those keys, and
// codex emits its own richer identity tags (originator, model,
// auth_mode, etc.) on every span/metric. See the inline comment in
// the returned spec for the full rationale and links.
//
// Sandbox native LogUserPrompts is enabled at the source. Observability v8 keeps the
// canonical record immutable and applies redaction independently for every
// destination, so suppressing prompt content here would make an unredacted
// route impossible and would make two destinations disagree about one source
// occurrence.
func (c *CodexConnector) HookProfile(opts SetupOpts) HookProfile {
	var headers map[string]string
	if opts.sandboxNativeOTLP {
		otlpToken := strings.TrimSpace(opts.OTLPPathToken)
		if otlpToken == "" && opts.DataDir != "" {
			otlpToken, _ = LoadOTLPPathToken(opts.DataDir, OTLPScopeCodex)
		}
		headers = map[string]string{
			"x-defenseclaw-source": "codex",
			"x-defenseclaw-client": "codex-otel/1.0",
		}
		if otlpToken != "" {
			headers["authorization"] = "Bearer " + otlpToken
		}
	}
	// Intentionally NOT setting ServiceName / ResourceAttributes
	// on codex's NativeOTLPSpec — see F1 rationale below.
	//
	// Codex's documented [otel] TOML schema accepts exactly:
	// environment, log_user_prompt, exporter, trace_exporter,
	// metrics_exporter (and the per-exporter sub-tables). No
	// service_name / resource_attributes key exists, and the
	// schema is published as strict (see
	// https://github.com/openai/codex/issues/17012). Writing those
	// keys risks codex rejecting the config at startup.
	//
	// Codex's OTel SDK also emits its own intrinsic identity tags
	// on every metric — auth_mode, originator, session_source,
	// model, app.version — and uses different service.name values
	// for its sub-processes (codex-app-server, codex_exec). Forcing
	// service.name=codex from outside would COLLAPSE that natural
	// distinction, making dashboards LESS useful than they are
	// today. Operators who need to identify codex traffic should
	// filter on the connector header (x-defenseclaw-source=codex)
	// or on codex's intrinsic originator tag.
	//
	// The M3 work (consistent resource attributes across all
	// connectors) applies to env-block-style connectors like
	// claudecode where the agent's natural service.name would
	// otherwise be useless to operators. For native TOML exporters
	// native exporters that already self-identify (codex),
	// the upstream tags are richer than anything we could
	// synthesize from the outside.
	var nativeOTLP *NativeOTLPSpec
	if opts.sandboxNativeOTLP {
		nativeOTLP = &NativeOTLPSpec{
			Kind:           NativeOTLPTOMLBlock,
			Endpoint:       "http://" + opts.APIAddr,
			Protocol:       "json",
			Headers:        headers,
			LogUserPrompts: true,
		}
	}
	profile := HookProfile{
		Name:                "codex",
		Capabilities:        c.HookCapabilities(opts),
		SupportsTraceparent: true,
		NativeOTLP:          nativeOTLP,
		// Profile-driven callbacks are the canonical shape for
		// codex hook decode / verdict mapping / response. The
		// gateway profile-runtime registry uses these pure callbacks
		// for response/mode behavior and keeps APIServer-owned
		// scanner / asset-policy / notifier work in the unified
		// collector. Golden tests keep those layers in lockstep.
		Decode:     codexProfileDecode,
		MapVerdict: codexProfileMapVerdict,
		Respond:    codexProfileRespond,
	}
	return ApplyHookContract(profile, opts)
}

// --- ComponentScanner interface ---

func (c *CodexConnector) SupportsComponentScanning() bool { return true }

func (c *CodexConnector) ComponentTargets(cwd string) map[string][]string {
	codexDir := codexHomeDir()
	targets := map[string][]string{
		// Codex loads $CODEX_HOME/skills as well as ~/.agents/skills; skill
		// list shows both, so the watcher watches both (GAP-0392).
		"skill": {filepath.Join(codexDir, "skills")},
		"plugin": {
			filepath.Join(codexDir, "plugins", "cache"),
		},
		"mcp":   {filepath.Join(codexDir, "config.toml")},
		"agent": {filepath.Join(codexDir, "agents")},
		"rule":  {filepath.Join(codexDir, "rules")},
		"memory": {
			filepath.Join(codexDir, "memories"),
		},
	}
	if personalSkills := CodexPersonalSkillsPath(); strings.TrimSpace(personalSkills) != "" {
		targets["skill"] = append(targets["skill"], personalSkills)
	}
	targets["plugin"] = append(targets["plugin"], CodexPluginSourceDirs(cwd)...)
	if runtime.GOOS != "windows" {
		targets["skill"] = append(targets["skill"], filepath.FromSlash("/etc/codex/skills"))
	}
	for _, root := range CodexProjectLayerDirs(cwd) {
		targets["skill"] = append(targets["skill"], filepath.Join(root, ".agents", "skills"))
		targets["mcp"] = append(targets["mcp"], filepath.Join(root, ".codex", "config.toml"))
		targets["agent"] = append(targets["agent"], filepath.Join(root, ".codex", "agents"))
		targets["rule"] = append(targets["rule"], filepath.Join(root, ".codex", "rules"))
	}
	return targets
}

// CodexPersonalSkillsPath returns the personal skill root. CODEX_HOME does not
// redirect this documented cross-agent location.
func CodexPersonalSkillsPath() string {
	return homePath(".agents", "skills")
}

// CodexHomeDir returns the effective Codex state root, including CODEX_HOME.
func CodexHomeDir() string {
	return codexHomeDir()
}

func codexProjectRootMarkers() []string {
	raw, ok := readStableNativeWindowsFile(codexConfigPath(), codexMarketplaceMaxBytes)
	if !ok {
		return []string{".git"}
	}
	var config map[string]interface{}
	if err := parseCodexTOML(raw, &config); err != nil {
		return []string{".git"}
	}
	value, ok := config["project_root_markers"]
	if !ok {
		return []string{".git"}
	}
	var markers []string
	switch items := value.(type) {
	case []interface{}:
		markers = make([]string, 0, len(items))
		for _, item := range items {
			marker, ok := item.(string)
			if !ok {
				return []string{".git"}
			}
			if marker = strings.TrimSpace(marker); marker != "" {
				markers = append(markers, marker)
			}
		}
	case []string:
		markers = make([]string, 0, len(items))
		for _, marker := range items {
			if marker = strings.TrimSpace(marker); marker != "" {
				markers = append(markers, marker)
			}
		}
	default:
		return []string{".git"}
	}
	return markers
}

// CodexProjectLayerDirs returns discovered project layers from the active
// directory through the root selected by project_root_markers. Discovery does
// not assert that a project layer is trusted or enabled by the client.
func CodexProjectLayerDirs(cwd string) []string {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		return nil
	}
	abs, err := filepath.Abs(cwd)
	if err != nil {
		return []string{filepath.Clean(cwd)}
	}
	abs = filepath.Clean(abs)
	markers := codexProjectRootMarkers()
	if len(markers) == 0 {
		return []string{abs}
	}
	roots := make([]string, 0, 4)
	for dir := abs; ; dir = filepath.Dir(dir) {
		roots = append(roots, dir)
		for _, marker := range markers {
			if _, err := os.Stat(filepath.Join(dir, marker)); err == nil {
				return roots
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			// No configured marker means the active directory is the project
			// root. Do not invent filesystem-ancestor project layers.
			return []string{abs}
		}
	}
}

const codexMarketplaceMaxBytes = 1 << 20

// CodexPluginSourceDirs returns local plugin source directories declared by
// personal and repo marketplaces. These are discovered sources, not proof that
// the user installed, enabled, or trusted the plugin.
func CodexPluginSourceDirs(cwd string) []string {
	type marketplaceRoot struct {
		path string
		root string
	}
	var marketplaces []marketplaceRoot
	layers := CodexProjectLayerDirs(cwd)
	if len(layers) > 0 {
		repoRoot := layers[len(layers)-1]
		marketplaces = append(marketplaces,
			marketplaceRoot{
				path: filepath.Join(repoRoot, ".agents", "plugins", "marketplace.json"),
				root: repoRoot,
			},
			marketplaceRoot{
				path: filepath.Join(repoRoot, ".claude-plugin", "marketplace.json"),
				root: repoRoot,
			},
		)
	}
	if home := strings.TrimSpace(homePath()); home != "" {
		marketplaces = append(marketplaces, marketplaceRoot{
			path: filepath.Join(home, ".agents", "plugins", "marketplace.json"),
			root: home,
		})
	}

	var out []string
	seen := map[string]bool{}
	for _, marketplace := range marketplaces {
		for _, source := range codexMarketplaceLocalSources(marketplace.path, marketplace.root) {
			key := filepath.Clean(source)
			if runtime.GOOS == "windows" {
				key = strings.ToLower(key)
			}
			if !seen[key] {
				seen[key] = true
				out = append(out, source)
			}
		}
	}
	return out
}

func codexMarketplaceLocalSources(path, root string) []string {
	raw, ok := readStableNativeWindowsFile(path, codexMarketplaceMaxBytes)
	if !ok {
		return nil
	}
	var catalog struct {
		Plugins []struct {
			Source json.RawMessage `json:"source"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal(raw, &catalog); err != nil {
		return nil
	}
	var out []string
	for _, plugin := range catalog.Plugins {
		var sourcePath string
		if err := json.Unmarshal(plugin.Source, &sourcePath); err != nil {
			var source struct {
				Kind string `json:"source"`
				Path string `json:"path"`
			}
			if err := json.Unmarshal(plugin.Source, &source); err != nil ||
				strings.TrimSpace(source.Kind) != "local" {
				continue
			}
			sourcePath = source.Path
		}
		if resolved, ok := codexResolveMarketplaceSource(root, sourcePath); ok {
			out = append(out, resolved)
		}
	}
	return out
}

func codexResolveMarketplaceSource(root, source string) (string, bool) {
	source = strings.TrimSpace(source)
	if !strings.HasPrefix(source, "./") {
		return "", false
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	targetAbs, err := filepath.Abs(filepath.Join(rootAbs, filepath.FromSlash(strings.TrimPrefix(source, "./"))))
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(rootAbs, targetAbs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	if atomicTransformValidateNoReparsePathPlatform(targetAbs) != nil {
		return "", false
	}
	for current := targetAbs; ; current = filepath.Dir(current) {
		info, statErr := os.Lstat(current)
		if statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", false
		}
		if statErr != nil && !os.IsNotExist(statErr) {
			return "", false
		}
		if sameCodexInventoryPath(current, rootAbs) {
			break
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", false
		}
	}
	return filepath.Clean(targetAbs), true
}

func sameCodexInventoryPath(left, right string) bool {
	left = filepath.Clean(left)
	right = filepath.Clean(right)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(left, right)
	}
	return left == right
}

// --- StopScanner interface ---

func (c *CodexConnector) SupportsStopScan() bool { return true }

// --- config.toml patching (hook registration + OTel + notify) ---

// CodexConfigPathOverride allows tests to redirect the config path.
var CodexConfigPathOverride string

func codexConfigPath() string {
	if CodexConfigPathOverride != "" {
		return CodexConfigPathOverride
	}
	return filepath.Join(codexHomeDir(), "config.toml")
}

const codexManagedConfigLogicalName = "managed_config.toml"

// codexManagedConfigPath is intentionally derived from config.toml's parent so
// tests and configured CODEX_HOME installs always address the same Codex home.
func codexManagedConfigPath() string {
	return filepath.Join(filepath.Dir(codexConfigPath()), codexManagedConfigLogicalName)
}

// ownedHookContractPresent performs the Codex-specific runtime guardian check.
// A command substring is insufficient: Codex only executes a handler when its
// complete event shape is valid and its source is trusted. In the managed
// user-scoped registrations require position-aware trust state. Reuse Setup's authoritative verifier so
// guardian repair cannot mistake a partial, moved, disabled, asynchronous, or
// untrusted matrix for active protection.
func (c *CodexConnector) ownedHookContractPresent(opts SetupOpts) (bool, error) {
	present, _, err := c.checkOwnedHookContract(opts)
	return present, err
}

// ownedHookContractAbsentReason explains a (false, nil) result from
// ownedHookContractPresent. The check stays (false, nil) for an absent or
// rejected matrix so hook guards keep healing it by Setup; the reason is only
// for the messages that report it.
func (c *CodexConnector) ownedHookContractAbsentReason(opts SetupOpts) string {
	_, reason, _ := c.checkOwnedHookContract(opts)
	return reason
}

func (c *CodexConnector) checkOwnedHookContract(opts SetupOpts) (bool, string, error) {
	if runtime.GOOS == "windows" && opts.ManagedEnterprise {
		return false, "managed Windows Codex registrations are not verified from the user config.toml", nil
	}
	resolution := resolveHookContractForOptions("codex", opts)
	if resolution.Contract.ContractID == "" {
		return false, "no Codex hook contract resolves: " + resolution.Reason, nil
	}
	userConfigPath := codexConfigPath()
	var userCfg map[string]interface{}
	data, err := os.ReadFile(userConfigPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return false, "", err
		}
	} else {
		cfg := map[string]interface{}{}
		if err := parseCodexTOML(data, &cfg); err != nil {
			return false, "", fmt.Errorf("parse Codex config for hook guardian: %w", err)
		}
		userCfg = cfg
		if rawFeatures, exists := cfg["features"]; exists {
			features, ok := rawFeatures.(map[string]interface{})
			if !ok {
				return false, "[features] in " + userConfigPath + " is not a table", nil
			}
			for _, key := range []string{"hooks", "codex_hooks"} {
				if rawEnabled, exists := features[key]; exists {
					enabled, ok := rawEnabled.(bool)
					if ok && !enabled && !opts.ManagedEnterprise {
						// The user turned Codex hooks off. Setup must not override
						// that, so say it at once instead of attempting a repair
						// that can only fail (GAP-1094).
						return false, "", fmt.Errorf( //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
							"Codex hooks are turned off in %s ([features] %s = false), so Codex runs no DefenseClaw hook; turn them back on with: codex features enable hooks",
							userConfigPath, key,
						)
					}
					if !ok || !enabled {
						return false, "[features]." + key + " in " + userConfigPath + " is not true", nil
					}
				}
			}
		}
	}

	configPath := codexConfigPath()
	data, err = os.ReadFile(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, "Codex hook config " + configPath + " does not exist", nil
		}
		return false, "", err
	}
	cfg := map[string]interface{}{}
	if err := parseCodexTOML(data, &cfg); err != nil {
		return false, "", fmt.Errorf("parse Codex hook config for guardian: %w", err)
	}
	if reason := codexHooksFeatureDisabled(cfg, configPath); reason != "" {
		return false, reason, nil
	}
	hooks, ok := cfg["hooks"].(map[string]interface{})
	if !ok {
		return false, "Codex hook config " + configPath + " has no [hooks] table", nil
	}
	if !opts.ManagedEnterprise && codexHasCommandlessHandlers(hooks) {
		// Codex refuses to load a config.toml with a hook entry that has no
		// command, so nothing is guarded until Setup removes it (GAP-1102).
		return false, "Codex hook config " + configPath + " has a hook entry with no command", nil
	}
	if err := verifyTrustedCodexHookMatrix(hooks, configPath, filepath.Join(opts.DataDir, "hooks"), opts); err != nil {
		return false, fmt.Sprintf("Codex hook matrix in %s (%s): %v", configPath, resolution.Contract.ContractID, err), nil
	}
	// The Secure Client profile writes the top-level notify entry into
	// config.toml: a missing or edited entry leaves Codex launching a program
	// that is not DefenseClaw's (or does not exist) on every completed turn
	// (GAP-1248). Every other install registers no notifier, so a DefenseClaw
	// notifier there was left by an older Setup. Either way report the
	// contract as broken and let the guard re-run Setup.
	if userCfg != nil {
		if codexRegistersNotify(opts) {
			if !codexNotifyIsCurrent(userCfg["notify"], opts) {
				return false, "the notify entry in " + userConfigPath + " is missing or not DefenseClaw's", nil
			}
		} else if codexNotifyLooksManaged(userCfg["notify"], opts) {
			return false, "the notify entry in " + userConfigPath + " is a DefenseClaw notifier this profile does not register (left by an older Setup)", nil
		}
	}
	noteCodexTrustVerification(opts, resolution)
	return true, "", nil
}

// codexHooksFeatureDisabled names the [features] flag that turns Codex hooks
// off, "" when hooks are enabled or the table does not mention them.
func codexHooksFeatureDisabled(cfg map[string]interface{}, path string) string {
	rawFeatures, exists := cfg["features"]
	if !exists {
		return ""
	}
	features, ok := rawFeatures.(map[string]interface{})
	if !ok {
		return "[features] in " + path + " is not a table"
	}
	for _, key := range []string{"hooks", "codex_hooks"} {
		if rawEnabled, exists := features[key]; exists {
			enabled, ok := rawEnabled.(bool)
			if !ok || !enabled {
				return "[features]." + key + " in " + path + " is not true"
			}
		}
	}
	return ""
}

// codexConfigBackup captures the pre-DefenseClaw shape of the three
// config.toml subtrees Setup() modifies — [hooks], [otel], and the
// top-level `notify` array — so Teardown can restore them verbatim or
// remove the keys we added. The byte-for-byte managed-file backup
// stored under <DataDir>/backups/managed/codex/config.toml.json is
// the primary restore path; this JSON-encoded shape covers the
// drifted-config fallback (when the operator hand-edited config.toml
// after Setup, the managed-backup hash no longer matches and we fall
// through to the field-level restore).
type codexConfigBackup struct {
	// HadHooksKey + OriginalHooks back up the inline [hooks] table.
	HadHooksKey   bool            `json:"had_hooks_key"`
	OriginalHooks json.RawMessage `json:"original_hooks,omitempty"`
	// AddedCodexHooksFlag tracks whether Setup flipped [features].hooks
	// on; Teardown only clears the flag if we were the ones who set it.
	//
	// IMPORTANT: the JSON tag must remain "added_codex_hooks_flag"
	// for on-disk backwards compatibility with previously written
	// codex.json backups. Renaming the tag would silently lose the
	// flag for every existing install at upgrade time, and Teardown
	// would then refuse to strip the [features].hooks/codex_hooks
	// block we added — leaving hook fan-out enabled even after the
	// operator removed DefenseClaw.
	AddedCodexHooksFlag bool `json:"added_codex_hooks_flag"`
	// HadOtelBlock / OriginalOtel back up the operator's pristine
	// [otel] block.
	HadOtelBlock bool            `json:"had_otel_block"`
	OriginalOtel json.RawMessage `json:"original_otel,omitempty"`
	// OperatorOtel records the [otel] entries the last per-user Setup left,
	// all of them the operator values once its own entries are gone. A
	// rollback starts an older release that writes its whole [otel] table
	// over them; the roll forward takes that render out and puts these back
	// (GAP-2461).
	OperatorOtel json.RawMessage `json:"operator_otel,omitempty"`
	// HadNotify / OriginalNotify back up the operator's pristine
	// notify = [...] entry.
	HadNotify      bool            `json:"had_notify"`
	OriginalNotify json.RawMessage `json:"original_notify,omitempty"`
}

func (c *CodexConnector) saveConfigBackup(dataDir string, backup codexConfigBackup) error {
	data, err := json.MarshalIndent(backup, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(dataDir, "codex_config_backup.json"), data, 0o600)
}

func (c *CodexConnector) loadConfigBackup(dataDir string) (codexConfigBackup, error) {
	var backup codexConfigBackup
	data, err := os.ReadFile(filepath.Join(dataDir, "codex_config_backup.json"))
	if err != nil {
		return backup, err
	}
	return backup, json.Unmarshal(data, &backup)
}

// codexHookGroups is the registry of every event shape DefenseClaw knows how
// to render. Setup and guardian verification select a version-specific subset
// through codexHookGroupsForSetup; this union is also used to remove stale
// owned handlers after an agent downgrade.
type codexHookGroup struct {
	eventType string
	matcher   string
	timeout   int
}

var codexHookGroups = []codexHookGroup{
	{"SessionStart", "startup|resume|clear", 30},
	{"UserPromptSubmit", "", 30},
	{"PreToolUse", "*", 30},
	{"PermissionRequest", "*", 30},
	{"PostToolUse", "*", 30},
	{"SubagentStart", "*", 30},
	{"SubagentStop", "*", 90},
	{"PreCompact", "", 30},
	{"PostCompact", "", 30},
	{"Stop", "", 90},
}

// codexSessionEndMaxTimeoutSeconds mirrors Codex's SESSION_END_MAX_TIMEOUT_SEC
// (codex-rs/hooks/src/engine/discovery.rs, normalize_command_hook). Codex caps
// the SessionEnd and Interrupt timeouts at three seconds and defaults them to
// one, and it hashes the capped value when it records trust, so registering
// more than three only draws a clamp warning and a trust hash no other value
// reproduces.
const (
	codexSessionEndMaxTimeoutSeconds     = 3
	codexSessionEndDefaultTimeoutSeconds = 1
)

var codexSessionEndHookGroup = codexHookGroup{"SessionEnd", "", codexSessionEndMaxTimeoutSeconds}

// codexCompactSessionStartMatcher is the SessionStart matcher of the
// contracts that certify the compact source. The shared registry keeps the
// narrower legacy matcher so v1/v2 rendering is not broadened.
const codexCompactSessionStartMatcher = "startup|resume|clear|compact"

// codexContractCertifiesCompactSessionStart reports whether contractID is a
// 0.133+ v3/v4 contract, whose SessionStart matcher includes compact.
func codexContractCertifiesCompactSessionStart(contractID string) bool {
	switch contractID {
	case "codex-hooks-v3", "codex-hooks-v3-generic", "codex-hooks-v4":
		return true
	}
	return false
}

func codexHookContractForSetup(opts SetupOpts) (HookContract, error) {
	var contract HookContract
	if pinnedID := strings.TrimSpace(opts.HookContractID); pinnedID != "" {
		var ok bool
		contract, ok = hookContractByID("codex", pinnedID)
		if !ok {
			return HookContract{}, fmt.Errorf("pinned Codex hook contract %q is not registered", pinnedID)
		}
	} else {
		resolution := ResolveHookContract("codex", opts.AgentVersion)
		contract = resolution.Contract
		if contract.ContractID == "" {
			return HookContract{}, fmt.Errorf( //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
				"Codex version %q does not resolve to a supported hook contract",
				strings.TrimSpace(opts.AgentVersion),
			)
		}
	}
	return contract, nil
}

func codexHookGroupsForSetup(opts SetupOpts) ([]codexHookGroup, error) {
	contract, err := codexHookContractForSetup(opts)
	if err != nil {
		return nil, err
	}
	registry := make(map[string]codexHookGroup, len(codexHookGroups)+1)
	for _, group := range codexHookGroups {
		registry[group.eventType] = group
	}
	registry[codexSessionEndHookGroup.eventType] = codexSessionEndHookGroup
	groups := make([]codexHookGroup, 0, len(contract.Events))
	for _, eventType := range contract.Events {
		group, ok := registry[eventType]
		if !ok {
			return nil, fmt.Errorf( //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
				"Codex hook contract %s contains unregistered event %s",
				contract.ContractID,
				eventType,
			)
		}
		if eventType == "SessionStart" && codexContractCertifiesCompactSessionStart(contract.ContractID) {
			// Do not backfill the compact matcher into legacy tiers.
			group.matcher = codexCompactSessionStartMatcher
		}
		groups = append(groups, group)
	}
	return groups, nil
}

// isDefenseClawCodexProxyRedirect reports whether v is the loopback
// LLM-proxy URL DefenseClaw itself wrote into ~/.codex/config.toml
// during the LLM-proxy era (before codex became hook-only). Matching
// is strict on three axes so an operator's enterprise gateway URL is
// never mistaken for ours:
//
//   - scheme must be http or https (rejects file://, ws://, etc.)
//   - host must be loopback (127.0.0.1, ::1, or the literal "localhost")
//   - path must begin with /c/codex (the legacy proxy mount point)
//
// Any port is accepted because the historical default of :4000 was
// configurable via `setup` and operators may have overridden it.
func isDefenseClawCodexProxyRedirect(v string) bool {
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "127.0.0.1", "::1", "localhost":
	default:
		return false
	}
	path := strings.TrimSuffix(u.Path, "/")
	return path == "/c/codex" || strings.HasPrefix(path, "/c/codex/")
}

func (c *CodexConnector) patchCodexConfig(opts SetupOpts, hookScript string) error {
	// filepath.ToSlash is a no-op on Unix (already uses '/'). On Windows it
	// converts backslashes so bash (Git Bash / MSYS2) can resolve the path.
	hookScript = filepath.ToSlash(hookScript)
	configPath := codexConfigPath()
	backupPath := filepath.Join(opts.DataDir, "codex_config_backup.json")
	backupExists := false
	hooksDir := filepath.Join(opts.DataDir, "hooks")
	// Fail on a hook contract Setup cannot build before any file is read.
	var err error
	if _, err = codexHookGroupsForSetup(opts); err != nil {
		return err
	}

	var transformed []byte
	var backupToSave codexConfigBackup
	adoptedNotify := false
	otelRecordChanged := false
	userDisabledHooks := false
	render := func(raw []byte) error {
		userDisabledHooks = false
		cfg := map[string]interface{}{}
		if len(raw) > 0 {
			if err := parseCodexTOML(raw, &cfg); err != nil {
				return fmt.Errorf("parse codex config: %w", err)
			}
		}

		// Heal legacy installs that injected a DefenseClaw LLM-proxy
		// redirect at the top-level `openai_base_url`. The proxy listener
		// no longer binds (the value points at a closed loopback port), so
		// leaving the key in place causes every Codex turn to fail with
		// "stream disconnected before completion" against the dead
		// 127.0.0.1:<port>/c/codex endpoint.
		//
		// The strip is intentionally narrow: it only deletes values whose
		// URL shape matches the loopback /c/codex pattern DefenseClaw
		// itself wrote. An operator's enterprise gateway URL (e.g.
		// https://gateway.corp.example/openai) is preserved and continues
		// to be covered by TestCodex_Setup_DefaultObservability_NoProxyRewrite.
		if v, ok := cfg["openai_base_url"].(string); ok && isDefenseClawCodexProxyRedirect(v) {
			delete(cfg, "openai_base_url")
		}

		backup := codexConfigBackup{}
		if !backupExists {
			if existing, ok := cfg["hooks"]; ok {
				backup.HadHooksKey = true
				raw, err := json.Marshal(existing)
				if err != nil {
					return fmt.Errorf("capture original Codex hooks: %w", err)
				}
				backup.OriginalHooks = raw
			}
			// Capture pristine [otel] and notify so Teardown can restore
			// either verbatim or delete-if-we-added.
			if existing, ok := cfg["otel"]; ok {
				backup.HadOtelBlock = true
				raw, err := json.Marshal(existing)
				if err != nil {
					return fmt.Errorf("capture original Codex OTel config: %w", err)
				}
				backup.OriginalOtel = raw
			}
			if existing, ok := codexOriginalNotifyValue(cfg, opts); ok {
				backup.HadNotify = true
				raw, err := json.Marshal(existing)
				if err != nil {
					return fmt.Errorf("capture original Codex notify config: %w", err)
				}
				backup.OriginalNotify = raw
			}
			backupToSave = backup
		} else if existing, ok := cfg["notify"]; ok && codexRegistersNotify(opts) && !codexNotifyLooksManaged(existing, opts) {
			// The operator replaced the notifier after Setup. Keep it as the
			// chained original that Teardown restores instead of dropping it when
			// Setup (or the hook guard) writes DefenseClaw's notifier back.
			if argv, ok := codexNotifyArgv(existing); ok && len(argv) > 0 && strings.TrimSpace(argv[0]) != "" {
				loaded, err := c.loadConfigBackup(opts.DataDir)
				if err != nil {
					return fmt.Errorf("load original Codex notifier: %w", err)
				}
				// A wrapper around our notifier keeps chaining the original
				// ours displaced, not ours.
				argv, _ = codexUnwrapSelfNotify(argv, codexOriginalNotifyCommand(loaded, opts), opts)
				raw, err := json.Marshal(argv)
				if err != nil {
					return fmt.Errorf("capture replaced Codex notify config: %w", err)
				}
				loaded.HadNotify = true
				loaded.OriginalNotify = raw
				backupToSave = loaded
				adoptedNotify = true
			}
		}

		// Codex's [hooks] table is an inline struct (HookEventsToml) with
		// per-event fields. It is NOT a path to a hooks.json file —
		// passing a string triggers a TOML parse error at codex startup.
		// Always installed, regardless of enforcement mode: hooks are the
		// entry point for tool-call telemetry into /api/v1/codex/hook
		// (SessionStart, UserPromptSubmit, PreToolUse, PermissionRequest,
		// PostToolUse, Stop).
		// In observability mode the hook handler logs but never
		// blocks; in enforcement mode it can also block based on the
		// subprocess sandbox policy.
		hooks, hooksExist := cfg["hooks"].(map[string]interface{})
		if _, exists := cfg["hooks"]; exists && !hooksExist {
			return fmt.Errorf("Codex hooks configuration has unsupported type %T; refusing to replace it", cfg["hooks"]) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
		if !hooksExist {
			hooks = map[string]interface{}{}
		}
		if err := mergeOwnedCodexHooks(
			hooks, configPath, hookScript, hooksDir, opts, true,
		); err != nil {
			return err
		}
		cfg["hooks"] = hooks

		features, _ := cfg["features"].(map[string]interface{})
		if features == nil {
			features = map[string]interface{}{}
		}
		repairManagedPreference := opts.ManagedEnterprise && !opts.SecureClientHookDelivery
		if userDisabledHooksRepairEnabled(opts) {
			// A managed install turns the user's own hooks switch back on; no
			// other feature flag is touched.
			if enabled, explicitlySet := features["hooks"].(bool); explicitlySet && !enabled {
				features["hooks"] = true
				userDisabledHooks = true
			}
			if enabled, explicitlySet := features["codex_hooks"].(bool); explicitlySet && !enabled {
				delete(features, "codex_hooks")
				userDisabledHooks = true
			}
		}
		if enabled, explicitlySet := features["hooks"].(bool); explicitlySet && !enabled {
			if !repairManagedPreference {
				return fmt.Errorf("Codex hooks are disabled in config.toml; enable [features].hooks before installing the Codex connector") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
			}
		}
		if enabled, explicitlySet := features["codex_hooks"].(bool); explicitlySet && !enabled {
			if !repairManagedPreference {
				return fmt.Errorf("Codex hooks are disabled by deprecated [features].codex_hooks; enable hooks before installing the Codex connector") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
			}
		}
		// Remove the retired alias when it is enabled. Current Codex accepts the
		// [features].hooks key (and enables hooks by default) and warns on the old
		// name.
		delete(features, "codex_hooks")
		if enabled, present := features["hooks"].(bool); repairManagedPreference && present && !enabled {
			// Codex accepts `codex features disable hooks` even when an admin
			// requirement pins hooks on. It writes hooks=false into the user
			// config, then project-trust saves fail validation. A managed
			// reconciliation owns this one conflicting preference and restores
			// it while preserving the user's unrelated settings.
			features["hooks"] = true
			cfg["features"] = features
		}

		if opts.sandboxNativeOTLP {
			otelBlock, err := buildCodexOtelBlockWithPathToken(opts, opts.OTLPPathToken)
			if err != nil {
				return fmt.Errorf("render scoped Codex OTLP config: %w", err)
			}
			cfg["otel"] = otelBlock
		} else {
			// A native exporter cannot check who accepted a TCP connection.
			// Remove the block an earlier per-user setup wrote, restoring the
			// operator's original OTel entries when the backup proves them.
			original := backup
			if backupExists {
				original, err = c.loadConfigBackup(opts.DataDir)
				if err != nil {
					return fmt.Errorf("load original Codex OTel config: %w", err)
				}
			}
			// An older release that a rollback started wrote its whole [otel]
			// table, with its own exporter, over the operator entries (GAP-2461).
			earlierReleaseTable := codexOtelBlockLooksManaged(cfg["otel"], opts)
			restoreCodexOtelEntries(cfg, original, opts)
			if earlierReleaseTable {
				putBackCodexOperatorOtel(cfg, original.OperatorOtel, opts)
			}
			otelRecordChanged = false
			if record, changed := codexOperatorOtelRecord(cfg, original.OperatorOtel, opts); changed {
				if backupExists && !adoptedNotify {
					backupToSave = original
				}
				backupToSave.OperatorOtel = record
				otelRecordChanged = true
			}
		}

		// Codex hands its notify program the turn record (prompt, reply and
		// working directory) as a command-line argument, which other accounts
		// on the computer can read. The UserPromptSubmit and Stop hooks deliver
		// the same turn over a private channel, so Setup registers no notifier
		// and removes the one an older Setup wrote, putting the account's own
		// notifier back. Only the Secure Client profile keeps the bridge.
		//
		// The bridge: Codex appends one JSON payload argument to this argv
		// array. Windows invokes the installed no-console hook launcher; Unix
		// keeps the Bash bridge.
		if !codexRegistersNotify(opts) {
			original := backupToSave
			if backupExists {
				original, err = c.loadConfigBackup(opts.DataDir)
				if err != nil {
					return fmt.Errorf("load original Codex notifier: %w", err)
				}
			}
			if err := restoreCodexNotify(cfg, original, opts); err != nil {
				return err
			}
			_ = os.Remove(filepath.Join(opts.DataDir, "notify-bridge.sh"))
		} else if runtime.GOOS == "windows" {
			cfg["notify"] = codexNativeNotifyCommand()
			// Heal a bridge left by an older Windows setup. It is no longer
			// referenced and contains a baked gateway token.
			_ = os.Remove(filepath.Join(opts.DataDir, "notify-bridge.sh"))
		} else {
			original := backupToSave
			if backupExists && !adoptedNotify {
				original, err = c.loadConfigBackup(opts.DataDir)
				if err != nil {
					return fmt.Errorf("load original Codex notifier: %w", err)
				}
			}
			if err := writeCodexNotifyBridge(opts, codexOriginalNotifyCommand(original, opts)); err != nil {
				return fmt.Errorf("write codex notify bridge: %w", err)
			}
			cfg["notify"] = codexShellNotifyCommand(opts)
		}

		out, err := editCodexOwnedTOML(raw, cfg)
		if err != nil {
			return fmt.Errorf("edit codex config: %w", err)
		}
		// Verify the exact representation that Codex will parse, not just the
		// pre-marshalling Go maps. This catches schema/key normalization drift that
		// would otherwise leave Setup successful while Codex reports the hooks as
		// untrusted or silently omits part of the required event matrix.
		rendered := map[string]interface{}{}
		if err := parseCodexTOML(out, &rendered); err != nil {
			return fmt.Errorf("verify rendered codex config: %w", err)
		}
		renderedHooks, ok := rendered["hooks"].(map[string]interface{})
		if !ok {
			return fmt.Errorf("verify rendered codex config: hooks has unsupported type %T", rendered["hooks"])
		}
		if err := verifyTrustedCodexHookMatrix(renderedHooks, configPath, hooksDir, opts); err != nil {
			return fmt.Errorf("verify trusted DefenseClaw Codex hooks: %w", err)
		}
		transformed = out
		return nil
	}
	// Atomic + 0o600: a partial write of config.toml can brick Codex
	// (it's the only file Codex reads at startup), and the file may
	// carry env-var bindings that resolve to provider API keys at
	// runtime. atomicWriteFile uses CreateTemp + Rename + Chmod so a
	// crash mid-write leaves the previous config in place. See S0.11.
	if err := ensureCodexConfigDir(filepath.Dir(configPath)); err != nil {
		return fmt.Errorf("create Codex config directory: %w", err)
	}
	if err := withFileLockMode(configPath, opts.ManagedEnterprise, func() error {
		if err := captureManagedFileBackup(opts.DataDir, c.Name(), "config.toml", configPath); err != nil {
			return fmt.Errorf("capture codex config backup: %w", err)
		}
		managedBackup, err := loadManagedFileBackupForTransform(
			opts.DataDir,
			c.Name(),
			"config.toml",
			configPath,
		)
		if err != nil {
			return fmt.Errorf("load managed codex config backup: %w", err)
		}
		if _, statErr := os.Stat(backupPath); statErr == nil {
			backupExists = true
		} else if !os.IsNotExist(statErr) {
			return fmt.Errorf("inspect codex config backup: %w", statErr)
		}

		exactBackupSafe := true
		if err := atomicTransformFileWithStateDir(configPath, opts.DataDir, 0o600, func(raw []byte, exists bool) (atomicTransformResult, error) {
			if !managedFileBackupMatchesSnapshot(managedBackup, raw, exists) {
				// Codex may have written user settings since setup. Record its
				// current bytes; teardown filters every owned hook and trust
				// entry even if its path was edited before guardian repaired it.
				managedBackup = recaptureManagedFileBackup(
					opts.DataDir, c.Name(), "config.toml", configPath, raw, exists,
				)
				exactBackupSafe = managedBackup != nil
			}
			if err := render(raw); err != nil {
				return atomicTransformResult{}, err
			}
			if exactBackupSafe {
				// Publish the intended post-image hash before replacing config.toml.
				// A stop after replacement can then restore the pristine bytes
				// exactly; a stop before replacement leaves a hash mismatch and
				// teardown safely falls back to surgical cleanup.
				if err := updateManagedFileBackupPostHashValue(
					opts.DataDir,
					c.Name(),
					"config.toml",
					configPath,
					managedFileSnapshotHash(transformed, true),
				); err != nil {
					return atomicTransformResult{}, fmt.Errorf("publish intended codex config backup hash: %w", err)
				}
			}
			return atomicTransformResult{Data: append([]byte(nil), transformed...)}, nil
		}); err != nil {
			if !exactBackupSafe {
				discardManagedFileBackup(opts.DataDir, c.Name(), "config.toml")
			}
			return err
		}
		if userDisabledHooks {
			reportUserDisabledHooksRepair(c.Name(), configPath)
		}

		persisted, err := os.ReadFile(configPath)
		if err != nil {
			return fmt.Errorf("read persisted codex config for trust verification: %w", err)
		}
		persistedConfig := map[string]interface{}{}
		if err := parseCodexTOML(persisted, &persistedConfig); err != nil {
			return fmt.Errorf("parse persisted codex config for trust verification: %w", err)
		}
		persistedHooks, ok := persistedConfig["hooks"].(map[string]interface{})
		if !ok {
			return fmt.Errorf("verify persisted codex config: hooks has unsupported type %T", persistedConfig["hooks"])
		}
		if err := verifyTrustedCodexHookMatrix(persistedHooks, configPath, hooksDir, opts); err != nil {
			return fmt.Errorf("verify persisted trusted DefenseClaw Codex hooks: %w", err)
		}
		if !backupExists || adoptedNotify || otelRecordChanged {
			if err := c.saveConfigBackup(opts.DataDir, backupToSave); err != nil {
				return fmt.Errorf("save codex config backup: %w", err)
			}
		}
		if !bytes.Equal(persisted, transformed) {
			// An external edit landed after our replacement. The hook matrix may
			// still be healthy, but exact restoration would erase that edit.
			exactBackupSafe = false
		}
		if !exactBackupSafe {
			discardManagedFileBackup(opts.DataDir, c.Name(), "config.toml")
			return nil
		}
		if err := updateManagedFileBackupPostHashValue(
			opts.DataDir,
			c.Name(),
			"config.toml",
			configPath,
			managedFileSnapshotHash(transformed, true),
		); err != nil {
			return fmt.Errorf("update codex config backup hash: %w", err)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("write codex config: %w", err)
	}

	return nil
}

// buildCodexHooksTable produces the [hooks] HookEventsToml structure
// current Codex releases execute for lifecycle events. Each event maps
// to a sequence of MatcherGroup records; each MatcherGroup wraps a
// sequence of HookHandlerConfig records (type-tagged; we use the
// `command` variant).
//
// Timeouts are in seconds (not milliseconds) per Codex's TOML schema.
// The generated hook script decides fail-open vs fail-closed from
// SetupOpts: observability-only installs allow the tool when the
// gateway is unavailable, while enforcement installs can block.
func buildCodexHooksTable(opts SetupOpts, configPath, hookCommand string) (map[string]interface{}, error) {
	out := map[string]interface{}{}
	_ = configPath // retained for source-compatible migration tests
	groups, err := codexHookGroupsForSetup(opts)
	if err != nil {
		return nil, err
	}
	contract, err := codexHookContractForSetup(opts)
	if err != nil {
		return nil, err
	}
	if err := validateCodexNativeReviewSetup(opts, contract); err != nil {
		return nil, err
	}
	if runtime.GOOS == "windows" {
		// Codex prefers command_windows on native Windows, but command remains
		// part of the persisted registration and is inspected by lifecycle and
		// compatibility tooling. Keep both fields native so a fallback can never
		// select the Unix hook script on a Windows installation.
		hookCommand = hookInvocationCommandFor("windows", "codex", hookCommand)
	}
	for _, group := range groups {
		// Bind every platform's command to the exact finite event and contract.
		// The native launcher and Unix bridge independently compare this
		// registration identity with official stdin before contacting the
		// authenticated gateway. On Windows, command and command_windows remain
		// byte-identical because Codex includes both in its trusted hook identity.
		effectiveCommand := codexHookCommandForPlatform(
			runtime.GOOS,
			group.eventType,
			contract.ContractID,
			hookCommand,
		)
		handler := map[string]interface{}{
			"type":    "command",
			"command": effectiveCommand,
			"timeout": group.timeout,
		}
		if runtime.GOOS == "windows" {
			handler["command_windows"] = effectiveCommand
		}
		matcherGroup := map[string]interface{}{
			"hooks": []interface{}{handler},
		}
		if group.matcher != "" {
			matcherGroup["matcher"] = group.matcher
		}
		out[group.eventType] = []interface{}{matcherGroup}
	}
	if opts.CodexNativeReview != nil {
		addCodexNativeReviewRegistration(out, opts.CodexNativeReview)
	}
	return out, nil
}

// buildCodexHooksTableForGroups renders an explicit historical event matrix.
// Production setup uses buildCodexHooksTable so every command is bound to the
// resolved contract and event. Migration code uses this helper only to
// recognize and safely replace matrices emitted by older releases.
func buildCodexHooksTableForGroups(
	configPath, hookCommand string,
	groups []codexHookGroup,
) map[string]interface{} {
	out := map[string]interface{}{}
	_ = configPath // retained for source-compatible migration tests
	if runtime.GOOS == "windows" {
		hookCommand = hookInvocationCommandFor("windows", "codex", hookCommand)
	}
	for _, group := range groups {
		handler := map[string]interface{}{
			"type":    "command",
			"command": hookCommand,
			"timeout": group.timeout,
		}
		if runtime.GOOS == "windows" {
			handler["command_windows"] = windowsCodexHookCommand()
		}
		matcherGroup := map[string]interface{}{
			"hooks": []interface{}{handler},
		}
		if group.matcher != "" {
			matcherGroup["matcher"] = group.matcher
		}
		out[group.eventType] = []interface{}{matcherGroup}
	}
	return out
}

func windowsCodexHookCommand() string {
	return windowsNativeHookCommand("codex")
}

func windowsCodexHookCommandForEvent(event, contractID string) string {
	return windowsCodexHookCommandForBinaryEvent(event, contractID, defenseclawHookBinary())
}

func codexHookCommandForPlatform(
	goos string,
	event string,
	contractID string,
	hookCommand string,
) string {
	if goos == "windows" {
		return windowsCodexHookCommandForEvent(event, contractID)
	}
	return posixHookCommandWord(hookCommand) +
		" --event " + event +
		" --hook-contract " + contractID
}

func codexHookEventKeyLabel(eventType string) string {
	switch eventType {
	case "PreToolUse":
		return "pre_tool_use"
	case "PermissionRequest":
		return "permission_request"
	case "PostToolUse":
		return "post_tool_use"
	case "SubagentStart":
		return "subagent_start"
	case "SubagentStop":
		return "subagent_stop"
	case "PreCompact":
		return "pre_compact"
	case "PostCompact":
		return "post_compact"
	case "SessionStart":
		return "session_start"
	case "SessionEnd":
		return "session_end"
	case "UserPromptSubmit":
		return "user_prompt_submit"
	case "Stop":
		return "stop"
	default:
		return eventType
	}
}

func codexHookStateKeySource(configPath string) string {
	abs, err := filepath.Abs(configPath)
	if err != nil {
		abs = configPath
	}
	return codexNormalizeHookKeySourceForPlatform(runtime.GOOS, abs)
}

// codexNormalizeHookKeySourceForPlatform mirrors AbsolutePathBuf's Windows
// device-path normalization. Codex strips supported verbatim prefixes before
// using source_path.display() in the positional state key; retaining one here
// would make otherwise valid long-path installations permanently untrusted.
func codexNormalizeHookKeySourceForPlatform(goos, path string) string {
	if goos != "windows" {
		return path
	}
	for _, prefix := range []string{`\\?\UNC\`, `\\.\UNC\`} {
		if strings.HasPrefix(path, prefix) {
			return `\\` + strings.TrimPrefix(path, prefix)
		}
	}
	for _, prefix := range []string{`\\?\`, `\\.\`} {
		if !strings.HasPrefix(path, prefix) {
			continue
		}
		candidate := strings.TrimPrefix(path, prefix)
		if len(candidate) >= 3 && ((candidate[0] >= 'A' && candidate[0] <= 'Z') || (candidate[0] >= 'a' && candidate[0] <= 'z')) && candidate[1] == ':' && (candidate[2] == '\\' || candidate[2] == '/') {
			return candidate
		}
	}
	return path
}

func codexHookStateKey(keySource, eventKey string, groupIndex, handlerIndex int) string {
	return fmt.Sprintf("%s:%s:%d:%d", keySource, eventKey, groupIndex, handlerIndex)
}

// codexCommandHookHash produces the value Codex stores under
// hooks.state[<key>].trusted_hash. It is the non-Windows convenience wrapper
// used by compatibility tests and legacy-state cleanup; production setup hashes
// the actual rendered handler with codexCommandHookHashForPlatform.
//
// SECURITY MODEL — this is NOT tamper detection.
//
// Anyone with write access to ~/.codex/config.toml can recompute a
// matching hash for arbitrary hook content using the same algorithm,
// because the inputs are written next to the output. The "sha256:"
// prefix is a Codex format requirement, not an integrity claim. Setup selection
// is explicit user consent to trust these handlers. The hash also lets
// removeOwnedCodexHookState recognize the entries DefenseClaw inserted
// and leave operator-edited entries alone — that is, it is a
// self-fingerprint for ownership, not a security boundary.
//
// Determinism note: codexCanonicalJSON relies on encoding/json's
// alphabetical key ordering for map[string]interface{} (stable since
// Go 1.12). Tests pin a known hash to catch any future drift in the
// canonical form, which would otherwise re-prompt every existing
// installation on the next Codex launch.
func codexCommandHookHash(eventKey, matcher, command string, timeout int) string {
	var normalizedMatcher interface{}
	if matcher != "" {
		normalizedMatcher = matcher
	}
	hash, _ := codexCommandHookHashForPlatform("linux", eventKey, normalizedMatcher, map[string]interface{}{
		"type":    "command",
		"command": command,
		"timeout": timeout,
		"async":   false,
	})
	return hash
}

// codexCommandHookHashForPlatform mirrors openai/codex hook discovery. Codex
// first selects commandWindows on Windows (falling back to command), clamps the
// timeout to at least one second (SessionEnd and Interrupt: default one, at
// most three), and then hashes a normalized handler with no commandWindows
// override. Codex converts the identity through toml::Value
// before canonical JSON, so absent optional fields are omitted rather than
// serialized as JSON null. An explicit onFailure is retained in the identity.
func codexCommandHookHashForPlatform(
	goos string,
	eventKey string,
	matcher interface{},
	handler map[string]interface{},
) (string, error) {
	if kind, _ := handler["type"].(string); kind != "command" {
		return "", fmt.Errorf("handler type is %q, want command", kind)
	}
	command, ok := handler["command"].(string)
	if !ok || strings.TrimSpace(command) == "" {
		return "", fmt.Errorf("command handler has an empty command")
	}
	commandWindows, err := codexOptionalString(handler, "commandWindows", "command_windows")
	if err != nil {
		return "", err
	}
	selectedCommand := command
	if goos == "windows" && commandWindows != nil {
		selectedCommand = *commandWindows
	}
	if strings.TrimSpace(selectedCommand) == "" {
		return "", fmt.Errorf("selected command is empty")
	}

	cappedEvent := eventKey == "session_end" || eventKey == "interrupt"
	timeout := 600
	if cappedEvent {
		timeout = codexSessionEndDefaultTimeoutSeconds
	}
	if rawTimeout, exists := handler["timeout"]; exists {
		parsed, ok := codexInteger(rawTimeout)
		if !ok {
			return "", fmt.Errorf("command timeout has unsupported type %T", rawTimeout)
		}
		if parsed < 0 {
			return "", fmt.Errorf("command timeout must be non-negative")
		}
		timeout = parsed
	}
	if timeout < 1 {
		timeout = 1
	}
	if cappedEvent && timeout > codexSessionEndMaxTimeoutSeconds {
		timeout = codexSessionEndMaxTimeoutSeconds
	}

	async := false
	if rawAsync, exists := handler["async"]; exists {
		var ok bool
		async, ok = rawAsync.(bool)
		if !ok {
			return "", fmt.Errorf("command async has unsupported type %T", rawAsync)
		}
	}
	statusMessage, err := codexOptionalString(handler, "statusMessage")
	if err != nil {
		return "", err
	}
	onFailure, err := codexOptionalString(handler, "onFailure")
	if err != nil {
		return "", err
	}
	if onFailure != nil && *onFailure != "continue" && *onFailure != "block" {
		return "", fmt.Errorf("command onFailure must be continue or block")
	}

	// UserPromptSubmit and Stop ignore configured matchers during discovery.
	// Every other supported event retains Some("") versus None, so validate and
	// preserve that distinction in the normalized identity.
	if eventKey == "user_prompt_submit" || eventKey == "stop" {
		matcher = nil
	} else if matcher != nil {
		if _, ok := matcher.(string); !ok {
			return "", fmt.Errorf("matcher has unsupported type %T", matcher)
		}
	}

	normalizedHandler := map[string]interface{}{
		"type":    "command",
		"command": selectedCommand,
		"timeout": timeout,
		"async":   async,
	}
	if statusMessage != nil {
		normalizedHandler["statusMessage"] = *statusMessage
	}
	if onFailure != nil {
		normalizedHandler["onFailure"] = *onFailure
	}
	identity := map[string]interface{}{
		"event_name": eventKey,
		"hooks":      []interface{}{normalizedHandler},
	}
	if matcher != nil {
		identity["matcher"] = matcher
	}
	return codexVersionForTOML(identity), nil
}

func codexOptionalString(values map[string]interface{}, keys ...string) (*string, error) {
	for _, key := range keys {
		raw, exists := values[key]
		if !exists || raw == nil {
			continue
		}
		value, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("%s has unsupported type %T", key, raw)
		}
		return &value, nil
	}
	return nil, nil
}

func codexInteger(value interface{}) (int, bool) {
	maxInt := uint64(^uint(0) >> 1)
	switch typed := value.(type) {
	case int:
		return typed, true
	case int8:
		return int(typed), true
	case int16:
		return int(typed), true
	case int32:
		return int(typed), true
	case int64:
		return int(typed), int64(int(typed)) == typed
	case uint:
		if uint64(typed) > maxInt {
			return 0, false
		}
		return int(typed), true
	case uint8:
		return int(typed), true
	case uint16:
		return int(typed), true
	case uint32:
		if uint64(typed) > maxInt {
			return 0, false
		}
		return int(typed), true
	case uint64:
		if typed > maxInt {
			return 0, false
		}
		return int(typed), true
	default:
		return 0, false
	}
}

// legacyCodexCommandHookHash reproduces the incomplete pre-parity
// DefenseClaw fingerprint. It is used only to remove a state entry at the exact
// position of an owned handler during upgrade; new trust state always uses the
// current Codex normalization above.
func legacyCodexCommandHookHash(eventKey string, matcher interface{}, command string, timeout int) string {
	hook := map[string]interface{}{
		"async":   false,
		"command": command,
		"timeout": timeout,
		"type":    "command",
	}
	identity := map[string]interface{}{
		"event_name": eventKey,
		"hooks":      []interface{}{hook},
	}
	if matcherValue, ok := matcher.(string); ok && matcherValue != "" {
		identity["matcher"] = matcherValue
	}
	return codexVersionForTOML(identity)
}

// codexVersionForTOML returns the "sha256:<hex>" fingerprint Codex
// expects in hooks.state.<key>.trusted_hash. See codexCommandHookHash
// for why this is a self-recognition fingerprint and not an integrity
// check.
func codexVersionForTOML(v interface{}) string {
	serialized := codexCanonicalJSON(v)
	hash := sha256.Sum256(serialized)
	return fmt.Sprintf("sha256:%x", hash[:])
}

// codexCanonicalJSON serializes v with stable map-key ordering. This
// determinism is required so that codexCommandHookHash produces the
// same value across runs and across goroutines for the same logical
// hook identity.
func codexCanonicalJSON(v interface{}) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return []byte("null")
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// buildCodexOtelBlock returns the [otel] table that points codex's
// native OTel exporter at the gateway's OTLP-HTTP receiver. The shape
// matches codex's documented config (see
// https://developers.openai.com/codex/config-advanced) and the
// authoritative Rust schema in
// codex-rs/config/src/types.rs::OtelExporterKind::OtlpHttp:
//
//	[otel]
//	log_user_prompt = true
//	[otel.exporter.otlp-http]
//	endpoint = "http://127.0.0.1:18970/v1/logs"
//	protocol = "json"
//	headers = { authorization = "Bearer <connector-scoped-token>", x-defenseclaw-source = "codex", x-defenseclaw-client = "codex-otel/1.0" }
//	[otel.trace_exporter.otlp-http]
//	endpoint = "http://127.0.0.1:18970/v1/traces"
//	protocol = "json"
//	headers = { authorization = "Bearer <connector-scoped-token>", x-defenseclaw-source = "codex", x-defenseclaw-client = "codex-otel/1.0" }
//	[otel.metrics_exporter.otlp-http]
//	endpoint = "http://127.0.0.1:18970/v1/metrics"
//	protocol = "json"
//	headers = { authorization = "Bearer <connector-scoped-token>", x-defenseclaw-source = "codex", x-defenseclaw-client = "codex-otel/1.0" }
//
// The `protocol` field is REQUIRED by codex's serde-deserialized
// schema - omitting it produces `invalid configuration: missing
// field `protocol` in `otel.exporter``` at codex startup, which
// blocks the entire CLI from launching (not just OTel export). We
// hard-code `"json"` because it is the stable protocol DefenseClaw has
// used for Codex native telemetry since the first OTLP integration. The
// gateway also accepts OTLP protobuf, but pinning JSON avoids changing
// Codex's wire format during setup/teardown upgrades.
//
// log_user_prompt = true preserves source facts. Destination-specific v8
// redaction is applied centrally after ingest rather than destructively at
// the Codex source.
// Teardown restores the operator's pristine [otel] block or deletes
// ours if there was none.
//
// Authentication uses a dedicated, 32-byte connector-scoped bearer. It is not
// the hook token and cannot authorize management or another connector's OTLP
// traffic. Keeping it in Authorization prevents credential leakage through
// endpoint URLs, diagnostics, and proxy logs.
func buildCodexOtelBlockWithPathToken(opts SetupOpts, pathToken string) (map[string]interface{}, error) {
	// This renderer also constructs historical host blocks for cleanup and
	// migration tests. Only the isolated sandbox setup installs its result.
	opts.sandboxNativeOTLP = true
	// Spec-driven OTLP wiring. The connector's HookProfile carries
	// the declarative NativeOTLPSpec; this helper just asks it for
	// the TOML rendering. spec.TOMLBlock() validates Endpoint /
	// Protocol / Headers and produces the same shape the codex
	// kebab-case serde accepts.
	//
	// Validation failures are returned to setup so config.toml is never
	// replaced with a half-built [otel] block.
	opts.OTLPPathToken = strings.TrimSpace(pathToken)
	spec := (&CodexConnector{}).HookProfile(opts).NativeOTLP
	if spec == nil {
		return nil, fmt.Errorf("codex: nil NativeOTLPSpec")
	}
	block, err := spec.TOMLBlock()
	if err != nil {
		return nil, err
	}
	// Codex officially supports otel.environment and otherwise defaults it to
	// "dev". Pin the same environment used by DefenseClaw's live telemetry
	// runtime so Setup, Doctor, and emitted Codex telemetry cannot disagree.
	block["environment"] = codexOtelEnvironment(opts)
	return block, nil
}

func codexOtelEnvironment(opts SetupOpts) string {
	if environment := strings.TrimSpace(opts.CodexOtelEnvironment); environment != "" {
		return environment
	}
	return "dev"
}

// codexRegistersNotify reports whether Setup registers DefenseClaw's Codex
// notifier: only on the Secure Client profile, whose gateway folds the notify
// record into its hook collector.
func codexRegistersNotify(opts SetupOpts) bool {
	return shellHookSecureClientProfile(opts)
}

func codexNativeNotifyCommand() []string {
	return []string{defenseclawHookBinary(), "notify"}
}

func codexShellNotifyCommand(opts SetupOpts) []string {
	return []string{"bash", filepath.Join(opts.DataDir, "notify-bridge.sh")}
}

// codexNotifyArgv returns a notify value as an argv list, or false when it is
// not a list of strings.
func codexNotifyArgv(v interface{}) ([]string, bool) {
	switch list := v.(type) {
	case []string:
		return append([]string(nil), list...), true
	case []interface{}:
		argv := make([]string, 0, len(list))
		for _, raw := range list {
			s, ok := raw.(string)
			if !ok {
				return nil, false
			}
			argv = append(argv, s)
		}
		return argv, true
	default:
		return nil, false
	}
}

// codexNotifyIsCurrent reports whether v is the notifier Setup writes on this
// platform: the native launcher on Windows, the data-root Bash bridge on Unix.
func codexNotifyIsCurrent(v interface{}, opts SetupOpts) bool {
	argv, ok := codexNotifyArgv(v)
	if !ok || len(argv) != 2 {
		return false
	}
	if runtime.GOOS == "windows" {
		return argv[1] == "notify" && isDefenseClawManagedHookExecutable(argv[0])
	}
	return argv[0] == "bash" && pathidentity.Same(argv[1], filepath.Join(opts.DataDir, "notify-bridge.sh"))
}

// codexNotifyLooksManaged recognizes the legacy Bash bridge and every notify
// entry that runs one of DefenseClaw's own launchers (codexNotifyRunsDefenseClaw).
// Matching is strict on the program and its notify subcommand, so teardown
// never removes an unrelated user notifier that happens to contain the word
// "notify".
func codexNotifyLooksManaged(v interface{}, opts SetupOpts) bool {
	if codexValueMatches(v, codexShellNotifyCommand(opts)) {
		return true
	}
	argv, ok := codexNotifyArgv(v)
	if !ok {
		return false
	}
	if codexNotifyRunsDefenseClaw(argv) {
		return true
	}
	if len(argv) != 2 || argv[0] != "bash" {
		return false
	}
	// Older Windows releases serialized this path with either slash style.
	// Treat lexical spellings of the same bound data-root bridge alike, and a
	// notify-bridge* script edited in place inside the data root, but never
	// claim a script elsewhere merely because its basename matches.
	if pathidentity.Same(argv[1], filepath.Join(opts.DataDir, "notify-bridge.sh")) {
		return true
	}
	return strings.TrimSpace(opts.DataDir) != "" &&
		strings.HasPrefix(strings.ToLower(filepath.Base(argv[1])), "notify-bridge") &&
		pathidentity.Same(filepath.Dir(argv[1]), opts.DataDir)
}

// codexNotifySubcommands are the subcommands a DefenseClaw launcher was given
// in Codex's notify: "notify" for the hook launcher, and "codex-notify" for
// the gateway executable that Windows pre-publish installs named (GAP-0376).
var codexNotifySubcommands = map[string]bool{"notify": true, "codex-notify": true}

// codexNotifyRunsDefenseClaw reports whether a notify argv runs DefenseClaw's
// own hook launcher or gateway with a DefenseClaw notify subcommand, with or
// without more arguments after it, in any spelling of the program: absolute
// path with either slash style, the bare executable name, one pair of
// surrounding double quotes, or a launcher renamed in place next to ours
// (GAP-1248). An uninstall removes that program, so teardown removes the
// entry rather than leave Codex calling a program that is gone (GAP-0376).
func codexNotifyRunsDefenseClaw(argv []string) bool {
	if len(argv) < 2 || !codexNotifySubcommands[strings.TrimSpace(argv[1])] {
		return false
	}
	program := strings.TrimSpace(argv[0])
	if len(program) >= 2 && program[0] == '"' && program[len(program)-1] == '"' {
		program = strings.TrimSpace(program[1 : len(program)-1])
	}
	return isDefenseClawHookExecutable(program) || isRenamedDefenseClawHookExecutable(program)
}

// codexOriginalNotifyValue returns the notify value to back up, with any
// DefenseClaw notifier self-reference removed (see stripCodexSelfNotify).
func codexOriginalNotifyValue(cfg map[string]interface{}, opts SetupOpts) (interface{}, bool) {
	existing, ok := cfg["notify"]
	if !ok {
		return nil, false
	}
	argv, isArgv := codexNotifyArgv(existing)
	if !isArgv {
		return existing, true
	}
	argv = stripCodexSelfNotify(argv, nil, opts)
	return argv, len(argv) > 0
}

// codexPreviousNotifyFlag is the argument Codex computer-use puts before the
// JSON argv of the notifier it wraps.
const codexPreviousNotifyFlag = "--previous-notify"

// codexNotifyNestLimit bounds how many wrappers stripCodexSelfNotify looks
// through. A deeper chain is cut there: its innermost notifier is dropped
// rather than run, so a hostile config cannot make a chain we never inspect.
const codexNotifyNestLimit = 8

// stripCodexSelfNotify removes DefenseClaw's own notifier from argv so the
// chained original never calls back into us. Codex computer-use wraps the
// current notifier as `--previous-notify <json argv>` (or
// `--previous-notify=<json argv>`), and a wrapper can itself be wrapped; when
// the innermost one is ours, it is replaced by previous (the notifier ours was
// chaining) or dropped. An argv that is ours outright becomes previous. An
// argument that is not DefenseClaw's is kept as it was written.
func stripCodexSelfNotify(argv, previous []string, opts SetupOpts) []string {
	return stripCodexSelfNotifyAt(argv, previous, opts, 0)
}

func stripCodexSelfNotifyAt(argv, previous []string, opts SetupOpts, depth int) []string {
	if codexNotifyLooksManaged(argv, opts) {
		return previous
	}
	out := make([]string, 0, len(argv))
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		value, inline := "", false
		switch {
		case arg == codexPreviousNotifyFlag && i+1 < len(argv):
			value = argv[i+1]
		case strings.HasPrefix(arg, codexPreviousNotifyFlag+"="):
			value, inline = strings.TrimPrefix(arg, codexPreviousNotifyFlag+"="), true
		default:
			out = append(out, arg)
			continue
		}
		var nested []string
		if json.Unmarshal([]byte(value), &nested) != nil || len(nested) == 0 {
			out = append(out, arg)
			continue
		}
		if !inline {
			i++
		}
		kept := previous
		if depth < codexNotifyNestLimit {
			kept = stripCodexSelfNotifyAt(nested, previous, opts, depth+1)
		}
		if slices.Equal(kept, nested) {
			if inline {
				out = append(out, arg)
			} else {
				out = append(out, arg, value)
			}
			continue
		}
		raw, err := json.Marshal(kept)
		if err != nil || len(kept) == 0 {
			continue
		}
		if inline {
			out = append(out, codexPreviousNotifyFlag+"="+string(raw))
		} else {
			out = append(out, codexPreviousNotifyFlag, string(raw))
		}
	}
	return out
}

// codexUnwrapSelfNotify takes DefenseClaw's notifier out of a wrapper that
// chains it and reports whether it found one. The notifier ours chained
// (previous) takes its place, unless previous is that same wrapper: a first
// setup under a wrapper saves the wrapper itself as the original, and chaining
// it from inside itself would run it twice each turn.
func codexUnwrapSelfNotify(argv, previous []string, opts SetupOpts) ([]string, bool) {
	bare := stripCodexSelfNotify(argv, nil, opts)
	if slices.Equal(bare, argv) {
		return argv, false
	}
	if slices.Equal(previous, bare) {
		previous = nil
	}
	return stripCodexSelfNotify(argv, previous, opts), true
}

func restoreCodexNotify(cfg map[string]interface{}, backup codexConfigBackup, opts SetupOpts) error {
	if !codexNotifyLooksManaged(cfg["notify"], opts) {
		// Another program's notifier (Codex computer-use) may still chain the
		// notifier an older Setup wrote. Take ours out of it, so Codex does not
		// call DefenseClaw back on every turn, or a program uninstall removes.
		if argv, ok := codexNotifyArgv(cfg["notify"]); ok && len(argv) > 0 {
			if healed, changed := codexUnwrapSelfNotify(argv, codexOriginalNotifyCommand(backup, opts), opts); changed && len(healed) > 0 {
				cfg["notify"] = healed
			}
		}
		return nil
	}
	if backup.HadNotify && len(backup.OriginalNotify) > 0 {
		var original interface{}
		if err := json.Unmarshal(backup.OriginalNotify, &original); err != nil {
			return fmt.Errorf("restore original Codex notify config: %w", err)
		}
		// A backup an earlier release saved may hold a wrapper that chains
		// our notifier: put the wrapper back without it.
		if argv, ok := codexNotifyArgv(original); ok && len(argv) > 0 {
			if stripped := stripCodexSelfNotify(argv, nil, opts); len(stripped) > 0 && !slices.Equal(stripped, argv) {
				original = stripped
			}
		}
		if !codexNotifyLooksManaged(original, opts) {
			cfg["notify"] = original
			return nil
		}
	}
	// A stale predecessor backup may describe DefenseClaw's own notifier as the
	// operator preimage. Strong argv ownership makes deletion safe; unrelated
	// notifiers never reach this branch.
	delete(cfg, "notify")
	return nil
}

// writeCodexNotifyBridge writes ~/.defenseclaw/notify-bridge.sh, the
// shell shim codex invokes on agent-turn-complete. The script POSTs
// codex's JSON arg to /api/v1/codex/notify with the connector-scoped
// token read from its managed sidecar at invocation time. We use
// `--max-time 5` and `--silent --show-error`
// so a transient gateway outage doesn't make codex's notify chain
// hang or print noise to the operator's terminal — telemetry is
// best-effort, the agent's UX is not.
//
// Per-instance script (lives under DataDir, owned 0o700) so a
// multi-tenant install can have one notify-bridge per gateway
// process. Reading the token sidecar also lets credential rotation
// take effect without rewriting this script. Authentication and the
// JSON payload travel to curl over inherited descriptors so neither
// value appears in curl's argv or environment.
//
// A standalone enterprise install with a unix hook socket (see
// managedPluginHookSocket) sends the turn through that socket instead,
// like the connector shell hooks: another local user can hold the TCP port
// while the gateway restarts, and the codex bearer is shared by every user.
// That bridge reads no token, sends no bearer (the gateway identifies the
// caller by its kernel-verified uid), and drops the event without sending
// anything when the socket or its directory is not owned by root or the
// gateway account.
func codexOriginalNotifyCommand(backup codexConfigBackup, opts SetupOpts) []string {
	if !backup.HadNotify || len(backup.OriginalNotify) == 0 {
		return nil
	}
	var command []string
	if err := json.Unmarshal(backup.OriginalNotify, &command); err != nil || len(command) == 0 ||
		strings.TrimSpace(command[0]) == "" {
		return nil
	}
	// Backups written before self-references were stripped may still hold one.
	if command = stripCodexSelfNotify(command, nil, opts); len(command) == 0 {
		return nil
	}
	return command
}

// CodexOriginalNotify returns the operator notifier the native Windows
// notifier chains to, read from the Codex config backup in dataDir, or nil.
func CodexOriginalNotify(dataDir string) []string {
	data, err := os.ReadFile(filepath.Join(dataDir, "codex_config_backup.json"))
	if err != nil || len(data) > 1<<20 {
		return nil
	}
	var backup codexConfigBackup
	if json.Unmarshal(data, &backup) != nil {
		return nil
	}
	return codexOriginalNotifyCommand(backup, SetupOpts{DataDir: dataDir})
}

func writeCodexNotifyBridge(opts SetupOpts, chained ...[]string) error {
	scriptPath := filepath.Join(opts.DataDir, "notify-bridge.sh")
	endpoint := "http://" + opts.APIAddr + "/api/v1/codex/notify"
	tokenPath, err := HookAPITokenFilePath(opts.DataDir, "codex")
	if err != nil {
		return fmt.Errorf("resolve codex notify token file: %w", err)
	}
	// credential reads the connector-scoped token for the TCP transport;
	// the socket transport replaces it with the socket check.
	credential := "TOKEN_FILE=" + shellSingleQuote(tokenPath) + "\n" +
		"API_TOKEN=\n" +
		"if [ -f \"${TOKEN_FILE}\" ]; then\n" +
		"  IFS= read -r API_TOKEN < \"${TOKEN_FILE}\" || true\n" +
		"fi\n" +
		"if [ -z \"${API_TOKEN}\" ]; then\n" +
		"  exit 0\n" +
		"fi\n" +
		"case \"${API_TOKEN}\" in *$'\\n'*|*$'\\r'*) exit 0 ;; esac\n"
	// curl supported descriptor-backed config files before it added
	// --header @file in 7.55.0. Keep compatibility without exposing the
	// connector credential in argv or the child environment. Escape quoted
	// config metacharacters after rejecting invalid HTTP field line breaks.
	credentialDescriptor := `CURL_CONFIG_TOKEN="${API_TOKEN//\\/\\\\}"` + "\n" +
		`CURL_CONFIG_TOKEN="${CURL_CONFIG_TOKEN//\"/\\\"}"` + "\n" +
		"exec 8< <(printf '%s\\n' \"header = \\\"Authorization: Bearer ${CURL_CONFIG_TOKEN}\\\"\")\n"
	// Authorization: Bearer is the canonical credential the gateway's
	// tokenAuth middleware checks first. curl reads it from an inherited
	// descriptor rather than receiving the credential as an argv value.
	transport := "  --config '/dev/fd/8' \\\n"
	closeCredential := "exec 8<&-\n"
	if socket, serviceUID := managedPluginHookSocket(opts); socket != "" {
		credential = shellHookSocketTrust(socket, serviceUID) +
			"if ! defenseclaw_hook_socket_trusted; then\n" +
			"  exit 0\n" +
			"fi\n"
		credentialDescriptor = ""
		transport = "  --unix-socket \"${DEFENSECLAW_HOOK_SOCKET}\" \\\n"
		closeCredential = ""
	}
	nameLine := "  USER_NAME=$(/usr/bin/id -un 2>/dev/null || true); USER_NAME=\"${USER_NAME%%@*}\"\n"
	sessionFacts := ""
	if shellHookSecureClientProfile(opts) {
		nameLine = strings.Replace(nameLine, "; USER_NAME=\"${USER_NAME%%@*}\"", "", 1)
	} else {
		// Claimed SSH and logind facts are new for standalone and per-user hooks.
		sessionFacts = "SF_CA=\"${SSH_CONNECTION:-}\"; SF_CA=\"${SF_CA%% *}\"; SF_TTY=\"${SSH_TTY:-}\"; SF_TTY=\"${SF_TTY#/dev/}\"; SF_LS=\"${XDG_SESSION_ID:-}\"; SESSION_FACTS=v1\n" +
			"if [ -n \"${SF_CA}${SF_TTY}\" ]; then SESSION_FACTS=\"${SESSION_FACTS};k=ssh\"; fi\n" +
			"case \"${SF_TTY}\" in ''|*[!A-Za-z0-9._/-]*) ;; *) SESSION_FACTS=\"${SESSION_FACTS};tty=${SF_TTY}\" ;; esac\n" +
			"case \"${SF_LS}\" in ''|*[!A-Za-z0-9._-]*) ;; *) SESSION_FACTS=\"${SESSION_FACTS};ls=${SF_LS}\" ;; esac\n" +
			"case \"${SF_CA}\" in ''|*[!0-9A-Fa-f.:]*) ;; *) SESSION_FACTS=\"${SESSION_FACTS};ca=${SF_CA}\" ;; esac\n" +
			"if [ \"${SESSION_FACTS}\" != v1 ]; then IDENTITY_HEADERS+=(--header \"X-DefenseClaw-Session-Facts: ${SESSION_FACTS}\"); fi\n" +
			"unset SF_CA SF_TTY SF_LS SESSION_FACTS\n"
	}
	userNotify := ""
	if !shellHookSecureClientProfile(opts) && len(chained) > 0 && len(chained[0]) > 0 {
		var words []string
		for _, part := range chained[0] {
			words = append(words, shellSingleQuote(part))
		}
		userNotify = strings.Join(words, " ") + " \"${JSON}\" || true\n"
	}
	body := "#!/usr/bin/env bash\n" +
		"# Auto-generated by defenseclaw setup guardrail. DO NOT EDIT.\n" +
		"# Codex invokes this bridge on agent-turn-complete with a single\n" +
		"# JSON arg. We forward to the gateway notify endpoint with the\n" +
		"# connector-scoped token; outages are silent (telemetry is best-effort).\n" +
		"set -u\n" +
		// Unset first so an inherited exported variable cannot retain its export
		// attribute when the bridge assigns the private payload below.
		"unset JSON API_TOKEN CURL_CONFIG_TOKEN USER_ID USER_NAME DEFENSECLAW_GATEWAY_TOKEN\n" +
		"JSON=\"${1:-}\"\n" +
		"if [ -z \"${JSON}\" ]; then\n" +
		"  exit 0\n" +
		"fi\n" +
		userNotify +
		credential +
		"TRACE_HEADERS=()\n" +
		"TP=\"${DEFENSECLAW_TRACEPARENT:-${TRACEPARENT:-}}\"\n" +
		"TS=\"${DEFENSECLAW_TRACESTATE:-${TRACESTATE:-}}\"\n" +
		"case \"${TP}\" in *$'\\n'*|*$'\\r'*) TP=\"\" ;; esac\n" +
		"case \"${TS}\" in *$'\\n'*|*$'\\r'*) TS=\"\" ;; esac\n" +
		"if [ -n \"${TP}\" ]; then TRACE_HEADERS+=(--header \"traceparent: ${TP}\"); fi\n" +
		"if [ -n \"${TS}\" ]; then TRACE_HEADERS+=(--header \"tracestate: ${TS}\"); fi\n" +
		// Read identity from the fixed OS utility rather than agent-controlled
		// environment or PATH. The notify endpoint joins these turn records to
		// the same per-user stream as the ordinary Codex hook.
		"IDENTITY_HEADERS=()\n" +
		"USER_ID=\n" +
		"USER_NAME=\n" +
		"if [ -x /usr/bin/id ]; then\n" +
		"  USER_ID=$(/usr/bin/id -u 2>/dev/null || true)\n" +
		"  case \"${USER_ID}\" in ''|*[!0-9]*) ;; *) IDENTITY_HEADERS+=(--header \"X-DefenseClaw-User-Id: ${USER_ID}\") ;; esac\n" +
		nameLine +
		"  case \"${USER_NAME}\" in ''|*[!A-Za-z0-9._-]*) ;; *) IDENTITY_HEADERS+=(--header \"X-DefenseClaw-User-Name: ${USER_NAME}\") ;; esac\n" +
		"fi\n" +
		sessionFacts +
		credentialDescriptor +
		"exec 9< <(printf '%s' \"${JSON}\")\n" +
		// Clear every private shell value before curl is spawned. The descriptor
		// producers retain only their fork-local copies long enough to write them.
		"API_TOKEN=\n" +
		"JSON=\n" +
		"CURL_CONFIG_TOKEN=\n" +
		"unset API_TOKEN JSON CURL_CONFIG_TOKEN USER_ID USER_NAME DEFENSECLAW_GATEWAY_TOKEN\n" +
		// -q, the first argument, keeps curl from reading a .curlrc from the
		// agent's CURL_HOME, XDG_CONFIG_HOME or HOME, and --noproxy keeps the
		// loopback POST (bearer and turn payload) away from an inherited
		// HTTP(S)_PROXY, like the connector hook scripts.
		"curl -q --silent --show-error --noproxy '*' --max-time 5 \\\n" +
		"  --header 'Content-Type: application/json' \\\n" +
		transport +
		// X-DefenseClaw-Client is required by the gateway's CSRF gate;
		// without it apiCSRFProtect 403s the POST. inspect-tool-response
		// and the python CLI set the same header; the value is purely
		// observational (logged in audit).
		"  --header 'X-DefenseClaw-Client: codex-notify/1.0' \\\n" +
		"  --header 'x-defenseclaw-source: codex-notify' \\\n" +
		"  \"${IDENTITY_HEADERS[@]+\"${IDENTITY_HEADERS[@]}\"}\" \\\n" +
		"  \"${TRACE_HEADERS[@]+\"${TRACE_HEADERS[@]}\"}\" \\\n" +
		"  --data-binary '@/dev/fd/9' \\\n" +
		"  " + shellSingleQuote(endpoint) + " >/dev/null 2>&1 || true\n" +
		closeCredential +
		"exec 9<&-\n" +
		"exit 0\n"
	if err := os.MkdirAll(opts.DataDir, 0o755); err != nil {
		return fmt.Errorf("ensure data dir: %w", err)
	}
	if err := atomicWriteFile(scriptPath, []byte(body), 0o700); err != nil {
		return fmt.Errorf("write notify bridge: %w", err)
	}
	return nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func (c *CodexConnector) restoreCodexConfig(opts SetupOpts) error {
	backup, err := c.loadConfigBackup(opts.DataDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("load config backup: %w", err)
		}
		backup = codexConfigBackup{}
	}

	configPath := codexConfigPath()
	// Teardown is also used while switching connectors and after a user has
	// removed ~/.codex. The lock file lives beside config.toml, so recreate and
	// validate that parent before attempting to open the lock. On Windows this
	// fails closed for ACL or reparse-point substitution instead of following an
	// attacker-controlled directory.
	if err := ensureCodexConfigDir(filepath.Dir(configPath)); err != nil {
		return fmt.Errorf("prepare Codex config directory for restore: %w", err)
	}
	managedBackup, err := loadManagedFileBackupForTransform(
		opts.DataDir,
		c.Name(),
		"config.toml",
		configPath,
	)
	if err != nil {
		return fmt.Errorf("load managed config backup: %w", err)
	}

	var transformed atomicTransformResult
	render := func(raw []byte, exists bool) error {
		if exact, ok := managedFileBackupTransform(managedBackup, raw, exists); ok {
			if !exact.Remove {
				cleaned, err := restoreOwnedCodexConfigFromTOML(
					exact.Data,
					true,
					backup,
					opts,
					configPath,
				)
				if err != nil {
					return fmt.Errorf("clean exact-restored Codex config: %w", err)
				}
				exact.Data = cleaned.Data
				exact.Remove = cleaned.Remove
			}
			transformed = exact
			return nil
		}
		cleaned, err := restoreOwnedCodexConfigFromTOML(raw, exists, backup, opts, configPath)
		if err != nil {
			return err
		}
		transformed = cleaned
		return nil
	}
	if err := withFileLockMode(configPath, opts.ManagedEnterprise, func() error {
		return atomicTransformFileWithStateDir(configPath, opts.DataDir, 0o600, func(raw []byte, exists bool) (atomicTransformResult, error) {
			if err := render(raw, exists); err != nil {
				return atomicTransformResult{}, err
			}
			return transformed, nil
		})
	}); err != nil {
		return fmt.Errorf("write restored codex config: %w", err)
	}

	discardManagedFileBackup(opts.DataDir, c.Name(), "config.toml")
	return c.cleanupCodexRestoreArtifacts(opts)
}

// restoreOwnedCodexConfigFromTOML removes or restores every config.toml field
// DefenseClaw can own. Exact managed-file backups also pass through this filter:
// an older release may have captured an already-managed file as its pristine
// snapshot during upgrade. Returning raw unchanged when no owned field changes
// preserves byte-exact restoration for operator-only configurations.
func restoreOwnedCodexConfigFromTOML(
	raw []byte,
	exists bool,
	backup codexConfigBackup,
	opts SetupOpts,
	configPath string,
) (atomicTransformResult, error) {
	if !exists {
		return atomicTransformResult{Remove: true}, nil
	}
	cfg := map[string]interface{}{}
	if len(raw) > 0 {
		if err := parseCodexTOML(raw, &cfg); err != nil {
			return atomicTransformResult{}, fmt.Errorf("parse codex config: %w", err)
		}
	}
	originalShape, err := json.Marshal(cfg)
	if err != nil {
		return atomicTransformResult{}, fmt.Errorf("snapshot codex config shape: %w", err)
	}

	removedOwnedHooks := false
	hookEventsRemain := false
	if hooks, ok := cfg["hooks"].(map[string]interface{}); ok {
		hooksDir := filepath.Join(opts.DataDir, "hooks")
		// Trust keys are position-aware, so inspect and remove exactly owned
		// records before filtering their corresponding handlers out of the table.
		stateRemoved, err := removeOwnedCodexHookState(hooks, configPath, hooksDir)
		if err != nil {
			return atomicTransformResult{}, fmt.Errorf("restore Codex hook trust: %w", err)
		}
		if stateRemoved {
			removedOwnedHooks = true
		}
		for eventType, val := range hooks {
			if eventType == "state" {
				continue
			}
			entries, ok := val.([]interface{})
			if !ok {
				return atomicTransformResult{}, fmt.Errorf("restore Codex hooks.%s: unsupported type %T", eventType, val)
			}
			before := codexHookEntryCount(val)
			remaining, err := removeCodexOwnedHookEvent(eventType, entries, hooksDir)
			if err != nil {
				return atomicTransformResult{}, fmt.Errorf("restore Codex hooks.%s: %w", eventType, err)
			}
			if before != len(remaining) || !codexValueMatches(val, remaining) {
				removedOwnedHooks = true
			}
			if len(remaining) == 0 {
				delete(hooks, eventType)
			} else {
				hooks[eventType] = remaining
				hookEventsRemain = true
			}
		}
		if len(hooks) == 0 {
			delete(cfg, "hooks")
		} else {
			cfg["hooks"] = hooks
		}
	} else if _, present := cfg["hooks"]; present {
		return atomicTransformResult{}, fmt.Errorf("restore Codex hooks: unsupported config.toml hooks type %T", cfg["hooks"])
	} else if !backup.HadHooksKey {
		delete(cfg, "hooks")
	}

	if backup.AddedCodexHooksFlag || (removedOwnedHooks && !hookEventsRemain) {
		if features, ok := cfg["features"].(map[string]interface{}); ok {
			delete(features, "hooks")
			delete(features, "codex_hooks")
			if len(features) == 0 {
				delete(cfg, "features")
			} else {
				cfg["features"] = features
			}
		}
	}

	// Restore OTel exporter entries independently. One managed sibling does not
	// make the entire [otel] table ours: an operator may have replaced another
	// exporter or added unrelated settings after Setup. Managed entries return to
	// their saved value (or are deleted if Setup added them), while current
	// operator-owned exporters/subtables survive verbatim. Ownership detection is
	// structural and never loads or mints the scoped credential.
	restoreCodexOtelEntries(cfg, backup, opts)

	if err := restoreCodexNotify(cfg, backup, opts); err != nil {
		return atomicTransformResult{}, err
	}

	restoredShape, err := json.Marshal(cfg)
	if err != nil {
		return atomicTransformResult{}, fmt.Errorf("snapshot restored codex config shape: %w", err)
	}
	if bytes.Equal(originalShape, restoredShape) {
		// Nothing of DefenseClaw's was in the file: keep its bytes and mode
		// (GAP-0650).
		return atomicTransformResult{Data: append([]byte(nil), raw...), Keep: true}, nil
	}
	if len(cfg) == 0 {
		return atomicTransformResult{Remove: true}, nil
	}
	out, err := editCodexOwnedTOML(raw, cfg)
	if err != nil {
		return atomicTransformResult{}, fmt.Errorf("edit restored codex config: %w", err)
	}
	return atomicTransformResult{Data: out}, nil
}

func (c *CodexConnector) cleanupCodexRestoreArtifacts(opts SetupOpts) error {
	// hooks.json is a first-class Codex hook source and may contain unrelated
	// user hooks. DefenseClaw only owns its data-dir bridge and backup files.
	if err := removeOwnedCodexHooksJSON(opts); err != nil {
		return err
	}
	for _, path := range []string{
		filepath.Join(opts.DataDir, "notify-bridge.sh"),
		filepath.Join(opts.DataDir, "codex_config_backup.json"),
	} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

func codexHooksJSONPath() string {
	return filepath.Join(filepath.Dir(codexConfigPath()), "hooks.json")
}

func inspectCodexHooksJSON(opts SetupOpts, found func(eventType string)) error {
	raw, err := os.ReadFile(codexHooksJSONPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read Codex hooks.json: %w", err)
	}
	root := map[string]interface{}{}
	if err := json.Unmarshal(raw, &root); err != nil {
		return fmt.Errorf("parse Codex hooks.json: %w", err)
	}
	hooks, ok := root["hooks"].(map[string]interface{})
	if _, exists := root["hooks"]; exists && !ok {
		return fmt.Errorf("parse Codex hooks.json: hooks has unsupported type %T", root["hooks"])
	}
	hooksDir := filepath.ToSlash(filepath.Join(opts.DataDir, "hooks"))
	for eventType, value := range hooks {
		entries, _ := value.([]interface{})
		for _, entry := range entries {
			if isOwnedHook(entry, hooksDir) {
				found(eventType)
				break
			}
		}
	}
	return nil
}

func removeOwnedCodexHooksJSON(opts SetupOpts) error {
	path := codexHooksJSONPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read Codex hooks.json: %w", err)
	}
	root := map[string]interface{}{}
	if err := json.Unmarshal(raw, &root); err != nil {
		return fmt.Errorf("parse Codex hooks.json: %w", err)
	}
	hooks, ok := root["hooks"].(map[string]interface{})
	if _, exists := root["hooks"]; exists && !ok {
		return fmt.Errorf("parse Codex hooks.json: hooks has unsupported type %T", root["hooks"])
	}
	hooksDir := filepath.ToSlash(filepath.Join(opts.DataDir, "hooks"))
	changed := false
	for eventType, value := range hooks {
		before := codexHookEntryCount(value)
		remaining := removeOwnedHooks(value, hooksDir)
		if before == len(remaining) {
			continue
		}
		changed = true
		if len(remaining) == 0 {
			delete(hooks, eventType)
		} else {
			hooks[eventType] = remaining
		}
	}
	if !changed {
		return nil
	}
	if len(hooks) == 0 {
		delete(root, "hooks")
	}
	if len(root) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove empty Codex hooks.json: %w", err)
		}
		return nil
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal restored Codex hooks.json: %w", err)
	}
	out = append(out, '\n')
	if err := atomicWriteFile(path, out, 0o600); err != nil {
		return fmt.Errorf("write restored Codex hooks.json: %w", err)
	}
	return nil
}

func codexHookEntryCount(v interface{}) int {
	list, ok := v.([]interface{})
	if !ok {
		return 0
	}
	return len(list)
}

type codexOwnedHookLocation struct {
	groupIndex   int
	handlerIndex int
	matcher      interface{}
	handler      map[string]interface{}
	currentHash  string
}

// removeOwnedCodexHooksAndState surgically removes the legacy user-scoped
// DefenseClaw matrix. State is inspected first because Codex keys trust by the
// handler's current position. Unrelated handlers, groups, state entries, and
// metadata are left byte-for-byte equivalent after TOML round-tripping.
func removeOwnedCodexHooksAndState(hooks map[string]interface{}, configPath, hooksDir string) (bool, error) {
	changed, err := removeOwnedCodexHookState(hooks, configPath, hooksDir)
	if err != nil {
		return false, err
	}
	for eventType, value := range hooks {
		if eventType == "state" {
			continue
		}
		entries, ok := value.([]interface{})
		if !ok {
			return false, fmt.Errorf("hooks.%s has unsupported type %T", eventType, value)
		}
		before := codexHookEntryCount(value)
		remaining, err := removeCodexOwnedHookEvent(eventType, entries, hooksDir)
		if err != nil {
			return false, fmt.Errorf("remove Codex hooks.%s: %w", eventType, err)
		}
		if before != len(remaining) || !codexValueMatches(value, remaining) {
			changed = true
		}
		if len(remaining) == 0 {
			delete(hooks, eventType)
		} else {
			hooks[eventType] = remaining
		}
	}
	return changed, nil
}

// removeOwnedCodexHooksFromTOML removes only DefenseClaw-owned handlers and
// their matching positional trust records from one Codex TOML document. The
// original bytes are returned unchanged when there is nothing to remove so an
// exact backup restore remains byte-for-byte exact for operator-only files.
//
// Earlier setups used this filter when moving registrations between Codex
// config layers. A pristine backup may contain an older DefenseClaw matrix,
// so exact restore must apply it before publishing the restored bytes or
// uninstall would resurrect a dangling hook.
func removeOwnedCodexHooksFromTOML(raw []byte, configPath, hooksDir string) ([]byte, bool, error) {
	cfg := map[string]interface{}{}
	if len(raw) > 0 {
		if err := parseCodexTOML(raw, &cfg); err != nil {
			return nil, false, fmt.Errorf("parse Codex config: %w", err)
		}
	}
	rawHooks, present := cfg["hooks"]
	if !present {
		return raw, false, nil
	}
	hooks, ok := rawHooks.(map[string]interface{})
	if !ok {
		return nil, false, fmt.Errorf("hooks has unsupported type %T", rawHooks)
	}
	changed, err := removeOwnedCodexHooksAndState(hooks, configPath, hooksDir)
	if err != nil {
		return nil, false, err
	}
	if !changed {
		return raw, false, nil
	}
	if len(hooks) == 0 {
		delete(cfg, "hooks")
	} else {
		cfg["hooks"] = hooks
	}
	if len(cfg) == 0 {
		return nil, true, nil
	}
	out, err := toml.Marshal(cfg)
	if err != nil {
		return nil, false, fmt.Errorf("marshal restored Codex config: %w", err)
	}
	return out, true, nil
}

// codexCommandlessHandler reports a command hook entry without a command,
// which Codex rejects ("missing field command") so that it does not start.
func codexCommandlessHandler(rawHook interface{}) bool {
	handler, ok := rawHook.(map[string]interface{})
	if !ok {
		return false
	}
	if _, hasCommand := handler["command"]; hasCommand {
		return false
	}
	kind, hasType := handler["type"]
	return !hasType || kind == "command"
}

func codexHasCommandlessHandlers(hooks map[string]interface{}) bool {
	for eventType, rawGroups := range hooks {
		groups, ok := rawGroups.([]interface{})
		if eventType == "state" || !ok {
			continue
		}
		for _, rawGroup := range groups {
			group, ok := rawGroup.(map[string]interface{})
			if !ok {
				continue
			}
			handlers, _ := group["hooks"].([]interface{})
			for _, handler := range handlers {
				if codexCommandlessHandler(handler) {
					return true
				}
			}
		}
	}
	return false
}

func mergeOwnedCodexHooks(
	hooks map[string]interface{},
	configPath, hookScript, hooksDir string,
	modeOrOpts interface{},
	args ...interface{},
) error {
	var (
		opts            SetupOpts
		groups          []codexHookGroup
		writeTrustState bool
		versioned       bool
	)
	switch value := modeOrOpts.(type) {
	case SetupOpts:
		opts = value
		versioned = true
		if len(args) < 1 {
			return errors.New("merge Codex hooks: missing trust-state mode")
		}
		var ok bool
		writeTrustState, ok = args[0].(bool)
		if !ok {
			return fmt.Errorf("merge Codex hooks: trust-state mode has type %T", args[0])
		}
	case bool:
		writeTrustState = value
		if len(args) < 1 {
			return errors.New("merge Codex hooks: missing explicit hook groups")
		}
		var ok bool
		groups, ok = args[0].([]codexHookGroup)
		if !ok {
			return fmt.Errorf("merge Codex hooks: explicit hook groups have type %T", args[0])
		}
	default:
		return fmt.Errorf("merge Codex hooks: unsupported mode type %T", modeOrOpts)
	}

	managedCommands, err := inferTrustedCodexManagedHookCommands(hooks, configPath)
	if err != nil {
		return fmt.Errorf("inspect predecessor DefenseClaw Codex hooks: %w", err)
	}
	var copiedHomeCommands map[string]struct{}
	if versioned {
		copiedHomeCommands, err = codexCopiedHomeNativeCommands(opts.DataDir, configPath)
		if err != nil {
			return fmt.Errorf("inspect copied-home Codex hooks: %w", err)
		}
	}
	isInferredManaged := func(rawHook interface{}) bool {
		handler, ok := rawHook.(map[string]interface{})
		if !ok {
			return false
		}
		for _, key := range []string{"command", "command_windows", "commandWindows"} {
			command, _ := handler[key].(string)
			if _, ok := copiedHomeCommands[command]; ok {
				return true
			}
		}
		command, _ := handler["command"].(string)
		_, ok = managedCommands[command]
		return ok
	}
	// A per-user hook entry left without its command (the DefenseClaw lines
	// were deleted by hand) makes Codex refuse to start; take its slot
	// instead of adding a second hook set next to it (GAP-1102).
	replaceCommandless := writeTrustState && versioned && !opts.ManagedEnterprise
	isManaged := func(rawHook interface{}) bool {
		if isOwnedCodexHookHandler(rawHook, hooksDir) || (replaceCommandless && codexCommandlessHandler(rawHook)) {
			return true
		}
		return isInferredManaged(rawHook)
	}
	if opts.CodexNativeReview != nil {
		if !writeTrustState {
			return errors.New("native review requires per-user positional trust in Codex")
		}
		if err := checkCodexNativeReviewHookEnabled(hooks, configPath, isManaged); err != nil {
			return err
		}
	}
	if _, err := removeCodexHookStateMatching(hooks, configPath, isManaged); err != nil {
		return fmt.Errorf("inspect existing DefenseClaw Codex hook trust: %w", err)
	}
	var generatedHooks map[string]interface{}
	if versioned {
		generatedHooks, err = buildCodexHooksTable(opts, configPath, hookScript)
		if err != nil {
			return err
		}
	} else {
		generatedHooks = buildCodexHooksTableForGroups(configPath, hookScript, groups)
	}
	for eventType, value := range hooks {
		if eventType == "state" {
			continue
		}
		if _, ok := value.([]interface{}); !ok {
			return fmt.Errorf("Codex hooks.%s has unsupported type %T; refusing to replace it", eventType, value) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
		if _, generated := generatedHooks[eventType]; generated {
			continue
		}
		remaining := removeMatchingHookHandlers(value, isManaged)
		if len(remaining) == 0 {
			delete(hooks, eventType)
		} else {
			hooks[eventType] = remaining
		}
	}
	for eventType, value := range generatedHooks {
		newEntries, _ := value.([]interface{})
		existing, _ := hooks[eventType].([]interface{})
		var merged []interface{}
		var err error
		if eventType == codexNativeReviewEvent && (len(newEntries) == 2 || hasCodexNativeReviewRegistration(existing)) {
			merged, err = replaceCodexNativeReviewRegistration(existing, newEntries, isManaged)
		} else {
			merged, err = replaceCodexHookInPlace(existing, newEntries, isManaged)
		}
		if refusal := codexSharedGroupHookRefusal(configPath, eventType, err); refusal != nil {
			return refusal
		}
		if err != nil {
			return fmt.Errorf("repair Codex hooks.%s: %w", eventType, err)
		}
		hooks[eventType] = merged
	}
	if writeTrustState {
		var trustErr error
		if versioned {
			trustErr = trustOwnedCodexHooks(hooks, configPath, hooksDir, opts)
		} else {
			trustErr = trustOwnedCodexHooks(hooks, configPath, hooksDir, groups)
		}
		if trustErr != nil {
			return fmt.Errorf("trust DefenseClaw Codex hooks: %w", trustErr)
		}
		return nil
	}
	var verifyErr error
	if versioned {
		verifyErr = verifyManagedCodexHookMatrix(hooks, configPath, hooksDir, opts)
	} else {
		verifyErr = verifyManagedCodexHookMatrixForGroups(hooks, configPath, hooksDir, groups)
	}
	if verifyErr != nil {
		return fmt.Errorf("verify managed DefenseClaw Codex hooks: %w", verifyErr)
	}
	return nil
}

// inferTrustedCodexManagedHookCommands recognizes a predecessor registration
// after its DataDir (and therefore its marker-bearing script) has disappeared.
// A basename match is not ownership: an operator may legitimately install a
// different hooks/codex-hook.sh. A candidate must instead reproduce the exact
// generated shape for one exact shipped Codex event profile and have the
// matching positional trust fingerprint at every location. The command must
// also either point to a live marker-bearing DefenseClaw script or use one of
// DefenseClaw's recognizable legacy data-directory names. Trust proves operator
// approval, not product ownership, so an exact third-party matrix must not be
// claimed by shape alone.
func inferTrustedCodexManagedHookCommands(
	hooks map[string]interface{},
	configPath string,
) (map[string]struct{}, error) {
	managed := map[string]struct{}{}
	if runtime.GOOS == "windows" {
		// No earlier Windows release shipped a trusted user-scoped matrix to
		// infer: they registered in managed_config.toml, where source
		// provenance replaces positional trust state. Owned Windows handlers
		// are still recognized by their marker-bearing hook command.
		return managed, nil
	}
	state, exists := hooks["state"].(map[string]interface{})
	if rawState, present := hooks["state"]; present && !exists {
		return nil, fmt.Errorf("hooks.state has unsupported type %T", rawState)
	}
	if !exists {
		return managed, nil
	}

	keySource := codexHookStateKeySource(configPath)
	for _, profile := range codexShippedManagedHookProfiles() {
		var candidates map[codexManagedCommandIdentity]struct{}
		complete := true
		for eventIndex, expected := range profile {
			rawGroups, present := hooks[expected.eventType]
			if !present {
				complete = false
				break
			}
			forEvent, err := trustedCodexManagedCommandsForEvent(
				rawGroups,
				state,
				keySource,
				expected,
			)
			if err != nil {
				return nil, fmt.Errorf("hooks.%s: %w", expected.eventType, err)
			}
			if eventIndex == 0 {
				candidates = make(map[codexManagedCommandIdentity]struct{}, len(forEvent))
				for identity := range forEvent {
					candidates[identity] = struct{}{}
				}
				continue
			}
			for identity := range candidates {
				if _, present := forEvent[identity]; !present {
					delete(candidates, identity)
				}
			}
			if len(candidates) == 0 {
				break
			}
		}
		if !complete {
			continue
		}
		for identity := range candidates {
			if !codexManagedCommandIdentityMatchesProfile(identity, profile) {
				continue
			}
			commands, exact := codexCommandsMatchExactGeneratedProfile(hooks, identity, profile)
			if !exact {
				continue
			}
			for command := range commands {
				managed[command] = struct{}{}
			}
		}
	}
	return managed, nil
}

// codexShippedManagedHookProfiles lists only matrices that DefenseClaw has
// actually emitted. The five-event profile predates PermissionRequest; the
// six-event profile added it; the eight-event profile added compact lifecycle
// coverage; the ten-event profile added subagent lifecycle coverage. SessionEnd
// is the sole extension to that current matrix. DefenseClaw briefly emitted a
// sixty-second value that Codex clamps to its official three-second maximum;
// retain that predecessor shape only for safe migration and teardown. Keeping
// these profiles explicit prevents a trusted-looking subset or edited superset
// from being absorbed as product-owned state.
func codexShippedManagedHookProfiles() [][]codexHookGroup {
	fiveEvents := []codexHookGroup{
		{"SessionStart", "startup|resume|clear", 30},
		{"UserPromptSubmit", "", 30},
		{"PreToolUse", "*", 30},
		{"PostToolUse", "*", 30},
		{"Stop", "", 90},
	}
	sixEvents := append([]codexHookGroup(nil), fiveEvents[:3]...)
	sixEvents = append(sixEvents, codexHookGroup{"PermissionRequest", "*", 30})
	sixEvents = append(sixEvents, fiveEvents[3:]...)
	eightEvents := append([]codexHookGroup(nil), sixEvents[:len(sixEvents)-1]...)
	eightEvents = append(eightEvents,
		codexHookGroup{"PreCompact", "", 30},
		codexHookGroup{"PostCompact", "", 30},
		sixEvents[len(sixEvents)-1],
	)
	legacyTenEvents := append([]codexHookGroup(nil), codexHookGroups...)
	tenEvents := append([]codexHookGroup(nil), legacyTenEvents...)
	// The v3 and v4 contracts have always emitted compact as a reviewed
	// SessionStart matcher. The shared registry keeps the narrower legacy
	// matcher so v1/v2 rendering is not broadened.
	tenEvents[0].matcher = codexCompactSessionStartMatcher
	elevenEvents := append([]codexHookGroup(nil), tenEvents...)
	elevenEvents = append(elevenEvents, codexSessionEndHookGroup)
	preClampElevenEvents := append([]codexHookGroup(nil), tenEvents...)
	preClampElevenEvents = append(preClampElevenEvents, codexHookGroup{"SessionEnd", "", 60})
	return [][]codexHookGroup{
		elevenEvents,
		preClampElevenEvents,
		tenEvents,
		legacyTenEvents,
		eightEvents,
		sixEvents,
		fiveEvents,
	}
}

type codexManagedCommandIdentity struct {
	script     string
	contractID string
}

// parseCodexManagedCommandIdentity accepts the two command families that
// DefenseClaw has emitted. Older releases registered the script path directly;
// current releases bind each command to one finite event and hook contract.
// The latter necessarily differs across events, so migration must correlate the
// underlying script+contract identity rather than intersecting full commands.
func parseCodexManagedCommandIdentity(command string) (
	codexManagedCommandIdentity,
	string,
	bool,
) {
	return parseCodexManagedCommandIdentityForPlatform(runtime.GOOS, command)
}

func parseCodexManagedCommandIdentityForPlatform(goos, command string) (
	codexManagedCommandIdentity,
	string,
	bool,
) {
	if isCodexManagedScriptCandidate(command) {
		return codexManagedCommandIdentity{script: command}, "", true
	}

	const contractSeparator = " --hook-contract "
	contractIndex := strings.LastIndex(command, contractSeparator)
	if contractIndex <= 0 {
		return codexManagedCommandIdentity{}, "", false
	}
	contractID := command[contractIndex+len(contractSeparator):]
	if contractID == "" || strings.TrimSpace(contractID) != contractID {
		return codexManagedCommandIdentity{}, "", false
	}
	prefix := command[:contractIndex]
	const eventSeparator = " --event "
	eventIndex := strings.LastIndex(prefix, eventSeparator)
	if eventIndex <= 0 {
		return codexManagedCommandIdentity{}, "", false
	}
	script := prefix[:eventIndex]
	event := prefix[eventIndex+len(eventSeparator):]
	if goos != "windows" {
		script = posixHookCommandUnquoted(script)
	}
	if event == "" || !isCodexManagedScriptCandidate(script) {
		return codexManagedCommandIdentity{}, "", false
	}
	contract, registered := hookContractByID("codex", contractID)
	if !registered || !codexContractContainsEvent(contract, event) {
		return codexManagedCommandIdentity{}, "", false
	}
	// Releases before GAP-0382 wrote the script path unquoted; that form
	// never ran for a path with a space, and setup replaces it.
	unquoted := goos != "windows" && command == script+eventSeparator+event+contractSeparator+contractID
	if !unquoted && command != codexHookCommandForPlatform(goos, event, contractID, script) {
		return codexManagedCommandIdentity{}, "", false
	}
	return codexManagedCommandIdentity{script: script, contractID: contractID}, event, true
}

func codexContractContainsEvent(contract HookContract, event string) bool {
	for _, candidate := range contract.Events {
		if candidate == event {
			return true
		}
	}
	return false
}

func codexManagedCommandIdentityMatchesProfile(
	identity codexManagedCommandIdentity,
	profile []codexHookGroup,
) bool {
	// Unbound commands predate contract IDs; their exact shipped event shape and
	// positional trust fingerprints remain the bounded ownership evidence.
	if identity.contractID == "" {
		return true
	}
	contract, registered := hookContractByID("codex", identity.contractID)
	if !registered || len(contract.Events) != len(profile) {
		return false
	}
	for index, expected := range profile {
		if contract.Events[index] != expected.eventType {
			return false
		}
	}
	return true
}

func codexCommandsMatchExactGeneratedProfile(
	hooks map[string]interface{},
	identity codexManagedCommandIdentity,
	profile []codexHookGroup,
) (map[string]struct{}, bool) {
	expectedByEvent := make(map[string]codexHookGroup, len(profile))
	for _, expected := range profile {
		expectedByEvent[expected.eventType] = expected
	}
	seen := make(map[string]int, len(profile))
	commands := make(map[string]struct{}, len(profile))
	for eventType, rawGroups := range hooks {
		if eventType == "state" {
			continue
		}
		groups, ok := rawGroups.([]interface{})
		if !ok {
			continue
		}
		for _, rawGroup := range groups {
			group, ok := rawGroup.(map[string]interface{})
			if !ok {
				continue
			}
			handlers, ok := group["hooks"].([]interface{})
			if !ok {
				continue
			}
			for _, rawHandler := range handlers {
				handler, ok := rawHandler.(map[string]interface{})
				candidateCommand, _ := handler["command"].(string)
				if !ok {
					continue
				}
				candidateIdentity, boundEvent, parsed := parseCodexManagedCommandIdentity(candidateCommand)
				if !parsed || candidateIdentity != identity {
					continue
				}
				if boundEvent != "" && boundEvent != eventType {
					return nil, false
				}
				expected, recognized := expectedByEvent[eventType]
				if !recognized || !codexGeneratedGroupShapeMatches(group, expected) {
					return nil, false
				}
				seen[eventType]++
				if seen[eventType] != 1 {
					return nil, false
				}
				commands[candidateCommand] = struct{}{}
			}
		}
	}
	if len(seen) != len(profile) {
		return nil, false
	}
	for _, expected := range profile {
		if seen[expected.eventType] != 1 {
			return nil, false
		}
	}
	return commands, true
}

func trustedCodexManagedCommandsForEvent(
	rawGroups interface{},
	state map[string]interface{},
	keySource string,
	expected codexHookGroup,
) (map[codexManagedCommandIdentity]string, error) {
	groups, ok := rawGroups.([]interface{})
	if !ok {
		return nil, fmt.Errorf("event groups have unsupported type %T", rawGroups)
	}
	eventKey := codexHookEventKeyLabel(expected.eventType)
	counts := map[codexManagedCommandIdentity]int{}
	commandsByIdentity := map[codexManagedCommandIdentity]string{}
	for groupIndex, rawGroup := range groups {
		group, ok := rawGroup.(map[string]interface{})
		if !ok || !codexGeneratedGroupShapeMatches(group, expected) {
			continue
		}
		handlers := group["hooks"].([]interface{})
		handler := handlers[0].(map[string]interface{})
		command, _ := handler["command"].(string)
		identity, boundEvent, parsed := parseCodexManagedCommandIdentity(command)
		if !parsed || (boundEvent != "" && boundEvent != expected.eventType) {
			continue
		}
		currentHash, err := codexCommandHookHashForPlatform(
			runtime.GOOS,
			eventKey,
			group["matcher"],
			handler,
		)
		if err != nil {
			return nil, fmt.Errorf("hash candidate handler %d:0: %w", groupIndex, err)
		}
		key := codexHookStateKey(keySource, eventKey, groupIndex, 0)
		entry, ok := state[key].(map[string]interface{})
		if !ok {
			continue
		}
		trustedHash, _ := entry["trusted_hash"].(string)
		legacyHash := legacyCodexCommandHookHash(
			eventKey,
			group["matcher"],
			command,
			expected.timeout,
		)
		if trustedHash != currentHash && trustedHash != legacyHash {
			continue
		}
		counts[identity]++
		commandsByIdentity[identity] = command
	}

	commands := map[codexManagedCommandIdentity]string{}
	for identity, count := range counts {
		// Multiple identical handlers in one event are ambiguous and cannot be
		// repaired without changing positional identities. Distinct predecessor
		// paths remain independently recognizable.
		if count == 1 {
			commands[identity] = commandsByIdentity[identity]
		}
	}
	return commands, nil
}

func codexGeneratedGroupShapeMatches(group map[string]interface{}, expected codexHookGroup) bool {
	expectedKeys := 1 // hooks
	matcher, matcherPresent := group["matcher"]
	if expected.matcher == "" {
		if matcherPresent {
			return false
		}
	} else {
		expectedKeys++
		if !matcherPresent || matcher != expected.matcher {
			return false
		}
	}
	if len(group) != expectedKeys {
		return false
	}
	handlers, ok := group["hooks"].([]interface{})
	if !ok || len(handlers) != 1 {
		return false
	}
	handler, ok := handlers[0].(map[string]interface{})
	if !ok || len(handler) != 3 {
		return false
	}
	if kind, _ := handler["type"].(string); kind != "command" {
		return false
	}
	if command, _ := handler["command"].(string); strings.TrimSpace(command) == "" {
		return false
	}
	timeout, ok := codexInteger(handler["timeout"])
	return ok && timeout == expected.timeout
}

func isCodexManagedScriptCandidate(command string) bool {
	if command == "" || !filepath.IsAbs(command) {
		return false
	}
	clean := filepath.Clean(command)
	if filepath.ToSlash(clean) != command {
		return false
	}
	if filepath.Base(clean) != "codex-hook.sh" ||
		filepath.Base(filepath.Dir(clean)) != "hooks" {
		return false
	}
	if _, err := os.Stat(clean); err == nil {
		return scriptHasMarker(clean)
	} else if !os.IsNotExist(err) {
		// Permission and unexpected I/O failures are not ownership evidence.
		return false
	}

	// A deleted custom DataDir is deliberately ambiguous: without the script's
	// marker or a durable owner record, automatically removing it could destroy
	// an operator's third-party hook. Recognize only product-default and legacy
	// upgrade-directory names; other missing paths require explicit repair.
	for _, component := range strings.Split(filepath.ToSlash(clean), "/") {
		component = strings.ToLower(component)
		if component == ".defenseclaw" || component == "defenseclaw" ||
			strings.HasPrefix(component, "dc-connector-upgrade.") {
			return true
		}
	}
	return false
}

// removeOwnedCodexHookState removes only a trust record whose positional key
// points at a currently present DefenseClaw handler and whose hash matches that
// handler. A state entry at the same key with an operator-edited hash is left
// untouched. This must run before the owned handlers are filtered from hooks.
// Discovery and hashing errors are returned even when hooks.state is absent:
// otherwise Setup/Teardown could silently mutate a malformed owned handler
// after failing to compute the exact positional trust identity Codex uses.
func removeOwnedCodexHookState(hooks map[string]interface{}, configPath, hooksDir string) (bool, error) {
	return removeCodexHookStateMatching(hooks, configPath, func(rawHook interface{}) bool {
		return isOwnedCodexHookHandler(rawHook, hooksDir)
	}, true)
}

func removeCodexHookStateMatching(
	hooks map[string]interface{},
	configPath string,
	isManaged func(interface{}) bool,
	removeEditedState ...bool,
) (bool, error) {
	state, stateExists := hooks["state"].(map[string]interface{})
	if rawState, present := hooks["state"]; present && !stateExists {
		return false, fmt.Errorf("hooks.state has unsupported type %T", rawState)
	}
	removed := false
	keySource := codexHookStateKeySource(configPath)
	for eventType, rawGroups := range hooks {
		if eventType == "state" {
			continue
		}
		eventKey := codexHookEventKeyLabel(eventType)
		locations, err := codexHookLocationsMatching(
			runtime.GOOS,
			eventKey,
			rawGroups,
			isManaged,
		)
		if err != nil {
			return false, fmt.Errorf("hooks.%s: %w", eventType, err)
		}
		if !stateExists {
			continue
		}
		for _, location := range locations {
			key := codexHookStateKey(keySource, eventKey, location.groupIndex, location.handlerIndex)
			entry, ok := state[key].(map[string]interface{})
			if !ok {
				continue
			}
			trustedHash, _ := entry["trusted_hash"].(string)
			legacyHash := legacyHashForOwnedCodexLocation(eventKey, location)
			if trustedHash != location.currentHash && (legacyHash == "" || trustedHash != legacyHash) &&
				(len(removeEditedState) == 0 || !removeEditedState[0]) {
				continue
			}
			delete(state, key)
			removed = true
		}
	}
	if stateExists && len(state) == 0 {
		delete(hooks, "state")
	} else if stateExists {
		hooks["state"] = state
	}
	return removed, nil
}

// replaceOwnedCodexHookInPlace refreshes the generated handler without moving
// its positional Codex trust identity. This matters when an operator adds a
// trusted hook after DefenseClaw: remove+append would compact the user hook into
// DefenseClaw's old slot and then collide with the user's still-valid state key.
//
// If an operator deliberately placed another handler in the same matcher group,
// preserve that handler and all group metadata. The generated matcher and owned
// handler shape are refreshed in their original slots; no unrelated group or
// handler is re-indexed.
func replaceOwnedCodexHookInPlace(existing, generated []interface{}, hooksDir string) ([]interface{}, error) {
	return replaceCodexHookInPlace(existing, generated, func(rawHook interface{}) bool {
		return isOwnedCodexHookHandler(rawHook, hooksDir)
	})
}

func replaceCodexHookInPlace(
	existing, generated []interface{},
	isManaged func(interface{}) bool,
) ([]interface{}, error) {
	if len(generated) != 1 {
		return nil, fmt.Errorf("generated group count = %d, want 1", len(generated))
	}
	generatedGroup, ok := generated[0].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("generated group has unsupported type %T", generated[0])
	}
	generatedHandlers, ok := generatedGroup["hooks"].([]interface{})
	if !ok || len(generatedHandlers) != 1 {
		return nil, fmt.Errorf("generated handler count = %d, want 1", len(generatedHandlers))
	}

	primaryGroup, primaryHandler := codexHookPrimarySlot(existing, generatedGroup, isManaged)
	result := make([]interface{}, 0, len(existing)+1)
	replaced := false
	for groupIndex, rawGroup := range existing {
		group, ok := rawGroup.(map[string]interface{})
		if !ok {
			result = append(result, rawGroup)
			continue
		}
		handlers, ok := group["hooks"].([]interface{})
		if !ok {
			result = append(result, rawGroup)
			continue
		}
		updatedHandlers := make([]interface{}, 0, len(handlers))
		groupReplaced := false
		duplicateRemoved := false
		for handlerIndex, handler := range handlers {
			if !isManaged(handler) {
				updatedHandlers = append(updatedHandlers, handler)
				continue
			}
			if groupIndex != primaryGroup || handlerIndex != primaryHandler {
				// A second DefenseClaw handler of this event: a historical
				// DataDir path of a trusted predecessor matrix, or a copy of
				// DefenseClaw's script from another account or a dotfiles
				// repo (GAP-1923). isManaged proved it is DefenseClaw's, so a
				// group that holds only it goes, whatever its matcher or
				// timeout: dropping or emptying that one group re-indexes no
				// other handler (GAP-1983). Removing it from a group of other
				// handlers would move theirs and break Codex's positional
				// trust, so that one is the user's to delete.
				if len(handlers) != 1 {
					command, _ := handler.(map[string]interface{})["command"].(string)
					return nil, codexSharedGroupHookCopyError{group: groupIndex, command: command}
				}
				duplicateRemoved = true
				continue
			}
			updatedHandlers = append(updatedHandlers, generatedHandlers[0])
			replaced = true
			groupReplaced = true
		}
		if groupReplaced {
			// codexHookPrimarySlot found no group the generated handler can
			// keep: DefenseClaw's handler shares a group of other handlers
			// under a matcher that is not DefenseClaw's. Setting DefenseClaw's
			// matcher would change what those handlers run on.
			if len(updatedHandlers) > 1 && !codexGroupHasGeneratedMatcher(group, generatedGroup) {
				primary, _ := handlers[primaryHandler].(map[string]interface{})
				command, _ := primary["command"].(string)
				return nil, codexEditedSharedGroupError{group: groupIndex, command: command, matcher: group["matcher"]}
			}
			matcher, generatedMatcherPresent := generatedGroup["matcher"]
			if generatedMatcherPresent {
				group["matcher"] = matcher
			} else {
				delete(group, "matcher")
			}
		}
		if duplicateRemoved {
			if !codexHasPreservedGroupAfter(existing[groupIndex+1:], isManaged) {
				// Trailing generated duplicates can be dropped without moving any
				// unrelated group or positional state entry.
				continue
			}
			// Keep an empty positional slot when a later operator group exists.
			// The duplicate's matching trust entry was removed before this merge;
			// retaining the group index leaves every later operator key untouched.
			group["hooks"] = updatedHandlers
			result = append(result, group)
			continue
		}
		group["hooks"] = updatedHandlers
		result = append(result, group)
	}
	if !replaced {
		result = append(result, generated[0])
	}
	return result, nil
}

// codexHookPrimarySlot picks the DefenseClaw handler whose slot the
// generated handler takes: the first one in a group it can keep, that is a
// group with no other handler or one under DefenseClaw's matcher. A copy in
// the user's own group under the user's matcher, ahead of DefenseClaw's group
// (the order when the user's group existed before the first Setup), is then
// a second handler and is refused with the exact delete step (GAP-2007). With
// no such group it is the first DefenseClaw handler; -1, -1 when there is none.
func codexHookPrimarySlot(
	existing []interface{},
	generatedGroup map[string]interface{},
	isManaged func(interface{}) bool,
) (int, int) {
	firstGroup, firstHandler := -1, -1
	for groupIndex, rawGroup := range existing {
		group, ok := rawGroup.(map[string]interface{})
		if !ok {
			continue
		}
		handlers, ok := group["hooks"].([]interface{})
		if !ok {
			continue
		}
		managed, others := -1, false
		for handlerIndex, handler := range handlers {
			if !isManaged(handler) {
				others = true
			} else if managed < 0 {
				managed = handlerIndex
			}
		}
		if managed < 0 {
			continue
		}
		if !others || codexGroupHasGeneratedMatcher(group, generatedGroup) {
			return groupIndex, managed
		}
		if firstGroup < 0 {
			firstGroup, firstHandler = groupIndex, managed
		}
	}
	return firstGroup, firstHandler
}

// codexGroupHasGeneratedMatcher reports whether group has DefenseClaw's
// matcher (both absent, or equal).
func codexGroupHasGeneratedMatcher(group, generatedGroup map[string]interface{}) bool {
	matcher, generatedPresent := generatedGroup["matcher"]
	current, currentPresent := group["matcher"]
	return currentPresent == generatedPresent && codexValueMatches(current, matcher)
}

// codexSharedGroupHookCopyError is a second DefenseClaw handler of one event
// inside a matcher group that also holds other handlers (GAP-1983).
type codexSharedGroupHookCopyError struct {
	group   int
	command string
}

func (e codexSharedGroupHookCopyError) Error() string {
	return fmt.Sprintf("matcher group %d holds a second DefenseClaw handler next to other handlers: %s", e.group+1, e.command)
}

// codexEditedSharedGroupError is DefenseClaw's handler in a matcher group of
// other handlers whose matcher is not DefenseClaw's (GAP-2007).
type codexEditedSharedGroupError struct {
	group   int
	command string
	matcher interface{}
}

func (e codexEditedSharedGroupError) Error() string {
	return fmt.Sprintf("matcher group %d holds the DefenseClaw handler next to other handlers under matcher %v: %s", e.group+1, e.matcher, e.command)
}

// codexHookRepairError names the one handler the user must delete.
type codexHookRepairError struct{ message string }

func (e *codexHookRepairError) Error() string { return e.message }

// codexSharedGroupHookRefusal is the exact repair step for a DefenseClaw
// handler Setup cannot take out of, or rewrite in, a group of other handlers,
// and nil for any other error. checkAgentSettings raises it before Setup
// changes anything (GAP-1983, GAP-2007).
func codexSharedGroupHookRefusal(configPath, eventType string, err error) error {
	var shared codexSharedGroupHookCopyError
	var edited codexEditedSharedGroupError
	switch {
	case errors.As(err, &shared):
		return &codexHookRepairError{message: fmt.Sprintf(
			"Codex config %s has a second DefenseClaw hook handler in the %s matcher group %d, next to other handlers: command = %s. "+
				"Codex trusts each hook by its position, so DefenseClaw does not take one handler out of a shared group; "+
				"delete that [[hooks.%s.hooks]] entry from the file, then run: defenseclaw setup codex",
			configPath, eventType, shared.group+1, codexTOMLStringForMessage(shared.command), eventType,
		)}
	case errors.As(err, &edited):
		matcher := "no matcher"
		if value, ok := edited.matcher.(string); ok {
			matcher = "matcher = " + codexTOMLStringForMessage(value)
		} else if edited.matcher != nil {
			matcher = fmt.Sprintf("matcher = %v", edited.matcher)
		}
		return &codexHookRepairError{message: fmt.Sprintf(
			"Codex config %s has the DefenseClaw hook handler in the %s matcher group %d, next to other handlers, under %s: command = %s. "+
				"DefenseClaw does not change the matcher your handlers run under; "+
				"delete that [[hooks.%s.hooks]] entry from the file, then run: defenseclaw setup codex",
			configPath, eventType, edited.group+1, matcher, codexTOMLStringForMessage(edited.command), eventType,
		)}
	}
	return nil
}

// codexTOMLStringForMessage names a value as the file can hold it: a TOML
// literal string keeps a Windows path's backslashes as written.
func codexTOMLStringForMessage(value string) string {
	if strings.ContainsAny(value, "'\n") {
		return fmt.Sprintf("%q", value)
	}
	return "'" + value + "'"
}

func codexHasPreservedGroupAfter(
	groups []interface{},
	isManaged func(interface{}) bool,
) bool {
	for _, rawGroup := range groups {
		group, ok := rawGroup.(map[string]interface{})
		if !ok {
			return true
		}
		handlers, ok := group["hooks"].([]interface{})
		if !ok || len(handlers) != 1 || !isManaged(handlers[0]) {
			return true
		}
	}
	return false
}

func legacyHashForOwnedCodexLocation(eventKey string, location codexOwnedHookLocation) string {
	async, _ := location.handler["async"].(bool)
	if async {
		return ""
	}
	command, _ := location.handler["command"].(string)
	if command == "" {
		return ""
	}
	timeout := 600
	if rawTimeout, exists := location.handler["timeout"]; exists {
		var ok bool
		timeout, ok = codexInteger(rawTimeout)
		if !ok || timeout < 0 {
			return ""
		}
	}
	return legacyCodexCommandHookHash(eventKey, location.matcher, command, timeout)
}

// isOwnedCodexHookHandler also recognizes a valid DefenseClaw command_windows
// when the generic command field is malformed. Codex requires both fields to be
// valid, but the native override still proves which product wrote the handler;
// treating it as foreign would let repair append a second handler and publish a
// configuration Codex cannot parse instead of returning the discovery error.
func isOwnedCodexHookHandler(rawHook interface{}, hooksDir string) bool {
	if isCodexNativeReviewHook(rawHook) || isOwnedHookHandler(rawHook, hooksDir) {
		return true
	}
	handler, ok := rawHook.(map[string]interface{})
	if !ok {
		return false
	}
	// A user edit of our generated script's path or name is still a
	// DefenseClaw registration: repair replaces it in place and teardown
	// must not strand its positional trust state (GAP-1032, GAP-0907), and
	// so is a copy named by a Windows path (GAP-1923).
	if command, _ := handler["command"].(string); editedDefenseClawHookCommandByAnyPath(command, "codex-hook.sh") {
		return true
	}
	for _, key := range []string{"commandWindows", "command_windows"} {
		candidate, ok := handler[key].(string)
		if !ok || strings.TrimSpace(candidate) == "" {
			continue
		}
		if isOwnedHookHandler(map[string]interface{}{"command": candidate}, hooksDir) {
			return true
		}
	}
	// A launcher or guard name edited in place inside the Windows direct
	// cmd.exe start is still DefenseClaw's registration (GAP-2281), as it is
	// in the Claude Code exec form (GAP-1364).
	for _, key := range []string{"command", "commandWindows", "command_windows"} {
		if candidate, _ := handler[key].(string); isRenamedCodexCmdDirectHookCommand(candidate) {
			return true
		}
	}
	return false
}

// isRenamedCodexCmdDirectHookCommand reports a Windows Codex direct cmd.exe
// start (windowsCmdDirectHookCommand, or the guarded start of
// windowsCodexGuardedHookCommand) whose quoted program is a DefenseClaw
// executable renamed in place next to ours (isRenamedDefenseClawHookExecutable)
// and whose whole command is, byte for byte, the one Setup renders for that
// program with one of DefenseClaw's Codex event and contract bindings. A
// foreign cmd.exe hook, another program, another folder, or any argv that is
// not exactly ours stays the operator's. Windows only: no other OS writes
// this form.
func isRenamedCodexCmdDirectHookCommand(command string) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	prefix := windowsSystemCmdExe() + ` /d /v:off /c "`
	if !strings.HasPrefix(command, prefix) {
		return false
	}
	program, _, ok := strings.Cut(command[len(prefix):], `"`)
	if !ok || !isRenamedDefenseClawHookExecutable(program) {
		return false
	}
	for _, contract := range builtinHookContracts["codex"] {
		for _, event := range contract.Events {
			arguments := nativeHookBridgeArguments("codex", event, contract.ContractID, nil)
			if direct, ok := windowsCmdDirectHookCommand(program, arguments); ok && command == direct {
				return true
			}
			if guarded, ok := windowsCodexGuardedHookCommand(program, event, contract.ContractID); ok && command == guarded {
				return true
			}
		}
	}
	return false
}

// isOwnedCodexHookGroup reports a Codex hook group that holds a handler
// isOwnedCodexHookHandler claims, so VerifyClean reports every registration
// Teardown removes (GAP-2281).
func isOwnedCodexHookGroup(rawGroup interface{}, hooksDir string) bool {
	group, ok := rawGroup.(map[string]interface{})
	if !ok {
		return false
	}
	handlers, _ := group["hooks"].([]interface{})
	for _, handler := range handlers {
		if isOwnedCodexHookHandler(handler, hooksDir) {
			return true
		}
	}
	return false
}

func ownedCodexHookLocations(
	goos string,
	eventKey string,
	rawGroups interface{},
	hooksDir string,
) ([]codexOwnedHookLocation, error) {
	return codexHookLocationsMatching(goos, eventKey, rawGroups, func(rawHandler interface{}) bool {
		return isOwnedCodexHookHandler(rawHandler, hooksDir)
	})
}

func codexHookLocationsMatching(
	goos string,
	eventKey string,
	rawGroups interface{},
	isManaged func(interface{}) bool,
) ([]codexOwnedHookLocation, error) {
	groups, ok := rawGroups.([]interface{})
	if !ok {
		return nil, fmt.Errorf("event groups have unsupported type %T", rawGroups)
	}
	locations := make([]codexOwnedHookLocation, 0, 1)
	for groupIndex, rawGroup := range groups {
		group, ok := rawGroup.(map[string]interface{})
		if !ok {
			continue
		}
		matcher := group["matcher"]
		handlers, ok := group["hooks"].([]interface{})
		if !ok {
			continue
		}
		for handlerIndex, rawHandler := range handlers {
			if !isManaged(rawHandler) {
				continue
			}
			handler, ok := rawHandler.(map[string]interface{})
			if !ok || codexCommandlessHandler(handler) {
				// An entry without a command has no trust identity to remove.
				continue
			}
			currentHash, err := codexCommandHookHashForPlatform(goos, eventKey, matcher, handler)
			if err != nil {
				return nil, fmt.Errorf("hash owned handler %d:%d: %w", groupIndex, handlerIndex, err)
			}
			locations = append(locations, codexOwnedHookLocation{
				groupIndex:   groupIndex,
				handlerIndex: handlerIndex,
				matcher:      matcher,
				handler:      handler,
				currentHash:  currentHash,
			})
		}
	}
	return locations, nil
}

// trustOwnedCodexHooks records setup's explicit consent for every required
// DefenseClaw handler after it has been merged with unrelated hooks. Positional
// keys are derived from the final table. A colliding state record is overwritten
// only when its hash already proves that it belongs to the exact handler at that
// position; otherwise setup fails without touching the file.
func trustOwnedCodexHooks(hooks map[string]interface{}, configPath, hooksDir string, selector interface{}) error {
	state, exists := hooks["state"].(map[string]interface{})
	if rawState, present := hooks["state"]; present && !exists {
		return fmt.Errorf("hooks.state has unsupported type %T", rawState)
	}
	if !exists {
		state = map[string]interface{}{}
	}
	keySource := codexHookStateKeySource(configPath)
	var (
		groups    []codexHookGroup
		versioned bool
		opts      SetupOpts
	)
	switch value := selector.(type) {
	case SetupOpts:
		opts = value
		versioned = true
		var err error
		groups, err = codexHookGroupsForSetup(opts)
		if err != nil {
			return err
		}
	case []codexHookGroup:
		groups = value
	default:
		return fmt.Errorf("trust Codex hooks: unsupported selector type %T", selector)
	}
	for _, expected := range groups {
		eventKey := codexHookEventKeyLabel(expected.eventType)
		locations, err := ownedCodexHookLocations(runtime.GOOS, eventKey, hooks[expected.eventType], hooksDir)
		if err != nil {
			return fmt.Errorf("%s: %w", expected.eventType, err)
		}
		want := 1
		if opts.CodexNativeReview != nil && expected.eventType == codexNativeReviewEvent {
			want = 2
		}
		if len(locations) != want {
			return fmt.Errorf("%s has %d DefenseClaw handlers, want %d", expected.eventType, len(locations), want)
		}
		for _, location := range locations {
			key := codexHookStateKey(keySource, eventKey, location.groupIndex, location.handlerIndex)
			if rawEntry, collision := state[key]; collision {
				entry, ok := rawEntry.(map[string]interface{})
				trustedHash, _ := entry["trusted_hash"].(string)
				if !ok || trustedHash != location.currentHash {
					return fmt.Errorf("state key %q belongs to another hook; refusing to overwrite it", key)
				}
			}
			state[key] = map[string]interface{}{"trusted_hash": location.currentHash}
		}
	}
	hooks["state"] = state
	if versioned {
		return verifyTrustedCodexHookMatrix(hooks, configPath, hooksDir, opts)
	}
	return verifyTrustedCodexHookMatrixForGroups(hooks, configPath, hooksDir, groups)
}

// verifyTrustedCodexHookMatrix applies Codex's discovery/hash contract to the
// complete required event matrix. It verifies exact commands (including the
// native Windows override and generic fallback), synchronous execution,
// matcher, timeout, positional key, enabled state, and trusted hash.
func verifyTrustedCodexHookMatrix(hooks map[string]interface{}, configPath, hooksDir string, opts SetupOpts) error {
	return verifyCodexHookMatrix(hooks, configPath, hooksDir, opts, true)
}

func verifyTrustedCodexHookMatrixForGroups(
	hooks map[string]interface{},
	configPath, hooksDir string,
	groups []codexHookGroup,
) error {
	return verifyCodexHookMatrixForGroups(hooks, configPath, hooksDir, true, groups)
}

// verifyManagedCodexHookMatrix verifies the same complete synchronous matrix
// without private hooks.state data. It is used for administrator-owned
// requirements and legacy managed-file fixtures, which need no per-user
// approval record.
func verifyManagedCodexHookMatrix(hooks map[string]interface{}, configPath, hooksDir string, opts SetupOpts) error {
	return verifyCodexHookMatrix(hooks, configPath, hooksDir, opts, false)
}

func verifyManagedCodexHookMatrixForGroups(
	hooks map[string]interface{},
	configPath, hooksDir string,
	groups []codexHookGroup,
) error {
	return verifyCodexHookMatrixForGroups(hooks, configPath, hooksDir, false, groups)
}

func verifyCodexHookMatrixForGroups(
	hooks map[string]interface{},
	configPath, hooksDir string,
	requireTrustState bool,
	groups []codexHookGroup,
) error {
	var state map[string]interface{}
	if requireTrustState {
		var ok bool
		state, ok = hooks["state"].(map[string]interface{})
		if !ok {
			return fmt.Errorf("hooks.state has unsupported type %T", hooks["state"])
		}
	}
	keySource := codexHookStateKeySource(configPath)
	expectedTable := buildCodexHooksTableForGroups(
		configPath,
		filepath.ToSlash(filepath.Join(hooksDir, "codex-hook.sh")),
		groups,
	)
	expectedEvents := make(map[string]struct{}, len(groups))
	for _, expected := range groups {
		expectedEvents[expected.eventType] = struct{}{}
		eventKey := codexHookEventKeyLabel(expected.eventType)
		locations, err := ownedCodexHookLocations(runtime.GOOS, eventKey, hooks[expected.eventType], hooksDir)
		if err != nil {
			return fmt.Errorf("%s: %w", expected.eventType, err)
		}
		if len(locations) != 1 {
			return fmt.Errorf("%s has %d DefenseClaw handlers, want 1", expected.eventType, len(locations))
		}
		location := locations[0]
		expectedGroups := expectedTable[expected.eventType].([]interface{})
		expectedGroup := expectedGroups[0].(map[string]interface{})
		expectedHandlers := expectedGroup["hooks"].([]interface{})
		expectedHandler := expectedHandlers[0].(map[string]interface{})
		if err := verifyCodexOwnedHandlerShape(location, expectedGroup, expectedHandler); err != nil {
			return fmt.Errorf("%s: %w", expected.eventType, err)
		}
		if requireTrustState {
			key := codexHookStateKey(keySource, eventKey, location.groupIndex, location.handlerIndex)
			entry, ok := state[key].(map[string]interface{})
			if !ok {
				return fmt.Errorf("%s trust state %q is missing or malformed", expected.eventType, key)
			}
			if enabled, _ := entry["enabled"].(bool); entry["enabled"] != nil && !enabled {
				return fmt.Errorf("%s trust state %q is disabled", expected.eventType, key)
			}
			if trustedHash, _ := entry["trusted_hash"].(string); trustedHash != location.currentHash {
				return fmt.Errorf("%s trust state %q is not trusted", expected.eventType, key)
			}
		}
	}
	for eventType, rawGroups := range hooks {
		if eventType == "state" {
			continue
		}
		if _, expected := expectedEvents[eventType]; expected {
			continue
		}
		locations, err := ownedCodexHookLocations(runtime.GOOS, codexHookEventKeyLabel(eventType), rawGroups, hooksDir)
		if err != nil {
			return fmt.Errorf("%s: %w", eventType, err)
		}
		if len(locations) > 0 {
			return fmt.Errorf("unexpected event %s has %d DefenseClaw handlers", eventType, len(locations))
		}
	}
	return nil
}

func verifyCodexHookMatrix(hooks map[string]interface{}, configPath, hooksDir string, opts SetupOpts, requireTrustState bool) error {
	var state map[string]interface{}
	if requireTrustState {
		var ok bool
		state, ok = hooks["state"].(map[string]interface{})
		if !ok {
			return fmt.Errorf("hooks.state has unsupported type %T", hooks["state"])
		}
	}
	keySource := codexHookStateKeySource(configPath)
	expectedTable, err := buildCodexHooksTable(opts, configPath, filepath.ToSlash(filepath.Join(hooksDir, "codex-hook.sh")))
	if err != nil {
		return err
	}
	groups, err := codexHookGroupsForSetup(opts)
	if err != nil {
		return err
	}
	expectedEvents := make(map[string]struct{}, len(groups))
	for _, expected := range groups {
		expectedEvents[expected.eventType] = struct{}{}
		eventKey := codexHookEventKeyLabel(expected.eventType)
		locations, err := ownedCodexHookLocations(runtime.GOOS, eventKey, hooks[expected.eventType], hooksDir)
		if err != nil {
			return fmt.Errorf("%s: %w", expected.eventType, err)
		}
		expectedGroups := expectedTable[expected.eventType].([]interface{})
		if len(locations) != len(expectedGroups) {
			return fmt.Errorf("%s has %d DefenseClaw handlers, want %d", expected.eventType, len(locations), len(expectedGroups))
		}
		// A split's generated groups are disjoint and can retain either order
		// in the user's config. Match each independently by its product command.
		if len(locations) == 2 && isCodexNativeReviewHook(locations[0].handler) {
			locations[0], locations[1] = locations[1], locations[0]
		}
		for i, location := range locations {
			expectedGroup := expectedGroups[i].(map[string]interface{})
			expectedHandlers := expectedGroup["hooks"].([]interface{})
			expectedHandler := expectedHandlers[0].(map[string]interface{})
			if len(expectedGroups) == 2 {
				group := hooks[expected.eventType].([]interface{})[location.groupIndex].(map[string]interface{})
				if len(group["hooks"].([]interface{})) != 1 || len(location.handler) != len(expectedHandler) {
					return fmt.Errorf("%s native review requires separate generated matcher groups and unmodified handlers", expected.eventType)
				}
			}
			if err := verifyCodexOwnedHandlerShape(location, expectedGroup, expectedHandler); err != nil {
				return fmt.Errorf("%s: %w", expected.eventType, err)
			}
			if requireTrustState {
				key := codexHookStateKey(keySource, eventKey, location.groupIndex, location.handlerIndex)
				entry, ok := state[key].(map[string]interface{})
				if !ok {
					return fmt.Errorf("%s trust state %q is missing or malformed", expected.eventType, key)
				}
				if enabled, _ := entry["enabled"].(bool); entry["enabled"] != nil && !enabled {
					return fmt.Errorf("%s trust state %q is disabled", expected.eventType, key)
				}
				if trustedHash, _ := entry["trusted_hash"].(string); trustedHash != location.currentHash {
					return fmt.Errorf("%s trust state %q is not trusted", expected.eventType, key)
				}
			}
		}
	}
	for eventType, rawGroups := range hooks {
		if eventType == "state" {
			continue
		}
		if _, expected := expectedEvents[eventType]; expected {
			continue
		}
		locations, err := ownedCodexHookLocations(runtime.GOOS, codexHookEventKeyLabel(eventType), rawGroups, hooksDir)
		if err != nil {
			return fmt.Errorf("%s: %w", eventType, err)
		}
		if len(locations) > 0 {
			return fmt.Errorf("unexpected event %s has %d DefenseClaw handlers", eventType, len(locations))
		}
	}
	return nil
}

func verifyCodexOwnedHandlerShape(
	location codexOwnedHookLocation,
	expectedGroup map[string]interface{},
	expectedHandler map[string]interface{},
) error {
	if !codexValueMatches(location.matcher, expectedGroup["matcher"]) {
		return fmt.Errorf("matcher = %#v, want %#v", location.matcher, expectedGroup["matcher"])
	}
	for _, key := range []string{"type", "command", "command_windows", "onFailure"} {
		if !codexValueMatches(location.handler[key], expectedHandler[key]) {
			return fmt.Errorf("%s = %#v, want %#v", key, location.handler[key], expectedHandler[key])
		}
	}
	timeout, ok := codexInteger(location.handler["timeout"])
	if !ok {
		return fmt.Errorf("timeout has unsupported type %T", location.handler["timeout"])
	}
	expectedTimeout, _ := codexInteger(expectedHandler["timeout"])
	if timeout != expectedTimeout {
		return fmt.Errorf("timeout = %d, want %d", timeout, expectedTimeout)
	}
	if async, _ := location.handler["async"].(bool); async {
		return fmt.Errorf("async handler cannot enforce DefenseClaw policy")
	}
	if status, exists := location.handler["statusMessage"]; exists && status != nil {
		return fmt.Errorf("unexpected statusMessage %#v", status)
	}
	return nil
}

func codexValueMatches(a, b interface{}) bool {
	aj, err := json.Marshal(a)
	if err != nil {
		return false
	}
	bj, err := json.Marshal(b)
	if err != nil {
		return false
	}
	return string(aj) == string(bj)
}

var codexOtelExporterKeys = [...]string{"exporter", "trace_exporter", "metrics_exporter"}

func restoreCodexOtelEntries(cfg map[string]interface{}, backup codexConfigBackup, opts SetupOpts) {
	current, ok := cfg["otel"].(map[string]interface{})
	if !ok {
		// A missing or non-table value is a current operator edit. It cannot
		// contain one of our exporter endpoints, so preserve it.
		return
	}

	currentLooksManaged := codexOtelBlockLooksManaged(current, opts)
	var originalValue interface{}
	originalDecoded := false
	original := map[string]interface{}(nil)
	originalLooksManaged := false
	if backup.HadOtelBlock && len(backup.OriginalOtel) > 0 {
		if err := json.Unmarshal(backup.OriginalOtel, &originalValue); err == nil {
			originalDecoded = true
			original, _ = originalValue.(map[string]interface{})
			originalLooksManaged = codexOtelBlockLooksManaged(original, opts)
		}
	}

	// TOML normally decodes [otel] as a map. Preserve a legacy scalar original
	// when the current table is still entirely Setup-owned; if the operator added
	// anything, their current table wins and only managed entries are removed.
	if originalDecoded && original == nil && codexOtelTableIsEntirelyManaged(current, opts) {
		cfg["otel"] = originalValue
		return
	}

	for _, key := range codexOtelExporterKeys {
		value, exists := current[key]
		if !exists {
			continue
		}
		var saved interface{}
		hadSaved := false
		if original != nil {
			saved, hadSaved = original[key]
		}
		if !codexExporterLooksManaged(value, opts) {
			// No DefenseClaw credential: the operator's exporter keeps its
			// bytes on any host or port, stale marker headers included.
			continue
		}
		if original != nil {
			if hadSaved {
				// Field-level backups from older releases may themselves be
				// contaminated by a prior managed setup; a saved exporter that
				// carries a DefenseClaw credential never comes back.
				if !codexExporterLooksManaged(saved, opts) {
					current[key] = saved
					continue
				}
			}
		}
		delete(current, key)
	}

	// Any other [otel] value that carries a DefenseClaw credential
	// (otel.environment, a resource or other table, a string exporter) is the
	// product's too. It is removed; a saved operator value comes back below
	// only when it carries none.
	known := otlpKnownProductTokens(opts, OTLPScopeCodex)
	dropCodexOtelCredentials(current, known)

	// Setup owns otel.environment only while it retains the exact value Setup
	// wrote and either the current table still carries a managed exporter or a
	// pristine [otel] pre-image proves which value preceded Setup. This avoids
	// claiming an unrelated operator's coincidentally identical environment.
	managedEnvironment := codexOtelEnvironment(opts)
	if value, exists := current["environment"]; exists && value == managedEnvironment &&
		(currentLooksManaged || originalDecoded) {
		if original != nil {
			if saved, hadSaved := original["environment"]; hadSaved {
				if originalLooksManaged && saved == managedEnvironment {
					delete(current, "environment")
				} else {
					current["environment"] = saved
				}
			} else {
				delete(current, "environment")
			}
		} else {
			delete(current, "environment")
		}
	}
	if _, exists := current["environment"]; !exists && original != nil {
		if saved, hadSaved := original["environment"]; hadSaved &&
			(!(originalLooksManaged) || saved != managedEnvironment) {
			current["environment"] = saved
		}
	}

	// A bare prompt-capture preference has no product ownership marker.
	// Only a marked exporter proves Setup wrote the adjacent true value.
	if value, exists := current["log_user_prompt"]; exists && value == true && currentLooksManaged {
		if original != nil {
			if saved, hadSaved := original["log_user_prompt"]; hadSaved {
				// A stale managed snapshot cannot prove that Setup's true value
				// belonged to the operator; a distinct saved value still can.
				if originalLooksManaged && saved == true {
					delete(current, "log_user_prompt")
				} else {
					current["log_user_prompt"] = saved
				}
			} else {
				delete(current, "log_user_prompt")
			}
		} else {
			delete(current, "log_user_prompt")
		}
	}

	// Setup replaced the original [otel] table wholesale. Re-add displaced
	// unrelated original keys, but never overwrite a current operator edit.
	for key, saved := range original {
		if key == "environment" || key == "log_user_prompt" || codexOtelExporterKey(key) {
			continue
		}
		if _, exists := current[key]; !exists {
			current[key] = saved
		}
	}
	dropCodexOtelCredentials(current, known)

	if len(current) == 0 {
		delete(cfg, "otel")
	} else {
		cfg["otel"] = current
	}
}

// putBackCodexOperatorOtel puts the recorded operator [otel] entries back
// after restoreCodexOtelEntries took the render of an older release out of the
// table. A recorded entry the table no longer has comes back; an entry it
// still has (an operator value, also one set while the older release ran)
// stays as it is, and a recorded entry that carries a product credential
// never comes back.
func putBackCodexOperatorOtel(cfg map[string]interface{}, record json.RawMessage, opts SetupOpts) {
	if len(record) == 0 {
		return
	}
	var saved map[string]interface{}
	if err := json.Unmarshal(record, &saved); err != nil || len(saved) == 0 {
		return
	}
	dropCodexOtelCredentials(saved, otlpKnownProductTokens(opts, OTLPScopeCodex))
	current, ok := cfg["otel"].(map[string]interface{})
	if _, exists := cfg["otel"]; exists && !ok {
		return
	}
	if current == nil {
		current = map[string]interface{}{}
	}
	for key, value := range saved {
		if _, exists := current[key]; !exists {
			current[key] = value
		}
	}
	if len(current) > 0 {
		cfg["otel"] = current
	}
}

// codexOperatorOtelRecord returns the record of the [otel] entries cfg holds
// after Setup removed its own, and whether it differs from stored. No [otel]
// table records nothing, so an operator who removes the table later does not
// get it back.
func codexOperatorOtelRecord(cfg map[string]interface{}, stored json.RawMessage, opts SetupOpts) (json.RawMessage, bool) {
	var kept map[string]interface{}
	if current, ok := cfg["otel"].(map[string]interface{}); ok && len(current) > 0 {
		kept = maps.Clone(current)
		dropCodexOtelCredentials(kept, otlpKnownProductTokens(opts, OTLPScopeCodex))
	}
	var previous map[string]interface{}
	if len(stored) > 0 && json.Unmarshal(stored, &previous) != nil {
		previous = nil
	}
	if len(kept) == 0 && len(previous) == 0 {
		return nil, len(stored) > 0
	}
	if len(kept) > 0 && len(previous) > 0 && codexValueMatches(kept, previous) {
		return stored, false
	}
	if len(kept) == 0 {
		return nil, true
	}
	raw, err := json.Marshal(kept)
	if err != nil {
		return stored, false
	}
	return raw, true
}

// dropCodexOtelCredentials deletes every [otel] entry whose value carries a
// DefenseClaw credential (otlpCarriesProductCredential).
func dropCodexOtelCredentials(otel map[string]interface{}, known []string) {
	for key, value := range otel {
		if otlpCarriesProductCredential(value, known) {
			delete(otel, key)
		}
	}
}

func codexOtelExporterKey(key string) bool {
	switch key {
	case "exporter", "trace_exporter", "metrics_exporter":
		return true
	default:
		return false
	}
}

func codexOtelTableIsEntirelyManaged(current map[string]interface{}, opts SetupOpts) bool {
	if len(current) == 0 {
		return false
	}
	sawManagedExporter := false
	for key, value := range current {
		switch key {
		case "environment":
			if value != codexOtelEnvironment(opts) {
				return false
			}
		case "log_user_prompt":
			if value != true {
				return false
			}
		case "exporter", "trace_exporter", "metrics_exporter":
			if !codexExporterLooksManaged(value, opts) {
				return false
			}
			sawManagedExporter = true
		default:
			return false
		}
	}
	return sawManagedExporter
}

func codexOtelBlockLooksManaged(v interface{}, opts SetupOpts) bool {
	m, ok := v.(map[string]interface{})
	if !ok {
		return false
	}
	for _, key := range codexOtelExporterKeys {
		if codexExporterLooksManaged(m[key], opts) {
			return true
		}
	}
	return false
}

func codexOtelResidueFields(v interface{}, opts SetupOpts) []string {
	otel, ok := v.(map[string]interface{})
	if !ok {
		return nil
	}
	var residual []string
	for _, key := range codexOtelExporterKeys {
		if codexExporterLooksManaged(otel[key], opts) {
			residual = append(residual, fmt.Sprintf("config.toml otel.%s retains a DefenseClaw exporter credential", key))
		}
	}
	known := otlpKnownProductTokens(opts, OTLPScopeCodex)
	for _, key := range slices.Sorted(maps.Keys(otel)) {
		if codexOtelExporterKey(key) && codexExporterLooksManaged(otel[key], opts) ||
			!otlpCarriesProductCredential(otel[key], known) {
			continue
		}
		residual = append(residual, fmt.Sprintf("config.toml otel.%s retains a DefenseClaw credential", key))
	}
	if len(residual) > 0 {
		residual = append([]string{"config.toml [otel] still contains DefenseClaw-owned fields"}, residual...)
	}
	return residual
}

func codexExporterHeaders(v interface{}) map[string]interface{} {
	exporter, ok := v.(map[string]interface{})
	if !ok {
		return nil
	}
	otlpHTTP, ok := exporter["otlp-http"].(map[string]interface{})
	if !ok {
		return nil
	}
	headers, _ := otlpHTTP["headers"].(map[string]interface{})
	return headers
}

// codexExporterLooksManaged reports an exporter DefenseClaw owns: its
// endpoint or one of its headers carries a DefenseClaw credential
// (otlpCarriesProductCredential), under any header-name, scheme, host or port
// spelling. Every released exporter carried the scoped bearer.
func codexExporterLooksManaged(v interface{}, opts SetupOpts) bool {
	if _, ok := v.(map[string]interface{}); !ok {
		return false
	}
	return otlpCarriesProductCredential(v, otlpKnownProductTokens(opts, OTLPScopeCodex))
}

func codexConfigHasManagedOTLPEndpoint(configPath string, opts SetupOpts) (bool, error) {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	cfg := map[string]interface{}{}
	if err := parseCodexTOML(raw, &cfg); err != nil {
		return false, err
	}
	return codexOtelBlockLooksManaged(cfg["otel"], opts), nil
}
