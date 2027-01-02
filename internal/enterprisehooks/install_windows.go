//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/pathidentity"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/version"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"golang.org/x/sys/windows"
)

var (
	windowsEnterpriseAdministratorCheck = requireWindowsEnterpriseAdministrator
	windowsEnterpriseHookExecutable     = defaultWindowsEnterpriseHookExecutable
	windowsEnterpriseHookTrustCheck     = func(path string) error {
		return managed.ValidateExecutableFilePath(path, "enterprise hook executable")
	}
	windowsEnterpriseTargetImpersonation    = withWindowsEnterpriseTargetImpersonation
	windowsEnterpriseConnectorCertification = certifyWindowsEnterpriseConnector
	// windowsConnectorSupportedOnHost is the native Windows certification
	// table; tests of the generic lifecycle replace it for a fixture name.
	windowsConnectorSupportedOnHost = connector.ConnectorSupportedOnHostOS
	// The CLI registers the shared OpenCode service.json writer without an
	// enterprisehooks -> enterprisepolicy import cycle.
	windowsOpenCodeServicePortWriter func(string, int) (int, error)
)

func SetWindowsOpenCodeServicePortWriter(write func(string, int) (int, error)) {
	windowsOpenCodeServicePortWriter = write
}

func ensureWindowsManagedOpenCodePort(connectorName, home, sid string, assigned int, required bool) error {
	if connectorName != "opencode" {
		return nil
	}
	if assigned <= 0 {
		if required {
			return fmt.Errorf("enterprise hooks: OpenCode service port for target SID %s is unavailable", sid)
		}
		return nil
	}
	if windowsOpenCodeServicePortWriter == nil {
		return fmt.Errorf("enterprise hooks: OpenCode service port writer is unavailable")
	}
	port, err := windowsOpenCodeServicePortWriter(home, assigned)
	if err != nil {
		return fmt.Errorf("enterprise hooks: OpenCode service port for target SID %s: %w", sid, err)
	}
	if port != assigned {
		return fmt.Errorf("enterprise hooks: OpenCode service port for target SID %s differs from the guardian assignment", sid)
	}
	return nil
}

func platformInstall(ctx context.Context, opts InstallOptions) (InstallResult, bool, error) {
	if err := requireWindowsEnterpriseManagedAgentVersion(
		opts.ConnectorName,
		opts.AgentVersion,
	); err != nil {
		return InstallResult{}, true, err
	}
	if err := requireWindowsEnterpriseStandaloneAgentFloor(opts.ConnectorName, opts.AgentVersion); err != nil {
		return InstallResult{}, true, err
	}
	unlockRuntime, err := lockWindowsUserRuntimeTransaction(opts.OwnerSID)
	if err != nil {
		return InstallResult{}, true, err
	}
	defer unlockRuntime()
	if opts.WindowsTargetLogon != WindowsTargetLogonActive {
		sid, err := validateWindowsEnterpriseTargetSID(opts.OwnerSID)
		if err != nil {
			return InstallResult{}, true, err
		}
		defer useWindowsEnterpriseInstallLogon(sid.String(), opts.WindowsTargetLogon)()
	}
	var result InstallResult
	switch strings.ToLower(strings.TrimSpace(opts.ConnectorName)) {
	case "claudecode":
		result, err = installWindowsClaudeManagedResult(ctx, opts)
	case "codex":
		result, err = installWindowsCodexManagedResult(ctx, opts)
	case "cursor":
		result, err = installWindowsCursorManagedResult(ctx, opts)
	case "copilot":
		result, err = installWindowsRuntimeOnlyManagedResult(ctx, opts)
	default:
		if windowsStandaloneRuntimeOnlyInstall(opts.ConnectorName) {
			result, err = installWindowsRuntimeOnlyManagedResult(ctx, opts)
		} else {
			result, err = installWindowsGenericManagedResult(ctx, opts)
		}
	}
	return result, true, err
}

func platformVerify(ctx context.Context, opts InstallOptions) (InstallResult, bool, error) {
	if err := requireWindowsEnterpriseManagedAgentVersion(
		opts.ConnectorName,
		opts.AgentVersion,
	); err != nil {
		return InstallResult{}, true, err
	}
	if err := requireWindowsEnterpriseStandaloneAgentFloor(opts.ConnectorName, opts.AgentVersion); err != nil {
		return InstallResult{}, true, err
	}
	result, err := windowsManagedVerify(ctx, opts)
	if err == nil {
		err = requireWindowsStandaloneAgentVersionUnchanged(opts, result)
	}
	return result, true, err
}

// windowsManagedVerify verifies one connector's managed install; tests
// replace it to drive platformVerify without machine policy in force.
var windowsManagedVerify = verifyWindowsManagedResult

func verifyWindowsManagedResult(ctx context.Context, opts InstallOptions) (InstallResult, error) {
	switch strings.ToLower(strings.TrimSpace(opts.ConnectorName)) {
	case "claudecode":
		return verifyWindowsClaudeManagedResult(ctx, opts)
	case "codex":
		return verifyWindowsCodexManagedResult(ctx, opts)
	case "cursor":
		return verifyWindowsCursorManagedResult(ctx, opts)
	case "copilot":
		return verifyWindowsRuntimeOnlyManagedResult(ctx, opts)
	default:
		if windowsStandaloneRuntimeOnlyInstall(opts.ConnectorName) {
			return verifyWindowsRuntimeOnlyManagedResult(ctx, opts)
		}
		return verifyWindowsGenericManagedResult(ctx, opts)
	}
}

// requireWindowsStandaloneAgentVersionUnchanged fails a standalone verify
// whose hooks were rendered for another agent version than the row now
// records. The Codex, Cursor and Copilot runtimes verify against their
// stored contract lock alone, so without this an upgrade the enumerator
// recorded (to a version with a verified contract) would never be
// re-rendered: the failed verify makes the guardian's repair render the
// hooks for the new version. The Secure Client profile is unchanged.
func requireWindowsStandaloneAgentVersionUnchanged(opts InstallOptions, result InstallResult) error {
	if !standaloneProfileProcess() {
		return nil
	}
	rendered := strings.TrimSpace(result.AgentVersion)
	enrolled := strings.TrimSpace(opts.AgentVersion)
	name := strings.ToLower(strings.TrimSpace(opts.ConnectorName))
	if rendered == "" || enrolled == "" ||
		connector.AgentUnchangedSinceLock(connector.HookContractLockEntry{Connector: name, RawAgentVersion: rendered}, enrolled) {
		return nil
	}
	return fmt.Errorf(
		"enterprise hooks: connector %s hooks were rendered for agent version %q, and the enrolled version is now %q; repair re-renders them",
		name,
		rendered,
		enrolled,
	)
}

// requireWindowsEnterpriseManagedAgentVersion gates install and verify on
// agent-version evidence: an explicit, well-formed version at or above the
// Windows enterprise minimum for Codex, Claude Code and Cursor. Under Secure
// Client (#1163) it does not gate: missing, malformed or unsupported versions
// select the reviewed best-effort contract in open delivery, while connector
// certification, enrollment and runtime authentication stay mandatory. The
// standalone profile's per-target floor is
// requireWindowsEnterpriseStandaloneAgentFloor.
func requireWindowsEnterpriseManagedAgentVersion(connectorName, raw string) error {
	if secureClientHookDelivery() {
		return nil
	}
	if err := requireWindowsEnterpriseAgentVersion(raw); err != nil {
		return err
	}
	name := strings.ToLower(strings.TrimSpace(connectorName))
	minimum := ""
	switch name {
	case "codex":
		minimum = "0.131.0"
	case "claudecode":
		minimum = "2.1.152"
	case "cursor":
		minimum = "1.7.0"
	default:
		return nil
	}
	normalized := connector.NormalizeAgentVersion(name, raw)
	if normalized == "" {
		return fmt.Errorf(
			"enterprise hooks: connector %s agent_version %q is malformed",
			name,
			raw,
		)
	}
	if compareWindowsEnterpriseVersion(normalized, minimum) < 0 {
		return fmt.Errorf(
			"enterprise hooks: connector %s agent_version %s is below the Windows enterprise minimum %s",
			name,
			normalized,
			minimum,
		)
	}
	return nil
}

// requireWindowsEnterpriseAgentVersionOutsideSecureClient keeps the explicit
// agent_version requirement for every profile but Secure Client, which
// installs without version evidence (#1163).
func requireWindowsEnterpriseAgentVersionOutsideSecureClient(raw string) error {
	if secureClientHookDelivery() {
		return nil
	}
	return requireWindowsEnterpriseAgentVersion(raw)
}

// compareWindowsEnterpriseVersion orders dotted numeric versions; the
// standalone floors and agent-version discovery use it.
func compareWindowsEnterpriseVersion(left, right string) int {
	parse := func(value string) [3]int {
		var result [3]int
		parts := strings.Split(value, ".")
		for index := 0; index < len(parts) && index < len(result); index++ {
			_, _ = fmt.Sscanf(parts[index], "%d", &result[index])
		}
		return result
	}
	leftTuple := parse(left)
	rightTuple := parse(right)
	for index := range leftTuple {
		if leftTuple[index] < rightTuple[index] {
			return -1
		}
		if leftTuple[index] > rightTuple[index] {
			return 1
		}
	}
	return 0
}

func installWindowsClaudeManagedResult(ctx context.Context, opts InstallOptions) (InstallResult, error) {
	return installWindowsClaudeManagedResultSecure(ctx, opts)
}

func verifyWindowsClaudeManagedResult(ctx context.Context, opts InstallOptions) (InstallResult, error) {
	if err := windowsEnterpriseAdministratorCheck(); err != nil {
		return InstallResult{}, err
	}
	if err := requireWindowsEnterpriseAgentVersionOutsideSecureClient(opts.AgentVersion); err != nil {
		return InstallResult{}, err
	}
	name := strings.ToLower(strings.TrimSpace(opts.ConnectorName))
	if name != "claudecode" {
		if name == "" {
			return InstallResult{}, fmt.Errorf("enterprise hooks: connector is required")
		}
		return InstallResult{}, fmt.Errorf("enterprise hooks: native Windows managed policy currently supports only claudecode, got %q", name)
	}
	reg := opts.Registry
	if reg == nil {
		reg = newWindowsEnterpriseConnectorRegistry()
	}
	conn, ok := reg.Get(name)
	if !ok {
		return InstallResult{}, fmt.Errorf("enterprise hooks: unknown connector %q", name)
	}
	if err := windowsEnterpriseConnectorCertification(name, conn); err != nil {
		return InstallResult{}, err
	}
	provider, ok := conn.(connector.ManagedHookPolicyProvider)
	if !ok {
		return InstallResult{}, fmt.Errorf("enterprise hooks: connector %q does not expose a managed policy contract", name)
	}
	home, targetSID, err := validateWindowsEnterpriseHome(opts.UserHome, opts.OwnerSID)
	if err != nil {
		return InstallResult{}, err
	}
	dataDir, err := resolveWindowsEnterpriseDataDir(home, opts.DataDir)
	if err != nil {
		return InstallResult{}, err
	}
	if err := validateWindowsUserPathPrefix(home, dataDir, targetSID, false); err != nil {
		return InstallResult{}, err
	}
	hookExecutable, err := windowsEnterpriseHookExecutable()
	if err != nil {
		return InstallResult{}, err
	}
	if !filepath.IsAbs(hookExecutable) {
		return InstallResult{}, fmt.Errorf("enterprise hooks: managed hook executable is not absolute: %s", hookExecutable)
	}
	hookExecutable = filepath.Clean(hookExecutable)
	if err := windowsEnterpriseHookTrustCheck(hookExecutable); err != nil {
		return InstallResult{}, fmt.Errorf("enterprise hooks: managed hook executable trust check failed: %w", err)
	}

	setupOpts := connector.SetupOpts{
		DataDir:                  dataDir,
		ProxyAddr:                strings.TrimSpace(opts.ProxyAddr),
		APIAddr:                  strings.TrimSpace(opts.APIAddr),
		APIToken:                 strings.TrimSpace(opts.APIToken),
		HookAPIToken:             strings.TrimSpace(opts.APIToken),
		HookAPITokenScoped:       true,
		OTLPPathToken:            strings.TrimSpace(opts.OTLPPathToken),
		Interactive:              false,
		ManagedEnterprise:        true,
		WorkspaceDir:             strings.TrimSpace(opts.WorkspaceDir),
		HookFailMode:             canonicalHookFailMode(opts.HookFailMode),
		SecureClientHookDelivery: secureClientHookDelivery(),

		CodeASTScriptBodiesDisabled: opts.CodeASTScriptBodiesDisabled,

		GuardrailMode:  strings.TrimSpace(opts.GuardrailMode),
		HILTEnabled:    opts.HILTEnabled,
		AgentVersion:   strings.TrimSpace(opts.AgentVersion),
		HookContractID: strings.TrimSpace(opts.HookContractID),
		HookExecutable: hookExecutable,
	}
	if err := validateWindowsEnterpriseImpersonationSetup(setupOpts); err != nil {
		return InstallResult{}, err
	}
	if setupOpts.APIAddr == "" {
		return InstallResult{}, fmt.Errorf("enterprise hooks: API address is required")
	}
	if setupOpts.HookAPIToken == "" {
		return InstallResult{}, fmt.Errorf("enterprise hooks: connector-scoped hook token is required")
	}
	if err := requireWindowsEnterpriseAgentVersionOutsideSecureClient(setupOpts.AgentVersion); err != nil {
		return InstallResult{}, err
	}
	setupOpts, err = prepareHookContract(opts.GuardrailMode, conn, setupOpts)
	if err != nil {
		return InstallResult{}, err
	}

	policyPath, err := windowsClaudeManagedPolicyPath()
	if err != nil {
		return InstallResult{}, err
	}
	policySnapshot, err := snapshotWindowsManagedPolicy(policyPath)
	if err != nil {
		return InstallResult{}, err
	}
	statePath := filepath.Join(filepath.Dir(policyPath), windowsClaudeManagedStateFile)
	stateSnapshot, err := snapshotWindowsManagedState(statePath)
	if err != nil {
		return InstallResult{}, err
	}
	state, err := validateExistingWindowsManagedPolicyOwnership(policySnapshot, stateSnapshot)
	if err != nil {
		return InstallResult{}, err
	}
	if !policySnapshot.existed {
		return InstallResult{}, fmt.Errorf("enterprise hooks: Claude Code managed policy is missing: %s", policyPath)
	}
	registered := false
	for _, sid := range state.TargetSIDs {
		if strings.EqualFold(strings.TrimSpace(sid), targetSID.String()) {
			registered = true
			break
		}
	}
	if !registered {
		return InstallResult{}, fmt.Errorf("enterprise hooks: target SID %s is not registered in the Claude Code managed policy", targetSID)
	}
	if !sameWindowsEnterprisePath(state.HookExecutable, hookExecutable) {
		// An older image of this install (GAP-0751) is not the current one:
		// verify fails, so the next reconcile rewrites the policy for it.
		if winpath.SameEnterpriseHookImageFamily(state.HookExecutable, hookExecutable) {
			return InstallResult{}, fmt.Errorf("enterprise hooks: hook_image_stale: managed policy executable %s is not the current hook image %s; the next reconcile writes it", state.HookExecutable, hookExecutable)
		}
		return InstallResult{}, fmt.Errorf("enterprise hooks: managed policy executable %s does not match trusted hook executable %s", state.HookExecutable, hookExecutable)
	}
	// Standalone verifies every row against the one deployment-wide body.
	policySetup := withWindowsClaudeManagedHooksOnly(
		claudeMachinePolicySetup(setupOpts, opts.MachinePolicyContractID, windowsEnterpriseStandaloneProcess()),
	)
	expectedPolicy, err := provider.ManagedHookPolicy(policySetup)
	if err != nil {
		return InstallResult{}, fmt.Errorf("enterprise hooks: build canonical Claude Code managed policy: %w", err)
	}
	if !bytes.Equal(policySnapshot.data, expectedPolicy) {
		// Name the lock when it is what is missing, as after an upgrade from
		// a release whose drop-in did not carry it.
		if policySetup.ClaudeAllowManagedHooksOnly && !windowsClaudeManagedPolicyHasLock(policySnapshot.data) {
			return InstallResult{}, fmt.Errorf("enterprise hooks: Claude Code managed policy differs from the canonical DefenseClaw hook matrix: %s does not set allowManagedHooksOnly: true, so user and project hooks can rewrite tool input after inspection; repair rewrites it", policyPath)
		}
		return InstallResult{}, fmt.Errorf("enterprise hooks: Claude Code managed policy differs from the canonical DefenseClaw hook matrix")
	}
	if err := provider.VerifyManagedHookPolicy(policySnapshot.data, policySetup); err != nil {
		return InstallResult{}, fmt.Errorf("enterprise hooks: verify Claude Code managed policy: %w", err)
	}
	// Claude Code applies later managed-settings.d files over DefenseClaw's
	// drop-in, so an administrator file there can turn the lock off although
	// the drop-in itself is canonical.
	if policySetup.ClaudeAllowManagedHooksOnly {
		if err := connector.ClaudeCodeManagedHooksOnlyOverride(policyPath); err != nil {
			return InstallResult{}, fmt.Errorf("enterprise hooks: %w", err)
		}
	}

	lock, err := verifyWindowsClaudeUserRuntimeReadOnly(home, dataDir, policyPath, targetSID, setupOpts, conn)
	if err != nil {
		return InstallResult{}, err
	}
	// Route-only drift (S1 DESIGN 18.3, 21): the guardian repair re-renders.
	routeOnly, err := verifyWindowsRouteOnly(conn, targetSID, home, dataDir, opts.RouteOnly)
	if err != nil {
		return InstallResult{}, err
	}
	otlpReport, err := windowsManagedUserNativeOTLPCheck(conn.Name(), home, dataDir, targetSID, setupOpts.APIAddr, setupOpts.ProxyAddr)
	if err != nil {
		return InstallResult{}, err
	}
	lockUpdatedAt, entryUpdatedAt, err := connector.ManagedHookContractTimestamps(
		dataDir,
		conn.Name(),
	)
	if err != nil {
		return InstallResult{}, fmt.Errorf(
			"enterprise hooks: load protected Claude Code runtime generation timestamps: %w",
			err,
		)
	}
	if err := verifyWindowsManagedRuntimeGenerationForInstall(
		conn.Name(),
		targetSID,
		dataDir,
		windowsPriorReleaseTargetHookImage(opts, conn.Name(), targetSID, hookExecutable),
		setupOpts.APIAddr,
		setupOpts.HookAPIToken,
		lock.ContractID,
		lockUpdatedAt,
		entryUpdatedAt,
		setupOpts.CodeASTScriptBodiesDisabled,
		setupOpts.HookFailMode,
	); err != nil {
		return InstallResult{}, err
	}
	_ = ctx
	hookScripts := []string{}
	if scriptProvider, ok := conn.(connector.HookScriptProvider); ok {
		hookScripts = scriptProvider.HookScripts(setupOpts)
	}
	return InstallResult{
		Connector:       conn.Name(),
		UserHome:        home,
		DataDir:         dataDir,
		HookConfigPaths: []string{policyPath},
		HookScripts:     sortedUnique(hookScripts),
		AgentVersion:    lock.RawAgentVersion,
		HookContractID:  lock.ContractID,
		AgentConfig:     otlpReport,
		RouteOnly:       routeOnly,
	}, nil
}

type windowsGenericManagedTarget struct {
	home           string
	dataDir        string
	hookExecutable string
	// runtimeHookExecutable is the hook image the target records (its
	// runtime generation, enrollment and agent configs) are checked
	// against: hookExecutable, or in a verification that accepts an earlier
	// release render the earlier image they name
	// (windowsPriorReleaseTargetHookImage, GAP-1096).
	runtimeHookExecutable string
	sid                   *windows.SID
	conn                  connector.Connector
	setup                 connector.SetupOpts
}

// recordsHookExecutable is runtimeHookExecutable, or hookExecutable for a
// target built without it.
func (t windowsGenericManagedTarget) recordsHookExecutable() string {
	if t.runtimeHookExecutable != "" {
		return t.runtimeHookExecutable
	}
	return t.hookExecutable
}

func resolveWindowsGenericManagedTarget(opts InstallOptions) (windowsGenericManagedTarget, error) {
	name := strings.ToLower(strings.TrimSpace(opts.ConnectorName))
	if name == "" {
		return windowsGenericManagedTarget{}, fmt.Errorf("enterprise hooks: connector is required")
	}
	if name == "claudecode" {
		return windowsGenericManagedTarget{}, fmt.Errorf("enterprise hooks: Claude Code uses the native Windows administrator policy path")
	}
	reg := opts.Registry
	if reg == nil {
		reg = newWindowsEnterpriseConnectorRegistry()
	}
	conn, ok := reg.Get(name)
	if !ok {
		return windowsGenericManagedTarget{}, fmt.Errorf("enterprise hooks: unknown connector %q", name)
	}
	if err := windowsEnterpriseConnectorCertification(name, conn); err != nil {
		return windowsGenericManagedTarget{}, err
	}
	if connector.IsProxyConnector(conn.Name()) {
		return windowsGenericManagedTarget{}, fmt.Errorf("enterprise hooks: connector %q is proxy/plugin setup-only; per-user hook install is not supported", conn.Name())
	}
	if !connector.OwnsManagedHookRuntime(conn) {
		return windowsGenericManagedTarget{}, fmt.Errorf("enterprise hooks: connector %q does not own a managed hook runtime", conn.Name())
	}
	// Cursor remains hidden from the general native-Windows setup surface
	// until its release matrix is certified. This enterprise-only lifecycle is
	// separately gated by the concrete built-in registry and the protected
	// machine-policy implementation below.
	if name != "cursor" && !windowsConnectorSupportedOnHost(conn.Name()) {
		support := connector.ConnectorSupportOnHostOS(conn.Name())
		return windowsGenericManagedTarget{}, fmt.Errorf("enterprise hooks: connector %q is not supported on native Windows: %s", conn.Name(), support.Reason)
	}
	home, targetSID, err := validateWindowsEnterpriseHome(opts.UserHome, opts.OwnerSID)
	if err != nil {
		return windowsGenericManagedTarget{}, err
	}
	dataDir, err := resolveWindowsEnterpriseDataDir(home, opts.DataDir)
	if err != nil {
		return windowsGenericManagedTarget{}, err
	}
	hookExecutable, err := windowsEnterpriseHookExecutable()
	if err != nil {
		return windowsGenericManagedTarget{}, err
	}
	if !filepath.IsAbs(hookExecutable) {
		return windowsGenericManagedTarget{}, fmt.Errorf("enterprise hooks: managed hook executable is not absolute: %s", hookExecutable)
	}
	hookExecutable = filepath.Clean(hookExecutable)
	if err := windowsEnterpriseHookTrustCheck(hookExecutable); err != nil {
		return windowsGenericManagedTarget{}, fmt.Errorf("enterprise hooks: managed hook executable trust check failed: %w", err)
	}
	renderedExecutable := connector.NativeHookExecutable()
	if !sameWindowsEnterprisePath(renderedExecutable, hookExecutable) {
		return windowsGenericManagedTarget{}, fmt.Errorf(
			"enterprise hooks: connector runtime would use non-authoritative hook executable %s instead of trusted sibling %s",
			renderedExecutable,
			hookExecutable,
		)
	}
	setup := connector.SetupOpts{
		DataDir:                  dataDir,
		ProxyAddr:                strings.TrimSpace(opts.ProxyAddr),
		APIAddr:                  strings.TrimSpace(opts.APIAddr),
		APIToken:                 strings.TrimSpace(opts.APIToken),
		HookAPIToken:             strings.TrimSpace(opts.APIToken),
		HookAPITokenScoped:       true,
		OTLPPathToken:            strings.TrimSpace(opts.OTLPPathToken),
		Interactive:              false,
		ManagedEnterprise:        true,
		WorkspaceDir:             strings.TrimSpace(opts.WorkspaceDir),
		HookFailMode:             canonicalHookFailMode(opts.HookFailMode),
		SecureClientHookDelivery: secureClientHookDelivery(),

		CodeASTScriptBodiesDisabled: opts.CodeASTScriptBodiesDisabled,

		HILTEnabled:              opts.HILTEnabled,
		AgentVersion:             strings.TrimSpace(opts.AgentVersion),
		HookContractID:           strings.TrimSpace(opts.HookContractID),
		HookExecutable:           hookExecutable,
		AcceptPriorReleaseRender: opts.AcceptPriorReleaseRender,
	}
	// The standalone Amp and OpenCode plugins run the administrator-owned
	// hook binary for the foreign-hook guard. Install and verify share this
	// setup, so the plugin is rendered with the guard and verification
	// requires it (a plugin rendered without it is repaired).
	if guard := strings.TrimSpace(opts.ForeignHookGuardBinary); guard != "" {
		if !filepath.IsAbs(guard) {
			return windowsGenericManagedTarget{}, fmt.Errorf("enterprise hooks: foreign-hook guard binary is not absolute: %s", guard)
		}
		guard = filepath.Clean(guard)
		if !sameWindowsEnterprisePath(guard, hookExecutable) {
			if err := windowsEnterpriseHookTrustCheck(guard); err != nil {
				return windowsGenericManagedTarget{}, fmt.Errorf("enterprise hooks: foreign-hook guard binary trust check failed: %w", err)
			}
		}
		setup.ForeignHookGuardBinary = guard
	}
	if err := validateWindowsEnterpriseImpersonationSetup(setup); err != nil {
		return windowsGenericManagedTarget{}, err
	}
	if setup.APIAddr == "" {
		return windowsGenericManagedTarget{}, fmt.Errorf("enterprise hooks: API address is required")
	}
	if setup.HookAPIToken == "" {
		return windowsGenericManagedTarget{}, fmt.Errorf("enterprise hooks: connector-scoped hook token is required")
	}
	if err := requireWindowsEnterpriseAgentVersionOutsideSecureClient(setup.AgentVersion); err != nil {
		return windowsGenericManagedTarget{}, err
	}
	setup, err = prepareHookContract(opts.GuardrailMode, conn, setup)
	if err != nil {
		return windowsGenericManagedTarget{}, err
	}
	if _, perUser := windowsStandalonePerUserConnector(name); perUser && connector.ProtectedSetupSelectionConnector(name) {
		executable, reason := windowsStandalonePerUserManagedExecutable(home, name)
		if executable == "" {
			return windowsGenericManagedTarget{}, fmt.Errorf("enterprise hooks: connector %s cannot be managed for this user: %s", name, reason)
		}
		setup.AgentExecutable = executable
	}
	if _, perUser := windowsStandalonePerUserConnector(name); perUser {
		setup.ManagedTargetSID = targetSID.String()
	}
	if err := applyWindowsStandalonePluginOptions(name, &setup); err != nil {
		return windowsGenericManagedTarget{}, err
	}
	runtimeHookExecutable := windowsPriorReleaseTargetHookImage(opts, name, targetSID, hookExecutable)
	if runtimeHookExecutable != hookExecutable {
		// The read-only check of an earlier release render compares the
		// account agent configs with the render for the image they name.
		setup.HookExecutable = runtimeHookExecutable
	}
	return windowsGenericManagedTarget{
		home:                  home,
		dataDir:               dataDir,
		hookExecutable:        hookExecutable,
		runtimeHookExecutable: runtimeHookExecutable,
		sid:                   targetSID,
		conn:                  conn,
		setup:                 setup,
	}, nil
}

// recordWindowsManagedSetupSelection hashes the guardian-selected image of a
// per-user connector with protected executable admission (Amp, Hermes,
// OpenCode) as the target user and records it in that user's
// agent_selection.json receipt. The connector's contract publication binds
// to the receipt when the user's protected contract lock is missing or
// stale, so every per-user install route must write it before it publishes
// the lock: the full setup route and the runtime-only route alike. Without
// it, a user who moves their own ~\.defenseclaw aside leaves a runtime-only
// OpenCode row that no reconcile can republish. Rows without a
// selected executable, and connectors without protected admission, are
// left unchanged. Callers hold the target user's impersonation token.
func recordWindowsManagedSetupSelection(target windowsGenericManagedTarget) error {
	if !windowsManagedSetupSelectionRequired(target) {
		return nil
	}
	if err := connector.WriteManagedSetupAgentSelection(
		target.dataDir,
		target.conn.Name(),
		target.setup.AgentExecutable,
		target.setup.AgentVersion,
	); err != nil {
		return fmt.Errorf("enterprise hooks: record managed %s executable selection: %w", target.conn.Name(), err)
	}
	return nil
}

// windowsManagedSetupSelectionRequired reports whether the row records a
// guardian-selected executable (recordWindowsManagedSetupSelection).
func windowsManagedSetupSelectionRequired(target windowsGenericManagedTarget) bool {
	return target.conn != nil && strings.TrimSpace(target.setup.AgentExecutable) != "" &&
		connector.ProtectedSetupSelectionConnector(target.conn.Name())
}

// ensureWindowsManagedSetupSelectionDataDir creates %USERPROFILE%\.defenseclaw
// for an account that never ran DefenseClaw, before the full setup route
// records the executable selection there. The receipt and its lock file live
// in that folder and the managed lock opens its parent without creating it, so
// the first enrollment of a new account failed with "open managed lock parent"
// and Setup /ensure ended 1603 (GAP-1180). Callers hold the target user's
// impersonation token: the folder is created as that account, owned by it,
// with the protected LocalSystem/Administrators/account DACL, relative to
// no-follow handles from the authenticated profile root, so a junction planted
// in its place is never followed. An existing folder is left to the footprint
// checks that already ran. It reports whether it created the folder.
func ensureWindowsManagedSetupSelectionDataDir(target windowsGenericManagedTarget) (bool, error) {
	if !windowsManagedSetupSelectionRequired(target) {
		return false, nil
	}
	if _, err := os.Lstat(target.dataDir); !errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	creation, err := ensureWindowsTargetOwnedDirectoryTree(target.home, target.dataDir, target.sid)
	if err != nil {
		return creation.createdDataDir, fmt.Errorf(
			"enterprise hooks: create %s for the managed %s executable selection: %w",
			target.dataDir, target.conn.Name(), err,
		)
	}
	return creation.createdDataDir, nil
}

// removeWindowsManagedSetupSelectionReceipt deletes the selection receipt
// and its lock file from a data directory that the failing install created
// itself. Best effort: the directory removal that follows reports anything
// left behind.
func removeWindowsManagedSetupSelectionReceipt(dataDir string) {
	for _, name := range []string{"agent_selection.json", "agent_selection.json.lock"} {
		_ = os.Remove(filepath.Join(dataDir, name))
	}
}

func installWindowsGenericManagedResult(ctx context.Context, opts InstallOptions) (InstallResult, error) {
	if err := windowsEnterpriseAdministratorCheck(); err != nil {
		return InstallResult{}, err
	}
	if err := windowsEnterpriseMutationIdentityCheck(); err != nil {
		return InstallResult{}, err
	}
	if err := requireWindowsEnterpriseAgentVersionOutsideSecureClient(opts.AgentVersion); err != nil {
		return InstallResult{}, err
	}
	target, err := resolveWindowsGenericManagedTarget(opts)
	if err != nil {
		return InstallResult{}, err
	}
	var result InstallResult
	var generation WindowsManagedRuntimeGenerationPublication
	generationUsed := false
	if _, perUser := windowsStandalonePerUserConnector(target.conn.Name()); perUser {
		if err := ensureWindowsStandaloneHookRuntimeAncestorReadable(); err != nil {
			return InstallResult{}, err
		}
		if err := ensureWindowsStandalonePluginInstallMarker(target.setup.ManagedInstallMarker); err != nil {
			return InstallResult{}, err
		}
	}
	err = connector.WithUserHomeDir(target.home, func() error {
		configPaths := connector.HookConfigPathsForConnector(target.conn, target.setup)
		footprint := connector.AgentPaths{}
		if provider, ok := target.conn.(connector.AgentPathProvider); ok {
			footprint = provider.AgentPaths(target.setup)
		}
		// SECURITY INVARIANT: callbacks in this block run with only the target
		// user's thread token. Windows CreateProcess does not automatically use
		// that impersonation token, so a child could otherwise inherit the
		// guardian's LocalSystem process token. Only the certified built-in,
		// filesystem-only connector contract with process-launching options
		// disabled may cross this boundary.
		return windowsEnterpriseTargetImpersonation(target.sid, target.home, func() (setupErr error) {
			if _, verifiedSID, err := validateWindowsEnterpriseHome(target.home, target.sid.String()); err != nil {
				return err
			} else if !verifiedSID.Equals(target.sid) {
				return fmt.Errorf("enterprise hooks: target profile SID changed before impersonated setup")
			}
			// A standalone per-user connector has no machine policy to carry
			// DefenseClaw, so the guardian may create its per-user hook config
			// for a user whose installed agent the enumerator discovered.
			_, perUserStandalone := windowsStandalonePerUserConnector(target.conn.Name())
			allowMissingConfig := opts.AllowMissingHookConfigRepair || perUserStandalone
			if err := moveWindowsTargetOwnedDataDirLinksAside(target.home, target.dataDir, target.sid, opts.WindowsDeferredFirstEnrollment); err != nil {
				return err
			}
			if err := prepareWindowsGenericFootprint(target, configPaths, footprint, allowMissingConfig); err != nil {
				return err
			}
			// Before the relax step, so a first enrollment's data dir takes
			// the same path through setup as a later reconcile's.
			createdDataDir, err := ensureWindowsManagedSetupSelectionDataDir(target)
			if err != nil {
				return err
			}
			if createdDataDir {
				defer func() {
					if setupErr != nil {
						removeWindowsManagedSetupSelectionReceipt(target.dataDir)
						_ = os.Remove(target.dataDir)
					}
				}()
			}
			// The setup relax record goes once the folders are hardened or
			// restored (this defer runs after the restore below, GAP-1985).
			defer clearWindowsSetupRelaxMarkerAsService(target.conn.Name(), target.sid)
			relaxed, err := relaxWindowsStandalonePerUserFootprintForSetupAsService(target, configPaths, footprint)
			// Hardening below only runs when the setup succeeds. A failed setup
			// must not leave the relaxed directories owner-private.
			defer func() {
				if setupErr == nil || len(relaxed) == 0 {
					return
				}
				if restoreErr := restoreWindowsRelaxedPerUserDirectories(target, relaxed); restoreErr != nil {
					setupErr = fmt.Errorf("%w (restore relaxed setup directories failed: %v)", setupErr, restoreErr)
				}
			}()
			if err != nil {
				return err
			}
			// Hash the guardian-selected image as the target user and record
			// it where the connector's executable admission reads it.
			if err := recordWindowsManagedSetupSelection(target); err != nil {
				return err
			}
			if err := ensureWindowsManagedOpenCodePort(target.conn.Name(), target.home, target.sid.String(), opts.OpenCodeServicePort, opts.OpenCodeServicePortRequired); err != nil {
				return err
			}
			target.conn.SetCredentials(target.setup.APIToken)
			if err := target.conn.Setup(ctx, target.setup); err != nil {
				return fmt.Errorf("enterprise hooks: connector %s setup failed under target SID %s: %w", target.conn.Name(), target.sid, err)
			}
			rollback := func(cause error) error {
				if teardownErr := target.conn.Teardown(ctx, target.setup); teardownErr != nil {
					return fmt.Errorf("%v (target-SID rollback failed: %v)", cause, teardownErr)
				}
				return cause
			}
			present, err := connector.OwnedHooksPresentContext(ctx, target.conn, target.setup)
			if err != nil {
				return rollback(fmt.Errorf("enterprise hooks: connector %s hook verification failed: %w", target.conn.Name(), err))
			}
			if !present {
				return rollback(fmt.Errorf("enterprise hooks: connector %s hook verification failed: %s", target.conn.Name(), ownedHookAbsentDetail(target.conn, target.setup)))
			}
			lockEntry, err := connector.NewHookContractLockEntryForMode(
				target.setup,
				target.conn,
				version.Current().BinaryVersion,
				true,
			)
			if err != nil {
				return rollback(fmt.Errorf(
					"enterprise hooks: digest managed hook runtime: %w",
					err,
				))
			}
			if err := connector.SaveHookContractLockEntryForMode(target.dataDir, lockEntry, true); err != nil {
				return rollback(fmt.Errorf("enterprise hooks: save hook contract lock: %w", err))
			}
			if err := publishWindowsPluginScopedHookToken(target); err != nil {
				return rollback(err)
			}
			if err := hardenWindowsGenericFootprint(target, configPaths, footprint); err != nil {
				return rollback(err)
			}
			if err := verifyWindowsGenericManagedTarget(ctx, target, configPaths, footprint, false); err != nil {
				return rollback(err)
			}
			generation, generationUsed, err = prepareWindowsPerUserManagedGeneration(target, lockEntry.ContractID)
			if err != nil {
				return rollback(err)
			}
			cleanupWindowsGenericFootprintQuarantines(target, configPaths, footprint)
			result = InstallResult{
				Connector:       target.conn.Name(),
				UserHome:        target.home,
				DataDir:         target.dataDir,
				HookConfigPaths: sortedUnique(configPaths),
				HookScripts:     sortedUnique(footprint.HookScripts),
				BackupFiles:     sortedUnique(footprint.BackupFiles),
				CreatedDirs:     sortedUnique(append([]string{target.dataDir, filepath.Join(target.dataDir, "hooks")}, footprint.CreatedDirs...)),
				AgentVersion:    target.setup.AgentVersion,
				HookContractID:  lockEntry.ContractID,
			}
			return nil
		})
	})
	if err != nil {
		return InstallResult{}, err
	}
	if generationUsed {
		// Register the SID only after its target-owned runtime is hardened and
		// verified. Until the enrollment publishes, a managed invocation for
		// this SID fails closed as unregistered.
		if err := commitWindowsPerUserManagedRegistration(target, generation); err != nil {
			rollbackErr := connector.WithUserHomeDir(target.home, func() error {
				return windowsEnterpriseTargetImpersonation(target.sid, target.home, func() error {
					return target.conn.Teardown(ctx, target.setup)
				})
			})
			return InstallResult{}, errors.Join(err, rollbackErr)
		}
	}
	return result, nil
}

func verifyWindowsGenericManagedResult(ctx context.Context, opts InstallOptions) (InstallResult, error) {
	return verifyWindowsGenericManagedResultWithSessionAttestation(ctx, opts, true)
}

// VerifyWindowsManagedRegistration proves the Hermes hook that Setup wrote
// before the guardian publishes machine readiness. It does not attest a
// session-only HERMES_HOME; public Verify keeps that coverage refusal.
func VerifyWindowsManagedRegistration(ctx context.Context, opts InstallOptions) (InstallResult, error) {
	if !strings.EqualFold(strings.TrimSpace(opts.ConnectorName), "hermes") || secureClientHookDelivery() {
		return Verify(ctx, opts)
	}
	if err := requireWindowsEnterpriseManagedAgentVersion(opts.ConnectorName, opts.AgentVersion); err != nil {
		return InstallResult{}, err
	}
	if err := requireWindowsEnterpriseStandaloneAgentFloor(opts.ConnectorName, opts.AgentVersion); err != nil {
		return InstallResult{}, err
	}
	result, err := verifyWindowsGenericManagedResultWithSessionAttestation(ctx, opts, false)
	if err == nil {
		err = requireWindowsStandaloneAgentVersionUnchanged(opts, result)
	}
	return result, err
}

func verifyWindowsGenericManagedResultWithSessionAttestation(ctx context.Context, opts InstallOptions, attestSession bool) (InstallResult, error) {
	if err := windowsEnterpriseAdministratorCheck(); err != nil {
		return InstallResult{}, err
	}
	if err := requireWindowsEnterpriseAgentVersionOutsideSecureClient(opts.AgentVersion); err != nil {
		return InstallResult{}, err
	}
	target, err := resolveWindowsGenericManagedTarget(opts)
	if err != nil {
		return InstallResult{}, err
	}
	if err := verifyWindowsStandalonePluginInstallMarker(target.setup.ManagedInstallMarker); err != nil {
		return InstallResult{}, err
	}
	var result InstallResult
	err = connector.WithUserHomeDir(target.home, func() error {
		configPaths := connector.HookConfigPathsForConnector(target.conn, target.setup)
		footprint := connector.AgentPaths{}
		if provider, ok := target.conn.(connector.AgentPathProvider); ok {
			footprint = provider.AgentPaths(target.setup)
		}
		if err := prepareWindowsGenericFootprint(target, configPaths, footprint, false); err != nil {
			return err
		}
		if err := verifyWindowsGenericManagedTarget(ctx, target, configPaths, footprint, attestSession); err != nil {
			return err
		}
		lock, err := connector.LoadHookContractLockEntryForMode(
			target.dataDir,
			target.conn.Name(),
			true,
		)
		if err != nil {
			return fmt.Errorf("enterprise hooks: load managed hook contract: %w", err)
		}
		if err := verifyWindowsPerUserManagedRegistration(target, lock.ContractID); err != nil {
			return err
		}
		result = InstallResult{
			Connector:       target.conn.Name(),
			UserHome:        target.home,
			DataDir:         target.dataDir,
			HookConfigPaths: sortedUnique(configPaths),
			HookScripts:     sortedUnique(footprint.HookScripts),
			BackupFiles:     sortedUnique(footprint.BackupFiles),
			CreatedDirs:     sortedUnique(append([]string{target.dataDir, filepath.Join(target.dataDir, "hooks")}, footprint.CreatedDirs...)),
			AgentVersion:    lock.RawAgentVersion,
			HookContractID:  lock.ContractID,
		}
		return nil
	})
	if err != nil {
		return InstallResult{}, err
	}
	return result, nil
}

func prepareWindowsGenericFootprint(target windowsGenericManagedTarget, configPaths []string, footprint connector.AgentPaths, allowRepair bool) error {
	if err := prepareWindowsGenericPath(target.home, target.dataDir, target.sid, true, false, allowRepair, "data dir"); err != nil {
		return err
	}
	privatePlugins := windowsStandalonePrivatePluginPaths(target, configPaths)
	for _, path := range configPaths {
		if !allowRepair && windowsPrivatePluginPathSelected(privatePlugins, path) {
			// Verification checks the whole-file plugin's directory chain and
			// the managed plugin DACL. Repair mode keeps the generic
			// obstruction handling; the relax step that follows returns the
			// file to the managed plugin DACL.
			if err := prepareWindowsGenericPath(target.home, filepath.Dir(filepath.Clean(path)), target.sid, true, true, false, "managed plugin directory"); err != nil {
				return err
			}
			if err := verifyWindowsPrivatePluginFile(path, target.sid, true); err != nil {
				return err
			}
			continue
		}
		if err := prepareWindowsGenericPath(target.home, path, target.sid, false, !allowRepair, allowRepair, "hook config"); err != nil {
			return err
		}
	}
	for _, path := range sortedUnique(append([]string{filepath.Join(target.dataDir, "hooks")}, footprint.CreatedDirs...)) {
		if err := prepareWindowsGenericPath(target.home, path, target.sid, true, false, allowRepair, "footprint directory"); err != nil {
			return err
		}
	}
	files, err := windowsGenericManagedFilePaths(target, configPaths, footprint)
	if err != nil {
		return err
	}
	for _, path := range sortedUnique(files) {
		if !allowRepair && windowsPrivatePluginPathSelected(privatePlugins, path) {
			continue
		}
		if err := prepareWindowsGenericPath(target.home, path, target.sid, false, false, allowRepair, "footprint file"); err != nil {
			return err
		}
	}
	return nil
}

func windowsGenericManagedFilePaths(
	target windowsGenericManagedTarget,
	configPaths []string,
	footprint connector.AgentPaths,
) ([]string, error) {
	files := append([]string{}, configPaths...)
	files = append(files, footprint.PatchedFiles...)
	files = append(files, footprint.BackupFiles...)
	files = append(files, footprint.HookScripts...)
	files = append(files, footprint.GeneratedFiles...)
	files = append(files, footprint.GeneratedExecutables...)
	sidecars, err := hookSidecarFiles(target.dataDir, target.conn.Name())
	if err != nil {
		return nil, err
	}
	files = append(files, sidecars...)
	contractPath := filepath.Join(target.dataDir, "hook_contract_lock.json")
	files = append(files, contractPath)

	// Every target-controlled sibling opened by withFileLockMode is part of
	// the managed footprint. Preflight quarantines authorized wrong-type or
	// reparse obstructions before connector code opens them; hardening and
	// verification then enforce the same exact-SID/type/DACL contract.
	for _, lockedPath := range configPaths {
		files = append(files, lockedPath+".lock")
	}
	files = append(
		files,
		filepath.Join(target.dataDir, "hooks", ".hookcfg.lock"),
		contractPath+".lock",
	)
	return sortedUnique(files), nil
}

func prepareWindowsGenericPath(home, raw string, target *windows.SID, wantDir, required, allowRepair bool, label string) error {
	path := strings.TrimSpace(raw)
	if path == "" {
		return nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("enterprise hooks: resolve %s %s: %w", label, path, err)
	}
	path = filepath.Clean(abs)
	if !pathInside(home, path) {
		return fmt.Errorf("enterprise hooks: refusing %s outside user home: %s", label, path)
	}
	if err := prepareWindowsGenericHomeProtection(home, target, allowRepair, label); err != nil {
		return err
	}
	rel, err := filepath.Rel(home, path)
	if err != nil {
		return err
	}
	current := filepath.Clean(home)
	parts := strings.Split(rel, string(filepath.Separator))
	for index, part := range parts {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		final := index == len(parts)-1
		elementWantsDir := !final || wantDir
		info, statErr := os.Lstat(current)
		if statErr != nil && allowRepair && errors.Is(statErr, windows.ERROR_ACCESS_DENIED) {
			if err := repairWindowsTargetOwnedPathDACL(home, current, target, elementWantsDir); err != nil {
				return fmt.Errorf("enterprise hooks: repair inaccessible %s %s: %w", label, current, err)
			}
			info, statErr = os.Lstat(current)
		}
		if errors.Is(statErr, os.ErrNotExist) {
			// If any component is absent, the requested final path is absent as
			// well. Required callers must fail here instead of treating a missing
			// intermediate managed directory as an acceptable optional suffix.
			if required {
				return fmt.Errorf("enterprise hooks: %s is missing: %s", label, current)
			}
			return nil
		}
		if statErr != nil {
			return fmt.Errorf("enterprise hooks: inspect %s %s: %w", label, current, statErr)
		}
		ptr, err := winpath.UTF16Ptr(current)
		if err != nil {
			return err
		}
		attributes, err := windows.GetFileAttributes(ptr)
		if err != nil {
			return err
		}
		reparse := info.Mode()&os.ModeSymlink != 0 || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
		if reparse {
			if !allowRepair {
				return fmt.Errorf("enterprise hooks: refusing reparse point in %s path: %s", label, current)
			}
			elementWantsDir := !final || wantDir
			if err := quarantineWindowsTargetOwnedObstruction(home, current, target, elementWantsDir, label); err != nil {
				return err
			}
			return nil
		}
		if info.Mode().IsRegular() && info.Size() > windowsEnterpriseUserFileMaxBytes {
			if !allowRepair {
				return fmt.Errorf(
					"enterprise hooks: refusing oversized %s %s: %d bytes exceeds %d-byte managed limit",
					label,
					current,
					info.Size(),
					windowsEnterpriseUserFileMaxBytes,
				)
			}
			if err := quarantineWindowsTargetOwnedObstruction(
				home,
				current,
				target,
				elementWantsDir,
				label,
			); err != nil {
				return err
			}
			return nil
		}
		if elementWantsDir && !info.IsDir() {
			if !allowRepair {
				return fmt.Errorf("enterprise hooks: %s path element is not a directory: %s", label, current)
			}
			if err := quarantineWindowsTargetOwnedObstruction(home, current, target, true, label); err != nil {
				return err
			}
			return nil
		}
		if !elementWantsDir && !info.Mode().IsRegular() {
			if !allowRepair {
				return fmt.Errorf("enterprise hooks: %s is not a regular file: %s", label, current)
			}
			if err := quarantineWindowsTargetOwnedObstruction(home, current, target, false, label); err != nil {
				return err
			}
			return nil
		}
		if err := validateWindowsUserPathElement(current, target, elementWantsDir, elementWantsDir, true); err != nil {
			if errors.Is(err, errWindowsManagedHardlink) {
				if !allowRepair {
					return fmt.Errorf("enterprise hooks: %s trust check failed: %w", label, err)
				}
				if !final || elementWantsDir {
					return fmt.Errorf("enterprise hooks: refusing hard-linked non-file path element in %s path: %s", label, current)
				}
				if err := quarantineWindowsTargetOwnedObstruction(home, current, target, false, label); err != nil {
					return err
				}
				return nil
			}
			// A verify (enterprise hooks readiness, which the hot config undo
			// polls every few seconds) must not put the managed DACL back on a
			// folder a connector setup or teardown in another process relaxed
			// for this account: that setup's next write there (a backup record
			// in connector_backups\<connector>) failed with Access is denied
			// and the Setup /ensure that removed Kiro rolled back with 1603
			// (GAP-2328). The path stays unverified until the setup hardens it.
			if !allowRepair && windowsSetupRelaxHeldByAnotherProcess(target) {
				return fmt.Errorf("enterprise hooks: %s %s is held by a connector setup that runs now for this account, so it is not repaired; verify again once it ends: %w", label, current, err)
			}
			// A freshly created descendant inherits the directory's target/SY/BA
			// ACEs but is not yet protected. Because it is still target-owned
			// and has no inherited OWNER RIGHTS ACE, the impersonated target can
			// canonicalize it without invoking LocalSystem repair privileges.
			if repairErr := repairWindowsTargetOwnedPathDACLNoFollow(home, current, target, elementWantsDir); repairErr == nil {
				if err := validateWindowsUserPathElement(current, target, elementWantsDir, elementWantsDir, true); err != nil {
					return fmt.Errorf("enterprise hooks: target-repaired %s trust check failed: %w", label, err)
				}
				continue
			}
			// Repair drift on any object inside the canonical namespace, not
			// only for a user this connector protected before: a first
			// install, a reinstall and a second connector for the same user
			// all meet the same shared folders. The privileged repair still
			// refuses reparse points, hard links and foreign owners.
			if err := repairWindowsTargetOwnedPathDACL(home, current, target, elementWantsDir); err != nil {
				return fmt.Errorf("enterprise hooks: repair %s protection for %s: %w", label, current, err)
			}
			if err := validateWindowsUserPathElement(current, target, elementWantsDir, elementWantsDir, true); err != nil {
				return fmt.Errorf("enterprise hooks: repaired %s trust check failed: %w", label, err)
			}
		}
	}
	return nil
}

func prepareWindowsGenericHomeProtection(home string, target *windows.SID, allowRepair bool, label string) error {
	_ = allowRepair // profile-root DACLs are never canonicalized
	if err := validateWindowsEnterpriseHomeAnchor(home, target); err != nil {
		return fmt.Errorf("enterprise hooks: target home anchor check failed for %s: %w", label, err)
	}
	return nil
}

const windowsManagedObstructionQuarantineSuffix = ".defenseclaw-quarantine"
const windowsEnterpriseUserFileMaxBytes int64 = 4 << 20
const windowsEnterpriseTokenMaxBytes int64 = 64 << 10

var errWindowsManagedHardlink = errors.New("managed regular file has more than one hard link")

// windowsManagedObstructionAlternateSlots bounds the alternate quarantine
// slots next to one path, so repeated obstructions while the canonical slot is
// held by another owner cannot accumulate slots without limit.
const windowsManagedObstructionAlternateSlots = 4

func windowsManagedObstructionAlternatePath(path string, index int) string {
	return fmt.Sprintf("%s-%d", windowsManagedObstructionQuarantinePath(path), index)
}

// windowsManagedObstructionAlternateSlot returns a bounded alternate
// quarantine slot next to path: the first one that is absent or owned by the
// target (the caller purges it before reuse). A slot owned by anyone else is
// left untouched and skipped; when every slot is, the quarantine is refused.
func windowsManagedObstructionAlternateSlot(path string, target *windows.SID) (string, error) {
	for index := 1; index <= windowsManagedObstructionAlternateSlots; index++ {
		candidate := windowsManagedObstructionAlternatePath(path, index)
		if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		} else if err != nil {
			continue
		}
		if owner, err := windowsPathOwnerNoFollow(candidate); err == nil && owner != nil && owner.Equals(target) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf(
		"enterprise hooks: all %d alternate quarantine slots for %s are held by another owner",
		windowsManagedObstructionAlternateSlots, path,
	)
}

func windowsManagedObstructionQuarantinePath(path string) string {
	return path + windowsManagedObstructionQuarantineSuffix
}

// moveWindowsTargetOwnedDataDirLinksAside runs once per enrollment, under
// the target's own token, before the account's DefenseClaw folder
// (<home>\.defenseclaw) or its hooks folder is checked. Only on the first
// enrollment of a standalone deferred account (deferredFirstEnrollment, the
// account stayed pending while it was signed out) is a link or junction the
// account itself made at either name moved aside (the rename moves the
// link, never what it names), so the enrollment that follows creates and
// protects the folder as it does for an account that has none. Any other
// install, a repair of an account that was protected before, and every
// Secure Client process refuse the link as before.
// Refusing it failed that account's guardian reconcile, and that refused
// every administrator ensure, repair and uninstall on the computer until the
// account removed the link (GAP-0193). The quarantine slot is purged by
// handle after the enrollment, so the link is removed as a link. Any other
// object, a link another account or an administrator owns, and a data dir
// that is not the canonical one are left to the checks that follow, which
// refuse them as before.
func moveWindowsTargetOwnedDataDirLinksAside(home, dataDir string, target *windows.SID, deferredFirstEnrollment bool) error {
	if !deferredFirstEnrollment || !windowsEnterpriseStandaloneProcess() {
		return nil
	}
	path := windowsTargetOwnedDataDirLink(home, dataDir, target)
	if path == "" {
		return nil
	}
	if err := quarantineWindowsTargetOwnedObstruction(home, path, target, false, "DefenseClaw folder"); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr,
		"[enterprise-hooks] moved the account's own link at %s aside to %s; what it names was not opened or changed\n",
		path, windowsManagedObstructionQuarantinePath(path))
	return nil
}

// windowsTargetOwnedDataDirLink returns the link or junction the account
// (target) itself made at its canonical DefenseClaw folder (<home>\.defenseclaw)
// or at that folder's hooks folder, or "" when there is none. It only reads
// the names and the links' owners, never what a link names. The enrollment
// moves such a link aside (moveWindowsTargetOwnedDataDirLinksAside); while
// the account is signed out, the guardian's pending proof and the
// Upgrade/Repair plan leave that account pending instead of failing the
// lifecycle for the computer (GAP-0193). A link another account or an
// administrator owns, a link anywhere else and a data dir that is not the
// canonical one report "".
func windowsTargetOwnedDataDirLink(home, dataDir string, target *windows.SID) string {
	if target == nil {
		return ""
	}
	path, owner, ok := windowsDataDirLink(home, dataDir)
	if !ok || owner == nil || !owner.Equals(target) {
		return ""
	}
	return path
}

// windowsDataDirLink finds the first link or junction at the canonical
// DefenseClaw folder (<home>\.defenseclaw) or at that folder's hooks folder
// and returns its path and its owner (nil when the owner cannot be read).
// ok is false when there is none, or when dataDir is not the canonical
// folder. It only reads names, attributes and owners, never what a link
// names. GAP-0193 (the account's own link) and GAP-0585 (a link another
// principal owns, such as an administrator) share this one finder, so the two
// cannot disagree about what counts as the account's folder link.
func windowsDataDirLink(home, dataDir string) (path string, owner *windows.SID, ok bool) {
	if !sameWindowsEnterprisePath(dataDir, filepath.Join(home, ".defenseclaw")) {
		return "", nil, false
	}
	for _, candidate := range []string{filepath.Clean(dataDir), filepath.Join(filepath.Clean(dataDir), "hooks")} {
		info, err := os.Lstat(candidate)
		if err != nil {
			return "", nil, false
		}
		ptr, err := winpath.UTF16Ptr(candidate)
		if err != nil {
			return "", nil, false
		}
		attributes, err := windows.GetFileAttributes(ptr)
		if err != nil {
			return "", nil, false
		}
		if info.Mode()&os.ModeSymlink == 0 && attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
			if !info.IsDir() {
				return "", nil, false
			}
			continue
		}
		linkOwner, err := windowsPathOwnerNoFollow(candidate)
		if err != nil {
			linkOwner = nil
		}
		return candidate, linkOwner, true
	}
	return "", nil, false
}

func quarantineWindowsTargetOwnedObstruction(home, path string, target *windows.SID, recreateDirectory bool, label string) error {
	owner, err := windowsPathOwnerNoFollow(path)
	if err != nil || owner == nil {
		return fmt.Errorf("enterprise hooks: refusing foreign-owned obstruction in %s path %s", label, path)
	}
	if !owner.Equals(target) {
		// Bulldoze: trusted admin owners (SYSTEM / BUILTIN\Administrators /
		// TrustedInstaller) from a prior scoped install's elevated token
		// are quarantinable. A foreign user SID or non-admin group stays
		// fatal.
		if !windowsEnterpriseAdminIdentity(owner) {
			return fmt.Errorf("enterprise hooks: refusing foreign-owned obstruction in %s path %s", label, path)
		}
		fmt.Fprintf(os.Stderr,
			"[enterprise-hooks] admin-owned obstruction accepted for quarantine "+
				"in %s path %s (owner=%s, target=%s)\n",
			label, path, windowsSIDString(owner), windowsSIDString(target))
	}
	quarantine := windowsManagedObstructionQuarantinePath(path)
	// The canonical slot may hold an object the target cannot delete (left
	// by an elevated process, or owned by an account that no longer
	// resolves). This code runs as the target, so it cannot clear that slot;
	// trying to used to wedge the repair forever. Leave it alone and use one
	// of a bounded set of alternate slots beside it instead.
	if slotOwner, slotOwnerErr := windowsPathOwnerNoFollow(quarantine); slotOwnerErr == nil &&
		slotOwner != nil && !slotOwner.Equals(target) {
		alternate, err := windowsManagedObstructionAlternateSlot(path, target)
		if err != nil {
			return err
		}
		managed.EmitResilienceEvent(managed.MarkerAccept, map[string]string{
			"sid":    windowsSIDString(target),
			"path":   quarantine,
			"reason": "quarantine_slot_reclaimed: slot owned by " + windowsSIDString(slotOwner) + " left in place; using " + filepath.Base(alternate),
		})
		quarantine = alternate
	}
	if err := removeWindowsTargetOwnedQuarantine(quarantine, target, false); err != nil {
		return fmt.Errorf(
			"enterprise hooks: bounded obstruction quarantine for %s is unavailable: %w",
			path,
			err,
		)
	}
	if err := os.Rename(path, quarantine); err != nil {
		return fmt.Errorf("enterprise hooks: quarantine target-owned obstruction %s: %w", path, err)
	}
	if !recreateDirectory {
		return nil
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		_ = os.Rename(quarantine, path)
		return fmt.Errorf("enterprise hooks: recreate canonical directory %s: %w", path, err)
	}
	if err := repairWindowsTargetOwnedPathDACLNoFollow(home, path, target, true); err != nil {
		_ = os.Remove(path)
		_ = os.Rename(quarantine, path)
		return fmt.Errorf("enterprise hooks: protect recreated canonical directory %s: %w", path, err)
	}
	if err := validateWindowsUserPathElement(path, target, true, true, true); err != nil {
		_ = os.Remove(path)
		_ = os.Rename(quarantine, path)
		return fmt.Errorf("enterprise hooks: verify recreated canonical directory %s: %w", path, err)
	}
	return nil
}

// removeWindowsTargetOwnedQuarantine purges the one bounded quarantine slot by
// handle. The implementation opens every child relative to an already-open
// parent with FILE_OPEN_REPARSE_POINT, so junctions are deleted as links and
// are never traversed. All deletion remains under the impersonated target
// token; LocalSystem is not allowed to recursively delete user-controlled
// paths with its process identity.
func removeWindowsTargetOwnedQuarantine(path string, target *windows.SID, allowNonEmpty bool) error {
	// allowNonEmpty is retained for the private call contract, but a non-empty
	// target-owned slot must now be recycled: leaving it in place lets a target
	// user permanently suppress every later repair.
	_ = allowNonEmpty
	return purgeWindowsTargetOwnedQuarantine(path, target)
}

// cleanupWindowsManagedObstructionQuarantine purges the canonical slot and
// every bounded alternate slot the target owns. A slot owned by anyone else
// is refused by the purge and left in place.
func cleanupWindowsManagedObstructionQuarantine(path string, target *windows.SID) {
	_ = removeWindowsTargetOwnedQuarantine(windowsManagedObstructionQuarantinePath(path), target, true)
	for index := 1; index <= windowsManagedObstructionAlternateSlots; index++ {
		_ = removeWindowsTargetOwnedQuarantine(windowsManagedObstructionAlternatePath(path, index), target, true)
	}
}

func cleanupWindowsGenericFootprintQuarantines(
	target windowsGenericManagedTarget,
	configPaths []string,
	footprint connector.AgentPaths,
) {
	paths := []string{target.dataDir, filepath.Join(target.dataDir, "hooks")}
	paths = append(paths, configPaths...)
	paths = append(paths, footprint.CreatedDirs...)
	paths = append(paths, footprint.PatchedFiles...)
	paths = append(paths, footprint.BackupFiles...)
	paths = append(paths, footprint.HookScripts...)
	paths = append(paths, footprint.GeneratedFiles...)
	paths = append(paths, footprint.GeneratedExecutables...)
	if files, err := windowsGenericManagedFilePaths(target, configPaths, footprint); err == nil {
		paths = append(paths, files...)
	}
	for _, path := range sortedUnique(paths) {
		cleanupWindowsManagedObstructionQuarantine(path, target.sid)
	}
}

func hardenWindowsGenericFootprint(target windowsGenericManagedTarget, configPaths []string, footprint connector.AgentPaths) error {
	dirs := append([]string{target.dataDir, filepath.Join(target.dataDir, "hooks")}, footprint.CreatedDirs...)
	for _, path := range sortedUnique(dirs) {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := prepareWindowsGenericPath(target.home, path, target.sid, true, true, true, "installed directory"); err != nil {
			return err
		}
	}
	files, err := windowsGenericManagedFilePaths(target, configPaths, footprint)
	if err != nil {
		return err
	}
	privatePlugins := windowsStandalonePrivatePluginPaths(target, configPaths)
	for _, path := range sortedUnique(files) {
		if windowsPrivatePluginPathSelected(privatePlugins, path) {
			// The whole-file plugin gets the managed plugin DACL, not the
			// generic footprint DACL: the latter grants Administrators write
			// authority the connector's custody checks refuse.
			if err := hardenWindowsPrivatePluginFile(target.home, path, target.sid); err != nil {
				return err
			}
			continue
		}
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := prepareWindowsGenericPath(target.home, path, target.sid, false, true, true, "installed file"); err != nil {
			return err
		}
	}
	return nil
}

// publishWindowsPluginScopedHookToken publishes the connector-scoped token
// sidecar an in-agent plugin connector (Amp, OpenCode) reads at event time.
// Their setup renders only the plugin, which names this sidecar; without it
// every tool call fails closed with "hook credential is unavailable". It runs
// under the target user's token before hardening, so the sidecar gets the
// managed footprint DACL like every other per-user token file.
func publishWindowsPluginScopedHookToken(target windowsGenericManagedTarget) error {
	if !connector.RequiresScopedHookToken(target.conn) {
		return nil
	}
	if err := publishEnterpriseHookAPIToken(target.dataDir, target.conn.Name(), target.setup.HookAPIToken); err != nil {
		return fmt.Errorf("enterprise hooks: publish connector-scoped hook token: %w", err)
	}
	return nil
}

func verifyWindowsGenericManagedTarget(ctx context.Context, target windowsGenericManagedTarget, configPaths []string, footprint connector.AgentPaths, attestSession bool) error {
	if err := prepareWindowsGenericFootprint(target, configPaths, footprint, false); err != nil {
		return err
	}
	present, err := connector.OwnedHooksPresentContext(ctx, target.conn, target.setup)
	if err != nil {
		return fmt.Errorf("enterprise hooks: connector %s hook verification failed: %w", target.conn.Name(), err)
	}
	if !present {
		return fmt.Errorf("enterprise hooks: connector %s hook verification failed: canonical hook matrix is absent: %s", target.conn.Name(), ownedHookAbsentDetail(target.conn, target.setup))
	}
	if err := verifyWindowsStandalonePluginRender(target); err != nil {
		return err
	}
	if err := connector.ValidateManagedHookRuntimeState(target.dataDir, target.conn.Name(), target.setup.HookFailMode); err != nil {
		return fmt.Errorf("enterprise hooks: connector %s runtime sidecars are invalid: %w", target.conn.Name(), err)
	}
	// Every target reads its connector-scoped bearer from the per-user token
	// sidecar: the hook binary for hook connectors, the in-agent plugin at
	// event time for Amp and OpenCode.
	{
		tokenPath, err := connector.HookTokenFilePath(filepath.Join(target.dataDir, "hooks"), target.conn.Name())
		if err != nil {
			return err
		}
		tokenData, err := connector.ReadManagedHookRuntimeFile(
			tokenPath,
			"managed connector-scoped token",
			windowsEnterpriseTokenMaxBytes,
		)
		if err != nil {
			return fmt.Errorf("enterprise hooks: read per-user connector-scoped token: %w", err)
		}
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(string(tokenData))), []byte(target.setup.HookAPIToken)) != 1 {
			return fmt.Errorf("enterprise hooks: per-user connector-scoped token does not match the protected service token")
		}
	}
	lock, err := connector.LoadHookContractLockEntryForMode(
		target.dataDir,
		target.conn.Name(),
		true,
	)
	if err != nil {
		return fmt.Errorf("enterprise hooks: load managed hook contract: %w", err)
	}
	if lock.Connector != target.conn.Name() {
		return fmt.Errorf("enterprise hooks: connector %s hook contract lock is missing", target.conn.Name())
	}
	if err := connector.ValidateWindowsManagedHookContractGatewayServiceBinding(lock); err != nil {
		return fmt.Errorf(
			"enterprise hooks: connector %s managed gateway binding: %w",
			target.conn.Name(),
			err,
		)
	}
	current, err := connector.NewHookContractLockEntryForMode(
		target.setup,
		target.conn,
		version.Current().BinaryVersion,
		true,
	)
	if err != nil {
		return fmt.Errorf("enterprise hooks: digest managed hook runtime: %w", err)
	}
	if connector.HookContractLockDrifted(lock, current) {
		return fmt.Errorf("enterprise hooks: connector %s hook contract drift detected", target.conn.Name())
	}
	if strings.TrimSpace(lock.HookFailMode) != strings.TrimSpace(current.HookFailMode) {
		return fmt.Errorf("enterprise hooks: connector %s fail mode %q does not match configured mode %q", target.conn.Name(), lock.HookFailMode, current.HookFailMode)
	}
	if attestSession {
		if err := ManagedHermesSessionHomeAttestation("windows", target.conn.Name(), target.setup.ManagedEnterprise, target.setup.SecureClientHookDelivery); err != nil {
			return fmt.Errorf("enterprise hooks: connector %s cannot be verified: %w", target.conn.Name(), err)
		}
	}
	return nil
}

// windowsEnterpriseTargetRepairable reports whether this process can repair
// target in its user's session now: it runs as LocalSystem, as the guardian
// does, and the user is signed in. Replaced in tests.
var windowsEnterpriseTargetRepairable = func(target windowsGenericManagedTarget) bool {
	return target.sid != nil && RequireWindowsEnterpriseTargetSession(target.sid.String(), target.home) == nil
}

// verifyWindowsStandalonePluginRender compares a standalone per-user plugin
// (Amp, OpenCode), code the agent runs, with this release's render: after a
// package upgrade the plugin still carries its ownership markers and the
// digest recorded at its last write. The plugin can be reinstalled only in
// the user's session, so a difference is reported only while the guardian
// can do that (windowsEnterpriseTargetRepairable). Reported for a signed-out
// user, it failed every reconcile, which withholds enrollment publication for
// every other user, and the readiness check of the upgrade itself. The
// reconcile the user's sign-in starts re-renders the plugin.
func verifyWindowsStandalonePluginRender(target windowsGenericManagedTarget) error {
	if !windowsEnterpriseStandaloneProcess() || !windowsStandaloneInAgentPluginConnector(target.conn.Name()) {
		return nil
	}
	path, err := connector.ManagedPluginArtifactDrift(target.conn, target.setup)
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect connector %s managed plugin %s: %w", target.conn.Name(), path, err)
	}
	if path == "" || !windowsEnterpriseTargetRepairable(target) {
		return nil
	}
	return fmt.Errorf("enterprise hooks: connector %s managed plugin differs from the rendered template: %s", target.conn.Name(), path)
}

func platformWatchDirs(opts InstallOptions) ([]string, bool, error) {
	name := strings.ToLower(strings.TrimSpace(opts.ConnectorName))
	if name == "codex" {
		target, err := resolveWindowsGenericManagedTarget(opts)
		if err != nil {
			return nil, true, err
		}
		machineOpts, err := windowsCodexRequirementsOptionsResolver(
			target.hookExecutable,
			target.setup.APIAddr,
		)
		if err != nil {
			return nil, true, err
		}
		userDirs := []string{
			target.home,
			target.dataDir,
			filepath.Join(target.dataDir, "hooks"),
		}
		for _, dir := range userDirs {
			if err := prepareWindowsGenericPath(
				target.home,
				dir,
				target.sid,
				true,
				false,
				false,
				"Codex watch directory",
			); err != nil {
				return nil, true, err
			}
		}
		return sortedUnique(append(userDirs,
			filepath.Dir(machineOpts.RequirementsPath),
			filepath.Dir(machineOpts.OwnershipPath),
		)), true, nil
	}
	if name == "cursor" {
		target, err := resolveWindowsGenericManagedTarget(opts)
		if err != nil {
			return nil, true, err
		}
		cursorPaths, err := windowsCursorManagedPaths()
		if err != nil {
			return nil, true, err
		}
		userDirs := []string{
			target.home,
			target.dataDir,
			filepath.Join(target.dataDir, "hooks"),
		}
		for _, dir := range userDirs {
			if err := prepareWindowsGenericPath(
				target.home,
				dir,
				target.sid,
				true,
				false,
				false,
				"Cursor watch directory",
			); err != nil {
				return nil, true, err
			}
		}
		return sortedUnique(append(userDirs, cursorPaths.Root)), true, nil
	}
	if name != "claudecode" {
		target, err := resolveWindowsGenericManagedTarget(opts)
		if err != nil {
			return nil, true, err
		}
		dirs := map[string]struct{}{target.home: {}, target.dataDir: {}, filepath.Join(target.dataDir, "hooks"): {}}
		err = connector.WithUserHomeDir(target.home, func() error {
			for _, path := range connector.HookConfigPathsForConnector(target.conn, target.setup) {
				dirs[filepath.Dir(filepath.Clean(path))] = struct{}{}
			}
			if provider, ok := target.conn.(connector.AgentPathProvider); ok {
				footprint := provider.AgentPaths(target.setup)
				for _, path := range append(append(append(append([]string{}, footprint.PatchedFiles...), footprint.BackupFiles...), footprint.HookScripts...), footprint.GeneratedFiles...) {
					dirs[filepath.Dir(filepath.Clean(path))] = struct{}{}
				}
				for _, path := range footprint.CreatedDirs {
					dirs[filepath.Clean(path)] = struct{}{}
				}
			}
			return nil
		})
		if err != nil {
			return nil, true, err
		}
		out := make([]string, 0, len(dirs))
		for dir := range dirs {
			if err := prepareWindowsGenericPath(target.home, dir, target.sid, true, false, false, "watch directory"); err == nil {
				out = append(out, dir)
			}
		}
		if !secureClientHookDelivery() && windowsStandaloneRuntimeOnlyInstall(name) {
			policyPath, err := windowsRuntimeOnlyPolicyPath(name)
			if err != nil {
				return nil, true, err
			}
			out = append(out, filepath.Dir(policyPath))
		}
		return sortedUnique(out), true, nil
	}
	home, sid, err := validateWindowsEnterpriseHome(opts.UserHome, opts.OwnerSID)
	if err != nil {
		return nil, true, err
	}
	dataDir, err := resolveWindowsEnterpriseDataDir(home, opts.DataDir)
	if err != nil {
		return nil, true, err
	}
	if err := validateWindowsUserPathPrefix(home, dataDir, sid, true); err != nil {
		return nil, true, err
	}
	policyPath, err := windowsClaudeManagedPolicyPath()
	if err != nil {
		return nil, true, err
	}
	return sortedUnique([]string{home, dataDir, filepath.Join(dataDir, "hooks"), filepath.Dir(policyPath)}), true, nil
}

func platformWatchOwnedFiles(opts InstallOptions) (WatchOwnership, bool, error) {
	name := strings.ToLower(strings.TrimSpace(opts.ConnectorName))
	if secureClientHookDelivery() && name != "cursor" {
		return WatchOwnership{}, false, nil
	}
	if name == "claudecode" {
		home, sid, err := validateWindowsEnterpriseHome(opts.UserHome, opts.OwnerSID)
		if err != nil {
			return WatchOwnership{}, true, err
		}
		dataDir, err := resolveWindowsEnterpriseDataDir(home, opts.DataDir)
		if err != nil {
			return WatchOwnership{}, true, err
		}
		if err := validateWindowsUserPathPrefix(home, dataDir, sid, true); err != nil {
			return WatchOwnership{}, true, err
		}
		policyPath, err := windowsClaudeManagedPolicyPath()
		if err != nil {
			return WatchOwnership{}, true, err
		}
		hookDir := filepath.Join(dataDir, "hooks")
		files := []string{
			policyPath,
			filepath.Join(filepath.Dir(policyPath), windowsClaudeManagedStateFile),
			filepath.Join(hookDir, ".hookcfg.claudecode"),
			filepath.Join(hookDir, ".hook-claudecode.token"),
			filepath.Join(hookDir, "_hardening.sh"),
			filepath.Join(dataDir, "hook_contract_lock.json"),
			filepath.Join(dataDir, "hook_contract_lock.json.lock"),
		}
		files = append(files, connector.NewClaudeCodeConnector().HookScripts(connector.SetupOpts{DataDir: dataDir})...)
		return WatchOwnership{ExclusiveWriter: sortedUnique(files)}, true, nil
	}
	if name != "cursor" {
		return windowsGenericWatchOwnedFiles(opts)
	}
	target, err := resolveWindowsGenericManagedTarget(opts)
	if err != nil {
		return WatchOwnership{}, true, err
	}
	cursorPaths, err := windowsCursorManagedPaths()
	if err != nil {
		return WatchOwnership{}, true, err
	}
	hookDir := filepath.Join(target.dataDir, "hooks")
	return WatchOwnership{
		SharedWriter: []string{cursorPaths.Hooks},
		ExclusiveWriter: sortedUnique([]string{
			cursorPaths.Adapter,
			cursorPaths.State,
			cursorPaths.Receipt,
			filepath.Join(hookDir, ".hookcfg.cursor"),
			filepath.Join(hookDir, ".hook-cursor.token"),
			filepath.Join(target.dataDir, "hook_contract_lock.json"),
			filepath.Join(target.dataDir, "hook_contract_lock.json.lock"),
		}),
	}, true, nil
}

func windowsGenericWatchOwnedFiles(opts InstallOptions) (WatchOwnership, bool, error) {
	target, err := resolveWindowsGenericManagedTarget(opts)
	if err != nil {
		return WatchOwnership{}, true, err
	}
	exclusive := map[string]struct{}{}
	shared := map[string]struct{}{}
	addExclusive := func(path string) {
		if path = strings.TrimSpace(path); path != "" {
			path = filepath.Clean(path)
			exclusive[path] = struct{}{}
			delete(shared, path)
		}
	}
	addShared := func(path string) {
		if path = strings.TrimSpace(path); path != "" {
			path = filepath.Clean(path)
			if _, owned := exclusive[path]; !owned {
				shared[path] = struct{}{}
			}
		}
	}
	if target.conn.Name() == "codex" {
		for _, path := range windowsCodexRuntimePaths(target.dataDir) {
			switch filepath.Base(path) {
			case ".token", ".hookcfg", ".hookcfg.lock":
				continue
			}
			addExclusive(path)
		}
		machineOpts, err := windowsCodexRequirementsOptionsResolver(target.hookExecutable, target.setup.APIAddr)
		if err != nil {
			return WatchOwnership{}, true, err
		}
		addExclusive(machineOpts.RequirementsPath)
		addExclusive(machineOpts.OwnershipPath)
		addExclusive(machineOpts.ManagedStatePath)
		return WatchOwnership{ExclusiveWriter: sortedMapKeys(exclusive)}, true, nil
	}
	if windowsStandaloneRuntimeOnlyInstall(target.conn.Name()) {
		for _, path := range windowsRuntimeOnlyPaths(target.dataDir, target.conn.Name()) {
			switch filepath.Base(path) {
			case ".token", ".hookcfg", ".hookcfg.lock":
				continue
			}
			addExclusive(path)
		}
		policyPath, err := windowsRuntimeOnlyPolicyPath(target.conn.Name())
		if err != nil {
			return WatchOwnership{}, true, err
		}
		addExclusive(policyPath)
		return WatchOwnership{ExclusiveWriter: sortedMapKeys(exclusive)}, true, nil
	}
	err = connector.WithUserHomeDir(target.home, func() error {
		plugins := map[string]struct{}{}
		for _, path := range connector.ManagedPluginArtifacts(target.conn, target.setup) {
			plugins[filepath.Clean(path)] = struct{}{}
		}
		addConfig := func(path string) {
			if _, plugin := plugins[filepath.Clean(path)]; plugin {
				addExclusive(path)
			} else {
				addShared(path)
			}
		}
		for _, path := range connector.HookConfigPathsForConnector(target.conn, target.setup) {
			addConfig(path)
		}
		if provider, ok := target.conn.(connector.AgentPathProvider); ok {
			footprint := provider.AgentPaths(target.setup)
			for _, path := range footprint.PatchedFiles {
				addConfig(path)
			}
			for _, paths := range [][]string{footprint.BackupFiles, footprint.HookScripts, footprint.GeneratedFiles, footprint.GeneratedExecutables} {
				for _, path := range paths {
					addExclusive(path)
				}
			}
		}
		sidecars, sidecarErr := hookSidecarFiles(target.dataDir, target.conn.Name())
		if sidecarErr != nil {
			return sidecarErr
		}
		for _, path := range sidecars {
			switch filepath.Base(path) {
			case ".token", ".hookcfg":
				continue
			}
			addExclusive(path)
		}
		for path := range plugins {
			addExclusive(path)
		}
		return nil
	})
	if err != nil {
		return WatchOwnership{}, true, err
	}
	hookDir := filepath.Join(target.dataDir, "hooks")
	addExclusive(filepath.Join(hookDir, ".hookcfg."+target.conn.Name()))
	contractPath := filepath.Join(target.dataDir, "hook_contract_lock.json")
	addExclusive(contractPath)
	addExclusive(contractPath + ".lock")
	return WatchOwnership{ExclusiveWriter: sortedMapKeys(exclusive), SharedWriter: sortedMapKeys(shared)}, true, nil
}

func resolveWindowsEnterpriseDataDir(home, raw string) (string, error) {
	canonical, err := filepath.Abs(filepath.Join(home, ".defenseclaw"))
	if err != nil {
		return "", fmt.Errorf("enterprise hooks: resolve canonical data dir: %w", err)
	}
	canonical = filepath.Clean(canonical)
	configured := strings.TrimSpace(raw)
	if configured == "" {
		return canonical, nil
	}
	configured, err = filepath.Abs(configured)
	if err != nil {
		return "", fmt.Errorf("enterprise hooks: resolve data dir: %w", err)
	}
	configured = filepath.Clean(configured)
	if !sameWindowsEnterprisePath(configured, canonical) {
		return "", fmt.Errorf("enterprise hooks: native Windows managed runtime must use canonical per-user data dir %s, got %s", canonical, configured)
	}
	return canonical, nil
}

func platformRemoveManagedPolicy(ctx context.Context, opts InstallOptions) error {
	if err := windowsEnterpriseAdministratorCheck(); err != nil {
		return err
	}
	// Resolve the target SID from either OwnerSID or (for Claude Code
	// only) UserHome BEFORE locking, so a UserHome-only request cannot
	// bypass the machine-wide per-SID lock. Serializes managed-policy
	// removal against enterprise-hook install/reconcile transactions
	// via the same named mutex.
	trimmedSID := strings.TrimSpace(opts.OwnerSID)
	var claudeTargetSID *windows.SID
	if strings.EqualFold(strings.TrimSpace(opts.ConnectorName), "claudecode") {
		var err error
		if strings.TrimSpace(opts.UserHome) != "" {
			_, claudeTargetSID, err = validateWindowsEnterpriseHome(
				opts.UserHome, opts.OwnerSID,
			)
		} else {
			claudeTargetSID, err = validateWindowsEnterpriseTargetSID(opts.OwnerSID)
		}
		if err != nil {
			return err
		}
	}
	// Prefer the pre-resolved Claude target SID when only UserHome was
	// supplied — otherwise fall back to the trimmed opts.OwnerSID for
	// non-Claude connectors that reject empty OwnerSID downstream.
	lockKey := trimmedSID
	if lockKey == "" && claudeTargetSID != nil {
		lockKey = claudeTargetSID.String()
	}
	if lockKey != "" {
		unlock, err := lockWindowsUserRuntimeTransaction(lockKey)
		if err != nil {
			return err
		}
		defer unlock()
	}
	// A removed Claude Code or Codex target gets its own agent values back
	// (route-only render; best effort, as the target) only after its
	// removal succeeded (restoreWindowsRouteOnlyAfterRemoval).
	if strings.EqualFold(strings.TrimSpace(opts.ConnectorName), "claudecode") {
		if err := removeWindowsClaudeManagedPolicyTarget(claudeTargetSID); err != nil {
			return err
		}
		restoreWindowsRouteOnlyAfterRemoval(opts)
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(opts.ConnectorName), "codex") {
		if err := windowsEnterpriseMutationIdentityCheck(); err != nil {
			return err
		}
		targetSID, err := validateWindowsEnterpriseTargetSID(opts.OwnerSID)
		if err != nil {
			return err
		}
		hookExecutable, err := windowsEnterpriseHookExecutable()
		if err != nil {
			return err
		}
		machineOpts, err := windowsCodexRequirementsOptionsResolver(
			filepath.Clean(hookExecutable),
			strings.TrimSpace(opts.APIAddr),
		)
		if err != nil {
			return err
		}
		_ = ctx
		if err := connector.RemoveWindowsCodexManagedRuntimeTarget(
			machineOpts,
			targetSID.String(),
		); err != nil {
			return err
		}
		restoreWindowsRouteOnlyAfterRemoval(opts)
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(opts.ConnectorName), "cursor") {
		if err := windowsEnterpriseMutationIdentityCheck(); err != nil {
			return err
		}
		targetSID, err := validateWindowsEnterpriseTargetSID(opts.OwnerSID)
		if err != nil {
			return err
		}
		return removeWindowsCursorManagedPolicyTarget(targetSID)
	}
	if err := windowsEnterpriseMutationIdentityCheck(); err != nil {
		return err
	}
	if name := strings.ToLower(strings.TrimSpace(opts.ConnectorName)); windowsStandaloneRuntimeOnlyConnector(name) {
		reg := opts.Registry
		if reg == nil {
			reg = newWindowsEnterpriseConnectorRegistry()
		}
		conn, ok := reg.Get(name)
		if !ok {
			return fmt.Errorf("enterprise hooks: unknown connector %q", name)
		}
		if err := windowsEnterpriseConnectorCertification(name, conn); err != nil {
			return err
		}
		return removeWindowsRuntimeOnlyManagedRuntime(ctx, opts, conn)
	}
	return removeWindowsGenericManagedRuntime(ctx, opts)
}

func removeWindowsGenericManagedRuntime(ctx context.Context, opts InstallOptions) error {
	name := strings.ToLower(strings.TrimSpace(opts.ConnectorName))
	if name == "" {
		return fmt.Errorf("enterprise hooks: connector is required")
	}
	reg := opts.Registry
	if reg == nil {
		reg = newWindowsEnterpriseConnectorRegistry()
	}
	conn, ok := reg.Get(name)
	if !ok {
		return fmt.Errorf("enterprise hooks: unknown connector %q", name)
	}
	if err := windowsEnterpriseConnectorCertification(name, conn); err != nil {
		return err
	}
	if connector.IsProxyConnector(conn.Name()) || !connector.OwnsManagedHookRuntime(conn) {
		return fmt.Errorf("enterprise hooks: connector %q does not own a removable managed hook runtime", conn.Name())
	}
	targetSID, err := validateWindowsEnterpriseTargetSID(opts.OwnerSID)
	if err != nil {
		return err
	}
	// Removal renders the connector's hook command the way install did, so
	// a command that names the hook binary (Hermes' direct hook) is found
	// and removed. Only hook-binary connectors need the binary to exist.
	hookExecutable, hookExecutableErr := windowsEnterpriseHookExecutable()
	if hookExecutableErr == nil {
		hookExecutable = filepath.Clean(hookExecutable)
	} else {
		hookExecutable = ""
	}
	if hookBinary, perUser := windowsStandalonePerUserConnector(conn.Name()); perUser && hookBinary {
		home, verifiedSID, err := validateWindowsEnterpriseHome(opts.UserHome, opts.OwnerSID)
		if err != nil {
			return err
		}
		if !verifiedSID.Equals(targetSID) {
			return fmt.Errorf("enterprise hooks: target profile SID changed before managed revocation")
		}
		dataDir, err := resolveWindowsEnterpriseDataDir(home, opts.DataDir)
		if err != nil {
			return err
		}
		if hookExecutableErr != nil {
			return hookExecutableErr
		}
		// Revoke the machine enrollment first: from here the SID's hook fails
		// closed as unregistered even if the per-user teardown below fails.
		if err := revokeWindowsPerUserManagedRegistration(
			conn.Name(),
			targetSID,
			dataDir,
			hookExecutable,
		); err != nil {
			return err
		}
	}
	return windowsEnterpriseTargetImpersonation(targetSID, opts.UserHome, func() error {
		home, verifiedSID, err := validateWindowsEnterpriseHome(opts.UserHome, opts.OwnerSID)
		if err != nil {
			return err
		}
		if !verifiedSID.Equals(targetSID) {
			return fmt.Errorf("enterprise hooks: target profile SID changed before impersonated removal")
		}
		dataDir, err := resolveWindowsEnterpriseDataDir(home, opts.DataDir)
		if err != nil {
			return err
		}
		setup := connector.SetupOpts{
			DataDir:           dataDir,
			ManagedEnterprise: true,
			HookExecutable:    hookExecutable,
		}
		if err := validateWindowsEnterpriseImpersonationSetup(setup); err != nil {
			return err
		}
		return connector.WithUserHomeDir(home, func() error {
			configPaths := connector.HookConfigPathsForConnector(conn, setup)
			footprint := connector.AgentPaths{}
			if provider, ok := conn.(connector.AgentPathProvider); ok {
				footprint = provider.AgentPaths(setup)
			}
			target := windowsGenericManagedTarget{
				home:    home,
				dataDir: dataDir,
				sid:     targetSID,
				conn:    conn,
				setup:   setup,
			}
			if err := validateWindowsGenericRemovalFootprint(target, configPaths, footprint); err != nil {
				return err
			}
			if err := teardownWindowsGenericManagedTarget(ctx, target, configPaths, footprint); err != nil {
				return err
			}
			// A user who deleted the DefenseClaw data directory has no hook
			// contract left to clear; the registration above is what mattered.
			if _, statErr := os.Lstat(dataDir); errors.Is(statErr, os.ErrNotExist) {
				return nil
			}
			if err := connector.ClearHookContractLockEntryForMode(dataDir, conn.Name(), true); err != nil {
				return fmt.Errorf("enterprise hooks: clear connector %s hook contract lock: %w", conn.Name(), err)
			}
			return nil
		})
	})
}

// teardownWindowsGenericManagedTarget runs the connector's teardown under the
// caller's target impersonation. A standalone per-user connector's teardown,
// like its setup, re-protects directories the guardian hardened, whose DACL
// denies the owner WRITE_DAC, so they get the owner-private setup shape for
// the teardown and the managed DACL back afterwards. A per-user teardown that
// returns but leaves DefenseClaw's registration in the user's agent
// configuration fails, so the uninstall names it instead of counting it as
// removed.
func teardownWindowsGenericManagedTarget(
	ctx context.Context,
	target windowsGenericManagedTarget,
	configPaths []string,
	footprint connector.AgentPaths,
) (teardownErr error) {
	name := target.conn.Name()
	_, perUser := windowsStandalonePerUserConnector(name)
	if perUser {
		// Runs after the restore below (GAP-1985).
		defer clearWindowsSetupRelaxMarkerAsService(name, target.sid)
		relaxed, err := relaxWindowsStandalonePerUserFootprintForSetupAsService(target, configPaths, footprint)
		defer func() {
			restore := windowsRelaxedPathsToRestoreAfterTeardown(target.dataDir, relaxed, teardownErr == nil)
			if len(restore) == 0 {
				return
			}
			if restoreErr := restoreWindowsRelaxedPerUserDirectories(target, restore); restoreErr != nil {
				teardownErr = errors.Join(teardownErr, fmt.Errorf("enterprise hooks: restore the directories relaxed for teardown: %w", restoreErr))
			}
		}()
		if err != nil {
			return err
		}
	}
	if err := target.conn.Teardown(ctx, target.setup); err != nil {
		return fmt.Errorf("enterprise hooks: connector %s teardown failed under target SID %s: %w", name, target.sid, err)
	}
	if !perUser {
		return nil
	}
	remaining, kiroLeft, err := windowsStandalonePerUserRegistrationLeft(target.conn, target.setup, configPaths)
	if err != nil {
		return err
	}
	if kiroLeft != nil {
		return fmt.Errorf("enterprise hooks: connector %s teardown left DefenseClaw's registration: %w", name, kiroLeft)
	}
	if len(remaining) != 0 {
		return fmt.Errorf("enterprise hooks: connector %s teardown left DefenseClaw's registration in %s", name, strings.Join(remaining, ", "))
	}
	return returnWindowsStandalonePatchedFilesToOwner(target, configPaths, footprint)
}

// windowsRelaxedPathsToRestoreAfterTeardown returns the paths relaxed for a
// per-user connector teardown that get the managed DACL back afterwards. A
// failed teardown leaves the connector managed, so all of them do. After a
// completed one the guardian no longer manages the agent's own folders, and
// hardening them again left the read-only OWNER RIGHTS entry behind after an
// uninstall: a later per-user install could not protect %APPDATA%\devin and
// its mcp set failed (GAP-1243). Those stay owner-private; only what lies in
// the DefenseClaw data directory is hardened again.
func windowsRelaxedPathsToRestoreAfterTeardown(dataDir string, relaxed []string, tornDown bool) []string {
	if !tornDown {
		return relaxed
	}
	var restore []string
	for _, path := range relaxed {
		if sameWindowsEnterprisePath(dataDir, path) || windowsPathWithin(dataDir, path) {
			restore = append(restore, path)
		}
	}
	return restore
}

// windowsStandalonePerUserRegistrationLeft reads what of DefenseClaw's
// registration for a standalone per-user connector is still in the user's
// agent configuration: the remaining files or entries, or Kiro's own
// VerifyClean failure. It only reads.
func windowsStandalonePerUserRegistrationLeft(
	conn connector.Connector,
	setup connector.SetupOpts,
	configPaths []string,
) (remaining []string, kiroLeft error, err error) {
	name := conn.Name()
	if windowsStandaloneInAgentPluginConnector(name) {
		// DefenseClaw's whole-file plugin is its registration.
		for _, path := range configPaths {
			if _, err := os.Lstat(path); err == nil {
				remaining = append(remaining, path)
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, nil, fmt.Errorf("enterprise hooks: inspect connector %s plugin %s after teardown: %w", name, path, err)
			}
		}
	} else if name == "kiro" {
		// Kiro's Windows hook command carries the hook binary inside an
		// encoded PowerShell bridge, which the generic command needles
		// cannot find; its own check reads every file it registers in.
		kiroLeft = conn.VerifyClean(setup)
	} else {
		var err error
		if remaining, err = connector.OwnedHookConfigReferences(conn, setup); err != nil {
			return nil, nil, fmt.Errorf("enterprise hooks: inspect connector %s hook config after teardown: %w", name, err)
		}
		// Antigravity entries are DefenseClaw's by their outer key, also when
		// they run a command this release no longer renders.
		if name == "antigravity" && len(remaining) == 0 {
			for _, path := range configPaths {
				owned, err := connector.AntigravityHooksHoldOwnedEntries(path)
				if err != nil {
					return nil, nil, fmt.Errorf("enterprise hooks: inspect connector %s hook config after teardown: %w", name, err)
				}
				if owned {
					remaining = append(remaining, path)
				}
			}
		}
	}
	return remaining, kiroLeft, nil
}

// WindowsStandalonePerUserRegistrationPresent reports whether DefenseClaw's
// registration for a standalone per-user connector is still in the user's
// agent configuration. It reads as the calling service, without the user's
// session, so an uninstall can skip a disconnected user who has nothing left
// to remove instead of reporting that user as pending (GAP-2023). An error
// means it could not tell.
func WindowsStandalonePerUserRegistrationPresent(opts InstallOptions) (bool, error) {
	name := strings.ToLower(strings.TrimSpace(opts.ConnectorName))
	if _, perUser := windowsStandalonePerUserConnector(name); !perUser {
		return false, fmt.Errorf("enterprise hooks: connector %q is not a standalone per-user connector", name)
	}
	reg := opts.Registry
	if reg == nil {
		reg = newWindowsEnterpriseConnectorRegistry()
	}
	conn, ok := reg.Get(name)
	if !ok {
		return false, fmt.Errorf("enterprise hooks: unknown connector %q", name)
	}
	if err := windowsEnterpriseConnectorCertification(name, conn); err != nil {
		return false, err
	}
	home, _, err := validateWindowsEnterpriseHome(opts.UserHome, opts.OwnerSID)
	if err != nil {
		return false, err
	}
	dataDir, err := resolveWindowsEnterpriseDataDir(home, opts.DataDir)
	if err != nil {
		return false, err
	}
	// The hook command names the hook binary; without it the check could
	// miss a registration.
	hookExecutable, err := windowsEnterpriseHookExecutable()
	if err != nil {
		return false, err
	}
	setup := connector.SetupOpts{DataDir: dataDir, ManagedEnterprise: true, HookExecutable: filepath.Clean(hookExecutable)}
	var remaining []string
	var kiroLeft error
	err = connector.WithUserHomeDir(home, func() error {
		var err error
		remaining, kiroLeft, err = windowsStandalonePerUserRegistrationLeft(conn, setup, connector.HookConfigPathsForConnector(conn, setup))
		return err
	})
	if err != nil {
		return false, err
	}
	return len(remaining) != 0 || kiroLeft != nil, nil
}

func validateWindowsGenericRemovalFootprint(
	target windowsGenericManagedTarget,
	configPaths []string,
	footprint connector.AgentPaths,
) error {
	for _, path := range sortedUnique(append([]string{target.dataDir, filepath.Join(target.dataDir, "hooks")}, footprint.CreatedDirs...)) {
		if err := prepareWindowsGenericPath(target.home, path, target.sid, true, false, false, "removal directory"); err != nil {
			return err
		}
	}
	files, err := windowsGenericManagedFilePaths(target, configPaths, footprint)
	if err != nil {
		return err
	}
	for _, path := range sortedUnique(files) {
		if err := prepareWindowsGenericPath(target.home, path, target.sid, false, false, false, "removal file"); err != nil {
			return err
		}
	}
	return nil
}

func requireWindowsEnterpriseAdministrator() error {
	if privileged, _ := CurrentWindowsTokenAdminFacts().ElevatedOrSystem(); privileged {
		return nil
	}
	return fmt.Errorf("enterprise hooks: native Windows managed policy install requires an elevated administrator or LocalSystem token")
}

func newWindowsEnterpriseConnectorRegistry() *connector.Registry {
	registry := connector.NewRegistry()
	registry.RegisterBuiltin(connector.NewCodexConnector())
	registry.RegisterBuiltin(connector.NewClaudeCodeConnector())
	registry.RegisterBuiltin(connector.NewCursorConnector())
	RegisterWindowsStandalonePerUserConnectors(registry)
	return registry
}

// certifyWindowsEnterpriseConnector is deliberately a concrete-type allowlist,
// not a name or capability check. A plugin can claim "codex" while running
// arbitrary code from Setup, Teardown, or an optional provider callback.
func certifyWindowsEnterpriseConnector(name string, conn connector.Connector) error {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "codex":
		if _, ok := conn.(*connector.CodexConnector); !ok {
			return fmt.Errorf("enterprise hooks: connector %q is not the certified built-in Windows implementation", name)
		}
	case "claudecode":
		if _, ok := conn.(*connector.ClaudeCodeConnector); !ok {
			return fmt.Errorf("enterprise hooks: connector %q is not the certified built-in Windows implementation", name)
		}
	case "cursor":
		if !connector.IsBuiltinCursorConnector(conn) {
			return fmt.Errorf("enterprise hooks: connector %q is not the certified built-in Windows implementation", name)
		}
	default:
		if _, perUser := windowsStandalonePerUserConnector(name); perUser {
			return certifyWindowsStandalonePerUserConnector(strings.ToLower(strings.TrimSpace(name)), conn)
		}
		if reason := WindowsEnterpriseRefusedConnectorReason(name); reason != "" {
			return fmt.Errorf("enterprise hooks: connector %q is refused on native Windows: %s", name, reason)
		}
		return fmt.Errorf("enterprise hooks: connector %q is not certified for native Windows enterprise callbacks", name)
	}
	return nil
}

func validateWindowsEnterpriseImpersonationSetup(setup connector.SetupOpts) error {
	if !setup.ManagedEnterprise {
		return fmt.Errorf("enterprise hooks: Windows enterprise connector callback is missing managed mode")
	}
	if strings.TrimSpace(setup.AgentExecutable) != "" {
		return fmt.Errorf("enterprise hooks: Windows enterprise connector callbacks may not launch a target-user agent executable")
	}
	if setup.InstallCodeGuard {
		return fmt.Errorf("enterprise hooks: Windows enterprise connector callbacks may not install CodeGuard plugins")
	}
	if setup.Interactive {
		return fmt.Errorf("enterprise hooks: Windows enterprise connector callbacks may not be interactive")
	}
	return nil
}

// requireWindowsEnterpriseAgentVersion requires explicit version evidence.
// The runtime-only (Copilot and standalone runtime-only) install path always
// requires it, because its machine policy is rendered per recorded agent
// version. Codex, Claude Code, Cursor and the generic per-user runtime require
// it outside Secure Client only; Secure Client installs without version
// evidence (#1163).
func requireWindowsEnterpriseAgentVersion(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("enterprise hooks: native Windows managed target requires explicit agent_version")
	}
	return nil
}

// defaultWindowsEnterpriseHookExecutable is the hook image every managed
// hook config of this install names (GAP-0751): the launch image
// <bin>\hooks\<d16>\defenseclaw-hook.exe of the running gateway's bin once
// Setup staged it, else the transition image <bin>\defenseclaw-hook.exe (a
// 1.0.9 layout, Secure Client). A hook process that asks gets its own image
// path as before, so no hook start reads an image to answer.
func defaultWindowsEnterpriseHookExecutable() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("enterprise hooks: resolve gateway executable: %w", err)
	}
	bin := filepath.Dir(executable)
	path := filepath.Join(bin, "defenseclaw-hook.exe")
	if !strings.EqualFold(filepath.Base(executable), winpath.EnterpriseHookImageName) {
		path = winpath.EnterpriseHookLaunchPath(bin)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("enterprise hooks: inspect sibling native hook executable %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("enterprise hooks: native hook executable is not a regular file: %s", path)
	}
	return filepath.Clean(path), nil
}

func validateWindowsEnterpriseHome(raw, rawSID string) (string, *windows.SID, error) {
	home := strings.TrimSpace(raw)
	if home == "" {
		return "", nil, fmt.Errorf("enterprise hooks: user home is required")
	}
	abs, err := filepath.Abs(home)
	if err != nil {
		return "", nil, fmt.Errorf("enterprise hooks: resolve user home: %w", err)
	}
	home = filepath.Clean(abs)
	info, err := os.Lstat(home)
	if errors.Is(err, os.ErrNotExist) {
		// Name the cause, not the raw Win32 lookup error (GAP-1940).
		return "", nil, fmt.Errorf("enterprise hooks: user home %s no longer exists: the account was deleted or its profile folder removed; Setup /repair or /ensure prunes its rows, and the hook enumerator drops them at its next pass (%w)", home, os.ErrNotExist)
	}
	if err != nil {
		return "", nil, fmt.Errorf("enterprise hooks: inspect user home %s: %w", home, err)
	}
	if !info.IsDir() {
		return "", nil, fmt.Errorf("enterprise hooks: user home is not a directory: %s", home)
	}
	owner, err := windowsPathOwner(home)
	if err != nil {
		return "", nil, fmt.Errorf("enterprise hooks: inspect user home owner: %w", err)
	}
	target := owner
	if strings.TrimSpace(rawSID) != "" {
		target, err = windows.StringToSid(strings.TrimSpace(rawSID))
		if err != nil {
			return "", nil, fmt.Errorf("enterprise hooks: parse target user SID: %w", err)
		}
	}
	if target == nil || windowsEnterpriseSystemIdentity(target) {
		return "", nil, fmt.Errorf("enterprise hooks: refusing non-interactive target SID %s", windowsSIDString(target))
	}
	if err := validateWindowsEnterpriseHomeAnchor(home, target); err != nil {
		return "", nil, err
	}
	return home, target, nil
}

// ValidateWindowsEnterpriseHome pins a recorded profile to its owner SID for
// a LocalSystem cleanup that does not need the user's active logon session.
func ValidateWindowsEnterpriseHome(home, sid string) (string, error) {
	verified, _, err := validateWindowsEnterpriseHome(home, sid)
	return verified, err
}

// validateWindowsEnterpriseHomeAnchor treats the profile root as an identity
// and no-reparse anchor only. Its DACL is owned by Windows/profile-management
// policy and may legitimately contain inherited AppContainer, OneDrive, or
// enterprise principals. The guardian canonicalizes only exact managed
// descendants; it must never replace the whole profile DACL.
func validateWindowsEnterpriseHomeAnchor(home string, target *windows.SID) error {
	if err := validateWindowsEnterpriseProfileVolume(home); err != nil {
		return err
	}
	info, err := os.Lstat(home)
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect user home anchor %s: %w", home, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("enterprise hooks: user home anchor is not a regular directory: %s", home)
	}
	ptr, err := winpath.UTF16Ptr(home)
	if err != nil {
		return err
	}
	attributes, err := windows.GetFileAttributes(ptr)
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect user home anchor attributes: %w", err)
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && !windowsPathHasHarmlessReparseTag(home) {
		return fmt.Errorf("enterprise hooks: user home anchor is a reparse point: %s", home)
	}
	owner, err := windowsPathOwnerNoFollow(home)
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect user home anchor owner: %w", err)
	}
	if !windowsEnterpriseProfileAnchorOwner(owner, target) {
		return fmt.Errorf(
			"enterprise hooks: user home anchor owner SID %s is not target or a trusted profile-management principal for target SID %s",
			windowsSIDString(owner),
			windowsSIDString(target),
		)
	}
	return rejectWindowsReparseChain(home)
}

func windowsEnterpriseProfileAnchorOwner(owner, target *windows.SID) bool {
	return owner != nil && target != nil && (owner.Equals(target) || windowsEnterpriseAdminIdentity(owner))
}

func validateWindowsEnterpriseProfileVolume(home string) error {
	identity, err := winpath.ValidateFixedNTFSMountedPath(home)
	if err != nil {
		return fmt.Errorf("enterprise hooks: user home is not on a trusted mount-manager NTFS drive: %w", err)
	}
	volume := strings.TrimSuffix(identity.DriveRoot, `\`)
	extended, err := winpath.Extended(home)
	if err != nil {
		return err
	}
	ptr, err := windows.UTF16PtrFromString(extended)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(
		ptr,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("enterprise hooks: open user home volume anchor: %w", err)
	}
	defer windows.CloseHandle(handle)
	fileSystem := make([]uint16, 32)
	if err := windows.GetVolumeInformationByHandle(
		handle,
		nil,
		0,
		nil,
		nil,
		nil,
		&fileSystem[0],
		uint32(len(fileSystem)),
	); err != nil {
		return fmt.Errorf("enterprise hooks: inspect user home filesystem: %w", err)
	}
	if name := windows.UTF16ToString(fileSystem); !strings.EqualFold(name, "NTFS") {
		return fmt.Errorf("enterprise hooks: user home filesystem %q is not NTFS", name)
	}
	finalBuffer := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(handle, &finalBuffer[0], uint32(len(finalBuffer)), 0)
	if err != nil {
		return fmt.Errorf("enterprise hooks: resolve final user home volume path: %w", err)
	}
	if n == 0 || n >= uint32(len(finalBuffer)) {
		return fmt.Errorf("enterprise hooks: final user home volume path exceeds bounded buffer")
	}
	finalPath := windows.UTF16ToString(finalBuffer[:n])
	finalPath = strings.TrimPrefix(finalPath, `\\?\`)
	if strings.HasPrefix(finalPath, `UNC\`) ||
		!strings.EqualFold(filepath.VolumeName(finalPath), volume) {
		return fmt.Errorf("enterprise hooks: user home drive is mapped, substituted, or resolves to another volume: %s", home)
	}
	return nil
}

func validateWindowsEnterpriseTargetSID(raw string) (*windows.SID, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("enterprise hooks: target user SID is required when the user profile is unavailable")
	}
	sid, err := windows.StringToSid(raw)
	if err != nil {
		return nil, fmt.Errorf("enterprise hooks: parse target user SID: %w", err)
	}
	if windowsEnterpriseSystemIdentity(sid) {
		return nil, fmt.Errorf("enterprise hooks: refusing non-interactive target SID %s", windowsSIDString(sid))
	}
	return sid, nil
}

func validateWindowsUserPathPrefix(home, path string, target *windows.SID, allowMissing bool) error {
	if err := validateWindowsEnterpriseProfileVolume(home); err != nil {
		return err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	abs = filepath.Clean(abs)
	if !pathInside(home, abs) {
		return fmt.Errorf("enterprise hooks: refusing path outside user home: %s", abs)
	}
	rel, err := filepath.Rel(home, abs)
	if err != nil {
		return err
	}
	current := filepath.Clean(home)
	if rel == "." {
		return nil
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		if _, err := os.Lstat(current); err != nil {
			if errors.Is(err, os.ErrNotExist) && allowMissing {
				return nil
			}
			return fmt.Errorf("enterprise hooks: inspect user path %s: %w", current, err)
		}
		if err := validateWindowsUserPathElement(current, target, true, true, false); err != nil {
			return err
		}
	}
	return nil
}

func validateWindowsUserPathElement(path string, target *windows.SID, wantDir, protectChildren, requireTargetOwner bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	ptr, err := winpath.UTF16Ptr(path)
	if err != nil {
		return err
	}
	attributes, err := windows.GetFileAttributes(ptr)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("enterprise hooks: symlinks, junctions, and reparse points are not allowed: %s", path)
	}
	if wantDir && !info.IsDir() {
		return fmt.Errorf("enterprise hooks: expected directory: %s", path)
	}
	if !wantDir && !info.Mode().IsRegular() {
		return fmt.Errorf("enterprise hooks: expected regular file: %s", path)
	}
	if !wantDir {
		if err := validateWindowsRegularFileSingleLink(path); err != nil {
			return err
		}
	}
	extended, err := winpath.Extended(path)
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(extended, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect Windows security descriptor for %s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if requireTargetOwner {
		if owner == nil {
			return fmt.Errorf("enterprise hooks: null owner on %s", path)
		}
		if !owner.Equals(target) {
			if !windowsEnterpriseAdminIdentity(owner) {
				return fmt.Errorf("enterprise hooks: owner SID %s does not match target SID %s on %s", windowsSIDString(owner), windowsSIDString(target), path)
			}
			// Bulldoze: a prior unsigned certification install done under an
			// elevated token (LocalSystem or BUILTIN\Administrators) can
			// leave per-user runtime files owned by that admin principal
			// instead of the target user SID. Trusted admin owners are
			// accepted here; the subsequent DACL repair transfers
			// ownership to the target SID. A foreign user SID (not in the
			// trusted admin set) stays fatal above.
			managed.EmitResilienceEvent(managed.MarkerAccept, map[string]string{
				"path":       path,
				"owner":      windowsSIDString(owner),
				"target_sid": windowsSIDString(target),
				"reason":     "admin-owned per-user runtime file accepted during trust check; subsequent DACL repair will transfer ownership",
			})
		}
	} else if owner == nil || (!owner.Equals(target) && !windowsEnterpriseAdminIdentity(owner)) {
		return fmt.Errorf("enterprise hooks: foreign owner SID %s on %s", windowsSIDString(owner), path)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("enterprise hooks: null or unreadable Windows DACL on %s", path)
	}
	if requireTargetOwner {
		return validateWindowsUserPathProtectionACL(path, sd, dacl, target, wantDir)
	}
	return rejectWindowsUserRuntimeWriteACEs(path, dacl, target, wantDir, protectChildren)
}

func validateWindowsRegularFileSingleLink(path string) error {
	extended, err := winpath.Extended(path)
	if err != nil {
		return err
	}
	ptr, err := windows.UTF16PtrFromString(extended)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(
		ptr,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("enterprise hooks: open managed regular file without following %s: %w", path, err)
	}
	defer windows.CloseHandle(handle)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return fmt.Errorf("enterprise hooks: inspect managed regular file link count %s: %w", path, err)
	}
	if info.NumberOfLinks != 1 {
		return fmt.Errorf(
			"enterprise hooks: %w (%s has %d links)",
			errWindowsManagedHardlink,
			path,
			info.NumberOfLinks,
		)
	}
	return nil
}

type windowsUserPathCanonicalACE struct {
	sid         *windows.SID
	mask        windows.ACCESS_MASK
	inheritance uint32
}

type windowsUserPathAppliedACE struct {
	sid   *windows.SID
	mask  windows.ACCESS_MASK
	flags uint8
}

func windowsUserPathCanonicalACEs(target *windows.SID, directory bool) ([]windowsUserPathCanonicalACE, error) {
	ownerRights, err := windows.CreateWellKnownSid(windows.WinCreatorOwnerRightsSid)
	if err != nil {
		return nil, err
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, err
	}
	administrators, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	inheritance := uint32(windows.NO_INHERITANCE)
	if directory {
		inheritance = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	const fileDeleteChild windows.ACCESS_MASK = 0x00000040
	targetMask := windows.ACCESS_MASK(
		windows.GENERIC_READ |
			windows.GENERIC_WRITE |
			windows.GENERIC_EXECUTE |
			windows.DELETE,
	)
	if directory {
		targetMask |= fileDeleteChild
	}
	return []windowsUserPathCanonicalACE{
		// Any OWNER RIGHTS ACE suppresses the owner's implicit WRITE_DAC.
		// Keeping only READ_CONTROL prevents an owner from granting itself
		// WRITE_OWNER and transferring a managed object to an enabled group.
		// It is deliberately not inherited: a newly created target-owned child
		// needs its one-time implicit WRITE_DAC so the impersonated target can
		// apply the protected canonical child DACL immediately.
		{sid: ownerRights, mask: windows.READ_CONTROL, inheritance: windows.NO_INHERITANCE},
		{sid: target, mask: targetMask, inheritance: inheritance},
		{sid: system, mask: windows.GENERIC_ALL, inheritance: inheritance},
		{sid: administrators, mask: windows.GENERIC_ALL, inheritance: inheritance},
	}, nil
}

func windowsUserPathAppliedCanonicalACEs(target *windows.SID, directory bool) ([]windowsUserPathAppliedACE, error) {
	canonical, err := windowsUserPathCanonicalACEs(target, directory)
	if err != nil {
		return nil, err
	}
	out := make([]windowsUserPathAppliedACE, 0, len(canonical)*2)
	for _, item := range canonical {
		out = append(out, windowsUserPathAppliedACE{
			sid:  item.sid,
			mask: mapWindowsUserPathGenericMask(item.mask),
		})
		if item.inheritance != windows.NO_INHERITANCE {
			out = append(out, windowsUserPathAppliedACE{
				sid:   item.sid,
				mask:  item.mask,
				flags: uint8(item.inheritance) | windows.INHERIT_ONLY_ACE,
			})
		}
	}
	return out, nil
}

func mapWindowsUserPathGenericMask(mask windows.ACCESS_MASK) windows.ACCESS_MASK {
	mapped := mask
	if mask&windows.GENERIC_ALL != 0 {
		mapped &^= windows.GENERIC_ALL
		mapped |= windows.ACCESS_MASK(0x001f01ff) // FILE_ALL_ACCESS
	}
	if mask&windows.GENERIC_READ != 0 {
		mapped &^= windows.GENERIC_READ
		mapped |= windows.FILE_GENERIC_READ
	}
	if mask&windows.GENERIC_WRITE != 0 {
		mapped &^= windows.GENERIC_WRITE
		mapped |= windows.FILE_GENERIC_WRITE
	}
	if mask&windows.GENERIC_EXECUTE != 0 {
		mapped &^= windows.GENERIC_EXECUTE
		mapped |= windows.FILE_GENERIC_EXECUTE
	}
	return mapped
}

// validateWindowsUserPathProtectionACL requires the canonical protected DACL
// of a managed path. A profile's .defenseclaw folder and its hooks child may
// also carry read-only grants of other products (windowsReadOnlyExtraACE, for
// example Codex's sandbox group); DEFENSECLAW_MANAGED_TRUST_STRICT_ANCESTORS=1
// refuses them too.
func validateWindowsUserPathProtectionACL(
	path string,
	sd *windows.SECURITY_DESCRIPTOR,
	dacl *windows.ACL,
	target *windows.SID,
	directory bool,
) error {
	_, err := inspectWindowsUserPathProtectionACL(
		path, sd, dacl, target, directory,
		windowsReadOnlyExtraACEsTolerated(path, directory),
	)
	return err
}

// inspectWindowsUserPathProtectionACL is validateWindowsUserPathProtectionACL
// with an explicit read-only tolerance. It returns the principals of the
// tolerated read-only extra grants.
func inspectWindowsUserPathProtectionACL(
	path string,
	sd *windows.SECURITY_DESCRIPTOR,
	dacl *windows.ACL,
	target *windows.SID,
	directory bool,
	tolerateReadOnly bool,
) ([]*windows.SID, error) {
	control, _, err := sd.Control()
	if err != nil {
		return nil, fmt.Errorf("enterprise hooks: inspect Windows DACL control for %s: %w", path, err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return nil, fmt.Errorf("enterprise hooks: managed Windows DACL is not protected on %s", path)
	}
	if dacl == nil || target == nil {
		return nil, fmt.Errorf("enterprise hooks: null Windows DACL or target on %s", path)
	}
	applied, err := windowsUserPathAppliedCanonicalACEs(target, directory)
	if err != nil {
		return nil, err
	}
	required := len(applied)
	if directory && windowsGatewayReadablePluginRoot(path) {
		// The Amp and OpenCode plugin folder may also carry the read grant
		// of the gateway service (GAP-0958): both of its entries or neither.
		if optional := windowsGatewayPluginRootAppliedACEs(); len(optional) > 0 && int(dacl.AceCount) == required+len(optional) {
			applied = append(applied, optional...)
		}
	}
	expected := make([]windowsDACLExpectedEntry, 0, len(applied))
	for _, want := range applied {
		expected = append(expected, windowsDACLExpectedEntry{sid: want.sid.String(), mask: uint32(want.mask), flags: want.flags})
	}
	entries := make([]windowsDACLEntry, 0, dacl.AceCount)
	sids := make([]*windows.SID, 0, dacl.AceCount)
	for index := uint16(0); index < dacl.AceCount; index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(index), &ace); err != nil {
			return nil, fmt.Errorf("enterprise hooks: inspect Windows ACE %d for %s: %w", index, path, err)
		}
		if ace == nil {
			return nil, fmt.Errorf("enterprise hooks: managed Windows DACL on %s contains non-canonical ACE type at index %d", path, index)
		}
		entry := windowsDACLEntry{aceType: ace.Header.AceType, flags: ace.Header.AceFlags, mask: uint32(ace.Mask)}
		var sid *windows.SID
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE, windows.ACCESS_DENIED_ACE_TYPE:
			// Both share the ACE_HEADER, Mask, SidStart layout, so a rejected
			// deny entry is named like an allow entry. Extended (object,
			// callback) types keep no SID here.
			sid = (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			entry.sid = sid.String()
		}
		entries = append(entries, entry)
		sids = append(sids, sid)
	}
	result := matchWindowsCanonicalDACL(entries, expected, target.String(), tolerateReadOnly)
	switch result.failure {
	case windowsDACLMatched:
	case windowsDACLCountMismatch:
		return nil, fmt.Errorf(
			"enterprise hooks: managed Windows DACL on %s has %d ACEs, expected %d",
			path,
			dacl.AceCount,
			required,
		)
	case windowsDACLNonAllowedType:
		return nil, fmt.Errorf(
			"enterprise hooks: managed Windows DACL on %s contains non-canonical ACE type %d at index %d (principal %s)",
			path,
			entries[result.index].aceType,
			result.index,
			windowsSIDString(sids[result.index]),
		)
	case windowsDACLUnexpectedEntry:
		entry := entries[result.index]
		return nil, fmt.Errorf(
			"enterprise hooks: managed Windows DACL on %s contains unexpected or duplicate ACE for principal %s (mask 0x%x, inheritance 0x%x)",
			path,
			windowsSIDString(sids[result.index]),
			entry.mask,
			uint32(entry.flags),
		)
	default:
		return nil, fmt.Errorf(
			"enterprise hooks: managed Windows DACL on %s has %d ACEs, expected %d (a canonical ACE is missing; %d read-only extra grants)",
			path,
			dacl.AceCount,
			required,
			len(result.extras),
		)
	}
	extras := make([]*windows.SID, 0, len(result.extras))
	for _, index := range result.extras {
		copied, err := sids[index].Copy()
		if err != nil {
			return nil, err
		}
		extras = append(extras, copied)
	}
	return extras, nil
}

// windowsSIDDisplayNames names each SID as "DOMAIN\name (SID)", or the SID
// alone when it does not resolve.
func windowsSIDDisplayNames(sids []*windows.SID) []string {
	names := make([]string, 0, len(sids))
	for _, sid := range sids {
		if sid == nil {
			continue
		}
		label := sid.String()
		if account, domain, _, err := sid.LookupAccount(""); err == nil && account != "" {
			if domain != "" {
				account = domain + `\` + account
			}
			label = account + " (" + label + ")"
		}
		names = append(names, label)
	}
	return names
}

func rejectWindowsUserRuntimeWriteACEs(path string, dacl *windows.ACL, target *windows.SID, wantDir, protectChildren bool) error {
	const (
		accessAllowedCompoundACEType       = 0x4
		accessAllowedObjectACEType         = 0x5
		accessAllowedCallbackACEType       = 0x9
		accessAllowedCallbackObjectACEType = 0xB
		accessDeniedObjectACEType          = 0x6
		accessDeniedCallbackACEType        = 0xA
		accessDeniedCallbackObjectACEType  = 0xC
	)
	for index := uint16(0); index < dacl.AceCount; index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(index), &ace); err != nil {
			return fmt.Errorf("enterprise hooks: inspect Windows ACE %d for %s: %w", index, path, err)
		}
		if ace == nil {
			continue
		}
		inheritOnly := ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0
		inherits := ace.Header.AceFlags&(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE) != 0
		if inheritOnly && (!protectChildren || !wantDir || !inherits) {
			continue
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE,
			accessDeniedObjectACEType,
			accessDeniedCallbackACEType,
			accessDeniedCallbackObjectACEType:
			return fmt.Errorf(
				"enterprise hooks: deny ACE type 0x%x with mask 0x%x can suppress managed access on %s",
				ace.Header.AceType,
				uint32(ace.Mask),
				path,
			)
		}
		if !windowsEnterpriseWriteLikeAccess(ace.Mask, protectChildren) {
			continue
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		case accessAllowedCompoundACEType, accessAllowedObjectACEType, accessAllowedCallbackACEType, accessAllowedCallbackObjectACEType:
			return fmt.Errorf("enterprise hooks: unsupported Windows allow ACE type 0x%x on %s", ace.Header.AceType, path)
		default:
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.IsWellKnown(windows.WinCreatorOwnerRightsSid) || (inheritOnly && sid.IsWellKnown(windows.WinCreatorOwnerSid)) {
			continue
		}
		if !sid.Equals(target) && !windowsEnterpriseAdminIdentity(sid) {
			return fmt.Errorf("enterprise hooks: untrusted Windows principal %s has write-like access mask 0x%x on %s", windowsSIDString(sid), uint32(ace.Mask), path)
		}
	}
	return nil
}

func windowsEnterpriseWriteLikeAccess(mask windows.ACCESS_MASK, protectChildren bool) bool {
	const fileDeleteChild windows.ACCESS_MASK = 0x00000040
	unsafeMask := windows.ACCESS_MASK(windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES)
	if protectChildren {
		unsafeMask |= fileDeleteChild
	}
	return mask&unsafeMask != 0
}

func windowsEnterpriseSystemIdentity(sid *windows.SID) bool {
	if sid == nil {
		return true
	}
	return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.IsWellKnown(windows.WinLocalServiceSid) || sid.IsWellKnown(windows.WinNetworkServiceSid)
}

func windowsEnterpriseAdminIdentity(sid *windows.SID) bool {
	if sid == nil {
		return false
	}
	if sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return true
	}
	trustedInstaller, err := windows.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
	return err == nil && sid.Equals(trustedInstaller)
}

func windowsPathOwner(path string) (*windows.SID, error) {
	extended, err := winpath.Extended(path)
	if err != nil {
		return nil, err
	}
	sd, err := windows.GetNamedSecurityInfo(extended, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	owner, _, err := sd.Owner()
	return owner, err
}

func windowsPathOwnerNoFollow(path string) (*windows.SID, error) {
	extended, err := winpath.Extended(path)
	if err != nil {
		return nil, err
	}
	ptr, err := windows.UTF16PtrFromString(extended)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(
		ptr,
		windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(handle)
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	owner, _, err := sd.Owner()
	return owner, err
}

func rejectWindowsReparseChain(path string) error {
	link, err := windowsReparseChainProbe(path)
	if err != nil {
		return err
	}
	if link != "" {
		return fmt.Errorf("enterprise hooks: reparse point in path: %s", link)
	}
	return nil
}

// findWindowsReparsePointInChain walks path and each parent without following
// anything and returns the first element that is a reparse point (a storage-only
// tag excepted), or "" when the chain has none. rejectWindowsReparseChain refuses
// on it; a teardown keeps and names it instead (GAP-0758).
func findWindowsReparsePointInChain(path string) (string, error) {
	current, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	for {
		ptr, err := winpath.UTF16Ptr(current)
		if err != nil {
			return "", err
		}
		attributes, err := windows.GetFileAttributes(ptr)
		if err == nil && attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 &&
			!windowsPathHasHarmlessReparseTag(current) {
			return current, nil
		}
		if err != nil && err != windows.ERROR_FILE_NOT_FOUND && err != windows.ERROR_PATH_NOT_FOUND {
			return "", err
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", nil
		}
		current = parent
	}
}

var windowsHarmlessReparseLogged sync.Map

// windowsPathHasHarmlessReparseTag reads the reparse tag of one path element
// without following it and reports whether it is a storage-only tag (Compact
// OS, deduplication, cloud placeholder). Each such path is logged once per
// process. Any error reading the tag counts as not harmless.
func windowsPathHasHarmlessReparseTag(path string) bool {
	extended, err := winpath.Extended(path)
	if err != nil {
		return false
	}
	name, err := windows.UTF16PtrFromString(extended)
	if err != nil {
		return false
	}
	handle, err := windows.CreateFile(
		name,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(handle)
	var info windowsFileAttributeTagInfo
	if err := windows.GetFileInformationByHandleEx(
		handle,
		windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		return false
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		return true
	}
	if !harmlessWindowsReparseTag(info.ReparseTag) {
		return false
	}
	if _, logged := windowsHarmlessReparseLogged.LoadOrStore(strings.ToLower(path), struct{}{}); !logged {
		managed.EmitResilienceEvent(managed.MarkerAccept, map[string]string{
			"path":   path,
			"reason": fmt.Sprintf("storage-only reparse tag 0x%08x does not redirect the path", info.ReparseTag),
		})
	}
	return true
}

func windowsSIDString(sid *windows.SID) string {
	if sid == nil {
		return "<nil>"
	}
	return sid.String()
}

type windowsRuntimeFileSnapshot struct {
	path          string
	parentExisted bool
	existed       bool
	data          []byte
}

func windowsClaudeRuntimePaths(opts connector.SetupOpts, conn connector.Connector) []string {
	hookDir := filepath.Join(opts.DataDir, "hooks")
	paths := []string{
		filepath.Join(hookDir, ".token"),
		filepath.Join(hookDir, ".hookcfg"),
		filepath.Join(hookDir, ".hookcfg.claudecode"),
		filepath.Join(hookDir, ".hookcfg.lock"),
		filepath.Join(hookDir, ".hook-claudecode.token"),
		filepath.Join(hookDir, "_hardening.sh"),
		filepath.Join(opts.DataDir, "hook_contract_lock.json"),
		filepath.Join(opts.DataDir, "hook_contract_lock.json.lock"),
	}
	if provider, ok := conn.(connector.HookScriptProvider); ok {
		paths = append(paths, provider.HookScripts(opts)...)
	}
	return sortedUnique(paths)
}

func snapshotWindowsRuntimeFiles(paths []string) ([]windowsRuntimeFileSnapshot, error) {
	snapshots := make([]windowsRuntimeFileSnapshot, 0, len(paths))
	for _, path := range paths {
		snapshot := windowsRuntimeFileSnapshot{path: path}
		parent := filepath.Dir(path)
		parentInfo, parentErr := os.Lstat(parent)
		if parentErr != nil && !errors.Is(parentErr, os.ErrNotExist) {
			return nil, fmt.Errorf(
				"enterprise hooks: snapshot runtime parent %s: %w",
				parent,
				parentErr,
			)
		} else if parentErr == nil &&
			(!parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0) {
			return nil, fmt.Errorf(
				"enterprise hooks: refusing unsafe runtime parent during snapshot: %s",
				parent,
			)
		} else if parentErr == nil {
			snapshot.parentExisted = true
		}
		info, err := pathidentity.LstatPinned(path)
		if errors.Is(err, os.ErrNotExist) {
			snapshots = append(snapshots, snapshot)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("enterprise hooks: snapshot runtime file %s: %w", path, err)
		}
		if !info.Mode().IsRegular() ||
			info.Mode()&os.ModeSymlink != 0 ||
			info.Size() > windowsEnterpriseUserFileMaxBytes {
			return nil, fmt.Errorf("enterprise hooks: refusing unsafe runtime file during snapshot: %s", path)
		}
		data, err := readWindowsRuntimeSnapshotFile(path, info)
		if err != nil {
			return nil, err
		}
		snapshot.existed = true
		snapshot.data = data
		snapshots = append(snapshots, snapshot)
	}
	return snapshots, nil
}

func readWindowsRuntimeSnapshotFile(path string, expected os.FileInfo) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(expected, opened) {
		return nil, fmt.Errorf("enterprise hooks: runtime snapshot file changed identity before open: %s", path)
	}
	var handleInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &handleInfo); err != nil {
		return nil, err
	}
	if handleInfo.NumberOfLinks != 1 {
		return nil, fmt.Errorf(
			"enterprise hooks: %w (%s has %d links during snapshot)",
			errWindowsManagedHardlink,
			path,
			handleInfo.NumberOfLinks,
		)
	}
	data, err := io.ReadAll(io.LimitReader(file, windowsEnterpriseUserFileMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > windowsEnterpriseUserFileMaxBytes {
		return nil, fmt.Errorf("enterprise hooks: runtime snapshot file exceeds %d-byte limit: %s", windowsEnterpriseUserFileMaxBytes, path)
	}
	current, err := os.Lstat(path)
	if err != nil || current.Mode()&os.ModeSymlink != 0 || !os.SameFile(opened, current) {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("enterprise hooks: runtime snapshot file changed identity during read: %s", path)
	}
	if err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &handleInfo); err != nil {
		return nil, err
	}
	if handleInfo.NumberOfLinks != 1 {
		return nil, fmt.Errorf(
			"enterprise hooks: %w (%s gained links during snapshot)",
			errWindowsManagedHardlink,
			path,
		)
	}
	return data, nil
}

func restoreWindowsRuntimeFiles(
	home string,
	target *windows.SID,
	snapshots []windowsRuntimeFileSnapshot,
) error {
	var failures []string
	for _, snapshot := range snapshots {
		// An absent file beneath an originally absent parent is already restored
		// to its exact preimage. A parent that existed at snapshot time remains
		// mandatory even when this particular file did not exist, so rollback
		// cannot hide cross-connector damage to the shared runtime directory.
		parentRequired := snapshot.existed || snapshot.parentExisted
		if err := prepareWindowsGenericPath(
			home,
			filepath.Dir(snapshot.path),
			target,
			true,
			parentRequired,
			true,
			"runtime rollback parent",
		); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", snapshot.path, err))
			continue
		}
		if err := prepareWindowsGenericPath(
			home,
			snapshot.path,
			target,
			false,
			false,
			true,
			"runtime rollback file",
		); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", snapshot.path, err))
			continue
		}
		if snapshot.existed {
			if err := writeWindowsRuntimeRollbackFile(snapshot.path, snapshot.data); err != nil {
				failures = append(failures, fmt.Sprintf("%s: %v", snapshot.path, err))
				continue
			}
			if err := prepareWindowsGenericPath(
				home,
				snapshot.path,
				target,
				false,
				true,
				true,
				"restored runtime rollback file",
			); err != nil {
				failures = append(failures, fmt.Sprintf("%s: %v", snapshot.path, err))
			}
			cleanupWindowsManagedObstructionQuarantine(snapshot.path, target)
			continue
		}
		if err := os.Remove(snapshot.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			failures = append(failures, fmt.Sprintf("%s: %v", snapshot.path, err))
		}
		cleanupWindowsManagedObstructionQuarantine(snapshot.path, target)
	}
	if len(failures) > 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return nil
}

func writeWindowsRuntimeRollbackFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".defenseclaw-rollback-*")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	removeTemp := true
	defer func() {
		_ = file.Close()
		if removeTemp {
			_ = os.Remove(tempPath)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := safefile.ReplaceFile(tempPath, path); err != nil {
		return err
	}
	removeTemp = false
	return nil
}

func hardenWindowsUserRuntime(home, dataDir string, paths []string, target *windows.SID) error {
	if err := prepareWindowsGenericPath(home, dataDir, target, true, true, true, "per-user data directory"); err != nil {
		return err
	}
	hookDir := filepath.Join(dataDir, "hooks")
	if err := prepareWindowsGenericPath(home, hookDir, target, true, true, true, "per-user hook directory"); err != nil {
		return err
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := prepareWindowsGenericPath(home, path, target, false, true, true, "runtime file"); err != nil {
			return err
		}
	}
	return nil
}

func windowsUserPathProtectionACL(target *windows.SID, directory bool) (*windows.ACL, error) {
	canonical, err := windowsUserPathCanonicalACEs(target, directory)
	if err != nil {
		return nil, err
	}
	entries := make([]windows.EXPLICIT_ACCESS, 0, len(canonical))
	for _, item := range canonical {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: item.mask,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       item.inheritance,
			Trustee:           windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(item.sid)},
		})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return nil, err
	}
	return acl, nil
}

func verifyWindowsUserRuntime(paths []string, target *windows.SID) error {
	for _, path := range paths {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := validateWindowsUserPathElement(path, target, false, false, true); err != nil {
			return fmt.Errorf("enterprise hooks: runtime verification failed: %w", err)
		}
	}
	return nil
}

func removeEmptyWindowsDirectory(path string) error {
	entries, err := os.ReadDir(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("enterprise hooks: rollback directory is not empty: %s", path)
	}
	return os.Remove(path)
}
