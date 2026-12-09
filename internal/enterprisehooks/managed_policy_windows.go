//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unsafe"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/pathidentity"
	"github.com/defenseclaw/defenseclaw/internal/processutil"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	windowsClaudeManagedPolicyFile  = "90-defenseclaw.json"
	windowsClaudeManagedStateFile   = ".defenseclaw-managed-hooks.state"
	windowsClaudeManagedLockFile    = ".defenseclaw-managed-hooks.lock"
	windowsClaudeManagedStateLimit  = 64 << 10
	windowsClaudeManagedPolicyLimit = 4 << 20
)

var (
	windowsClaudeManagedPolicyPathResolver = defaultWindowsClaudeManagedPolicyPath
	windowsClaudeHigherPolicyCheck         = defaultWindowsClaudeHigherPolicyCheck
	windowsManagedPolicyOwnerSID           = func() (*windows.SID, error) {
		return windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	}
	windowsManagedPolicyDirTrustCheck = func(path string) error {
		return managed.ValidateTrustedRuntimeDir(path, "Claude Code managed policy directory")
	}
	windowsManagedPolicyAncestorTrustCheck = func(path string) error {
		return managed.ValidateTrustedDirectoryAncestor(path, "managed policy directory ancestor")
	}
	windowsManagedPolicyFileTrustCheck = func(path string) error {
		return managed.ValidateTrustedFilePath(path, "Claude Code managed policy file")
	}
	windowsManagedPolicyWriter              = writeWindowsManagedFile
	windowsClaudeManagedPolicyTransaction   = withWindowsClaudeManagedPolicyTransaction
	windowsClaudeManagedRuntimeVersionProbe = probeWindowsClaudeManagedRuntimeVersion
	windowsClaudeManagedRuntimeProbeTimeout = 10 * time.Second
	windowsClaudeManagedLockTimeout         = 10 * time.Second
	windowsClaudeManagedLockRetry           = 50 * time.Millisecond
	windowsEnterpriseProfilePathResolver    = func() (string, error) {
		return windows.KnownFolderPath(windows.FOLDERID_Profile, windows.KF_FLAG_DEFAULT)
	}
)

type windowsClaudeManagedPolicyState struct {
	SchemaVersion      int      `json:"schema_version"`
	PolicySHA256       string   `json:"policy_sha256"`
	HookExecutable     string   `json:"hook_executable"`
	GatewayAddr        string   `json:"gateway_addr,omitempty"`
	GatewayServiceName string   `json:"gateway_service_name,omitempty"`
	TargetSIDs         []string `json:"target_sids"`
}

type windowsManagedFileSnapshot struct {
	path    string
	existed bool
	data    []byte
}

// WindowsClaudeManagedPolicyTeardownOptions binds the narrow installer
// teardown transaction to the exact policy identity already authenticated by
// the protected deployment. It deliberately has no policy-path field: the
// machine policy location is always resolved from the documented Claude
// enterprise location.
type WindowsClaudeManagedPolicyTeardownOptions struct {
	HookExecutable     string
	GatewayAddr        string
	GatewayServiceName string
	TargetSIDs         []string
}

// WindowsClaudeManagedPolicyTeardownSnapshot contains only the two
// administrator-owned Claude policy artifacts. Per-user DefenseClaw runtime
// is intentionally outside the teardown and rollback transaction.
type WindowsClaudeManagedPolicyTeardownSnapshot struct {
	PolicyExisted bool   `json:"policy_existed"`
	Policy        []byte `json:"policy,omitempty"`
	StateExisted  bool   `json:"state_existed"`
	State         []byte `json:"state,omitempty"`
}

// CaptureWindowsClaudeManagedPolicySnapshot authenticates and copies the
// exact current machine-policy pair without changing it. The enterprise
// lifecycle keeps the returned bytes only in its protected transaction
// journal so a failed first activation can restore the pre-activation state.
func CaptureWindowsClaudeManagedPolicySnapshot(
	opts WindowsClaudeManagedPolicyTeardownOptions,
) (WindowsClaudeManagedPolicyTeardownSnapshot, error) {
	var result WindowsClaudeManagedPolicyTeardownSnapshot
	if err := requireWindowsClaudeTeardownAdministrator(); err != nil {
		return result, err
	}
	expected, err := validateWindowsClaudeManagedPolicyTeardownOptions(opts)
	if err != nil {
		return result, err
	}
	if kept, keptErr := windowsClaudeManagedPolicyLinkKept(); keptErr != nil || kept {
		return result, keptErr
	}
	err = withWindowsClaudeManagedPolicyTeardownTransaction(func() error {
		path, err := windowsClaudeManagedPolicyPath()
		if err != nil {
			return err
		}
		statePath := filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile)
		// Reclaim any orphaned policy left by a partial prior uninstall
		// before we snapshot. Otherwise ownership validation below deadlocks
		// re-install on the "policy-without-state" asymmetry that a partial
		// teardown always produces. No-op unless the exact orphan signature
		// is observed on disk.
		if err := reclaimOrphanClaudeManagedPolicy(path, statePath); err != nil {
			return err
		}
		policy, err := snapshotWindowsManagedFileWithLimit(
			path,
			windowsClaudeManagedPolicyLimit,
		)
		if err != nil {
			return err
		}
		state, err := snapshotWindowsManagedFileWithLimit(
			statePath,
			windowsClaudeManagedStateLimit,
		)
		if err != nil {
			return err
		}
		parsed, err := validateExistingWindowsManagedPolicyOwnership(policy, state)
		if err != nil {
			return err
		}
		if !policy.existed {
			if len(expected) != 0 {
				return errors.New(
					"enterprise hooks: expected Claude managed policy is absent during lifecycle capture",
				)
			}
			return nil
		}
		if err := validateWindowsClaudeManagedPolicyTeardownState(parsed, opts, expected); err != nil {
			// Strict mode (DEFENSECLAW_MANAGED_TRUST_STRICT_ANCESTORS=1)
			// preserves refuse-on-drift. A hardened deployment must NOT
			// silently delete identity-drifted policy + state because
			// that masks the exact tamper signal operators configure
			// strict mode to catch.
			if managed.TrustStrictAncestors() {
				return err
			}
			// Bulldoze: the on-disk Claude managed policy state authenticated
			// as OURS (ownership + SHA256 check above passed) but its scoped
			// identity does not match the current install (common cause: a
			// prior unsigned certification run with a different scoped
			// GatewayServiceName). Reclaim the orphan pair the same way
			// reclaimOrphanClaudeManagedPolicy handles policy-without-state
			// orphans: delete both files and let the capture return the
			// "nothing existed" result so install proceeds with a fresh
			// policy/state write and rollback has no stale snapshot to
			// restore.
			//
			// The strict identity check is still used by Teardown/Restore
			// callers where recovery MUST authenticate the
			// exact prior deployment; this bulldoze path is only in Capture.
			managed.EmitResilienceEvent(managed.MarkerRecover, map[string]string{
				"path":       path,
				"state_path": statePath,
				"reason": "reclaiming identity-drifted Claude managed policy and state " +
					"(prior scoped install's identity does not match current scope): " + err.Error(),
			})
			// Remove the state sidecar first. If the policy removal then
			// fails, the leftover is policy-without-state, which
			// reclaimOrphanClaudeManagedPolicy recovers on the next run;
			// the reverse order would strand state-without-policy.
			if removeErr := os.Remove(statePath); removeErr != nil &&
				!errors.Is(removeErr, os.ErrNotExist) {
				return fmt.Errorf(
					"enterprise hooks: reclaim identity-drifted Claude managed state %s: %w",
					statePath, removeErr,
				)
			}
			if removeErr := os.Remove(path); removeErr != nil &&
				!errors.Is(removeErr, os.ErrNotExist) {
				return fmt.Errorf(
					"enterprise hooks: reclaim identity-drifted Claude managed policy %s: %w",
					path, removeErr,
				)
			}
			// With the stale pair removed, the current install is now
			// in the "no prior policy" branch above - return the empty
			// snapshot result and let install proceed to write a fresh
			// pair. Rollback has no snapshot to restore (symmetric with
			// the policy-absent branch above). The behaviour is the
			// same whether or not opts.Targets specified an expected
			// identity: the drift reclaim already removed the stale
			// files, so there is nothing to restore.
			return nil
		}
		result = WindowsClaudeManagedPolicyTeardownSnapshot{
			PolicyExisted: true,
			Policy:        append([]byte(nil), policy.data...),
			StateExisted:  true,
			State:         append([]byte(nil), state.data...),
		}
		return nil
	})
	return result, err
}

type windowsClaudeManagedPolicyTarget struct {
	dataDir            string
	hookExecutable     string
	gatewayAddr        string
	gatewayServiceName string
	policyPath         string
	policyData         []byte
	targetSID          *windows.SID
	policyExists       bool
	registered         bool
}

// ResolveWindowsClaudeManagedHookRuntime validates the machine-managed hook
// registration for the current interactive SID and returns that user's
// protected DefenseClaw runtime. Once the global policy is active, a SID
// outside the administrator target set is a fail-closed enrollment error.
func ResolveWindowsClaudeManagedHookRuntime(hookExecutable string) (dataDir string, registered bool, err error) {
	runtime, err := resolveWindowsClaudeManagedHookRuntime(hookExecutable)
	if err != nil {
		return runtime.DataDir, false, err
	}
	return runtime.DataDir, runtime.Registered, nil
}

// ReadWindowsClaudeManagedPolicyTargets returns the canonical protected SID
// enrollment set. It never consults a target-owned runtime and treats a clean
// absence of both machine policy artifacts as inactive.
func ReadWindowsClaudeManagedPolicyTargets() ([]string, bool, error) {
	return readWindowsClaudeManagedPolicyTargetsForHook("")
}

// readWindowsClaudeManagedPolicyTargetsForHook checks the active executable
// with the authenticated target set in one policy transaction.
func readWindowsClaudeManagedPolicyTargetsForHook(expectedHook string) ([]string, bool, error) {
	path, err := windowsClaudeManagedPolicyPath()
	if err != nil {
		return nil, false, err
	}
	if kept, keptErr := windowsManagedPolicyLinkKept(filepath.Dir(path)); keptErr != nil || kept {
		return nil, false, keptErr
	}
	statePath := filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile)
	policyInfo, policyErr := os.Lstat(path)
	stateInfo, stateErr := os.Lstat(statePath)
	if errors.Is(policyErr, os.ErrNotExist) && errors.Is(stateErr, os.ErrNotExist) {
		return nil, false, nil
	}
	// A policy file without its DefenseClaw state sidecar is a forward
	// orphan in our declared namespace. Report it inactive so the later
	// authenticated mutation path can reclaim it. The reverse shape is
	// different: an existing state sidecar can authenticate exact
	// missing-policy recovery, so it must continue through strict validation
	// rather than being silently treated as absent.
	if policyErr == nil && errors.Is(stateErr, os.ErrNotExist) {
		return nil, false, nil
	}
	if policyErr == nil && !policyInfo.Mode().IsRegular() {
		return nil, false, fmt.Errorf("enterprise hooks: unsafe Claude managed policy path: %s", path)
	}
	if stateErr == nil && !stateInfo.Mode().IsRegular() {
		return nil, false, fmt.Errorf("enterprise hooks: unsafe Claude managed state path: %s", statePath)
	}
	if policyErr != nil && !errors.Is(policyErr, os.ErrNotExist) {
		return nil, false, policyErr
	}
	if stateErr != nil && !errors.Is(stateErr, os.ErrNotExist) {
		return nil, false, stateErr
	}

	var targets []string
	active := false
	err = withWindowsClaudeManagedPolicyTeardownTransaction(func() error {
		policy, err := snapshotWindowsManagedPolicy(path)
		if err != nil {
			return err
		}
		state, err := snapshotWindowsManagedState(
			statePath,
		)
		if err != nil {
			return err
		}
		parsed, err := validateExistingWindowsManagedPolicyOwnership(policy, state)
		if err != nil {
			return err
		}
		if !policy.existed {
			return nil
		}
		// A policy an older launch image of this install wrote is this
		// deployment's until the guardian rewrites it (GAP-0751).
		if expectedHook != "" && !sameWindowsManagedHookImage(parsed.HookExecutable, expectedHook) {
			return errors.New("enterprise hooks: active Claude Code policy executable does not match the installed hook")
		}
		active = true
		targets = append([]string(nil), parsed.TargetSIDs...)
		return nil
	})
	return targets, active, err
}

// PublishWindowsClaudeManagedPolicyTargets narrows an already active policy to
// an exact canonical set. It cannot enroll a SID that is not already present;
// additions remain the responsibility of the per-target secure Install path,
// which publishes only after runtime verification. On standalone hosts an
// empty set keeps the machine hook in force for unenrolled accounts.
func PublishWindowsClaudeManagedPolicyTargets(rawTargets []string) error {
	if err := windowsEnterpriseMutationIdentityCheck(); err != nil {
		return err
	}
	targets := []string{}
	var err error
	if len(rawTargets) > 0 {
		targets, err = canonicalWindowsClaudeTargetSIDs(rawTargets)
		if err != nil {
			return err
		}
	}
	if kept, keptErr := windowsClaudeManagedPolicyLinkKept(); keptErr != nil || kept {
		if keptErr == nil && len(targets) != 0 {
			return errors.New(
				"enterprise hooks: refusing to enroll Claude targets without an existing verified managed policy",
			)
		}
		return keptErr
	}
	return withWindowsClaudeManagedPolicyTeardownTransaction(func() error {
		path, err := windowsClaudeManagedPolicyPath()
		if err != nil {
			return err
		}
		statePath := filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile)
		policySnapshot, err := snapshotWindowsManagedPolicy(path)
		if err != nil {
			return err
		}
		stateSnapshot, err := snapshotWindowsManagedState(statePath)
		if err != nil {
			return err
		}
		state, err := validateExistingWindowsManagedPolicyOwnership(
			policySnapshot,
			stateSnapshot,
		)
		if err != nil {
			return err
		}
		if !policySnapshot.existed {
			if len(targets) == 0 {
				return nil
			}
			return errors.New(
				"enterprise hooks: refusing to enroll Claude targets without an existing verified managed policy",
			)
		}
		if state.SchemaVersion != 2 {
			return errors.New(
				"enterprise hooks: legacy Claude managed policy state must be repaired before exact-set publication",
			)
		}
		existing := make(map[string]struct{}, len(state.TargetSIDs))
		for _, sid := range state.TargetSIDs {
			existing[sid] = struct{}{}
		}
		for _, sid := range targets {
			if _, ok := existing[sid]; !ok {
				return fmt.Errorf(
					"enterprise hooks: refusing to add unverified Claude target SID %s through exact-set publication",
					sid,
				)
			}
		}
		rollback := func(cause error) error {
			var failures []string
			for _, snapshot := range []windowsManagedFileSnapshot{policySnapshot, stateSnapshot} {
				if restoreErr := restoreWindowsManagedFile(snapshot); restoreErr != nil {
					failures = append(failures, restoreErr.Error())
				}
			}
			if len(failures) > 0 {
				return fmt.Errorf("%v (Claude exact-set rollback failed: %s)", cause, strings.Join(failures, "; "))
			}
			return cause
		}
		if len(targets) == 0 && !windowsEnterpriseStandaloneProcess() {
			if err := os.Remove(path); err != nil {
				return rollback(err)
			}
			if err := os.Remove(statePath); err != nil {
				return rollback(err)
			}
			return nil
		}
		state.TargetSIDs = targets
		body, err := json.MarshalIndent(state, "", "  ")
		if err != nil {
			return err
		}
		body = append(body, '\n')
		if err := windowsManagedPolicyWriter(statePath, body, true); err != nil {
			return rollback(err)
		}
		if err := verifyWindowsClaudeManagedPolicy(path, policySnapshot.data); err != nil {
			return rollback(err)
		}
		return nil
	})
}

// EnsureWindowsStandaloneClaudeManagedPolicy publishes the configured hook
// before the first account is enrolled and restores it after an older release
// removed the final target. An active policy is left on its current contract.
func EnsureWindowsStandaloneClaudeManagedPolicy(setup connector.SetupOpts) error {
	if !windowsEnterpriseStandaloneProcess() {
		return errors.New("enterprise hooks: empty-enrollment Claude policy is standalone-only")
	}
	if err := windowsEnterpriseMutationIdentityCheck(); err != nil {
		return err
	}
	if err := windowsEnterpriseHookTrustCheck(setup.HookExecutable); err != nil {
		return fmt.Errorf("enterprise hooks: Claude machine hook executable is untrusted: %w", err)
	}
	setup.ManagedEnterprise = true
	setup.HookFailMode = "closed"
	setup = withWindowsClaudeManagedHooksOnly(setup)
	provider := connector.NewClaudeCodeConnector()
	body, err := provider.ManagedHookPolicy(setup)
	if err != nil {
		return err
	}
	if err := provider.VerifyManagedHookPolicy(body, setup); err != nil {
		return err
	}
	_, _, err = installWindowsClaudeManagedPolicy(body, setup, nil)
	return err
}

// DeactivateWindowsClaudeManagedPolicy removes the machine hook only when the
// administrator has removed the connector from the protected configuration.
func DeactivateWindowsClaudeManagedPolicy() error {
	if err := windowsEnterpriseMutationIdentityCheck(); err != nil {
		return err
	}
	return withWindowsClaudeManagedPolicyTeardownTransaction(func() error {
		path, err := windowsClaudeManagedPolicyPath()
		if err != nil {
			return err
		}
		statePath := filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile)
		policy, err := snapshotWindowsManagedPolicy(path)
		if err != nil {
			return err
		}
		state, err := snapshotWindowsManagedState(statePath)
		if err != nil {
			return err
		}
		if _, err := validateExistingWindowsManagedPolicyOwnership(policy, state); err != nil {
			return err
		}
		if !policy.existed {
			return nil
		}
		rollback := func(cause error) error {
			return errors.Join(cause, restoreWindowsManagedFile(policy), restoreWindowsManagedFile(state))
		}
		if err := os.Remove(path); err != nil {
			return rollback(err)
		}
		if err := os.Remove(statePath); err != nil {
			return rollback(err)
		}
		return nil
	})
}

// PrepareWindowsClaudeManagedPolicyTeardown authenticates and removes the
// exact Claude machine policy represented by opts. Elevated Administrators
// may invoke this only through the signed installer teardown path; the normal
// per-target Install and repair paths retain their LocalSystem-only gate.
func PrepareWindowsClaudeManagedPolicyTeardown(
	opts WindowsClaudeManagedPolicyTeardownOptions,
	persistJournal func(WindowsClaudeManagedPolicyTeardownSnapshot) error,
) (WindowsClaudeManagedPolicyTeardownSnapshot, error) {
	var result WindowsClaudeManagedPolicyTeardownSnapshot
	if persistJournal == nil {
		return result, errors.New(
			"enterprise hooks: Claude managed teardown requires protected journal publication",
		)
	}
	if err := requireWindowsClaudeTeardownAdministrator(); err != nil {
		return result, err
	}
	expected, err := validateWindowsClaudeManagedPolicyTeardownOptions(opts)
	if err != nil {
		return result, err
	}
	if kept, keptErr := windowsClaudeManagedPolicyLinkKept(); keptErr != nil || kept {
		if keptErr != nil {
			return result, keptErr
		}
		return result, persistJournal(result)
	}
	err = withWindowsClaudeManagedPolicyTeardownTransaction(func() error {
		path, err := windowsClaudeManagedPolicyPath()
		if err != nil {
			return err
		}
		statePath := filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile)
		policy, err := snapshotWindowsManagedFileWithLimit(
			path,
			windowsClaudeManagedPolicyLimit,
		)
		if err != nil {
			return err
		}
		state, err := snapshotWindowsManagedFileWithLimit(
			statePath,
			windowsClaudeManagedStateLimit,
		)
		if err != nil {
			return err
		}
		parsed, err := validateExistingWindowsManagedPolicyOwnership(policy, state)
		if err != nil {
			return err
		}
		if !policy.existed {
			if len(expected) != 0 {
				return errors.New(
					"enterprise hooks: expected Claude managed policy is absent during teardown",
				)
			}
			return persistJournal(result)
		}
		if err := validateWindowsClaudeManagedPolicyTeardownState(parsed, opts, expected); err != nil {
			return err
		}
		result = WindowsClaudeManagedPolicyTeardownSnapshot{
			PolicyExisted: true,
			Policy:        append([]byte(nil), policy.data...),
			StateExisted:  true,
			State:         append([]byte(nil), state.data...),
		}
		// The caller's protected journal must durably authenticate the
		// preimage before either active machine artifact is removed.
		if err := persistJournal(result); err != nil {
			return fmt.Errorf("persist Claude managed teardown journal: %w", err)
		}
		rollback := func(cause error) error {
			var failures []string
			for _, snapshot := range []windowsManagedFileSnapshot{state, policy} {
				if restoreErr := restoreWindowsManagedFile(snapshot); restoreErr != nil {
					failures = append(failures, restoreErr.Error())
				}
			}
			if len(failures) != 0 {
				return fmt.Errorf(
					"%v (Claude managed teardown rollback failed: %s)",
					cause,
					strings.Join(failures, "; "),
				)
			}
			return cause
		}
		// Removing the active policy first is fail-closed for a concurrent hook:
		// protected state without its policy is never treated as normal mode.
		if err := os.Remove(path); err != nil {
			return rollback(fmt.Errorf("remove Claude managed policy: %w", err))
		}
		if err := os.Remove(statePath); err != nil {
			return rollback(fmt.Errorf("remove Claude managed policy state: %w", err))
		}
		for _, removed := range []string{path, statePath} {
			if _, err := os.Lstat(removed); !errors.Is(err, os.ErrNotExist) {
				if err == nil {
					err = errors.New("artifact still exists")
				}
				return rollback(fmt.Errorf("verify Claude teardown for %s: %w", removed, err))
			}
		}
		return nil
	})
	return result, err
}

// VerifyWindowsClaudeManagedPolicyTeardown is a read-only proof that no
// DefenseClaw-owned Claude machine policy or ownership sidecar remains.
func VerifyWindowsClaudeManagedPolicyTeardown() error {
	if err := requireWindowsClaudeTeardownAdministrator(); err != nil {
		return err
	}
	return withWindowsClaudeManagedPolicyTeardownTransaction(func() error {
		path, err := windowsClaudeManagedPolicyPath()
		if err != nil {
			return err
		}
		statePath := filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile)
		for _, candidate := range []string{path, statePath} {
			if _, err := os.Lstat(candidate); !errors.Is(err, os.ErrNotExist) {
				if err == nil {
					return fmt.Errorf(
						"enterprise hooks: Claude managed artifact survives teardown: %s",
						candidate,
					)
				}
				return err
			}
		}
		return nil
	})
}

// RestoreWindowsClaudeManagedPolicyTeardown restores only a snapshot that
// authenticates to the exact protected deployment identity and target set.
// It cannot add a connector, change a path, or enroll a different SID.
func RestoreWindowsClaudeManagedPolicyTeardown(
	opts WindowsClaudeManagedPolicyTeardownOptions,
	snapshot WindowsClaudeManagedPolicyTeardownSnapshot,
) error {
	if err := requireWindowsClaudeTeardownAdministrator(); err != nil {
		return err
	}
	expected, err := validateWindowsClaudeManagedPolicyTeardownOptions(opts)
	if err != nil {
		return err
	}
	if snapshot.PolicyExisted != snapshot.StateExisted {
		return errors.New("enterprise hooks: incomplete Claude managed teardown snapshot")
	}
	if !snapshot.PolicyExisted {
		if len(expected) != 0 || len(snapshot.Policy) != 0 || len(snapshot.State) != 0 {
			return errors.New("enterprise hooks: invalid empty Claude managed teardown snapshot")
		}
		return VerifyWindowsClaudeManagedPolicyTeardown()
	}
	if len(snapshot.Policy) == 0 ||
		len(snapshot.Policy) > windowsClaudeManagedPolicyLimit ||
		len(snapshot.State) == 0 ||
		len(snapshot.State) > windowsClaudeManagedStateLimit {
		return errors.New("enterprise hooks: Claude managed teardown snapshot exceeds bounded limits")
	}
	var authenticated windowsClaudeManagedPolicyState
	if err := decodeWindowsClaudeManagedPolicyState(snapshot.State, &authenticated); err != nil {
		return fmt.Errorf("enterprise hooks: decode Claude managed teardown snapshot: %w", err)
	}
	if authenticated.PolicySHA256 != windowsManagedPolicyDigest(snapshot.Policy) {
		return errors.New("enterprise hooks: Claude managed teardown snapshot digest mismatch")
	}
	if err := validateWindowsClaudeManagedPolicyTeardownState(authenticated, opts, expected); err != nil {
		return err
	}

	return windowsClaudeManagedPolicyTransaction(func() error {
		path, err := windowsClaudeManagedPolicyPath()
		if err != nil {
			return err
		}
		statePath := filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile)
		currentPolicy, err := snapshotWindowsManagedFileWithLimit(
			path,
			windowsClaudeManagedPolicyLimit,
		)
		if err != nil {
			return err
		}
		currentState, err := snapshotWindowsManagedFileWithLimit(
			statePath,
			windowsClaudeManagedStateLimit,
		)
		if err != nil {
			return err
		}
		if currentPolicy.existed || currentState.existed {
			if currentPolicy.existed && currentState.existed &&
				bytes.Equal(currentPolicy.data, snapshot.Policy) &&
				bytes.Equal(currentState.data, snapshot.State) {
				return verifyWindowsClaudeManagedPolicy(path, snapshot.Policy)
			}
			return errors.New(
				"enterprise hooks: refusing Claude teardown rollback over a concurrent machine policy",
			)
		}
		rollback := func(cause error) error {
			_ = os.Remove(path)
			_ = os.Remove(statePath)
			return cause
		}
		// Publish authenticated ownership first. A concurrent hook remains
		// fail-closed until the matching policy arrives.
		if err := windowsManagedPolicyWriter(statePath, snapshot.State, true); err != nil {
			return rollback(err)
		}
		if err := windowsManagedPolicyWriter(path, snapshot.Policy, true); err != nil {
			return rollback(err)
		}
		if err := verifyWindowsClaudeManagedPolicy(path, snapshot.Policy); err != nil {
			return rollback(err)
		}
		return nil
	})
}

// RestoreWindowsClaudeManagedPolicySnapshot replaces only machine policy that
// still authenticates to the same protected deployment and a subset of the
// administrator manifest. This is deliberately stronger than a blind file
// restore: a concurrent foreign policy or newly enrolled SID stops rollback.
func RestoreWindowsClaudeManagedPolicySnapshot(
	priorOpts WindowsClaudeManagedPolicyTeardownOptions,
	allowedOpts WindowsClaudeManagedPolicyTeardownOptions,
	snapshot WindowsClaudeManagedPolicyTeardownSnapshot,
) error {
	if err := requireWindowsClaudeTeardownAdministrator(); err != nil {
		return err
	}
	priorTargets, err := validateWindowsClaudeManagedPolicyTeardownOptions(priorOpts)
	if err != nil {
		return err
	}
	allowedTargets, err := validateWindowsClaudeManagedPolicyTeardownOptions(allowedOpts)
	if err != nil {
		return err
	}
	// A snapshot taken before an upgrade names the earlier hook image of
	// this install (GAP-0751); another install's hook is still refused.
	if !sameWindowsManagedHookImageExact(priorOpts.HookExecutable, allowedOpts.HookExecutable) ||
		priorOpts.GatewayServiceName != allowedOpts.GatewayServiceName {
		return errors.New(
			"enterprise hooks: Claude lifecycle snapshot changed the protected hook or service identity",
		)
	}
	if err := validateWindowsClaudeManagedPolicySnapshot(
		priorOpts,
		priorTargets,
		snapshot,
	); err != nil {
		return err
	}

	if !snapshot.PolicyExisted && !snapshot.StateExisted {
		if kept, keptErr := windowsClaudeManagedPolicyLinkKept(); keptErr != nil || kept {
			return keptErr
		}
	}
	return windowsClaudeManagedPolicyTransactionFor(snapshot)(func() error {
		path, err := windowsClaudeManagedPolicyPath()
		if err != nil {
			return err
		}
		statePath := filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile)
		currentPolicy, err := snapshotWindowsManagedFileWithLimit(
			path,
			windowsClaudeManagedPolicyLimit,
		)
		if err != nil {
			return err
		}
		currentState, err := snapshotWindowsManagedFileWithLimit(
			statePath,
			windowsClaudeManagedStateLimit,
		)
		if err != nil {
			return err
		}
		current, err := validateExistingWindowsManagedPolicyOwnership(
			currentPolicy,
			currentState,
		)
		if err != nil {
			return err
		}
		if currentPolicy.existed == snapshot.PolicyExisted &&
			currentState.existed == snapshot.StateExisted &&
			bytes.Equal(currentPolicy.data, snapshot.Policy) &&
			bytes.Equal(currentState.data, snapshot.State) {
			if snapshot.PolicyExisted {
				return verifyWindowsClaudeManagedPolicy(path, snapshot.Policy)
			}
			return nil
		}
		if currentPolicy.existed {
			if err := validateWindowsClaudeManagedPolicyIdentitySubset(
				current,
				allowedOpts,
				allowedTargets,
			); err != nil {
				return err
			}
		}

		rollback := func(cause error) error {
			var failures []string
			for _, prior := range []windowsManagedFileSnapshot{currentState, currentPolicy} {
				if restoreErr := restoreWindowsManagedFile(prior); restoreErr != nil {
					failures = append(failures, restoreErr.Error())
				}
			}
			if len(failures) != 0 {
				return fmt.Errorf(
					"%v (Claude lifecycle snapshot rollback failed: %s)",
					cause,
					strings.Join(failures, "; "),
				)
			}
			return cause
		}
		// Policy disappears first so a concurrent Claude process fails closed
		// while the exact preimage is being republished.
		if currentPolicy.existed {
			if err := os.Remove(path); err != nil {
				return rollback(fmt.Errorf("remove current Claude managed policy: %w", err))
			}
		}
		if currentState.existed {
			if err := os.Remove(statePath); err != nil {
				return rollback(fmt.Errorf("remove current Claude managed policy state: %w", err))
			}
		}
		if snapshot.PolicyExisted {
			if err := windowsManagedPolicyWriter(statePath, snapshot.State, true); err != nil {
				return rollback(err)
			}
			if err := windowsManagedPolicyWriter(path, snapshot.Policy, true); err != nil {
				return rollback(err)
			}
			if err := verifyWindowsClaudeManagedPolicy(path, snapshot.Policy); err != nil {
				return rollback(err)
			}
			return nil
		}
		for _, candidate := range []string{path, statePath} {
			if _, err := os.Lstat(candidate); !errors.Is(err, os.ErrNotExist) {
				if err == nil {
					err = errors.New("artifact still exists")
				}
				return rollback(fmt.Errorf(
					"verify empty Claude lifecycle preimage for %s: %w",
					candidate,
					err,
				))
			}
		}
		return nil
	})
}

func validateWindowsClaudeManagedPolicySnapshot(
	opts WindowsClaudeManagedPolicyTeardownOptions,
	expected []string,
	snapshot WindowsClaudeManagedPolicyTeardownSnapshot,
) error {
	if snapshot.PolicyExisted != snapshot.StateExisted {
		return errors.New("enterprise hooks: incomplete Claude managed lifecycle snapshot")
	}
	if !snapshot.PolicyExisted {
		if len(expected) != 0 || len(snapshot.Policy) != 0 || len(snapshot.State) != 0 {
			return errors.New("enterprise hooks: invalid empty Claude managed lifecycle snapshot")
		}
		return nil
	}
	if len(snapshot.Policy) == 0 ||
		len(snapshot.Policy) > windowsClaudeManagedPolicyLimit ||
		len(snapshot.State) == 0 ||
		len(snapshot.State) > windowsClaudeManagedStateLimit {
		return errors.New("enterprise hooks: Claude managed lifecycle snapshot exceeds bounded limits")
	}
	var authenticated windowsClaudeManagedPolicyState
	if err := decodeWindowsClaudeManagedPolicyState(snapshot.State, &authenticated); err != nil {
		return fmt.Errorf("enterprise hooks: decode Claude managed lifecycle snapshot: %w", err)
	}
	if authenticated.PolicySHA256 != windowsManagedPolicyDigest(snapshot.Policy) {
		return errors.New("enterprise hooks: Claude managed lifecycle snapshot digest mismatch")
	}
	return validateWindowsClaudeManagedPolicyTeardownState(authenticated, opts, expected)
}

func validateWindowsClaudeManagedPolicyIdentitySubset(
	state windowsClaudeManagedPolicyState,
	opts WindowsClaudeManagedPolicyTeardownOptions,
	allowed []string,
) error {
	if state.SchemaVersion != 2 ||
		// A policy an older launch image of this install wrote is still
		// this lifecycle's identity (GAP-0751).
		!sameWindowsManagedHookImageExact(state.HookExecutable, opts.HookExecutable) ||
		state.GatewayAddr != opts.GatewayAddr ||
		state.GatewayServiceName != opts.GatewayServiceName ||
		!windowsClaudeTargetSIDSubset(state.TargetSIDs, allowed) {
		return errors.New(
			"enterprise hooks: current Claude managed policy is outside the protected lifecycle identity",
		)
	}
	return nil
}

func windowsClaudeTargetSIDSubset(candidate, allowed []string) bool {
	if len(candidate) > len(allowed) {
		return false
	}
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, sid := range allowed {
		allowedSet[sid] = struct{}{}
	}
	for _, sid := range candidate {
		if _, ok := allowedSet[sid]; !ok {
			return false
		}
	}
	return true
}

func validateWindowsClaudeManagedPolicyTeardownOptions(
	opts WindowsClaudeManagedPolicyTeardownOptions,
) ([]string, error) {
	hook := strings.TrimSpace(opts.HookExecutable)
	if hook == "" || !filepath.IsAbs(hook) || filepath.Clean(hook) != hook ||
		!strings.EqualFold(filepath.Base(hook), "defenseclaw-hook.exe") {
		return nil, errors.New(
			"enterprise hooks: Claude teardown requires the exact installed defenseclaw-hook.exe",
		)
	}
	if err := windowsEnterpriseHookTrustCheck(hook); err != nil {
		return nil, fmt.Errorf("enterprise hooks: Claude teardown hook trust check: %w", err)
	}
	gatewayAddr, err := connector.NormalizeWindowsManagedGatewayAddr(opts.GatewayAddr)
	if err != nil || gatewayAddr != opts.GatewayAddr {
		return nil, errors.New("enterprise hooks: Claude teardown gateway address is not canonical")
	}
	if err := connector.ValidateWindowsManagedGatewayServiceName(opts.GatewayServiceName); err != nil {
		return nil, err
	}
	// A deployment with no Claude connector rows tears down an empty target
	// set, which reaches only the absent-policy branch. Every other caller
	// canonicalizes the metadata of a policy that exists, where empty means
	// that metadata is corrupt.
	var targets []string
	if len(opts.TargetSIDs) != 0 {
		canonical, err := canonicalWindowsClaudeTargetSIDs(opts.TargetSIDs)
		if err != nil {
			return nil, err
		}
		targets = canonical
	}
	if !equalWindowsClaudeTargetSIDs(opts.TargetSIDs, targets) {
		return nil, errors.New("enterprise hooks: Claude teardown target SIDs are not canonical")
	}
	return targets, nil
}

func validateWindowsClaudeManagedPolicyTeardownState(
	state windowsClaudeManagedPolicyState,
	opts WindowsClaudeManagedPolicyTeardownOptions,
	expected []string,
) error {
	if state.SchemaVersion != 2 ||
		// A policy an older launch image of this install wrote is still
		// this lifecycle's identity (GAP-0751).
		!sameWindowsManagedHookImageExact(state.HookExecutable, opts.HookExecutable) ||
		state.GatewayAddr != opts.GatewayAddr ||
		state.GatewayServiceName != opts.GatewayServiceName ||
		!equalWindowsClaudeTargetSIDs(state.TargetSIDs, expected) {
		return errors.New(
			"enterprise hooks: Claude managed policy does not match the exact teardown identity",
		)
	}
	return nil
}

func requireWindowsClaudeTeardownAdministrator() error {
	if privileged, _ := CurrentWindowsTokenAdminFacts().ElevatedOrSystem(); privileged {
		return nil
	}
	return errors.New(
		"enterprise hooks: managed policy teardown requires an elevated Administrator or LocalSystem token",
	)
}

// VerifyWindowsClaudeManagedLifecycleRuntime validates the per-user runtime
// claimed by the administrator-owned Claude policy. Lifecycle ownership and
// runtime health are deliberately separate: a damaged runtime must remain
// enterprise-owned so ordinary Setup can report the damage without ever
// downgrading to the per-user connector writer.
func VerifyWindowsClaudeManagedLifecycleRuntime(dataDir, expectedVersion string) error {
	target, err := resolveWindowsClaudeManagedPolicyTarget()
	if err != nil {
		return err
	}
	if !target.policyExists || !target.registered {
		return errors.New("enterprise hooks: no administrator-managed Claude policy owns the current user")
	}
	expected, err := filepath.Abs(strings.TrimSpace(dataDir))
	if err != nil {
		return fmt.Errorf("enterprise hooks: resolve expected managed Claude data dir: %w", err)
	}
	if strings.TrimSpace(dataDir) == "" || !sameWindowsEnterprisePath(expected, target.dataDir) {
		return fmt.Errorf(
			"enterprise hooks: managed Claude policy owns data dir %s, not %s",
			target.dataDir,
			dataDir,
		)
	}
	if err := validateWindowsClaudeManagedRuntime(target); err != nil {
		return err
	}
	return validateWindowsClaudeManagedRuntimeVersion(target, expectedVersion)
}

func validateWindowsClaudeManagedRuntime(target windowsClaudeManagedPolicyTarget) error {
	if err := windowsEnterpriseHookTrustCheck(target.hookExecutable); err != nil {
		return fmt.Errorf("enterprise hooks: current managed hook executable trust check failed: %w", err)
	}
	reg := newWindowsEnterpriseConnectorRegistry()
	conn, ok := reg.Get("claudecode")
	if !ok {
		return errors.New("enterprise hooks: Claude Code connector is unavailable for managed runtime verification")
	}
	provider, ok := conn.(connector.ManagedHookPolicyProvider)
	if !ok {
		return errors.New("enterprise hooks: Claude Code connector has no managed policy verifier")
	}
	opts := withWindowsClaudeManagedHooksOnly(connector.SetupOpts{
		DataDir:           target.dataDir,
		ManagedEnterprise: true,
		HookExecutable:    target.hookExecutable,
	})
	if err := provider.VerifyManagedHookPolicy(target.policyData, opts); err != nil {
		return fmt.Errorf("enterprise hooks: current managed policy runtime identity is invalid: %w", err)
	}
	lock, err := connector.LoadHookContractLockEntryForMode(
		target.dataDir,
		"claudecode",
		true,
	)
	if err != nil {
		return fmt.Errorf(
			"enterprise hooks: load managed Claude hook contract: %w",
			err,
		)
	}
	if err := connector.ValidateWindowsManagedHookContractGatewayServiceBinding(lock, target.gatewayServiceName); err != nil {
		return fmt.Errorf("enterprise hooks: managed Claude gateway binding: %w", err)
	}
	if lock.Connector != "claudecode" || len(lock.Locations.HookConfigPaths) != 1 ||
		!sameWindowsEnterprisePath(lock.Locations.HookConfigPaths[0], target.policyPath) {
		return errors.New("enterprise hooks: managed Claude hook contract lock does not identify the active administrator policy")
	}
	hookDir := filepath.Join(target.dataDir, "hooks")
	for _, item := range []struct {
		path string
		dir  bool
	}{
		{target.dataDir, true},
		{hookDir, true},
		{filepath.Join(hookDir, ".hookcfg"), false},
		{filepath.Join(hookDir, ".hookcfg.lock"), false},
		{filepath.Join(hookDir, ".hookcfg.claudecode"), false},
		{filepath.Join(hookDir, ".hook-claudecode.token"), false},
		{filepath.Join(target.dataDir, "hook_contract_lock.json"), false},
		{filepath.Join(target.dataDir, "hook_contract_lock.json.lock"), false},
	} {
		if err := validateWindowsUserPathElement(item.path, target.targetSID, item.dir, item.dir, true); err != nil {
			return fmt.Errorf("enterprise hooks: current managed runtime trust check failed for %s: %w", item.path, err)
		}
		if !item.dir {
			info, err := os.Lstat(item.path)
			if err != nil {
				return fmt.Errorf("enterprise hooks: inspect current managed runtime %s: %w", item.path, err)
			}
			if info.Size() > windowsEnterpriseUserFileMaxBytes {
				return fmt.Errorf(
					"enterprise hooks: current managed runtime %s exceeds %d-byte limit",
					item.path,
					windowsEnterpriseUserFileMaxBytes,
				)
			}
		}
	}
	if err := connector.ValidateManagedNativeHookRuntime(
		target.dataDir,
		target.gatewayAddr,
		"claudecode",
	); err != nil {
		return fmt.Errorf("enterprise hooks: current managed Claude runtime sidecars are invalid: %w", err)
	}
	if err := verifyWindowsManagedSharedHookScriptsWithRepair(
		filepath.Dir(target.dataDir),
		target.dataDir,
		target.gatewayAddr,
		target.targetSID,
	); err != nil {
		return fmt.Errorf(
			"enterprise hooks: current managed Claude shared hook runtime is invalid: %w",
			err,
		)
	}
	return nil
}

type windowsClaudeManagedRuntimeVersionReport struct {
	SchemaVersion int    `json:"schema_version"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	Commit        string `json:"commit,omitempty"`
	Built         string `json:"built,omitempty"`
	// ManagementContract is the management agent contract the gateway
	// implements; accepted, not checked.
	ManagementContract int `json:"management_contract,omitempty"`
	// Older installed gateways can omit these capabilities; a present value
	// must still be a boolean under the strict identity decoder.
	SecretSetBundle bool `json:"secret_set_bundle,omitempty"`
	IdentityRefresh bool `json:"identity_refresh,omitempty"`
}

func validateWindowsClaudeManagedRuntimeVersion(target windowsClaudeManagedPolicyTarget, expectedVersion string) error {
	if expectedVersion == "" || strings.TrimSpace(expectedVersion) != expectedVersion {
		return errors.New("enterprise hooks: required managed Claude runtime version is empty or malformed")
	}
	lock, err := connector.LoadHookContractLockEntryForMode(
		target.dataDir,
		"claudecode",
		true,
	)
	if err != nil {
		return fmt.Errorf(
			"enterprise hooks: load managed Claude hook contract: %w",
			err,
		)
	}
	if err := connector.ValidateWindowsManagedHookContractGatewayServiceBinding(lock, target.gatewayServiceName); err != nil {
		return fmt.Errorf("enterprise hooks: managed Claude gateway binding: %w", err)
	}
	if lock.Connector != "claudecode" || len(lock.Locations.HookConfigPaths) != 1 ||
		!sameWindowsEnterprisePath(lock.Locations.HookConfigPaths[0], target.policyPath) {
		return errors.New("enterprise hooks: managed Claude hook contract lock changed during runtime verification")
	}
	if lock.DefenseClawVersion == "" || strings.TrimSpace(lock.DefenseClawVersion) != lock.DefenseClawVersion {
		return errors.New("enterprise hooks: managed Claude hook contract lock has no valid DefenseClaw runtime version")
	}
	if lock.DefenseClawVersion != expectedVersion {
		return fmt.Errorf(
			"enterprise hooks: managed Claude contract runtime version %q does not match required Setup version %q",
			lock.DefenseClawVersion,
			expectedVersion,
		)
	}
	if !strings.EqualFold(filepath.Base(target.hookExecutable), "defenseclaw-hook.exe") {
		return fmt.Errorf("enterprise hooks: managed Claude policy names a noncanonical hook executable: %s", target.hookExecutable)
	}
	// The gateway is the hook's sibling; for a launch image under
	// bin\hooks\<16 hex> it sits in that install bin (GAP-0751).
	bin := filepath.Dir(target.hookExecutable)
	if location, ok := winpath.ParseEnterpriseHookImagePath(target.hookExecutable); ok && location.Versioned() {
		bin = location.Bin
	}
	gatewayPath := filepath.Join(bin, "defenseclaw-gateway.exe")
	if err := windowsEnterpriseHookTrustCheck(gatewayPath); err != nil {
		return fmt.Errorf("enterprise hooks: managed Claude gateway executable trust check failed: %w", err)
	}
	if err := windowsClaudeManagedRuntimeVersionProbe(gatewayPath, expectedVersion); err != nil {
		return fmt.Errorf("enterprise hooks: managed Claude gateway runtime verification failed: %w", err)
	}
	return nil
}

func probeWindowsClaudeManagedRuntimeVersion(gatewayPath, expectedVersion string) error {
	if expectedVersion == "" || strings.TrimSpace(expectedVersion) != expectedVersion {
		return errors.New("required managed Claude gateway version is empty or malformed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), windowsClaudeManagedRuntimeProbeTimeout)
	defer cancel()
	cmd := processutil.CommandContext(ctx, gatewayPath, "--version-json")
	output, err := processutil.CombinedOutputTree(cmd, false)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("version probe timed out after %s", windowsClaudeManagedRuntimeProbeTimeout)
	}
	if len(output) > windowsClaudeManagedStateLimit {
		return fmt.Errorf("version probe emitted more than %d bytes", windowsClaudeManagedStateLimit)
	}
	if err != nil {
		return fmt.Errorf("version probe exited unsuccessfully: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return checkWindowsClaudeManagedRuntimeVersionReport(output, expectedVersion)
}

// checkWindowsClaudeManagedRuntimeVersionReport accepts exactly one
// gateway --version-json document of expectedVersion.
func checkWindowsClaudeManagedRuntimeVersionReport(output []byte, expectedVersion string) error {
	decoder := json.NewDecoder(bytes.NewReader(output))
	decoder.DisallowUnknownFields()
	var report windowsClaudeManagedRuntimeVersionReport
	if err := decoder.Decode(&report); err != nil {
		return fmt.Errorf("decode machine-readable version %q: %w", strings.TrimSpace(string(output)), err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("machine-readable version contains trailing content")
	}
	if report.SchemaVersion != 1 || report.Name != "defenseclaw-gateway" {
		return fmt.Errorf("unexpected version identity schema=%d name=%q", report.SchemaVersion, report.Name)
	}
	if report.Version != expectedVersion {
		return fmt.Errorf("reported version %q does not exactly match required Setup version %q", report.Version, expectedVersion)
	}
	return nil
}

// OwnsWindowsClaudeManagedLifecycle reports whether the trusted machine policy
// registers the current interactive SID for the expected per-user runtime.
// It deliberately does not require the mutable per-user runtime files to be
// healthy: once an administrator-owned policy claims the target, only the
// enterprise guardian may install, repair, or remove that connector wiring.
func OwnsWindowsClaudeManagedLifecycle(dataDir string) (bool, error) {
	target, err := resolveWindowsClaudeManagedPolicyTarget()
	if err != nil {
		return false, err
	}
	if !target.policyExists || !target.registered {
		return false, nil
	}
	expected, err := filepath.Abs(strings.TrimSpace(dataDir))
	if err != nil {
		return false, fmt.Errorf("enterprise hooks: resolve expected managed Claude data dir: %w", err)
	}
	if strings.TrimSpace(dataDir) == "" || !sameWindowsEnterprisePath(expected, target.dataDir) {
		return false, fmt.Errorf(
			"enterprise hooks: managed Claude policy owns data dir %s, not %s",
			target.dataDir,
			dataDir,
		)
	}
	return true, nil
}

func resolveWindowsClaudeManagedPolicyTarget() (windowsClaudeManagedPolicyTarget, error) {
	profile, profileErr := windowsEnterpriseProfilePathResolver()
	if profileErr != nil {
		return windowsClaudeManagedPolicyTarget{}, fmt.Errorf("enterprise hooks: resolve current Windows profile: %w", profileErr)
	}
	profile, profileErr = filepath.Abs(profile)
	if profileErr != nil {
		return windowsClaudeManagedPolicyTarget{}, fmt.Errorf("enterprise hooks: resolve current Windows profile path: %w", profileErr)
	}
	profile = filepath.Clean(profile)
	target := windowsClaudeManagedPolicyTarget{dataDir: filepath.Join(profile, ".defenseclaw")}

	policyPath, policyErr := windowsClaudeManagedPolicyPath()
	if policyErr != nil {
		return target, policyErr
	}
	statePath := filepath.Join(filepath.Dir(policyPath), windowsClaudeManagedStateFile)
	policySnapshot, policyErr := snapshotWindowsManagedPolicy(policyPath)
	if policyErr != nil {
		return target, policyErr
	}
	stateSnapshot, stateErr := snapshotWindowsManagedState(statePath)
	if stateErr != nil {
		return target, stateErr
	}
	state, ownershipErr := validateExistingWindowsManagedPolicyOwnership(policySnapshot, stateSnapshot)
	if ownershipErr != nil {
		return target, ownershipErr
	}
	if !policySnapshot.existed {
		return target, nil
	}
	target.policyExists = true
	target.hookExecutable = state.HookExecutable
	target.policyPath = policyPath
	target.policyData = append([]byte(nil), policySnapshot.data...)
	target.gatewayAddr = state.GatewayAddr
	target.gatewayServiceName = state.GatewayServiceName

	tokenUser, tokenErr := windows.GetCurrentProcessToken().GetTokenUser()
	if tokenErr != nil {
		return target, fmt.Errorf("enterprise hooks: resolve current Windows hook SID: %w", tokenErr)
	}
	if tokenUser == nil || tokenUser.User.Sid == nil {
		return target, fmt.Errorf("enterprise hooks: current Windows hook token has no user SID")
	}
	target.targetSID = tokenUser.User.Sid
	for _, rawSID := range state.TargetSIDs {
		if strings.EqualFold(rawSID, target.targetSID.String()) {
			target.registered = true
			break
		}
	}
	if !target.registered {
		return target, nil
	}
	if _, _, err := validateWindowsEnterpriseHome(profile, target.targetSID.String()); err != nil {
		return target, err
	}
	return target, nil
}

func sameWindowsEnterprisePath(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return false
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	return errA == nil && errB == nil && strings.EqualFold(filepath.Clean(absA), filepath.Clean(absB))
}

func windowsClaudeManagedPolicyPath() (string, error) {
	path, err := windowsClaudeManagedPolicyPathResolver()
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("enterprise hooks: Claude Code managed policy path is not absolute: %s", path)
	}
	path = filepath.Clean(path)
	if !strings.EqualFold(filepath.Base(path), windowsClaudeManagedPolicyFile) || !strings.EqualFold(filepath.Base(filepath.Dir(path)), "managed-settings.d") {
		return "", fmt.Errorf("enterprise hooks: refusing noncanonical Claude Code managed policy path: %s", path)
	}
	return path, nil
}

func defaultWindowsClaudeManagedPolicyPath() (string, error) {
	programFiles, err := winpath.TrustedProgramFiles()
	if err != nil {
		return "", fmt.Errorf("enterprise hooks: resolve trusted Program Files: %w", err)
	}
	return filepath.Join(programFiles, "ClaudeCode", "managed-settings.d", windowsClaudeManagedPolicyFile), nil
}

// defaultWindowsClaudeHigherPolicyCheck authenticates the HKLM policy key,
// then lets the connector decide whether its Settings leave DefenseClaw's
// managed-settings.d hooks effective for this target's client: the policy
// carries the DefenseClaw matrix itself, carries only source-control keys, or
// sets managedSourcesBehavior: merge on a client that honours it (GAP-1731).
func defaultWindowsClaudeHigherPolicyCheck(opts connector.SetupOpts) error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\ClaudeCode`, registry.READ)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect Claude Code HKLM managed policy: %w", err)
	}
	defer key.Close()
	if err := validateWindowsClaudeRegistryPolicyKey(key); err != nil {
		return err
	}
	settings, _, err := key.GetStringValue("Settings")
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("enterprise hooks: read Claude Code HKLM Settings policy: %w", err)
	}
	if err := connector.ClaudeCodeOSAdminPolicyAdmitsManagedHooks(
		settings,
		`HKLM Settings policy (HKLM\SOFTWARE\Policies\ClaudeCode\Settings)`,
		opts,
	); err != nil {
		return fmt.Errorf("enterprise hooks: %w", err)
	}
	return nil
}

// CheckWindowsClaudeRegistryPolicyKey is the guardian's owner and DACL check
// of HKLM\SOFTWARE\Policies\ClaudeCode (defaultWindowsClaudeHigherPolicyCheck)
// for the Setup preflight, which refuses a key the guardian would refuse
// before anything changes (GAP-2261). It is nil when the key is absent or
// cannot be opened (the guardian then decides, as before), and the
// guardian's refusal when its owner or an allow ACE that can write it is
// not an administrator identity.
func CheckWindowsClaudeRegistryPolicyKey() error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\ClaudeCode`, registry.READ)
	if err != nil {
		return nil
	}
	defer key.Close()
	return validateWindowsClaudeRegistryPolicyKey(key)
}

func validateWindowsClaudeRegistryPolicyKey(key registry.Key) error {
	sd, err := windows.GetSecurityInfo(
		windows.Handle(key),
		windows.SE_REGISTRY_KEY,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect Claude Code HKLM policy key security: %w", err)
	}
	if sd == nil {
		return fmt.Errorf("enterprise hooks: Claude Code HKLM policy key has no security descriptor")
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect Claude Code HKLM policy key owner: %w", err)
	}
	if !windowsEnterpriseAdminIdentity(owner) {
		return fmt.Errorf(
			"enterprise hooks: Claude Code HKLM policy key owner %s is not trusted",
			windowsSIDString(owner),
		)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect Claude Code HKLM policy key DACL: %w", err)
	}
	if dacl == nil {
		return fmt.Errorf("enterprise hooks: Claude Code HKLM policy key has a null DACL")
	}
	return rejectWindowsClaudeRegistryPolicyWriteACEs(`HKLM\SOFTWARE\Policies\ClaudeCode`, dacl)
}

func rejectWindowsClaudeRegistryPolicyWriteACEs(label string, dacl *windows.ACL) error {
	const (
		accessAllowedObjectACEType         = 0x5
		accessAllowedCallbackACEType       = 0x9
		accessAllowedCallbackObjectACEType = 0xB
	)
	writeLike := windows.ACCESS_MASK(
		windows.GENERIC_ALL |
			windows.GENERIC_WRITE |
			windows.DELETE |
			windows.WRITE_DAC |
			windows.WRITE_OWNER |
			registry.SET_VALUE |
			registry.CREATE_SUB_KEY |
			registry.CREATE_LINK,
	)
	for index := uint16(0); index < dacl.AceCount; index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(index), &ace); err != nil {
			return fmt.Errorf("enterprise hooks: inspect Windows registry ACE %d for %s: %w", index, label, err)
		}
		if ace == nil || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Mask&writeLike == 0 {
			continue
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		case accessAllowedObjectACEType, accessAllowedCallbackACEType, accessAllowedCallbackObjectACEType:
			return fmt.Errorf(
				"enterprise hooks: unsupported Windows registry allow ACE type 0x%x on %s",
				ace.Header.AceType,
				label,
			)
		default:
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !windowsEnterpriseAdminIdentity(sid) {
			return fmt.Errorf(
				"enterprise hooks: untrusted Windows principal %s has write-like registry access mask 0x%x on %s",
				windowsSIDString(sid),
				uint32(ace.Mask),
				label,
			)
		}
	}
	return nil
}

// WithWindowsClaudeManagedPolicyTransaction runs fn, given the
// managed-settings.d directory, under the Claude Code managed policy
// transaction lock the lifecycle and the per-target installer hold. The
// standalone profile writes its version floor drop-in, a separate file in
// that directory, this way so it never races them; fn must not touch
// 90-defenseclaw.json or its ownership sidecar. Secure Client processes are
// refused: that profile has no version floor.
func WithWindowsClaudeManagedPolicyTransaction(fn func(policyDir string) error) error {
	if !windowsEnterpriseStandaloneProcess() {
		return errors.New("enterprise hooks: the Claude Code version floor applies only to the standalone profile")
	}
	return windowsClaudeManagedPolicyTransaction(func() error {
		path, err := windowsClaudeManagedPolicyPath()
		if err != nil {
			return err
		}
		return fn(filepath.Dir(path))
	})
}

// windowsClaudeManagedPolicyLinkKept reports, on the standalone profile, that a
// link or a non-folder sits at the managed-settings.d folder or on its path
// (GAP-0758). A teardown or a read then treats the Claude machine policy as
// absent: nothing behind the link is read, changed or removed.
func windowsClaudeManagedPolicyLinkKept() (bool, error) {
	path, err := windowsClaudeManagedPolicyPath()
	if err != nil {
		return false, err
	}
	return windowsManagedPolicyLinkKept(filepath.Dir(path))
}

// WindowsClaudeManagedPolicyFolderKept reports (standalone only) that a link
// or a non-folder sits at the Claude Code managed-settings.d folder or on its
// path, and names it. The version-floor teardown in the policy package keeps it
// and drops only DefenseClaw's own record (GAP-0758).
func WindowsClaudeManagedPolicyFolderKept() (bool, error) {
	return windowsClaudeManagedPolicyLinkKept()
}

// windowsClaudeManagedPolicyDirPlain reports whether the managed-settings.d
// folder exists as a real folder. The guardian's every-pass helpers (the drift
// restore, the hooks-only lock) have nothing to restore or lock without one, so
// they must not create it, and a link kept there is named and left (GAP-0758).
// Secure Client reports true and keeps its earlier preparation.
func windowsClaudeManagedPolicyDirPlain() (bool, error) {
	path, err := windowsClaudeManagedPolicyPath()
	if err != nil {
		return false, err
	}
	state, err := windowsManagedPolicyTeardownState(filepath.Dir(path))
	return err == nil && state == windowsManagedPolicyDirPlain, err
}

// withWindowsClaudeManagedPolicyTeardownTransaction is the transaction of a
// teardown, a read and the publication of an enrollment: it creates no folder
// (an absent folder holds no policy, so fn runs without a lock) and skips fn
// when a link is kept at the folder. A real folder takes the usual
// transaction. Secure Client always takes the usual transaction.
func withWindowsClaudeManagedPolicyTeardownTransaction(fn func() error) error {
	path, err := windowsClaudeManagedPolicyPath()
	if err != nil {
		return err
	}
	state, err := windowsManagedPolicyTeardownState(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect Claude Code managed policy directory: %w", err)
	}
	switch state {
	case windowsManagedPolicyDirKept:
		return nil
	case windowsManagedPolicyDirAbsent:
		return fn()
	}
	return windowsClaudeManagedPolicyTransaction(fn)
}

// windowsClaudeManagedPolicyTransactionFor picks the transaction that restores
// snapshot: an empty snapshot puts nothing back, so it must not create the
// folder; one that held the policy writes it.
func windowsClaudeManagedPolicyTransactionFor(
	snapshot WindowsClaudeManagedPolicyTeardownSnapshot,
) func(func() error) error {
	if !snapshot.PolicyExisted && !snapshot.StateExisted {
		return withWindowsClaudeManagedPolicyTeardownTransaction
	}
	return windowsClaudeManagedPolicyTransaction
}

func withWindowsClaudeManagedPolicyTransaction(fn func() error) error {
	policyPath, err := windowsClaudeManagedPolicyPath()
	if err != nil {
		return err
	}
	policyDir := filepath.Dir(policyPath)
	if err := ensureWindowsManagedPolicyDirectory(policyDir); err != nil {
		return err
	}
	lockPath := filepath.Join(policyDir, windowsClaudeManagedLockFile)
	if info, statErr := os.Lstat(lockPath); statErr == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("enterprise hooks: refusing non-regular managed policy transaction lock: %s", lockPath)
		}
		if _, err := repairWindowsManagedLockFile(lockPath, false, windowsManagedPolicyFileTrustCheck); err != nil {
			return fmt.Errorf("enterprise hooks: managed policy transaction lock is untrusted: %w", err)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("enterprise hooks: inspect managed policy transaction lock: %w", statErr)
	}

	deadline := time.Now().Add(windowsClaudeManagedLockTimeout)
	for {
		lock, lockErr := openWindowsClaudeManagedPolicyLockFile(lockPath)
		if lockErr == nil {
			defer windows.CloseHandle(lock)
			if err := setWindowsManagedPolicyProtection(lockPath, false, false); err != nil {
				return fmt.Errorf("enterprise hooks: harden managed policy transaction lock: %w", err)
			}
			if err := windowsManagedPolicyFileTrustCheck(lockPath); err != nil {
				return fmt.Errorf("enterprise hooks: verify managed policy transaction lock: %w", err)
			}
			return fn()
		}
		if !errors.Is(lockErr, windows.ERROR_SHARING_VIOLATION) && !errors.Is(lockErr, windows.ERROR_LOCK_VIOLATION) {
			return fmt.Errorf("enterprise hooks: acquire managed policy transaction lock: %w", lockErr)
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf(
				"enterprise hooks: timed out after %s waiting for managed policy transaction lock",
				windowsClaudeManagedLockTimeout,
			)
		}
		delay := windowsClaudeManagedLockRetry
		if remaining := time.Until(deadline); remaining < delay {
			delay = remaining
		}
		if delay > 0 {
			time.Sleep(delay)
		}
	}
}

func openWindowsClaudeManagedPolicyLockFile(path string) (windows.Handle, error) {
	extended, err := winpath.Extended(path)
	if err != nil {
		return 0, err
	}
	pathPtr, err := windows.UTF16PtrFromString(extended)
	if err != nil {
		return 0, err
	}
	// Exclusivity comes from the zero share mode, not the access mask; the
	// lock's content is never written. Read-only access also opens a lock
	// file that carries the ReadOnly attribute, which a write open refuses
	// with access denied.
	return windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		0,
		nil,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_HIDDEN,
		0,
	)
}

func installWindowsClaudeManagedPolicy(body []byte, opts connector.SetupOpts, targetSID *windows.SID) (path string, rollback func() error, err error) {
	return installWindowsClaudeManagedPolicyKeepingPublished(body, nil, opts, targetSID)
}

// installWindowsClaudeManagedPolicyKeepingPublished enrolls targetSID like
// installWindowsClaudeManagedPolicy, except that a published body keep accepts
// is kept byte for byte and only the SID is added. The choice is made under
// the transaction lock, after the published body is checked against its
// ownership state, so a concurrent publish is never replaced by a stale copy.
func installWindowsClaudeManagedPolicyKeepingPublished(
	body []byte,
	keep func(published []byte) bool,
	opts connector.SetupOpts,
	targetSID *windows.SID,
) (path string, rollback func() error, err error) {
	var unlockedRollback func() error
	var installedState []byte
	// The recorded-form search of an ensure pass renders the Claude policy
	// up to once per hook contract, lock and form, and every rendering
	// checks the hook executables it names; on a managed host that took
	// 9-14 s, all of it under the transaction lock, so Setup /uninstall and
	// the drop-in watcher timed out waiting for it (rel-1-0-10 GAP-1713).
	// The renderings are made here, before the lock; under it the drop-in
	// and its record are read and authenticated again, and any rendering
	// they need that was not made here is made there.
	renders := &windowsClaudeRecordedRenders{}
	if targetSID == nil {
		warmWindowsClaudeRecordedRenders(renders, opts)
	}
	// The same holds for keep: deferred staging of a pending account with no
	// known Claude version proves the published drop-in is a rendering of a
	// known contract, every contract, lock and form, which held the lock
	// about 5 s (rel-1-0-10 GAP-1742, after GAP-1713). It is decided here on
	// an unlocked read; under the lock that decision is used only for the
	// same bytes, after they are authenticated, and other bytes are decided
	// there.
	if keep != nil {
		keep = windowsClaudeKeepDecidedBeforeLock(keep)
	}
	err = windowsClaudeManagedPolicyTransaction(func() error {
		var transactionErr error
		path, unlockedRollback, transactionErr = installWindowsClaudeManagedPolicyUnlocked(&body, keep, opts, targetSID, renders)
		if transactionErr == nil {
			installedState, transactionErr = os.ReadFile(filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile))
			if transactionErr != nil && unlockedRollback != nil {
				if rollbackErr := unlockedRollback(); rollbackErr != nil {
					transactionErr = fmt.Errorf("%v (managed policy rollback failed: %v)", transactionErr, rollbackErr)
				}
			}
		}
		return transactionErr
	})
	if err == nil && unlockedRollback != nil {
		rollback = func() error {
			return windowsClaudeManagedPolicyTransaction(func() error {
				currentPolicy, policyErr := os.ReadFile(path)
				currentState, stateErr := os.ReadFile(filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile))
				if policyErr != nil || stateErr != nil || !bytes.Equal(currentPolicy, body) || !bytes.Equal(currentState, installedState) {
					return fmt.Errorf("enterprise hooks: refusing managed policy rollback after a concurrent policy change")
				}
				return unlockedRollback()
			})
		}
	}
	return path, rollback, err
}

// matchWindowsClaudeRecordedPolicy finds the recorded form of the published
// drop-in for record: the current rendering or an earlier form (the direct
// command, the 1.0.9 guard texts) under any recorded contract, with or without
// the managed-hooks-only lock. Any recorded form is this deployment's drop-in
// (rel-1-0-10 GAP-1495; while the launch folders are retired the form this
// process writes is the 1.0.9 one, GAP-1540). It reports unchanged when the
// published drop-in already is the current rendering for the image it names,
// and otherwise returns that rendering, for hookExecutable when moved (the
// same contract and lock, GAP-0751). A drop-in in no recorded form is refused.
//
// The contract and lock opts renders (the ones this process writes) are
// searched first: in steady state the published drop-in is that rendering,
// so an unchanged ensure pass renders it once instead of rendering every
// earlier contract, lock and form first, each rendering checking the hook
// executables again (about 12 s of CPU every guardian pass on a managed
// host, rel-1-0-10 GAP-1742). The set of recorded forms is unchanged.
func matchWindowsClaudeRecordedPolicy(
	renders *windowsClaudeRecordedRenders,
	record windowsClaudeManagedPolicyState,
	published []byte,
	moved bool,
	opts connector.SetupOpts,
) (body []byte, unchanged bool, err error) {
	for _, combo := range windowsClaudeRecordedCombos(strings.TrimSpace(opts.HookContractID), opts.ClaudeAllowManagedHooksOnly) {
		contract, lock := combo.contract, combo.lock
		current, err := renders.render(record, contract, lock)
		if err != nil {
			return nil, false, err
		}
		recognized := bytes.Equal(published, current)
		for _, form := range windowsClaudeRecordedForms {
			if recognized {
				break
			}
			earlier, err := renders.render(record, contract, lock, form)
			if err != nil {
				return nil, false, err
			}
			recognized = bytes.Equal(published, earlier)
		}
		if !recognized {
			continue
		}
		if !moved {
			return current, bytes.Equal(published, current), nil
		}
		next := record
		next.HookExecutable = filepath.Clean(opts.HookExecutable)
		current, err = renders.render(next, contract, lock)
		if err != nil {
			return nil, false, err
		}
		return current, false, nil
	}
	return nil, false, errors.New("enterprise hooks: existing Claude machine policy has an unrecognized registered command")
}

// windowsClaudeRecordedCombo is a hook contract and managed-hooks-only lock a
// recorded drop-in may have been rendered under.
type windowsClaudeRecordedCombo struct {
	contract string
	lock     bool
}

// windowsClaudeRecordedCombos is every contract and lock of
// windowsClaudeRecordedPolicyContracts, locked first, with contract and lock
// moved to the front when they are one of them. A contract that is not
// recorded is not added: the search accepts exactly the recorded set.
func windowsClaudeRecordedCombos(contract string, lock bool) []windowsClaudeRecordedCombo {
	preferred := windowsClaudeRecordedCombo{contract: contract, lock: lock}
	var combos []windowsClaudeRecordedCombo
	found := false
	for _, recorded := range windowsClaudeRecordedPolicyContracts() {
		for _, locked := range []bool{true, false} {
			combo := windowsClaudeRecordedCombo{contract: recorded, lock: locked}
			if combo == preferred {
				found = true
				continue
			}
			combos = append(combos, combo)
		}
	}
	if found {
		combos = append([]windowsClaudeRecordedCombo{preferred}, combos...)
	}
	return combos
}

// windowsClaudeRecordedRenderKey is everything a recorded-form rendering
// depends on that can differ within one process.
type windowsClaudeRecordedRenderKey struct {
	hookExecutable string
	gatewayAddr    string
	contract       string
	lock           bool
	form           windowsClaudeRecordedForm
	// delivery is the hook delivery the render reads
	// (renderWindowsClaudeRecordedPolicyForm): a rendering made for one
	// delivery mode never answers for the other (GAP-1761).
	delivery bool
}

// windowsClaudeRecordedRenders keeps the recorded-form renderings of one
// policy install, so the search under the transaction lock reuses the ones
// warmWindowsClaudeRecordedRenders made before it (GAP-1713). A nil value
// renders every time. It lives for one install only: a later pass renders,
// and checks the hook executables, again.
type windowsClaudeRecordedRenders struct {
	bodies map[windowsClaudeRecordedRenderKey][]byte
}

func (r *windowsClaudeRecordedRenders) render(
	record windowsClaudeManagedPolicyState,
	contract string,
	lock bool,
	form ...windowsClaudeRecordedForm,
) ([]byte, error) {
	resolved := windowsClaudeWrittenForm(record.HookExecutable)
	if len(form) > 0 {
		resolved = form[0]
	}
	if r == nil {
		return windowsClaudeRecordedPolicyRender(record, contract, lock, resolved)
	}
	key := windowsClaudeRecordedRenderKey{
		hookExecutable: record.HookExecutable,
		gatewayAddr:    record.GatewayAddr,
		contract:       contract,
		lock:           lock,
		form:           resolved,
		delivery:       secureClientHookDelivery() || resolved == windowsClaudeFormDirect,
	}
	if body, ok := r.bodies[key]; ok {
		return body, nil
	}
	body, err := windowsClaudeRecordedPolicyRender(record, contract, lock, resolved)
	if err != nil {
		return nil, err
	}
	if r.bodies == nil {
		r.bodies = make(map[windowsClaudeRecordedRenderKey][]byte)
	}
	r.bodies[key] = body
	return body, nil
}

// warmWindowsClaudeRecordedRenders runs, before the transaction lock, the
// recorded-form search an ensure pass then runs under it, on an unlocked
// read of the drop-in and its ownership record, and keeps the renderings in
// renders. Nothing is decided from this read; a read that fails, or a drop-in
// that is absent, in no recorded form or behind a link kept at the folder
// (nothing behind it is read, GAP-0758), leaves renders as it is.
func warmWindowsClaudeRecordedRenders(renders *windowsClaudeRecordedRenders, opts connector.SetupOpts) {
	path, err := windowsClaudeManagedPolicyPath()
	if err != nil {
		return
	}
	if kept, keptErr := windowsManagedPolicyLinkKept(filepath.Dir(path)); keptErr != nil || kept {
		return
	}
	policy, err := snapshotWindowsManagedPolicy(path)
	if err != nil || !policy.existed {
		return
	}
	state, err := snapshotWindowsManagedState(filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile))
	if err != nil || !state.existed {
		return
	}
	record, err := validateExistingWindowsManagedPolicyOwnership(policy, state)
	if err != nil {
		return
	}
	moved := !sameWindowsEnterprisePath(record.HookExecutable, opts.HookExecutable) &&
		sameWindowsManagedHookImage(record.HookExecutable, opts.HookExecutable)
	_, _, _ = matchWindowsClaudeRecordedPolicy(renders, record, policy.data, moved, opts)
}

// windowsClaudeKeepDecidedBeforeLock reads the published drop-in without the
// transaction lock and returns keep, answering from that read for the same
// bytes. keep renders the recorded forms and checks the hook executables,
// so its answer can change with them between the read and the lock; that is
// no weaker than asking under the lock, which does not cover the hook images
// either, and the body staging publishes is rendered and checked outside it
// anyway. Bytes that changed since the read are asked again. Nothing is kept
// on this read alone: the caller asks only about a drop-in it has
// authenticated under the lock.
// A read that fails, a drop-in that is absent, or one behind a link kept at
// the folder (nothing behind it is read, GAP-0758) leaves keep as it is.
func windowsClaudeKeepDecidedBeforeLock(keep func(published []byte) bool) func(published []byte) bool {
	path, err := windowsClaudeManagedPolicyPath()
	if err != nil {
		return keep
	}
	if kept, keptErr := windowsManagedPolicyLinkKept(filepath.Dir(path)); keptErr != nil || kept {
		return keep
	}
	policy, err := snapshotWindowsManagedPolicy(path)
	if err != nil || !policy.existed {
		return keep
	}
	read := policy.data
	decided := keep(read)
	return func(published []byte) bool {
		if bytes.Equal(published, read) {
			return decided
		}
		return keep(published)
	}
}

// installWindowsClaudeManagedPolicyUnlocked publishes *bodyRef, or keeps the
// published body when keep accepts it, and leaves the body it wrote in
// *bodyRef. renders holds the recorded-form renderings made before the lock.
func installWindowsClaudeManagedPolicyUnlocked(
	bodyRef *[]byte,
	keep func(published []byte) bool,
	opts connector.SetupOpts,
	targetSID *windows.SID,
	renders *windowsClaudeRecordedRenders,
) (string, func() error, error) {
	body := *bodyRef
	if err := windowsClaudeHigherPolicyCheck(opts); err != nil {
		return "", nil, err
	}
	path, err := windowsClaudeManagedPolicyPath()
	if err != nil {
		return "", nil, err
	}
	if err := inspectWindowsClaudeFilePolicyCompatibility(path); err != nil {
		return "", nil, err
	}
	statePath := filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile)
	// Reclaim any orphaned policy left by a partial prior uninstall
	// before we snapshot. Otherwise ownership validation below refuses
	// this write forever on any machine whose previous teardown could
	// not fully remove the policy file. No-op unless the exact orphan
	// signature (policy file present, state sidecar absent) is on
	// disk. See reclaimOrphanClaudeManagedPolicy for the trust
	// argument.
	if err := reclaimOrphanClaudeManagedPolicy(path, statePath); err != nil {
		return "", nil, err
	}
	policySnapshot, err := snapshotWindowsManagedPolicy(path)
	if err != nil {
		return "", nil, err
	}
	stateSnapshot, err := snapshotWindowsManagedState(statePath)
	if err != nil {
		return "", nil, err
	}
	recoverMissingPolicy := !policySnapshot.existed && stateSnapshot.existed
	var existingState windowsClaudeManagedPolicyState
	if recoverMissingPolicy {
		existingState, err = validateWindowsClaudeMissingPolicyRecovery(
			body,
			opts,
			targetSID,
			policySnapshot,
			stateSnapshot,
		)
	} else {
		existingState, err = validateExistingWindowsManagedPolicyOwnership(
			policySnapshot,
			stateSnapshot,
		)
	}
	if err != nil {
		return "", nil, err
	}
	// A policy an earlier hook image of this install published (the
	// transition image, or an earlier launch folder) is this deployment's and
	// is rewritten for the current image: that is the switch (GAP-0751).
	moved := !sameWindowsEnterprisePath(existingState.HookExecutable, opts.HookExecutable) &&
		sameWindowsManagedHookImage(existingState.HookExecutable, opts.HookExecutable)
	// The published body matches its ownership state here, so keeping it
	// keeps what this deployment published last, unless it names an earlier
	// image.
	if keep != nil && policySnapshot.existed && !recoverMissingPolicy && !moved && keep(policySnapshot.data) {
		body = policySnapshot.data
		*bodyRef = body
	}
	// A configured connector needs a guard before any account enrolls. An
	// ensure pass keeps the published contract, but upgrades an authenticated
	// direct command even when every enrolled account is signed out.
	if targetSID == nil && policySnapshot.existed {
		if existingState.SchemaVersion != 2 ||
			!sameWindowsManagedHookImage(existingState.HookExecutable, opts.HookExecutable) ||
			existingState.GatewayAddr != opts.APIAddr ||
			existingState.GatewayServiceName != os.Getenv(connector.WindowsGatewayServiceNameEnv) {
			return "", nil, errors.New("enterprise hooks: existing Claude machine policy belongs to another protected deployment")
		}
		upgraded, unchanged, err := matchWindowsClaudeRecordedPolicy(
			renders,
			existingState,
			policySnapshot.data,
			moved,
			opts,
		)
		if err != nil {
			return "", nil, err
		}
		if unchanged {
			return path, nil, nil
		}
		body = upgraded
		*bodyRef = body
	}
	// The transaction (withWindowsClaudeManagedPolicyTransaction) has
	// already created managed-settings.d and ClaudeCode, and recorded the
	// ones it created (GAP-0091), before it took its lock file in there;
	// this only checks them again. A rollback below leaves both folders, and
	// their records with them: the lock files stay in managed-settings.d, so
	// neither folder is empty, and a purge removes both once it is
	// (GAP-0091 review 2 S1).
	if err := ensureWindowsManagedPolicyDirectory(filepath.Dir(path)); err != nil {
		return "", nil, err
	}

	targets := append([]string{}, existingState.TargetSIDs...)
	if targetSID != nil {
		targets = append(targets, targetSID.String())
	}
	targets, err = canonicalWindowsClaudeTargetSIDs(targets)
	if err != nil {
		return "", nil, err
	}
	if recoverMissingPolicy &&
		!equalWindowsClaudeTargetSIDs(targets, existingState.TargetSIDs) {
		return "", nil, errors.New(
			"enterprise hooks: missing-policy recovery cannot change Claude target enrollment",
		)
	}
	gatewayAddr, err := connector.NormalizeWindowsManagedGatewayAddr(opts.APIAddr)
	if err != nil {
		return "", nil, err
	}
	gatewayServiceName := os.Getenv(connector.WindowsGatewayServiceNameEnv)
	if err := connector.ValidateWindowsManagedGatewayServiceName(gatewayServiceName); err != nil {
		return "", nil, err
	}
	state := windowsClaudeManagedPolicyState{
		SchemaVersion:      2,
		PolicySHA256:       windowsManagedPolicyDigest(body),
		HookExecutable:     filepath.Clean(opts.HookExecutable),
		GatewayAddr:        gatewayAddr,
		GatewayServiceName: gatewayServiceName,
		TargetSIDs:         targets,
	}
	stateBody, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return "", nil, err
	}
	stateBody = append(stateBody, '\n')

	rollback := func() error {
		var failures []string
		for _, snapshot := range []windowsManagedFileSnapshot{policySnapshot, stateSnapshot} {
			if err := restoreWindowsManagedFile(snapshot); err != nil {
				failures = append(failures, err.Error())
			}
		}
		if len(failures) > 0 {
			return fmt.Errorf("%s", strings.Join(failures, "; "))
		}
		return nil
	}
	if err := windowsManagedPolicyWriter(path, body, true); err != nil {
		_ = rollback()
		return "", nil, err
	}
	// The sidecar contains only integrity metadata and the target SID allow-list.
	// Standard-user hook processes must be able to read it to decide whether the
	// invoking SID is registered; write access remains Administrator/System-only.
	if err := windowsManagedPolicyWriter(statePath, stateBody, true); err != nil {
		_ = rollback()
		return "", nil, err
	}
	if err := verifyWindowsClaudeManagedPolicy(path, body); err != nil {
		_ = rollback()
		return "", nil, err
	}
	return path, rollback, nil
}

func removeWindowsClaudeManagedPolicyTarget(targetSID *windows.SID) error {
	return withWindowsClaudeManagedPolicyTeardownTransaction(func() error {
		return removeWindowsClaudeManagedPolicyTargetUnlocked(targetSID)
	})
}

func removeWindowsClaudeManagedPolicyTargetUnlocked(targetSID *windows.SID) error {
	if targetSID == nil {
		return fmt.Errorf("enterprise hooks: target SID is required for managed policy removal")
	}
	path, err := windowsClaudeManagedPolicyPath()
	if err != nil {
		return err
	}
	statePath := filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile)
	policySnapshot, err := snapshotWindowsManagedPolicy(path)
	if err != nil {
		return err
	}
	stateSnapshot, err := snapshotWindowsManagedState(statePath)
	if err != nil {
		return err
	}
	state, err := validateExistingWindowsManagedPolicyOwnership(policySnapshot, stateSnapshot)
	if err != nil {
		return err
	}
	if !policySnapshot.existed {
		return nil
	}

	target := targetSID.String()
	remaining := make([]string, 0, len(state.TargetSIDs))
	found := false
	for _, sid := range state.TargetSIDs {
		if strings.EqualFold(strings.TrimSpace(sid), target) {
			found = true
			continue
		}
		remaining = append(remaining, sid)
	}
	if !found {
		return nil
	}
	remaining = sortedUnique(remaining)

	rollback := func(cause error) error {
		var failures []string
		for _, snapshot := range []windowsManagedFileSnapshot{policySnapshot, stateSnapshot} {
			if restoreErr := restoreWindowsManagedFile(snapshot); restoreErr != nil {
				failures = append(failures, restoreErr.Error())
			}
		}
		if len(failures) > 0 {
			return fmt.Errorf("%v (managed policy rollback failed: %s)", cause, strings.Join(failures, "; "))
		}
		return cause
	}

	if len(remaining) > 0 || windowsEnterpriseStandaloneProcess() {
		state.TargetSIDs = remaining
		stateBody, marshalErr := json.MarshalIndent(state, "", "  ")
		if marshalErr != nil {
			return marshalErr
		}
		stateBody = append(stateBody, '\n')
		if err := windowsManagedPolicyWriter(statePath, stateBody, true); err != nil {
			return rollback(err)
		}
		if err := verifyWindowsClaudeManagedPolicy(path, policySnapshot.data); err != nil {
			return rollback(err)
		}
		return nil
	}

	if err := os.Remove(path); err != nil {
		return rollback(fmt.Errorf("enterprise hooks: remove Claude Code managed hook policy: %w", err))
	}
	if err := os.Remove(statePath); err != nil {
		return rollback(fmt.Errorf("enterprise hooks: remove Claude Code managed hook ownership metadata: %w", err))
	}
	for _, removed := range []string{path, statePath} {
		if _, err := os.Lstat(removed); !errors.Is(err, os.ErrNotExist) {
			if err == nil {
				err = fmt.Errorf("artifact still exists")
			}
			return rollback(fmt.Errorf("enterprise hooks: verify managed policy removal for %s: %w", removed, err))
		}
	}
	return nil
}

func validateExistingWindowsManagedPolicyOwnership(policy, state windowsManagedFileSnapshot) (windowsClaudeManagedPolicyState, error) {
	if policy.existed != state.existed {
		return windowsClaudeManagedPolicyState{}, fmt.Errorf("enterprise hooks: Claude Code managed policy ownership metadata is incomplete; refusing to overwrite %s", policy.path)
	}
	if !policy.existed {
		return windowsClaudeManagedPolicyState{}, nil
	}
	if err := windowsManagedPolicyFileTrustCheck(policy.path); err != nil {
		return windowsClaudeManagedPolicyState{}, err
	}
	if err := windowsManagedPolicyFileTrustCheck(state.path); err != nil {
		return windowsClaudeManagedPolicyState{}, err
	}
	var parsed windowsClaudeManagedPolicyState
	if err := decodeWindowsClaudeManagedPolicyState(state.data, &parsed); err != nil ||
		(parsed.SchemaVersion != 1 && parsed.SchemaVersion != 2) {
		return windowsClaudeManagedPolicyState{}, fmt.Errorf("enterprise hooks: invalid Claude Code managed policy ownership metadata")
	}
	if parsed.PolicySHA256 != windowsManagedPolicyDigest(policy.data) {
		return windowsClaudeManagedPolicyState{}, fmt.Errorf("enterprise hooks: Claude Code managed policy was changed outside DefenseClaw; refusing to overwrite administrator edits")
	}
	if !filepath.IsAbs(parsed.HookExecutable) || filepath.Clean(parsed.HookExecutable) != parsed.HookExecutable {
		return windowsClaudeManagedPolicyState{}, fmt.Errorf("enterprise hooks: invalid Claude Code managed policy hook executable ownership metadata")
	}
	if parsed.SchemaVersion == 2 {
		gatewayAddr, err := connector.NormalizeWindowsManagedGatewayAddr(parsed.GatewayAddr)
		if err != nil || gatewayAddr != parsed.GatewayAddr {
			return windowsClaudeManagedPolicyState{}, errors.New("enterprise hooks: invalid Claude managed gateway address")
		}
		if err := connector.ValidateWindowsManagedGatewayServiceName(parsed.GatewayServiceName); err != nil {
			return windowsClaudeManagedPolicyState{}, err
		}
	}
	targets, err := canonicalWindowsClaudeTargetSIDs(parsed.TargetSIDs)
	if err != nil {
		return windowsClaudeManagedPolicyState{}, err
	}
	parsed.TargetSIDs = targets
	return parsed, nil
}

// windowsClaudeRecordedPolicyDigestMatches reports that digest is the
// SHA-256 of a policy DefenseClaw renders for record (any recorded contract,
// with or without the managed-hooks-only lock, in any recorded form).
func windowsClaudeRecordedPolicyDigestMatches(record windowsClaudeManagedPolicyState, digest string) bool {
	for _, contract := range windowsClaudeRecordedPolicyContracts() {
		for _, lock := range []bool{true, false} {
			for _, form := range windowsClaudeRecordedForms {
				rendered, err := renderWindowsClaudeRecordedPolicy(record, contract, lock, form)
				if err == nil && windowsManagedPolicyDigest(rendered) == digest {
					return true
				}
			}
		}
	}
	return false
}

func validateWindowsClaudeMissingPolicyRecovery(
	expectedPolicy []byte,
	opts connector.SetupOpts,
	targetSID *windows.SID,
	policy windowsManagedFileSnapshot,
	state windowsManagedFileSnapshot,
) (windowsClaudeManagedPolicyState, error) {
	if policy.existed || !state.existed {
		return windowsClaudeManagedPolicyState{}, errors.New(
			"enterprise hooks: missing-policy recovery requires an absent policy and existing ownership metadata",
		)
	}
	if err := windowsManagedPolicyFileTrustCheck(state.path); err != nil {
		return windowsClaudeManagedPolicyState{}, fmt.Errorf(
			"enterprise hooks: missing-policy recovery state is untrusted: %w",
			err,
		)
	}
	var parsed windowsClaudeManagedPolicyState
	if err := decodeWindowsClaudeManagedPolicyState(state.data, &parsed); err != nil ||
		parsed.SchemaVersion != 2 {
		return windowsClaudeManagedPolicyState{}, errors.New(
			"enterprise hooks: missing-policy recovery requires strict schema-v2 ownership metadata",
		)
	}
	canonicalTargets, err := canonicalWindowsClaudeTargetSIDs(parsed.TargetSIDs)
	if err != nil || !equalWindowsClaudeTargetSIDs(parsed.TargetSIDs, canonicalTargets) {
		return windowsClaudeManagedPolicyState{}, errors.New(
			"enterprise hooks: missing-policy recovery ownership metadata has a noncanonical target set",
		)
	}
	expectedHook := filepath.Clean(opts.HookExecutable)
	// Ownership metadata an earlier hook image of this install recorded
	// authenticates the policy rendered for that image; the recovery then
	// publishes it for the current one (GAP-0751).
	moved := parsed.HookExecutable != expectedHook && filepath.IsAbs(expectedHook) &&
		sameWindowsManagedHookImageExact(parsed.HookExecutable, expectedHook) &&
		windowsClaudeRecordedPolicyDigestMatches(parsed, parsed.PolicySHA256)
	if !moved && parsed.PolicySHA256 != windowsManagedPolicyDigest(expectedPolicy) {
		return windowsClaudeManagedPolicyState{}, errors.New(
			"enterprise hooks: missing-policy recovery ownership metadata does not authenticate the freshly rendered policy",
		)
	}
	if !filepath.IsAbs(expectedHook) ||
		parsed.HookExecutable != expectedHook && !moved {
		return windowsClaudeManagedPolicyState{}, errors.New(
			"enterprise hooks: missing-policy recovery hook executable identity mismatch",
		)
	}
	expectedGatewayAddr, err := connector.NormalizeWindowsManagedGatewayAddr(
		opts.APIAddr,
	)
	if err != nil || parsed.GatewayAddr != expectedGatewayAddr {
		return windowsClaudeManagedPolicyState{}, errors.New(
			"enterprise hooks: missing-policy recovery gateway identity mismatch",
		)
	}
	expectedGatewayService := os.Getenv(connector.WindowsGatewayServiceNameEnv)
	if err := connector.ValidateWindowsManagedGatewayServiceName(
		expectedGatewayService,
	); err != nil ||
		parsed.GatewayServiceName != expectedGatewayService {
		return windowsClaudeManagedPolicyState{}, errors.New(
			"enterprise hooks: missing-policy recovery gateway service identity mismatch",
		)
	}
	// A machine-policy ensure has no target SID. Its authority is limited to
	// restoring the exact authenticated set in this ownership state; the
	// caller below also rejects any change to that set during recovery.
	targetEnrolled := targetSID == nil
	if targetSID != nil {
		for _, sid := range canonicalTargets {
			if sid == targetSID.String() {
				targetEnrolled = true
				break
			}
		}
	}
	if !targetEnrolled {
		return windowsClaudeManagedPolicyState{}, errors.New(
			"enterprise hooks: missing-policy recovery target SID is not already enrolled",
		)
	}
	canonicalState, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		return windowsClaudeManagedPolicyState{}, err
	}
	canonicalState = append(canonicalState, '\n')
	if !bytes.Equal(state.data, canonicalState) {
		return windowsClaudeManagedPolicyState{}, errors.New(
			"enterprise hooks: missing-policy recovery ownership metadata is not canonical",
		)
	}
	return parsed, nil
}

func decodeWindowsClaudeManagedPolicyState(data []byte, state *windowsClaudeManagedPolicyState) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(state); err != nil {
		return err
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values are not allowed")
		}
		return err
	}
	return nil
}

func canonicalWindowsClaudeTargetSIDs(values []string) ([]string, error) {
	if len(values) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, rawSID := range values {
		sid, err := windows.StringToSid(strings.TrimSpace(rawSID))
		if err != nil || sid == nil || windowsEnterpriseSystemIdentity(sid) {
			return nil, fmt.Errorf(
				"enterprise hooks: invalid target SID %q in Claude Code managed policy ownership metadata",
				rawSID,
			)
		}
		canonical := sid.String()
		if _, duplicate := seen[canonical]; duplicate {
			continue
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
	}
	sort.Strings(result)
	return result, nil
}

func inspectWindowsClaudeFilePolicyCompatibility(policyPath string) error {
	root := filepath.Dir(filepath.Dir(policyPath))
	rootExists, err := validateExistingWindowsManagedPolicyDirectory(root)
	if err != nil {
		return fmt.Errorf("enterprise hooks: Claude Code managed policy root is untrusted: %w", err)
	}
	paths := []string{filepath.Join(root, "managed-settings.json")}
	dropin := filepath.Dir(policyPath)
	dropinExists, err := validateExistingWindowsManagedPolicyDirectory(dropin)
	if err != nil {
		return fmt.Errorf("enterprise hooks: Claude Code managed policy drop-in is untrusted: %w", err)
	}
	if dropinExists {
		entries, readErr := os.ReadDir(dropin)
		if readErr != nil {
			return fmt.Errorf("enterprise hooks: inspect Claude Code managed policy drop-ins: %w", readErr)
		}
		dropins := make([]string, 0, len(entries))
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(strings.ToLower(name), ".json") || strings.EqualFold(name, windowsClaudeManagedPolicyFile) {
				continue
			}
			dropins = append(dropins, filepath.Join(dropin, name))
		}
		sort.Slice(dropins, func(i, j int) bool {
			return strings.ToLower(filepath.Base(dropins[i])) < strings.ToLower(filepath.Base(dropins[j]))
		})
		paths = append(paths, dropins...)
	}
	_ = rootExists
	disableAllHooks := false
	policyHelper := false
	for _, path := range paths {
		data, exists, err := readTrustedWindowsManagedPolicyFile(path)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		settings := map[string]interface{}{}
		if err := json.Unmarshal(data, &settings); err != nil {
			return fmt.Errorf("enterprise hooks: parse Claude Code managed policy %s: %w", path, err)
		}
		if raw, exists := settings["disableAllHooks"]; exists {
			value, ok := raw.(bool)
			if !ok {
				return fmt.Errorf("enterprise hooks: Claude Code managed disableAllHooks is not boolean in %s", path)
			}
			disableAllHooks = value
		}
		if raw, exists := settings["policyHelper"]; exists && raw != nil {
			policyHelper = true
		}
	}
	if policyHelper {
		return fmt.Errorf("enterprise hooks: Claude Code policyHelper supersedes file-based managed hooks; add DefenseClaw hooks to the helper output")
	}
	if disableAllHooks {
		return fmt.Errorf("enterprise hooks: Claude Code managed policy disables all hooks")
	}
	return nil
}

func validateExistingWindowsManagedPolicyDirectory(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("expected a regular directory: %s", path)
	}
	if err := rejectWindowsReparseChain(path); err != nil {
		return false, err
	}
	if err := windowsManagedPolicyDirTrustCheck(path); err != nil {
		return false, err
	}
	return true, nil
}

func readTrustedWindowsManagedPolicyFile(path string) ([]byte, bool, error) {
	var data []byte
	var seen bool
	read := func() error {
		var readErr error
		data, readErr = readTrustedWindowsManagedPolicyFileOnce(path, &seen)
		return readErr
	}
	// An absent managed policy file is an answer: one confirming look.
	err := safefile.RetryOptionalRead(read)
	if seen && safefile.IsTransientReadError(err) {
		err = safefile.RetryPublishedRead(read)
	}
	if errors.Is(err, os.ErrNotExist) && !seen {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// Each retry rechecks the pathname, protection, and opened file together.
func readTrustedWindowsManagedPolicyFileOnce(path string, seen *bool) ([]byte, error) {
	info, err := pathidentity.LstatPinned(path)
	if err != nil {
		if *seen {
			err = safefile.NameVanished(err)
		}
		return nil, fmt.Errorf("enterprise hooks: inspect Claude Code managed policy %s: %w", path, err)
	}
	*seen = true
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("enterprise hooks: refusing non-regular Claude Code managed policy: %s", path)
	}
	if info.Size() > windowsClaudeManagedPolicyLimit {
		return nil, fmt.Errorf("enterprise hooks: Claude Code managed policy is too large: %s", path)
	}
	if err := rejectWindowsReparseChain(path); err != nil {
		return nil, err
	}
	if err := windowsManagedPolicyFileTrustCheck(path); err != nil {
		return nil, fmt.Errorf("enterprise hooks: untrusted Claude Code managed policy source %s: %w", path, err)
	}
	file, err := winpath.OpenReadShared(path)
	if err != nil {
		return nil, fmt.Errorf("enterprise hooks: open Claude Code managed policy %s: %w", path, safefile.NameVanished(err))
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("enterprise hooks: inspect opened Claude Code managed policy %s: %w", path, err)
	}
	if !openedInfo.Mode().IsRegular() || openedInfo.Size() > windowsClaudeManagedPolicyLimit {
		return nil, fmt.Errorf("enterprise hooks: Claude Code managed policy changed type or size: %s", path)
	}
	if !os.SameFile(info, openedInfo) {
		return nil, fmt.Errorf("enterprise hooks: Claude Code managed policy changed identity: %s: %w", path, safefile.ErrReadIdentityChanged)
	}
	data, err := io.ReadAll(io.LimitReader(file, windowsClaudeManagedPolicyLimit+1))
	if err != nil {
		return nil, fmt.Errorf("enterprise hooks: read Claude Code managed policy %s: %w", path, err)
	}
	if len(data) > windowsClaudeManagedPolicyLimit {
		return nil, fmt.Errorf("enterprise hooks: Claude Code managed policy is too large: %s", path)
	}
	current, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("enterprise hooks: re-inspect Claude Code managed policy %s: %w", path, safefile.NameVanished(err))
	}
	if !current.Mode().IsRegular() {
		return nil, fmt.Errorf("enterprise hooks: Claude Code managed policy changed type during read: %s", path)
	}
	if !os.SameFile(openedInfo, current) {
		return nil, fmt.Errorf("enterprise hooks: Claude Code managed policy changed identity during read: %s: %w", path, safefile.ErrReadIdentityChanged)
	}
	return data, nil
}

func ensureWindowsManagedPolicyDirectory(path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("enterprise hooks: resolve Claude Code managed policy directory: %w", err)
	}
	path = filepath.Clean(absolute)
	if err := rejectWindowsReparseChain(path); err != nil {
		return err
	}
	missing := make([]string, 0, 2)
	current := path
	for {
		info, statErr := os.Lstat(current)
		if statErr == nil {
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("enterprise hooks: managed policy ancestor is not a regular directory: %s", current)
			}
			// Validate before creating anything. The production trust check
			// validates this directory and its complete existing ancestor chain.
			if err := windowsManagedPolicyAncestorTrustCheck(current); err != nil {
				// The policy folder itself, or a vendor folder directly under
				// ProgramData or Program Files, may have been created by MDM,
				// the vendor installer, or a standard user before DefenseClaw.
				// An elevated caller takes it over; anything else stays fatal.
				if !windowsManagedPolicyFolderRepairable(current, path) {
					return fmt.Errorf("enterprise hooks: managed policy ancestor is untrusted: %w", err)
				}
				if repairErr := repairWindowsManagedPolicyFolder(current, windowsManagedPolicyAncestorTrustCheck); repairErr != nil {
					return fmt.Errorf("enterprise hooks: managed policy ancestor is untrusted: %w", errors.Join(err, repairErr))
				}
			}
			break
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("enterprise hooks: inspect managed policy ancestor %s: %w", current, statErr)
		}
		missing = append(missing, current)
		parent := filepath.Dir(current)
		if parent == current {
			return fmt.Errorf("enterprise hooks: no existing trusted ancestor for managed policy directory %s", path)
		}
		current = parent
	}
	if len(missing) == 0 {
		if err := windowsManagedPolicyDirTrustCheck(path); err != nil {
			if repairErr := repairWindowsManagedPolicyFolder(path, windowsManagedPolicyDirTrustCheck); repairErr != nil {
				return errors.Join(err, repairErr)
			}
		}
		return nil
	}
	attributes, err := windowsManagedPolicyDirectorySecurityAttributes()
	if err != nil {
		return fmt.Errorf("enterprise hooks: build protected managed policy directory ACL: %w", err)
	}
	created := make([]string, 0, len(missing))
	cleanupCreated := func(cause error) error {
		var cleanupErrors []error
		for index := len(created) - 1; index >= 0; index-- {
			if removeErr := os.Remove(created[index]); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("remove %s: %w", created[index], removeErr))
			}
		}
		if len(cleanupErrors) > 0 {
			return fmt.Errorf("%v (managed policy directory cleanup failed: %v)", cause, errors.Join(cleanupErrors...))
		}
		return cause
	}
	for index := len(missing) - 1; index >= 0; index-- {
		directory := missing[index]
		parent := filepath.Dir(directory)
		if err := rejectWindowsReparseChain(parent); err != nil {
			return cleanupCreated(err)
		}
		if err := windowsManagedPolicyAncestorTrustCheck(parent); err != nil {
			return cleanupCreated(fmt.Errorf("enterprise hooks: managed policy parent changed trust before creation: %w", err))
		}
		ptr, err := winpath.UTF16Ptr(directory)
		if err != nil {
			return cleanupCreated(err)
		}
		createErr := windows.CreateDirectory(ptr, attributes)
		var concurrentlyCreated bool
		if createErr == nil {
			created = append(created, directory)
		} else if !errors.Is(createErr, windows.ERROR_ALREADY_EXISTS) {
			return cleanupCreated(fmt.Errorf("enterprise hooks: create protected managed policy directory %s: %w", directory, createErr))
		} else {
			// Another process created this leaf between our
			// existence probe and the CreateDirectory call. Its
			// DACL is not necessarily the canonical
			// administrator-owned shape, so upgrade the trust check
			// to the stricter validator so Claude policy and
			// managed runtime selector flows do not adopt a
			// concurrently pre-created leaf that only happens to
			// lack an immediately useful untrusted write ACE.
			concurrentlyCreated = true
		}
		if err := rejectWindowsReparseChain(directory); err != nil {
			return cleanupCreated(err)
		}
		if concurrentlyCreated {
			if err := validateWindowsManagedPolicyDirectoryProtection(directory); err != nil {
				if repairErr := repairWindowsManagedPolicyFolder(directory, validateWindowsManagedPolicyDirectoryProtection); repairErr != nil {
					return cleanupCreated(fmt.Errorf("enterprise hooks: verify managed policy directory %s: %w", directory, errors.Join(err, repairErr)))
				}
			}
		} else if err := windowsManagedPolicyDirTrustCheck(directory); err != nil {
			return cleanupCreated(fmt.Errorf("enterprise hooks: verify managed policy directory %s: %w", directory, err))
		}
	}
	// A purge removes these folders once they are empty, and only these
	// (GAP-0091): a folder that already existed is never recorded. Best
	// effort; an unrecorded folder just stays after a purge.
	_ = windowsCreatedFolderRecorder(created)
	return nil
}

// windowsManagedPolicyFolderRepairable limits folder takeover to the policy
// folder being prepared and vendor folders one level below ProgramData or
// Program Files. Those system roots themselves are never touched.
func windowsManagedPolicyFolderRepairable(folder, policyDir string) bool {
	if sameWindowsEnterprisePath(folder, policyDir) {
		return true
	}
	parent := filepath.Dir(filepath.Clean(folder))
	for _, resolve := range []func() (string, error){winpath.TrustedProgramData, winpath.TrustedProgramFiles} {
		root, err := resolve()
		if err == nil && sameWindowsEnterprisePath(parent, root) &&
			isWindowsManagedPolicyAncestorOf(folder, policyDir) {
			return true
		}
	}
	return false
}

func isWindowsManagedPolicyAncestorOf(folder, path string) bool {
	folder = strings.ToLower(filepath.Clean(folder))
	path = strings.ToLower(filepath.Clean(path))
	return strings.HasPrefix(path, folder+`\`)
}

// repairWindowsManagedPolicyFolder takes ownership of a machine-policy folder
// and re-stamps the canonical protected DACL. It runs only for an elevated
// caller, and only after the structural checks pass: a real directory with no
// reparse point anywhere on its path. Ownership is taken whatever the current
// owner, because a folder squatted by a standard user would otherwise block
// every user's enforcement. Files inside are still validated individually.
//
// On standalone the takeover is only for a folder created before DefenseClaw
// managed it (by MDM, the vendor installer or a user): a folder that already
// holds a DefenseClaw marker and that an untrusted account can write or owns
// is refused and named, never re-stamped in place, by every transaction and
// reader that prepares it (GAP-0633, g582 review 3 M3).
func repairWindowsManagedPolicyFolder(path string, validate func(string) error) error {
	drift := validate(path)
	if drift == nil {
		return nil
	}
	if err := requireWindowsEnterpriseAdministrator(); err != nil {
		return fmt.Errorf("repair requires an elevated caller: %w", err)
	}
	if err := rejectWindowsReparseChain(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("managed policy folder is not a plain directory: %s", path)
	}
	if refused := refuseWindowsManagedPolicyFolderTakeover(path); refused != nil {
		return errors.Join(drift, refused)
	}
	previousOwner, _ := windowsPathOwnerNoFollow(path)
	// The re-stamp goes through one no-follow handle whose type and reparse
	// state are re-checked, never through the path checked above: a folder
	// squatted by a standard user could otherwise be swapped for a junction
	// between the check and the write.
	if err := RunWithWindowsOwnerRestorePrivilege(func() error {
		return setWindowsManagedPolicyProtectionNoFollow(path, true, true, nil)
	}); err != nil {
		return fmt.Errorf("re-stamp managed policy folder: %w", err)
	}
	if err := validate(path); err != nil {
		return fmt.Errorf("managed policy folder still untrusted after repair: %w", err)
	}
	managed.EmitResilienceEvent(managed.MarkerRepair, map[string]string{
		"path":           path,
		"previous_owner": windowsSIDString(previousOwner),
		"reason":         "machine policy folder protection drifted or folder was pre-created: " + drift.Error(),
	})
	return nil
}

// windowsManagedPolicyFolderMarker returns why folder is one DefenseClaw
// already manages, or "". It is the shared standalone decision
// (managed.WindowsDefenseClawFolderMarker, g582 review 4 F2): an
// administrator-only record outside the folder names it, or it holds a
// DefenseClaw-named entry, a hook runtime file or the per-user enrollment
// registry owned by SYSTEM, Administrators or TrustedInstaller; a folder it
// cannot list counts too. A marker a user planted does not count, and
// deleting one does not turn a recorded folder into a takeover.
func windowsManagedPolicyFolderMarker(folder string) string {
	return managed.WindowsDefenseClawFolderMarker(folder, windowsPerUserManagedEnrollmentFile)
}

// refuseWindowsManagedPolicyFolderTakeover is the standalone refusal of a
// folder takeover (GAP-0633, g582 review 3 M3), read without writing
// anything: the folder holds a DefenseClaw marker and its own descriptor lets
// an untrusted account write it or makes one its owner. It is nil off
// standalone, for trusted-only drift, and for a folder with no DefenseClaw
// file, which keeps the takeover.
func refuseWindowsManagedPolicyFolderTakeover(path string) error {
	if !windowsManagedPolicySelfHealRefusesContentDrift() {
		return nil
	}
	marker := windowsManagedPolicyFolderMarker(path)
	if marker == "" {
		return nil
	}
	leaf := windowsManagedPolicyLeafTrust(managed.ObjectInstallDirectory)(path)
	if leaf == nil {
		return nil
	}
	return managed.RefuseStandaloneMachinePolicyDrift(
		path,
		fmt.Errorf("%w (the folder already holds DefenseClaw's %s)", leaf, marker),
	)
}

func windowsManagedPolicyDirectorySecurityAttributes() (*windows.SecurityAttributes, error) {
	owner, err := windowsManagedPolicyOwnerSID()
	if err != nil {
		return nil, err
	}
	if owner == nil {
		return nil, fmt.Errorf("enterprise hooks: managed policy directory owner SID is unavailable")
	}
	descriptor, err := windows.SecurityDescriptorFromString(fmt.Sprintf(
		"O:%sD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;%s)(A;OICI;GRGX;;;BU)",
		owner.String(),
		owner.String(),
	))
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}, nil
}

// validateWindowsManagedPolicyDirectoryProtection verifies the exact
// administrator-owned directory shape created above. It is intentionally
// stronger than the general trust predicate: a concurrently pre-created leaf
// must not be adopted merely because it happens to lack an immediately useful
// untrusted write ACE.
func validateWindowsManagedPolicyDirectoryProtection(path string) error {
	if err := windowsManagedPolicyDirTrustCheck(path); err != nil {
		return err
	}
	return validateWindowsManagedPolicyDirectoryDescriptor(path)
}

// validateWindowsManagedPolicyDirectoryDescriptor checks only the folder's
// own owner, protection and exact DACL, without walking its ancestors.
func validateWindowsManagedPolicyDirectoryDescriptor(path string) error {
	owner, err := windowsManagedPolicyOwnerSID()
	if err != nil || owner == nil {
		return errors.New("enterprise hooks: managed policy directory owner SID is unavailable")
	}
	extended, err := winpath.Extended(path)
	if err != nil {
		return err
	}
	descriptor, err := windows.GetNamedSecurityInfo(
		extended,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect managed policy directory security descriptor: %w", err)
	}
	if descriptor == nil {
		return errors.New("enterprise hooks: managed policy directory security descriptor is missing")
	}
	actualOwner, _, err := descriptor.Owner()
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect managed policy directory owner: %w", err)
	}
	if actualOwner == nil || !actualOwner.Equals(owner) {
		return fmt.Errorf(
			"enterprise hooks: managed policy directory has unexpected owner %s",
			windowsSIDString(actualOwner),
		)
	}
	control, _, err := descriptor.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("enterprise hooks: managed policy directory DACL is not protected")
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return errors.New("enterprise hooks: managed policy directory has no trusted DACL")
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		return err
	}
	type coverageEntry struct {
		current bool
		child   bool
		count   int
	}
	coverage := map[string]*coverageEntry{
		owner.String():  {},
		system.String(): {},
		users.String():  {},
	}
	seen := make(map[string]struct{}, 6)
	fullMasks := map[windows.ACCESS_MASK]struct{}{
		windows.GENERIC_ALL: {},
		mapWindowsUserPathGenericMask(windows.GENERIC_ALL): {},
	}
	userMask := windows.ACCESS_MASK(windows.GENERIC_READ | windows.GENERIC_EXECUTE)
	userMasks := map[windows.ACCESS_MASK]struct{}{
		userMask:                                {},
		mapWindowsUserPathGenericMask(userMask): {},
	}
	allowedFlags := map[uint8]struct{}{
		0: {},
		uint8(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT):                            {},
		uint8(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT) | windows.INHERIT_ONLY_ACE: {},
	}
	for index := uint16(0); index < dacl.AceCount; index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(index), &ace); err != nil {
			return fmt.Errorf("enterprise hooks: inspect managed policy directory ACE %d: %w", index, err)
		}
		if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("enterprise hooks: managed policy directory contains a noncanonical ACE")
		}
		if _, ok := allowedFlags[ace.Header.AceFlags]; !ok {
			return errors.New("enterprise hooks: managed policy directory contains noncanonical inheritance")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid == nil || !sid.IsValid() {
			return errors.New("enterprise hooks: managed policy directory contains an invalid ACE principal")
		}
		entry, ok := coverage[sid.String()]
		if !ok {
			return fmt.Errorf("enterprise hooks: managed policy directory grants unexpected principal %s", sid)
		}
		if sid.Equals(users) {
			if _, ok := userMasks[ace.Mask]; !ok {
				return fmt.Errorf("enterprise hooks: managed policy directory grants unexpected Users mask 0x%x", uint32(ace.Mask))
			}
		} else if _, ok := fullMasks[ace.Mask]; !ok {
			return fmt.Errorf("enterprise hooks: managed policy directory grants unexpected trusted mask 0x%x", uint32(ace.Mask))
		}
		signature := fmt.Sprintf("%s:%x:%x", sid, uint32(ace.Mask), ace.Header.AceFlags)
		if _, duplicate := seen[signature]; duplicate {
			return errors.New("enterprise hooks: managed policy directory contains a duplicate ACE")
		}
		seen[signature] = struct{}{}
		entry.count++
		entry.current = entry.current || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0
		entry.child = entry.child || ace.Header.AceFlags&uint8(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT) ==
			uint8(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
		if entry.count > 2 {
			return errors.New("enterprise hooks: managed policy directory has too many ACEs for a principal")
		}
	}
	for sid, entry := range coverage {
		if !entry.current || !entry.child {
			return fmt.Errorf("enterprise hooks: managed policy directory lacks canonical coverage for %s", sid)
		}
	}
	return nil
}

func writeWindowsManagedFile(path string, data []byte, userReadable bool) error {
	if err := rejectWindowsReparseChain(path); err != nil {
		return err
	}
	matched, err := windowsManagedFileMatchesExisting(path, data)
	if err != nil {
		return err
	}
	if matched {
		return nil
	}
	return publishWindowsManagedFileFresh(path, data, userReadable)
}

// publishWindowsManagedFileFresh publishes data at path as a new file object
// under the managed policy descriptor, even when path already holds the same
// bytes: a protected stage takes the name with one atomic rename, so the old
// object, and any handle opened on it, is left behind. The rights-only heal
// uses it directly; writeWindowsManagedFile skips equal bytes first.
func publishWindowsManagedFileFresh(path string, data []byte, userReadable bool) error {
	if err := rejectWindowsReparseChain(path); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".defenseclaw-policy-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	cleanup := func() { _ = os.Remove(tempPath) }
	defer cleanup()
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := setWindowsManagedPolicyProtection(tempPath, false, userReadable); err != nil {
		return err
	}
	// Publish the protected stage with one rename. writeWindowsManagedFile's
	// unchanged-content check avoids replacing a stable name during an
	// ordinary ensure.
	if err := safefile.ReplaceFileAtomicallyClassic(tempPath, path); err != nil {
		return fmt.Errorf("enterprise hooks: publish managed policy %s: %w", path, err)
	}
	if err := setWindowsManagedPolicyProtection(path, false, userReadable); err != nil {
		return err
	}
	return windowsManagedPolicyFileTrustCheck(path)
}

func windowsManagedFileMatchesExisting(path string, data []byte) (bool, error) {
	var seen, matched bool
	err := safefile.RetryOptionalRead(func() error {
		info, err := os.Lstat(path)
		if err != nil {
			if seen {
				return safefile.NameVanished(err)
			}
			return err
		}
		seen = true
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("enterprise hooks: refusing non-regular managed policy file: %s", path)
		}
		if err := windowsManagedPolicyFileTrustCheck(path); err != nil {
			return err
		}
		current, err := winpath.ReadFileShared(path)
		if err != nil {
			return fmt.Errorf("enterprise hooks: read existing managed policy %s: %w", path, safefile.NameVanished(err))
		}
		if !bytes.Equal(current, data) {
			return nil
		}
		if err := windowsManagedPolicyFileTrustCheck(path); err != nil {
			return err
		}
		matched = true
		return nil
	})
	if errors.Is(err, os.ErrNotExist) && !seen {
		return false, nil
	}
	return matched, err
}

func setWindowsManagedPolicyProtection(path string, directory, userReadable bool) error {
	owner, acl, err := windowsManagedPolicyProtectionACL(directory, userReadable)
	if err != nil {
		return err
	}
	extended, err := winpath.Extended(path)
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(extended, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil); err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(extended, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// setWindowsManagedPolicyProtectionNoFollow applies the same owner and
// protected DACL as setWindowsManagedPolicyProtection through one handle
// opened without following a reparse point. The object type, reparse state
// and, for a file, the link count are checked on that handle, and admit (when
// set) judges the current owner read from it, so a rename-and-junction swap
// after a path-based check can never redirect the re-stamp to another tree.
func setWindowsManagedPolicyProtectionNoFollow(
	path string,
	directory, userReadable bool,
	admit func(owner *windows.SID) error,
) error {
	owner, acl, err := windowsManagedPolicyProtectionACL(directory, userReadable)
	if err != nil {
		return err
	}
	extended, err := winpath.Extended(path)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(extended)
	if err != nil {
		return err
	}
	access := uint32(windows.WRITE_DAC | windows.WRITE_OWNER | windows.FILE_READ_ATTRIBUTES)
	if admit != nil {
		access |= windows.READ_CONTROL
	}
	handle, err := windows.CreateFile(
		name,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("open for owner and DACL change: %w", err)
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("managed policy object became a reparse point: %s", path)
	}
	if (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return fmt.Errorf("managed policy object changed type: %s", path)
	}
	if !directory && info.NumberOfLinks != 1 {
		return errors.New("managed machine file has more than one hard link")
	}
	if admit != nil {
		descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil || descriptor == nil {
			return fmt.Errorf("inspect managed policy object owner: %w", err)
		}
		current, _, err := descriptor.Owner()
		if err != nil {
			return fmt.Errorf("inspect managed policy object owner: %w", err)
		}
		if err := admit(current); err != nil {
			return err
		}
	}
	// SetKernelObjectSecurity writes only this object's descriptor.
	// SetSecurityInfo would also push the new inheritable entries into every
	// existing child, and a vendor folder holds files DefenseClaw neither
	// owns nor may rewrite; one child it can't open fails the whole call.
	descriptor, err := windows.NewSecurityDescriptor()
	if err != nil {
		return fmt.Errorf("build security descriptor: %w", err)
	}
	if err := descriptor.SetOwner(owner, false); err != nil {
		return fmt.Errorf("build security descriptor owner: %w", err)
	}
	if err := descriptor.SetDACL(acl, true, false); err != nil {
		return fmt.Errorf("build security descriptor DACL: %w", err)
	}
	if err := descriptor.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return fmt.Errorf("build security descriptor control: %w", err)
	}
	if err := windows.SetKernelObjectSecurity(handle, windows.OWNER_SECURITY_INFORMATION, descriptor); err != nil {
		return fmt.Errorf("set owner %s: %w", windowsSIDString(owner), err)
	}
	if err := windows.SetKernelObjectSecurity(handle, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, descriptor); err != nil {
		return fmt.Errorf("set protected DACL: %w", err)
	}
	return nil
}

// windowsManagedPolicyProtectionACL builds the canonical machine-policy owner
// and DACL: owner and SYSTEM full control, Users read (and traverse for a
// directory) when the object is a directory or user-readable.
func windowsManagedPolicyProtectionACL(directory, userReadable bool) (*windows.SID, *windows.ACL, error) {
	owner, err := windowsManagedPolicyOwnerSID()
	if err != nil {
		return nil, nil, err
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, err
	}
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		return nil, nil, err
	}
	inheritance := uint32(windows.NO_INHERITANCE)
	if directory {
		inheritance = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	entries := []windows.EXPLICIT_ACCESS{}
	for _, sid := range []*windows.SID{owner, system} {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee:           windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(sid)},
		})
	}
	if directory || userReadable {
		permission := windows.ACCESS_MASK(windows.GENERIC_READ)
		if directory {
			permission |= windows.GENERIC_EXECUTE
		}
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: permission,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee:           windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_GROUP, TrusteeValue: windows.TrusteeValueFromSID(users)},
		})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return nil, nil, err
	}
	return owner, acl, nil
}

func verifyWindowsClaudeManagedPolicy(path string, expected []byte) error {
	if err := windowsManagedPolicyFileTrustCheck(path); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(data, expected) {
		return fmt.Errorf("enterprise hooks: persisted Claude Code managed policy bytes differ from the verified render")
	}
	statePath := filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile)
	if err := windowsManagedPolicyFileTrustCheck(statePath); err != nil {
		return err
	}
	stateData, err := os.ReadFile(statePath)
	if err != nil {
		return err
	}
	var state windowsClaudeManagedPolicyState
	if err := decodeWindowsClaudeManagedPolicyState(stateData, &state); err != nil ||
		state.SchemaVersion != 2 ||
		state.PolicySHA256 != windowsManagedPolicyDigest(data) ||
		!filepath.IsAbs(state.HookExecutable) ||
		filepath.Clean(state.HookExecutable) != state.HookExecutable {
		return fmt.Errorf("enterprise hooks: Claude Code managed policy ownership metadata does not match the policy")
	}
	gatewayAddr, err := connector.NormalizeWindowsManagedGatewayAddr(state.GatewayAddr)
	if err != nil || gatewayAddr != state.GatewayAddr {
		return fmt.Errorf("enterprise hooks: Claude Code managed policy ownership metadata has an invalid protected gateway address")
	}
	if err := connector.ValidateWindowsManagedGatewayServiceName(state.GatewayServiceName); err != nil {
		return fmt.Errorf("enterprise hooks: Claude Code managed policy ownership metadata has an invalid protected gateway service: %w", err)
	}
	targets, err := canonicalWindowsClaudeTargetSIDs(state.TargetSIDs)
	if err != nil || !equalWindowsClaudeTargetSIDs(state.TargetSIDs, targets) {
		return fmt.Errorf("enterprise hooks: Claude Code managed policy ownership metadata has noncanonical target SIDs")
	}
	return nil
}

func equalWindowsClaudeTargetSIDs(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// reclaimOrphanClaudeManagedPolicy deletes only a stale policy file whose
// ownership sidecar is absent. That forward orphan is in DefenseClaw's
// declared 90-defenseclaw.json namespace and cannot authenticate any prior
// state. A reverse orphan is deliberately not reclaimed here: its sidecar is
// the authority for validateWindowsClaudeMissingPolicyRecovery, so deleting
// it before validating schema, canonical bytes, policy digest, hook/service
// identity, and target enrollment would turn tampered state into a fresh
// install.
//
// A stderr line is emitted whenever a reclaim happens so operators
// tailing gateway.err.log see the recovery in the audit trail.
func reclaimOrphanClaudeManagedPolicy(policyPath, statePath string) error {
	policyInfo, policyErr := os.Lstat(policyPath)
	if errors.Is(policyErr, os.ErrNotExist) {
		return nil
	}
	if policyErr != nil {
		return fmt.Errorf(
			"enterprise hooks: probe Claude managed policy for orphan reclaim: %w",
			policyErr,
		)
	}
	if _, stateErr := os.Lstat(statePath); stateErr == nil {
		return nil
	} else if !errors.Is(stateErr, os.ErrNotExist) {
		return fmt.Errorf(
			"enterprise hooks: probe Claude managed state for orphan reclaim: %w",
			stateErr,
		)
	}
	if !policyInfo.Mode().IsRegular() {
		return fmt.Errorf(
			"enterprise hooks: refusing to reclaim non-regular Claude managed policy path: %s",
			policyPath,
		)
	}
	if err := os.Remove(policyPath); err != nil {
		return fmt.Errorf(
			"enterprise hooks: reclaim orphan Claude managed policy %s (state sidecar %s is missing): %w",
			policyPath,
			statePath,
			err,
		)
	}
	fmt.Fprintf(
		os.Stderr,
		"[enterprise-hooks] reclaimed orphan Claude managed policy at %s "+
			"(state sidecar %s missing; prior uninstall did not fully clean up)\n",
		policyPath,
		statePath,
	)
	return nil
}

// The policy and its state record are bounded apart: the policy carries the
// 29 hook handlers of the guarded Windows form, far over the state limit.
func snapshotWindowsManagedPolicy(path string) (windowsManagedFileSnapshot, error) {
	return snapshotWindowsManagedFileWithLimit(path, windowsClaudeManagedPolicyLimit)
}

func snapshotWindowsManagedState(path string) (windowsManagedFileSnapshot, error) {
	return snapshotWindowsManagedFileWithLimit(path, windowsClaudeManagedStateLimit)
}

func snapshotWindowsManagedFileWithLimit(
	path string,
	limit int,
) (windowsManagedFileSnapshot, error) {
	snapshot := windowsManagedFileSnapshot{path: path}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Size() > int64(limit) {
		return snapshot, fmt.Errorf("enterprise hooks: refusing unsafe managed policy artifact: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return snapshot, err
	}
	snapshot.existed = true
	snapshot.data = data
	return snapshot, nil
}

func restoreWindowsManagedFile(snapshot windowsManagedFileSnapshot) error {
	if snapshot.existed {
		return writeWindowsManagedFile(snapshot.path, snapshot.data, true)
	}
	if err := os.Remove(snapshot.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func windowsManagedPolicyDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func windowsPathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
