//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

// HealWindowsCodexRequirementsRightsOnlyDrift gives requirements.toml back its
// administrator-only access list when only that list changed: a standalone
// host refuses a requirements.toml another account can write (GAP-0651), and
// before, nothing but a hand-run icacls put it right, so Setup /ensure and
// /repair failed 1603 and Codex ran no hooks meanwhile. Only the file's own
// access list may have drifted, and its bytes must be the ones DefenseClaw
// last published: the ownership record's postimage and the runtime state's
// requirements digest, both written by administrators only, must name the
// same SHA-256 and no transaction may be pending. Then the same bytes are
// published as a new file under the canonical descriptor
// (managed.HealStandaloneRightsOnlyDrift). It runs inside the Codex writer
// lock, so no writer runs between the check and the publish. Standalone only;
// Secure Client keeps its in-place repair. ownershipPath is
// StateRoot\install\codex-requirements-ownership.json.
func HealWindowsCodexRequirementsRightsOnlyDrift(ownershipPath string) (bool, error) {
	if !windowsCodexRightsOnlyStandalone() {
		return false, nil
	}
	programData, err := windowsCodexMachineProgramData()
	if err != nil {
		return false, fmt.Errorf("resolve ProgramData: %w", err)
	}
	requirementsPath := filepath.Join(programData, "OpenAI", "Codex", "requirements.toml")
	const label = "Codex machine requirements"
	if windowsCodexRightsOnlyLeafDrift(requirementsPath, label) == nil {
		return false, nil
	}
	if !filepath.IsAbs(ownershipPath) || filepath.Clean(ownershipPath) != ownershipPath ||
		!sameWindowsCodexMachinePath(filepath.Base(ownershipPath), "codex-requirements-ownership.json") {
		return false, fmt.Errorf("refusing noncanonical Codex requirements ownership path %q", ownershipPath)
	}
	// Only a writer of this release takes the lock this heal runs under; with
	// no lock file no such writer has published, and the heal does not make one.
	writerLock, err := windowsCodexMachinePathExists(filepath.Join(filepath.Dir(requirementsPath), WindowsCodexManagedWriterLockFile))
	if err != nil || !writerLock {
		return false, err
	}
	if err := requireWindowsCodexMachineAdministrator(); err != nil {
		return false, err
	}
	healed := false
	err = withWindowsCodexRequirementsReleaseRetry(func() error {
		return withWindowsCodexMachinePolicyLock(requirementsPath, func() error {
			record, err := windowsCodexRightsOnlyRecord(requirementsPath, ownershipPath)
			if err != nil || record == "" {
				return err
			}
			healed, err = windowsCodexRightsOnlyHeal(managed.RightsOnlyHeal{
				Path:   requirementsPath,
				Label:  label,
				Record: record,
				Limit:  windowsCodexMachineRequirementsLimit,
				Publish: func(verified []byte) error {
					return publishWindowsCodexMachineFileFresh(requirementsPath, verified, windowsCodexMachineRequirementsLimit, label)
				},
			})
			return err
		})
	})
	return healed, err
}

// The standalone scope, its leaf verdict and the heal; tests replace them.
var (
	windowsCodexRightsOnlyStandalone = managed.StandaloneRefusesContentDrift
	windowsCodexRightsOnlyLeafDrift  = managed.StandaloneFileLeafDrift
	windowsCodexRightsOnlyHeal       = managed.HealStandaloneRightsOnlyDrift
)

// windowsCodexRightsOnlyRecord is the SHA-256 DefenseClaw last published at
// requirementsPath, read inside the writer lock: the ownership postimage when
// the runtime state names the same digest and no transaction is pending. It
// is "" when there is no such agreement, so nothing is healed.
func windowsCodexRightsOnlyRecord(requirementsPath, ownershipPath string) (string, error) {
	ownership, err := readWindowsCodexMachineFile(ownershipPath, windowsCodexMachineOwnershipLimit, true, "Codex requirements ownership")
	if err != nil || !ownership.existed {
		return "", err
	}
	state, err := parseWindowsCodexMachineOwnership(ownership.data)
	if err != nil {
		return "", fmt.Errorf("parse Codex requirements ownership: %w", err)
	}
	if state.Pending || !sameWindowsCodexMachinePath(state.RequirementsPath, requirementsPath) {
		return "", nil
	}
	statePath := filepath.Join(filepath.Dir(requirementsPath), windowsCodexManagedStateFile)
	managedState, err := readWindowsCodexManagedState(statePath, true)
	if err != nil || !managedState.existed {
		return "", err
	}
	runtime, err := parseWindowsCodexManagedRuntimeState(managedState.data)
	if err != nil {
		return "", err
	}
	layout := WindowsCodexMachineRequirementsOptions{
		RequirementsPath: requirementsPath,
		ManagedDir:       filepath.Dir(runtime.HookExecutable),
		HookBinary:       runtime.HookExecutable,
	}
	if err := validateWindowsCodexMachineOwnership(state, layout); err != nil {
		return "", err
	}
	if runtime.RequirementsSHA256 != state.PostimageSHA256 {
		return "", nil
	}
	return state.PostimageSHA256, nil
}

// publishWindowsCodexMachineFileFresh publishes data at path as a new file
// object under the canonical Codex machine-file descriptor, even when path
// already holds the same bytes: a temp file is written and protected, then
// takes the name with one atomic rename (safefile.ReplaceFileAtomically,
// which keeps the temp file's own access list and streams; the ReplaceFile
// the writer uses copies the old object's). The old object, and any handle
// opened on it while it was writable, is left behind.
func publishWindowsCodexMachineFileFresh(path string, data []byte, limit int, label string) error {
	if len(data) == 0 || len(data) > limit {
		return fmt.Errorf("%s must hold 1 to %d bytes", label, limit)
	}
	if err := windowsCodexMachineTrustedDirCheck(filepath.Dir(path), label+" parent"); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".defenseclaw-codex-*")
	if err != nil {
		return fmt.Errorf("create %s temp file: %w", label, err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write %s temp file: %w", label, err)
	}
	userReadable := windowsCodexMachineFileUserReadable(path)
	if err := setWindowsCodexMachineFileProtection(tmpPath, userReadable); err != nil {
		return fmt.Errorf("protect %s temp file: %w", label, err)
	}
	restoreReadOnly, err := clearWindowsManagedReadOnly(path)
	if err != nil {
		return fmt.Errorf("prepare %s for publication: %w", label, err)
	}
	if err := safefile.ReplaceFileAtomically(tmpPath, path); err != nil {
		return errors.Join(fmt.Errorf("publish %s: %w", label, err), restoreReadOnly())
	}
	if err := restoreReadOnly(); err != nil {
		emitManagedResilience(managed.MarkerAccept, path,
			"could not restore ReadOnly attribute after publication: "+err.Error(), nil)
	}
	persisted, err := readWindowsCodexMachineFileRepairable(path, limit, false, false, label)
	if err != nil {
		return err
	}
	if !bytes.Equal(persisted.data, data) {
		return fmt.Errorf("%s changed during atomic publication", label)
	}
	return nil
}
