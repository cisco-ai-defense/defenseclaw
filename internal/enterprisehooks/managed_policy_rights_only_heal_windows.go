//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"fmt"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// HealWindowsClaudeManagedPolicyRightsOnlyDrift gives DefenseClaw's Claude
// Code drop-in (90-defenseclaw.json) back its administrator-only access list
// when only that list changed, and reports whether it did. A standalone host
// refuses a drop-in another account can write, and the guardian's self-heal
// only reported it, so every standard user could change the machine policy
// until an administrator ran icacls (GAP-2388). The bytes must be the ones
// the ownership record keeps (its policy digest, read from the trusted state
// sidecar inside the drop-in's transaction); then the same bytes are
// published as a new file under the drop-in's descriptor
// (managed.HealStandaloneRightsOnlyDrift). Changed bytes keep the refusal and
// are left to RestoreWindowsClaudeManagedPolicyDrift. Standalone only, for
// LocalSystem or an elevated administrator.
func HealWindowsClaudeManagedPolicyRightsOnlyDrift() (bool, error) {
	if !windowsEnterpriseStandaloneProcess() || !windowsManagedPolicySelfHealRefusesContentDrift() {
		return false, nil
	}
	path, err := windowsClaudeManagedPolicyPath()
	if err != nil {
		return false, err
	}
	const label = "Claude Code managed policy drop-in"
	if windowsClaudeRightsOnlyLeafDrift(path, label) == nil {
		return false, nil
	}
	if err := windowsEnterpriseMutationIdentityCheck(); err != nil {
		if requireWindowsClaudeTeardownAdministrator() != nil {
			return false, err
		}
	}
	if plain, err := windowsClaudeManagedPolicyDirPlain(); err != nil || !plain {
		return false, err
	}
	healed := false
	err = windowsClaudeManagedPolicyTransaction(func() error {
		statePath := filepath.Join(filepath.Dir(path), windowsClaudeManagedStateFile)
		state, err := snapshotWindowsManagedFileWithLimit(statePath, windowsClaudeManagedStateLimit)
		if err != nil || !state.existed {
			return err
		}
		if err := windowsManagedPolicyFileTrustCheck(statePath); err != nil {
			return err
		}
		if err := windowsManagedPolicySelfHealRefusal(statePath, managed.ObjectInstallFile, nil); err != nil {
			return err
		}
		var record windowsClaudeManagedPolicyState
		if err := decodeWindowsClaudeManagedPolicyState(state.data, &record); err != nil {
			return fmt.Errorf("enterprise hooks: read the Claude Code managed policy ownership record: %w", err)
		}
		healed, err = windowsClaudeRightsOnlyHeal(managed.RightsOnlyHeal{
			Path:   path,
			Label:  label,
			Record: record.PolicySHA256,
			Limit:  windowsClaudeManagedPolicyLimit,
			Publish: func(verified []byte) error {
				return publishWindowsManagedFileFresh(path, verified, true)
			},
		})
		return err
	})
	return healed, err
}

// The leaf verdict and the heal; tests replace them.
var (
	windowsClaudeRightsOnlyLeafDrift = managed.StandaloneFileLeafDrift
	windowsClaudeRightsOnlyHeal      = managed.HealStandaloneRightsOnlyDrift
)
