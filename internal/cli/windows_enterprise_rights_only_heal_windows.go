//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/hookcli"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

// A standalone host refuses a managed file another account can write and
// never re-trusts it in place (GAP-0651): its bytes may have been changed,
// or a handle opened while it was writable may still change them. When only
// the file's own access list drifted (an icacls grant, a tool that re-ACLs
// ProgramData) and its bytes are still the ones DefenseClaw's record keeps,
// that refusal left the guardian stale, Setup /ensure and /repair failing
// 1603, and the file writable by every standard user until an administrator
// ran icacls by hand (GAP-2388). The heal below publishes the recorded bytes
// again as a new, administrator-only file in its place. Content drift keeps
// the refusal. Secure Client keeps its own in-place repair and never runs it.

// windowsRightsOnlyHealScope says which files a caller heals: the guardian
// all three, Setup's capture only the machine policy files (the lifecycle run
// owns config.yaml and rewrites it itself). actor names the caller in the
// audit row of each heal.
type windowsRightsOnlyHealScope struct {
	actor       string
	config      bool
	configClaim func() managedConfigOwnership
}

// The actors of the heal's audit rows.
const (
	windowsRightsOnlyHealByGuardian  = "hook-guardian"
	windowsRightsOnlyHealBySetup     = "setup"
	windowsRightsOnlyHealByLifecycle = "enterprise-windows-lifecycle"
)

// Seams for tests.
var (
	windowsRightsOnlyHealClaude = enterprisehooks.HealWindowsClaudeManagedPolicyRightsOnlyDrift
	windowsRightsOnlyHealCodex  = connector.HealWindowsCodexRequirementsRightsOnlyDrift
	windowsRightsOnlyHealConfig = healWindowsManagedConfigRightsOnlyDrift
)

// healWindowsStandaloneRightsOnlyDrift heals DefenseClaw's Claude Code
// drop-in, the Codex requirements.toml and, in scope, config.yaml when only
// their access lists drifted. It returns one line per healed file for the
// caller's report; a file it may not heal is logged once and left to the
// refusal every reader keeps.
func healWindowsStandaloneRightsOnlyDrift(scope windowsRightsOnlyHealScope) []string {
	if !managed.StandaloneRefusesContentDrift() {
		return nil
	}
	defer managed.RecordRightsOnlyHeals(func(h managed.RightsOnlyHealed) { saveWindowsRightsOnlyHealAudit(scope.actor, h) })()
	var healed []string
	note := func(what string, ok bool, err error) {
		if err != nil {
			managed.EmitResilienceEventOnce(what, managed.MarkerBoundary, map[string]string{
				"action": managed.RightsOnlyHealAction,
				"path":   what,
				"reason": "the access list of the file drifted and it was not healed: " + err.Error(),
			})
			return
		}
		if ok {
			healed = append(healed, "gave "+what+" back its administrator-only access list (its content matched DefenseClaw's record)")
		}
	}
	ok, err := windowsRightsOnlyHealClaude()
	note("the Claude Code managed policy drop-in", ok, err)
	if roots, rootsErr := hookcli.WindowsManagedLayout.Roots(managed.ProfileStandalone); rootsErr == nil {
		ok, err = windowsRightsOnlyHealCodex(filepath.Join(roots.StateRoot, "install", "codex-requirements-ownership.json"))
		note("the Codex requirements.toml", ok, err)
	}
	if scope.config {
		if layout, layoutErr := hookcli.WindowsManagedLayout.Standalone(); layoutErr == nil {
			ok, err = windowsRightsOnlyHealConfig(layout.ConfigPath, scope.configClaim)
			note("config.yaml", ok, err)
		}
	}
	return healed
}

// healWindowsManagedConfigRightsOnlyDrift is the heal for config.yaml. Its
// record is config.generation.json, which only administrators may write:
// the bytes must have the digest it keeps, and that generation must be a
// config writer's, not a hand edit the guardian recorded (an edit made while
// the file was writable is content drift). It runs under config.yaml.lock,
// so no writer runs in between, and records no generation (the bytes do not
// change); claim takes the lifecycle's ownership of config.yaml, and a run
// that owns it is left alone. It needs the gateway service account the
// canonical config descriptor names, which the guardian's environment holds
// (repairWindowsEnterpriseRightsOnlyDrift pins it from the installed
// layout); a process without it logs a named skip.
func healWindowsManagedConfigRightsOnlyDrift(path string, claim func() managedConfigOwnership) (bool, error) {
	const label = "managed config"
	path = strings.TrimSpace(path)
	if path == "" || !managed.StandaloneRefusesContentDrift() || windowsConfigRightsOnlyLeafDrift(path, label) == nil {
		return false, nil
	}
	account, ok := windowsConfigRightsOnlyAccount(path)
	if !ok {
		managed.EmitResilienceEventOnce(path, managed.MarkerSkip, map[string]string{
			"action": managed.RightsOnlyHealAction,
			"path":   path,
			"reason": "the access list of config.yaml drifted, but this process does not know the gateway service account " +
				"its administrator-only access list grants, so it was not healed",
		})
		return false, nil
	}
	if claim != nil {
		owner := claim()
		if owner.release == nil {
			return false, nil
		}
		defer owner.release()
	}
	ctx, cancel := context.WithTimeout(context.Background(), managedConfigRecordHold)
	defer cancel()
	healed := false
	_, err := configwrite.Locked(ctx, path, configwrite.Options{
		Actor:   "rights-only-heal",
		Timeout: managedConfigRecordLockWait,
	}, func() (bool, error) {
		if !windowsConfigRightsOnlyAdminRecord(configwrite.GenerationPath(path)) {
			return false, nil
		}
		state, err := configwrite.ReadGenerationState(path)
		if err != nil || configwrite.IsHandEditActor(state.Actor) {
			return false, nil
		}
		var healErr error
		healed, healErr = windowsConfigRightsOnlyHeal(managed.RightsOnlyHeal{
			Path:   path,
			Label:  label,
			Record: state.ConfigSHA256,
			Limit:  managedConfigRecordMaxBytes,
			Publish: func(verified []byte) error {
				return publishWindowsManagedConfigFresh(path, verified, account)
			},
		})
		// The bytes are the recorded ones, so no generation is written.
		return false, healErr
	})
	return healed, err
}

// The config heal's leaf verdict, gateway account, record trust and heal;
// tests replace them.
var (
	windowsConfigRightsOnlyLeafDrift   = managed.StandaloneFileLeafDrift
	windowsConfigRightsOnlyAccount     = managed.StandaloneManagedTreeAccount
	windowsConfigRightsOnlyAdminRecord = managed.WindowsAdminOnlyRecord
	windowsConfigRightsOnlyHeal        = managed.HealStandaloneRightsOnlyDrift
)

// publishWindowsManagedConfigFresh publishes data at path as a new
// config.yaml: an empty stage created with the canonical config descriptor
// from its first instant (no other account can write it at any point), the
// bytes written into it, and one atomic rename that keeps its descriptor.
func publishWindowsManagedConfigFresh(path string, data []byte, account string) error {
	stage := filepath.Join(filepath.Dir(path), fmt.Sprintf(".config-heal-%d.tmp", os.Getpid()))
	if err := os.Remove(stage); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := managed.CreateCanonicalFile(stage, managed.ObjectConfigFile, managed.CanonicalOptions{GatewayServiceAccount: account, Quiet: true}); err != nil {
		return fmt.Errorf("create the config.yaml stage: %w", err)
	}
	defer func() { _ = os.Remove(stage) }()
	file, err := os.OpenFile(stage, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write the config.yaml stage: %w", err)
	}
	return safefile.ReplaceFileAtomically(stage, path)
}

// repairWindowsEnterpriseRightsOnlyDrift is the heal for an elevated
// `enterprise windows repair`, before anything reads the files. The heal
// refuses under the standalone scope only, which Setup's own process lacks
// (GAP-1048), so it is pinned for the call. An administrator's own prompt
// also lacks the gateway service's pins, from which the config.yaml heal
// names the gateway account its access list grants, so a process without
// them takes them from the installed layout for the call, as the installed
// config is loaded.
func repairWindowsEnterpriseRightsOnlyDrift() []string {
	defer pinWindowsStandaloneTrustScope()()
	if strings.TrimSpace(os.Getenv(managed.WindowsServiceAccountEnv)) == "" {
		if layout, err := hookcli.WindowsManagedLayout.Standalone(); err == nil && strings.TrimSpace(layout.ServiceUser) != "" {
			defer setTemporaryEnvironment(windowsStandaloneServiceEnvironment(layout, layout.ConfigPath))()
		}
	}
	return healWindowsStandaloneRightsOnlyDrift(windowsRightsOnlyHealScope{
		actor: windowsRightsOnlyHealByLifecycle, config: true, configClaim: windowsEnterpriseConfigLifecycleClaim,
	})
}
