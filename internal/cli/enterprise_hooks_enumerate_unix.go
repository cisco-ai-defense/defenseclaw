//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/unixidentity"
)

// `enterprise hooks enumerate` is the standalone Unix enumerator: it
// discovers eligible local and directory users, discovers their agent
// versions in their own worker, and publishes the guardian manifest. The
// guardian's file watch picks the new manifest up.

const enterpriseHookEnumeratorStateFile = ".targets-enumerator-state.json"

type enterpriseHooksEnumerateOptions struct {
	manifest   string
	descriptor string
	interval   time.Duration
	jsonOut    bool
	dryRun     bool
}

var enterpriseHooksEnumerateOpts = enterpriseHooksEnumerateOptions{}

var enterpriseHooksEnumerateCmd = &cobra.Command{
	Use:   "enumerate",
	Short: "Publish the standalone guardian's per-user targets (Linux and macOS)",
	Long: `Discover the users this host should protect and publish the hook guardian
manifest. Candidates are local and directory (SSSD, LDAP, AD, systemd-userdb)
accounts, users with a login session, owners of homes under the allowed home
roots, and enterprise.enrollment.include_users. Each is filtered by uid range,
login shell, home trust and the include/exclude user and group lists, and its
agent versions are discovered with that user's own credentials.

A directory outage never revokes a known user; only repeated definitive
"no such user" answers do. Byte-identical manifests are not rewritten.

Standalone profile only. With enterprise.enrollment.mode=manifest the
administrator publishes the manifest and this command does nothing.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runEnterpriseHooksEnumerate(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), enterpriseHooksEnumerateOpts)
	},
}

func init() {
	flags := enterpriseHooksEnumerateCmd.Flags()
	flags.StringVar(&enterpriseHooksEnumerateOpts.manifest, "manifest", "", "absolute path of the guardian targets.yaml to maintain (default on a standalone host: its layout's manifest)")
	flags.StringVar(&enterpriseHooksEnumerateOpts.descriptor, "descriptor", "", "managed runtime descriptor (default: the standalone layout's)")
	flags.DurationVar(&enterpriseHooksEnumerateOpts.interval, "interval", 0, "run every interval as a service; 0 runs one cycle")
	flags.BoolVar(&enterpriseHooksEnumerateOpts.jsonOut, "json", false, "print each cycle's report as JSON")
	flags.BoolVar(&enterpriseHooksEnumerateOpts.dryRun, "dry-run", false, "print the manifest instead of publishing it")
	_ = flags.MarkHidden("descriptor")
	enterpriseHooksCmd.AddCommand(enterpriseHooksEnumerateCmd)

	revokeFlags := enterpriseHooksRevokeGoneCmd.Flags()
	revokeFlags.StringVar(&enterpriseHooksRevokeGoneOpts.manifest, "manifest", "", "absolute path of the guardian targets.yaml to maintain")
	revokeFlags.BoolVar(&enterpriseHooksRevokeGoneOpts.jsonOut, "json", false, "print the result as JSON")
	enterpriseHooksCmd.AddCommand(enterpriseHooksRevokeGoneCmd)
}

// `enterprise hooks revoke-gone` is the immediate form of the enumerator's
// revocation of deleted accounts. The enumerator removes a deleted
// account's targets after enterprisehooks.UnixRevokeAfterMisses cycles, and
// until then the guardian reports each as a failed target, so verify and
// reconcile fail for the whole host. `enterprise linux|macos repair` runs
// this while the guardian and the enumerator are stopped.

type enterpriseHooksRevokeGoneOptions struct {
	manifest string
	jsonOut  bool
}

var enterpriseHooksRevokeGoneOpts = enterpriseHooksRevokeGoneOptions{}

var enterpriseHooksRevokeGoneCmd = &cobra.Command{
	Use:          "revoke-gone",
	Short:        "Internal: remove the targets of accounts that no longer exist (run by repair)",
	Hidden:       true,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runEnterpriseHooksRevokeGone(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), enterpriseHooksRevokeGoneOpts)
	},
}

type enterpriseHooksRevokeGoneReport struct {
	enterprisehooks.UnixRevokeGoneReport
	Manifest string `json:"manifest"`
	Changed  bool   `json:"changed"`
	Idle     bool   `json:"idle,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// ACPRevoked lists the managed ACP enrollments of deleted accounts this
	// pass revoked, as "uid:N client/agent/profile".
	ACPRevoked []string `json:"acp_revoked,omitempty"`
	ACPKept    []string `json:"acp_kept,omitempty"`
}

// enterpriseHooksRevokeGoneRootCheck is replaceable in unprivileged tests.
var enterpriseHooksRevokeGoneRootCheck = func() error {
	if euid := os.Geteuid(); euid != 0 {
		return fmt.Errorf("enterprise hooks revoke-gone: run as root (euid=%d)", euid)
	}
	return nil
}

func runEnterpriseHooksRevokeGone(ctx context.Context, stdout, stderr io.Writer, opts enterpriseHooksRevokeGoneOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	manifestPath := filepath.Clean(strings.TrimSpace(opts.manifest))
	if strings.TrimSpace(opts.manifest) == "" || !filepath.IsAbs(manifestPath) {
		return errors.New("enterprise hooks revoke-gone: --manifest must be an absolute path")
	}
	if !enterpriseHooksStandaloneUnixActive() {
		return errors.New("enterprise hooks revoke-gone: available only in the standalone enterprise profile")
	}
	if err := enterpriseHooksRevokeGoneRootCheck(); err != nil {
		return err
	}
	current, _, err := enterpriseHooksEnumerateConfigLoader()
	if err != nil {
		return fmt.Errorf("enterprise hooks revoke-gone: load managed config: %w", err)
	}
	if !current.StandaloneEnterprise() {
		return errors.New("enterprise hooks revoke-gone: the managed config is not the standalone profile")
	}
	report := enterpriseHooksRevokeGoneReport{Manifest: manifestPath}
	statePath := enterpriseHookEnumeratorStatePath(manifestPath)
	state := enterprisehooks.LoadUnixEnumeratorState(statePath)
	resolver := unixidentity.NewCachingResolver(enterpriseHooksEnumerateResolver(ctx))
	directoryAnswered := false
	if strings.EqualFold(strings.TrimSpace(current.Enterprise.Enrollment.Mode), config.EnterpriseEnrollmentManifest) {
		report.Idle = true
		report.Reason = "enterprise.enrollment.mode is manifest; the administrator publishes targets"
	} else {
		manifest, result, err := enterprisehooks.RevokeGoneUnixTargets(ctx, enterprisehooks.UnixRevokeGoneOptions{
			ExistingManifestPath: manifestPath,
			Resolver:             resolver,
			LocalAccounts: func() (map[string]int, error) {
				return enterpriseHooksEnumerateLocalAccounts(ctx)
			},
			DirectoryConfigured: enterpriseHooksEnumerateDirectoryConfigured,
			State:               state,
			Logger: func(subject, reason string) {
				fmt.Fprintf(stderr, "[hook-enumerator] %s: %s\n", subject, reason)
			},
		})
		if err != nil {
			return err
		}
		report.UnixRevokeGoneReport = result
		directoryAnswered = result.DirectoryAnswered
		if len(result.Revoked) > 0 {
			if report.Changed, err = enterpriseHooksEnumerateManifestWriter(manifestPath, manifest); err != nil {
				return err
			}
		}
	}
	// The managed ACP enrollments of deleted accounts go in the same pass,
	// whatever the hook enrollment mode (GAP-0367).
	report.ACPRevoked, report.ACPKept = revokeGoneEnterpriseACPEnrollments(ctx, current, resolver, directoryAnswered, true, state, stderr)
	if len(report.Revoked) > 0 || len(report.ACPRevoked) > 0 {
		if err := enterprisehooks.SaveUnixEnumeratorState(statePath, state); err != nil {
			fmt.Fprintf(stderr, "[hook-enumerator] warn: could not persist enumerator state: %v\n", err)
		}
	}
	if opts.jsonOut {
		return json.NewEncoder(stdout).Encode(report)
	}
	switch {
	case report.Idle:
		fmt.Fprintf(stdout, "idle: %s\n", report.Reason)
	case len(report.Revoked) == 0:
		fmt.Fprintln(stdout, "no targets of deleted accounts")
	default:
		fmt.Fprintf(stdout, "removed the targets of accounts that no longer exist: %s\n", strings.Join(report.Revoked, ", "))
	}
	for _, kept := range report.Kept {
		fmt.Fprintf(stdout, "kept %s\n", kept)
	}
	if len(report.ACPRevoked) > 0 {
		fmt.Fprintf(stdout, "revoked the ACP enrollments of accounts that no longer exist: %s\n", strings.Join(report.ACPRevoked, ", "))
	}
	for _, kept := range report.ACPKept {
		fmt.Fprintf(stdout, "kept %s\n", kept)
	}
	return nil
}

type enterpriseHooksEnumerateReport struct {
	enterprisehooks.UnixEnumerationReport
	Manifest string `json:"manifest"`
	Changed  bool   `json:"changed"`
	Idle     bool   `json:"idle,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// ACPRevoked lists the managed ACP enrollments of deleted accounts this
	// cycle revoked (GAP-0367).
	ACPRevoked []string `json:"acp_revoked,omitempty"`
}

func runEnterpriseHooksEnumerate(ctx context.Context, stdout, stderr io.Writer, opts enterpriseHooksEnumerateOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	manifestPath := filepath.Clean(strings.TrimSpace(opts.manifest))
	if strings.TrimSpace(opts.manifest) == "" || !filepath.IsAbs(manifestPath) {
		return errors.New("enterprise hooks enumerate: --manifest must be an absolute path")
	}
	if opts.interval < 0 {
		return errors.New("enterprise hooks enumerate: --interval must not be negative")
	}
	if !enterpriseHooksStandaloneUnixActive() {
		return errors.New("enterprise hooks enumerate: available only in the standalone enterprise profile")
	}
	if !opts.dryRun {
		if err := enterpriseHookStandaloneMutationPreflight(); err != nil {
			return err
		}
	}
	state := enterprisehooks.LoadUnixEnumeratorState(enterpriseHookEnumeratorStatePath(manifestPath))
	for {
		report, err := runEnterpriseHooksEnumerateCycle(ctx, stderr, manifestPath, opts, state)
		if err != nil {
			if opts.interval == 0 {
				return err
			}
			fmt.Fprintf(stderr, "[hook-enumerator] cycle failed: %v\n", err)
		} else {
			printEnterpriseHooksEnumerateReport(stdout, stderr, report, opts.jsonOut)
		}
		if opts.interval == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(opts.interval):
		}
	}
}

func enterpriseHookEnumeratorStatePath(manifestPath string) string {
	return filepath.Join(filepath.Dir(manifestPath), enterpriseHookEnumeratorStateFile)
}

// enterpriseHooksEnumerateConfigLoader returns the config and the sha256 of
// the file bytes it was parsed from. It is replaceable in tests.
var enterpriseHooksEnumerateConfigLoader = func() (*config.Config, string, error) {
	loaded, _, source, err := loadGatewayConfigV8Source(config.ConfigPath())
	if err != nil {
		return nil, "", err
	}
	return loaded, configwrite.SHA256Hex(source), nil
}

func runEnterpriseHooksEnumerateCycle(
	ctx context.Context,
	stderr io.Writer,
	manifestPath string,
	opts enterpriseHooksEnumerateOptions,
	state *enterprisehooks.UnixEnumeratorState,
) (enterpriseHooksEnumerateReport, error) {
	report := enterpriseHooksEnumerateReport{Manifest: manifestPath}
	// Capture before loading the config. A lifecycle update during this
	// cycle leaves its record on the older generation, so status waits for
	// a later scan of the new inputs (GAP-0640).
	var configGeneration uint64
	var snapshotSHA256 string
	if state, err := configwrite.ReadGenerationState(config.ConfigPath()); err == nil {
		configGeneration, snapshotSHA256 = state.Generation, state.ConfigSHA256
	}
	// A cycle that starts on a config its record does not name says so before
	// the scan, so the lifecycle change that restarted this enumerator sees
	// the new generation at once and waits for the result (GAP-0782).
	if !opts.dryRun {
		if err := enterpriseHooksEnumerateScanStartedWriter(enterprisehooks.UnprotectedAgentsPath(manifestPath), configGeneration, snapshotSHA256); err != nil {
			fmt.Fprintf(stderr, "[hook-enumerator] warn: could not publish the start of the scan: %v\n", err)
		}
	}
	// Reload each cycle so an administrator enrollment change applies
	// without restarting the service.
	current, loadedSHA256, err := enterpriseHooksEnumerateConfigLoader()
	if err != nil {
		return report, fmt.Errorf("load managed config: %w", err)
	}
	// The stamp names the bytes this scan parsed. A generation number can be
	// reused after the record is rebuilt, and a digest read in a separate
	// step can name a file edited and restored around the load, so the digest
	// comes from the load itself and the number counts only while both agree.
	// A scan whose snapshot and loaded bytes differ is stamped empty and
	// waits for the next cycle.
	configSHA256 := loadedSHA256
	if loadedSHA256 == "" || snapshotSHA256 != loadedSHA256 {
		configGeneration, configSHA256 = 0, ""
	}
	if !current.StandaloneEnterprise() {
		return report, errors.New("the managed config is no longer the standalone profile")
	}
	manifestMode := strings.EqualFold(strings.TrimSpace(current.Enterprise.Enrollment.Mode), config.EnterpriseEnrollmentManifest)
	if manifestMode {
		report.Idle = true
		report.Reason = "enterprise.enrollment.mode is manifest; the administrator publishes targets"
		if opts.dryRun {
			return report, nil
		}
	}
	machinePolicy, err := enterpriseHooksEnumerateMachinePolicyConnectors(opts.descriptor)
	if err != nil {
		return report, err
	}
	resolver := unixidentity.NewCachingResolver(enterpriseHooksEnumerateResolver(ctx))
	uidMin, uidMax := unixidentity.DefaultUIDRange()
	homeRoots := append(enterprisehooks.DefaultUnixHomeRoots(runtime.GOOS), current.Enterprise.Enrollment.HomeRoots...)
	manifest, cycle, err := enterprisehooks.EnumerateUnix(ctx, current, newEnterpriseHooksConnectorRegistry(), enterprisehooks.UnixEnumerateOptions{
		ExistingManifestPath: manifestPath,
		Resolver:             resolver,
		HomeRoots:            homeRoots,
		UIDMin:               uidMin,
		UIDMax:               uidMax,
		LocalAccounts: func() (map[string]int, error) {
			return enterpriseHooksEnumerateLocalAccounts(ctx)
		},
		DirectoryConfigured:     enterpriseHooksEnumerateDirectoryConfigured,
		MachinePolicyConnectors: machinePolicy,
		OwnershipOffConnectors:  enterprisepolicy.OwnershipOffConnectors(current, runtime.GOOS),
		SessionUIDs:             enterpriseHookSessionUIDs,
		DiscoverSurfaces:        enterpriseHooksEnumerateDiscoverSurfaces,
		DiscoverStaticSurfaces:  enterpriseHooksEnumerateDiscoverStaticSurfaces,
		DiscoveryBudget:         enterpriseHooksEnumerateDiscoveryBudget(opts.interval),
		PreviousRefusedSurfaces: readEnterpriseHookRefusedSurfaces(current.DataDir, stderr),
		MachineVersion:          enterprisehooks.DiscoverUnixMachineAgentVersion,
		OutsideDiscovery:        enterprisehooks.UnixAgentOutsideDiscovery,
		State:                   state,
		Logger: func(subject, reason string) {
			fmt.Fprintf(stderr, "[hook-enumerator] %s: %s\n", subject, reason)
		},
	})
	if err != nil {
		return report, err
	}
	report.UnixEnumerationReport = cycle
	if opts.dryRun {
		data, err := enterprisehooks.MarshalUnixTargetsManifest(manifest)
		if err != nil {
			return report, err
		}
		fmt.Fprintf(stderr, "%s", data)
		return report, nil
	}
	if !manifestMode {
		report.Changed, err = enterpriseHooksEnumerateManifestWriter(manifestPath, manifest)
		if err != nil {
			return report, err
		}
	}
	// Machine owner selection: ask the lifecycle to decide the owner again
	// when the enrolled accounts or their groups select another one. Off
	// (strictest, no overlay), this returns at once.
	if manifestMode {
		if published, err := enterprisehooks.LoadStandaloneManifest(manifestPath); err == nil {
			enterpriseHooksOwnerCheck(ctx, stderr, current, manifestPath, published)
		}
	} else {
		enterpriseHooksOwnerCheck(ctx, stderr, current, manifestPath, manifest)
	}
	report.ACPRevoked, _ = revokeGoneEnterpriseACPEnrollments(ctx, current, resolver, cycle.DirectoryAnswered && !manifestMode, false, state, stderr)
	if err := enterprisehooks.SaveUnixEnumeratorState(enterpriseHookEnumeratorStatePath(manifestPath), state); err != nil {
		fmt.Fprintf(stderr, "[hook-enumerator] warn: could not persist enumerator state: %v\n", err)
	}
	// The guardian runs the per-user foreign-hook cleanup for every eligible
	// account, including users whose connectors are all machine policy and
	// who therefore have no manifest rows.
	// Accounts with an untrusted home are listed apart: the guardian keeps
	// their identity record but writes nothing in their homes (GAP-0714).
	if !manifestMode {
		if err := enterpriseHooksEnumerateEligibleWriter(enterprisehooks.UnixEligibleAccountsPath(manifestPath), cycle.EligibleAccounts, cycle.IdentityAccounts); err != nil {
			fmt.Fprintf(stderr, "[hook-enumerator] warn: could not publish the eligible accounts: %v\n", err)
		}
	}
	// Status and verify report agents found installed but not enrollable,
	// so an unprotected agent is never a silent gap.
	if err := replaceEnterpriseHookUnprotectedAgentsRecord(current.DataDir, func() error {
		return enterpriseHooksEnumerateUnprotectedWriter(enterprisehooks.UnprotectedAgentsPath(manifestPath), cycle.Unprotected, configGeneration, configSHA256)
	}); err != nil {
		fmt.Fprintf(stderr, "[hook-enumerator] warn: could not publish the unprotected agents: %v\n", err)
	}
	// The gateway cannot read that root-only record; it answers a user own
	// status from a copy of the record as it stands, whether or not this
	// cycle could replace it (rel-1-0-6 GAP-0789).
	if err := enterpriseHooksEnumerateGatewayAgents(current.DataDir, enterprisehooks.UnprotectedAgentsPath(manifestPath)); err != nil {
		fmt.Fprintf(stderr, "[hook-enumerator] warn: could not publish the unprotected agents for the gateway: %v\n", err)
	}
	if !manifestMode {
		if err := enterpriseHooksEnumerateRefusedWriter(current.DataDir, cycle.RefusedSurfaces); err != nil {
			fmt.Fprintf(stderr, "[hook-enumerator] warn: could not publish the refused surfaces: %v\n", err)
		}
		// The gateway reads each caller's verified agent version here: a
		// machine-policy connector has no per-user guardian row
		// (rel-1-0-10:GAP-0114).
		if err := enterpriseHooksEnumerateAgentVersionsWriter(current.DataDir, state); err != nil {
			fmt.Fprintf(stderr, "[hook-enumerator] warn: could not publish the agent versions: %v\n", err)
		}
	}
	return report, nil
}

// enterpriseHooksEnumerateCycleReserve is the part of the unprotected-agents
// record's freshness window (enterprisehooks.UnprotectedAgentsMaxAge) a cycle
// keeps for its work outside the per-account discovery workers: the account
// and home checks, the directory lookups and the record writes.
const enterpriseHooksEnumerateCycleReserve = 3 * time.Minute

// enterpriseHooksEnumerateDiscoveryBudget bounds a cycle's discovery workers,
// all accounts together. The record is written at the end of each cycle and
// the next cycle starts interval later, so the next record lands within the
// freshness window however many accounts stall.
func enterpriseHooksEnumerateDiscoveryBudget(interval time.Duration) time.Duration {
	budget := enterprisehooks.UnprotectedAgentsMaxAge - interval - enterpriseHooksEnumerateCycleReserve
	if budget < enterpriseHookWorkerTimeout {
		budget = enterpriseHookWorkerTimeout
	}
	return budget
}

// The cycle's root-only publications; tests replace them, since only root
// can satisfy their root-owned directory chain.
var (
	enterpriseHooksEnumerateManifestWriter      = enterprisehooks.WriteUnixTargetsManifestAtomic
	enterpriseHooksEnumerateEligibleWriter      = enterprisehooks.WriteUnixEnumeratorAccounts
	enterpriseHooksEnumerateUnprotectedWriter   = enterprisehooks.WriteUnixUnprotectedAgentsForConfig
	enterpriseHooksEnumerateScanStartedWriter   = enterprisehooks.WriteUnixUnprotectedAgentsScanStarted
	enterpriseHooksEnumerateRefusedWriter       = writeEnterpriseHookRefusedSurfaces
	enterpriseHooksEnumerateAgentVersionsWriter = writeEnterpriseHookAgentVersions
	enterpriseHooksEnumerateGatewayAgents       = publishEnterpriseHookUnixGatewayUnprotectedAgents
)

// enterpriseHooksEnumerateResolver is replaceable in tests.
var enterpriseHooksEnumerateResolver = func(ctx context.Context) unixidentity.Resolver {
	return unixidentity.Default(ctx)
}

// The local account database and the directory configuration tell a
// deleted local account from a directory account during an outage; both
// are replaceable in tests.
var (
	enterpriseHooksEnumerateLocalAccounts       = unixidentity.LocalAccounts
	enterpriseHooksEnumerateDirectoryConfigured = unixidentity.DirectoryConfigured
)

func enterpriseHooksEnumerateMachinePolicyConnectors(descriptorPath string) ([]string, error) {
	descriptorPath = strings.TrimSpace(descriptorPath)
	if descriptorPath == "" {
		layout, err := managed.StandaloneLayoutFor(runtime.GOOS)
		if err != nil {
			return nil, err
		}
		descriptorPath = layout.DescriptorPath
	}
	descriptor, err := managed.LoadRuntimeDescriptor(descriptorPath)
	if errors.Is(err, managed.ErrNoRuntimeDescriptor) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load managed runtime descriptor: %w", err)
	}
	return append([]string{}, descriptor.MachinePolicyConnectors...), nil
}

// enterpriseHooksDiscoverTimeoutSeconds is the worker timeout of a discovery
// whose context ends before enterpriseHookWorkerTimeout (the cycle's
// discovery budget): the worker then answers with what it found before the
// budget ends, instead of being killed at it with nothing (GAP-1586). Zero
// keeps the default timeout.
func enterpriseHooksDiscoverTimeoutSeconds(ctx context.Context) int {
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0
	}
	remaining := time.Until(deadline)
	if remaining >= enterpriseHookWorkerTimeout {
		return 0
	}
	if remaining < time.Second {
		return 1
	}
	return int(remaining / time.Second)
}

// enterpriseHooksEnumerateDiscover asks the target user's worker for the
// installed agent versions. The worker's answer is user-influenced, so
// every version is re-validated here.
func enterpriseHooksEnumerateDiscover(ctx context.Context, account unixidentity.Account, connectors []string) (map[string]string, map[string]string, error) {
	return enterpriseHooksEnumerateDiscoverWith(ctx, account, connectors, false)
}

func enterpriseHooksEnumerateDiscoverWith(ctx context.Context, account unixidentity.Account, connectors []string, static bool) (map[string]string, map[string]string, error) {
	found, err := enterpriseHooksEnumerateDiscoverAll(ctx, account, connectors, static)
	return found.Versions, found.Reasons, err
}

// enterpriseHooksEnumerateDiscoverSurfaces is enterpriseHooksEnumerateDiscover
// plus the account's app and extension surfaces.
func enterpriseHooksEnumerateDiscoverSurfaces(ctx context.Context, account unixidentity.Account, connectors []string) (enterprisehooks.UnixDiscovery, error) {
	return enterpriseHooksEnumerateDiscoverAll(ctx, account, connectors, false)
}

// enterpriseHooksEnumerateDiscoverStaticSurfaces is
// enterpriseHooksEnumerateDiscoverSurfaces for an untrusted home.
func enterpriseHooksEnumerateDiscoverStaticSurfaces(ctx context.Context, account unixidentity.Account, connectors []string) (enterprisehooks.UnixDiscovery, error) {
	return enterpriseHooksEnumerateDiscoverAll(ctx, account, connectors, true)
}

func enterpriseHooksEnumerateDiscoverAll(ctx context.Context, account unixidentity.Account, connectors []string, static bool) (enterprisehooks.UnixDiscovery, error) {
	response, err := enterpriseHookWorkerRunner(ctx, enterpriseHookWorkerAccount{
		UID:  account.UID,
		GID:  account.GID,
		User: account.Name,
		Home: filepath.Clean(account.Home),
	}, enterpriseHookWorkerRequest{Operation: enterpriseHookWorkerOpDiscover, Standalone: true, Connectors: connectors, StaticDiscovery: static,
		TimeoutSeconds: enterpriseHooksDiscoverTimeoutSeconds(ctx)})
	if err != nil {
		return enterprisehooks.UnixDiscovery{}, err
	}
	wanted := map[string]bool{}
	for _, name := range connectors {
		wanted[strings.ToLower(strings.TrimSpace(name))] = true
	}
	// The Kiro IDE installs travel next to the kiro-cli one.
	for _, key := range enterprisehooks.KiroIDEDiscoveryKeys() {
		wanted[key] = wanted["kiro"]
	}
	versions := map[string]string{}
	for name, version := range response.Versions {
		if wanted[name] && enterprisehooks.ValidUnixAgentVersion(version) {
			versions[name] = version
		}
	}
	sources := map[string]string{}
	for name, source := range response.VersionSources {
		// Only a path the worker could have run: absolute, clean, bounded.
		// The enumerator accepts it only as one of the connector own CLI
		// candidates (see carryVerifiedAgentVersions).
		if wanted[name] && versions[name] != "" && len(source) <= 512 && filepath.IsAbs(source) && filepath.Clean(source) == source {
			sources[name] = source
		}
	}
	reasons := map[string]string{}
	for name, reason := range response.Reasons {
		if wanted[name] {
			if len(reason) > 256 {
				reason = reason[:256]
			}
			reasons[name] = reason
		}
	}
	surfaces := map[string][]connector.AgentSurface{}
	for name, found := range response.Surfaces {
		if !wanted[name] {
			continue
		}
		for _, surface := range found {
			if valid, ok := enterprisehooks.ValidUnixAgentSurface(surface); ok && len(surfaces[name]) < enterprisehooks.UnixAgentSurfacesMax {
				surfaces[name] = append(surfaces[name], valid)
			}
		}
	}
	var privateInstalls []enterprisehooks.PrivateAgentInstall
	incompleteSeen := map[string]bool{}
	var incompletes []enterprisehooks.PrivateAgentInstall
	addIncomplete := func(connector, skipped, folder string) {
		if !incompleteSeen[connector] {
			incompleteSeen[connector] = true
			// The folder a scan gap names is the worker's answer: keep it
			// only as a clean absolute path in the account's own home.
			if relative, err := filepath.Rel(account.Home, folder); err != nil || len(folder) > 512 || !filepath.IsAbs(folder) ||
				filepath.Clean(folder) != folder || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				folder = ""
			}
			incompletes = append(incompletes, enterprisehooks.PrivateAgentInstall{Connector: connector, Incomplete: true,
				Skipped: enterprisehooks.KnownPrivateInstallSkipped(skipped), Folder: folder})
		}
	}
	for _, install := range response.PrivateInstalls {
		if !wanted[install.Connector] {
			continue
		}
		// The record keeps every incomplete connector, but at most the bound
		// of copies: one more copy marks the scan incomplete.
		if install.Incomplete {
			addIncomplete(install.Connector, install.Skipped, install.Folder)
			continue
		}
		if len(privateInstalls) >= enterprisehooks.PrivateAgentInstallMaxFindings {
			addIncomplete(install.Connector, enterprisehooks.PrivateInstallSkippedFindings, "")
			continue
		}
		if install.Version != "" && !enterprisehooks.ValidUnixAgentVersion(install.Version) {
			install.Version = ""
		}
		install.Skipped = ""
		if len(install.Path) > 512 || !filepath.IsAbs(install.Path) || filepath.Clean(install.Path) != install.Path ||
			!enterprisehooks.UnixPrivateInstallPathAllowed(account.Home, install.Path) {
			addIncomplete(install.Connector, enterprisehooks.PrivateInstallSkippedOutsideRoots, "")
			continue
		}
		privateInstalls = append(privateInstalls, install)
	}
	privateInstalls = append(privateInstalls, incompletes...)
	return enterprisehooks.UnixDiscovery{Versions: versions, Reasons: reasons, VersionSources: sources, Surfaces: surfaces, PrivateInstalls: privateInstalls}, nil
}

// enterpriseHookSessionUIDs lists uids with a live login session:
// systemd-logind's per-user records on Linux, the console owner on macOS.
var enterpriseHookSessionUIDs = func() []int {
	if runtime.GOOS == "darwin" {
		info, err := os.Stat("/dev/console")
		if err != nil {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			return []int{int(st.Uid)}
		}
		return nil
	}
	return enterpriseHookSessionUIDsFrom("/run/systemd/users")
}

func enterpriseHookSessionUIDsFrom(dir string) []int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var uids []int
	for _, entry := range entries {
		uid, err := strconv.Atoi(entry.Name())
		if err == nil && uid > 0 && strconv.Itoa(uid) == entry.Name() {
			uids = append(uids, uid)
		}
	}
	sort.Ints(uids)
	return uids
}

func printEnterpriseHooksEnumerateReport(stdout, stderr io.Writer, report enterpriseHooksEnumerateReport, jsonOut bool) {
	if jsonOut {
		_ = json.NewEncoder(stdout).Encode(report)
		return
	}
	if report.Idle {
		fmt.Fprintf(stderr, "[hook-enumerator] idle: %s\n", report.Reason)
		return
	}
	fmt.Fprintf(stderr, "[hook-enumerator] %d candidates, %d eligible, %d rows (%d new, %d deferred, %d revoked), manifest changed=%t\n",
		report.Candidates, report.Eligible, report.Rows, report.New, report.Deferred, report.Revoked, report.Changed)
}

// readEnterpriseHookRefusedSurfaces reads the refusals the last cycle
// published; a missing or unreadable file is none (with a warning when
// unreadable).
func readEnterpriseHookRefusedSurfaces(dataDir string, stderr io.Writer) []enterprisehooks.UnixRefusedSurface {
	path := filepath.Join(managed.HookGuardianAuthorizationDir(dataDir), managed.HookGuardianRefusedSurfacesFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var doc struct {
		Refused []enterprisehooks.UnixRefusedSurface `json:"refused_surfaces"`
	}
	if err == nil {
		err = json.Unmarshal(data, &doc)
	}
	if err != nil {
		fmt.Fprintf(stderr, "[hook-enumerator] warn: could not read the refused surfaces: %v\n", err)
		return nil
	}
	return doc.Refused
}

// writeEnterpriseHookRefusedSurfaces publishes the users the gateway refuses
// under enterprise.enrollment.unverified_versions: refuse, next to the
// ledger and with its ownership and mode. An empty list removes the file.
func writeEnterpriseHookRefusedSurfaces(dataDir string, refused []enterprisehooks.UnixRefusedSurface) error {
	dir := managed.HookGuardianAuthorizationDir(dataDir)
	path := filepath.Join(dir, managed.HookGuardianRefusedSurfacesFile)
	if len(refused) == 0 {
		// Nothing to withdraw when no list was ever published. Checking
		// first keeps a read-only parent (EROFS on unlink) from warning on
		// every cycle (GAP-1441).
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := ensureEnterpriseHookStandaloneAuthDir(dir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(struct {
		Version int                                  `json:"version"`
		Refused []enterprisehooks.UnixRefusedSurface `json:"refused_surfaces"`
	}{Version: 1, Refused: refused}, "", "  ")
	if err != nil {
		return err
	}
	if err := writeEnterpriseHookProtectedFile(path, append(data, '\n')); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		return err
	}
	if err := enterpriseHookAuthorizationOwnershipSetter(path); err != nil {
		return err
	}
	return enterpriseHookAuthorizationFileTrustCheck(path)
}

// publishEnterpriseHookUnixGatewayUnprotectedAgents makes sure the guardian
// state directory is the ledger one and mirrors the record for the gateway.
func publishEnterpriseHookUnixGatewayUnprotectedAgents(dataDir, rootRecordPath string) error {
	if err := ensureEnterpriseHookStandaloneAuthDir(managed.HookGuardianAuthorizationDir(dataDir)); err != nil {
		return err
	}
	return mirrorEnterpriseHookGatewayUnprotectedAgents(dataDir, rootRecordPath)
}
