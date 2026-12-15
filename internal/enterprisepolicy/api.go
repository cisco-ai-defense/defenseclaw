// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// Result is the aggregate lifecycle outcome.
type Result struct {
	States []State `json:"states"`
	// MachinePolicyConnectors lists the machine-policy connectors whose
	// DefenseClaw entries are actually in place after this pass; the
	// lifecycle records exactly this set in the runtime descriptor.
	MachinePolicyConnectors []string `json:"machine_policy_connectors"`
	// Retired reports the connectors whose earlier DefenseClaw entries this
	// pass removed because they are no longer published through machine
	// policy (disabled, ownership: off, or moved off the route).
	Retired []State `json:"retired,omitempty"`
	Changed bool    `json:"changed"`
	// PublicPolicyChanged reports whether WritePublicPolicy rewrote
	// PublicPolicyPath during this Publish pass (internal; not serialized).
	PublicPolicyChanged bool `json:"-"`
	// PublicPolicyProblem (verify) is why the hook's trust check refuses the
	// public machine policy summary, which denies every managed hook call
	// (a mode or owner another account could use), or "" (GAP-2387).
	PublicPolicyProblem string `json:"public_policy_problem,omitempty"`
}

var errRecordedPolicyBytesChanged = errors.New("writable policy bytes differ from the recorded publication")

// Complete reports whether every machine-policy connector is covered.
func (r Result) Complete() bool {
	for _, state := range r.States {
		if state.Route == RouteMachinePolicy && !state.Covered {
			return false
		}
	}
	return true
}

func normalizeConnectors(connectors []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, name := range connectors {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Publish reconciles machine policy for every enabled connector that has a
// machine policy route and writes the public foreign-hook guard summary.
// Connectors on other routes are reported with their route so status shows
// every connector.
func Publish(opts Options, connectors []string) (Result, error) {
	if err := opts.Validate(); err != nil {
		return Result{}, err
	}
	connectors = normalizeConnectors(connectors)
	published := withCompanions(connectors)
	result := Result{}
	var errs []error
	for _, name := range published {
		var restored, restoredDirs []string
		if opts.PolicyFor(name).Ownership == config.MachinePolicyOwnershipMerge {
			for _, recordName := range ownershipRecordNames(opts, name) {
				record, recordErr := loadRecord(opts, recordName)
				if recordErr != nil {
					errs = append(errs, fmt.Errorf("%s policy record: %w", recordName, recordErr))
					continue
				}
				if record == nil {
					continue
				}
				// The read below refuses a group- or other-writable directory
				// above the file, so the write is taken away first, as the hook
				// guardian does on its next pass: a repair otherwise exited 1
				// machine_policy_incomplete although the guardian fixed the
				// directory moments later (GAP-2181). A directory it leaves as it
				// is (errPublishedDirExposes) still fails the read below, which
				// names the problem.
				if dirs, _ := restoreWritablePublishedDirs(opts, record.Path); len(dirs) > 0 {
					restoredDirs = appendUnique(restoredDirs, dirs...)
				}
				fixed, fixErr := restoreRecordedPolicyFileTrust(opts, record.Path, record.PostimageSHA256, unixOwnedDropInRecord(recordName))
				if fixErr != nil {
					if recordName == claudeVersionFloorRecord && errors.Is(fixErr, errRecordedPolicyBytesChanged) {
						continue // a changed floor drop-in: the administrator's on Windows; on Linux and macOS the next publish puts its bytes back
					}
					errs = append(errs, fmt.Errorf("%s policy mode: %w", recordName, fixErr))
					continue
				}
				if fixed {
					restored = append(restored, record.Path)
				}
			}
		}
		state, err := reconcileOne(opts, name)
		for _, dir := range restoredDirs {
			state.Changed = true
			state.detail("took group and other write away from %s, a directory above DefenseClaw's machine policy that other accounts could change", dir)
		}
		for _, path := range restored {
			state.Changed = true
			state.detail("restored the recorded machine-policy file %s to mode 0644", path)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
		result.Changed = result.Changed || state.Changed
		result.States = append(result.States, state)
	}
	result.MachinePolicyConnectors = reconciledConnectors(result.States)
	retired, err := retireUnpublished(opts, MachinePolicyConnectors(opts, published), append(targetNames(), companionNames()...))
	if err != nil {
		errs = append(errs, err)
	}
	result.Retired = retired
	for _, state := range retired {
		result.Changed = result.Changed || state.Changed
	}
	if opts.PublicPolicyPath != "" {
		changed, err := WritePublicPolicy(opts, connectors)
		if err != nil {
			errs = append(errs, fmt.Errorf("public machine policy summary: %w", err))
		}
		result.PublicPolicyChanged = changed
		result.Changed = result.Changed || changed
	}
	return result, errors.Join(errs...)
}

// unixOwnedDropInRecord names the ownership records of drop-in files
// DefenseClaw owns whole on Linux and macOS (never shared admin files).
func unixOwnedDropInRecord(recordName string) bool {
	return recordName == claudeConnector || recordName == copilotConnector || recordName == claudeVersionFloorRecord
}

func targetNames() []string {
	names := make([]string, 0, len(targets))
	for name := range targets {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// RetireError is a connector that left machine policy whose DefenseClaw
// entries could not be removed from its vendor file (another tool holds the
// file, for example with chattr +i). The entries stay and keep calling the
// hook for a connector the new config no longer serves, so a caller fails
// the transaction instead of committing that config.
type RetireError struct {
	Connector string
	Err       error
}

func (e *RetireError) Error() string {
	return fmt.Sprintf("retire %s machine policy: %v", e.Connector, e.Err)
}

func (e *RetireError) Unwrap() error { return e.Err }

// retireUnpublished removes DefenseClaw's entries from every candidate
// target that still holds an ownership record but is no longer intended,
// so disabling a connector or setting ownership: off takes DefenseClaw's
// hooks and lock out of the vendor policy at once instead of leaving them
// until uninstall. verify_only connectors stay intended (DefenseClaw still
// verifies them), so their record and entries are kept.
func retireUnpublished(opts Options, intended, candidates []string) ([]State, error) {
	if opts.StateDir == "" {
		return nil, nil
	}
	keep := map[string]bool{}
	for _, name := range intended {
		keep[name] = true
	}
	var retired []State
	var errs []error
	for _, name := range candidates {
		if keep[name] {
			continue
		}
		target, ok := TargetFor(name)
		if !ok {
			continue
		}
		recorded, err := hasOwnershipRecord(opts, name)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		if !recorded {
			continue
		}
		state, err := removeTargetOwned(target, opts)
		if err != nil {
			errs = append(errs, &RetireError{Connector: name, Err: err})
		}
		state.detail("%s is no longer published through machine policy; removed DefenseClaw's entries", name)
		retired = append(retired, state)
	}
	return retired, errors.Join(errs...)
}

// hasOwnershipRecord reports whether DefenseClaw recorded writing
// connector's machine policy.
func hasOwnershipRecord(opts Options, connector string) (bool, error) {
	for _, name := range ownershipRecordNames(opts, connector) {
		path, err := recordPath(opts, name)
		if err != nil {
			return false, err
		}
		if _, err := os.Lstat(path); err == nil {
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}

func reconcileOne(opts Options, name string) (State, error) {
	route := opts.Route(name)
	policy := opts.PolicyFor(name)
	if route != RouteMachinePolicy {
		state := State{Connector: name, Route: route, ForeignHooks: policy.ForeignHooks}
		if route == RoutePerUser {
			state.detail("per-user registration of the admin hook binary, repaired by the guardian")
		}
		if name == "kiro" {
			kiroRouteDetail(route, &state)
		}
		if name == ConnectorOpenCode && opts.OpenCodePluginPath != "" {
			openCodePerUserFallback(opts, policy, &state)
		}
		return state, nil
	}
	target, _ := TargetFor(name)
	return reconcileTarget(target, opts)
}

// kiroRouteDetail says where Kiro's hook lives on its route and that the
// ACP guard stays available.
func kiroRouteDetail(route string, state *State) {
	switch route {
	case RoutePerUser:
		state.detail("kiro: the guardian writes each enrolled user's ~/.kiro/hooks/defenseclaw.json (Kiro IDE, kiro-cli --v3) and the CLI 2.x defenseclaw agent; `defenseclaw-gateway enterprise acp` stays available for editors that start Kiro over ACP")
	}
}

// VerifyAll inspects every connector without writing.
func VerifyAll(opts Options, connectors []string) (Result, error) {
	if err := opts.Validate(); err != nil {
		return Result{}, err
	}
	connectors = withCompanions(normalizeConnectors(connectors))
	result := Result{}
	var errs []error
	for _, name := range connectors {
		state, err := verifyConnector(opts, name)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
		result.States = append(result.States, state)
	}
	// A connector whose entries drifted from what a publish writes (a file
	// mode, a floor drop-in to withdraw) is not in place: the lifecycle
	// compares this set with the one it recorded and re-applies.
	var inPlace []State
	for _, state := range result.States {
		if !state.Drift {
			inPlace = append(inPlace, state)
		}
	}
	result.MachinePolicyConnectors = reconciledConnectors(inPlace)
	result.PublicPolicyProblem = publicPolicyTrustProblem(opts)
	return result, errors.Join(errs...)
}

// verifyConnector is one connector's share of VerifyAll: machine-policy
// verify and Setup's status and verify (MachinePolicyProblems) both ask it, so
// they cannot disagree about a connector's conflicts (GAP-0930).
func verifyConnector(opts Options, name string) (State, error) {
	route := opts.Route(name)
	if route != RouteMachinePolicy {
		state := State{Connector: name, Route: route, ForeignHooks: opts.PolicyFor(name).ForeignHooks}
		if name == "kiro" {
			kiroRouteDetail(route, &state)
		}
		if name == ConnectorOpenCode && opts.OpenCodePluginPath != "" {
			// Say why OpenCode is not on its machine policy route.
			openCodePerUserFallback(opts, opts.PolicyFor(name), &state)
		}
		if name == connectorAmp && opts.goos() == "windows" {
			state.Conflicts = append(state.Conflicts, InspectWindowsAmpMachineFolder(opts)...)
		}
		return state, nil
	}
	target, _ := TargetFor(name)
	state, err := target.Verify(opts)
	if err == nil && state.Route == RouteMachinePolicy {
		verifyPublishedFiles(opts, name, &state)
		noteVerifyOnlyExport(opts, &state)
	}
	if state.Route == RouteMachinePolicy {
		// Also when the target's own read failed on the same folder.
		noteVendorFolderProblem(opts, name, &state)
	}
	return state, err
}

// noteVendorFolderProblem makes machine-policy verify say what the publish,
// the repair and Setup's lifecycle say about the same vendor folder: a folder
// DefenseClaw did not create that holds its recorded file and lets another
// account delete or replace that file (or, for a vendor that loads every file
// in it, add one) leaves the connector uncovered, with the folder, the unsafe
// entry and the fix named (GAP-0756, GAP-0760). So does a vendor policy file
// DefenseClaw has no record of that another account can change and the publish
// cannot move aside (GAP-0930). The target's own conflict about the same file
// (Copilot's "remove it") is replaced by that message, not listed beside it.
// Standalone Windows only.
func noteVendorFolderProblem(opts Options, name string, state *State) {
	var prepend []string
	for _, problem := range InspectRecordedVendorFolders(opts, []string{name}) {
		if problem.UnrecordedFile {
			file := strings.ToLower(problem.File)
			state.Conflicts = slices.DeleteFunc(state.Conflicts, func(conflict string) bool {
				return conflict != problem.Message && strings.Contains(strings.ToLower(conflict), file)
			})
		}
		if !slices.Contains(state.Conflicts, problem.Message) && !slices.Contains(prepend, problem.Message) {
			prepend = append(prepend, problem.Message)
		}
	}
	if len(prepend) == 0 {
		return
	}
	state.Conflicts = append(prepend, state.Conflicts...)
	state.finish()
}

// policyExportCommand is the `enterprise policy export` whose output an
// administrator deploys through a policy tool, in backticks. On Windows it is
// the installed CLI as typed in an elevated PowerShell prompt: Setup puts no
// DefenseClaw command on PATH (cowork-1-0-8 GAP-0076). On Linux and macOS it
// is the gateway by its absolute path: it is not on the PATH either
// (cowork-1-0-8 GAP-0081).
func policyExportCommand(goos string, args ...string) string {
	export := append([]string{"enterprise", "policy", "export"}, args...)
	if goos == "windows" {
		return "`" + managed.WindowsAdminCommand(export...) + "` (from an elevated PowerShell prompt)"
	}
	return "`" + managed.StandaloneGatewayPath(goos) + " " + strings.Join(export, " ") + "`"
}

// noteVerifyOnlyExport names the fix for a file DefenseClaw only checks
// (ownership: verify_only) that carries none of its entries: deploy the
// export. enterprise policy verify listed a conflict per missing entry and
// never named the export, which a publish run already says (GAP-0918).
// Windows keeps its report as it is.
func noteVerifyOnlyExport(opts Options, state *State) {
	if opts.goos() == "windows" || state.Ownership != config.MachinePolicyOwnershipVerifyOnly || state.OwnedEntries > 0 {
		return
	}
	for _, detail := range state.Details {
		if strings.HasPrefix(detail, "missing_defenseclaw_hooks:") {
			return
		}
	}
	state.detail("missing_defenseclaw_hooks: DefenseClaw does not write this file (ownership: verify_only); deploy the output of %s through your policy tool, then run ensure",
		policyExportCommand(opts.goos(), "--connector", state.Connector))
}

// RemoveAll removes DefenseClaw's machine policy for every connector with a
// machine policy target (whether or not it is still enabled) and deletes
// the public summary.
func RemoveAll(opts Options) (Result, error) {
	names := append(targetNames(), companionNames()...)
	result := Result{}
	var errs []error
	for _, name := range names {
		target, _ := TargetFor(name)
		state, err := removeTargetOwned(target, opts)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
		result.Changed = result.Changed || state.Changed
		result.States = append(result.States, state)
	}
	if opts.PublicPolicyPath != "" {
		if err := removePolicyFile(opts, opts.PublicPolicyPath); err != nil {
			errs = append(errs, err)
		}
	}
	return result, errors.Join(errs...)
}
