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
	"bytes"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// TamperedDropIns lists the machine-policy drop-ins DefenseClaw owns whole
// and published (an ownership record names them) whose bytes are no longer
// the ones it wrote, or that are gone: the Claude Code managed-settings
// drop-in, its version floor drop-in and the GitHub Copilot CLI policy.d
// drop-in. The standalone Unix
// hook guardian checks them between lifecycle runs, because an edited or
// deleted drop-in left the hooks off for every user until an administrator
// ran repair (GAP-1178, GAP-1348). DefenseClaw's part of the shared Codex
// requirements file is checked by TamperedCodexRequirements; other shared
// vendor files, which administrators edit too, are left to verify.
func TamperedDropIns(opts Options) []string {
	var tampered []string
	for _, owned := range []struct {
		connector string
		path      func(Options) (string, error)
	}{{claudeConnector, claudeDropInPath}, {copilotConnector, copilotDropInPath}} {
		expected, err := owned.path(opts)
		if err != nil {
			continue
		}
		record, err := loadRecord(opts, owned.connector)
		if err != nil || record == nil || record.Path != expected || record.PostimageSHA256 == "" {
			continue
		}
		current, exists, err := readPolicyFile(opts, record.Path)
		if err != nil || !exists || sha256Hex(current) != record.PostimageSHA256 {
			tampered = append(tampered, record.Path)
		}
	}
	// The Claude Code version floor drop-in is DefenseClaw's whole on Linux
	// and macOS once a record names it (claudeFloorKeptWhole): an edited or
	// deleted floor left Claude Code without its minimum version, with
	// verify green after repair (GAP-2419).
	if opts.goos() != "windows" {
		if path, err := ClaudeVersionFloorPath(opts); err == nil {
			if record, err := loadRecord(opts, claudeVersionFloorRecord); err == nil && publishedByRecord(record, path) {
				current, exists, err := readPolicyFile(opts, path)
				if err != nil || !exists || sha256Hex(current) != record.PostimageSHA256 {
					tampered = append(tampered, path)
				}
			}
		}
	}
	return tampered
}

// TamperedCodexRequirements reports the Codex requirements.toml DefenseClaw
// published (ownership merge) when DefenseClaw's own content in it is no
// longer what DefenseClaw writes: the file is gone or does not parse, a
// managed block or marked line was changed, removed or moved, a line was
// added before DefenseClaw's managed settings block or after its managed
// hooks block (TOML puts a key there in DefenseClaw's last table), or an
// administrator value now disables the managed hooks, the file as a whole no
// longer parses or carries the managed hooks (an administrator table that
// collides with DefenseClaw's hook arrays, GAP-1966), or its byte order mark
// was added or removed. opts must carry the deployed config, which renders
// the managed content. The standalone Unix hook guardian checks it between
// lifecycle runs and starts the restore, as for the drop-ins, because such
// an edit left the file unhealed until an administrator ran a lifecycle
// action (GAP-1928). An edit of the administrator's own text alone (a
// comment or setting between DefenseClaw's blocks) is not listed: verify
// reports it, ensure and repair put back the published file, and reconcile
// accepts it.
func TamperedCodexRequirements(opts Options) (string, bool) {
	if !CodexRequirementsDrifted(opts) {
		return "", false
	}
	policy := opts.PolicyFor(codexConnector)
	if policy.Ownership != config.MachinePolicyOwnershipMerge {
		return "", false
	}
	path, err := CodexRequirementsPath(opts)
	if err != nil {
		return "", false
	}
	current, exists, err := readPolicyFile(opts, path)
	if err != nil || !exists {
		return path, true
	}
	rendered, conflicts, err := renderCodex(opts, stripCodexOwned(current), policy)
	if err != nil || rendered == nil || len(conflicts) != 0 || !bytes.Equal(rendered, current) {
		return path, true
	}
	// The same probe reconcile runs on the document it would write: a file
	// that re-renders to itself can still not parse as a whole (a
	// [hooks.<Event>] table between the blocks redefines DefenseClaw's hook
	// array) or lack a managed hook, and Codex then runs without them.
	var probe State
	if inspectCodex(opts, current, policy, &probe) != nil || len(codexMissingHookConflicts(probe)) > 0 {
		return path, true
	}
	// A byte order mark is the administrator's text's, and the render keeps
	// it as it finds it, so adding or removing one alone re-renders to the
	// file; it is still not what DefenseClaw published, and verify fails.
	if record, err := loadRecord(opts, codexConnector); err == nil && record != nil &&
		bytes.HasPrefix(current, utf8BOM) != bytes.HasPrefix(record.Preimage, utf8BOM) {
		return path, true
	}
	return "", false
}

// TamperedOpenCodeConfig reports the managed OpenCode config DefenseClaw
// published (an ownership record names it) when it no longer carries
// DefenseClaw's plugin entry as DefenseClaw writes it: the file is gone, it
// cannot be read as a trusted policy file (a link, or a mode or owner that
// lets other accounts change it), or it holds no DefenseClaw plugin entry,
// more than one, or one that names another spec.
// OpenCode then runs without DefenseClaw for every account until a
// lifecycle run, so the standalone Unix hook guardian checks it between runs
// and starts the restore, as for the drop-ins (GAP-2409). An edit of the
// administrator's own entries or keys alone is not listed: verify reports
// it, and ensure and repair keep them.
func TamperedOpenCodeConfig(opts Options) (string, bool) {
	if opts.PolicyFor(opencodeConnector).Ownership != config.MachinePolicyOwnershipMerge || !opts.openCodeMachineRoute() {
		return "", false
	}
	path, err := OpenCodeManagedConfigPath(opts)
	if err != nil {
		return "", false
	}
	record, err := loadRecord(opts, opencodeConnector)
	if err != nil || !publishedByRecord(record, path) {
		return "", false
	}
	current, exists, err := readPolicyFile(opts, path)
	if err != nil || !exists {
		return path, true
	}
	if record.PostimageSHA256 != "" && sha256Hex(current) == record.PostimageSHA256 {
		return "", false
	}
	// A file that does not parse is the administrator's to fix: ensure and
	// repair never rewrite it (they report a conflict), so the guardian
	// would only retry; verify reports it.
	doc, err := decodeOrderedObject(current)
	if err != nil {
		return "", false
	}
	owned := 0
	for _, key := range []string{"plugin", "plugins"} {
		value, _ := doc.get(key)
		list, _ := value.([]any)
		for _, item := range list {
			if opencodeEntryIsOwned(opts, item) {
				owned++
				if item != openCodePluginSpec(opts) {
					return path, true
				}
			}
		}
	}
	if owned != 1 {
		return path, true
	}
	return "", false
}

// TamperedPublicPolicy reports opts.PublicPolicyPath when DefenseClaw's
// public machine-policy summary on Linux or macOS is missing, fails its trust
// check (for example mode 0666 or non-root owner, GAP-2387), or no longer
// holds the bytes BuildPublicPolicy renders for connectors. The hook guardian
// checks it between lifecycle runs so administrator drift on
// machine-policy.json is healed back to root-owned 0644 instead of leaving
// every managed hook call denied until a manual repair.
func TamperedPublicPolicy(opts Options, connectors []string) (string, bool) {
	if opts.PublicPolicyPath == "" || opts.goos() == "windows" {
		return "", false
	}
	current, exists, err := readPolicyFile(opts, opts.PublicPolicyPath)
	if err != nil || !exists {
		return opts.PublicPolicyPath, true
	}
	summary := BuildPublicPolicy(opts, connectors)
	want, err := MarshalPublicPolicy(summary)
	if err != nil {
		return "", false
	}
	if bytes.Equal(current, want) {
		return "", false
	}
	// BuildPublicPolicy reads opencode.json via publicRoute, so an external
	// edit or unparseable opencode.json temporarily drops OpenCode's computed
	// route off machine_policy even though machine-policy.json itself was
	// untouched (GAP-2409). Keep the published machine_policy summary clean
	// until opencode.json is resolved instead of flagging machine-policy.json
	// as tampered.
	if oc, ok := summary.Connectors[ConnectorOpenCode]; ok &&
		oc.Route != RouteMachinePolicy &&
		opts.Route(ConnectorOpenCode) == RouteMachinePolicy &&
		opts.PolicyFor(ConnectorOpenCode).Ownership != config.MachinePolicyOwnershipOff {
		oc.Route = RouteMachinePolicy
		summary.Connectors[ConnectorOpenCode] = oc
		if published, err := MarshalPublicPolicy(summary); err == nil && bytes.Equal(current, published) {
			return "", false
		}
	}
	return opts.PublicPolicyPath, true
}

// CodexRequirementsDrifted reports whether DefenseClaw published the Codex
// requirements file and its bytes are no longer the ones it wrote, or it is
// gone. It reads only the ownership record and the file, so the guardian
// renders the managed content (TamperedCodexRequirements) only after it.
func CodexRequirementsDrifted(opts Options) bool {
	path, err := CodexRequirementsPath(opts)
	if err != nil {
		return false
	}
	record, err := loadRecord(opts, codexConnector)
	if err != nil || !publishedByRecord(record, path) {
		return false
	}
	current, exists, err := readPolicyFile(opts, path)
	return err != nil || !exists || sha256Hex(current) != record.PostimageSHA256
}

// ClaudeDropInRestoredAt is when DefenseClaw last put back its Claude Code
// drop-in after another writer changed or removed it, or the zero time.
// Claude Code keeps the hooks a session loaded, so a session open through
// that change can still run the broken hook command after the drop-in is
// back (GAP-1077).
func ClaudeDropInRestoredAt(opts Options) time.Time {
	record, err := loadRecord(opts, claudeConnector)
	if err != nil || record == nil || record.RestoredAt == "" {
		return time.Time{}
	}
	restored, err := time.Parse(time.RFC3339, record.RestoredAt)
	if err != nil {
		return time.Time{}
	}
	return restored
}
