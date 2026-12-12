// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"fmt"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

// ManagedHookGroup is one vendor hook registration DefenseClaw publishes
// through machine policy: the event, its matcher (empty when the vendor
// event has none), the timeout in seconds, and whether it runs async.
type ManagedHookGroup struct {
	Event   string
	Matcher string
	Timeout int
	Async   bool
}

// ManagedHookGroupsForOS returns the hook registrations for connector's
// contract on goos, resolved from agentVersion ("" selects the connector's
// default contract). It exposes the same event matrices the per-user and
// Secure Client installers render, so standalone machine policy never
// drifts from the certified contracts. Only connectors with a machine
// policy route are supported.
func ManagedHookGroupsForOS(connectorName, agentVersion, goos string) ([]ManagedHookGroup, error) {
	name := normalizeConnectorName(connectorName)
	if name == "codex" && strings.TrimSpace(agentVersion) == "" && goos == "windows" {
		// A machine-wide requirements file serves every client version on
		// the host. Without a pinned version, Windows publishes the exact
		// ten-group matrix its machine-requirements installer writes and
		// verifies for the contract its commands bind, SessionStart with
		// compact included (windowsCodexMachineGroups). Linux and macOS
		// publish the matrix of that default contract (codex-hooks-v4:
		// SessionStart with compact and SessionEnd), as per-user setup does
		// (GAP-0008).
		groups := windowsCodexMachineGroups(resolveHookContractForOS(name, "", goos).Contract.ContractID)
		out := make([]ManagedHookGroup, 0, len(groups))
		for _, group := range groups {
			out = append(out, ManagedHookGroup{Event: group.eventType, Matcher: group.matcher, Timeout: group.timeout})
		}
		return out, nil
	}
	resolution := resolveHookContractForOS(name, agentVersion, goos)
	contract := resolution.Contract
	if contract.ContractID == "" {
		return nil, fmt.Errorf("%s version %q does not resolve to a supported hook contract on %s", name, strings.TrimSpace(agentVersion), goos)
	}
	switch name {
	case "codex":
		registry := make(map[string]codexHookGroup, len(codexHookGroups)+1)
		for _, group := range codexHookGroups {
			registry[group.eventType] = group
		}
		registry[codexSessionEndHookGroup.eventType] = codexSessionEndHookGroup
		out := make([]ManagedHookGroup, 0, len(contract.Events))
		for _, event := range contract.Events {
			group, ok := registry[event]
			if !ok {
				return nil, fmt.Errorf("codex hook contract %s contains unregistered event %s", contract.ContractID, event)
			}
			if event == "SessionStart" && codexContractCertifiesCompactSessionStart(contract.ContractID) {
				group.matcher = codexCompactSessionStartMatcher
			}
			out = append(out, ManagedHookGroup{Event: group.eventType, Matcher: group.matcher, Timeout: group.timeout})
		}
		return out, nil
	case "claudecode":
		registry := make(map[string]claudeCodeHookGroup, len(claudeCodeAllHookGroups))
		for _, group := range claudeCodeAllHookGroups {
			registry[group.eventType] = group
		}
		out := make([]ManagedHookGroup, 0, len(contract.Events))
		for _, event := range contract.Events {
			group, ok := registry[event]
			if !ok {
				return nil, fmt.Errorf("claudecode hook contract %s contains unregistered event %s", contract.ContractID, event)
			}
			out = append(out, ManagedHookGroup{Event: group.eventType, Matcher: group.matcher, Timeout: group.timeout, Async: group.async})
		}
		return out, nil
	case "cursor":
		// The Windows machine policy omits the events listed in
		// cursorEnterpriseRetiredHookEvents (afterAgentThought); see there.
		events := cursorHookEvents
		if goos == "windows" {
			events = cursorEnterpriseHookEvents
		}
		out := make([]ManagedHookGroup, 0, len(events))
		for _, event := range events {
			out = append(out, ManagedHookGroup{Event: event, Timeout: windowsCursorEnterpriseHookTimeoutSeconds})
		}
		return out, nil
	case "copilot":
		events := contract.Events
		if len(events) == 0 {
			events = copilotCurrentHookEvents
		}
		out := make([]ManagedHookGroup, 0, len(events))
		for _, event := range events {
			if !ValidCopilotHookEvent(event) {
				return nil, fmt.Errorf("copilot hook contract %s contains unsupported event %s", contract.ContractID, event)
			}
			out = append(out, ManagedHookGroup{Event: event, Timeout: 30})
		}
		return out, nil
	default:
		return nil, fmt.Errorf("connector %s has no machine policy hook matrix", name)
	}
}

// WindowsCodexManagedHookCommand renders the pre-1.0 unbound Codex
// machine-requirements command for hookBinary. Neither profile publishes it
// any more (both bind a contract, WindowsCodexManagedHookContract); it
// stays so callers can recognize a command an earlier release wrote.
func WindowsCodexManagedHookCommand(hookBinary string) string {
	return windowsCodexManagedHookCommand(hookBinary)
}

// WindowsCodexStandaloneManagedHookCommand renders the standalone profile's
// Codex machine-requirements command for one event: it binds the event and
// hookContract the hook requires and waits for the GUI-subsystem launcher,
// exactly as the standalone requirements writer publishes it.
func WindowsCodexStandaloneManagedHookCommand(hookBinary, event, hookContract string) string {
	return windowsCodexBoundManagedHookCommand(hookBinary, event, hookContract)
}

// CopilotVSCodeLocalManagedHookCommand renders the command DefenseClaw's
// VS Code Local harness hook file and agent plugin register for event: the
// administrator-owned hookBinary bound to the Local dialect. On Windows it
// is the exit-code-preserving PowerShell boundary, which runs the same from
// any shell VS Code or the Copilot CLI starts it in; elsewhere a POSIX
// command line. The foreign-hook guard recognizes exactly these strings.
func CopilotVSCodeLocalManagedHookCommand(goos, hookBinary, event string) string {
	if goos == "windows" {
		return windowsGuardedPowerShellHookCommand(CopilotRemovedDeploymentGuardPowerShell(hookBinary),
			"copilot", event, hookBinary, "--enterprise-managed", "--hook-surface", CopilotHookSurfaceVSCodeLocal)
	}
	return CopilotRemovedDeploymentGuardPOSIX(hookBinary) + shellSingleQuote(hookBinary) +
		" hook --connector copilot --enterprise-managed --event " + shellSingleQuote(event) +
		" --hook-surface " + CopilotHookSurfaceVSCodeLocal
}

// CopilotVSCodeLocalPriorReleaseHookCommand is the command DefenseClaw 1.0.0
// rendered for event in the VS Code Local hook file and the Copilot plugin:
// CopilotVSCodeLocalManagedHookCommand without the removed-deployment guard
// (GAP-0999, GAP-1043). Each enrolled user of a managed 1.0.0 install that
// upgrades holds it until the hook guardian's next pass rewrites the files,
// so it stays DefenseClaw's own: ensure replaces it, uninstall and the
// orphan cleanup remove it, and the foreign-hook guard never denies it
// (GAP-1232). Supported upgrade path: 1.0.0 to any later 1.x release; keep
// it while 1.0.0 is a supported upgrade source.
func CopilotVSCodeLocalPriorReleaseHookCommand(goos, hookBinary, event string) string {
	if goos == "windows" {
		command := windowsNativePowerShellHookCommandForBoundEvent("copilot", event, "", hookBinary,
			"--enterprise-managed", "--hook-surface", CopilotHookSurfaceVSCodeLocal)
		// 1.0.0 ended the Constrained Language fallback without the
		// fail-closed exit (legacyWindowsAwaitedHookCommand).
		if legacy, ok := legacyWindowsAwaitedHookCommand(command); ok {
			return legacy
		}
		return command
	}
	return shellSingleQuote(hookBinary) + " hook --connector copilot --enterprise-managed --event " +
		shellSingleQuote(event) + " --hook-surface " + CopilotHookSurfaceVSCodeLocal
}

// CopilotVSCodeLocalGuardedPriorReleaseHookCommand is
// CopilotVSCodeLocalManagedHookCommand as releases 1.0.1 to 1.0.6 rendered it
// on Windows: their Constrained Language fallback exited 0 when the launcher
// never started (legacyWindowsAwaitedHookCommand). Each enrolled user of an
// upgraded install holds it until the guardian rewrites the files, so it
// stays DefenseClaw's own, as CopilotVSCodeLocalPriorReleaseHookCommand does.
// Elsewhere it is the current command.
func CopilotVSCodeLocalGuardedPriorReleaseHookCommand(goos, hookBinary, event string) string {
	command := CopilotVSCodeLocalManagedHookCommand(goos, hookBinary, event)
	if goos == "windows" {
		if legacy, ok := legacyWindowsAwaitedHookCommand(command); ok {
			return legacy
		}
	}
	return command
}

// managedDeploymentMarker is the file whose presence says the managed
// deployment that owns hookBinary is still installed: the gateway binary in
// the same administrator-owned folder. Uninstall and package removal take
// both away; an antivirus that quarantines the hook binary leaves the
// gateway binary in place.
func managedDeploymentMarker(goos, hookBinary string) string {
	if goos == "windows" {
		dir := ""
		if i := strings.LastIndexAny(hookBinary, `\/`); i >= 0 {
			dir = hookBinary[:i]
		}
		return dir + `\` + windowsGatewayBinaryName
	}
	return path.Join(path.Dir(hookBinary), "defenseclaw-gateway")
}

// CopilotRemovedDeploymentGuardPOSIX is the start of a POSIX Copilot hook
// command: once the managed deployment is removed (neither the hook binary
// nor the gateway binary beside it exists), the command exits 0, so the
// registration a running Copilot process or a signed-out account keeps is
// inert. Copilot denies every call whose hook fails, so a dangling command
// made that session unusable (GAP-0999, GAP-1043). With the deployment
// still installed and only the hook binary missing, the command still runs
// it and fails, and Copilot denies: a quarantined hook never fails open
// (GAP-0935).
func CopilotRemovedDeploymentGuardPOSIX(hookBinary string) string {
	return "[ -e " + shellSingleQuote(hookBinary) + " ] || [ -e " +
		shellSingleQuote(managedDeploymentMarker("linux", hookBinary)) + " ] || exit 0; exec "
}

// CopilotRemovedDeploymentGuardPowerShell is CopilotRemovedDeploymentGuardPOSIX
// as one PowerShell statement for the Windows Copilot commands. Constrained
// Language mode refuses the .NET call, so it uses Test-Path there.
func CopilotRemovedDeploymentGuardPowerShell(hookBinary string) string {
	hook := powershellQuoteLiteral(hookBinary)
	marker := powershellQuoteLiteral(managedDeploymentMarker("windows", hookBinary))
	return "if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { " +
		"if (-not (Microsoft.PowerShell.Management\\Test-Path -LiteralPath " + hook + ") -and " +
		"-not (Microsoft.PowerShell.Management\\Test-Path -LiteralPath " + marker + ")) { exit 0 } } " +
		"elseif (-not [System.IO.File]::Exists(" + hook + ") -and -not [System.IO.File]::Exists(" + marker + ")) { exit 0 }"
}

// WindowsAwaitedHookStatements returns the PowerShell statements that start
// the GUI-subsystem hook launcher, wait for it and exit with its status,
// keeping the process handle from the start so a launcher that exits at once
// still returns its status (see windowsAwaitedHookStatements).
func WindowsAwaitedHookStatements(hookBinary string, arguments []string) []string {
	return windowsAwaitedHookStatements(hookBinary, arguments)
}

// PowerShellQuoteLiteral returns one inert single-quoted PowerShell literal.
func PowerShellQuoteLiteral(value string) string {
	return powershellQuoteLiteral(value)
}

// PerUserOwnedHookCommands returns the exact hook command strings the
// per-user installer writes into connectorName's agent config for dataDir
// on this host, plus the Windows exec-form executable. The standalone
// foreign-hook guard treats exactly these as DefenseClaw's registrations;
// the guardian repairs the scripts they name when they drift.
func PerUserOwnedHookCommands(connectorName, dataDir string) []string {
	return perUserOwnedHookCommands(connectorName, dataDir, "")
}

// PerUserOwnedHookCommandsForBinary adds, on Windows, the commands the
// per-user installer renders for the administrator's hookBinary. A hook
// process runs the launcher rather than the installed gateway, so the
// launcher it resolves for itself is not the one the guardian registered.
func PerUserOwnedHookCommandsForBinary(connectorName, dataDir, hookBinary string) []string {
	return perUserOwnedHookCommands(connectorName, dataDir, hookBinary)
}

// builtinHookScriptNamesFor returns the HookScriptNames of a built-in
// connector without instantiating NewDefaultRegistry (keeping Setup/Teardown
// and embedded hook templates out of defenseclaw-hook). Parity is pinned by
// TestPerUserOwnedHookCommandsMatchesRegistry.
func builtinHookScriptNamesFor(goos, name string) ([]string, bool) {
	switch name {
	case "claudecode":
		return []string{"claude-code-hook.sh"}, true
	case "codex":
		return []string{"codex-hook.sh"}, true
	case "kiro":
		return []string{kiroHookScriptName}, true
	case "cursor":
		if goos == "windows" {
			return []string{"cursor-hook.sh", "cursor-hook.ps1"}, true
		}
		return []string{"cursor-hook.sh"}, true
	case "copilot":
		if goos == "windows" {
			return []string{copilotHookScriptName, "copilot-hook.ps1"}, true
		}
		return []string{copilotHookScriptName}, true
	case "antigravity":
		return []string{"antigravity-hook.sh"}, true
	case "devin":
		return []string{"devin-hook.sh"}, true
	case "hermes":
		return []string{hermesHookScriptName}, true
	case "opencode":
		return []string{"opencode-plugin.js"}, true
	case "amp":
		return []string{"amp-plugin.ts"}, true
	default:
		return nil, false
	}
}

func ownedHookCommandNeedlesForBuiltin(goos string, opts SetupOpts, name string, scriptNames []string) []string {
	if len(scriptNames) != 0 {
		hookScript := filepath.Join(opts.DataDir, "hooks", scriptNames[0])
		switch name {
		case "copilot":
			events := copilotCurrentHookEvents
			if resolution := resolveHookContractForOptions(name, opts); resolution.Contract.ContractID != "" && len(resolution.Contract.Events) != 0 {
				events = resolution.Contract.Events
			}
			needles := make([]string, 0, len(events))
			for _, event := range events {
				needles = append(needles, copilotHookInvocationCommandForEvent(goos, event, hookScript))
			}
			return uniqueNonEmptyStrings(needles)
		case "antigravity":
			return antigravityOwnedHookCommandsForOS(goos, hookScript)
		}
	}
	if goos == "windows" {
		if name == "cursor" {
			unixCommand := filepath.Join(opts.DataDir, "hooks", name+"-hook.sh")
			return []string{hookInvocationCommandFor("windows", name, unixCommand)}
		}
		return []string{nativeHookFlag + name}
	}
	hookDir := filepath.Join(opts.DataDir, "hooks")
	var needles []string
	for _, script := range scriptNames {
		if path := filepath.Join(hookDir, script); path != "" {
			needles = append(needles, path)
		}
	}
	return needles
}

func perUserOwnedHookCommands(connectorName, dataDir, hookBinary string) []string {
	name := normalizeConnectorName(connectorName)
	if !IsKnownBuiltinConnector(name) || strings.TrimSpace(dataDir) == "" {
		return nil
	}
	opts := SetupOpts{DataDir: dataDir}
	scriptNames, hasScripts := builtinHookScriptNamesFor(runtime.GOOS, name)
	commands := []string{}
	if hasScripts {
		for _, needle := range ownedHookCommandNeedlesForBuiltin(runtime.GOOS, opts, name, scriptNames) {
			commands = append(commands, needle)
			if runtime.GOOS != "windows" {
				commands = append(commands, shellWord(needle))
			}
		}
	}
	if runtime.GOOS == "windows" {
		binaries := []string{defenseclawHookBinary()}
		if published := strings.TrimSpace(hookBinary); published != "" && !strings.EqualFold(published, binaries[0]) {
			binaries = append(binaries, published)
		}
		for _, binary := range binaries {
			resolve := func() string { return binary }
			if hasScripts {
				for _, script := range scriptNames {
					// A pre-1.0.9 render of a typographic-quote profile is
					// ours too, not a foreign hook (g072 review 4 M1).
					commands = appendWithPreTypographicQuoteForm(commands, hookInvocationCommandWith("windows", name, filepath.Join(dataDir, "hooks", script), resolve))
				}
			}
			if name == "antigravity" {
				for _, event := range antigravityLifecycleEvents {
					command := windowsNativePowerShellHookCommandForEvent(name, event, binary)
					commands = appendWithPreTypographicQuoteForm(commands, command)
					// The 1.0.x render stays DefenseClaw's own.
					if legacy, ok := legacyWindowsAwaitedHookCommand(command); ok {
						commands = appendWithPreTypographicQuoteForm(commands, legacy)
					}
				}
			}
			commands = append(commands, binary)
		}
	}
	return uniqueNonEmptyStrings(commands)
}
