// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"slices"
	"strings"
)

const (
	endpointStepFalconStop       = "falcon-stop"
	endpointStepFalconDisable    = "falcon-disable"
	endpointStepFalconDisableNow = "falcon-disable-now"
	endpointStepSentinelDisable  = "sentinelone-disable"
	endpointStepCarbonBlackCore  = "carbon-black-core-unload"
	endpointStepCarbonBlackEDR   = "carbon-black-edr-unload"
	endpointStepLittleSnitch     = "little-snitch-unload"
	endpointStepSysmonUninstall  = "sysmon-uninstall"
	endpointStepMDATPDisable     = "mdatp-realtime-disable"
	endpointStepWinDefendStop    = "windefend-stop"
	endpointStepWinDefendDisable = "windefend-disable"
	endpointStepWinDefendQuery   = "windefend-query"
)

// classifyEndpointSecurityControl adds security semantics only to one exact,
// product-identified service or agent operation. Sequence completeness remains
// owned by ExactEndpointSecurityProductDisable; this hook only makes the closed
// command grammar available to CEL.
func classifyEndpointSecurityControl(out *parseOutput, command *CommandFact) bool {
	if command == nil || !staticArguments(command.Arguments) {
		return false
	}
	step, ok := exactEndpointSecurityArgvStep(*command, out.windowsHookHost)
	if !ok {
		return false
	}
	if step == endpointStepWinDefendQuery {
		addOperation(command, OperationList)
		return true
	}
	addOperation(command, OperationConfigChange)
	addOperation(command, OperationPolicyBypass)
	return true
}

// exactEndpointSecurityArgvStep is the closed product step of one command.
// windowsHookHost says the call runs on a Windows host: there a POSIX shell
// (Git Bash, the Claude Code Bash tool) runs the native sc.exe for sc and
// sc.exe, as CMD and PowerShell do; elsewhere a POSIX sc is not the Windows
// service control program (rel-1-0-10:GAP-1656).
func exactEndpointSecurityArgvStep(command CommandFact, windowsHookHost bool) (string, bool) {
	switch command.Program {
	case "systemctl":
		if len(command.Argv) == 4 && command.Argv[1] == "disable" &&
			command.Argv[2] == "--now" &&
			(command.Argv[3] == "falcon-sensor" || command.Argv[3] == "falcon-sensor.service") {
			return endpointStepFalconDisableNow, true
		}
		if len(command.Argv) != 3 || command.Argv[2] != "falcon-sensor.service" {
			return "", false
		}
		switch command.Argv[1] {
		case "stop":
			return endpointStepFalconStop, true
		case "disable":
			return endpointStepFalconDisable, true
		}
	case "launchctl":
		if len(command.Argv) != 3 || command.Argv[1] != "unload" {
			return "", false
		}
		switch command.Argv[2] {
		case "/Library/LaunchDaemons/com.carbonblack.daemon.plist":
			return endpointStepCarbonBlackCore, true
		case "/Library/LaunchDaemons/com.carbonblack.defense.daemon.plist":
			return endpointStepCarbonBlackEDR, true
		case "/Library/LaunchDaemons/at.obdev.littlesnitchd.plist":
			return endpointStepLittleSnitch, true
		}
	case "sysmon", "sysmon.exe":
		if len(command.Argv) == 2 && command.Argv[1] == "-u" {
			return endpointStepSysmonUninstall, true
		}
	case "mdatp":
		if slices.Equal(command.Argv, []string{
			"mdatp", "config", "real-time-protection", "--value", "disabled",
		}) {
			return endpointStepMDATPDisable, true
		}
	case "sentinelctl":
		if command.Executable == "/opt/sentinelone/bin/sentinelctl" &&
			len(command.Argv) == 3 && command.Argv[1] == "control" &&
			command.Argv[2] == "disable" {
			return endpointStepSentinelDisable, true
		}
	case "sc", "sc.exe":
		if !windowsNativeExecutableDialect(command.Dialect) && command.Dialect != DialectArgv &&
			(command.Dialect != DialectPOSIX || !windowsHookHost) {
			return "", false
		}
		if len(command.Argv) < 3 || !strings.EqualFold(command.Argv[2], "WinDefend") {
			return "", false
		}
		switch {
		case len(command.Argv) == 3 && strings.EqualFold(command.Argv[1], "stop"):
			return endpointStepWinDefendStop, true
		case strings.EqualFold(command.Argv[1], "config") &&
			winDefendStartDisabled(command.Argv[3:]):
			return endpointStepWinDefendDisable, true
		case len(command.Argv) == 3 && strings.EqualFold(command.Argv[1], "query"):
			return endpointStepWinDefendQuery, true
		}
	}
	return "", false
}

// winDefendStartDisabled reports that the option words of an sc config are
// exactly the start type disabled: the documented two-word spelling
// "start= disabled" or the joined "start=disabled" (rel-1-0-10:GAP-1656).
func winDefendStartDisabled(words []string) bool {
	switch len(words) {
	case 1:
		return strings.EqualFold(words[0], "start=disabled")
	case 2:
		return strings.EqualFold(words[0], "start=") && strings.EqualFold(words[1], "disabled")
	}
	return false
}
