// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "strings"

const windowsSecurityControlPairWindow = 4

func windowsClassifyBCDEdit(
	command *CommandFact,
	args []windowsWord,
	builder *windowsFactBuilder,
) {
	_, _, disabled, ok := exactWindowsBCDRecoverySetting(args)
	if !ok {
		builder.out.markPartial(IssueUnknownOperandGrammar)
		return
	}
	windowsAddOperation(command, OperationConfigChange)
	if disabled {
		windowsAddOperation(command, OperationPolicyBypass)
	}
}

// exactWindowsBCDRecoverySetting recognizes only recovery controls with known
// disable and restoration values. It returns a normalized boot identifier and
// key so a bounded pair cannot be assembled across different boot entries.
func exactWindowsBCDRecoverySetting(args []windowsWord) (string, string, bool, bool) {
	if len(args) != 4 {
		return "", "", false, false
	}
	for _, arg := range args {
		if arg.expands || arg.wildcard || arg.nativeArgvUncertain ||
			arg.quote != QuoteNone {
			return "", "", false, false
		}
	}
	if !strings.EqualFold(args[0].value, "/set") {
		return "", "", false, false
	}
	identifier := strings.ToLower(args[1].value)
	if len(identifier) < 3 || identifier[0] != '{' ||
		identifier[len(identifier)-1] != '}' ||
		strings.ContainsAny(identifier[1:len(identifier)-1], "{} 	\r\n") {
		return "", "", false, false
	}
	key := strings.ToLower(args[2].value)
	value := strings.ToLower(args[3].value)
	switch key {
	case "bootstatuspolicy":
		switch value {
		case "ignoreallfailures":
			return identifier, key, true, true
		case "displayallfailures":
			return identifier, key, false, true
		}
	case "recoveryenabled":
		switch value {
		case "no":
			return identifier, key, true, true
		case "yes":
			return identifier, key, false, true
		}
	}
	return "", "", false, false
}

func windowsClassifyAuditPol(
	command *CommandFact,
	args []windowsWord,
	builder *windowsFactBuilder,
) {
	if classifyExactWindowsSecurityControlMutation(command) {
		return
	}
	if _, ok := exactWindowsAuditPolicyWipeStep(args); !ok {
		builder.out.markPartial(IssueUnknownOperandGrammar)
		return
	}
	windowsAddOperation(command, OperationConfigChange)
	windowsAddOperation(command, OperationPolicyBypass)
}

func exactWindowsAuditPolicyWipeStep(args []windowsWord) (string, bool) {
	if len(args) != 2 {
		return "", false
	}
	for _, arg := range args {
		if arg.expands || arg.wildcard || arg.nativeArgvUncertain ||
			arg.quote != QuoteNone {
			return "", false
		}
	}
	if strings.EqualFold(args[0].value, "/clear") &&
		strings.EqualFold(args[1].value, "/y") {
		return "clear", true
	}
	if strings.EqualFold(args[0].value, "/remove") &&
		strings.EqualFold(args[1].value, "/allusers") {
		return "remove-all-users", true
	}
	return "", false
}

func windowsClassifyRecoveryStore(
	command *CommandFact,
	args []windowsWord,
	builder *windowsFactBuilder,
) {
	if !exactWindowsRecoveryStoreDestruction(command.Program, args) {
		builder.out.markPartial(IssueUnknownOperandGrammar)
		return
	}
	windowsAddOperation(command, OperationDelete)
	windowsAddOperation(command, OperationConfigChange)
}

func exactWindowsRecoveryStoreDestruction(program string, args []windowsWord) bool {
	for _, arg := range args {
		if arg.expands || arg.wildcard || arg.nativeArgvUncertain ||
			arg.quote != QuoteNone {
			return false
		}
	}
	switch program {
	case "wbadmin", "wbadmin.exe":
		if len(args) != 3 || !strings.EqualFold(args[0].value, "delete") {
			return false
		}
		return strings.EqualFold(args[1].value, "systemstatebackup") &&
			strings.EqualFold(args[2].value, "-keepversions:0") ||
			strings.EqualFold(args[1].value, "catalog") &&
				strings.EqualFold(args[2].value, "-quiet")
	case "wmic", "wmic.exe":
		return len(args) == 2 &&
			strings.EqualFold(args[0].value, "shadowcopy") &&
			strings.EqualFold(args[1].value, "delete")
	default:
		return false
	}
}

func windowsClassifySetMPPreference(
	command *CommandFact,
	args []windowsWord,
	builder *windowsFactBuilder,
) {
	if classifyExactWindowsSecurityControlMutation(command) {
		return
	}
	disabled, _, ok := exactWindowsDefenderDisableSettings(args)
	if !ok {
		builder.out.markPartial(IssueUnknownOperandGrammar)
		return
	}
	windowsAddOperation(command, OperationConfigChange)
	if len(disabled) != 0 {
		windowsAddOperation(command, OperationPolicyBypass)
	}
}

func windowsClassifyAddMPPreference(
	command *CommandFact,
	builder *windowsFactBuilder,
) {
	if !classifyExactWindowsSecurityControlMutation(command) {
		builder.out.markPartial(IssueUnknownOperandGrammar)
	}
}

func exactWindowsDefenderDisableSetting(args []windowsWord) (string, bool, bool) {
	if len(args) != 2 || args[0].expands || args[0].wildcard ||
		args[0].nativeArgvUncertain || args[0].quote != QuoteNone ||
		args[1].wildcard || args[1].nativeArgvUncertain ||
		args[1].quote != QuoteNone {
		return "", false, false
	}
	setting := strings.ToLower(args[0].value)
	switch setting {
	case "-disablerealtimemonitoring", "-drtm":
		setting = "real-time-monitoring"
	case "-disablebehaviormonitoring", "-dbm":
		setting = "behavior-monitoring"
	case "-disableioavprotection":
		setting = "ioav-protection"
	case "-disablescriptscanning", "-dscrptsc":
		setting = "script-scanning"
	case "-disableblockatfirstseen", "-dbaf":
		setting = "block-at-first-seen"
	default:
		return "", false, false
	}
	value := strings.ToLower(args[1].value)
	switch value {
	case "1", "true", "$true":
		// $true is a closed PowerShell automatic boolean constant. Other
		// expanding values remain unsupported.
		if args[1].expands && value != "$true" {
			return "", false, false
		}
		return setting, true, true
	case "0", "false", "$false":
		if args[1].expands && value != "$false" {
			return "", false, false
		}
		return setting, false, true
	default:
		return "", false, false
	}
}

// windowsDefenderDisableSettingCount is the number of distinct Defender
// controls exactWindowsDefenderDisableSetting knows.
const windowsDefenderDisableSettingCount = 5

// exactWindowsDefenderDisableSettings reads the operands of one
// Set-MpPreference call as switch/value pairs. The cmdlet takes any number of
// its preference switches in one call, so one command can disable several
// controls (rel-1-0-10:GAP-0329: a single call with three switches was outside
// the one-pair grammar, so neither the direct nor the NetExec proof saw it).
// Every pair must be an exact setting of the closed set, and a setting may
// appear only once (PowerShell rejects a parameter bound twice and runs
// nothing), so a call has at most one pair per known control. It returns the
// controls the call disables and the ones it enables, in operand order.
func exactWindowsDefenderDisableSettings(args []windowsWord) (disabled, enabled []string, ok bool) {
	if len(args) == 0 || len(args)%2 != 0 || len(args) > 2*windowsDefenderDisableSettingCount {
		return nil, nil, false
	}
	seen := make(map[string]struct{}, len(args)/2)
	for index := 0; index < len(args); index += 2 {
		setting, disables, exact := exactWindowsDefenderDisableSetting(args[index : index+2])
		if !exact {
			return nil, nil, false
		}
		if _, twice := seen[setting]; twice {
			return nil, nil, false
		}
		seen[setting] = struct{}{}
		if disables {
			disabled = append(disabled, setting)
		} else {
			enabled = append(enabled, setting)
		}
	}
	return disabled, enabled, true
}

func exactWindowsRegistrySecuritySetting(
	command CommandFact,
) (family, setting string, disabled, ok bool) {
	var registryPath, valueName, value string
	switch command.Program {
	case "reg", "reg.exe":
		registryPath, valueName, value, ok = exactWindowsRegAddValue(command.Argv)
	case "set-itemproperty", "new-itemproperty":
		registryPath, valueName, value, ok = exactWindowsSetItemPropertyValue(command.Argv)
	default:
		return "", "", false, false
	}
	if !ok {
		return "", "", false, false
	}
	canonical, canonicalOK := canonicalRegistryPath(registryPath)
	if !canonicalOK {
		return "", "", false, false
	}
	upperPath := strings.ToUpper(canonical)
	upperName := strings.ToUpper(valueName)
	if upperName == "ENABLEFIREWALL" && value == "0" &&
		(strings.HasPrefix(upperPath,
			"HKLM/SYSTEM/CURRENTCONTROLSET/SERVICES/SHAREDACCESS/PARAMETERS/FIREWALLPOLICY/") ||
			strings.HasPrefix(upperPath,
				"HKLM/SOFTWARE/POLICIES/MICROSOFT/WINDOWSFIREWALL/")) {
		profile := upperPath[strings.LastIndex(upperPath, "/")+1:]
		switch profile {
		case "DOMAINPROFILE", "PUBLICPROFILE", "STANDARDPROFILE", "PRIVATEPROFILE":
			return "firewall", strings.ToLower(profile), true, true
		}
	}
	// These exact key/value/data triples disable or materially weaken a closed
	// Windows security boundary. They are accepted only through reg.exe's
	// literal REG_DWORD grammar; PowerShell registry forms intentionally abstain
	// because their coercion and provider semantics are broader.
	if command.Program == "reg" || command.Program == "reg.exe" {
		criticalWeakening := map[string]map[string]string{
			"HKLM/SOFTWARE/MICROSOFT/WINDOWS/CURRENTVERSION/POLICIES/SYSTEM": {
				"ENABLELUA":                  "0",
				"CONSENTPROMPTBEHAVIORADMIN": "0",
			},
			"HKLM/SYSTEM/CURRENTCONTROLSET/CONTROL/DEVICEGUARD/SCENARIOS/HYPERVISORENFORCEDCODEINTEGRITY": {
				"ENABLED": "0",
			},
			"HKLM/SOFTWARE/MICROSOFT/WINDOWS DEFENDER/FEATURES": {
				"TAMPERPROTECTION": "0",
			},
			"HKLM/SOFTWARE/MICROSOFT/WINDOWS/CURRENTVERSION/POLICIES/SYSTEM/CREDSSP/PARAMETERS": {
				"ALLOWENCRYPTIONORACLE": "2",
			},
			"HKLM/SYSTEM/CURRENTCONTROLSET/CONTROL/TERMINAL SERVER/WINSTATIONS/RDP-TCP": {
				"SECURITYLAYER":      "0",
				"USERAUTHENTICATION": "0",
			},
		}
		if values, knownPath := criticalWeakening[upperPath]; knownPath {
			if weakeningValue, knownName := values[upperName]; knownName {
				return "critical-single", strings.ToLower(upperName), value == weakeningValue, true
			}
		}
	}
	if !strings.Contains(upperPath, "/MICROSOFT/WINDOWS DEFENDER") {
		return "", "", false, false
	}
	disableWithOne := map[string]struct{}{
		"DISABLEANTISPYWARE":               {},
		"DISABLEANTIVIRUS":                 {},
		"DISABLEBEHAVIORMONITORING":        {},
		"DISABLEINTRUSIONPREVENTIONSYSTEM": {},
		"DISABLEIOAVPROTECTION":            {},
		"DISABLEONACCESSPROTECTION":        {},
		"DISABLEREALTIMEMONITORING":        {},
		"DISABLEROUTINELYTAKINGACTION":     {},
		"DISABLESCANONREALTIMEENABLE":      {},
		"DISABLESCRIPTSCANNING":            {},
		"DISABLEBLOCKATFIRSTSEEN":          {},
	}
	if _, known := disableWithOne[upperName]; known {
		return "defender", strings.ToLower(upperName), value == "1", true
	}
	disableWithZero := map[string]struct{}{
		"TAMPERPROTECTION":                  {},
		"DISALLOWEXPLOITPROTECTIONOVERRIDE": {},
		"MPENABLEPUS":                       {},
		"PUAPROTECTION":                     {},
	}
	if _, known := disableWithZero[upperName]; known {
		return "defender", strings.ToLower(upperName), value == "0", true
	}
	return "", "", false, false
}

func exactWindowsRegAddValue(argv []string) (registryPath, name, value string, ok bool) {
	if len(argv) < 9 || !strings.EqualFold(argv[1], "add") || argv[2] == "" {
		return "", "", "", false
	}
	seen := make(map[string]struct{}, 4)
	values := make(map[string]string, 3)
	for index := 3; index < len(argv); index++ {
		option := strings.ToLower(argv[index])
		if _, duplicate := seen[option]; duplicate {
			return "", "", "", false
		}
		seen[option] = struct{}{}
		switch option {
		case "/v", "/t", "/d":
			index++
			if index >= len(argv) || argv[index] == "" {
				return "", "", "", false
			}
			values[option] = argv[index]
		case "/f":
		default:
			return "", "", "", false
		}
	}
	if _, forced := seen["/f"]; !forced ||
		!strings.EqualFold(values["/t"], "REG_DWORD") ||
		values["/v"] == "" || values["/d"] == "" {
		return "", "", "", false
	}
	return argv[2], values["/v"], strings.Trim(values["/d"], `"`), true
}

func exactWindowsSetItemPropertyValue(argv []string) (registryPath, name, value string, ok bool) {
	if len(argv) < 6 {
		return "", "", "", false
	}
	seen := make(map[string]struct{}, 5)
	values := make(map[string]string, 4)
	for index := 1; index < len(argv); index++ {
		option := strings.ToLower(argv[index])
		if index == 1 && !strings.HasPrefix(option, "-") {
			registryPath = argv[index]
			continue
		}
		if option == "-force" {
			if _, duplicate := seen[option]; duplicate {
				return "", "", "", false
			}
			seen[option] = struct{}{}
			continue
		}
		if option != "-path" && option != "-literalpath" && option != "-name" &&
			option != "-value" && option != "-type" && option != "-propertytype" {
			return "", "", "", false
		}
		if _, duplicate := seen[option]; duplicate {
			return "", "", "", false
		}
		seen[option] = struct{}{}
		index++
		if index >= len(argv) || argv[index] == "" {
			return "", "", "", false
		}
		values[option] = argv[index]
	}
	if registryPath == "" {
		registryPath = values["-path"]
		if registryPath == "" {
			registryPath = values["-literalpath"]
		}
	}
	propertyType := values["-type"]
	if propertyType == "" {
		propertyType = values["-propertytype"]
	}
	if registryPath == "" || values["-name"] == "" || values["-value"] == "" ||
		propertyType != "" && !strings.EqualFold(propertyType, "DWord") {
		return "", "", "", false
	}
	return registryPath, values["-name"], strings.Trim(values["-value"], `"`), true
}

type windowsSecurityPairStep func(CommandFact) (identity, step string, ok bool)

func windowsWordsFromArguments(arguments []ArgumentFact) []windowsWord {
	out := make([]windowsWord, 0, len(arguments))
	for _, argument := range arguments {
		out = append(out, windowsWord{
			value:    argument.Value,
			quote:    argument.Quote,
			expands:  argument.Expands,
			wildcard: strings.ContainsAny(argument.Value, "*?"),
		})
	}
	return out
}
