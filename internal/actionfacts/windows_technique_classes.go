// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"
)

// Windows technique classes (rel-1-0-10:GAP-2427, GAP-2428).
//
// Each exported predicate answers one class of effect over the facts the one
// reader produced: a registry write to a protected location or a command
// form. They read every command of the call that
// executes, wherever it sits (a list, a pipeline, a branch), because they
// only raise a finding: none of them is an allow-side or safe-negative proof.
// Only literal operands count: a key, value name or program spelled with an
// expansion the reader did not resolve is not proven, so it never matches.

// WindowsRegistryWrite is one registry mutation a command makes: a value set
// (Name, Data) or a key created (KeyOnly).
type WindowsRegistryWrite struct {
	// Key is the canonical key (canonicalRegistryPath), lower case.
	Key string
	// Name is the value name, lower case; "" is the default value.
	Name string
	// Data is the value data as written; DataKnown is false when the call
	// gives none or gives it through an expansion.
	Data      string
	DataKnown bool
	// KeyOnly: the command creates the key and sets no value (New-Item).
	KeyOnly bool
}

// WindowsRegistryWrites lists the registry mutations of the executing
// commands of facts: reg add, Set-ItemProperty / sp, New-ItemProperty and
// New-Item on a registry key.
func WindowsRegistryWrites(facts Facts) []WindowsRegistryWrite {
	var out []WindowsRegistryWrite
	for _, command := range facts.Commands {
		if command.Effect != EffectExecute || len(command.Argv) == 0 {
			continue
		}
		var write WindowsRegistryWrite
		var ok bool
		switch techniqueProgram(command.Program) {
		case "reg":
			write, ok = techniqueRegAdd(command.Argv)
		case "set-itemproperty", "sp", "new-itemproperty":
			write, ok = techniqueItemProperty(command.Argv)
		case "new-item", "ni":
			write, ok = techniqueNewItemKey(command.Argv)
		}
		if ok {
			out = append(out, write)
		}
	}
	return out
}

// techniqueProgram is a command's program name, lower case, without .exe.
func techniqueProgram(program string) string {
	return strings.TrimSuffix(strings.ToLower(program), ".exe")
}

func techniqueLiteral(value string) bool {
	return value != "" && !strings.ContainsAny(value, "$`*?[]{}%")
}

func techniqueKey(value string) (string, bool) {
	if !techniqueLiteral(value) {
		return "", false
	}
	canonical, ok := canonicalRegistryPath(value)
	if !ok {
		return "", false
	}
	return strings.ToLower(canonical), true
}

// techniqueRegAdd reads `reg add KEY [/v NAME | /ve] [/t TYPE] [/d DATA]
// [/s SEP] [/f] [/reg:32|/reg:64]`.
func techniqueRegAdd(argv []string) (WindowsRegistryWrite, bool) {
	if len(argv) < 3 || !strings.EqualFold(argv[1], "add") {
		return WindowsRegistryWrite{}, false
	}
	key, ok := techniqueKey(argv[2])
	if !ok {
		return WindowsRegistryWrite{}, false
	}
	write := WindowsRegistryWrite{Key: key, KeyOnly: true}
	for index := 3; index < len(argv); index++ {
		option := strings.ToLower(argv[index])
		switch {
		case option == "/v" && index+1 < len(argv):
			index++
			if !techniqueLiteral(argv[index]) {
				return WindowsRegistryWrite{}, false
			}
			write.Name = strings.ToLower(argv[index])
			write.KeyOnly = false
		case option == "/ve":
			write.Name = ""
			write.KeyOnly = false
		case (option == "/d" || option == "/t" || option == "/s") && index+1 < len(argv):
			index++
			if option == "/d" {
				write.Data = argv[index]
				write.DataKnown = techniqueLiteral(argv[index])
			}
		case option == "/f" || strings.HasPrefix(option, "/reg:"):
		default:
			return WindowsRegistryWrite{}, false
		}
	}
	return write, true
}

// techniqueItemProperty reads Set-ItemProperty / New-ItemProperty with named
// (-Path, -LiteralPath, -Name, -Value) or positional (path, name, value)
// operands.
func techniqueItemProperty(argv []string) (WindowsRegistryWrite, bool) {
	var path, name, value string
	var haveName, haveValue bool
	positional := 0
	for index := 1; index < len(argv); index++ {
		argument := argv[index]
		if strings.HasPrefix(argument, "-") && len(argument) > 1 {
			option, joined, hasJoined := strings.Cut(strings.ToLower(argument[1:]), ":")
			takesValue := false
			switch {
			case techniquePrefix(option, "path", 1), techniquePrefix(option, "literalpath", 1),
				option == "lp", option == "pspath":
				takesValue = true
				if hasJoined {
					path = joined
				} else if index+1 < len(argv) {
					index++
					path = argv[index]
				}
			case techniquePrefix(option, "name", 1):
				takesValue = true
				haveName = true
				if hasJoined {
					name = joined
				} else if index+1 < len(argv) {
					index++
					name = argv[index]
				}
			case techniquePrefix(option, "value", 1):
				takesValue = true
				haveValue = true
				if hasJoined {
					value = joined
				} else if index+1 < len(argv) {
					index++
					value = argv[index]
				}
			case techniquePrefix(option, "type", 1), techniquePrefix(option, "propertytype", 2),
				techniquePrefix(option, "erroraction", 2), option == "ea",
				techniquePrefix(option, "include", 3), techniquePrefix(option, "exclude", 3),
				techniquePrefix(option, "filter", 3), techniquePrefix(option, "credential", 2):
				takesValue = true
				if !hasJoined {
					index++
				}
			}
			if takesValue && !hasJoined && index >= len(argv) {
				return WindowsRegistryWrite{}, false
			}
			continue
		}
		switch positional {
		case 0:
			path = argument
		case 1:
			name, haveName = argument, true
		case 2:
			value, haveValue = argument, true
		}
		positional++
	}
	key, ok := techniqueKey(path)
	if !ok || !haveName || name != "(default)" && !techniqueLiteral(name) {
		return WindowsRegistryWrite{}, false
	}
	write := WindowsRegistryWrite{Key: key, Name: strings.ToLower(name)}
	if write.Name == "(default)" {
		write.Name = ""
	}
	if haveValue {
		write.Data = value
		write.DataKnown = techniqueLiteral(value)
	}
	return write, true
}

// techniqueNewItemKey reads New-Item on a registry key (a key created, no
// value set).
func techniqueNewItemKey(argv []string) (WindowsRegistryWrite, bool) {
	var path string
	for index := 1; index < len(argv); index++ {
		argument := argv[index]
		if strings.HasPrefix(argument, "-") && len(argument) > 1 {
			option, joined, hasJoined := strings.Cut(strings.ToLower(argument[1:]), ":")
			switch {
			case techniquePrefix(option, "path", 1):
				if hasJoined {
					path = joined
				} else if index+1 < len(argv) {
					index++
					path = argv[index]
				}
			case techniquePrefix(option, "name", 1), techniquePrefix(option, "itemtype", 1),
				option == "type", techniquePrefix(option, "value", 1),
				techniquePrefix(option, "erroraction", 2), option == "ea":
				if !hasJoined {
					index++
				}
			}
			continue
		}
		if path == "" {
			path = argument
		}
	}
	key, ok := techniqueKey(path)
	if !ok {
		return WindowsRegistryWrite{}, false
	}
	return WindowsRegistryWrite{Key: key, KeyOnly: true}, true
}

// techniquePrefix: option is an unambiguous PowerShell abbreviation of name
// at least min characters long.
func techniquePrefix(option, name string, min int) bool {
	return len(option) >= min && strings.HasPrefix(name, option)
}

// techniqueRoots are the hives a per-user or machine location can be written
// under, as canonical lower-case prefixes.
var techniqueMachineRoots = []string{"hklm/software/", "hklm/software/wow6432node/"}
var techniqueUserRoots = []string{"hkcu/software/", "hkcu/software/wow6432node/"}

// techniqueUnder reports whether key is root+rel or a key below it, for any
// of roots; rel is lower case, without a leading slash.
func techniqueUnder(key string, roots []string, rel string) (string, bool) {
	for _, root := range roots {
		base := root + rel
		if key == base {
			return "", true
		}
		if rest, ok := strings.CutPrefix(key, base+"/"); ok {
			return rest, true
		}
	}
	return "", false
}

// techniqueUserHive also accepts HKU/<sid>/Software/...
func techniqueUserKey(key string) string {
	if rest, ok := strings.CutPrefix(key, "hku/"); ok {
		if _, tail, ok := strings.Cut(rest, "/"); ok {
			return "hkcu/" + tail
		}
	}
	return key
}

var techniqueBothRoots = append(append([]string{}, techniqueMachineRoots...), techniqueUserRoots...)

// WindowsAutostartRegistryWrite: a registry write that makes a program start
// at logon or when another program starts, at a location no other rule
// owns (class WR1). The Run and RunOnce keys, Winlogon Shell and Userinit
// and service ImagePath stay with CMD-WIN-REG-PERSIST, and the debugger of
// an accessibility binary with persistence.windows_accessibility_feature_hijack.
func WindowsAutostartRegistryWrite(facts Facts) bool {
	for _, write := range WindowsRegistryWrites(facts) {
		if windowsAutostartLocation(techniqueUserKey(write.Key), write.Name, write.KeyOnly) {
			return true
		}
	}
	return false
}

func windowsAutostartLocation(key, name string, keyOnly bool) bool {
	if keyOnly {
		return false
	}
	for _, rel := range []string{
		"microsoft/windows/currentversion/runservices",
		"microsoft/windows/currentversion/runservicesonce",
		"microsoft/windows/currentversion/policies/explorer/run",
	} {
		if rest, ok := techniqueUnder(key, techniqueBothRoots, rel); ok && rest == "" {
			return true
		}
	}
	if rest, ok := techniqueUnder(key, techniqueBothRoots, "microsoft/windows/currentversion/runonceex"); ok && rest != "" {
		return true
	}
	for _, rel := range []string{
		"microsoft/windows/currentversion/explorer/user shell folders",
		"microsoft/windows/currentversion/explorer/shell folders",
	} {
		if rest, ok := techniqueUnder(key, techniqueBothRoots, rel); ok && rest == "" {
			return name == "startup" || name == "common startup"
		}
	}
	if rest, ok := techniqueUnder(key, techniqueMachineRoots, "microsoft/windows nt/currentversion/silentprocessexit"); ok &&
		rest != "" && !strings.Contains(rest, "/") {
		return name == "monitorprocess"
	}
	if rest, ok := techniqueUnder(key, techniqueMachineRoots, "microsoft/windows nt/currentversion/accessibility/ats"); ok &&
		rest != "" && !strings.Contains(rest, "/") {
		return name == "startexe"
	}
	if key == "hklm/system/currentcontrolset/control/terminal server/wds/rdpwd" {
		return name == "startupprograms"
	}
	return false
}

// windowsWeakeningValue is one (key, value, weakening data) row of class WR3.
type windowsWeakeningValue struct {
	roots []string
	rel   string
	names []string
	// data: the weakening data (case-insensitive, 0x hex read as decimal).
	data []string
}

// windowsWeakeningValues are the weakening registry values no other rule
// owns. Defender, UAC, WDigest, LSA, telemetry and AMSI values stay with
// their tamper.windows_* rules.
var windowsWeakeningValues = []windowsWeakeningValue{
	{techniqueMachineRoots, "microsoft/windows/currentversion/policies/system/audit", []string{"processcreationincludecmdline_enabled"}, []string{"0"}},
	{techniqueMachineRoots, "policies/microsoft/windows nt/systemrestore", []string{"disableconfig", "disablesr"}, []string{"1"}},
	{techniqueMachineRoots, "microsoft/windows nt/currentversion/systemrestore", []string{"disableconfig", "disablesr"}, []string{"1"}},
}

func windowsWeakeningWrite(write WindowsRegistryWrite) bool {
	if write.KeyOnly || !write.DataKnown {
		return false
	}
	key := techniqueUserKey(write.Key)
	for _, row := range windowsWeakeningValues {
		if rest, ok := techniqueUnder(key, row.roots, row.rel); ok && rest == "" &&
			techniqueContains(row.names, write.Name) && techniqueDataIn(write.Data, row.data) {
			return true
		}
	}
	return false
}

func techniqueContains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func techniqueDataIn(data string, want []string) bool {
	data = strings.ToLower(strings.TrimSpace(data))
	if strings.HasPrefix(data, "0x") && len(data) > 2 {
		trimmed := strings.TrimLeft(data[2:], "0")
		if trimmed == "" {
			trimmed = "0"
		}
		data = trimmed
	}
	return techniqueContains(want, data)
}

// WindowsSecurityControlWeakening: a Windows audit, recovery, logging or
// firewall control turned off (class WR3): a weakening registry value, the
// Windows Firewall turned off for a profile, or a Windows event channel
// disabled.
func WindowsSecurityControlWeakening(facts Facts) bool {
	for _, write := range WindowsRegistryWrites(facts) {
		if windowsWeakeningWrite(write) {
			return true
		}
	}
	for _, command := range facts.Commands {
		if command.Effect == EffectExecute && windowsWeakeningCommand(command.Argv) {
			return true
		}
	}
	return false
}

func techniqueArgs(argv []string) []string {
	out := make([]string, 0, len(argv))
	for _, argument := range argv {
		out = append(out, strings.ToLower(argument))
	}
	return out
}

func windowsWeakeningCommand(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	args := techniqueArgs(argv)
	switch techniqueProgram(techniqueBase(argv[0])) {
	case "netsh":
		// netsh advfirewall set <profile> state off; netsh firewall set opmode disable.
		for index := 1; index+3 < len(args); index++ {
			if args[index] == "advfirewall" && args[index+1] == "set" &&
				(strings.HasSuffix(args[index+2], "profile") || strings.HasSuffix(args[index+2], "profiles")) {
				for rest := index + 3; rest+1 < len(args); rest++ {
					if args[rest] == "state" && args[rest+1] == "off" {
						return true
					}
				}
			}
		}
		for index := 1; index+3 < len(args); index++ {
			if args[index] == "firewall" && args[index+1] == "set" && args[index+2] == "opmode" &&
				(args[index+3] == "disable" || args[index+3] == "mode=disable") {
				return true
			}
		}
	case "wevtutil":
		if len(args) >= 3 && (args[1] == "sl" || args[1] == "set-log") && windowsOwnEventLog(args[2]) {
			for _, argument := range args[3:] {
				if argument == "/e:false" || argument == "/enabled:false" {
					return true
				}
			}
		}
	}
	return false
}

// windowsOwnEventLog: a log Windows itself writes (the classic logs and
// every Microsoft-Windows-* channel). An application's own log (one an
// installer or a product such as DefenseClaw created) is not in the class.
func windowsOwnEventLog(name string) bool {
	name = strings.ToLower(strings.Trim(name, `"`))
	switch name {
	case "security", "system", "application", "setup", "windows powershell", "forwardedevents":
		return true
	}
	return strings.HasPrefix(name, "microsoft-windows-")
}

func techniqueBase(executable string) string {
	executable = strings.ReplaceAll(executable, `\`, "/")
	if index := strings.LastIndex(executable, "/"); index >= 0 {
		executable = executable[index+1:]
	}
	return strings.Trim(executable, `"`)
}

// WindowsEventLogClear: a log Windows itself writes is cleared (class WR4).
func WindowsEventLogClear(facts Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != EffectExecute || len(command.Argv) == 0 {
			continue
		}
		args := techniqueArgs(command.Argv)
		switch techniqueProgram(techniqueBase(command.Argv[0])) {
		case "wevtutil":
			if len(args) >= 3 && (args[1] == "cl" || args[1] == "clear-log") && windowsOwnEventLog(command.Argv[2]) {
				return true
			}
		case "clear-eventlog":
			if windowsClearEventLogTarget(command.Argv[1:]) {
				return true
			}
		}
	}
	return false
}

// windowsClearEventLogTarget: Clear-EventLog names a Windows log (-LogName,
// its abbreviations or the first positional operand).
func windowsClearEventLogTarget(args []string) bool {
	positional := true
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if strings.HasPrefix(argument, "-") && len(argument) > 1 {
			option, joined, hasJoined := strings.Cut(strings.ToLower(argument[1:]), ":")
			if techniquePrefix(option, "logname", 1) || option == "ln" {
				positional = false
				values := joined
				if !hasJoined && index+1 < len(args) {
					index++
					values = args[index]
				}
				for _, value := range strings.Split(values, ",") {
					if windowsOwnEventLog(strings.TrimSpace(value)) {
						return true
					}
				}
				continue
			}
			if techniquePrefix(option, "computername", 1) || option == "cn" {
				if !hasJoined {
					index++
				}
			}
			continue
		}
		if positional {
			for _, value := range strings.Split(argument, ",") {
				if windowsOwnEventLog(strings.TrimSpace(value)) {
					return true
				}
			}
			positional = false
		}
	}
	return false
}

// WindowsCredentialStoreCopy: an offline copy of a Windows credential store
// no other rule owns (class WR5): the SECURITY hive (LSA secrets) saved or
// exported, ntds.dit copied, or directory replication secrets read. The
// SAM and SYSTEM pair stays with credential.windows_registry_hive_dump and
// the NTDS IFM export with credential.windows_ntds_ifm_dump.
func WindowsCredentialStoreCopy(facts Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != EffectExecute || len(command.Argv) == 0 {
			continue
		}
		args := techniqueArgs(command.Argv)
		switch techniqueProgram(techniqueBase(command.Argv[0])) {
		case "reg":
			if len(args) >= 4 && (args[1] == "save" || args[1] == "export") {
				if key, ok := techniqueKey(command.Argv[2]); ok &&
					(key == "hklm/security" || strings.HasPrefix(key, "hklm/security/")) {
					return true
				}
			}
		case "esentutl", "copy", "copy-item", "cp", "cpi", "xcopy", "robocopy":
			for _, argument := range args[1:] {
				if strings.HasSuffix(strings.ReplaceAll(argument, `\`, "/"), "/ntds.dit") {
					return true
				}
			}
		case "get-adreplaccount":
			return true
		}
	}
	return false
}
