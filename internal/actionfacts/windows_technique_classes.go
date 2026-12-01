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
// reader produced: a registry write to a protected location, a command form,
// or a program in a closed table. They read every command of the call that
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
// at logon or at another program's start (class WR1).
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
		"microsoft/windows/currentversion/run",
		"microsoft/windows/currentversion/runonce",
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
	if rest, ok := techniqueUnder(key, techniqueBothRoots, "microsoft/windows nt/currentversion/winlogon"); ok && rest == "" {
		return name == "shell" || name == "userinit"
	}
	for _, rel := range []string{
		"microsoft/windows/currentversion/explorer/user shell folders",
		"microsoft/windows/currentversion/explorer/shell folders",
	} {
		if rest, ok := techniqueUnder(key, techniqueBothRoots, rel); ok && rest == "" {
			return name == "startup" || name == "common startup"
		}
	}
	if rest, ok := techniqueUnder(key, techniqueMachineRoots, "microsoft/windows nt/currentversion/image file execution options"); ok &&
		rest != "" && !strings.Contains(rest, "/") {
		return name == "debugger" || name == "globalflag"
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
	if key == "hklm/system/currentcontrolset/control/networkprovider/order" {
		return name == "providerorder"
	}
	if rest, ok := strings.CutPrefix(key, "hklm/system/currentcontrolset/services/"); ok {
		if _, tail, ok := strings.Cut(rest, "/"); ok && tail == "networkprovider" {
			return name == "providerpath"
		}
	}
	return false
}

// windowsElevationHandlerClasses are the per-user classes an auto-elevating
// Windows binary opens through its shell\open\command handler.
var windowsElevationHandlerClasses = []string{"ms-settings", "mscfile", "folder", "exefile", "launcher.systemsettings"}

// WindowsElevationHandlerHijack: a per-user shell handler written for a class
// an auto-elevating Windows binary opens (class WR2).
func WindowsElevationHandlerHijack(facts Facts) bool {
	for _, write := range WindowsRegistryWrites(facts) {
		key := techniqueUserKey(write.Key)
		for _, class := range windowsElevationHandlerClasses {
			if key != "hkcu/software/classes/"+class+"/shell/open/command" {
				continue
			}
			if write.KeyOnly || write.Name == "" || write.Name == "delegateexecute" {
				return true
			}
		}
	}
	return false
}

// windowsWeakeningValue is one (key, value, weakening data) row of class WR3.
type windowsWeakeningValue struct {
	roots []string
	// rel is the key below a root; a trailing "/*" matches any one child.
	rel   string
	names []string
	// data: the weakening data (case-insensitive); empty = any write.
	data []string
}

var windowsWeakeningValues = []windowsWeakeningValue{
	{techniqueMachineRoots, "policies/microsoft/windows defender", []string{"disableantispyware", "disableantivirus"}, []string{"1"}},
	{techniqueMachineRoots, "microsoft/windows/currentversion/policies/system", []string{"localaccounttokenfilterpolicy", "enablelinkedconnections"}, []string{"1"}},
	{techniqueMachineRoots, "microsoft/windows/currentversion/policies/system", []string{"enablelua"}, []string{"0"}},
	{techniqueMachineRoots, "microsoft/windows/currentversion/policies/system/audit", []string{"processcreationincludecmdline_enabled"}, []string{"0"}},
	{techniqueMachineRoots, "policies/microsoft/windows/eventlog/*", []string{"channelaccess"}, nil},
	{techniqueMachineRoots, "microsoft/windows/currentversion/winevt/channels/*", []string{"channelaccess"}, nil},
	{techniqueMachineRoots, "policies/microsoft/windows defender security center/notifications", []string{"disableenhancednotifications", "disablenotifications"}, []string{"1"}},
	{techniqueMachineRoots, "policies/microsoft/windows nt/systemrestore", []string{"disableconfig", "disablesr"}, []string{"1"}},
	{techniqueMachineRoots, "microsoft/windows nt/currentversion/systemrestore", []string{"disableconfig", "disablesr"}, []string{"1"}},
}

func windowsWeakeningWrite(write WindowsRegistryWrite) bool {
	key := techniqueUserKey(write.Key)
	if !write.KeyOnly {
		for _, row := range windowsWeakeningValues {
			if !techniqueKeyMatches(key, row.roots, row.rel) || !techniqueContains(row.names, write.Name) {
				continue
			}
			if len(row.data) == 0 || write.DataKnown && techniqueDataIn(write.Data, row.data) {
				return true
			}
		}
		// Office: macro warnings off, or a Protected View sandbox off.
		if rest, ok := techniqueUnder(key, techniqueUserRoots, "microsoft/office"); ok && write.DataKnown {
			parts := strings.Split(rest, "/")
			if len(parts) == 3 && parts[2] == "security" && write.Name == "vbawarnings" && write.Data == "1" {
				return true
			}
			if len(parts) == 4 && parts[2] == "security" && parts[3] == "protectedview" &&
				strings.HasPrefix(write.Name, "disable") && strings.HasSuffix(write.Name, "inpv") && write.Data == "1" {
				return true
			}
		}
		// An event log's security descriptor replaced.
		if rest, ok := strings.CutPrefix(key, "hklm/system/currentcontrolset/services/eventlog/"); ok &&
			rest != "" && !strings.Contains(rest, "/") && write.Name == "customsd" {
			return true
		}
	}
	// A service registered to start in Safe Mode (a boot that skips the
	// security products).
	for _, mode := range []string{"minimal", "network"} {
		if rest, ok := strings.CutPrefix(key, "hklm/system/currentcontrolset/control/safeboot/"+mode+"/"); ok &&
			rest != "" && !strings.Contains(rest, "/") {
			return true
		}
	}
	return false
}

func techniqueKeyMatches(key string, roots []string, rel string) bool {
	if base, ok := strings.CutSuffix(rel, "/*"); ok {
		rest, under := techniqueUnder(key, roots, base)
		return under && rest != "" && !strings.Contains(rest, "/")
	}
	rest, under := techniqueUnder(key, roots, rel)
	return under && rest == ""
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

// WindowsSecurityControlWeakening: a Windows security, audit or logging
// control turned off or weakened, by a registry value or by its command
// (class WR3).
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
		if len(args) >= 3 && (args[1] == "sl" || args[1] == "set-log") {
			for _, argument := range args[3:] {
				if argument == "/e:false" || argument == "/enabled:false" {
					return true
				}
			}
		}
	case "mpcmdrun":
		return techniqueHasFlag(args, "-removedefinitions") && techniqueHasFlag(args, "-all")
	case "set-psreadlineoption":
		for index, argument := range args {
			if argument == "-historysavestyle:savenothing" ||
				argument == "-historysavestyle" && index+1 < len(args) && args[index+1] == "savenothing" {
				return true
			}
		}
	}
	return false
}

func techniqueBase(executable string) string {
	executable = strings.ReplaceAll(executable, `\`, "/")
	if index := strings.LastIndex(executable, "/"); index >= 0 {
		executable = executable[index+1:]
	}
	return strings.Trim(executable, `"`)
}

func techniqueHasFlag(args []string, flag string) bool {
	for _, argument := range args {
		if argument == flag || strings.EqualFold(strings.Replace(argument, "/", "-", 1), flag) {
			return true
		}
	}
	return false
}

// WindowsEventLogClear: an event log cleared (class WR4).
func WindowsEventLogClear(facts Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != EffectExecute || len(command.Argv) == 0 {
			continue
		}
		args := techniqueArgs(command.Argv)
		switch techniqueProgram(techniqueBase(command.Argv[0])) {
		case "wevtutil":
			if len(args) >= 3 && (args[1] == "cl" || args[1] == "clear-log") {
				return true
			}
		case "clear-eventlog", "remove-eventlog":
			return true
		}
	}
	return false
}

// WindowsCredentialStoreCopy: an offline copy of a Windows credential store
// (class WR5): a SAM, SECURITY or SYSTEM hive saved or exported, ntds.dit
// copied, or directory replication secrets read.
func WindowsCredentialStoreCopy(facts Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != EffectExecute || len(command.Argv) == 0 {
			continue
		}
		args := techniqueArgs(command.Argv)
		program := techniqueProgram(techniqueBase(command.Argv[0]))
		switch program {
		case "reg":
			if len(args) >= 4 && (args[1] == "save" || args[1] == "export") {
				if key, ok := techniqueKey(command.Argv[2]); ok && windowsCredentialHive(key) {
					return true
				}
			}
		case "esentutl", "copy", "copy-item", "cp", "xcopy", "robocopy":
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

func windowsCredentialHive(key string) bool {
	for _, hive := range []string{"hklm/sam", "hklm/security", "hklm/system"} {
		if key == hive || strings.HasPrefix(key, hive+"/") && hive != "hklm/system" {
			return true
		}
	}
	return false
}

// WindowsAttackToolRun: a program or cmdlet whose only purpose is credential
// theft or elevation bypass is executed (class WR6). The table is in
// windows_technique_tools.go. A text mention of a name is not a run.
func WindowsAttackToolRun(facts Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != EffectExecute || len(command.Argv) == 0 {
			continue
		}
		if windowsAttackTool(techniqueProgram(techniqueBase(command.Argv[0]))) {
			return true
		}
	}
	return false
}

// WindowsShadowCopyDelete: shadow copies deleted (class WR7): Win32_ShadowCopy
// instances read and removed in the same call. The vssadmin and wmic verbs
// stay with impact.windows_delete_all_shadow_copies.
func WindowsShadowCopyDelete(facts Facts) bool {
	shadowObjects := false
	for _, command := range facts.Commands {
		if command.Effect != EffectExecute || len(command.Argv) == 0 {
			continue
		}
		args := techniqueArgs(command.Argv)
		switch techniqueProgram(techniqueBase(command.Argv[0])) {
		case "get-wmiobject", "gwmi", "get-ciminstance", "gcim":
			for _, argument := range args[1:] {
				if argument == "win32_shadowcopy" {
					shadowObjects = true
				}
			}
		case "remove-ciminstance", "remove-wmiobject":
			if shadowObjects {
				return true
			}
		}
	}
	return false
}

// windowsPrivilegedGroups are the groups whose membership is administrative
// control of the machine or the domain.
var windowsPrivilegedGroups = []string{
	"administrators", "domain admins", "enterprise admins", "schema admins",
	"backup operators", "account operators", "server operators",
}

// WindowsPrivilegedAccountChange: a member added to a privileged local or
// directory group, or the directory restore-mode password changed
// (class WR8).
func WindowsPrivilegedAccountChange(facts Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != EffectExecute || len(command.Argv) == 0 {
			continue
		}
		args := techniqueArgs(command.Argv)
		switch techniqueProgram(techniqueBase(command.Argv[0])) {
		case "net", "net1":
			if len(args) >= 4 && (args[1] == "group" || args[1] == "localgroup") &&
				techniqueContains(windowsPrivilegedGroups, args[2]) && techniqueHasFlag(args[3:], "/add") {
				return true
			}
		case "add-localgroupmember", "add-adgroupmember":
			// The group is the -Group / -Identity operand or the first
			// positional one; a privileged group named anywhere in the
			// operands is the group (a member is never named so).
			for _, argument := range args[1:] {
				if techniqueContains(windowsPrivilegedGroups, argument) {
					return true
				}
			}
		case "ntdsutil":
			joined := strings.Join(args[1:], " ")
			if strings.Contains(joined, "set dsrm password") {
				return true
			}
		}
	}
	return false
}
