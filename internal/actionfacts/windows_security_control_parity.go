// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package actionfacts

const (
	windowsDefenderDefinitionToolPath = `C:\Program Files\Windows Defender\MpCmdRun.exe`
	windowsUACPolicyRegistryPath      = `HKLM/SOFTWARE/MICROSOFT/WINDOWS/CURRENTVERSION/POLICIES/SYSTEM`
)

// windowsNativeExecutableDialect reports the shells whose argv of an external
// Windows executable (mpcmdrun, dism, schtasks, sc, auditpol) is the program's
// own: cmd.exe and PowerShell. The operand grammar belongs to the program, so an
// exact proof over it must not depend on which of the two shells launched it.
func windowsNativeExecutableDialect(dialect Dialect) bool {
	return dialect == DialectCMD || dialect == DialectPowerShell
}
