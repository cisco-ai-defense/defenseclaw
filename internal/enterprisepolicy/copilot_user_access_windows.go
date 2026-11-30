//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"golang.org/x/sys/windows"
)

// userFileReadRights are the access bits whose denial takes reading a file
// away: read data, and the generic read and all rights that include it.
const userFileReadRights = 0x1 | windows.GENERIC_READ | windows.GENERIC_ALL // FILE_READ_DATA, GENERIC_READ, GENERIC_ALL

// userFileAccessDrift reports a DefenseClaw file in a user's home (the
// Copilot Local hook file and plugin) whose access list was changed so an
// account may not read it: a deny entry that takes read away, or
// inheritance turned off. The Copilot harness reads the file as the user: a
// standard user's icacls /deny read left the hook unread while the
// guardian, reading as SYSTEM, saw current content and status said it was
// in place (rel-1-0-10 GAP-2391).
//
// rewriteHeals reports that writing the file again removes the drift: the
// guardian writes these files with only the entries the folder passes down,
// so an explicit entry or turned-off inheritance goes with the rewrite. A
// deny the folder passes down comes back on the new file, so that drift is
// reported and not rewritten (no rewrite loop). A file whose access list
// cannot be read is no drift here: the content read reports it.
func userFileAccessDrift(path string) (drift, rewriteHeals bool) {
	file, err := openGuardFile(path)
	if err != nil {
		return false, false
	}
	defer file.Close()
	sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, false
	}
	control, _, err := sd.Control()
	if err != nil {
		return false, false
	}
	explicit := control&windows.SE_DACL_PROTECTED != 0
	inherited := false
	if dacl, _, err := sd.DACL(); err == nil && dacl != nil {
		for i := uint16(0); i < dacl.AceCount; i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, uint32(i), &ace); err != nil || ace == nil {
				continue
			}
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Mask&userFileReadRights == 0 {
				continue
			}
			switch ace.Header.AceType {
			case windows.ACCESS_DENIED_ACE_TYPE, 0x6, accessDeniedCallbackACEType, 0xC: // denied, denied object, denied callback (object)
			default:
				continue
			}
			if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
				inherited = true
			} else {
				explicit = true
			}
		}
	}
	return explicit || inherited, explicit
}
