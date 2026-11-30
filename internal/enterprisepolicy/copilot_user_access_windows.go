//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"unsafe"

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
// reported and not rewritten (no rewrite loop). An access list that cannot
// be read is no drift here: the content read reports it.
// userFileDenyApplies reports a deny entry that can take read away from the
// account the file belongs to: its owner (the guardian writes the file as
// the user), or a group every account is in. A deny for another account
// (icacls /deny Guests:(OI)(R) on the folder) leaves the account's read
// alone: it is no drift, so it cannot fail the account's row or Setup.
// Tests replace it.
var userFileDenyApplies = func(owner, sid *windows.SID) bool {
	if owner != nil && sid.Equals(owner) {
		return true
	}
	for _, group := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinWorldSid, windows.WinAuthenticatedUserSid, windows.WinBuiltinUsersSid, windows.WinInteractiveSid,
	} {
		if sid.IsWellKnown(group) {
			return true
		}
	}
	return false
}

func userFileAccessDrift(path string) (drift, rewriteHeals bool) {
	// READ_CONTROL, without following a link. Verify reads as SYSTEM; the
	// account a deny-read names cannot open the file at all (CreateFile
	// also asks for SYNCHRONIZE, which icacls (R) denies).
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, false
	}
	handle, err := windows.CreateFile(name, windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return false, false
	}
	defer windows.CloseHandle(handle)
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, false
	}
	control, _, err := sd.Control()
	if err != nil {
		return false, false
	}
	owner, _, _ := sd.Owner()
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
			case windows.ACCESS_DENIED_ACE_TYPE, accessDeniedCallbackACEType:
				if !userFileDenyApplies(owner, (*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
					continue
				}
			case 0x6, 0xC: // denied object, denied callback object: the SID is at another offset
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
