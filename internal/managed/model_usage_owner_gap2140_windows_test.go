//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package managed

import (
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// rel-1-0-10 GAP-2140: on 1.0.11 and later the model_usage folder and its
// database are owned by Administrators (the service SID owned them on
// 1.0.10). The owner changed, the rights did not: the canonical runtime
// descriptor still grants the gateway service account read, write and
// delete on the database, and on the folder the rights to list, create and
// remove the SQLite journal files, passed down to the files it creates; no
// other account is granted a right to change them, and no entry denies the
// gateway. The service SID does not exist on a test computer, so the access
// list is read entry by entry instead of through an access check.
func TestGAP2140AdministratorsOwnedModelUsageStaysGatewayWritable(t *testing.T) {
	opts := CanonicalOptions{GatewayServiceAccount: createCanonicalTestAccount, Quiet: true}
	gateway, err := windowsVirtualServiceSID(createCanonicalTestAccount)
	if err != nil {
		t.Fatalf("gateway service SID: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "model_usage")
	if !requireCanonicalCreation(t, dir, CreateCanonicalDirectory(dir, ObjectRuntimeDirectory, opts)) {
		return
	}
	db := filepath.Join(dir, "model_usage.db")
	if !requireCanonicalCreation(t, db, CreateCanonicalFile(db, ObjectRuntimeFile, opts)) {
		return
	}
	const fileRights = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.DELETE
	// FILE_LIST_DIRECTORY, FILE_ADD_FILE and FILE_ADD_SUBDIRECTORY are the
	// read, write and append data bits on a folder.
	const folderRights = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.SYNCHRONIZE
	for _, c := range []struct {
		path    string
		need    windows.ACCESS_MASK
		inherit bool
	}{
		{db, fileRights, false},
		{dir, folderRights | fileRights, true},
	} {
		sd, err := windows.GetNamedSecurityInfo(c.path, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		owner, _, err := sd.Owner()
		if err != nil || owner == nil || !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			t.Fatalf("%s is owned by %v (%v), want Administrators", c.path, owner, err)
		}
		dacl, _, err := sd.DACL()
		if err != nil || dacl == nil {
			t.Fatalf("%s has no access list: %v", c.path, err)
		}
		var granted windows.ACCESS_MASK
		passedDown := false
		for i := uint32(0); i < uint32(dacl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
				t.Fatalf("%s entry %d: %v", c.path, i, err)
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			switch {
			case ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE && sid.Equals(gateway):
				t.Fatalf("%s denies the gateway service account (%s)", c.path, sd.String())
			case ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE:
			case sid.Equals(gateway):
				if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 {
					granted |= ace.Mask
				}
				passedDown = passedDown || ace.Header.AceFlags&windows.OBJECT_INHERIT_ACE != 0
			case !sid.IsWellKnown(windows.WinLocalSystemSid) && !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) &&
				ace.Mask&(windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA|windows.DELETE|windows.WRITE_DAC|windows.WRITE_OWNER) != 0:
				t.Fatalf("%s lets %s change it (%s)", c.path, sid, sd.String())
			}
		}
		if granted&c.need != c.need {
			t.Fatalf("the gateway service account has 0x%x on %s, want 0x%x (%s)", uint32(granted), c.path, uint32(c.need), sd.String())
		}
		if c.inherit && !passedDown {
			t.Fatalf("%s does not pass the gateway's rights to the journal files it creates (%s)", c.path, sd.String())
		}
	}
}
