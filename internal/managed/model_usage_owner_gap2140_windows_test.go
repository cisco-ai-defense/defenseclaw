//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package managed

import (
	"fmt"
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
// gateway, either by its own SID or through a group every service account
// belongs to. The service SID does not exist on a test computer, so the
// access list is read entry by entry instead of through an access check.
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
		granted, passedDown, problem := gap2140GatewayAccess(t, sd, gateway, c.need)
		if problem != "" {
			t.Fatalf("%s %s (%s)", c.path, problem, sd.String())
		}
		if granted&c.need != c.need {
			t.Fatalf("the gateway service account has 0x%x on %s, want 0x%x (%s)", uint32(granted), c.path, uint32(c.need), sd.String())
		}
		if c.inherit && !passedDown {
			t.Fatalf("%s does not pass the gateway's rights to the journal files it creates (%s)", c.path, sd.String())
		}
	}
}

// gap2140GatewayAccess reads sd's access list entry by entry: the rights it
// grants the gateway service account on the object itself, whether it passes
// them down to new files, and the first problem: an entry that denies the
// gateway (its own SID, or one of need's rights through a group every
// service account's token holds), or one that lets another account change
// the object.
func gap2140GatewayAccess(t *testing.T, sd *windows.SECURITY_DESCRIPTOR, gateway *windows.SID, need windows.ACCESS_MASK) (granted windows.ACCESS_MASK, passedDown bool, problem string) {
	t.Helper()
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("no access list: %v", err)
	}
	allServices, err := windows.StringToSid("S-1-5-80-0") // NT SERVICE\ALL SERVICES
	if err != nil {
		t.Fatal(err)
	}
	gatewayGroup := func(sid *windows.SID) bool {
		for _, group := range []windows.WELL_KNOWN_SID_TYPE{windows.WinWorldSid, windows.WinLocalSid, windows.WinAuthenticatedUserSid,
			windows.WinBuiltinUsersSid, windows.WinServiceSid, windows.WinThisOrganizationSid} {
			if sid.IsWellKnown(group) {
				return true
			}
		}
		return sid.Equals(allServices)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		switch {
		case ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE && sid.Equals(gateway):
			return granted, passedDown, "denies the gateway service account"
		case ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE && gatewayGroup(sid) && ace.Mask&need != 0:
			return granted, passedDown, fmt.Sprintf("denies %s, a group the gateway service account belongs to, 0x%x", sid, uint32(ace.Mask&need))
		case ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE:
		case sid.Equals(gateway):
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 {
				granted |= ace.Mask
			}
			passedDown = passedDown || ace.Header.AceFlags&windows.OBJECT_INHERIT_ACE != 0
		case !sid.IsWellKnown(windows.WinLocalSystemSid) && !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) &&
			ace.Mask&(windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA|windows.DELETE|windows.WRITE_DAC|windows.WRITE_OWNER) != 0:
			return granted, passedDown, fmt.Sprintf("lets %s change it", sid)
		}
	}
	return granted, passedDown, ""
}

// The reader above refuses a deny on a group the gateway service account
// belongs to, not only one on its own SID: a deny on Users or Everyone takes
// the database away from the gateway as surely.
func TestGAP2140GatewayAccessRefusesAGroupDeny(t *testing.T) {
	gateway, err := windowsVirtualServiceSID(createCanonicalTestAccount)
	if err != nil {
		t.Fatalf("gateway service SID: %v", err)
	}
	const need = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.DELETE
	allow := "(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1301bf;;;" + gateway.String() + ")"
	for _, c := range []struct {
		name, sddl string
		refused    bool
	}{
		{"canonical", "O:BAD:P" + allow, false},
		{"deny on the gateway", "O:BAD:P(D;;WD;;;" + gateway.String() + ")" + allow, true},
		{"write deny on Users", "O:BAD:P(D;;0x116;;;BU)" + allow, true},
		{"deny on Everyone", "O:BAD:P(D;;FR;;;WD)" + allow, true},
		{"deny on all services", "O:BAD:P(D;;SD;;;S-1-5-80-0)" + allow, true},
		{"deny of a right it does not need", "O:BAD:P(D;;WO;;;BU)" + allow, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(c.sddl)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, problem := gap2140GatewayAccess(t, sd, gateway, need); (problem != "") != c.refused {
				t.Fatalf("problem %q, want refused %v", problem, c.refused)
			}
		})
	}
}
