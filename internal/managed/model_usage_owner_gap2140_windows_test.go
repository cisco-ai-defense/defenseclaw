//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package managed

import (
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/winauthz"
	"golang.org/x/sys/windows"
)

// rel-1-0-10 GAP-2140: on 1.0.11 and later the model_usage folder and its
// database are owned by Administrators (the service SID owned them on
// 1.0.10). The owner changed, the rights did not: the canonical runtime
// descriptor still lets the gateway service account read and write the
// database and create and delete the SQLite journal files beside it, and
// gives no other account any right to change them.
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
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path string
		need windows.ACCESS_MASK
		what string
	}{
		{db, winauthz.FileGenericRead | windows.FILE_GENERIC_WRITE, "read and write the database"},
		{db, windows.DELETE, "replace the database"},
		{dir, fileAddFile | fileListDirectory | fileDeleteChild, "create and delete the journal files"},
	} {
		sd, err := windows.GetNamedSecurityInfo(c.path, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		owner, _, err := sd.Owner()
		if err != nil || owner == nil || !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			t.Fatalf("%s is owned by %v (%v), want Administrators", c.path, owner, err)
		}
		granted, err := winauthz.Check(sd, gateway, c.need)
		if err != nil || !granted {
			t.Fatalf("the gateway service account cannot %s (%s): granted=%v err=%v", c.what, sd.String(), granted, err)
		}
		if changed, err := winauthz.Check(sd, users, windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA|windows.DELETE); err != nil || changed {
			t.Fatalf("BUILTIN\\Users may change %s: %v %v", c.path, changed, err)
		}
	}
}

// The folder rights a SQLite database needs beside it (the file rights of the
// same bits under their folder names).
const (
	fileListDirectory = windows.FILE_READ_DATA
	fileAddFile       = windows.FILE_WRITE_DATA
	fileDeleteChild   = 0x40
)
