// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package winauthz

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

func currentUserSID(t *testing.T) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid, err := user.User.Sid.Copy()
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

func descriptor(t *testing.T, sddl string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("parse %q: %v", sddl, err)
	}
	return sd
}

// TestGAP2436CheckReadsPartialDeniesAndMissingGrants pins what a hand match
// of deny entries missed: a deny of only FILE_READ_EA or SYNCHRONIZE takes a
// FILE_GENERIC_READ open away, and an access list with no entry for the
// account (inheritance removed, SYSTEM only) gives no read at all. An extra
// allow, a deny for another account and a deny of the write-data rights keep
// the read; a deny of FILE_GENERIC_WRITE does not (it holds SYNCHRONIZE).
func TestGAP2436CheckReadsPartialDeniesAndMissingGrants(t *testing.T) {
	user := currentUserSID(t).String()
	owner := "O:" + user + "G:" + user
	cases := []struct {
		name string
		dacl string
		want bool
	}{
		{"read allowed", "D:(A;;FR;;;" + user + ")(A;;FA;;;SY)", true},
		{"extra allow for another account", "D:(A;;FR;;;" + user + ")(A;;FR;;;BG)(A;;FA;;;SY)", true},
		{"deny for another account", "D:(D;;FR;;;BG)(A;;FR;;;" + user + ")", true},
		{"deny write data only", "D:(D;;0x116;;;" + user + ")(A;;FA;;;" + user + ")", true},
		// FILE_GENERIC_WRITE holds SYNCHRONIZE and READ_CONTROL, which
		// FILE_GENERIC_READ needs too: its deny takes the read away.
		{"deny FILE_GENERIC_WRITE", "D:(D;;FW;;;" + user + ")(A;;FA;;;" + user + ")", false},
		{"deny read EA only", "D:(D;;0x8;;;" + user + ")(A;;FA;;;" + user + ")", false},
		{"deny SYNCHRONIZE only", "D:(D;;0x100000;;;" + user + ")(A;;FA;;;" + user + ")", false},
		{"SYSTEM only, no deny", "D:P(A;;FA;;;SY)", false},
		{"deny read data for Everyone", "D:(D;;0x1;;;WD)(A;;FA;;;" + user + ")", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Check(descriptor(t, owner+tc.dacl), currentUserSID(t), FileGenericRead)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if got != tc.want {
				t.Fatalf("FILE_GENERIC_READ granted = %v, want %v (%s)", got, tc.want, tc.dacl)
			}
		})
	}
}

// TestGAP2436InheritedFileDescriptor pins the descriptor a new file gets in a
// folder: object-inherit entries only, CREATOR OWNER as the writer, generic
// bits mapped; a folder that passes nothing down, or an unmodeled entry,
// says so instead of guessing.
func TestGAP2436InheritedFileDescriptor(t *testing.T) {
	sid := currentUserSID(t)
	user := sid.String()
	cases := []struct {
		name    string
		folder  string
		read    bool
		wantErr error
	}{
		{"profile default", "O:" + user + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + user + ")", true, nil},
		{"creator owner generic all", "O:BAD:P(A;OICI;FA;;;SY)(A;OICIIO;GA;;;CO)", true, nil},
		{"inheritance removed, SYSTEM only", "O:" + user + "D:P(A;OICI;FA;;;SY)", false, nil},
		{"folder passes a deny of read down", "O:" + user + "D:(D;OICI;FR;;;" + user + ")(A;OICI;FA;;;" + user + ")", false, nil},
		{"container only entries", "O:" + user + "D:P(A;CI;FA;;;" + user + ")", false, ErrInheritsNothing},
		{"creator group", "O:" + user + "D:P(A;OICI;FR;;;CG)", false, ErrUnmodeled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			child, err := InheritedFileDescriptor(descriptor(t, tc.folder), sid)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("InheritedFileDescriptor: %v", err)
			}
			got, err := Check(child, sid, FileGenericRead)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if got != tc.read {
				t.Fatalf("new file readable = %v, want %v (child %s)", got, tc.read, child.String())
			}
		})
	}
}

func TestMapFileGeneric(t *testing.T) {
	if got := MapFileGeneric(windows.GENERIC_READ); got != fileGenericRead {
		t.Fatalf("GENERIC_READ -> %#x", got)
	}
	if got := MapFileGeneric(windows.GENERIC_ALL | 0x1); got != fileAllAccess {
		t.Fatalf("GENERIC_ALL|1 -> %#x", got)
	}
}

// TestGAP2436CheckInteractiveCountsInteractiveAndLocal: an entry for
// INTERACTIVE or LOCAL decides for the account as it signs in, which a
// context built from the SID alone misses (a deny there would be missed, an
// allow there would read as no read).
func TestGAP2436CheckInteractiveCountsInteractiveAndLocal(t *testing.T) {
	user := currentUserSID(t).String()
	owner := "O:" + user + "G:" + user
	cases := []struct {
		name string
		dacl string
		want bool
	}{
		{"allow for INTERACTIVE only", "D:P(A;;FR;;;IU)", true},
		{"allow for LOCAL only", "D:P(A;;FR;;;S-1-2-0)", true},
		{"deny for INTERACTIVE", "D:(D;;FR;;;IU)(A;;FA;;;" + user + ")", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CheckInteractive(descriptor(t, owner+tc.dacl), currentUserSID(t), FileGenericRead)
			if err != nil {
				t.Fatalf("CheckInteractive: %v", err)
			}
			if got != tc.want {
				t.Fatalf("granted = %v, want %v (%s)", got, tc.want, tc.dacl)
			}
		})
	}
}

// TestGAP2436GrantedKeepsTheInventoryContext pins that Granted, the check
// inventory has always made, still judges with the account's own context
// only: entries for INTERACTIVE or LOCAL do not count for it, so moving it
// into this package changed no inventory (Secure Client) result.
func TestGAP2436GrantedKeepsTheInventoryContext(t *testing.T) {
	user := currentUserSID(t).String()
	owner := "O:" + user + "G:" + user
	cases := []struct {
		name string
		dacl string
		want bool
	}{
		{"allow for the account", "D:P(A;;FR;;;" + user + ")", true},
		{"allow for INTERACTIVE only", "D:P(A;;FR;;;IU)", false},
		{"allow for LOCAL only", "D:P(A;;FR;;;S-1-2-0)", false},
		{"deny for INTERACTIVE", "D:(D;;FR;;;IU)(A;;FA;;;" + user + ")", true},
		{"no entry", "D:P", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sd := descriptor(t, owner+tc.dacl)
			if got := Granted(sd, currentUserSID(t), windows.FILE_READ_DATA); got != tc.want {
				t.Fatalf("Granted = %v, want %v (%s)", got, tc.want, tc.dacl)
			}
			want, err := Check(sd, currentUserSID(t), windows.FILE_READ_DATA)
			if err != nil || want != tc.want {
				t.Fatalf("Check = %v %v, want %v", want, err, tc.want)
			}
		})
	}
}
