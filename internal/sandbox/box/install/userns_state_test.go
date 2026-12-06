// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"os"
	"testing"
)

func TestAppArmorUserNSStateIsClosedOnUnknownInput(t *testing.T) {
	for _, tc := range []struct {
		name  string
		data  string
		err   error
		state AppArmorUserNSState
		bad   bool
	}{
		{name: "absent", err: os.ErrNotExist, state: AppArmorUserNSAbsent},
		{name: "off", data: "0\n", state: AppArmorUserNSOff},
		{name: "on", data: "1\n", state: AppArmorUserNSOn},
		{name: "unreadable", err: os.ErrPermission, bad: true},
		{name: "malformed", data: "unknown\n", bad: true},
		{name: "out of range", data: "2\n", bad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, err := ReadAppArmorUserNSState(func(path string) ([]byte, error) {
				if path != AppArmorUserNSRestrictionPath {
					t.Fatalf("unexpected kernel control %q", path)
				}
				return []byte(tc.data), tc.err
			})
			if tc.bad {
				if err == nil {
					t.Fatal("unrecognized kernel state was accepted")
				}
				return
			}
			if err != nil || state != tc.state {
				t.Fatalf("state=%v err=%v, want %v", state, err, tc.state)
			}
		})
	}
	if _, err := ReadAppArmorUserNSState(nil); err == nil {
		t.Fatal("nil kernel reader was accepted")
	}
}
