// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package procprobe

import (
	"os"
	"testing"
)

func TestNativeStartTicksOnlyInOwnershipSnapshot(t *testing.T) {
	pid := os.Getpid()
	_, want := FileAccessProcessBirth(pid)
	if want == 0 {
		t.Fatal("unable to read the test process's native birth")
	}
	for _, test := range []struct {
		name     string
		read     func() ([]Process, int, error)
		expected uint64
	}{
		{name: "ordinary", read: Snapshot},
		{name: "owner-aware", read: SnapshotWithOwnership, expected: want},
	} {
		t.Run(test.name, func(t *testing.T) {
			rows, _, err := test.read()
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				if row.PID == pid {
					if row.NativeStartTicks != test.expected {
						t.Fatalf("native start ticks = %d, want %d", row.NativeStartTicks, test.expected)
					}
					if test.expected != 0 && (row.EffectiveUID == nil || *row.EffectiveUID != os.Geteuid()) {
						t.Fatal("native start ticks were not paired with the process owner")
					}
					return
				}
			}
			t.Fatal("test process missing from the snapshot")
		})
	}
}
