// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package procprobe

import (
	"testing"
	"time"
)

func TestBindKernelOwnershipChecksBirth(t *testing.T) {
	t.Parallel()
	beforePS := time.Unix(100, 0)
	stable := kernelStart{ppid: 7, at: beforePS.Add(-time.Second), uid: 501}
	row := Process{PID: 9, PPID: 7}
	bindKernelStart(&row, stable, beforePS)
	if row.EffectiveUID == nil || *row.EffectiveUID != 501 || !row.StartedAt.Equal(stable.at) {
		t.Fatalf("stable row = %+v", row)
	}
	for _, test := range []struct {
		name   string
		start  kernelStart
		before time.Time
		want   time.Time
	}{
		{name: "normal projection", start: stable, want: stable.at},
		{name: "PID reuse with the same parent", start: kernelStart{ppid: 7, at: beforePS.Add(time.Second), uid: 501}, before: beforePS},
		{name: "PID reuse with a different parent", start: kernelStart{ppid: 8, at: stable.at, uid: 501}, before: beforePS},
	} {
		t.Run(test.name, func(t *testing.T) {
			row := Process{PID: 9, PPID: 7}
			bindKernelStart(&row, test.start, test.before)
			if row.EffectiveUID != nil || !row.StartedAt.Equal(test.want) {
				t.Fatalf("misbound process facts: %+v", row)
			}
		})
	}
}
