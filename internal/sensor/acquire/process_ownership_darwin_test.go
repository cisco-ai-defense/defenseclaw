// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package acquire

import (
	"context"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

type processTableFixture struct{ stubAcquirer }

func (processTableFixture) Processes(context.Context) ([]procprobe.Process, int, error) {
	return []procprobe.Process{{PID: 45, StartedAt: time.Unix(10, 20)}}, 0, nil
}

type processOwnerFixture struct{ processTableFixture }

func (o processOwnerFixture) ProcessesWithOwnership(ctx context.Context) ([]procprobe.Process, int, error) {
	rows, skipped, err := o.Processes(ctx)
	rows[0].EffectiveUID = intPtr(501)
	return rows, skipped, err
}

func TestBrokeredFileDropProcessOwnershipIsOptional(t *testing.T) {
	t.Parallel()
	helper := eventTestHelper(t, processOwnerFixture{})
	rows, _, err := helper.Processes(t.Context())
	if err != nil || len(rows) != 1 || rows[0].EffectiveUID != nil {
		t.Fatalf("ordinary rows = %+v, err = %v", rows, err)
	}
	rows, _, err = helper.ProcessesWithOwnership(t.Context())
	if err != nil || len(rows) != 1 || rows[0].EffectiveUID == nil || *rows[0].EffectiveUID != 501 {
		t.Fatalf("owner-aware rows = %+v, err = %v", rows, err)
	}
	oldHelper := eventTestHelper(t, processTableFixture{})
	rows, _, err = oldHelper.ProcessesWithOwnership(t.Context())
	if err != nil || len(rows) != 1 || rows[0].PID != 45 || rows[0].EffectiveUID != nil {
		t.Fatalf("ordinary process table fallback = %+v, err = %v", rows, err)
	}
}
