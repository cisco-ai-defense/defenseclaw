// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"testing"
	"time"
)

func TestBoxReadyRecordRequiresPrelaunchScopeIdentity(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000007")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	if err := store.save(rec); err == nil {
		t.Fatal("ready record accepted without a durable prelaunch scope identity")
	}
}
