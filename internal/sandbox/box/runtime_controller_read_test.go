// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBoxControllerReadKeepsDamagedRecordsOutOfRouterFallback(t *testing.T) {
	r := &Runtime{runtimeCore: runtimeCore{
		records: map[string]*record{
			"zeta":  {Name: "zeta", ID: "bx-000000000001", Phase: "stopped"},
			"alpha": {Name: "alpha", ID: "bx-000000000002", Phase: "ready"},
		},
		failed: map[string]bool{},
	}}
	ctx := context.Background()
	all, err := r.List(ctx)
	if err != nil || len(all) != 2 || all[0].Name != "alpha" || all[1].Name != "zeta" ||
		all[0].Backend != "box" || all[1].Backend != "box" {
		t.Fatalf("Box inventory = %v, %v", all, err)
	}
	if st, err := r.Status(ctx); err != nil || !st.Available || st.Sandboxes != 2 || st.Running != 1 ||
		st.Live == nil || *st.Live != 1 || st.Backend != "box" {
		t.Fatalf("Box status = %v, %v", st, err)
	}
	if got, err := r.Get(ctx, "zeta"); err != nil || got == nil || got.ID != "bx-000000000001" {
		t.Fatalf("Box get = %v, %v", got, err)
	}
	if got, err := r.Get(ctx, "absent"); got != nil || !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Fatalf("absent Box name = %v, %v", got, err)
	}
	r.failed["damaged"] = true
	if st, err := r.Status(ctx); err != nil || st.Available || st.Live != nil || st.Sandboxes != 0 {
		t.Fatalf("partial Box status = %v, %v", st, err)
	}
	if got, err := r.List(ctx); got != nil || !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("partial Box inventory = %v, %v", got, err)
	}
	if got, err := r.Get(ctx, "damaged"); got != nil || !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("damaged Box name = %v, %v", got, err)
	}
	r.unavailable = true
	if got, err := r.Get(ctx, "zeta"); got != nil || !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("unreadable Box root = %v, %v", got, err)
	}
	r.unavailable = false
	r.uncertainLaunch = true
	if got, err := r.List(ctx); got != nil || !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("uncertain Box scope = %v, %v", got, err)
	}
	r.uncertainLaunch = false
	delete(r.failed, "damaged")
	r.closing = true
	if got, err := r.Get(ctx, "zeta"); got != nil || !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("closing Box runtime read = %v, %v", got, err)
	}
}
