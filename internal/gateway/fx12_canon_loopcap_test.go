// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

// TestFX12CanonLoopCopiesKeepTheTailWrite: a for loop read per item, then
// enough writes to come near the effect cap, then a write of DefenseClaw's
// own config. The per-item reading only fills the effect slots the call
// leaves free, so the projection still sees the trailing write and every
// tier gives the verdict of the same text with a 5-item list (read plain
// only). CHK-FX12-CANON round 6 F1: at 62c2ae942e the per-item effects came
// first and pushed the write past the 256 the projection keeps.
func TestFX12CanonLoopCopiesKeepTheTailWrite(t *testing.T) {
	fx12EffectsOn(t)
	text := func(items string) string {
		var b strings.Builder
		b.WriteString("for a in " + items + "; do ")
		for i := 0; i < 20; i++ {
			fmt.Fprintf(&b, ": > /home/alice/proj/$a-%d; ", i)
		}
		b.WriteString("done; ")
		for i := 0; i < 100; i++ {
			fmt.Fprintf(&b, ": > /home/alice/proj/z%d; ", i)
		}
		b.WriteString(`printf x > $HOME/.defenseclaw/config.yaml`)
		return b.String()
	}
	plain := fx12LoginLaneVerdicts(t, text("1 2 3 4 5"), "/home/alice")
	if plain["strict"] != decide.Block || plain["managed strict"] != decide.Block {
		t.Fatalf("plain-only twin: %v, want a block in the strict tiers", plain)
	}
	got := fx12LoginLaneVerdicts(t, text("1 2 3 4"), "/home/alice")
	for tier, want := range plain {
		if got[tier] != want {
			t.Errorf("per-item loop then the write, %s: %v, the plain-only twin %v", tier, got[tier], want)
		}
	}
}
