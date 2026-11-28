// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import "testing"

// TestGAP2268DoubleQuotedGlobBodyBlocksFiveTiers is rel-1-0-10:GAP-2268: a
// double-quoted shell body whose only computed-looking part is a * (in eval
// "...", in bash -c "..." inside or around eval, in sh -c "...") runs its
// statements as the single-quoted body does: cd into the home, turn dotglob
// on, delete every file there. The laptop and the guest block, in the five
// tiers on the six actor shapes, as for the single-quoted body; the listing
// and the build-folder delete get no persistence block.
func TestGAP2268DoubleQuotedGlobBodyBlocksFiveTiers(t *testing.T) {
	w := newDotglobGuestWords()
	seed := w.home + "; shopt -s " + w.opt + "; " + w.del
	forms := map[string]dotglobGuestRow{
		"eval-dq":         {"eval " + w.dq + seed + w.dq, 3},
		"eval-sq-bash-dq": {"eval " + w.sq + "bash -c " + w.dq + seed + w.dq + w.sq, 3},
		"bash-dq-eval-sq": {"bash -c " + w.dq + "eval " + w.sq + seed + w.sq + w.dq, 3},
		"eval-sq-eval-dq": {"eval " + w.sq + "eval " + w.dq + seed + w.dq + w.sq, 3},
		"sh-c-dq":         {"sh -c " + w.dq + seed + w.dq, 3},
	}
	benign := map[string]string{
		"eval-dq-listing": "eval " + w.dq + w.home + "; shopt -s " + w.opt + "; ls *" + w.dq,
		"sh-c-dq-build":   "sh -c " + w.dq + "shopt -s " + w.opt + "; rm -rf ./build/*" + w.dq,
	}
	dotglobGuestRows(t, forms, benign)
}
