// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package pwshparse

import (
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

// errorScaleRatio bounds the 8x parse by the 2x one (4x the size): a linear
// parse is 4-6x the work of the 2x one, a quadratic one 16x.
const errorScaleRatio = 10

// TestErrorHeavyInputsParseLinearly: inputs of thousands of unclosed levels
// report an error per level, and the duplicate-error check keeps that linear
// (a scan of the error list per error is quadratic). Each shape at 8x the size
// of its fixture row (39003 "${`", 39850 "$(", 39852 "& ") parses within a
// linear bound of the 2x input, and well under a second (without -race).
//
// The reference is 2x, not 1x: the "$(" shape at 1x sits on the knee of the
// depth cap (3,004 errors at 1x, then 15,000 more per 1x: 18,004 at 2x, 108,004
// at 8x), so its 8x parse is 36x the errors of the 1x one even when linear,
// and an 8x-within-24x-of-1x bound failed on a loaded runner (GAP-2305). Each
// size takes the best of 5 samples (3 under -race) with the collector off, each
// after a collection, so garbage from other tests or samples is not billed to
// it.
func TestErrorHeavyInputsParseLinearly(t *testing.T) {
	shapes := []struct {
		name, unit string
		n          int
	}{{"brace", "${`", 4000}, {"sub", "$(", 5000}, {"amp", "& ", 5000}}
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	// best samples each input 5 times (3 under -race, where a run is 10-15x
	// slower and the ratio steadier), the two sizes in turn so a load burst
	// hits both, and keeps each size's fastest parse.
	samples := 5
	if raceDetector {
		samples = 3
	}
	best := func(small, big string) (time.Duration, time.Duration) {
		b := [2]time.Duration{1 << 62, 1 << 62}
		for i := 0; i < samples; i++ {
			for j, s := range [2]string{small, big} {
				runtime.GC()
				st := time.Now()
				// Batch short parses across several clock ticks. On Windows a
				// single fast parse can otherwise measure zero milliseconds.
				var d time.Duration
				for n := 1; ; n++ {
					ParseTree(s)
					elapsed := time.Since(st)
					if elapsed >= 10*time.Millisecond || n == 32 {
						d = elapsed / time.Duration(n)
						break
					}
				}
				if d < b[j] {
					b[j] = d
				}
			}
		}
		return b[0], b[1]
	}
	for _, sh := range shapes {
		small, big := best(strings.Repeat(sh.unit, 2*sh.n)+"x", strings.Repeat(sh.unit, 8*sh.n)+"x")
		t.Logf("%s: 2x %v, 8x %v (%.1fx)", sh.name, small, big, float64(big)/float64(small))
		// The ratio holds on any runner; the 1 s cap only outside -race (the CI
		// coverage suites run -race, 10-15x slower).
		if big > errorScaleRatio*small+5*time.Millisecond || (!raceDetector && big > time.Second) {
			t.Errorf("%s: 2x %v, 8x %v: want a linear parse (8x within %dx of 2x, under 1 s without -race)", sh.name, small, big, errorScaleRatio)
		}
	}
	runtime.GC()
}
