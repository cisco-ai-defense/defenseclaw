// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"sync/atomic"
	"testing"
)

// A poke before anything binds is counted and dropped; once bound, every
// poke reaches the target. Every platform builds the poke (a no-op signal
// source outside Linux).
func TestEmergencyPokeBindAndFire(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	poke := startEmergencyPoke(ctx, nil)
	if poke == nil {
		t.Fatal("no poke")
	}
	if poke.fire() {
		t.Fatal("an unbound poke was delivered")
	}
	var got atomic.Int64
	poke.Bind(func() { got.Add(1) })
	poke.Bind(nil) // ignored
	first := poke.fire()
	second := poke.fire()
	if !first || !second || got.Load() != 2 || poke.pokes.Load() != 3 {
		t.Fatalf("delivered %d of %d", got.Load(), poke.pokes.Load())
	}
	var nilPoke *emergencyPoke
	nilPoke.Bind(func() {})
	if nilPoke.fire() {
		t.Fatal("a nil poke fired")
	}
}
