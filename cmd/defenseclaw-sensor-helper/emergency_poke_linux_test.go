//go:build linux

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
	"syscall"
	"testing"
	"time"
)

// SIGUSR1 reaches the bound controller and never ends the process, bound or
// not (its default action would).
func TestEmergencyPokeCatchesSIGUSR1(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	poke := startEmergencyPoke(ctx, nil)
	// Unbound: caught and dropped; the test process lives on.
	if err := syscall.Kill(syscall.Getpid(), emergencyPokeSignal); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return poke.pokes.Load() == 1 })
	got := make(chan struct{}, 4)
	poke.Bind(func() { got <- struct{}{} })
	if err := syscall.Kill(syscall.Getpid(), emergencyPokeSignal); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("SIGUSR1 did not reach the bound target")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
