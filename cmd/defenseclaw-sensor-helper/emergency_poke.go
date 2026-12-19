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

import "sync/atomic"

// emergencyPoke carries the root CLI's Emergency Stop poke (SIGUSR1 on
// Linux, emergency_poke_linux.go) to whatever bound itself to it: the
// kernel-policy controller, which then reconciles the emergency policy at
// once. The signal is caught from the start of the helper, before anything
// binds, so a poke that arrives early (or on a helper with no Tetragon
// controller) is dropped instead of killing the process (SIGUSR1's default
// action is to terminate).
type emergencyPoke struct {
	target atomic.Pointer[func()]
	// pokes counts the pokes received, bound or not (tests, logs).
	pokes atomic.Int64
}

// Bind makes fn receive every later poke. A nil poke binds nothing.
func (p *emergencyPoke) Bind(fn func()) {
	if p == nil || fn == nil {
		return
	}
	p.target.Store(&fn)
}

// fire delivers one poke. It never blocks: the controller's Poke is a
// non-blocking send.
func (p *emergencyPoke) fire() bool {
	if p == nil {
		return false
	}
	p.pokes.Add(1)
	if fn := p.target.Load(); fn != nil {
		(*fn)()
		return true
	}
	return false
}
