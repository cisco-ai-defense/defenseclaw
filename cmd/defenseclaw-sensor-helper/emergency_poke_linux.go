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
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

// emergencyPokeSignal is the signal the root CLI sends the helper on an
// Emergency Stop engage or release (systemctl kill --kill-whom=main
// --signal=SIGUSR1 defenseclaw-sensor-helper.service). It works with the
// gateway down.
const emergencyPokeSignal = syscall.SIGUSR1

// startEmergencyPoke catches SIGUSR1 until ctx ends and hands each one to
// the bound target. One goroutine blocked on a channel: no timer, no CPU
// while nothing is sent.
func startEmergencyPoke(ctx context.Context, logger *slog.Logger) *emergencyPoke {
	poke := &emergencyPoke{}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, emergencyPokeSignal)
	go func() {
		defer signal.Stop(signals)
		for {
			select {
			case <-ctx.Done():
				return
			case <-signals:
				if !poke.fire() && logger != nil {
					logger.Info("emergency stop poke received; no kernel-policy controller runs on this helper")
				}
			}
		}
	}()
	return poke
}
