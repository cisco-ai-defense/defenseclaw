//go:build !linux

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
)

// startEmergencyPoke is Linux only: the Emergency Stop's kernel layer is
// Tetragon, and no other platform's helper is poked.
func startEmergencyPoke(context.Context, *slog.Logger) *emergencyPoke { return &emergencyPoke{} }
