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

package cli

import "context"

// pokeEmergencyStopSensorHelper is a no-op outside Linux: the Emergency
// Stop's kernel layer is the managed Linux sensor helper's Tetragon policy.
func pokeEmergencyStopSensorHelper(context.Context, bool) error { return nil }
