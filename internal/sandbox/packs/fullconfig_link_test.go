// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package packs

// TestResolveReservesPrometheusListeners compiles a v8 observability block
// through internal/config, which checks names against the generated
// observability registries, so the test program links the full config as
// every program that compiles one does (rel-1-0-10:GAP-1829).
import _ "github.com/defenseclaw/defenseclaw/internal/config/fullconfig"
