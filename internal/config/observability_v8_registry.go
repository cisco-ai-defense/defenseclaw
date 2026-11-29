// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"

	"github.com/defenseclaw/defenseclaw/internal/observability/taxonomy"
)

// errObservabilityV8RegistryNotLinked fails the v8 observability compile of a
// program that does not link internal/observability, whose init registers the
// generated registries the compile checks names against (taxonomy.Registry).
// Every program that links internal/config links it through
// internal/config/fullconfig, except the hook, which never compiles a v8
// observability block (rel-1-0-10:GAP-1829). There the compile refuses every
// source; it never skips the check.
var errObservabilityV8RegistryNotLinked = errors.New("the observability registries are not linked into this program (import internal/config/fullconfig)")

// observabilityV8Registered is taxonomy.Registered; a test replaces it to
// stand for a program without the registries.
var observabilityV8Registered = taxonomy.Registered

// The registry lookups of the compile: false, or an error, where the
// registries are not linked, so an unlinked check refuses.
func observabilityV8IsRegisteredEventName(name taxonomy.EventName) bool {
	registry, linked := observabilityV8Registered()
	return linked && registry.IsRegisteredEventName(name)
}

func observabilityV8IsRegisteredEventNameForSignal(signal taxonomy.Signal, name taxonomy.EventName) bool {
	registry, linked := observabilityV8Registered()
	return linked && registry.IsRegisteredEventNameForSignal(signal, name)
}

func observabilityV8IsGatewayEvent(key taxonomy.ProducerKey) bool {
	registry, linked := observabilityV8Registered()
	return linked && registry.IsGatewayEvent(key)
}

func observabilityV8IsAuditAction(key taxonomy.ProducerKey) bool {
	registry, linked := observabilityV8Registered()
	return linked && registry.IsAuditAction(key)
}

func observabilityV8CheckCustomResourceAttributes(values map[string]string) error {
	registry, linked := observabilityV8Registered()
	if !linked {
		return errObservabilityV8RegistryNotLinked
	}
	return registry.CheckCustomResourceAttributes(values)
}
