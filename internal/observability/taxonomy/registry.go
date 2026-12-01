// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package taxonomy

import "sync/atomic"

// Registry is the part of the generated observability registries that a
// configuration check reads: the registered event names, the producer key
// classifications and the custom resource attribute contract.
// internal/observability registers it at init, so every program that links
// the observability stack has it; a program that does not (the hook,
// rel-1-0-10:GAP-1829) has none, and the v8 observability compile of
// internal/config refuses every source there instead of skipping a check.
type Registry struct {
	// IsRegisteredEventName reports a declared v8 family or generated
	// compatibility identity.
	IsRegisteredEventName func(EventName) bool
	// IsRegisteredEventNameForSignal reports a name of the closed vocabulary
	// of one signal.
	IsRegisteredEventNameForSignal func(Signal, EventName) bool
	// IsGatewayEvent and IsAuditAction report a classified producer key.
	IsGatewayEvent func(ProducerKey) bool
	IsAuditAction  func(ProducerKey) bool
	// CheckCustomResourceAttributes fails where the generated telemetry
	// resource contract refuses the custom resource attributes.
	CheckCustomResourceAttributes func(map[string]string) error
}

var registered atomic.Pointer[Registry]

// Register installs the generated registries. internal/observability calls it
// from its init; a later call replaces the earlier one.
func Register(registry Registry) {
	registered.Store(&registry)
}

// Registered returns the registries, and false in a program that does not
// link internal/observability.
func Registered() (Registry, bool) {
	if registry := registered.Load(); registry != nil {
		return *registry, true
	}
	return Registry{}, false
}
