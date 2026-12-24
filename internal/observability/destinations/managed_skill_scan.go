// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package destinations

import (
	"context"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/managedaid"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/push"
)

// ManagedSkillScanClient uses the generated CMID destination and the same
// trust-aware transport as managed inventory and manifest receipts.
func (factory *Factory) ManagedSkillScanClient(ctx context.Context, plan *config.ObservabilityV8Plan, uploadOrigin string) (*managedaid.SkillScanClient, error) {
	if factory == nil || !factory.managedService || factory.managedProvider == nil || plan == nil {
		return nil, managedaid.ErrSkillScanUnavailable
	}
	destination, ok := plan.RuntimeDestination(config.ObservabilityV8ManagedAIDDestinationName)
	if !ok || !validManagedAIDDestination(destination) {
		return nil, managedaid.ErrSkillScanUnavailable
	}
	return managedaid.NewSkillScanClient(ctx, destination.Transport.Endpoint, uploadOrigin, factory.managedProvider,
		push.NetworkOptions{Resolver: factory.resolver, Dialer: factory.dialer}, factory.warnings)
}
