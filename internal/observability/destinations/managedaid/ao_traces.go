// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package managedaid

import (
	"context"
	"errors"

	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/otlp"
)

// NewAOTraceAdapter prepares the AO transport for an enabled Secure Client
// generation. The caller supplies the factory for the approved proxy origin.
// The existing managed CMID resolver shares its token cache with inspection.
func NewAOTraceAdapter(
	ctx context.Context,
	enabled bool,
	factory *otlp.Factory,
	resolver ProviderResolver,
	activityParents *otlp.ManagedAOActivityParents,
) (*otlp.ProjectedTraceAdapter, error) {
	if !enabled {
		return nil, nil
	}
	if resolver == nil {
		return nil, errors.New("managed AO CMID provider unavailable")
	}
	// Consecutive batches can reject different credentials during rotation.
	rejectedToken := cmidReminter{perCredential: true}
	return factory.NewManagedAOTraceAdapter(ctx, activityParents, func(ctx context.Context, rejected string) (string, delivery.DeliveryOutcome) {
		provider, err := resolveProvider(ctx, resolver)
		if err != nil {
			return "", classifyCredentialError(err)
		}
		if provider == nil {
			return "", delivery.OutcomeAuthentication
		}
		token, err := providerToken(ctx, provider)
		if err != nil {
			return "", delivery.OutcomeTransient
		}
		if !validToken(token) {
			return "", delivery.OutcomeAuthentication
		}
		if rejected != "" && token == rejected {
			return rejectedToken.remint(ctx, provider, rejected)
		}
		return token, ""
	})
}
