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
	"fmt"

	"github.com/defenseclaw/defenseclaw/internal/observability/taxonomy"
)

// RedactionProfiles is a detached copy of the plan's resolved redaction
// profiles. The runtime catalog of them is built outside this package
// (internal/observability/redaction/v8catalog), so that internal/config links
// no redaction runtime (rel-1-0-10:GAP-1829).
func (plan *ObservabilityV8Plan) RedactionProfiles() []ObservabilityV8EffectiveProfile {
	if plan == nil {
		return nil
	}
	profiles := make([]ObservabilityV8EffectiveProfile, len(plan.effective.Profiles))
	for index, profile := range plan.effective.Profiles {
		profiles[index] = cloneObservabilityV8Profile(profile)
	}
	return profiles
}

// ResolveLocalRedactionProfile exposes the immutable compiled local SQLite
// bucket binding without exposing mutable route maps. It satisfies the audit
// event-history resolver boundary while keeping config independent of storage.
func (plan *ObservabilityV8Plan) ResolveLocalRedactionProfile(
	bucket taxonomy.Bucket,
) (taxonomy.RedactionProfileName, error) {
	if plan == nil {
		return "", fmt.Errorf("observability v8 local profile: plan is nil")
	}
	for _, policy := range plan.effective.Buckets {
		if policy.Bucket != bucket {
			continue
		}
		profile := taxonomy.RedactionProfileName(policy.RedactionProfile)
		if !taxonomy.IsStableToken(string(profile)) {
			return "", fmt.Errorf("observability v8 local profile: bucket %s has an invalid profile", bucket)
		}
		return profile, nil
	}
	return "", fmt.Errorf("observability v8 local profile: bucket %s is not in the compiled catalog", bucket)
}
