// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestManagedBootstrapCumulativeDefault(t *testing.T) {
	for _, tc := range []struct{ mode, configured, want string }{
		{"", "", "delta"},
		{"managed_enterprise", "", "cumulative"},
		{"managed_enterprise", "delta", "delta"},
	} {
		source := config.ObservabilityV8Source{}
		source.MetricPolicy.Temporality = tc.configured
		plan, err := config.CompileObservabilityV8(&source)
		if err != nil {
			t.Fatal(err)
		}
		compiled := &config.ObservabilityV8CompiledConfig{Observability: source, Plan: plan}
		if err := applySidecarObservabilityV8ManagedDestination(compiled, config.ObservabilityV8ManagedAIDOptions{DeploymentMode: tc.mode}); err != nil {
			t.Fatal(err)
		}
		if got := compiled.Plan.Snapshot().MetricPolicy.Temporality; got != tc.want {
			t.Errorf("mode=%q configured=%q: got=%q want=%q", tc.mode, tc.configured, got, tc.want)
		}
	}
}
