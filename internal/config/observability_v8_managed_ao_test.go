// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"reflect"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/observability/taxonomy"
)

func TestManagedAOUsesOnlyConfiguredSecureClientGenerationTwo(t *testing.T) {
	const remote = "https://otel.example.cisco.com"
	const loopback = "http://127.0.0.1:4318"
	off := false
	on := true
	base := mustCompileObservabilityV8(t, &ObservabilityV8Source{
		Buckets: map[taxonomy.Bucket]ObservabilityV8BucketPolicySource{
			taxonomy.BucketGuardrailEvaluation: {Collect: ObservabilityV8CollectSource{Traces: &off}},
			taxonomy.BucketModelIO:             {Collect: ObservabilityV8CollectSource{Traces: &on}},
		},
		Destinations: []ObservabilityV8DestinationSource{{
			Name: "operator", Kind: ObservabilityV8DestinationOTLP, Protocol: "http/protobuf",
			Endpoint: "https://collector.example.test",
			Send:     &ObservabilityV8SendSource{Signals: []taxonomy.Signal{taxonomy.SignalTraces}, Buckets: []taxonomy.Bucket{taxonomy.BucketModelIO, taxonomy.BucketGuardrailEvaluation}},
		}},
	})
	for _, scenario := range []struct {
		name, mode, profile, proxy, generation, want string
	}{
		{name: "configured HTTPS", mode: "managed_enterprise", proxy: remote, generation: "2", want: remote},
		{name: "loopback tunnel", mode: "managed_enterprise", proxy: "http://localhost:4318", generation: "2", want: loopback},
		{name: "generation absent", mode: "managed_enterprise", proxy: remote},
		{name: "OSS", proxy: remote, generation: "2"},
		{name: "standalone", mode: "managed_enterprise", profile: "standalone", proxy: remote, generation: "2"},
		{name: "proxy absent", mode: "managed_enterprise", generation: "2"},
		{name: "proxy rejected", mode: "managed_enterprise", proxy: "http://otel.example.cisco.com", generation: "2"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			cfg := &Config{DeploymentMode: scenario.mode}
			cfg.Enterprise.Profile = scenario.profile
			cfg.CiscoAIDefense.Endpoint = "https://inspect.example.cisco.com"
			cfg.CiscoAIDefense.SetAOProxyEndpoint(scenario.proxy)
			cfg.CiscoAIDefense.SetAIDefenseGeneration(scenario.generation)
			cfg, err := cfg.DeepCopy()
			if err != nil {
				t.Fatal(err)
			}
			plan, err := WithObservabilityV8ManagedAO(base, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if scenario.want == "" {
				if plan != base {
					t.Fatal("inactive managed AO changed the plan")
				}
				return
			}

			for _, name := range []string{ObservabilityV8ManagedAOControl, ObservabilityV8ManagedAOActivity} {
				destination, ok := plan.RuntimeDestination(name)
				if !ok || !IsManagedAODestination(destination) || len(destination.Transport.Headers) != 0 ||
					destination.Transport.Batch.MaxExportBatchSize != 1 || destination.Transport.Batch.ScheduledDelayMS != 1 || destination.Transport.Endpoint != scenario.want {
					t.Fatalf("unexpected managed AO destination %s", name)
				}
				local := scenario.want == loopback
				if destination.Transport.TLS.Insecure != local || destination.Transport.TLS.InsecureSkipVerify ||
					destination.Transport.NetworkSafety.AllowPrivateNetworks != local {
					t.Fatalf("unexpected transport policy for %s", name)
				}
			}
			control, _ := plan.Bucket(taxonomy.BucketGuardrailEvaluation)
			original, _ := base.Bucket(taxonomy.BucketGuardrailEvaluation)
			operator, _ := plan.RuntimeDestination("operator")
			if !control.Collect.Traces || original.Collect.Traces ||
				operator.Routes[0].Action != ObservabilityV8RouteDrop ||
				operator.Routes[0].Selector.Buckets[0] != taxonomy.BucketGuardrailEvaluation {
				t.Fatal("required control collection escaped its managed destination")
			}
			appliedAgain, err := WithObservabilityV8ManagedAO(plan, cfg)
			if err != nil || appliedAgain.Digest() != plan.Digest() {
				t.Fatalf("managed AO preparation was not idempotent: %v", err)
			}
		})
	}
}

func TestManagedAOPreservesNormallyCollectedOperatorRoutes(t *testing.T) {
	on := true
	base := mustCompileObservabilityV8(t, &ObservabilityV8Source{
		Buckets: map[taxonomy.Bucket]ObservabilityV8BucketPolicySource{
			taxonomy.BucketGuardrailEvaluation: {Collect: ObservabilityV8CollectSource{Traces: &on}},
		},
		Destinations: []ObservabilityV8DestinationSource{{
			Name: "operator", Kind: ObservabilityV8DestinationOTLP, Protocol: "http/protobuf",
			Endpoint: "https://collector.example.test",
			Send: &ObservabilityV8SendSource{
				Signals: []taxonomy.Signal{taxonomy.SignalTraces}, Buckets: []taxonomy.Bucket{taxonomy.BucketGuardrailEvaluation},
			},
		}},
	})
	cfg := &Config{DeploymentMode: "managed_enterprise"}
	cfg.CiscoAIDefense.SetAOProxyEndpoint("https://otel.example.cisco.com")
	cfg.CiscoAIDefense.SetAIDefenseGeneration(AIDefenseGeneration2)
	plan, err := WithObservabilityV8ManagedAO(base, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := plan.RuntimeDestination(ObservabilityV8ManagedAOControl); !found {
		t.Fatal("managed control destination is missing")
	}
	before, _ := base.RuntimeDestination("operator")
	after, _ := plan.RuntimeDestination("operator")
	if !reflect.DeepEqual(before.Routes, after.Routes) {
		t.Fatal("managed controls changed a route that already collects inspection traces")
	}
}

func TestManagedAODestinationNamesAreReserved(t *testing.T) {
	for _, name := range []string{ObservabilityV8ManagedAOControl, ObservabilityV8ManagedAOActivity} {
		_, err := CompileObservabilityV8(&ObservabilityV8Source{
			Destinations: []ObservabilityV8DestinationSource{{
				Name: name, Kind: ObservabilityV8DestinationOTLP, Endpoint: "https://collector.example.test",
			}},
		})
		if err == nil {
			t.Fatalf("source could override reserved managed AO destination %s", name)
		}
	}
}
