// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/defenseclaw/defenseclaw/internal/netguard"
	"github.com/defenseclaw/defenseclaw/internal/observability/taxonomy"
)

const (
	// These identities can only be generated from a managed enrollment.
	ObservabilityV8ManagedAOActivity = "managed-ai-defense-ao-activity"
	ObservabilityV8ManagedAOControl  = "managed-ai-defense-ao-control"
)

// managedAOProxyOrigin applies the same host policy as the inspection overlay.
// A local test tunnel can use cleartext HTTP on loopback. Resolve localhost
// to a literal so this exception cannot enable a dial to a non-loopback IP.
func managedAOProxyOrigin(raw string) (origin string, loopback bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "\x00#") || strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
		return "", false
	}
	u, err := netguard.ParseV8PushURL(raw, netguard.V8NetworkSafetyPolicy{AllowPrivateNetworks: true})
	if err != nil || u.ForceQuery || u.RawQuery != "" || u.RawPath != "" ||
		(u.Path != "" && u.Path != "/") {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" {
		port := u.Port()
		host = "127.0.0.1"
		u.Host = host
		if port != "" {
			u.Host = net.JoinHostPort(host, port)
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsLoopback() && addr.Zone() == "" {
		return u.Scheme + "://" + u.Host, true
	}
	if u.Scheme != "https" || !strings.HasSuffix(host, ".cisco.com") {
		return "", false
	}
	return "https://" + u.Host, false
}

func isManagedAODestinationName(name string) bool {
	return name == ObservabilityV8ManagedAOActivity || name == ObservabilityV8ManagedAOControl
}

func IsManagedAODestination(destination ObservabilityV8EffectiveDestination) bool {
	if !destination.Generated || !isManagedAODestinationName(destination.Name) {
		return false
	}
	origin, _ := managedAOProxyOrigin(destination.Transport.Endpoint)
	return origin != "" && origin == destination.Transport.Endpoint
}

// WithObservabilityV8ManagedAO prepares the approved environment for the
// Secure Client 2.0 enrollment. There is no default cross-region destination.
func WithObservabilityV8ManagedAO(plan *ObservabilityV8Plan, cfg *Config) (*ObservabilityV8Plan, error) {
	if plan == nil || !cfg.AIDefense2() {
		return plan, nil
	}
	origin, loopback := managedAOProxyOrigin(cfg.CiscoAIDefense.AOProxyEndpoint())
	if origin == "" {
		return plan, nil
	}
	effective := cloneObservabilityV8EffectivePlan(plan.effective)
	var activity []taxonomy.Bucket
	var forcedControl bool
	for index := range effective.Buckets {
		bucket := &effective.Buckets[index]
		switch bucket.Bucket {
		case taxonomy.BucketAgentLifecycle, taxonomy.BucketModelIO, taxonomy.BucketToolActivity:
			if bucket.Collect.Traces {
				activity = append(activity, bucket.Bucket)
			}
		case taxonomy.BucketGuardrailEvaluation:
			if !bucket.Collect.Traces {
				bucket.Collect.Traces = true
				forcedControl = true
			}
		}
	}

	if !hasManagedAO(effective.Destinations, ObservabilityV8ManagedAOControl) {
		if forcedControl {
			reserveManagedAOControl(&effective)
		}
		effective.Destinations = append(effective.Destinations, managedAODestination(
			ObservabilityV8ManagedAOControl, origin, loopback, []taxonomy.Bucket{taxonomy.BucketGuardrailEvaluation},
			[]taxonomy.EventName{"span.guardrail.apply"}, []taxonomy.ProducerKey{"inspect"},
		))
	}
	if len(activity) > 0 && !hasManagedAO(effective.Destinations, ObservabilityV8ManagedAOActivity) {
		effective.Destinations = append(effective.Destinations, managedAODestination(
			ObservabilityV8ManagedAOActivity, origin, loopback, activity,
			[]taxonomy.EventName{"span.agent.invoke", "span.model.chat", "span.tool.execute", "span.retrieval.search"}, nil,
		))
	}
	return newObservabilityV8Plan(effective)
}

func hasManagedAO(destinations []ObservabilityV8EffectiveDestination, name string) bool {
	return slices.ContainsFunc(destinations, func(destination ObservabilityV8EffectiveDestination) bool {
		return destination.Name == name && IsManagedAODestination(destination)
	})
}

func reserveManagedAOControl(effective *ObservabilityV8EffectivePlan) {
	// An operator trace destination must not start receiving a bucket whose
	// traces were off before the required managed control route was installed.
	for index := range effective.Destinations {
		destination := &effective.Destinations[index]
		if isManagedAODestinationName(destination.Name) || !slices.Contains(destination.SelectedSignals, taxonomy.SignalTraces) {
			continue
		}
		selector := ObservabilityV8EffectiveSelector{Buckets: []taxonomy.Bucket{taxonomy.BucketGuardrailEvaluation}}
		destination.Routes = append([]ObservabilityV8EffectiveRoute{{
			Name: "drop-managed-ao-required-control", Generated: true, Signals: []taxonomy.Signal{taxonomy.SignalTraces},
			Selector: selector,
			Action:   ObservabilityV8RouteDrop,
		}}, destination.Routes...)
		for routeIndex := range destination.Routes {
			destination.Routes[routeIndex].Index = routeIndex
		}
	}
}

func managedAODestination(name, origin string, loopback bool, buckets []taxonomy.Bucket, names []taxonomy.EventName, actions []taxonomy.ProducerKey) ObservabilityV8EffectiveDestination {
	signals := []taxonomy.Signal{taxonomy.SignalTraces}
	profiles := make(map[taxonomy.Bucket]string, len(buckets))
	for _, bucket := range buckets {
		profiles[bucket] = observabilityV8ManagedAIDRedactionProfile
	}
	return ObservabilityV8EffectiveDestination{
		Name: name, Kind: ObservabilityV8DestinationOTLP, Enabled: true, Generated: true,
		Capabilities:    ObservabilityV8DestinationCapabilities{Signals: signals},
		SelectedSignals: signals, PolicyForm: ObservabilityV8PolicyImplicitLocal, FirstMatchPerSignal: true,
		ReloadApplicability: ObservabilityV8EffectiveDestinationReload{
			Policy: ObservabilityV8LiveReloadable, Transport: ObservabilityV8LiveReloadable,
		},
		Routes: []ObservabilityV8EffectiveRoute{{
			Name: "send-managed-ao-traces", Generated: true, Signals: signals,
			Selector: ObservabilityV8EffectiveSelector{Buckets: buckets, EventNames: names, Actions: actions},
			Action:   ObservabilityV8RouteSend, RedactionProfileByBucket: profiles,
		}},
		Transport: ObservabilityV8TransportPlan{
			Endpoint: origin, Protocol: "http/protobuf", LoggerName: "defenseclaw",
			TLS:           &ObservabilityV8TLSSource{Insecure: strings.HasPrefix(origin, "http://")},
			NetworkSafety: &ObservabilityV8NetworkSafetySource{AllowPrivateNetworks: loopback},
			TimeoutMS:     observabilityV8DefaultTimeoutMS,
			Batch: &ObservabilityV8BatchSource{
				MaxQueueSize: observabilityV8DefaultQueueSize, MaxQueueBytes: observabilityV8DefaultQueueBytes,
				// One queued record preserves product isolation on each lane.
				MaxExportBatchSize: 1, MaxExportBatchBytes: observabilityV8MaxExportBatchBytes,
				// A single record already fills a batch. Use the minimum delay.
				ScheduledDelayMS: 1,
			},
		},
	}
}
