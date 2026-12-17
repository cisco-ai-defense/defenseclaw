// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package destinations

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed/cloudreg"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/managedaid"
	"github.com/defenseclaw/defenseclaw/internal/telemetry"
	tracev1 "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"
)

const managedAOTestHostname = "otel.example.cisco.com"

func TestManagedAOReleasesRegistryWhenAllDestinationsAreSkipped(t *testing.T) {
	base, err := config.CompileObservabilityV8(&config.ObservabilityV8Source{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{DeploymentMode: "managed_enterprise"}
	cfg.CiscoAIDefense.SetAOProxyEndpoint("https://" + managedAOTestHostname)
	cfg.CiscoAIDefense.SetAIDefenseGeneration(config.AIDefenseGeneration2)
	plan, err := config.WithObservabilityV8ManagedAO(base, cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Without a CMID provider the optional AO adapters must be skipped.
	factory := newTestFactory(t, io.Discard, nil, nil, net.Dialer{}, nil)
	factory.secureClient = true
	for range 2 {
		pipelines, err := factory.PrepareOTLPGenerationPipelines(t.Context(), plan, 1, telemetry.V8MetricReaderSpec{})
		if err != nil {
			t.Fatal(err)
		}
		if len(pipelines.SpanPipelines) != 0 || pipelines.CanaryAcknowledged != nil || len(pipelines.HealthSources) != 2 {
			t.Fatalf("skipped destinations retained %d preparation-health sources, want 2", len(pipelines.HealthSources))
		}
		seen := map[string]bool{}
		for _, source := range pipelines.HealthSources {
			health := source.DeliveryHealthSnapshot()
			seen[health.Destination] = true
			if health.State != delivery.HealthFailing || health.Reason != string(delivery.HealthReasonDeliveryFailed) ||
				health.LastFailureCode != delivery.FailureCodeAdapterInputInvalid || health.Counters.Rejected != 1 {
				t.Fatalf("skipped managed AO health = %+v", health)
			}
		}
		if !seen[config.ObservabilityV8ManagedAOActivity] || !seen[config.ObservabilityV8ManagedAOControl] {
			t.Fatalf("skipped managed AO health destinations = %v", seen)
		}
	}
}

const (
	pendingAOActivityResponse = 0
	aoTestOperationSpanID     = "1234567890abcdef"
	aoTestReplacementSpanID   = "3234567890abcdef"
)

func TestManagedAOGatewayExportsBothSpanTypes(t *testing.T) {
	const child = "AO_GATEWAY_TEST_CHILD"
	if os.Getenv(child) != "1" {
		t.Run("loopback tunnel", func(t *testing.T) {
			testManagedAOGatewayExportsBothSpanTypes(t, false, true, "", "", http.StatusOK, "", 0)
		})
		t.Run("activity parent available", func(t *testing.T) {
			testManagedAOGatewayExportsBothSpanTypes(t, false, true, "", "1234567890abcdef", http.StatusOK, aoTestReplacementSpanID, http.StatusOK)
		})
		t.Run("replacement parent rejected by proxy", func(t *testing.T) {
			testManagedAOGatewayExportsBothSpanTypes(t, false, true, "", aoTestOperationSpanID, http.StatusOK, aoTestReplacementSpanID, http.StatusBadRequest)
		})
		t.Run("acknowledged root operation", func(t *testing.T) {
			testManagedAOGatewayExportsBothSpanTypes(t, false, true, "", "1234567890abcdef", http.StatusOK, "", 0)
		})
		t.Run("activity parent awaiting acknowledgement", func(t *testing.T) {
			testManagedAOGatewayExportsBothSpanTypes(t, false, true, "", "1234567890abcdef", pendingAOActivityResponse, "", 0)
		})
		t.Run("activity response without acknowledgement", func(t *testing.T) {
			testManagedAOGatewayExportsBothSpanTypes(t, false, true, "", aoTestOperationSpanID, http.StatusNoContent, "", 0)
		})
		t.Run("activity parent rejected by proxy", func(t *testing.T) {
			testManagedAOGatewayExportsBothSpanTypes(t, false, true, "", "1234567890abcdef", http.StatusBadRequest, "", 0)
		})
		t.Run("canonical import with root sampling off", func(t *testing.T) {
			testManagedAOGatewayExportsBothSpanTypes(t, false, true, "parentbased_always_off", "1234567890abcdef", http.StatusOK, "", 0)
		})
		t.Run("parent not exported to AO", func(t *testing.T) {
			testManagedAOGatewayExportsBothSpanTypes(t, false, true, "", "3234567890abcdef", http.StatusOK, "", 0)
		})
		t.Run("activity collection off", func(t *testing.T) {
			testManagedAOGatewayExportsBothSpanTypes(t, false, false, "", "", http.StatusOK, "", 0)
		})
		t.Run("activity sampler off", func(t *testing.T) {
			testManagedAOGatewayExportsBothSpanTypes(t, false, true, "always_off", "1234567890abcdef", http.StatusOK, "", 0)
		})
		// The HTTPS proxy uses a Cisco test hostname. Isolate the
		// test root pool so every other test can keep its normal roots.
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		command := exec.CommandContext(t.Context(), executable, "-test.run=^TestManagedAOGatewayExportsBothSpanTypes$", "-test.v")
		command.Env = append(os.Environ(), child+"=1", "GODEBUG=x509usefallbackroots=1")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("isolated gateway export test: %v\n%s", err, output)
		}
		return
	}
	testManagedAOGatewayExportsBothSpanTypes(t, true, true, "", "", http.StatusOK, "", 0)
}

func testManagedAOGatewayExportsBothSpanTypes(t *testing.T, remote, collectActivity bool, sampler, parentID string, parentResponse int, activityParent string, replacementResponse int) {
	t.Helper()
	ackParent := make(chan struct{})
	releaseParent := sync.OnceFunc(func() { close(ackParent) })
	defer releaseParent()
	requests := make(chan *tracev1.ExportTraceServiceRequest, 4)
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/traces" || r.Method != http.MethodPost ||
			r.Header.Get("Authorization") != "Bearer gateway-cmid-fixture" ||
			r.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Error("gateway sent an unexpected proxy request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		request := new(tracev1.ExportTraceServiceRequest)
		if err != nil || proto.Unmarshal(raw, request) != nil {
			t.Error("gateway sent invalid OTLP protobuf")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case requests <- request:
		default:
			t.Error("gateway duplicated an AO request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		spans := traceRequestSpans(request)
		if len(spans) == 1 && protoAttribute(spans[0].GetAttributes(), "galileo.span.kind") != "control" {
			response := parentResponse
			if activityParent != "" && fmt.Sprintf("%x", spans[0].GetSpanId()) == activityParent {
				response = replacementResponse
			}
			switch response {
			case pendingAOActivityResponse:
				select {
				case <-ackParent:
				case <-r.Context().Done():
					return
				}
			case http.StatusBadRequest, http.StatusNoContent:
				w.WriteHeader(response)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"valid":%d}`, len(spans))
	}))
	if remote {
		proxy.TLS = &tls.Config{Certificates: []tls.Certificate{managedAOProxyTestCertificate(t)}}
		proxy.StartTLS()
	} else {
		proxy.Start()
	}
	t.Cleanup(proxy.Close)

	cfg := &config.Config{DeploymentMode: "managed_enterprise"}
	cfg.CiscoAIDefense.Endpoint = "https://inspect.example.cisco.com"
	origin := proxy.URL
	if remote {
		origin = "https://" + managedAOTestHostname
	}
	cfg.CiscoAIDefense.SetAOProxyEndpoint(origin)
	cfg.CiscoAIDefense.SetAIDefenseGeneration(config.AIDefenseGeneration2)
	off := false
	directory := t.TempDir()
	plan, err := config.CompileObservabilityV8(&config.ObservabilityV8Source{
		Local:       config.ObservabilityV8LocalSource{Path: filepath.Join(directory, "audit.db"), JudgeBodiesPath: filepath.Join(directory, "judge-bodies.db")},
		TracePolicy: config.ObservabilityV8TracePolicySource{Sampler: sampler},
		Buckets: map[observability.Bucket]config.ObservabilityV8BucketPolicySource{
			observability.BucketAgentLifecycle:      {Collect: config.ObservabilityV8CollectSource{Traces: &off}},
			observability.BucketToolActivity:        {Collect: config.ObservabilityV8CollectSource{Traces: &off}},
			observability.BucketModelIO:             {Collect: config.ObservabilityV8CollectSource{Traces: &collectActivity}},
			observability.BucketGuardrailEvaluation: {Collect: config.ObservabilityV8CollectSource{Traces: &off}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	plan, err = config.WithObservabilityV8ManagedAO(plan, cfg)
	if err != nil {
		t.Fatal(err)
	}
	factory := newTestFactory(t, io.Discard, nil, nil, net.Dialer{}, nil)
	factory.secureClient = true
	factory.managedService = true
	factory.managedProvider = managedaid.ProviderResolverFunc(func(context.Context) (cloudreg.Provider, error) {
		return managedAOTestCMID{}, nil
	})
	if remote {
		network := managedAOTestNetwork{proxy: proxy.Listener.Addr().String()}
		factory.dialer, factory.resolver = network, network
	}

	manager := generationOTLPManager(t, factory, plan)
	provider, lease := compositeProviderFromManager(t, manager)
	defer lease.Release()
	const project = "anthropic.claude-code"
	const id = "urn:cisco:defenseclaw:v1:cmid:Device-A:product:" + project
	activityEnabled := collectActivity && sampler != "always_off"
	export := func(record observability.Record) {
		t.Helper()
		result, err := provider.ImportV8CanonicalSpan(record)
		if err != nil || result.Delivered != 1 || result.Failed != 0 {
			t.Fatalf("managed AO fan-out for %s: %+v (%v)", record.EventName(), result, err)
		}
	}
	readRequest := func() *tracev1.ExportTraceServiceRequest {
		t.Helper()
		select {
		case request := <-requests:
			return request
		case <-time.After(10 * time.Second):
			t.Fatal("managed AO dispatcher did not send without a flush")
			return nil
		}
	}
	var received []*tracev1.ExportTraceServiceRequest
	if activityEnabled {
		export(generatedModelChatRecordWithAO(t, provider, observability.Present(id), observability.Present(project), aoTestOperationSpanID, activityParent))
		received = append(received, readRequest())
		if parentResponse != pendingAOActivityResponse {
			drainGeneratedProvider(t, lease)
		}
		if parentResponse == http.StatusNoContent {
			// Missing acknowledgements can be retried. Drain the identical
			// activity attempts before sending the control span.
			for len(requests) > 0 {
				if retry := <-requests; !proto.Equal(retry, received[0]) {
					t.Fatal("activity retry changed the OTLP request")
				}
			}
		}
		if activityParent != "" {
			export(generatedModelChatRecordWithAO(t, provider, observability.Present(id), observability.Present(project), activityParent, ""))
			received = append(received, readRequest())
			drainGeneratedProvider(t, lease)
		}
	}
	matchingActivity := activityEnabled && parentID == aoTestOperationSpanID
	hasActivityParent := matchingActivity && parentResponse == http.StatusOK &&
		(activityParent == "" || replacementResponse == http.StatusOK)
	target := "tool_call"
	minimalName, minimalOperation, minimalAttrs := "execute_tool read_file", "execute_tool", 4
	if matchingActivity {
		target = "completion"
		minimalName, minimalOperation, minimalAttrs = "chat", "chat", 3
	}
	export(generatedAOControlRecord(t, provider, id, project, target, parentID))
	received = append(received, readRequest())
	releaseParent()
	drainGeneratedProvider(t, lease)
	if len(requests) != 0 {
		t.Fatal("unexpected extra AO export")
	}

	activitySeen, controlSeen := false, false
	for _, request := range received {
		spans := traceRequestSpans(request)
		if len(request.GetResourceSpans()) != 1 {
			t.Fatal("expected one AO resource per request")
		}
		attributes := request.GetResourceSpans()[0].GetResource().GetAttributes()
		if protoAttribute(attributes, "splunk_ao.project.name") != project ||
			protoAttribute(attributes, "splunk_ao.logstream.name") != "default" {
			t.Fatal("gateway export did not set the approved project and stream on the resource")
		}
		hasInspectionParent := len(spans) == 2
		if hasInspectionParent {
			parent, control := spans[0], spans[1]
			if len(parent.GetParentSpanId()) != 0 || len(parent.GetSpanId()) != 8 ||
				bytes.Equal(parent.GetSpanId(), control.GetSpanId()) ||
				!bytes.Equal(parent.GetTraceId(), control.GetTraceId()) ||
				!bytes.Equal(parent.GetSpanId(), control.GetParentSpanId()) {
				t.Fatal("the control span must reference the co-exported parent on its original trace")
			}
			if parent.GetName() != minimalName ||
				protoAttribute(parent.GetAttributes(), "gen_ai.operation.name") != minimalOperation ||
				protoAttribute(parent.GetAttributes(), "agent_surface_id") != id ||
				len(parent.GetAttributes()) != minimalAttrs || len(parent.GetEvents()) != 0 || len(parent.GetLinks()) != 0 {
				t.Fatalf("the minimal parent must contain only the attempted operation's metadata: %v", parent)
			}
			if matchingActivity && bytes.Equal(parent.GetSpanId(), traceRequestSpans(received[0])[0].GetSpanId()) {
				t.Fatal("an unacknowledged activity span was reused as the inspection parent")
			}
			spans = spans[1:]
		}
		if len(spans) != 1 {
			t.Fatal("expected one original span per request")
		}
		span := spans[0]
		if protoAttribute(span.Attributes, "galileo.span.kind") == "control" {
			if want := !hasActivityParent; hasInspectionParent != want {
				t.Fatalf("control has co-exported inspection parent=%t, want %t", hasInspectionParent, want)
			}
			if !hasInspectionParent {
				parent := traceRequestSpans(received[0])[0]
				if !bytes.Equal(parent.GetTraceId(), span.GetTraceId()) ||
					!bytes.Equal(parent.GetParentSpanId(), span.GetParentSpanId()) {
					t.Fatal("control span and its protected operation must have the same trace and parent IDs")
				}
			}
			if target == "completion" &&
				(protoAttribute(span.Attributes, "agent_control.destination_llm.name") != "gpt-xor" ||
					protoAttribute(span.Attributes, "agent_control.control_name") != "gpt-xor") {
				t.Fatal("control did not report the inspected model")
			}
			controlSeen = protoAttribute(span.Attributes, "agent_control.agent_surface_id") == id &&
				protoAttribute(span.Attributes, "agent_control.outcome") == "BLOCK"
		} else {
			if hasInspectionParent {
				t.Fatal("the activity export must not include an inspection parent")
			}
			activitySeen = protoAttribute(span.Attributes, "agent_surface_id") == id
		}
	}
	if activitySeen != activityEnabled || !controlSeen {
		t.Fatalf("unexpected AO spans for product surface: activity=%t control=%t", activitySeen, controlSeen)
	}
}

func managedAOProxyTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{managedAOTestHostname},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	x509.SetFallbackRoots(roots)
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}
}

type managedAOTestNetwork struct{ proxy string }

func (managedAOTestNetwork) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if host != managedAOTestHostname {
		return nil, errors.New("unexpected managed AO test hostname")
	}
	// Only the fake dialer below can use this address. Validation must
	// still go through the gateway's normal public-address policy.
	return []net.IPAddr{{IP: net.IPv4(8, 8, 8, 8)}}, nil
}

func (network managedAOTestNetwork) DialContext(ctx context.Context, protocol, address string) (net.Conn, error) {
	if address != "8.8.8.8:443" {
		return nil, errors.New("unexpected managed AO test address")
	}
	return (&net.Dialer{}).DialContext(ctx, protocol, network.proxy)
}

type managedAOTestCMID struct{}

func (managedAOTestCMID) Token(context.Context) (string, error) { return "gateway-cmid-fixture", nil }
func (managedAOTestCMID) Refresh(context.Context) error         { return nil }
func (managedAOTestCMID) Invalidate()                           {}

func generatedAOControlRecord(t *testing.T, provider *telemetry.Provider, id, project, target, parentID string) observability.Record {
	t.Helper()
	digest, generation, _ := provider.V8PlanBinding()
	builder, err := observability.NewFamilyBuilder(observability.ClockFunc(time.Now), observability.TimeOrderedOccurrenceIDs)
	if err != nil {
		t.Fatal(err)
	}
	input := observability.SpanGuardrailApplyInput{
		Envelope: observability.FamilyEnvelopeInput{
			Source: observability.SourceGateway, Action: "inspect",
			Correlation: observability.Correlation{TraceID: "1234567890abcdef1234567890abcdef", SpanID: "2234567890abcdef"},
			Provenance: observability.FamilyProvenanceInput{
				Producer: observability.ManagedAOInspectionProducer, BinaryVersion: "generation-test",
				ConfigGeneration: int64(generation), ConfigDigest: digest,
			},
		},
		Outcome: observability.OutcomeBlocked, Kind: "INTERNAL", Status: observability.NewTraceStatusOK(),
		StartTimeUnixNano: 1_783_278_200_000_000_000, EndTimeUnixNano: 1_783_278_200_100_000_000,
		Resource:            observability.TraceResourceInput{SchemaURL: "https://opentelemetry.io/schemas/1.42.0"},
		ResourceServiceName: "defenseclaw", ResourceServiceNamespace: "cisco.ai-defense",
		ResourceServiceInstanceID: "instance-xor", ResourceDefenseClawInstanceID: "instance-xor",
		ResourceDeploymentEnvironmentName: "test", AgentSurfaceID: observability.Present(id),
		ProjectName: observability.Present(project), DefenseClawGuardrailName: "inspection",
		DefenseClawGuardrailTargetType:      target,
		DefenseClawGuardrailEffectiveAction: observability.Present("block"),
		ConditionOperationTerminal:          true,
	}
	if target == "tool_call" {
		input.GenAIToolName = observability.Present("read_file")
		input.DefenseClawGuardrailTargetRef = observability.Present("read_file")
	} else if target == "completion" {
		input.DefenseClawGuardrailTargetRef = observability.Present("gpt-xor")
	}
	if parentID != "" {
		input.ParentSpanID = observability.Present(parentID)
		link, err := observability.NewSpanGuardrailApplyDerivedFromLink(observability.SpanGuardrailApplyDerivedFromLinkInput{
			TraceID: input.Envelope.Correlation.TraceID, SpanID: parentID,
		})
		if err != nil {
			t.Fatal(err)
		}
		input.Links = []observability.TraceLinkInput{link}
	}
	record, err := builder.BuildSpanGuardrailApply(input)
	if err != nil {
		t.Fatal(err)
	}
	return record
}
