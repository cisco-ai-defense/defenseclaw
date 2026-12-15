// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/pipeline"
	observabilityredaction "github.com/defenseclaw/defenseclaw/internal/observability/redaction"
	"github.com/defenseclaw/defenseclaw/internal/observability/router"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
	"github.com/defenseclaw/defenseclaw/internal/telemetry"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

type endpointInventoryCapture struct {
	mu      sync.Mutex
	records []observability.Record
}

type endpointInventoryPluginConnector struct {
	name        string
	description string
}

func (connector *endpointInventoryPluginConnector) Name() string { return connector.name }
func (connector *endpointInventoryPluginConnector) Description() string {
	return connector.description
}
func (*endpointInventoryPluginConnector) ToolInspectionMode() connector.ToolInspectionMode {
	return connector.ToolModeBoth
}
func (*endpointInventoryPluginConnector) SubprocessPolicy() connector.SubprocessPolicy {
	return connector.SubprocessNone
}
func (*endpointInventoryPluginConnector) Setup(context.Context, connector.SetupOpts) error {
	return nil
}
func (*endpointInventoryPluginConnector) Teardown(context.Context, connector.SetupOpts) error {
	return nil
}
func (*endpointInventoryPluginConnector) Authenticate(*http.Request) bool { return false }
func (*endpointInventoryPluginConnector) Route(
	*http.Request, []byte,
) (*connector.ConnectorSignals, error) {
	return &connector.ConnectorSignals{}, nil
}
func (*endpointInventoryPluginConnector) SetCredentials(string) {}
func (*endpointInventoryPluginConnector) VerifyClean(connector.SetupOpts) error {
	return nil
}

func (capture *endpointInventoryCapture) Emit(
	_ context.Context,
	_ router.Metadata,
	build observabilityruntime.EmitBuilder,
) (pipeline.LocalLogOutcome, error) {
	record, err := build(observabilityruntime.EmitContext{}, router.AdmissionOrdinary)
	if err == nil {
		capture.mu.Lock()
		capture.records = append(capture.records, record)
		capture.mu.Unlock()
	}
	return pipeline.LocalLogOutcome{}, err
}

func (capture *endpointInventoryCapture) snapshot() []observability.Record {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return append([]observability.Record(nil), capture.records...)
}

func (*endpointInventoryCapture) RecordGeneratedMetric(
	context.Context,
	observability.EventName,
	observabilityruntime.GeneratedMetricBuilder,
) (telemetry.V8MetricRecordResult, error) {
	return telemetry.V8MetricRecordResult{}, nil
}

func (*endpointInventoryCapture) StartAIDiscoveryTrace(
	ctx context.Context,
	_ observability.SpanAIDiscoveryInput,
) (context.Context, *observabilityruntime.AIDiscoveryTrace, error) {
	return ctx, nil, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
}

// withManagedEnterprise flips the process-wide managed gate for a serial test
// and restores it afterwards.
func withManagedEnterprise(t *testing.T, on bool) {
	t.Helper()
	previous := ManagedEnterpriseActive()
	SetManagedEnterpriseActive(on)
	t.Cleanup(func() { SetManagedEnterpriseActive(previous) })
}

func withUserEmailCollection(t *testing.T, on bool) {
	t.Helper()
	previous := UserEmailCollectionEnabled()
	SetUserEmailCollectionEnabled(on)
	t.Cleanup(func() { SetUserEmailCollectionEnabled(previous) })
}

func TestEmitManagedAgentInventoryUsesCompleteCanonicalSafeSnapshot(t *testing.T) {
	withManagedEnterprise(t, true)
	capture := &endpointInventoryCapture{}
	api := &APIServer{
		connectorRegistry: connector.NewDefaultRegistry(),
		observabilityV8:   capture,
	}
	report := &agentDiscoveryReport{
		Source: " CLI ", ScannedAt: "2026-07-11T00:00:00.000Z",
		Agents: map[string]agentDiscoverySignal{
			" Cursor ": {
				Installed: true, HasConfig: true, ConfigBasename: "config.json",
				ConfigPathHash: "sha256:" + strings.Repeat("a", 64),
				HasBinary:      true, BinaryBasename: "cursor",
				BinaryPathHash: "sha256:" + strings.Repeat("b", 64),
				Version:        "cursor 1.2.3", VersionProbeStatus: "ok",
			},
			"codex": {Installed: false, VersionProbeStatus: "not_probed"},
		},
	}
	if dropped, err := api.validateAgentDiscoveryReport(report); err != nil || len(dropped) != 0 {
		t.Fatalf("validate managed agent inventory dropped=%v err=%v", dropped, err)
	}
	if err := api.emitManagedAgentInventory(t.Context(), report, 1, false); err != nil {
		t.Fatal(err)
	}

	records := capture.snapshot()
	if len(records) != 3 {
		t.Fatalf("managed agent inventory records=%d, want summary + two agents", len(records))
	}
	components := map[string]map[string]any{}
	var summary map[string]any
	for _, record := range records {
		if record.Bucket() != observability.BucketAIDiscovery ||
			record.Action() != string(config.ObservabilityV8ManagedAgentInventoryAction) {
			t.Fatalf("managed agent inventory identity=(%q,%q,%q)", record.Bucket(), record.EventName(), record.Action())
		}
		body, ok := record.Body()
		if !ok {
			t.Fatalf("record %s has no body", record.EventName())
		}
		bodyMap, err := body.Object()
		if err != nil {
			t.Fatal(err)
		}
		switch record.EventName() {
		case "ai.discovery.completed":
			summary = bodyMap
			if got := bodyMap[observability.TelemetryAttributeDefenseClawAIDiscoverySource]; got != "cli" {
				t.Fatalf("summary source=%v", got)
			}
			if got := bodyMap[observability.TelemetryAttributeDefenseClawAgentDiscoveryScannedAt]; got != "2026-07-11T00:00:00Z" {
				t.Fatalf("summary scanned_at=%v", got)
			}
			if canonicalInt64(t, bodyMap[observability.TelemetryAttributeDefenseClawAIDiscoverySignalsTotal]) != 2 ||
				canonicalInt64(t, bodyMap[observability.TelemetryAttributeDefenseClawAIDiscoveryActiveSignals]) != 1 {
				t.Fatalf("summary counts=%#v", bodyMap)
			}
		case "ai_component.observed":
			name, _ := bodyMap[observability.TelemetryAttributeDefenseClawAgentDiscoveryConnector].(string)
			if got := bodyMap[observability.TelemetryAttributeDefenseClawAIDiscoverySource]; got != "cli" {
				t.Fatalf("agent component source=%v", got)
			}
			if got := bodyMap[observability.TelemetryAttributeDefenseClawAgentDiscoveryScannedAt]; got != "2026-07-11T00:00:00Z" {
				t.Fatalf("agent component scanned_at=%v", got)
			}
			components[name] = bodyMap
		default:
			t.Fatalf("unexpected managed agent inventory family %q", record.EventName())
		}
	}
	if summary == nil {
		t.Fatal("managed agent inventory summary is missing")
	}
	agentIdentifiers := canonicalObjectArray(
		t, summary[observability.TelemetryAttributeDefenseClawInventoryAgentIdentifiers],
	)
	agentMetadata := canonicalObjectArray(
		t, summary[observability.TelemetryAttributeDefenseClawInventoryAgentMetadata],
	)
	if len(agentIdentifiers) != 2 || len(agentMetadata) != 2 ||
		agentIdentifiers[0]["name"] != "codex" || agentIdentifiers[1]["name"] != "cursor" ||
		agentMetadata[0]["installed"] != false || agentMetadata[1]["installed"] != true {
		t.Fatalf("managed agent carrier identifiers=%#v metadata=%#v", agentIdentifiers, agentMetadata)
	}
	cursor := components["cursor"]
	if cursor == nil ||
		cursor[observability.TelemetryAttributeDefenseClawAIComponentType] != "coding_agent" ||
		cursor[observability.TelemetryAttributeDefenseClawAgentDiscoveryInstalled] != true ||
		cursor[observability.TelemetryAttributeDefenseClawAgentDiscoveryHasConfig] != true ||
		cursor[observability.TelemetryAttributeDefenseClawAgentDiscoveryConfigBasename] != "config.json" ||
		cursor[observability.TelemetryAttributeDefenseClawAgentDiscoveryConfigPathHash] != "sha256:"+strings.Repeat("a", 64) ||
		cursor[observability.TelemetryAttributeDefenseClawAgentDiscoveryHasBinary] != true ||
		cursor[observability.TelemetryAttributeDefenseClawAgentDiscoveryBinaryBasename] != "cursor" ||
		cursor[observability.TelemetryAttributeDefenseClawAgentDiscoveryBinaryPathHash] != "sha256:"+strings.Repeat("b", 64) ||
		cursor[observability.TelemetryAttributeDefenseClawAgentDiscoveryVersion] != "cursor 1.2.3" ||
		cursor[observability.TelemetryAttributeDefenseClawAgentDiscoveryProbeStatus] != "ok" {
		t.Fatalf("cursor managed inventory row=%#v", cursor)
	}
	if codex := components["codex"]; codex == nil ||
		codex[observability.TelemetryAttributeDefenseClawAgentDiscoveryInstalled] != false ||
		codex[observability.TelemetryAttributeDefenseClawAgentDiscoveryProbeStatus] != "not_probed" {
		t.Fatalf("codex managed inventory row=%#v", codex)
	}
	encoded, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"/Users/", `C:\\Users\\`, "config_path\"", "binary_path\""} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("managed agent inventory leaked raw path field/material %q: %s", forbidden, encoded)
		}
	}
}

// Outside Secure Client the agent inventory goes to the operator's own
// destinations under agent_inventory.
func TestEmitAgentInventoryOutsideSecureClientUsesTheOperatorAction(t *testing.T) {
	withManagedEnterprise(t, false)
	capture := &endpointInventoryCapture{}
	cfg := &config.Config{}
	cfg.AIDiscovery.Enabled = true
	api := &APIServer{observabilityV8: capture, scannerCfg: cfg}
	if err := api.emitManagedAgentInventory(t.Context(), &agentDiscoveryReport{
		Source: "cli", ScannedAt: "2026-07-11T00:00:00Z",
		Agents: map[string]agentDiscoverySignal{"codex": {Installed: true}},
	}, 1, false); err != nil {
		t.Fatal(err)
	}
	records := capture.snapshot()
	if len(records) == 0 {
		t.Fatal("no agent inventory outside Secure Client")
	}
	for _, record := range records {
		if record.Action() != "agent_inventory" {
			t.Fatalf("agent inventory action = %q, want agent_inventory", record.Action())
		}
	}
}

func TestInventorySnapshotCompleteEmptyCarriesTypedEmptyArrays(t *testing.T) {
	tests := []struct {
		name      string
		action    observability.ProducerKey
		source    string
		record    observability.Source
		fields    []string
		scannedAt string
		phase     string
		detector  string
	}{
		{
			name: "connector", action: config.ObservabilityV8ManagedConnectorInventoryAction,
			source: endpointConnectorInventorySource, record: observability.SourceSystem,
			fields: []string{
				observability.TelemetryAttributeDefenseClawInventoryConnectorIdentifiers,
				observability.TelemetryAttributeDefenseClawInventoryConnectorMetadata,
				observability.TelemetryAttributeDefenseClawInventoryConnectorContent,
			},
			phase: "endpoint_inventory", detector: endpointInventoryDetector,
		},
		{
			name: "mcp", action: config.ObservabilityV8ManagedMCPInventoryAction,
			source: endpointMCPInventorySource, record: observability.SourceSystem,
			fields: []string{
				observability.TelemetryAttributeDefenseClawInventoryMcpIdentifiers,
				observability.TelemetryAttributeDefenseClawInventoryMcpMetadata,
			},
			phase: "endpoint_inventory", detector: endpointInventoryDetector,
		},
		{
			name: "agent", action: config.ObservabilityV8ManagedAgentInventoryAction,
			source: "cli", record: observability.SourceCLI,
			fields: []string{
				observability.TelemetryAttributeDefenseClawInventoryAgentIdentifiers,
				observability.TelemetryAttributeDefenseClawInventoryAgentMetadata,
			},
			scannedAt: "2026-07-11T00:00:00Z", phase: "agent_inventory",
			detector: managedAgentInventoryDetector,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			capture := &endpointInventoryCapture{}
			if err := emitInventorySnapshot(
				t.Context(), capture, test.source, test.scannedAt, nil, false,
				test.record, test.action, test.phase, test.detector,
				endpointInventoryCycle{},
			); err != nil {
				t.Fatal(err)
			}
			records := capture.snapshot()
			if len(records) != 1 || records[0].EventName() != "ai.discovery.completed" ||
				records[0].Outcome() != observability.OutcomeCompleted ||
				records[0].Action() != string(test.action) {
				t.Fatalf("complete empty %s records=%+v", test.name, records)
			}
			body := canonicalBody(t, records[0])
			if got := canonicalInt64(t, body[observability.TelemetryAttributeDefenseClawAIDiscoverySignalsTotal]); got != 0 {
				t.Fatalf("complete empty %s count=%d", test.name, got)
			}
			for _, field := range test.fields {
				if items := canonicalObjectArray(t, body[field]); len(items) != 0 {
					t.Fatalf("complete empty %s field %s=%#v", test.name, field, items)
				}
			}
		})
	}
}

func TestConnectorInventoryCarrierIsDeterministicallyAligned(t *testing.T) {
	components := []endpointInventoryComponent{
		connectorInventoryTestComponent("zeta", "plugin", "both", "none", "zeta description"),
		connectorInventoryTestComponent("alpha", "built-in", "pre-execution", "sandbox", "alpha description"),
		connectorInventoryTestComponent("middle", "built-in", "response-scan", "shims", "middle description"),
	}
	emit := func(input []endpointInventoryComponent) map[string]any {
		capture := &endpointInventoryCapture{}
		if err := emitEndpointInventorySnapshot(
			t.Context(), capture, endpointConnectorInventorySource, input, false,
			config.ObservabilityV8ManagedConnectorInventoryAction, endpointInventoryCycle{},
		); err != nil {
			t.Fatal(err)
		}
		return canonicalBody(t, capture.snapshot()[0])
	}
	forward := emit(components)
	reversed := append([]endpointInventoryComponent(nil), components...)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	backward := emit(reversed)
	fields := []string{
		observability.TelemetryAttributeDefenseClawInventoryConnectorIdentifiers,
		observability.TelemetryAttributeDefenseClawInventoryConnectorMetadata,
		observability.TelemetryAttributeDefenseClawInventoryConnectorContent,
	}
	for _, field := range fields {
		if !reflect.DeepEqual(forward[field], backward[field]) {
			t.Fatalf("deterministic connector carrier field %s differs: %#v / %#v", field, forward[field], backward[field])
		}
	}
	identifiers := canonicalObjectArray(t, forward[fields[0]])
	metadata := canonicalObjectArray(t, forward[fields[1]])
	content := canonicalObjectArray(t, forward[fields[2]])
	if got := []any{identifiers[0]["name"], identifiers[1]["name"], identifiers[2]["name"]}; !reflect.DeepEqual(got, []any{"alpha", "middle", "zeta"}) {
		t.Fatalf("connector carrier order=%v", got)
	}
	if metadata[0]["source"] != "built-in" || metadata[1]["tool_inspection_mode"] != "response-scan" ||
		metadata[2]["source"] != "plugin" || content[0]["description"] != "alpha description" ||
		content[2]["description"] != "zeta description" {
		t.Fatalf("connector carrier sections lost index alignment identifiers=%#v metadata=%#v content=%#v", identifiers, metadata, content)
	}
}

func TestManagedInventoryCarrierBoundsFailClosedWithoutTruncation(t *testing.T) {
	tests := []struct {
		name       string
		action     observability.ProducerKey
		source     string
		limit      int
		carrierKey string
		component  func(int) endpointInventoryComponent
	}{
		{
			name: "connector", action: config.ObservabilityV8ManagedConnectorInventoryAction,
			source: endpointConnectorInventorySource, limit: maxManagedConnectorInventory,
			carrierKey: observability.TelemetryAttributeDefenseClawInventoryConnectorIdentifiers,
			component: func(index int) endpointInventoryComponent {
				return connectorInventoryTestComponent(
					fmt.Sprintf("connector-%03d", index), "built-in", "both", "none", "",
				)
			},
		},
		{
			name: "mcp", action: config.ObservabilityV8ManagedMCPInventoryAction,
			source: endpointMCPInventorySource, limit: maxManagedMCPInventory,
			carrierKey: observability.TelemetryAttributeDefenseClawInventoryMcpIdentifiers,
			component: func(index int) endpointInventoryComponent {
				disabled := index%2 == 0
				name := fmt.Sprintf("mcp-%03d", index)
				return endpointInventoryComponent{
					id: endpointInventoryComponentID("mcp", name), componentType: "mcp_server",
					signal: "mcp_server_configured", product: name, itemName: name,
					active: !disabled, mcpTransport: "stdio", mcpCommandBasename: "mcp-server",
					mcpDisabled: &disabled,
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			components := make([]endpointInventoryComponent, 0, test.limit+1)
			for index := 0; index < test.limit+1; index++ {
				components = append(components, test.component(index))
			}
			exact := &endpointInventoryCapture{}
			if err := emitEndpointInventorySnapshot(
				t.Context(), exact, test.source, components[:test.limit], false, test.action,
				endpointInventoryCycle{},
			); err != nil {
				t.Fatal(err)
			}
			exactRecords := exact.snapshot()
			exactBody := canonicalBody(t, exactRecords[0])
			if exactRecords[0].Action() != string(test.action) ||
				exactRecords[0].Outcome() != observability.OutcomeCompleted ||
				len(canonicalObjectArray(t, exactBody[test.carrierKey])) != test.limit {
				t.Fatalf("exact %s bound summary action/outcome/body=%q/%q/%#v", test.name, exactRecords[0].Action(), exactRecords[0].Outcome(), exactBody)
			}

			overflow := &endpointInventoryCapture{}
			if err := emitEndpointInventorySnapshot(
				t.Context(), overflow, test.source, components, false, test.action,
				endpointInventoryCycle{},
			); err != nil {
				t.Fatal(err)
			}
			overflowRecords := overflow.snapshot()
			overflowBody := canonicalBody(t, overflowRecords[0])
			if got := canonicalInt64(t, overflowBody[observability.TelemetryAttributeDefenseClawAIDiscoverySignalsTotal]); got != int64(test.limit+1) {
				t.Fatalf("overflow %s count=%d want=%d", test.name, got, test.limit+1)
			}
			if overflowRecords[0].Action() != string(config.ObservabilityV8LocalInventoryDiagnosticAction) ||
				overflowRecords[0].Outcome() != observability.OutcomePartial {
				t.Fatalf("overflow %s summary action/outcome=%q/%q", test.name, overflowRecords[0].Action(), overflowRecords[0].Outcome())
			}
			if _, present := overflowBody[test.carrierKey]; present {
				t.Fatalf("overflow %s emitted truncated authoritative carrier: %#v", test.name, overflowBody[test.carrierKey])
			}
			for _, record := range overflowRecords {
				if record.Action() != string(config.ObservabilityV8LocalInventoryDiagnosticAction) {
					t.Fatalf("overflow %s escaped managed action on %s: %q", test.name, record.EventName(), record.Action())
				}
			}
		})
	}
}

func connectorInventoryTestComponent(
	name, source, toolMode, subprocessPolicy, description string,
) endpointInventoryComponent {
	return endpointInventoryComponent{
		id: endpointInventoryComponentID("connector", name), componentType: "supported_connector",
		signal: "supported_connector", product: name, itemName: name, itemDescription: description,
		active: true, connectorSource: source, connectorToolInspectionMode: toolMode,
		connectorSubprocessPolicy: subprocessPolicy,
	}
}

func canonicalBody(t *testing.T, record observability.Record) map[string]any {
	t.Helper()
	body, present := record.Body()
	if !present {
		t.Fatalf("record %s has no canonical body", record.EventName())
	}
	object, err := body.Object()
	if err != nil {
		t.Fatal(err)
	}
	return object
}

func TestManagedInventoryRoutingExcludesOperatorDestinations(t *testing.T) {
	disabled := false
	base, err := config.CompileObservabilityV8(&config.ObservabilityV8Source{
		Buckets: map[observability.Bucket]config.ObservabilityV8BucketPolicySource{
			observability.BucketAIDiscovery: {
				Collect: config.ObservabilityV8CollectSource{Logs: &disabled},
			},
		},
		Destinations: []config.ObservabilityV8DestinationSource{{
			Name: "operator-console", Kind: config.ObservabilityV8DestinationConsole,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := config.WithObservabilityV8ManagedAIDDestination(
		base,
		config.ObservabilityV8ManagedAIDOptions{
			DeploymentMode: "managed_enterprise", Endpoint: "https://aid.example.test",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	evaluator, err := router.New(plan)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := router.NewClassifiedLogMetadata(
		observability.ProducerGatewayEvent,
		observability.ProducerKey("ai_discovery"),
		observability.ClassificationContext{
			Bucket: observability.BucketAIDiscovery, EventName: "ai.discovery.completed", RawSeverity: "INFO",
		},
		observability.SourceCLI,
		"",
		config.ObservabilityV8ManagedAgentInventoryAction,
	)
	if err != nil {
		t.Fatal(err)
	}
	result, err := evaluator.Evaluate(metadata, func(admission router.Admission) (observability.Record, error) {
		if admission != router.AdmissionOrdinary {
			t.Fatalf("managed inventory admission=%s", admission)
		}
		builder, buildErr := aiDiscoveryV8Builder()
		if buildErr != nil {
			return observability.Record{}, buildErr
		}
		return builder.BuildLogAIDiscoveryCompleted(observability.LogAIDiscoveryCompletedInput{
			Envelope: endpointInventoryEmitEnvelope(
				t.Context(), observabilityruntime.EmitContext{}, observability.SourceCLI,
				config.ObservabilityV8ManagedAgentInventoryAction, "agent_inventory",
			),
			Severity:                     observability.Present(observability.SeverityInfo),
			LogLevel:                     observability.Present(observability.LogLevelInfo),
			Outcome:                      observability.OutcomeCompleted,
			DefenseClawAIDiscoveryScanID: "agent-inventory-route-test",
			DefenseClawAIDiscoverySource: "cli", DefenseClawAIDiscoveryPrivacyMode: "enhanced",
			DefenseClawAIDiscoveryResult: "ok", DefenseClawAIDiscoveryDurationMs: 0,
			DefenseClawAIDiscoverySignalsTotal: 1, DefenseClawAIDiscoveryActiveSignals: 1,
			DefenseClawAIDiscoveryNewSignals: 0, DefenseClawAIDiscoveryChangedSignals: 0,
			DefenseClawAIDiscoveryGoneSignals: 0, DefenseClawAIDiscoveryFilesScanned: 0,
			DefenseClawAIDiscoveryDedupeSuppressed: 0, DefenseClawAIDiscoveryErrors: 0,
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	deliveries := result.Deliveries()
	if len(deliveries) != 2 {
		t.Fatalf("managed inventory deliveries=%+v, want local + managed", deliveries)
	}
	names := []string{deliveries[0].DestinationName, deliveries[1].DestinationName}
	sort.Strings(names)
	if strings.Join(names, ",") != strings.Join([]string{
		config.ObservabilityV8LocalDestinationName,
		config.ObservabilityV8ManagedAIDDestinationName,
	}, ",") {
		t.Fatalf("managed inventory destination names=%v", names)
	}
	for _, delivery := range deliveries {
		if delivery.DestinationName == "operator-console" {
			t.Fatalf("managed inventory escaped to operator destination: %+v", deliveries)
		}
	}
}

func TestManagedEndpointInventorySurvivesSourceDisabledAIDiscoveryLogs(t *testing.T) {
	withManagedEnterprise(t, true)
	runtime, path, adapter := newManagedAIDFailOpenRuntime(t)
	home := t.TempDir()
	codexHome := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(codexHome, "config.toml"), []byte(`
[mcp_servers.safe-mcp]
command = "managed-mcp-server"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODEX_HOME", codexHome)
	cfg := &config.Config{
		Claw:        config.ClawConfig{Mode: config.ClawMode("codex")},
		AIDiscovery: config.AIDiscoveryConfig{HomeDirs: []string{home}},
	}
	registry := connector.NewRegistry()
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{
		// Unknown plugins are deliberately not certified on Windows. Reuse a
		// supported connector identity in this empty test registry so the
		// cross-platform fixture exercises inventory routing, not presentation
		// filtering.
		name: "codex", description: "Managed connector",
	}); err != nil {
		t.Fatal(err)
	}
	if err := EmitEndpointInventory(
		t.Context(), cfg, registry, runtime,
	); err != nil {
		t.Fatal(err)
	}

	// Every configured user home's per-connector MCP fanout ships as an
	// additional summary under ObservabilityV8ManagedMCPInventoryAction so the
	// downstream inventory sees each (connector, server) pair with its parent
	// agent slug. This carries no v7 wrapper — the raw v8 body carries the
	// full item detail — so the test accepts the summary source loosely by
	// action, not by a fixed endpoint source string.
	wantSources := map[string]map[string]struct{}{
		string(config.ObservabilityV8ManagedConnectorInventoryAction): {endpointConnectorInventorySource: {}},
		string(config.ObservabilityV8ManagedMCPInventoryAction): {
			endpointMCPInventorySource:             {},
			"endpoint_per_connector_mcp_inventory": {},
		},
	}
	// Drain deliveries until every expected DISTINCT (action, source) pair
	// has landed. Per-item ai_component.observed records also flow through
	// the same adapter (one per connector row and one per MCP entry); we
	// ignore them here. Tracking by (action, source) rather than by count
	// catches a regression where the same summary ships three times while
	// another one is silently dropped.
	seenPairs := map[string]struct{}{}
	expectedPairs := map[string]struct{}{
		string(config.ObservabilityV8ManagedConnectorInventoryAction) + "\x00" + endpointConnectorInventorySource: {},
		string(config.ObservabilityV8ManagedMCPInventoryAction) + "\x00" + endpointMCPInventorySource:             {},
		string(config.ObservabilityV8ManagedMCPInventoryAction) + "\x00" + "endpoint_per_connector_mcp_inventory": {},
	}
	deadline := time.After(15 * time.Second)
drain:
	for {
		if len(seenPairs) == len(expectedPairs) {
			break drain
		}
		select {
		case item := <-adapter.delivered:
			if item.identity.Bucket != string(observability.BucketAIDiscovery) ||
				item.identity.Signal != string(observability.SignalLogs) {
				t.Fatalf("managed inventory delivery identity = %+v", item.identity)
			}
			if item.identity.EventName != "ai.discovery.completed" {
				continue
			}
			var wire map[string]any
			if err := json.Unmarshal(item.bytes, &wire); err != nil {
				t.Fatal(err)
			}
			action, _ := wire["action"].(string)
			validSources, ok := wantSources[action]
			if !ok {
				t.Fatalf("managed inventory action=%q", action)
			}
			body, ok := wire["body"].(map[string]any)
			if !ok {
				t.Fatalf("managed inventory body missing: %#v", wire)
			}
			gotSource, _ := body[observability.TelemetryAttributeDefenseClawAIDiscoverySource].(string)
			if _, ok := validSources[gotSource]; !ok {
				t.Fatalf("managed inventory body source=%q want one of %v", gotSource, validSources)
			}
			if action == string(config.ObservabilityV8ManagedConnectorInventoryAction) {
				if len(canonicalObjectArray(t, body[observability.TelemetryAttributeDefenseClawInventoryConnectorIdentifiers])) != 1 {
					t.Fatalf("managed connector atomic carrier=%#v", body)
				}
			} else if len(canonicalObjectArray(t, body[observability.TelemetryAttributeDefenseClawInventoryMcpIdentifiers])) < 1 {
				t.Fatalf("managed MCP atomic carrier=%#v", body)
			}
			key := action + "\x00" + gotSource
			if _, expected := expectedPairs[key]; !expected {
				t.Fatalf("unexpected managed inventory (action, source)=(%q, %q)", action, gotSource)
			}
			seenPairs[key] = struct{}{}
		case <-deadline:
			t.Fatalf("timed out; seen pairs=%v want=%v", seenPairs, expectedPairs)
		}
	}

	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var persisted int
	if err := database.QueryRow(`
		SELECT COUNT(*) FROM audit_events
		WHERE bucket = ? AND event_name = ?`,
		string(observability.BucketAIDiscovery), "ai.discovery.completed",
	).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	// Three managed inventory summaries: connector, aggregate MCP, and the
	// per-connector MCP fanout (each summary carries one atomic carrier plus
	// its projection under the managed action).
	if persisted != 3 {
		t.Fatalf("persisted managed inventory summaries = %d, want 3", persisted)
	}
	var inventoryRows int
	if err := database.QueryRow(`
		SELECT COUNT(*) FROM audit_events
		WHERE bucket = ? AND action IN (?, ?)`,
		string(observability.BucketAIDiscovery),
		string(config.ObservabilityV8ManagedConnectorInventoryAction),
		string(config.ObservabilityV8ManagedMCPInventoryAction),
	).Scan(&inventoryRows); err != nil {
		t.Fatal(err)
	}
	// Minimum floor is 3 summary carriers persisted twice each (raw +
	// managed-AID projection) = 6. Any per-item ai_component.observed rows
	// discovered from the daemon's own HOME (Pass 1 of perConnectorMCPEntries)
	// add on top; CI runs on an empty HOME so the floor is exact, but a
	// developer's workstation with a populated ~/.codex/config.toml et al.
	// will legitimately surface extras. Assert the floor rather than pin an
	// environment-dependent exact count.
	if inventoryRows < 6 {
		t.Fatalf("persisted managed endpoint inventory rows=%d, want >= 6", inventoryRows)
	}
}

func TestPerConnectorMCPInventoryMarksMalformedDaemonCodexConfigPartial(t *testing.T) {
	withManagedEnterprise(t, true)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	codexHome := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODEX_HOME", codexHome)
	path := filepath.Join(codexHome, "config.toml")
	if err := os.WriteFile(path, []byte("[mcp_servers"), 0o600); err != nil {
		t.Fatal(err)
	}
	registry := connector.NewRegistry()
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: "codex", description: "test"}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	rows, partial := perConnectorMCPEntriesWithStatus(cfg, registry)
	if !partial || len(rows) != 0 {
		t.Fatalf("malformed daemon Codex config: rows=%+v partial=%v", rows, partial)
	}
	workspace := t.TempDir()
	projectDir := filepath.Join(workspace, ".codex")
	if err := os.MkdirAll(projectDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectDir, "config.toml"), []byte("[mcp_servers.project]\ncommand = \"uvx\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Claw.WorkspaceDir = workspace
	rows, partial = perConnectorMCPEntriesWithStatus(cfg, registry)
	if !partial || len(rows) != 1 || rows[0].itemName != "project" {
		t.Fatalf("valid project entry with malformed user config: rows=%+v partial=%v", rows, partial)
	}
	cfg.Claw.WorkspaceDir = ""
	if err := os.WriteFile(path, []byte("[mcp_servers.notes]\ncommand = \"node\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rows, partial = perConnectorMCPEntriesWithStatus(cfg, registry)
	if partial || len(rows) != 1 || rows[0].itemName != "notes" {
		t.Fatalf("repaired daemon Codex config: rows=%+v partial=%v", rows, partial)
	}
}

func TestPerConnectorMCPInventoryScopesPartialStateByConnector(t *testing.T) {
	withManagedEnterprise(t, true)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CODEX_HOME", filepath.Join(t.TempDir(), ".codex"))
	originalClaudeConfigDir := os.Getenv("CLAUDE_CONFIG_DIR")
	t.Setenv("CLAUDE_CONFIG_DIR", originalClaudeConfigDir)
	if err := os.Unsetenv("CLAUDE_CONFIG_DIR"); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("[mcp_servers"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"mcpServers":{"notes":{"command":"npx"},"docs":{"type":"http","url":"https://example.com/private/path?token=secret"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	registry := connector.NewRegistry()
	for _, name := range []string{"codex", "claudecode"} {
		if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: name, description: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{
		AIDiscovery: config.AIDiscoveryConfig{HomeDirs: []string{home}},
		Gateway:     config.GatewayConfig{Token: "test-identity-key"},
	}
	rows, status := perConnectorMCPEntriesWithReadStatus(cfg, registry)
	if !status.partial {
		t.Fatal("malformed Codex config did not mark the aggregate inventory partial")
	}
	if _, ok := status.incompleteConnectors["codex"]; !ok {
		t.Fatalf("incomplete connectors=%v, want codex", status.incompleteConnectors)
	}
	if _, ok := status.incompleteConnectors["claudecode"]; ok {
		t.Fatalf("valid Claude config inherited Codex partial state: %v", status.incompleteConnectors)
	}
	if got := completeConnectorMCPEntriesFromPartial(rows, nil); len(got) != 0 {
		t.Fatalf("unattributed partial read exposed managed rows: %+v", got)
	}
	completeRows := completeConnectorMCPEntriesFromPartial(rows, status.incompleteConnectors)
	if len(completeRows) != 2 {
		t.Fatalf("complete Claude rows=%d, want 2: %+v", len(completeRows), completeRows)
	}
	for _, row := range completeRows {
		if row.agentConnector != "claudecode" {
			t.Fatalf("incomplete connector escaped managed subset: %+v", row)
		}
	}
	var tools mcpToolInventory
	tools.refreshCompleteParents(rows, status.incompleteConnectors)
	if parent, recorded := tools.recordObserved("claudecode", "notes", "search", time.Now()); !recorded || parent == "" {
		t.Fatalf("complete Claude inventory did not establish its parent: parent=%q recorded=%v rows=%+v", parent, recorded, rows)
	}
	capture := &endpointInventoryCapture{}
	if err := emitEndpointInventory(t.Context(), cfg, registry, capture, false, nil, nil, &tools); err != nil {
		t.Fatal(err)
	}
	managedServer := false
	observedTool := false
	for _, record := range capture.snapshot() {
		if record.Action() != string(config.ObservabilityV8ManagedMCPInventoryAction) ||
			record.EventName() != "ai_component.observed" {
			continue
		}
		body, ok := record.Body()
		if !ok {
			continue
		}
		fields, err := body.Object()
		if err != nil {
			t.Fatal(err)
		}
		source, _ := fields[observability.TelemetryAttributeDefenseClawAIDiscoverySource].(string)
		itemName, _ := fields[observability.TelemetryAttributeDefenseClawInventoryItemName].(string)
		switch {
		case source == "endpoint_per_connector_mcp_inventory" && itemName == "docs":
			managedServer = true
			if got := fields[observability.TelemetryAttributeDefenseClawInventoryMcpServerURL]; got != "https://example.com" {
				t.Fatalf("managed Claude server URL=%v, want redacted origin", got)
			}
			encoded, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(encoded, []byte("token")) || bytes.Contains(encoded, []byte("secret")) || bytes.Contains(encoded, []byte("private/path")) {
				t.Fatalf("managed Claude server leaked URL path or query: %s", encoded)
			}
		case source == "endpoint_mcp_observed_tool_inventory" && itemName == "search":
			observedTool = true
		}
	}
	if !managedServer {
		t.Error("unrelated malformed Codex config suppressed managed Claude native-server inventory")
	}
	if !observedTool {
		t.Error("unrelated malformed Codex config suppressed managed Claude observed-tool inventory")
	}
}

func TestPreferNativeMCPInventory(t *testing.T) {
	disabled := false
	discovered := []endpointInventoryComponent{
		{id: "shared", itemName: "thin-duplicate"},
		{id: "discovery-only", itemName: "discovery-only"},
	}
	native := []endpointInventoryComponent{
		{id: "shared", componentType: "mcp_server", itemName: "rich-native", mcpTransport: "stdio", mcpDisabled: &disabled},
		{id: "native-only", componentType: "mcp_server", itemName: "native-only", mcpTransport: "http", mcpDisabled: &disabled},
	}

	complete := preferNativeMCPInventory(discovered, native, false)
	if len(complete) != 1 || complete[0].id != "discovery-only" {
		t.Fatalf("complete native scan did not suppress only the duplicate: %+v", complete)
	}

	partial := preferNativeMCPInventory(discovered, native, true)
	if !reflect.DeepEqual(partial, discovered) {
		t.Fatalf("partial native scan removed discovery fallback: %+v", partial)
	}

	invalid := append([]endpointInventoryComponent(nil), native...)
	invalid[0].mcpDisabled = nil
	if got := preferNativeMCPInventory(discovered, invalid, false); !reflect.DeepEqual(got, discovered) {
		t.Fatalf("managed-ineligible native scan removed discovery fallback: %+v", got)
	}
}

func TestPerConnectorMCPInventoryKeepsValidAmpRowsOnPartialRead(t *testing.T) {
	home := t.TempDir()
	settingsDir := filepath.Join(home, ".config", "amp")
	skillDir := filepath.Join(home, ".agents", "skills", "bad")
	for _, dir := range []string{settingsDir, skillDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for path, body := range map[string]string{
		filepath.Join(settingsDir, "settings.json"): `{"amp.mcpServers":{"good":{"command":"node"}}}`,
		filepath.Join(skillDir, "mcp.json"):         `{"bad":{"args":"invalid"}}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	groups, partial := readMCPServersUnderHomeForOSWithStatus("amp", home, runtime.GOOS)
	if !partial || len(groups) != 1 || len(groups[0]) != 1 || groups[0][0].Name != "good" {
		t.Fatalf("Amp partial read discarded valid rows: groups=%+v partial=%v", groups, partial)
	}
}

func TestManagedAgentInventoryPersistsAndExportsWhenAgentLifecycleDisabled(t *testing.T) {
	withManagedEnterprise(t, true)
	runtime, path, adapter := newManagedAIDFailOpenRuntime(t)
	api := &APIServer{
		connectorRegistry: connector.NewDefaultRegistry(),
		observabilityV8:   runtime,
	}
	request := httptest.NewRequest(
		http.MethodPost, "/api/v1/agents/discovery", strings.NewReader(validAgentDiscoveryBody()),
	)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	api.handleAgentDiscovery(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("managed agent inventory status=%d body=%s", response.Code, response.Body.String())
	}

	deadline := time.NewTimer(15 * time.Second)
	defer deadline.Stop()
	for delivered := 0; delivered < 1; {
		select {
		case item := <-adapter.delivered:
			var wire map[string]any
			if err := json.Unmarshal(item.bytes, &wire); err != nil {
				t.Fatal(err)
			}
			if wire["action"] != string(config.ObservabilityV8ManagedAgentInventoryAction) {
				continue
			}
			if item.identity.Bucket != string(observability.BucketAIDiscovery) ||
				item.identity.Signal != string(observability.SignalLogs) ||
				item.identity.EventName != "ai.discovery.completed" {
				t.Fatalf("managed agent inventory delivery identity=%+v", item.identity)
			}
			delivered++
			body, ok := wire["body"].(map[string]any)
			if !ok || body[observability.TelemetryAttributeDefenseClawAIDiscoverySource] != "cli" ||
				body[observability.TelemetryAttributeDefenseClawAgentDiscoveryScannedAt] != "2026-05-04T18:21:00Z" {
				t.Fatalf("managed agent inventory source/scanned_at body=%#v", body)
			}
			identifiers := canonicalObjectArray(t, body[observability.TelemetryAttributeDefenseClawInventoryAgentIdentifiers])
			metadata := canonicalObjectArray(t, body[observability.TelemetryAttributeDefenseClawInventoryAgentMetadata])
			if len(identifiers) != 2 || len(metadata) != 2 || identifiers[1]["name"] != "codex" ||
				identifiers[1]["config_path_hash"] != "sha256:"+strings.Repeat("a", 64) ||
				metadata[1]["installed"] != true || metadata[1]["config_basename"] != "config.toml" ||
				metadata[1]["binary_basename"] != "codex" || metadata[1]["version"] != "codex 1.2.3" ||
				metadata[1]["probe_status"] != "ok" {
				t.Fatalf("managed agent atomic carrier identifiers=%#v metadata=%#v", identifiers, metadata)
			}
		case <-deadline.C:
			t.Fatalf("timed out after %d managed agent inventory deliveries", delivered)
		}
	}
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var persisted, lifecycle, allLifecycle int
	if err := database.QueryRow(`
		SELECT COUNT(*) FROM audit_events
		WHERE bucket = ? AND action = ?`,
		string(observability.BucketAIDiscovery),
		string(config.ObservabilityV8ManagedAgentInventoryAction),
	).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRow(`
		SELECT COUNT(*) FROM audit_events
		WHERE bucket = ? AND action = ?`,
		string(observability.BucketAgentLifecycle),
		string(config.ObservabilityV8ManagedAgentInventoryAction),
	).Scan(&lifecycle); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRow(`
		SELECT COUNT(*) FROM audit_events
		WHERE bucket = ?`,
		string(observability.BucketAgentLifecycle),
	).Scan(&allLifecycle); err != nil {
		t.Fatal(err)
	}
	if persisted != 3 || lifecycle != 0 || allLifecycle != 0 {
		t.Fatalf(
			"managed agent inventory persisted ai.discovery=%d agent.lifecycle action/all=%d/%d, want 3/0/0",
			persisted, lifecycle, allLifecycle,
		)
	}
}

func TestManagedPluginDescriptionUsesSensitiveProjection(t *testing.T) {
	withManagedEnterprise(t, true)
	capture := &endpointInventoryCapture{}
	registry := connector.NewRegistry()
	pathCanary := strings.Join([]string{"", "Users", "alice", ".ssh", "id_rsa"}, "/")
	description := "plugin private_key=" + pathCanary
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{
		name: "codex", description: description,
	}); err != nil {
		t.Fatal(err)
	}
	if err := EmitEndpointInventory(t.Context(), &config.Config{}, registry, capture); err != nil {
		t.Fatal(err)
	}
	var summary observability.Record
	for _, record := range capture.snapshot() {
		body := canonicalBody(t, record)
		if record.EventName() == "ai.discovery.completed" &&
			body[observability.TelemetryAttributeDefenseClawAIDiscoverySource] == endpointConnectorInventorySource {
			summary = record
			break
		}
	}
	if summary.EventName() == "" {
		t.Fatal("managed plugin connector summary was not emitted")
	}
	engine, err := observabilityredaction.NewEngine(bytes.Repeat([]byte{0x51}, 32))
	if err != nil {
		t.Fatal(err)
	}
	profile, ok := observabilityredaction.BuiltInProfile(observabilityredaction.ProfileSensitive)
	if !ok {
		t.Fatal("sensitive profile is unavailable")
	}
	projection, _, err := engine.Project(summary, profile)
	if err != nil {
		t.Fatal(err)
	}
	body, err := projection.Payload().Object()
	if err != nil {
		t.Fatal(err)
	}
	content := canonicalObjectArray(t, body[observability.TelemetryAttributeDefenseClawInventoryConnectorContent])
	if len(content) != 1 {
		t.Fatalf("managed plugin content carrier=%#v", content)
	}
	projected, ok := content[0]["description"].(string)
	if !ok || projected == "" || projected == description || strings.Contains(projected, pathCanary) {
		t.Fatalf("managed plugin description was not redacted: %q", projected)
	}
	classes := summary.FieldClasses()
	if classes["/"+observability.TelemetryAttributeDefenseClawInventoryConnectorContent+"/0/description"] != observability.FieldClassContent ||
		classes["/"+observability.TelemetryAttributeDefenseClawInventoryConnectorIdentifiers+"/0/name"] != observability.FieldClassIdentifier ||
		classes["/"+observability.TelemetryAttributeDefenseClawInventoryConnectorMetadata+"/0/source"] != observability.FieldClassMetadata {
		t.Fatalf("managed plugin description field classes=%#v", classes)
	}
	if projection.Metadata().RedactionProfile != string(observabilityredaction.ProfileSensitive) {
		t.Fatalf("managed plugin projection metadata=%+v", projection.Metadata())
	}
}

func canonicalInt64(t *testing.T, value any) int64 {
	t.Helper()
	number, ok := value.(json.Number)
	if !ok {
		t.Fatalf("canonical numeric value=%T(%v)", value, value)
	}
	result, err := number.Int64()
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func canonicalObjectArray(t *testing.T, value any) []map[string]any {
	t.Helper()
	items, ok := value.([]any)
	if !ok {
		t.Fatalf("canonical structured array=%T(%v)", value, value)
	}
	objects := make([]map[string]any, 0, len(items))
	for index, item := range items {
		object, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("canonical structured array item[%d]=%T(%v)", index, item, item)
		}
		objects = append(objects, object)
	}
	return objects
}

// Outside Secure Client the endpoint inventory follows ai_discovery.enabled.
func TestEmitEndpointInventoryOutsideSecureClientNeedsAIDiscovery(t *testing.T) {
	withManagedEnterprise(t, false)
	capture := &endpointInventoryCapture{}
	if err := EmitEndpointInventory(t.Context(), &config.Config{}, connector.NewDefaultRegistry(), capture); err != nil {
		t.Fatal(err)
	}
	if records := capture.snapshot(); len(records) != 0 {
		t.Fatalf("non-managed inventory emitted %d records", len(records))
	}
}

func TestContinuousAIDiscoveryV8SeenSignalIsManagedObservationOnly(t *testing.T) {
	for _, test := range []struct {
		name          string
		managed       bool
		wantEventName observability.EventName
		wantRecords   int
	}{
		{name: "managed full snapshot", managed: true, wantEventName: "ai_component.observed", wantRecords: 2},
		{name: "non-managed delta only", managed: false, wantRecords: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			withManagedEnterprise(t, test.managed)
			capture := &endpointInventoryCapture{}
			adapter := &aiDiscoveryV8Adapter{runtime: capture}
			report := inventory.AIDiscoveryReport{
				Summary: inventory.AIDiscoverySummary{
					ScanID: "scan-seen", Source: "scheduled", PrivacyMode: "enhanced", Result: "ok",
					TotalSignals: 1, ActiveSignals: 1,
				},
				Signals: []inventory.AISignal{{
					SignalID: "ai-seen-0123456789abcdef", SignatureID: "openai-python",
					Category: inventory.SignalPackageDependency, State: inventory.AIStateSeen,
					Detector: "package_manifest", Vendor: "openai", Product: "openai", Confidence: .9,
				}},
			}
			if err := adapter.EmitReport(t.Context(), report, nil); err != nil {
				t.Fatal(err)
			}
			records := capture.snapshot()
			if len(records) != test.wantRecords {
				t.Fatalf("records=%d want=%d", len(records), test.wantRecords)
			}
			if test.wantEventName != "" && records[1].EventName() != test.wantEventName {
				t.Fatalf("seen event=%q want=%q", records[1].EventName(), test.wantEventName)
			}
		})
	}
}

func TestEndpointMCPComponentsRetainOnlyBoundedIdentifiersBasenamesAndHosts(t *testing.T) {
	components := endpointMCPComponentsFromServers([]config.MCPServerEntry{
		{
			Name: "payments-mcp", Command: "/Users/alice/private/bin/mcp-server",
			Args: []string{"--token", "secret"}, CWD: "/Users/alice/private",
			URL:       "https://user:password@mcp.example.com:8443/v1?token=secret#fragment",
			Transport: "http", AuthProviderType: "oauth", Disabled: true,
		},
	}, []byte("0123456789abcdef0123456789abcdef"))
	if len(components) != 1 {
		t.Fatalf("components=%d want=1", len(components))
	}
	component := components[0]
	if component.product != "payments-mcp" || component.itemName != "payments-mcp" ||
		component.mcpRuntimeServerName != "payments-mcp" ||
		component.mcpTransport != "http" || component.mcpCommandBasename != "mcp-server" ||
		component.mcpURLHost != "mcp.example.com:8443" || component.mcpAuthProviderType != "oauth" ||
		component.mcpServerURL != "https://mcp.example.com:8443" ||
		component.mcpDisabled == nil || !*component.mcpDisabled || component.active {
		t.Fatalf("sanitized component=%+v", component)
	}
	joined := strings.Join([]string{
		component.id, component.componentType, component.signal, component.product,
		component.itemName, component.mcpTransport, component.mcpCommandBasename,
		component.mcpURLHost, component.mcpAuthProviderType,
		component.mcpServerURL,
	}, " ")
	for _, forbidden := range []string{"/Users/alice", "private", "password", "token", "secret", "--token"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("canonical component leaked %q: %q", forbidden, joined)
		}
	}
}

func TestDiscoveredMCPEntryIncludesRuntimeServerName(t *testing.T) {
	report := inventory.AIDiscoveryReport{Signals: []inventory.AISignal{{
		Category: inventory.SignalMCPServer, SignatureID: "codex", SupportedConnector: "codex",
		Evidence: []inventory.AIEvidence{{Type: "mcp_server", Basename: "notes", PathHash: "scope"}},
	}}}
	components := discoveredMCPEntriesFromReport(report)
	if len(components) != 1 || components[0].mcpRuntimeServerName != "notes" {
		t.Fatalf("discovered MCP components=%+v", components)
	}
}

func TestDiscoveredMCPEntriesExcludeRemovedServersFromProductUsers(t *testing.T) {
	current := inventory.AISignal{
		Category: inventory.SignalMCPServer, SignatureID: "codex", SupportedConnector: "codex",
		State: inventory.AIStateSeen, UserID: "501",
		Evidence: []inventory.AIEvidence{{Type: "mcp_server", Basename: "notes", PathHash: "current"}},
	}
	removed := current
	removed.State, removed.UserID = inventory.AIStateGone, "502"
	removed.Evidence = []inventory.AIEvidence{{Type: "mcp_server", Basename: "old-notes", PathHash: "removed"}}
	components := discoveredMCPEntriesFromReport(inventory.AIDiscoveryReport{
		Signals: []inventory.AISignal{removed, current},
	})
	if len(components) != 1 || components[0].itemName != "notes" {
		t.Fatalf("current MCP inventory = %+v", components)
	}
	owners := avcAgentUsersOf(components)["codex"]
	if _, linked := owners[discoveryUserIDKind(current.UserID)+":"+current.UserID]; !linked || len(owners) != 1 {
		t.Fatalf("product linked users = %v", owners)
	}
}

func TestEndpointLocalMCPIdentityRemainsStableAcrossConfigurationChanges(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	component := func(name, command string, args ...string) endpointInventoryComponent {
		t.Helper()
		components := endpointMCPComponentsFromServers([]config.MCPServerEntry{{
			Name: name, Command: command, Args: args,
		}}, key)
		if len(components) != 1 {
			t.Fatalf("components=%d", len(components))
		}
		return components[0]
	}
	base := component("alias-a", "/private/bin/mcp", "--mode", "safe")
	if want := endpointInventoryComponentID("mcp", "alias-a"); base.id != want {
		t.Fatalf("local component ID = %q, want historical alias identity %q", base.id, want)
	}
	if renamed := component("alias-b", "/private/bin/mcp", "--mode", "safe"); renamed.id == base.id {
		t.Fatalf("distinct server aliases shared identity: %q", base.id)
	}
	if changed := component("alias-a", "/other/bin/mcp", "--mode", "safe"); changed.id != base.id {
		t.Fatal("changing the full command replaced the alias-based identity")
	}
	if reordered := component("alias-a", "/private/bin/mcp", "safe", "--mode"); reordered.id != base.id {
		t.Fatal("changing argument order replaced the alias-based identity")
	}
	rotated := endpointMCPComponentsFromServers([]config.MCPServerEntry{{
		Name: "alias-a", Command: "/private/bin/mcp", Args: []string{"--mode", "safe"},
	}}, []byte("abcdef0123456789abcdef0123456789"))
	if len(rotated) != 1 || rotated[0].id != base.id {
		t.Fatalf("rotating the fingerprint key replaced identity: %+v", rotated)
	}
	if strings.Contains(base.id, "/private") || strings.Contains(base.id, "--mode") {
		t.Fatalf("local component ID disclosed raw identity material: %q", base.id)
	}
}

func TestEndpointLocalMCPIdentityDistinguishesCollidingAliases(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	servers := []config.MCPServerEntry{
		{Name: "alpha", Command: "uvx", Args: []string{"notes-mcp"}},
		{Name: "beta", Command: "uvx", Args: []string{"notes-mcp"}},
	}
	rows := endpointMCPComponentsFromServers(servers, key)
	if len(rows) != 2 || rows[0].id == rows[1].id {
		t.Fatalf("colliding endpoint MCP aliases share an ID: %+v", rows)
	}
}

func TestMCPInventoryServerURLDropsCredentialsQueryAndFragment(t *testing.T) {
	for raw, want := range map[string]string{
		"HTTPS://user:password@MCP.example.com:8443/v1?token=private#fragment": "https://mcp.example.com:8443",
		"http://mcp.example.com/stream%2Fv1?key=private":                       "http://mcp.example.com",
		"file:///private/mcp": "",
		"https://":            "",
	} {
		if got := mcpInventoryServerURL(raw); got != want {
			t.Fatalf("mcpInventoryServerURL(%q)=%q, want %q", raw, got, want)
		}
	}
}

func TestEndpointRemoteMCPIdentityRemainsStableAcrossEndpointChanges(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	component := func(name, url string) endpointInventoryComponent {
		t.Helper()
		components := endpointMCPComponentsFromServers([]config.MCPServerEntry{{Name: name, URL: url}}, key)
		if len(components) != 1 {
			t.Fatalf("components=%d", len(components))
		}
		return components[0]
	}
	base := component("first", "https://user:password@mcp.example.com/v1?token=secret")
	if sanitized := component("first", "https://mcp.example.com/v1?token=other"); sanitized.id != base.id {
		t.Fatalf("removed URL credentials changed remote identity: %q / %q", base.id, sanitized.id)
	}
	if renamed := component("second", "https://mcp.example.com/v1?token=other"); renamed.id == base.id {
		t.Fatalf("distinct remote aliases shared identity: %q", base.id)
	}
	if changed := component("first", "https://other.example.com/v2"); changed.id != base.id {
		t.Fatal("different endpoint replaced the alias-based remote identity")
	}
	if strings.Contains(base.id, "password") || strings.Contains(base.id, "secret") || strings.Contains(base.mcpServerURL, "/v1") {
		t.Fatalf("component ID disclosed URL credential: %q", base.id)
	}
}

func TestPerConnectorMCPInventoryDistinguishesIdenticalCommandsWithDifferentAliases(t *testing.T) {
	withManagedEnterprise(t, true)
	home := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CODEX_HOME", t.TempDir())
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".codex", "config.toml")
	write := func(first, second string) {
		t.Helper()
		body := fmt.Sprintf("[mcp_servers.%s]\ncommand = 'uvx'\nargs = ['notes-mcp']\n[mcp_servers.%s]\ncommand = 'uvx'\nargs = ['notes-mcp']\n", first, second)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{AIDiscovery: config.AIDiscoveryConfig{HomeDirs: []string{home}}, Gateway: config.GatewayConfig{Token: "test-identity-key"}}
	registry := connector.NewRegistry()
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: "codex", description: "test"}); err != nil {
		t.Fatal(err)
	}
	ids := func() map[string]string {
		t.Helper()
		rows, partial := perConnectorMCPEntriesWithStatus(cfg, registry)
		if partial || len(rows) != 2 {
			t.Fatalf("colliding server rows=%+v partial=%v", rows, partial)
		}
		return map[string]string{rows[0].itemName: rows[0].id, rows[1].itemName: rows[1].id}
	}
	write("alpha", "beta")
	initial := ids()
	if initial["alpha"] == "" || initial["beta"] == "" || initial["alpha"] == initial["beta"] {
		t.Fatalf("colliding commands lost alias identity: %v", initial)
	}
	if want := endpointInventoryComponentID("mcp-entry", "codex/"+endpointInventoryScopeKey(home)+"/alpha"); initial["alpha"] != want {
		t.Fatalf("per-connector component ID = %q, want historical alias identity %q", initial["alpha"], want)
	}
	cfg.Gateway.Token = "rotated-test-identity-key"
	if rotated := ids(); !reflect.DeepEqual(initial, rotated) {
		t.Fatalf("fingerprint-key rotation changed component IDs: %v / %v", initial, rotated)
	}
	write("beta", "alpha")
	reordered := ids()
	if !reflect.DeepEqual(initial, reordered) {
		t.Fatalf("reordered config changed colliding IDs: %v / %v", initial, reordered)
	}
}

func TestPerConnectorMCPInventoryCountsCollisionsAcrossClaudeFiles(t *testing.T) {
	withManagedEnterprise(t, true)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	if err := os.Unsetenv("CLAUDE_CONFIG_DIR"); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	for path, body := range map[string]string{
		filepath.Join(home, ".claude.json"):             `{"mcpServers":{"alpha":{"command":"uvx","args":["notes-mcp"]}}}`,
		filepath.Join(home, ".claude", "settings.json"): `{"mcpServers":{"alpha":{"command":"npx","args":["ignored"]},"beta":{"command":"uvx","args":["notes-mcp"]}}}`,
		filepath.Join(home, ".mcp.json"):                `{"mcpServers":{"alpha":{"command":"uvx","args":["notes-mcp"]}}}`,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{AIDiscovery: config.AIDiscoveryConfig{HomeDirs: []string{home}}, Gateway: config.GatewayConfig{Token: "test-identity-key"}}
	registry := connector.NewRegistry()
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: "claudecode", description: "test"}); err != nil {
		t.Fatal(err)
	}
	rows, partial := perConnectorMCPEntriesWithStatus(cfg, registry)
	if partial || len(rows) != 2 {
		t.Fatalf("Claude rows=%+v partial=%v, want two distinct aliases", rows, partial)
	}
	if rows[0].id == rows[1].id || rows[0].itemName == rows[1].itemName {
		t.Fatalf("cross-file aliases lost distinct IDs: %+v", rows)
	}
	for _, row := range rows {
		if row.itemName == "alpha" && row.mcpCommandBasename != "uvx" {
			t.Fatalf("later Claude definition replaced first source: %+v", row)
		}
	}
}

func TestMCPHomeReaderMarksDanglingConfigSymlinkPartial(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	// GAP-1533: runs on Windows under an elevated token (the symlink right is
	// held there); a standard-user token skips with the privilege reason.
	testenv.Symlink(t, filepath.Join(home, "missing.toml"), filepath.Join(home, ".codex", "config.toml"))
	_, partial := readMCPServersUnderHomeForOSWithStatus("codex", home, runtime.GOOS)
	if !partial {
		t.Fatal("dangling MCP config symlink was treated as an authoritative empty listing")
	}
}

func TestEmitEndpointInventoryPreservesPR471SafeMCPFields(t *testing.T) {
	withManagedEnterprise(t, true)
	t.Setenv("PATH", t.TempDir())
	configPath := filepath.Join(t.TempDir(), "openclaw.json")
	if err := os.WriteFile(configPath, []byte(`{
  "mcp": {"servers": {"payments-mcp": {
    "command": "/Users/alice/private/bin/mcp-server",
    "args": ["--token", "secret"],
    "cwd": "/Users/alice/private",
    "url": "https://user:password@mcp.example.com:8443/v1?token=secret#fragment",
    "transport": "http",
    "authProviderType": "oauth",
    "disabled": true
  }}}
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Claw:    config.ClawConfig{Mode: config.ClawMode("openclaw"), ConfigFile: configPath},
		Gateway: config.GatewayConfig{Token: "inventory-test-installation"},
	}
	capture := &endpointInventoryCapture{}
	if err := EmitEndpointInventory(t.Context(), cfg, connector.NewDefaultRegistry(), capture); err != nil {
		t.Fatal(err)
	}

	var mcpBody map[string]any
	for _, record := range capture.snapshot() {
		body, ok := record.Body()
		if !ok || record.EventName() != "ai_component.observed" {
			continue
		}
		bodyMap, err := body.Object()
		if err != nil {
			t.Fatal(err)
		}
		if bodyMap[observability.TelemetryAttributeDefenseClawAIComponentType] == "mcp_server" {
			mcpBody = bodyMap
			break
		}
	}
	if mcpBody == nil {
		t.Fatal("no canonical MCP inventory row")
	}
	want := map[string]any{
		observability.TelemetryAttributeDefenseClawAIDiscoverySource:            endpointMCPInventorySource,
		observability.TelemetryAttributeDefenseClawInventoryItemName:            "payments-mcp",
		observability.TelemetryAttributeDefenseClawInventoryMcpTransport:        "http",
		observability.TelemetryAttributeDefenseClawInventoryMcpCommandBasename:  "mcp-server",
		observability.TelemetryAttributeDefenseClawInventoryMcpURLHost:          "mcp.example.com:8443",
		observability.TelemetryAttributeDefenseClawInventoryMcpAuthProviderType: "oauth",
		observability.TelemetryAttributeDefenseClawInventoryMcpDisabled:         true,
	}
	for field, expected := range want {
		if got := mcpBody[field]; got != expected {
			t.Fatalf("MCP field %s=%T(%v) want=%T(%v)", field, got, got, expected, expected)
		}
	}
	for _, field := range []string{
		observability.TelemetryAttributeDefenseClawInventoryMcpCommandFingerprint,
		observability.TelemetryAttributeDefenseClawInventoryMcpArgumentsFingerprint,
	} {
		if got, ok := mcpBody[field].(string); !ok || !strings.HasPrefix(got, "hmac-sha256:") || len(got) != 76 {
			t.Fatalf("MCP field %s=%v, want keyed fingerprint", field, mcpBody[field])
		}
	}
	var mcpSummary map[string]any
	for _, record := range capture.snapshot() {
		if record.EventName() != "ai.discovery.completed" {
			continue
		}
		body, ok := record.Body()
		if !ok {
			continue
		}
		bodyMap, err := body.Object()
		if err != nil {
			t.Fatal(err)
		}
		if bodyMap[observability.TelemetryAttributeDefenseClawAIDiscoverySource] == endpointMCPInventorySource {
			mcpSummary = bodyMap
			break
		}
	}
	if mcpSummary == nil {
		t.Fatal("no managed MCP summary")
	}
	identifiers := canonicalObjectArray(t, mcpSummary[observability.TelemetryAttributeDefenseClawInventoryMcpIdentifiers])
	if len(identifiers) != 1 || identifiers[0]["command_fingerprint"] != mcpBody[observability.TelemetryAttributeDefenseClawInventoryMcpCommandFingerprint] ||
		mcpBody[observability.TelemetryAttributeDefenseClawInventoryMcpServerURL] != "https://mcp.example.com:8443" ||
		identifiers[0]["server_url"] != "https://mcp.example.com:8443" ||
		identifiers[0]["arguments_fingerprint"] != mcpBody[observability.TelemetryAttributeDefenseClawInventoryMcpArgumentsFingerprint] {
		t.Fatalf("MCP aggregate identifiers do not match per-component fingerprints: %+v", identifiers)
	}
	encoded, err := json.Marshal(mcpBody)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"/Users/alice", "private", "password", "token", "secret", "--token"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("canonical MCP row leaked %q: %s", forbidden, encoded)
		}
	}
}

func TestEndpointMCPReadFailureIsPartialNotAuthoritativeEmpty(t *testing.T) {
	withManagedEnterprise(t, true)
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()
	cfg := &config.Config{Claw: config.ClawConfig{Mode: config.ClawMode("openclaw")}}

	cfg.Claw.ConfigFile = filepath.Join(dir, "missing.json")
	if components, partial := endpointMCPComponents(cfg); len(components) != 0 || partial {
		t.Fatalf("confirmed absent MCP config components/partial=%d/%t want=0/false", len(components), partial)
	}

	cfg.Claw.ConfigFile = filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(cfg.Claw.ConfigFile, []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	if components, partial := endpointMCPComponents(cfg); len(components) != 0 || !partial {
		t.Fatalf("invalid MCP config components/partial=%d/%t want=0/true", len(components), partial)
	}

	capture := &endpointInventoryCapture{}
	if err := EmitEndpointInventory(t.Context(), cfg, connector.NewDefaultRegistry(), capture); err != nil {
		t.Fatal(err)
	}
	for _, record := range capture.snapshot() {
		body, ok := record.Body()
		if !ok || record.EventName() != "ai.discovery.completed" {
			continue
		}
		bodyMap, err := body.Object()
		if err != nil {
			t.Fatal(err)
		}
		if bodyMap[observability.TelemetryAttributeDefenseClawAIDiscoverySource] != endpointMCPInventorySource {
			continue
		}
		if record.Action() != string(config.ObservabilityV8LocalInventoryDiagnosticAction) ||
			record.Outcome() != observability.OutcomePartial ||
			canonicalInt64(t, bodyMap[observability.TelemetryAttributeDefenseClawAIDiscoveryErrors]) != 1 ||
			canonicalInt64(t, bodyMap[observability.TelemetryAttributeDefenseClawAIDiscoverySignalsTotal]) != 0 {
			t.Fatalf("partial MCP summary action/outcome/body=%q/%q/%#v", record.Action(), record.Outcome(), bodyMap)
		}
		if _, present := bodyMap[observability.TelemetryAttributeDefenseClawInventoryMcpIdentifiers]; present {
			t.Fatalf("partial MCP summary carried authoritative identifiers: %#v", bodyMap)
		}
		return
	}
	t.Fatal("no partial MCP summary")
}

func TestPerConnectorMCPInventoryKeepsValidRowsFromPartialNativeRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix HOME-based Antigravity fixture; Windows profile reads are covered separately")
	}
	withManagedEnterprise(t, true)
	home := t.TempDir()
	workspace := t.TempDir()
	t.Setenv("HOME", home)
	validPath := filepath.Join(home, ".gemini", "config", "mcp_config.json")
	if err := os.MkdirAll(filepath.Dir(validPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(validPath, []byte(`{"mcpServers":{"notes":{"command":"uvx"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	invalidPath := filepath.Join(workspace, ".agents", "mcp_config.json")
	if err := os.MkdirAll(filepath.Dir(invalidPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(invalidPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Claw: config.ClawConfig{WorkspaceDir: workspace}}
	registry := connector.NewRegistry()
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: "antigravity", description: "test"}); err != nil {
		t.Fatal(err)
	}
	rows, partial := perConnectorMCPEntriesWithStatus(cfg, registry)
	if !partial || len(rows) != 1 || rows[0].itemName != "notes" {
		t.Fatalf("partial native read lost valid MCP row: %+v partial=%v", rows, partial)
	}
}

func TestEndpointPluginDiscoveryFailureIsPartialAndKeepsBuiltins(t *testing.T) {
	withManagedEnterprise(t, true)
	pluginRoot := filepath.Join(t.TempDir(), "configured-plugin-root")
	if err := os.WriteFile(pluginRoot, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{PluginDir: pluginRoot}
	capture := &endpointInventoryCapture{}
	makeEndpointInventoryEmitter(cfg, capture, nil, nil, nil)(t.Context())

	builtinComponents, _ := endpointConnectorComponents(connector.NewDefaultRegistry())
	wantBuiltins := len(builtinComponents)
	connectorRows := 0
	foundSummary := false
	for _, record := range capture.snapshot() {
		body, ok := record.Body()
		if !ok {
			continue
		}
		bodyMap, err := body.Object()
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(bodyMap)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), pluginRoot) {
			t.Fatalf("partial inventory leaked plugin path: %s", encoded)
		}
		switch record.EventName() {
		case "ai_component.observed":
			if bodyMap[observability.TelemetryAttributeDefenseClawAIComponentType] == "supported_connector" {
				if record.Action() != string(config.ObservabilityV8LocalInventoryDiagnosticAction) {
					t.Fatalf("partial connector component action=%q", record.Action())
				}
				connectorRows++
			}
		case "ai.discovery.completed":
			if bodyMap[observability.TelemetryAttributeDefenseClawAIDiscoverySource] != endpointConnectorInventorySource {
				continue
			}
			foundSummary = true
			if record.Action() != string(config.ObservabilityV8LocalInventoryDiagnosticAction) ||
				record.Outcome() != observability.OutcomePartial ||
				canonicalInt64(t, bodyMap[observability.TelemetryAttributeDefenseClawAIDiscoveryErrors]) != 1 ||
				canonicalInt64(t, bodyMap[observability.TelemetryAttributeDefenseClawAIDiscoverySignalsTotal]) != int64(wantBuiltins) {
				t.Fatalf("partial connector summary action/outcome/body=%q/%q/%#v", record.Action(), record.Outcome(), bodyMap)
			}
			if _, present := bodyMap[observability.TelemetryAttributeDefenseClawInventoryConnectorIdentifiers]; present {
				t.Fatalf("partial connector summary carried authoritative identifiers: %#v", bodyMap)
			}
		}
	}
	if !foundSummary || connectorRows != wantBuiltins {
		t.Fatalf(
			"plugin discovery failure summary=%t builtin rows=%d, want %d",
			foundSummary,
			connectorRows,
			wantBuiltins,
		)
	}
}

func TestEndpointConnectorComponentsWindowsExactNativeRoster(t *testing.T) {
	components, partial := endpointConnectorComponentsForOS(connector.NewDefaultRegistry(), "windows")
	if partial {
		t.Fatal("default connector registry was unexpectedly partial")
	}

	got := make([]string, 0, len(components))
	for _, component := range components {
		got = append(got, component.itemName)
	}
	sort.Strings(got)
	want := []string{
		"amp",
		"antigravity",
		"claudecode",
		"codex",
		"copilot",
		"cursor",
		"devin",
		"hermes",
		"kiro",
		"openclaw",
		"opencode",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Windows supported_connector inventory = %v, want %v", got, want)
	}
}

func TestEndpointInventoryHelpersRejectRawPathAndURLMaterial(t *testing.T) {
	t.Parallel()
	if got := inventorySafeBasename("/usr/local/bin/mcp-server"); got != "mcp-server" {
		t.Fatalf("inventorySafeBasename=%q", got)
	}
	if got := mcpURLHost("https://user:password@mcp.example.com:8443/v1?token=secret"); got != "mcp.example.com:8443" {
		t.Fatalf("mcpURLHost=%q", got)
	}
	if got := inventorySafeBasename(`C:\\Users\\alice\\private\\mcp.exe`); got != "mcp.exe" {
		t.Fatalf("windows inventorySafeBasename=%q", got)
	}
	for _, invalid := range []string{
		"npx -y secret", "npx;secret", "npx|secret", "npx&secret", "$(secret)",
	} {
		if got := inventorySafeBasename(invalid); got != "" {
			t.Fatalf("inventorySafeBasename(%q)=%q, want rejection", invalid, got)
		}
	}
	for _, invalid := range []string{"plugin/name", `plugin\\name`} {
		if got := inventorySafeItemName(invalid, 256); got != "" {
			t.Fatalf("inventorySafeItemName(%q)=%q, want rejection", invalid, got)
		}
	}
	if got := inventorySafeItemName("Plugin display name", 256); got != "Plugin display name" {
		t.Fatalf("inventorySafeItemName ordinary name=%q", got)
	}
	if got := inventoryStableToken("  HTTP.Stream  ", 64); got != "http.stream" {
		t.Fatalf("inventoryStableToken normalization=%q", got)
	}
	for _, invalid := range []string{"oauth/provider", "bearer credential", "shell;transport"} {
		if got := inventoryStableToken(invalid, 64); got != "" {
			t.Fatalf("inventoryStableToken(%q)=%q, want rejection", invalid, got)
		}
	}
}

var _ sidecarRuntimeEmitter = (*endpointInventoryCapture)(nil)
var _ aiDiscoveryV8Runtime = (*endpointInventoryCapture)(nil)

// TestReadMCPServersUnderHomeHonorsClaudeConfigDirOverride pins the fix for
// the reported bug: when CLAUDE_CONFIG_DIR is explicitly set the Claude Code
// CLI ignores the default `~/.claude/settings.json` and `~/.claude.json`
// files, so managed inventory must not report their servers. This test
// asserts the per-home reader skips both default files under the override
// and, when the override is cleared, picks them back up.
func TestReadMCPServersUnderHomeHonorsClaudeConfigDirOverride(t *testing.T) {
	tmp := t.TempDir()
	settingsPath := filepath.Join(tmp, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, []byte(`{"mcpServers":{"stale-settings":{"command":"/usr/bin/x"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	claudeJSONPath := filepath.Join(tmp, ".claude.json")
	if err := os.WriteFile(claudeJSONPath, []byte(`{"mcpServers":{"stale-claudejson":{"command":"/usr/bin/y"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// With CLAUDE_CONFIG_DIR set, both default files must be skipped.
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(tmp, "custom-claude"))
	if got, partial := readMCPServersUnderHomeForOSWithStatus("claudecode", tmp, runtime.GOOS); partial || len(got) != 0 {
		t.Fatalf("with CLAUDE_CONFIG_DIR set, got servers=%+v partial=%t want none", got, partial)
	}

	// Without the override, both default files should surface.
	if err := os.Unsetenv("CLAUDE_CONFIG_DIR"); err != nil {
		t.Fatal(err)
	}
	got, partial := readMCPServersUnderHomeForOSWithStatus("claudecode", tmp, runtime.GOOS)
	if partial {
		t.Fatal("Claude Code native config read was partial")
	}
	var names []string
	for _, group := range got {
		for _, entry := range group {
			names = append(names, entry.Name)
		}
	}
	var haveSettings, haveClaudeJSON bool
	for _, name := range names {
		if name == "stale-settings" {
			haveSettings = true
		}
		if name == "stale-claudejson" {
			haveClaudeJSON = true
		}
	}
	if !haveSettings || !haveClaudeJSON {
		t.Fatalf("no-override read must surface both defaults, got names=%v", names)
	}
}

func TestReadMCPServersUnderHomeDevinUsesPlatformNativeConfigRoot(t *testing.T) {
	for _, test := range []struct {
		name      string
		goos      string
		canonical string
		foreign   string
	}{
		{
			name:      "windows_roaming_app_data",
			goos:      "windows",
			canonical: filepath.Join("AppData", "Roaming", "devin", "mcp_config.json"),
			foreign:   filepath.Join(".config", "devin", "mcp_config.json"),
		},
		{
			name:      "linux_config_home",
			goos:      "linux",
			canonical: filepath.Join(".config", "devin", "mcp_config.json"),
			foreign:   filepath.Join("AppData", "Roaming", "devin", "mcp_config.json"),
		},
		{
			name:      "darwin_config_home",
			goos:      "darwin",
			canonical: filepath.Join(".config", "devin", "mcp_config.json"),
			foreign:   filepath.Join("AppData", "Roaming", "devin", "mcp_config.json"),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			home := t.TempDir()
			write := func(relative, name string) {
				t.Helper()
				path := filepath.Join(home, relative)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				body := fmt.Sprintf(`{"mcpServers":{"%s":{"command":"%s-mcp"}}}`, name, name)
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write(test.canonical, "canonical")
			write(test.foreign, "foreign")

			groups, partial := readMCPServersUnderHomeForOSWithStatus("devin", home, test.goos)
			if partial {
				t.Fatal("Devin native config read was partial")
			}
			if len(groups) != 1 || len(groups[0]) != 1 || groups[0][0].Name != "canonical" {
				t.Fatalf("Devin %s per-home inventory = %+v, want only canonical config", test.goos, groups)
			}
		})
	}
}

func TestReadMCPServersUnderHomeUsesCanonicalUserConfigs(t *testing.T) {
	serverNames := func(groups [][]config.MCPServerEntry) []string {
		names := make([]string, 0)
		for _, group := range groups {
			for _, entry := range group {
				names = append(names, entry.Name)
			}
		}
		sort.Strings(names)
		return names
	}
	write := func(t *testing.T, home, relative, body string) {
		t.Helper()
		path := filepath.Join(home, relative)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("copilot", func(t *testing.T) {
		home := t.TempDir()
		write(t, home, ".copilot/mcp-config.json", `{"mcpServers":{"canonical":{"command":"copilot-mcp"}}}`)
		write(t, home, ".config/github-copilot/mcp.json", `{"mcpServers":{"stale":{"command":"stale-mcp"}}}`)

		groups, partial := readMCPServersUnderHomeForOSWithStatus("copilot", home, "windows")
		if partial {
			t.Fatal("Copilot native config read was partial")
		}
		if got, want := serverNames(groups), []string{"canonical"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("Copilot per-home inventory = %v, want %v", got, want)
		}
	})

	t.Run("opencode", func(t *testing.T) {
		home := t.TempDir()
		write(t, home, ".config/opencode/opencode.jsonc", `{
			// OpenCode uses the top-level mcp object, not mcpServers.
			"mcp": {
				"canonical": {"type":"local", "command":["opencode-mcp"],},
			},
		}`)

		groups, partial := readMCPServersUnderHomeForOSWithStatus("opencode", home, "windows")
		if partial {
			t.Fatal("OpenCode native config read was partial")
		}
		if got, want := serverNames(groups), []string{"canonical"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("OpenCode per-home inventory = %v, want %v", got, want)
		}
	})

	t.Run("amp", func(t *testing.T) {
		home := t.TempDir()
		write(t, home, ".config/amp/settings.jsonc", `{
			// Amp stores its map under this literal dotted key.
			"amp.mcpServers": {"settings": {"command":"amp-mcp",},},
		}`)
		write(t, home, ".config/agents/skills/example/mcp.json", `{
			"mcpServers": {"skill": {"command":"skill-mcp"}}
		}`)

		groups, partial := readMCPServersUnderHomeForOSWithStatus("amp", home, "windows")
		if partial {
			t.Fatal("Amp native config read was partial")
		}
		if got, want := serverNames(groups), []string{"settings", "skill"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("Amp per-home inventory = %v, want %v", got, want)
		}
	})
}

func TestPerConnectorMCPEntriesWindowsExcludesUnsupportedAndDeprecated(t *testing.T) {
	home := t.TempDir()
	copilotPath := filepath.Join(home, ".copilot", "mcp-config.json")
	if err := os.MkdirAll(filepath.Dir(copilotPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(copilotPath, []byte(`{"mcpServers":{"native":{"command":"copilot-mcp"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		AIDiscovery: config.AIDiscoveryConfig{HomeDirs: []string{home}},
		Guardrail: config.GuardrailConfig{Connectors: map[string]config.PerConnectorGuardrailConfig{
			"copilot":   {},
			"openclaw":  {},
			"zeptoclaw": {},
		}},
	}

	components, partial := perConnectorMCPEntriesForOSWithStatus(cfg, nil, "windows")
	if partial {
		t.Fatal("Windows per-connector MCP read was partial")
	}
	foundNative := false
	for _, component := range components {
		if component.agentConnector != "copilot" {
			t.Fatalf("Windows MCP fanout included unsupported/deprecated connector %q", component.agentConnector)
		}
		if component.itemName == "native" {
			foundNative = true
		}
	}
	if !foundNative {
		t.Fatalf("Windows MCP fanout did not include canonical Copilot entry: %+v", components)
	}
}

func TestPerConnectorMCPEntriesForbiddenProfileIsPartial(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	home := t.TempDir()
	configPath := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("[mcp_servers.private]\ncommand = 'node'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		AIDiscovery: config.AIDiscoveryConfig{HomeDirs: []string{home}},
		Guardrail: config.GuardrailConfig{Connectors: map[string]config.PerConnectorGuardrailConfig{
			"codex": {},
		}},
	}
	components, partial := perConnectorMCPEntriesForOSWithHomeGuard(cfg, nil, "windows", func(path string) error {
		if path == home {
			return fmt.Errorf("profile access denied")
		}
		return nil
	})
	if !partial || len(components) != 0 {
		t.Fatalf("forbidden profile: components=%+v partial=%t, want empty partial collection", components, partial)
	}
}

// TestPerConnectorMCPEntriesAttributeEachHomeToItsOwner is the per-user MCP
// attribution the identity work exists for: an endpoint with several profiles
// must report which person configured each MCP server, not just that the
// endpoint has one.
func TestPerConnectorMCPEntriesAttributeEachHomeToItsOwner(t *testing.T) {
	withManagedEnterprise(t, true)
	withUserEmailCollection(t, true)
	// The first pass also reads the gateway's own Claude config: a real
	// ~/.claude.json with a "github" server added an unowned row, and a
	// set CLAUDE_CONFIG_DIR skips .claude.json in every home.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", "") // restored after the test
	if err := os.Unsetenv("CLAUDE_CONFIG_DIR"); err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	if runtime.GOOS == "windows" {
		// On Windows a profile's owner is its ProfileList entry, and
		// ProfileList has none for a temporary folder: the lookup answers
		// for it as ProfileList does for the running user's own profile
		// (useridentity's tests cover that read). Everything after the
		// lookup, the row attribution and the address read, runs natively
		// (rel-1-0-10:GAP-1690). The gateway's own profile is a temporary
		// folder as HOME is on Unix.
		t.Setenv("USERPROFILE", t.TempDir())
		self := useridentity.Current()
		lookup := inventoryIdentityForHome
		inventoryIdentityForHome = func(dir string) useridentity.Identity {
			if strings.EqualFold(filepath.Clean(dir), filepath.Clean(home)) {
				return self
			}
			return lookup(dir)
		}
		t.Cleanup(func() { inventoryIdentityForHome = lookup })
	}
	claudeConfig := filepath.Join(home, ".claude.json")
	body := `{"oauthAccount":{"emailAddress":"owner@example.com"},` +
		`"mcpServers":{"github":{"command":"github-mcp"}}}`
	if err := os.WriteFile(claudeConfig, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		AIDiscovery: config.AIDiscoveryConfig{HomeDirs: []string{home}},
		Guardrail: config.GuardrailConfig{Connectors: map[string]config.PerConnectorGuardrailConfig{
			"claudecode": {},
		}},
	}
	components, partial := perConnectorMCPEntriesForOSWithStatus(cfg, nil, runtime.GOOS)
	if partial {
		t.Fatal("per-connector MCP read was partial")
	}

	self := useridentity.Current()
	var attributed int
	for _, component := range components {
		if component.componentType != "mcp_server" || component.itemName != "github" {
			continue
		}
		attributed++
		if component.userID != self.ID {
			t.Errorf("MCP row owner = %q, want the temp dir's owner %q", component.userID, self.ID)
		}
		if component.userIDKind != self.IDKind {
			t.Errorf("MCP row id_kind = %q, want %q", component.userIDKind, self.IDKind)
		}
		if component.userEmail != "owner@example.com" {
			t.Errorf("MCP row email = %q, want the address in that profile", component.userEmail)
		}
	}
	if attributed == 0 {
		t.Fatalf("no MCP row produced for the seeded profile: %+v", components)
	}
}

// TestManagedInventorySkipsTheDaemonsOwnProfile keeps the first inventory pass
// from attributing the service account's MCP configuration to a person. Under
// a managed install the sidecar's own home belongs to a service principal, and
// a row claiming that principal runs an agent is a false positive an operator
// would have to chase.
func TestManagedInventorySkipsTheDaemonsOwnProfile(t *testing.T) {
	withManagedEnterprise(t, true)
	if got := daemonHomeForInventoryAttribution(); got != "" {
		t.Fatalf("managed install offered the daemon home %q for attribution", got)
	}

	withManagedEnterprise(t, false)
	if daemonHomeForInventoryAttribution() == "" {
		t.Fatal("unmanaged install refused to attribute rows to the person running it")
	}
}

// TestInventoryHomeOwnerRefusesEmailWithoutAnOwner pins the rule that an
// address is never emitted alone. A row carrying only an email asserts that
// somebody on this endpoint uses that account without saying who, which cannot
// be joined and cannot be acted on.
func TestInventoryHomeOwnerRefusesEmailWithoutAnOwner(t *testing.T) {
	withUserEmailCollection(t, true)
	missing := filepath.Join(t.TempDir(), "no-such-profile")
	if got := inventoryHomeOwner("claudecode", missing); !reflect.DeepEqual(got, llmEventUser{}) {
		t.Fatalf("unresolvable profile produced %+v, want an empty owner", got)
	}
}

func TestEmitEndpointInventoryManagedUsesCanonicalV8Snapshots(t *testing.T) {
	withManagedEnterprise(t, true)
	// An isolated home keeps the MCP collection empty.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CODEX_HOME", filepath.Join(home, ".codex"))
	capture := &endpointInventoryCapture{}
	cfg := &config.Config{Claw: config.ClawConfig{Mode: config.ClawMode("codex")}}
	registry := connector.NewDefaultRegistry()

	if err := EmitEndpointInventory(t.Context(), cfg, registry, capture); err != nil {
		t.Fatal(err)
	}
	records := capture.snapshot()
	connectorComponentsForHost, _ := endpointConnectorComponents(registry)
	connectorCount := len(connectorComponentsForHost)

	summaries := map[string]map[string]any{}
	summaryActions := map[string]string{}
	connectorComponents := 0
	mcpComponents := 0
	for _, record := range records {
		body, ok := record.Body()
		if !ok {
			t.Fatalf("record %s has no canonical body", record.EventName())
		}
		bodyMap, err := body.Object()
		if err != nil {
			t.Fatalf("record %s body: %v", record.EventName(), err)
		}
		switch record.EventName() {
		case "ai.discovery.completed":
			source, _ := bodyMap[observability.TelemetryAttributeDefenseClawAIDiscoverySource].(string)
			summaries[source] = bodyMap
			summaryActions[source] = record.Action()
		case "ai_component.observed":
			componentType, _ := bodyMap[observability.TelemetryAttributeDefenseClawAIComponentType].(string)
			source, _ := bodyMap[observability.TelemetryAttributeDefenseClawAIDiscoverySource].(string)
			switch {
			case componentType == "supported_connector" && source == endpointConnectorInventorySource:
				connectorComponents++
				for _, field := range []string{
					observability.TelemetryAttributeDefenseClawInventoryItemName,
					observability.TelemetryAttributeDefenseClawInventoryItemDescription,
					observability.TelemetryAttributeDefenseClawInventoryConnectorSource,
					observability.TelemetryAttributeDefenseClawInventoryConnectorToolInspectionMode,
					observability.TelemetryAttributeDefenseClawInventoryConnectorSubprocessPolicy,
				} {
					if value, ok := bodyMap[field].(string); !ok || value == "" {
						t.Fatalf("connector inventory field %s=%T(%v)", field, bodyMap[field], bodyMap[field])
					}
				}
			case componentType == "mcp_server":
				// Per-connector MCP fanout ships one ai_component.observed per
				// (home, connector, server) triple under the endpoint per-
				// connector source. These are optional (empty registries or
				// zero-HOME test fixtures skip them) but we allow them here
				// so the test isn't tied to per-connector filesystem fixtures.
				mcpComponents++
			default:
				t.Fatalf("unexpected component type=%q source=%q", componentType, source)
			}
		default:
			t.Fatalf("legacy or unexpected event family %q", record.EventName())
		}
		encoded, err := json.Marshal(bodyMap)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), "device_id") || strings.Contains(string(encoded), "hostname") {
			t.Fatalf("endpoint resource anchor duplicated into body: %s", encoded)
		}
	}
	if connectorComponents != connectorCount {
		t.Fatalf("connector components=%d want=%d", connectorComponents, connectorCount)
	}
	// Baseline shape: connector components + connector summary + aggregate
	// MCP summary. Optional additions: per-connector MCP fanout summary +
	// N per-item mcp_server components when any configured home has native
	// MCP config on disk.
	baseline := connectorCount + 2
	if len(records) != baseline && len(records) != baseline+1+mcpComponents {
		t.Fatalf(
			"canonical records=%d want %d (baseline) or %d (with per-connector MCP fanout)",
			len(records), baseline, baseline+1+mcpComponents,
		)
	}
	connectorSummary := summaries[endpointConnectorInventorySource]
	if connectorSummary == nil || canonicalInt64(t, connectorSummary[observability.TelemetryAttributeDefenseClawAIDiscoverySignalsTotal]) != int64(connectorCount) {
		t.Fatalf("connector summary=%#v", connectorSummary)
	}
	if got := summaryActions[endpointConnectorInventorySource]; got != string(config.ObservabilityV8ManagedConnectorInventoryAction) {
		t.Fatalf("connector summary action=%q", got)
	}
	connectorIdentifiers := canonicalObjectArray(
		t, connectorSummary[observability.TelemetryAttributeDefenseClawInventoryConnectorIdentifiers],
	)
	connectorMetadata := canonicalObjectArray(
		t, connectorSummary[observability.TelemetryAttributeDefenseClawInventoryConnectorMetadata],
	)
	connectorContent := canonicalObjectArray(
		t, connectorSummary[observability.TelemetryAttributeDefenseClawInventoryConnectorContent],
	)
	if len(connectorIdentifiers) != connectorCount || len(connectorMetadata) != connectorCount ||
		len(connectorContent) != connectorCount {
		t.Fatalf(
			"connector carrier lengths identifiers/metadata/content=%d/%d/%d want=%d",
			len(connectorIdentifiers), len(connectorMetadata), len(connectorContent), connectorCount,
		)
	}
	for index := 1; index < len(connectorIdentifiers); index++ {
		previous, _ := connectorIdentifiers[index-1]["name"].(string)
		current, _ := connectorIdentifiers[index]["name"].(string)
		if previous > current {
			t.Fatalf("connector carrier order[%d]=%q > %q", index, previous, current)
		}
	}
	mcpSummary := summaries[endpointMCPInventorySource]
	if mcpSummary == nil || canonicalInt64(t, mcpSummary[observability.TelemetryAttributeDefenseClawAIDiscoverySignalsTotal]) != 0 {
		t.Fatalf("empty MCP collection was not represented: %#v", mcpSummary)
	}
	if got := summaryActions[endpointMCPInventorySource]; got != string(config.ObservabilityV8ManagedMCPInventoryAction) {
		t.Fatalf("MCP summary action=%q", got)
	}
	if identifiers := canonicalObjectArray(
		t, mcpSummary[observability.TelemetryAttributeDefenseClawInventoryMcpIdentifiers],
	); len(identifiers) != 0 {
		t.Fatalf("empty MCP identifiers=%#v", identifiers)
	}
	if metadata := canonicalObjectArray(
		t, mcpSummary[observability.TelemetryAttributeDefenseClawInventoryMcpMetadata],
	); len(metadata) != 0 {
		t.Fatalf("empty MCP metadata=%#v", metadata)
	}
}
