// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package otlp

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
	"github.com/defenseclaw/defenseclaw/internal/observability/redaction"
	collectortracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
)

const (
	aoTracePath     = "/v1/traces"
	aoProject       = "splunk_ao.project.name"
	aoLogstream     = "splunk_ao.logstream.name"
	aoSurfaceID     = "agent_surface_id"
	aoControlID     = "agent_control.agent_surface_id"
	aoSpanKind      = "galileo.span.kind"
	aoStreamName    = "default"
	localAOPrefix   = "defenseclaw."
	aoControlPrefix = "agent_control."

	aoControlOutcome         = "agent_control.outcome"
	aoControlAppliesTo       = "agent_control.applies_to"
	aoControlCheckStage      = "agent_control.check_stage"
	aoControlDestinationTool = "agent_control.destination_tool.tool_name"
	aoControlDestinationLLM  = "agent_control.destination_llm.name"
	aoControlDestinationAPI  = "agent_control.destination_api.name"
	aoRootControlPayload     = "managed_ao_root_control"
)

// NewManagedAOTraceAdapter uses the projected OTLP transport for a
// release-owned AO destination. The bearer is obtained at delivery time,
// after the request has passed projection and size validation.
func (factory *Factory) NewManagedAOTraceAdapter(
	ctx context.Context,
	activityParents *ManagedAOActivityParents,
	bearer func(context.Context, string) (string, delivery.DeliveryOutcome),
) (*ProjectedTraceAdapter, error) {
	if factory == nil || bearer == nil {
		return nil, newError(ErrorInvalidConfig, nil)
	}
	config := factory.signals[observability.SignalTraces]
	if config.protocol != ProtocolHTTP || config.url == nil || len(config.headers) != 0 ||
		(config.path != "" && config.path != aoTracePath) {
		return nil, newError(ErrorInvalidConfig, nil)
	}
	host, _ := netip.ParseAddr(config.url.Hostname())
	secure := config.url.Scheme == "https" && config.tls != nil && !config.tls.InsecureSkipVerify
	localTunnel := config.url.Scheme == "http" && config.tls == nil &&
		config.policy.AllowPrivateNetworks && host.IsLoopback() && host.Zone() == ""
	if !secure && !localTunnel {
		return nil, newError(ErrorInvalidConfig, nil)
	}
	adapter, err := factory.NewProjectedTraceAdapter(ctx, canonicalTraceProjectedBuilder{managedAO: true})
	if err != nil {
		return nil, err
	}
	adapter.aoBearer = bearer
	adapter.aoActivityParents = activityParents
	return adapter, nil
}

// acknowledgeAOActivity makes a fully acknowledged activity span available
// for control projection before the adapter reports delivery success.
func (adapter *ProjectedTraceAdapter) acknowledgeAOActivity(request *collectortracepb.ExportTraceServiceRequest) {
	if adapter.aoActivityParents == nil || adapter.destination != config.ObservabilityV8ManagedAOActivity {
		return
	}
	for _, resource := range request.GetResourceSpans() {
		product := aoAttribute(resource.GetResource().GetAttributes(), aoProject)
		for _, scope := range resource.GetScopeSpans() {
			for _, span := range scope.GetSpans() {
				adapter.aoActivityParents.remember(aoActivityKey{
					trace: hex.EncodeToString(span.GetTraceId()), span: hex.EncodeToString(span.GetSpanId()), product: product,
				}, hex.EncodeToString(span.GetParentSpanId()))
			}
		}
	}
}

// ensureAOInspectionParent preserves sibling topology selected before enqueue
// or co-exports a content-free parent when the operation was unavailable.
// Both span IDs stay stable across retries.
func (adapter *ProjectedTraceAdapter) ensureAOInspectionParent(request *collectortracepb.ExportTraceServiceRequest, rootControl bool) bool {
	if adapter.destination != config.ObservabilityV8ManagedAOControl {
		return true
	}
	resources := request.GetResourceSpans()
	if len(resources) != 1 {
		return false
	}
	scopes := resources[0].GetScopeSpans()
	if len(scopes) != 1 || len(scopes[0].GetSpans()) != 1 {
		return false
	}
	control := scopes[0].GetSpans()[0]
	if len(control.GetSpanId()) != 8 || aoAttribute(control.GetAttributes(), aoSpanKind) != "control" {
		return false
	}
	if rootControl || len(control.GetParentSpanId()) != 0 {
		return true
	}
	// The canonical projector has validated the original nonzero span ID.
	// Its successor is distinct on this inspection trace, including at wraparound.
	parentID := binary.BigEndian.Uint64(control.GetSpanId()) + 1
	if parentID == 0 {
		parentID = 1
	}
	id := binary.BigEndian.AppendUint64(nil, parentID)
	parent := minimalAOInspectionParent(control, id)
	control.ParentSpanId = id
	scopes[0].Spans = []*tracepb.Span{parent, control}
	return true
}

func minimalAOInspectionParent(control *tracepb.Span, id []byte) *tracepb.Span {
	attributes := control.GetAttributes()
	operation, kind, nameKey, name := "invoke_workflow", "CHAIN", "gen_ai.workflow.name", "defenseclaw_inspection"
	switch aoAttribute(attributes, aoControlAppliesTo) {
	case "tool_call":
		operation, kind, nameKey = "execute_tool", "TOOL", "gen_ai.tool.name"
		name = aoAttribute(attributes, aoControlDestinationTool)
	case "llm_call":
		if aoAttribute(attributes, aoControlCheckStage) == "pre" {
			operation, kind, nameKey = "invoke_agent", "AGENT", "gen_ai.agent.name"
			name = aoAttribute(attributes, "gen_ai.agent.name")
		} else {
			operation, kind, nameKey, name = "chat", "LLM", "", ""
		}
	}
	parent := &tracepb.Span{
		TraceId: control.GetTraceId(), SpanId: id, Flags: control.GetFlags(),
		Name: operation, Kind: tracepb.Span_SPAN_KIND_INTERNAL,
		StartTimeUnixNano: control.GetStartTimeUnixNano(), EndTimeUnixNano: control.GetEndTimeUnixNano(),
		Attributes: []*commonpb.KeyValue{
			aoString("gen_ai.operation.name", operation),
			aoString("openinference.span.kind", kind),
			aoString(aoSurfaceID, aoAttribute(attributes, aoControlID)),
		},
	}
	if name != "" {
		parent.Name += " " + name
		parent.Attributes = append(parent.Attributes, aoString(nameKey, name))
	}
	if aoAttribute(attributes, aoControlOutcome) == "BLOCK" {
		parent.Status = &tracepb.Status{Code: tracepb.Status_STATUS_CODE_ERROR}
	}
	return parent
}

// ManagedAOActivityParents keeps a bounded, generation-local index of activity
// spans acknowledged by the proxy. The product is part of the key so another
// AO project's spans cannot be parents.
type ManagedAOActivityParents struct {
	mu     sync.Mutex
	next   int
	recent []aoActivityKey
	known  map[aoActivityKey]string
}

const managedAOParentCapacity = 2048

type aoActivityKey struct {
	trace, span, product string
}

func (parents *ManagedAOActivityParents) remember(key aoActivityKey, parentID string) {
	parents.mu.Lock()
	defer parents.mu.Unlock()
	if _, known := parents.known[key]; known {
		return
	}
	if parents.known == nil {
		parents.known = make(map[aoActivityKey]string, managedAOParentCapacity)
		parents.recent = make([]aoActivityKey, 0, managedAOParentCapacity)
	}
	if len(parents.recent) < managedAOParentCapacity {
		parents.recent = append(parents.recent, key)
	} else {
		delete(parents.known, parents.recent[parents.next])
		parents.recent[parents.next] = key
		parents.next = (parents.next + 1) % managedAOParentCapacity
	}
	parents.known[key] = parentID
}

func (parents *ManagedAOActivityParents) parent(key aoActivityKey) (string, bool) {
	parents.mu.Lock()
	defer parents.mu.Unlock()
	parentID, known := parents.known[key]
	return parentID, known
}

// One adapter belongs to one managed enrollment. Its dispatcher must keep
// products and signal classes in separate batches.
type aoTracePartition struct {
	product string
	control bool
}

func (partition *aoTracePartition) project(converted canonicalProjectedSpan) bool {
	attributes := converted.span.Attributes
	surfaceID := aoAttribute(attributes, aoSurfaceID)
	_, product, valid := avcagentid.ParseProductSurfaceID(surfaceID)
	if !valid || aoAttribute(attributes, "project_name") != product {
		return false
	}
	control := string(converted.family) == observability.TelemetryFamilyGuardrailApply
	if partition.product != "" && (partition.product != product || partition.control != control) {
		return false
	}
	partition.product, partition.control = product, control

	resource := converted.resource.Resource
	resource.Attributes = slices.DeleteFunc(resource.Attributes, func(attribute *commonpb.KeyValue) bool {
		key := attribute.GetKey()
		return aoRoutingAttribute(key) || strings.HasPrefix(key, aoControlPrefix)
	})
	if control {
		resource.Attributes = removeAOControlDiagnostics(resource.Attributes)
		for _, scope := range converted.resource.GetScopeSpans() {
			scope.Scope.Attributes = removeAOControlDiagnostics(scope.Scope.Attributes)
		}
		projectAOControl(converted.span, surfaceID)
	} else {
		renameAODiagnostics(resource.Attributes)
		for _, scope := range converted.resource.GetScopeSpans() {
			renameAODiagnostics(scope.Scope.Attributes)
		}
		for _, link := range converted.span.GetLinks() {
			renameAODiagnostics(link.Attributes)
		}
		for _, event := range converted.span.GetEvents() {
			event.Name = aoDiagnosticName(event.GetName())
			renameAODiagnostics(event.Attributes)
		}
		converted.span.Attributes = slices.DeleteFunc(attributes, func(attribute *commonpb.KeyValue) bool {
			key := attribute.GetKey()
			return aoRoutingAttribute(key) || strings.HasPrefix(key, aoControlPrefix)
		})
		renameAODiagnostics(converted.span.Attributes)
	}
	resource.Attributes = append(resource.Attributes, aoString(aoProject, product), aoString(aoLogstream, aoStreamName))
	return true
}

// projectAOControl emits an explicit policy schema projection. Diagnostic
// keys stay in the canonical record for local audit and operator destinations.
func projectAOControl(span *tracepb.Span, surfaceID string) {
	source := span.GetAttributes()
	outcome := "ALLOW"
	switch aoAttribute(source, "defenseclaw.guardrail.effective_action") {
	case "block", "deny":
		outcome = "BLOCK"
	}
	attributes := []*commonpb.KeyValue{
		aoString(aoSpanKind, "control"), aoString(aoControlID, surfaceID),
		aoString(aoControlOutcome, outcome),
		aoString("agent_control.source.name", "endpoint_agent"),
	}

	var stage, selector, operation, destinationKey string
	var destinationName string
	switch aoAttribute(source, "defenseclaw.guardrail.target_type") {
	case "prompt":
		stage, selector, operation = "pre", "input", "llm_call"
	case "completion":
		stage, selector, operation = "post", "output", "llm_call"
	case "tool_call":
		stage, selector, operation = "pre", "input", "tool_call"
	case "tool_response":
		stage, selector, operation = "post", "output", "tool_call"
	case "api_call":
		stage, selector, operation = "pre", "input", "api_call"
	case "api_response":
		stage, selector, operation = "post", "output", "api_call"
	}
	if stage != "" {
		attributes = append(attributes, aoString(aoControlCheckStage, stage),
			aoString("agent_control.selector_path", selector), aoString(aoControlAppliesTo, operation))
	}
	switch operation {
	case "llm_call":
		destinationKey, destinationName = aoControlDestinationLLM, aoAttribute(source, "defenseclaw.guardrail.target_ref")
	case "tool_call":
		destinationKey, destinationName = aoControlDestinationTool, aoAttribute(source, "defenseclaw.guardrail.target_ref")
	case "api_call":
		destinationKey, destinationName = aoControlDestinationAPI, aoAttribute(source, "defenseclaw.guardrail.target_ref")
	}
	if destinationName != "" {
		attributes = append(attributes, aoString("agent_control.control_name", destinationName), aoString(destinationKey, destinationName))
	}
	for _, key := range []string{"gen_ai.conversation.id", "gen_ai.agent.name"} {
		if value := aoAttributeValue(source, key); value != nil {
			attributes = append(attributes, &commonpb.KeyValue{Key: key, Value: value})
		}
	}
	if profiles := aoAttribute(source, "defenseclaw.guardrail.ssp_profile_results"); profiles != "" {
		attributes = append(attributes, aoString("agent_control.profile_results", profiles))
	}
	span.Attributes = attributes
	span.Events = nil
	for _, link := range span.GetLinks() {
		link.Attributes = removeAOControlDiagnostics(link.Attributes)
	}
	if span.Status != nil {
		span.Status.Message = ""
	}
}

func removeAOControlDiagnostics(attributes []*commonpb.KeyValue) []*commonpb.KeyValue {
	return slices.DeleteFunc(attributes, func(attribute *commonpb.KeyValue) bool {
		key := attribute.GetKey()
		return strings.HasPrefix(key, localAOPrefix) || strings.HasPrefix(key, aoControlPrefix)
	})
}

func renameAODiagnostics(attributes []*commonpb.KeyValue) {
	for _, attribute := range attributes {
		attribute.Key = aoDiagnosticName(attribute.GetKey())
	}
}

func aoDiagnosticName(name string) string {
	if suffix, ok := strings.CutPrefix(name, localAOPrefix); ok {
		return aoControlPrefix + suffix
	}
	return name
}

func aoRoutingAttribute(key string) bool {
	switch key {
	case aoProject, aoLogstream, "splunk_ao.project.id", "splunk_ao.logstream.id",
		"splunk_ao.agentstream.id", "splunk_ao.agentstream.name", "splunk_ao.experiment.id":
		return true
	default:
		return false
	}
}

func aoAttribute(attributes []*commonpb.KeyValue, key string) string {
	return aoAttributeValue(attributes, key).GetStringValue()
}

func aoAttributeValue(attributes []*commonpb.KeyValue, key string) *commonpb.AnyValue {
	for _, attribute := range attributes {
		if attribute.GetKey() == key {
			return attribute.GetValue()
		}
	}
	return nil
}

func aoString(key, value string) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: key, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: value}}}
}

func managedAOProfile(projection map[string]any) bool {
	switch redaction.ProfileName(text(projection, "redaction_profile")) {
	case redaction.ProfileSensitive, redaction.ProfileContent, redaction.ProfileStrict:
		return true
	default:
		return false
	}
}

// managedAORecordEligible screens other producers and unresolved observations before consuming a
// queue slot. The projected-wire builder checks attribution again before CMID
// authorization is attached.
func managedAORecordEligible(record observability.Record, destination string) bool {
	control := string(record.EventName()) == observability.TelemetryFamilyGuardrailApply
	if control != (destination == config.ObservabilityV8ManagedAOControl) {
		return false
	}
	if control && (record.Provenance().Producer != observability.ManagedAOInspectionProducer || record.Action() != "inspect") {
		return false
	}
	value, ok := record.Body()
	if !ok {
		return false
	}
	body, err := value.Object()
	if err != nil {
		return false
	}
	attributes, ok := object(body, "attributes")
	if !ok {
		return false
	}
	_, product, valid := avcagentid.ParseProductSurfaceID(text(attributes, aoSurfaceID))
	if !valid || product != text(attributes, "project_name") {
		return false
	}
	if control {
		wouldBlock, _ := attributes["defenseclaw.guardrail.would_block"].(bool)
		return observability.ManagedAOReportableDecision(text(attributes, "defenseclaw.guardrail.effective_action"), wouldBlock)
	}
	return true
}

// The proxy also forwards the O11y acknowledgement as-is. Its accepted
// count is evidence of receipt only. It cannot prove the destination.
func managedAOAcknowledged(contentType string, body []byte, spanCount int) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil || mt != "application/json" || spanCount <= 0 {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	if token, err := decoder.Token(); err != nil || token != "valid" {
		return false
	}
	var accepted int
	if err := decoder.Decode(&accepted); err != nil || accepted != spanCount {
		return false
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return false
	}
	_, err = decoder.Token()
	return err == io.EOF
}
