// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package otlp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/netguard"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
	collectortracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	grpcstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	projectedTraceRequestBaseBytes = 128
	projectedTraceItemWrapperBytes = 65_536
	maxTraceResponseBodyBytes      = 64 * 1024
)

// ProjectedTraceRequest is a complete OTLP request derived only from immutable,
// destination-projected batch items. CanaryTraceIDs may contain only complete
// two-span canaries present in Request; acknowledgement is emitted only after a
// response accepts the complete request without partial rejection.
type ProjectedTraceRequest struct {
	Request        *collectortracepb.ExportTraceServiceRequest
	CanaryTraceIDs []string
	aoRootControl  bool
}

// ProjectedTraceRequestBuilder is the explicit boundary between central
// projection/redaction and OTLP transport. Implementations must reject raw
// canonical records and mixed compatibility profiles. The transport validates
// the resulting span count and protobuf size before attempting delivery.
type ProjectedTraceRequestBuilder interface {
	BuildProjectedTraceRequest(destination string, batch delivery.Batch) (ProjectedTraceRequest, bool)
}

// ProjectedTraceAdapter transports already-projected trace records. It never
// receives an SDK ReadOnlySpan or canonical producer record, so it cannot reach
// back around destination routing/redaction. The common delivery dispatcher owns
// queueing, batching, and retry.
type ProjectedTraceAdapter struct {
	config            signalConfig
	destination       string
	builder           ProjectedTraceRequestBuilder
	aoBearer          func(context.Context, string) (string, delivery.DeliveryOutcome)
	aoActivityParents *ManagedAOActivityParents
	httpClient        *http.Client
	httpTransport     *http.Transport
	connection        *grpc.ClientConn
	grpcClient        collectortracepb.TraceServiceClient
	maxBytes          int
	counters          mutableCounters
	gate              chan struct{}
	closed            bool
}

// NewProjectedTraceAdapter claims one protobuf trace transport. The caller
// supplies the only accepted projected builder; canonical records and SDK spans
// never cross this boundary.
func (factory *Factory) NewProjectedTraceAdapter(
	ctx context.Context,
	builder ProjectedTraceRequestBuilder,
) (*ProjectedTraceAdapter, error) {
	if ctx == nil || builder == nil {
		return nil, newError(ErrorInvalidConfig, nil)
	}
	config, err := factory.claim(observability.SignalTraces)
	if err != nil {
		return nil, err
	}
	adapter := &ProjectedTraceAdapter{
		config: config, destination: factory.config.Destination,
		builder:  builder,
		maxBytes: factory.config.Batch.MaxExportBatchBytes, gate: make(chan struct{}, 1),
	}
	if config.protocol == ProtocolHTTP {
		adapter.httpClient, adapter.httpTransport = newHTTPClient(config)
	} else {
		connection, connectionErr := newGRPCConnection(config)
		if connectionErr != nil {
			return nil, connectionErr
		}
		adapter.connection = connection
		adapter.grpcClient = collectortracepb.NewTraceServiceClient(connection)
	}
	adapter.gate <- struct{}{}
	return adapter, nil
}

// NewCanonicalTraceAdapter claims the general OTLP direct-span transport for
// destination-routed and redacted canonical trace projections.
func (factory *Factory) NewCanonicalTraceAdapter(ctx context.Context) (*ProjectedTraceAdapter, error) {
	return factory.NewProjectedTraceAdapter(ctx, canonicalTraceProjectedBuilder{})
}

// EncodedSize conservatively accounts for the complete protobuf request. The
// fixed per-item allowance is the same reviewed projection-wrapper ceiling used
// by OTLP logs; Deliver verifies the exact marshaled request remains below it.
func (*ProjectedTraceAdapter) EncodedSize(projectedSizes []int) (int, bool) {
	total := projectedTraceRequestBaseBytes
	for _, size := range projectedSizes {
		if size < 0 || size > maxInt-projectedTraceItemWrapperBytes ||
			total > maxInt-size-projectedTraceItemWrapperBytes {
			return 0, false
		}
		total += size + projectedTraceItemWrapperBytes
	}
	return total, true
}

func (adapter *ProjectedTraceAdapter) Deliver(ctx context.Context, batch delivery.Batch) delivery.DeliveryResult {
	if adapter == nil || ctx == nil || adapter.builder == nil || batch.Len() <= 0 {
		return deliveryResult(delivery.OutcomePermanentPayload)
	}
	estimate, ok := adapter.EncodedSize(batchSizes(batch))
	if !ok || estimate != batch.EncodedSize() || estimate > adapter.maxBytes {
		return deliveryResult(delivery.OutcomePermanentPayload)
	}
	projected, ok := buildProjectedTraceRequestSafely(adapter.builder, adapter.destination, batch)
	if !ok || projected.Request == nil || countTraceSpans(projected.Request) != batch.Len() ||
		(adapter.aoBearer != nil && !adapter.ensureAOInspectionParent(projected.Request, projected.aoRootControl)) ||
		proto.Size(projected.Request) > estimate {
		return deliveryResult(delivery.OutcomePermanentPayload)
	}
	if !adapter.lock(ctx) {
		return deliveryResult(delivery.OutcomeTransient)
	}
	defer adapter.unlock()
	if adapter.closed {
		return deliveryResult(delivery.OutcomePermanentPayload)
	}
	adapter.counters.accepted.Add(uint64(batch.Len()))
	attemptContext, cancel := context.WithTimeout(ctx, adapter.config.timeout)
	defer cancel()
	if adapter.config.protocol == ProtocolHTTP {
		return adapter.deliverHTTP(attemptContext, projected, batch.Len())
	}
	return adapter.deliverGRPC(attemptContext, projected, batch.Len())
}

func buildProjectedTraceRequestSafely(
	builder ProjectedTraceRequestBuilder,
	destination string,
	batch delivery.Batch,
) (result ProjectedTraceRequest, ok bool) {
	defer func() {
		if recover() != nil {
			result, ok = ProjectedTraceRequest{}, false
		}
	}()
	return builder.BuildProjectedTraceRequest(destination, batch)
}

func (adapter *ProjectedTraceAdapter) deliverHTTP(
	ctx context.Context,
	projected ProjectedTraceRequest,
	spanCount int,
) delivery.DeliveryResult {
	encoded, err := proto.Marshal(projected.Request)
	if err != nil {
		adapter.recordTraceFailure(spanCount)
		return deliveryResult(delivery.OutcomePermanentPayload)
	}
	var token string
	if adapter.aoBearer != nil {
		var outcome delivery.DeliveryOutcome
		token, outcome = adapter.aoBearer(ctx, "")
		if outcome != "" {
			return deliveryResult(outcome)
		}
		if token == "" {
			return deliveryResult(delivery.OutcomeAuthentication)
		}
	}
	response, failure := adapter.postProjectedTraceHTTP(ctx, encoded, token, spanCount)
	if response == nil {
		return failure
	}
	if response.StatusCode == http.StatusUnauthorized && adapter.aoBearer != nil {
		_ = response.Body.Close()
		rejected := token
		fresh, outcome := adapter.aoBearer(ctx, rejected)
		if outcome != "" {
			return deliveryResult(outcome)
		}
		if fresh == "" || fresh == rejected {
			return deliveryResult(delivery.OutcomeAuthentication)
		}
		response, failure = adapter.postProjectedTraceHTTP(ctx, encoded, fresh, spanCount)
		if response == nil {
			return failure
		}
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		return failedResult(delivery.OutcomeAuthentication, httpStatusFailureCode(response.StatusCode))
	}
	if response.StatusCode == http.StatusRequestTimeout || response.StatusCode == http.StatusTooEarly ||
		response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500 {
		return failedResult(delivery.OutcomeTransient, httpStatusFailureCode(response.StatusCode))
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		logHTTPRejection(adapter.destination, observability.SignalTraces, response, spanCount,
			distinctSpanNames(projected.Request))
		return failedResult(delivery.OutcomePermanentPayload, httpStatusFailureCode(response.StatusCode))
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxTraceResponseBodyBytes+1))
	if readErr != nil || len(body) > maxTraceResponseBodyBytes {
		return deliveryResult(delivery.OutcomeAmbiguous)
	}
	contentType := response.Header.Get("Content-Type")
	if adapter.aoBearer != nil {
		if managedAOAcknowledged(contentType, body, countTraceSpans(projected.Request)) {
			return adapter.classifyTraceResponse(&collectortracepb.ExportTraceServiceResponse{}, spanCount, projected)
		}
		// Activity spans can become parents only after the proxy confirms receipt.
		if adapter.destination == config.ObservabilityV8ManagedAOActivity {
			return deliveryResult(delivery.OutcomeAmbiguous)
		}
	}
	result, ok := decodeProjectedTraceHTTPResponse(contentType, body)
	if !ok {
		return deliveryResult(delivery.OutcomeAmbiguous)
	}
	return adapter.classifyTraceResponse(result, spanCount, projected)
}

func (adapter *ProjectedTraceAdapter) postProjectedTraceHTTP(
	ctx context.Context, encoded []byte, token string, spanCount int,
) (*http.Response, delivery.DeliveryResult) {
	request, err := http.NewRequestWithContext(
		ctx, http.MethodPost, signalURL(adapter.config), bytes.NewReader(encoded),
	)
	if err != nil {
		adapter.recordTraceFailure(spanCount)
		return nil, deliveryResult(delivery.OutcomePermanentPayload)
	}
	request.Header.Set("Content-Type", "application/x-protobuf")
	for key, value := range adapter.config.headers {
		request.Header.Set(key, value)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	var wroteRequest atomic.Bool
	request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { wroteRequest.Store(true) },
	}))
	dialSequence := adapter.config.tracker.snapshot()
	response, err := adapter.httpClient.Do(request)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		switch {
		case adapter.config.tracker.unsafeSince(dialSequence),
			errors.Is(err, netguard.ErrV8AddressProhibited),
			errors.Is(err, netguard.ErrV8EndpointInvalid),
			errors.Is(err, netguard.ErrV8RedirectBlocked):
			return nil, failedResult(delivery.OutcomeUnsafeEndpoint, delivery.FailureCodeEndpointProhibited)
		case wroteRequest.Load():
			return nil, failedResult(delivery.OutcomeAmbiguous, delivery.FailureCodeAcknowledgementLost)
		default:
			code := transportFailureCode(err)
			endpoint, proxied := transportRoute(adapter.config)
			logTransportFailure(adapter.destination, observability.SignalTraces, code, spanCount, endpoint, proxied)
			return nil, failedResult(delivery.OutcomeTransient, code)
		}
	}
	if response == nil {
		return nil, failedResult(delivery.OutcomeAmbiguous, delivery.FailureCodeAcknowledgementLost)
	}
	return response, delivery.DeliveryResult{}
}

// decodeProjectedTraceHTTPResponse accepts the two OTLP/HTTP response
// encodings selected by Content-Type. An empty 2xx body is the zero response
// only when Content-Type is absent or selects one of those encodings. A
// non-empty response without Content-Type retains the historical protobuf
// interpretation, while malformed or unsupported media types fail closed.
func decodeProjectedTraceHTTPResponse(
	contentType string,
	body []byte,
) (*collectortracepb.ExportTraceServiceResponse, bool) {
	result := &collectortracepb.ExportTraceServiceResponse{}
	mediaType := "application/x-protobuf"
	if raw := strings.TrimSpace(contentType); raw != "" {
		parsed, _, err := mime.ParseMediaType(raw)
		if err != nil {
			return nil, false
		}
		mediaType = strings.ToLower(parsed)
	}
	if mediaType != "application/x-protobuf" && mediaType != "application/json" {
		return nil, false
	}
	if len(body) == 0 {
		return result, true
	}
	switch mediaType {
	case "application/x-protobuf":
		if err := proto.Unmarshal(body, result); err != nil {
			return nil, false
		}
	case "application/json":
		if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(body, result); err != nil {
			return nil, false
		}
	}
	return result, true
}

func (adapter *ProjectedTraceAdapter) deliverGRPC(
	ctx context.Context,
	projected ProjectedTraceRequest,
	spanCount int,
) delivery.DeliveryResult {
	if adapter.grpcClient == nil {
		return deliveryResult(delivery.OutcomePermanentPayload)
	}
	if len(adapter.config.headers) > 0 {
		pairs := make([]string, 0, len(adapter.config.headers)*2)
		for key, value := range adapter.config.headers {
			pairs = append(pairs, key, value)
		}
		ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs(pairs...))
	}
	dialSequence := adapter.config.tracker.snapshot()
	redialGRPC(ctx, adapter.connection)
	response, err := adapter.grpcClient.Export(ctx, projected.Request, grpc.WaitForReady(false))
	if err != nil {
		if adapter.config.tracker.unsafeSince(dialSequence) ||
			errors.Is(err, netguard.ErrV8AddressProhibited) || errors.Is(err, netguard.ErrV8EndpointInvalid) {
			return failedResult(delivery.OutcomeUnsafeEndpoint, delivery.FailureCodeEndpointProhibited)
		}
		code := grpcFailureCode(err)
		switch grpcstatus.Code(err) {
		case codes.Unauthenticated, codes.PermissionDenied:
			return failedResult(delivery.OutcomeAuthentication, code)
		case codes.InvalidArgument, codes.NotFound, codes.AlreadyExists, codes.FailedPrecondition,
			codes.OutOfRange, codes.Unimplemented:
			adapter.recordTraceFailure(spanCount)
			return failedResult(delivery.OutcomePermanentPayload, code)
		default:
			return failedResult(delivery.OutcomeAmbiguous, code)
		}
	}
	if response == nil {
		return deliveryResult(delivery.OutcomeAmbiguous)
	}
	return adapter.classifyTraceResponse(response, spanCount, projected)
}

func (adapter *ProjectedTraceAdapter) classifyTraceResponse(
	result *collectortracepb.ExportTraceServiceResponse,
	spanCount int,
	projected ProjectedTraceRequest,
) delivery.DeliveryResult {
	if result == nil {
		return deliveryResult(delivery.OutcomeAmbiguous)
	}
	if result.PartialSuccess != nil && result.PartialSuccess.RejectedSpans < 0 {
		adapter.recordTraceFailure(spanCount)
		return deliveryResult(delivery.OutcomePermanentPayload)
	}
	if result.PartialSuccess != nil && result.PartialSuccess.RejectedSpans > 0 {
		accepted, rejected := adapter.recordTraceSuccess(spanCount, result.PartialSuccess.RejectedSpans)
		logPartialRejection(adapter.destination, observability.SignalTraces, rejected, spanCount,
			result.PartialSuccess.ErrorMessage)
		if accepted > 0 && rejected > 0 {
			return delivery.DeliveryResult{
				Outcome: delivery.OutcomePartial, DeliveredItems: accepted, RejectedItems: rejected,
			}
		}
		// The collector answered 2xx but refused every span (Galileo does this
		// for spans it cannot read). Name it as a refusal, not "unspecified".
		return failedResult(delivery.OutcomePermanentPayload, delivery.FailureCodeHTTPRejected)
	}
	adapter.acknowledgeAOActivity(projected.Request)
	adapter.recordTraceSuccess(spanCount, 0)
	for _, traceID := range projected.CanaryTraceIDs {
		observeCanaryAcknowledgement(adapter.config.canary, CanaryAcknowledgement{
			Destination: adapter.destination, TraceID: traceID,
		})
	}
	return deliveryResult(delivery.OutcomeDelivered)
}

func (adapter *ProjectedTraceAdapter) recordTraceFailure(total int) {
	if total <= 0 {
		return
	}
	adapter.counters.failed.Add(uint64(total))
	observe(adapter.config.observer, SignalEvent{
		Signal: observability.SignalTraces, Outcome: SignalOutcomeExportFailed, Count: uint64(total),
	})
}

func (adapter *ProjectedTraceAdapter) recordTraceSuccess(total int, rejected int64) (int, int) {
	if total < 0 {
		total = 0
	}
	if rejected < 0 {
		rejected = 0
	}
	if rejected > int64(total) {
		rejected = int64(total)
	}
	accepted := total - int(rejected)
	if accepted > 0 {
		adapter.counters.exported.Add(uint64(accepted))
		observe(adapter.config.observer, SignalEvent{
			Signal: observability.SignalTraces, Outcome: SignalOutcomeExported, Count: uint64(accepted),
		})
	}
	if rejected > 0 {
		adapter.counters.rejectedPartial.Add(uint64(rejected))
		observe(adapter.config.observer, SignalEvent{
			Signal: observability.SignalTraces, Outcome: SignalOutcomePartialRejected, Count: uint64(rejected),
		})
	}
	return accepted, int(rejected)
}

func (adapter *ProjectedTraceAdapter) Close(ctx context.Context) error {
	if adapter == nil {
		return nil
	}
	if ctx == nil {
		return newError(ErrorShutdown, nil)
	}
	if !adapter.lock(ctx) {
		return newError(ErrorShutdown, ctx.Err())
	}
	defer adapter.unlock()
	if adapter.closed {
		return nil
	}
	closeHTTPTransport(adapter.httpTransport)
	if adapter.connection != nil {
		if err := adapter.connection.Close(); err != nil {
			return newError(ErrorShutdown, err)
		}
	}
	adapter.closed = true
	return nil
}

func (adapter *ProjectedTraceAdapter) lock(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-adapter.gate:
		return true
	}
}

func (adapter *ProjectedTraceAdapter) unlock() { adapter.gate <- struct{}{} }

func (adapter *ProjectedTraceAdapter) Counters() ExportCounters {
	if adapter == nil {
		return ExportCounters{}
	}
	return adapter.counters.snapshot()
}

func countTraceSpans(request *collectortracepb.ExportTraceServiceRequest) int {
	if request == nil {
		return 0
	}
	total := 0
	for _, resource := range request.ResourceSpans {
		if resource == nil {
			continue
		}
		for _, scope := range resource.ScopeSpans {
			if scope != nil {
				total += len(scope.Spans)
			}
		}
	}
	return total
}
