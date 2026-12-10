// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package observability

import "reflect"

type generatedFieldOp uint8

const (
	generatedFieldRequiredScalar generatedFieldOp = iota
	generatedFieldOptionalScalar
	generatedFieldRequiredStringSlice
	generatedFieldOptionalStringSlice
	generatedFieldRequiredStructured
	generatedFieldOptionalStructured
)

type generatedOutcomeMode uint8

const (
	generatedOutcomeAbsent generatedOutcomeMode = iota
	generatedOutcomeRequired
	generatedOutcomeOptional
)

type generatedStructuredEncoderFn func(key string, raw any) (familyFieldValue, error)

type generatedFieldBinding struct {
	key        string
	fieldIdx   uint16
	op         generatedFieldOp
	encoderIdx uint8
}

type generatedConditionBinding struct {
	id       string
	fieldIdx uint16
	optional bool
}

type generatedLogBuildSpec struct {
	familyID       string
	outcomeMode    generatedOutcomeMode
	outcomeIdx     uint16
	mandatoryConst bool
	mandatoryIdx   []uint16
	valStart       uint16
	valLen         uint16
	condStart      uint16
	condLen        uint16
}

type generatedSpanBuildSpec struct {
	familyID  string
	valStart  uint16
	valLen    uint16
	resStart  uint16
	resLen    uint16
	condStart uint16
	condLen   uint16
}

type generatedMetricBuildSpec struct {
	familyID  string
	valStart  uint16
	valLen    uint16
	condStart uint16
	condLen   uint16
}

type generatedEventBuildSpec struct {
	eventIdx  uint16
	valStart  uint16
	valLen    uint16
	condStart uint16
	condLen   uint16
}

type generatedLinkBuildSpec struct {
	relation  string
	valStart  uint16
	valLen    uint16
	condStart uint16
	condLen   uint16
}

type generatedDomainBindingPools struct {
	fields     []generatedFieldBinding
	conditions []generatedConditionBinding
	encoders   []generatedStructuredEncoderFn
	logs       []generatedLogBuildSpec
	spans      []generatedSpanBuildSpec
	metrics    []generatedMetricBuildSpec
	events     []generatedEventBuildSpec
	links      []generatedLinkBuildSpec
}

var (
	reflectTypeString  = reflect.TypeFor[string]()
	reflectTypeBool    = reflect.TypeFor[bool]()
	reflectTypeInt64   = reflect.TypeFor[int64]()
	reflectTypeUint32  = reflect.TypeFor[uint32]()
	reflectTypeUint64  = reflect.TypeFor[uint64]()
	reflectTypeFloat64 = reflect.TypeFor[float64]()
)

func extractGeneratedOptionalValue(fv reflect.Value) (any, bool) {
	if !fv.Field(1).Bool() {
		return nil, false
	}
	inner := fv.Field(0)
	switch inner.Type() {
	case reflectTypeString:
		return inner.String(), true
	case reflectTypeBool:
		return inner.Bool(), true
	case reflectTypeInt64:
		return inner.Int(), true
	case reflectTypeUint32:
		return uint32(inner.Uint()), true
	case reflectTypeUint64:
		return inner.Uint(), true
	case reflectTypeFloat64:
		return inner.Float(), true
	default:
		return fv.Interface().(generatedOptionalReader).generatedOptionalAny()
	}
}

func extractGeneratedFieldValues(
	rv reflect.Value,
	bindings []generatedFieldBinding,
	encoders []generatedStructuredEncoderFn,
) (familyFieldValues, error) {
	if len(bindings) == 0 {
		return familyFieldValues{}, nil
	}
	values := familyFieldValues{}
	for _, binding := range bindings {
		fv := rv.Field(int(binding.fieldIdx))
		switch binding.op {
		case generatedFieldRequiredScalar:
			var val any
			switch fv.Type() {
			case reflectTypeString:
				val = fv.String()
			case reflectTypeBool:
				val = fv.Bool()
			case reflectTypeInt64:
				val = fv.Int()
			case reflectTypeUint32:
				val = uint32(fv.Uint())
			case reflectTypeUint64:
				val = fv.Uint()
			case reflectTypeFloat64:
				val = fv.Float()
			default:
				val = fv.Interface()
			}
			values = append(values, familyFieldValue{key: binding.key, value: val, present: true})
		case generatedFieldOptionalScalar:
			val, present := extractGeneratedOptionalValue(fv)
			if !present {
				continue
			}
			values = append(values, familyFieldValue{key: binding.key, value: val, present: true})
		case generatedFieldRequiredStringSlice:
			src := fv.Interface().([]string)
			values = append(values, familyFieldValue{
				key:     binding.key,
				value:   append([]string(nil), src...),
				present: true,
			})
		case generatedFieldOptionalStringSlice:
			raw, present := extractGeneratedOptionalValue(fv)
			if !present {
				continue
			}
			src := raw.([]string)
			values = append(values, familyFieldValue{
				key:     binding.key,
				value:   append([]string(nil), src...),
				present: true,
			})
		case generatedFieldRequiredStructured:
			encoded, err := encoders[binding.encoderIdx](binding.key, fv.Interface())
			if err != nil {
				return nil, err
			}
			values = append(values, encoded)
		case generatedFieldOptionalStructured:
			raw, present := extractGeneratedOptionalValue(fv)
			if !present {
				continue
			}
			encoded, err := encoders[binding.encoderIdx](binding.key, raw)
			if err != nil {
				return nil, err
			}
			values = append(values, encoded)
		}
	}
	return values, nil
}

func extractGeneratedConditions(rv reflect.Value, bindings []generatedConditionBinding) familyConditionFacts {
	if len(bindings) == 0 {
		return familyConditionFacts{}
	}
	facts := make(familyConditionFacts, len(bindings))
	for i, binding := range bindings {
		fv := rv.Field(int(binding.fieldIdx))
		state := familyConditionFalse
		if binding.optional {
			if fv.Field(1).Bool() && fv.Field(0).Bool() {
				state = familyConditionTrue
			}
		} else if fv.Bool() {
			state = familyConditionTrue
		}
		facts[i] = familyConditionFact{id: binding.id, state: state}
	}
	return facts
}

func (builder *FamilyBuilder) buildGeneratedLogFromSpec(
	pools *generatedDomainBindingPools,
	specIdx uint16,
	envelope FamilyEnvelopeInput,
	severity Optional[Severity],
	logLevel Optional[LogLevel],
	inputPtr any,
) (Record, error) {
	spec := pools.logs[specIdx]
	rv := reflect.ValueOf(inputPtr).Elem()
	values, err := extractGeneratedFieldValues(
		rv,
		pools.fields[spec.valStart:spec.valStart+spec.valLen],
		pools.encoders,
	)
	if err != nil {
		return Record{}, err
	}
	outcome := Absent[Outcome]()
	switch spec.outcomeMode {
	case generatedOutcomeRequired:
		outcome = Present(rv.Field(int(spec.outcomeIdx)).Interface().(Outcome))
	case generatedOutcomeOptional:
		outcome = rv.Field(int(spec.outcomeIdx)).Interface().(Optional[Outcome])
	}
	mandatory := spec.mandatoryConst
	for _, idx := range spec.mandatoryIdx {
		if rv.Field(int(idx)).Bool() {
			mandatory = true
			break
		}
	}
	privateInput := familyLogBuildInput{
		envelope:   envelope,
		severity:   severity,
		logLevel:   logLevel,
		outcome:    outcome,
		values:     values,
		conditions: extractGeneratedConditions(rv, pools.conditions[spec.condStart:spec.condStart+spec.condLen]),
	}
	return builder.buildGeneratedResolvedLog(
		generatedLogDescriptor{id: spec.familyID},
		resolveGeneratedLogMandatory(mandatory),
		privateInput,
	)
}

func (builder *FamilyBuilder) buildGeneratedSpanFromSpec(
	pools *generatedDomainBindingPools,
	specIdx uint16,
	inputPtr any,
) (Record, error) {
	spec := pools.spans[specIdx]
	rv := reflect.ValueOf(inputPtr).Elem()
	values, err := extractGeneratedFieldValues(
		rv,
		pools.fields[spec.valStart:spec.valStart+spec.valLen],
		pools.encoders,
	)
	if err != nil {
		return Record{}, err
	}
	resourceValues, err := extractGeneratedFieldValues(
		rv,
		pools.fields[spec.resStart:spec.resStart+spec.resLen],
		pools.encoders,
	)
	if err != nil {
		return Record{}, err
	}
	resource, dynamicResourceFields, err := mergeFamilyTraceResource(
		rv.Field(9).Interface().(TraceResourceInput),
		resourceValues,
		generatedTelemetryResourceContract(),
	)
	if err != nil {
		return Record{}, err
	}
	events := rv.Field(12).Interface().([]TraceEventInput)
	links := rv.Field(14).Interface().([]TraceLinkInput)
	privateInput := familyTraceBuildInput{
		envelope:               rv.Field(0).Interface().(FamilyEnvelopeInput),
		outcome:                Present(rv.Field(1).Interface().(Outcome)),
		kind:                   rv.Field(2).String(),
		startTimeUnixNano:      rv.Field(3).Uint(),
		endTimeUnixNano:        rv.Field(4).Uint(),
		parentSpanID:           rv.Field(5).Interface().(Optional[string]),
		traceState:             rv.Field(6).Interface().(Optional[string]),
		flags:                  uint32(rv.Field(7).Uint()),
		status:                 rv.Field(8).Interface().(TraceStatusInput),
		resource:               resource,
		scope:                  rv.Field(10).Interface().(TraceScopeInput),
		droppedAttributesCount: rv.Field(11).Interface().(Optional[uint32]),
		events:                 append([]TraceEventInput(nil), events...),
		droppedEventsCount:     rv.Field(13).Interface().(Optional[uint32]),
		links:                  append([]TraceLinkInput(nil), links...),
		droppedLinksCount:      rv.Field(15).Interface().(Optional[uint32]),
		values:                 values,
		conditions:             extractGeneratedConditions(rv, pools.conditions[spec.condStart:spec.condStart+spec.condLen]),
	}
	return builder.buildGeneratedTrace(
		generatedSpanDescriptor{id: spec.familyID, dynamicResourceFields: dynamicResourceFields},
		privateInput,
	)
}

func (builder *FamilyBuilder) buildGeneratedMetricFromSpec(
	pools *generatedDomainBindingPools,
	specIdx uint16,
	envelope FamilyEnvelopeInput,
	value familyMetricNumber,
	inputPtr any,
) (Record, error) {
	spec := pools.metrics[specIdx]
	rv := reflect.ValueOf(inputPtr).Elem()
	labels, err := extractGeneratedFieldValues(
		rv,
		pools.fields[spec.valStart:spec.valStart+spec.valLen],
		pools.encoders,
	)
	if err != nil {
		return Record{}, err
	}
	privateInput := familyMetricBuildInput{
		envelope:   envelope,
		value:      value,
		labels:     labels,
		conditions: extractGeneratedConditions(rv, pools.conditions[spec.condStart:spec.condStart+spec.condLen]),
	}
	return builder.buildGeneratedMetric(generatedMetricDescriptor{id: spec.familyID}, privateInput)
}

func buildGeneratedEventFromSpec(
	pools *generatedDomainBindingPools,
	specIdx uint16,
	timeUnixNano uint64,
	droppedAttributesCount Optional[uint32],
	inputPtr any,
) (TraceEventInput, error) {
	spec := pools.events[specIdx]
	rv := reflect.ValueOf(inputPtr).Elem()
	values, err := extractGeneratedFieldValues(
		rv,
		pools.fields[spec.valStart:spec.valStart+spec.valLen],
		pools.encoders,
	)
	if err != nil {
		return TraceEventInput{}, err
	}
	return TraceEventInput{
		TimeUnixNano:           timeUnixNano,
		DroppedAttributesCount: droppedAttributesCount,
		contract:               generatedEventContractAt(spec.eventIdx),
		values:                 values,
		conditions:             extractGeneratedConditions(rv, pools.conditions[spec.condStart:spec.condStart+spec.condLen]),
	}, nil
}

func buildGeneratedLinkFromSpec(
	pools *generatedDomainBindingPools,
	specIdx uint16,
	traceID string,
	spanID string,
	traceState Optional[string],
	droppedAttributesCount Optional[uint32],
	inputPtr any,
) (TraceLinkInput, error) {
	spec := pools.links[specIdx]
	rv := reflect.ValueOf(inputPtr).Elem()
	values, err := extractGeneratedFieldValues(
		rv,
		pools.fields[spec.valStart:spec.valStart+spec.valLen],
		pools.encoders,
	)
	if err != nil {
		return TraceLinkInput{}, err
	}
	return TraceLinkInput{
		TraceID:                traceID,
		SpanID:                 spanID,
		TraceState:             traceState,
		DroppedAttributesCount: droppedAttributesCount,
		relation:               spec.relation,
		values:                 values,
		conditions:             extractGeneratedConditions(rv, pools.conditions[spec.condStart:spec.condStart+spec.condLen]),
	}, nil
}
