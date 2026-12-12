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

// Compact concrete descriptor types shared by every generated telemetry family.
// Keeping three concrete types instead of one struct per family avoids hundreds
// of identical method wrappers and interface tables in the compiled binary while
// preserving the exact familyDescriptor / metric / trace contract interfaces.

type generatedLogDescriptor struct {
	id string
}

func (descriptor generatedLogDescriptor) familyDescriptorContract() familyDescriptorContract {
	return generatedFamilyBaseContracts()[descriptor.id]
}

type generatedMetricDescriptor struct {
	id string
}

func (descriptor generatedMetricDescriptor) familyDescriptorContract() familyDescriptorContract {
	return generatedFamilyBaseContracts()[descriptor.id]
}

func (descriptor generatedMetricDescriptor) familyMetricContract() familyMetricContract {
	return generatedFamilyMetricContracts()[descriptor.id]
}

type generatedSpanDescriptor struct {
	id                    string
	dynamicResourceFields []familyFieldDescriptor
}

func (descriptor generatedSpanDescriptor) familyDescriptorContract() familyDescriptorContract {
	return generatedFamilyBaseContracts()[descriptor.id]
}

func (descriptor generatedSpanDescriptor) familyTraceContract() familyTraceContract {
	contract := generatedFamilyTraceContracts()[descriptor.id]
	if len(descriptor.dynamicResourceFields) > 0 {
		contract.resourceFields = append(
			append([]familyFieldDescriptor(nil), contract.resourceFields...),
			descriptor.dynamicResourceFields...,
		)
	}
	return contract
}

type generatedBaseContractRow struct {
	id                  string
	identity            EventIdentity
	familySchemaVersion uint32
	outcome             familyOutcomePolicy
	fieldIdx            []uint16
	relationIdx         []uint16
}

type generatedMetricContractRow struct {
	id              string
	valueType       familyMetricNumberType
	attributeLimits familyStructuredLimits
	instrumentName  string
	instrumentType  string
	unit            string
	temporality     string
}

type generatedEventContractRow struct {
	id       string
	name     string
	fieldIdx []uint16
}

type generatedTraceContractRow struct {
	id                 string
	allowedKinds       []string
	spanName           []spanNamePart
	attributeLimits    familyStructuredLimits
	resourceFieldIdx   []uint16
	resourceLimits     familyStructuredLimits
	scopeFieldIdx      []uint16
	scopeLimits        familyStructuredLimits
	eventIdx           []uint16
	eventLimits        familyStructuredLimits
	maxEvents          int
	allowedLinks       []string
	linkFieldIdx       []uint16
	linkLimits         familyStructuredLimits
	maxLinks           int
	scopeName          string
	scopeSchemaURL     string
	traceSchemaVersion string
	semanticProfile    string
}

func resolveGeneratedFieldPool(pool []familyFieldDescriptor, indices []uint16) []familyFieldDescriptor {
	if len(indices) == 0 {
		return nil
	}
	result := make([]familyFieldDescriptor, len(indices))
	for i, idx := range indices {
		result[i] = pool[idx]
	}
	return result
}

func resolveGeneratedRelationPool(pool []familyCrossFieldRelation, indices []uint16) []familyCrossFieldRelation {
	if len(indices) == 0 {
		return nil
	}
	result := make([]familyCrossFieldRelation, len(indices))
	for i, idx := range indices {
		result[i] = pool[idx]
	}
	return result
}

func buildGeneratedEventContract(pool []familyFieldDescriptor, row generatedEventContractRow) familyEventContract {
	return familyEventContract{
		id:     row.id,
		name:   row.name,
		fields: resolveGeneratedFieldPool(pool, row.fieldIdx),
	}
}

func buildGeneratedBaseContracts(
	pool []familyFieldDescriptor,
	relations []familyCrossFieldRelation,
	rows []generatedBaseContractRow,
) map[string]familyDescriptorContract {
	contracts := make(map[string]familyDescriptorContract, len(rows))
	for _, row := range rows {
		contracts[row.id] = familyDescriptorContract{
			id:                  row.id,
			identity:            row.identity,
			familySchemaVersion: row.familySchemaVersion,
			outcome:             row.outcome,
			fields:              resolveGeneratedFieldPool(pool, row.fieldIdx),
			crossFieldRelations: resolveGeneratedRelationPool(relations, row.relationIdx),
		}
	}
	return contracts
}

func buildGeneratedMetricContracts(
	base map[string]familyDescriptorContract,
	rows []generatedMetricContractRow,
) map[string]familyMetricContract {
	contracts := make(map[string]familyMetricContract, len(rows))
	for _, row := range rows {
		contracts[row.id] = familyMetricContract{
			familyDescriptorContract: base[row.id],
			valueType:                row.valueType,
			attributeLimits:          row.attributeLimits,
			instrumentName:           row.instrumentName,
			instrumentType:           row.instrumentType,
			unit:                     row.unit,
			temporality:              row.temporality,
		}
	}
	return contracts
}

func buildGeneratedTraceContracts(
	base map[string]familyDescriptorContract,
	pool []familyFieldDescriptor,
	eventRows []generatedEventContractRow,
	rows []generatedTraceContractRow,
) map[string]familyTraceContract {
	contracts := make(map[string]familyTraceContract, len(rows))
	for _, row := range rows {
		var events []familyEventContract
		if len(row.eventIdx) > 0 {
			events = make([]familyEventContract, len(row.eventIdx))
			for i, idx := range row.eventIdx {
				events[i] = buildGeneratedEventContract(pool, eventRows[idx])
			}
		}
		contracts[row.id] = familyTraceContract{
			familyDescriptorContract: base[row.id],
			allowedKinds:             row.allowedKinds,
			spanName:                 row.spanName,
			attributeLimits:          row.attributeLimits,
			resourceFields:           resolveGeneratedFieldPool(pool, row.resourceFieldIdx),
			resourceLimits:           row.resourceLimits,
			scopeFields:              resolveGeneratedFieldPool(pool, row.scopeFieldIdx),
			scopeLimits:              row.scopeLimits,
			allowedEvents:            events,
			eventLimits:              row.eventLimits,
			maxEvents:                row.maxEvents,
			allowedLinks:             row.allowedLinks,
			linkFields:               resolveGeneratedFieldPool(pool, row.linkFieldIdx),
			linkLimits:               row.linkLimits,
			maxLinks:                 row.maxLinks,
			scopeName:                row.scopeName,
			scopeSchemaURL:           row.scopeSchemaURL,
			traceSchemaVersion:       row.traceSchemaVersion,
			semanticProfile:          row.semanticProfile,
		}
	}
	return contracts
}

func generatedEventContractAt(index uint16) familyEventContract {
	return generatedFamilyEventContracts()[index]
}
