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

import (
	"fmt"

	"github.com/defenseclaw/defenseclaw/internal/observability/taxonomy"
)

// The vocabulary lives in internal/observability/taxonomy, which links nothing
// of the observability stack (rel-1-0-10:GAP-1829); these are its names here.
type (
	Bucket                = taxonomy.Bucket
	Signal                = taxonomy.Signal
	Severity              = taxonomy.Severity
	LogLevel              = taxonomy.LogLevel
	SeverityNormalization = taxonomy.SeverityNormalization
	Outcome               = taxonomy.Outcome
	FieldClass            = taxonomy.FieldClass
	Source                = taxonomy.Source
	EventName             = taxonomy.EventName
	Selector              = taxonomy.Selector
)

const (
	CurrentBucketCatalogVersion = taxonomy.CurrentBucketCatalogVersion
	MaxStableTokenBytes         = taxonomy.MaxStableTokenBytes
	BucketComplianceActivity    = taxonomy.BucketComplianceActivity
	BucketSecurityFinding       = taxonomy.BucketSecurityFinding
	BucketGuardrailEvaluation   = taxonomy.BucketGuardrailEvaluation
	BucketEnforcementAction     = taxonomy.BucketEnforcementAction
	BucketModelIO               = taxonomy.BucketModelIO
	BucketToolActivity          = taxonomy.BucketToolActivity
	BucketAssetScan             = taxonomy.BucketAssetScan
	BucketAssetLifecycle        = taxonomy.BucketAssetLifecycle
	BucketNetworkEgress         = taxonomy.BucketNetworkEgress
	BucketAgentLifecycle        = taxonomy.BucketAgentLifecycle
	BucketAIDiscovery           = taxonomy.BucketAIDiscovery
	BucketTelemetryIngest       = taxonomy.BucketTelemetryIngest
	BucketPlatformHealth        = taxonomy.BucketPlatformHealth
	BucketDiagnostic            = taxonomy.BucketDiagnostic
	SignalLogs                  = taxonomy.SignalLogs
	SignalTraces                = taxonomy.SignalTraces
	SignalMetrics               = taxonomy.SignalMetrics
	SeverityInfo                = taxonomy.SeverityInfo
	SeverityLow                 = taxonomy.SeverityLow
	SeverityMedium              = taxonomy.SeverityMedium
	SeverityHigh                = taxonomy.SeverityHigh
	SeverityCritical            = taxonomy.SeverityCritical
	LogLevelTrace               = taxonomy.LogLevelTrace
	LogLevelDebug               = taxonomy.LogLevelDebug
	LogLevelInfo                = taxonomy.LogLevelInfo
	LogLevelWarn                = taxonomy.LogLevelWarn
	LogLevelError               = taxonomy.LogLevelError
	LogLevelFatal               = taxonomy.LogLevelFatal
	OutcomeAttempted            = taxonomy.OutcomeAttempted
	OutcomeValidated            = taxonomy.OutcomeValidated
	OutcomeApplied              = taxonomy.OutcomeApplied
	OutcomeCompleted            = taxonomy.OutcomeCompleted
	OutcomeAllowed              = taxonomy.OutcomeAllowed
	OutcomeBlocked              = taxonomy.OutcomeBlocked
	OutcomeDenied               = taxonomy.OutcomeDenied
	OutcomeApproved             = taxonomy.OutcomeApproved
	OutcomeQuarantined          = taxonomy.OutcomeQuarantined
	OutcomeRedacted             = taxonomy.OutcomeRedacted
	OutcomeRevoked              = taxonomy.OutcomeRevoked
	OutcomeReleased             = taxonomy.OutcomeReleased
	OutcomeTerminated           = taxonomy.OutcomeTerminated
	OutcomeRejected             = taxonomy.OutcomeRejected
	OutcomeFailed               = taxonomy.OutcomeFailed
	OutcomeTimedOut             = taxonomy.OutcomeTimedOut
	OutcomeCancelled            = taxonomy.OutcomeCancelled
	OutcomePartial              = taxonomy.OutcomePartial
	OutcomeSkipped              = taxonomy.OutcomeSkipped
	OutcomeNoChange             = taxonomy.OutcomeNoChange
	FieldClassMetadata          = taxonomy.FieldClassMetadata
	FieldClassIdentifier        = taxonomy.FieldClassIdentifier
	FieldClassContent           = taxonomy.FieldClassContent
	FieldClassReason            = taxonomy.FieldClassReason
	FieldClassEvidence          = taxonomy.FieldClassEvidence
	FieldClassError             = taxonomy.FieldClassError
	FieldClassPath              = taxonomy.FieldClassPath
	FieldClassCredential        = taxonomy.FieldClassCredential
	SourceGateway               = taxonomy.SourceGateway
	SourceGuardrail             = taxonomy.SourceGuardrail
	SourceOperator              = taxonomy.SourceOperator
	SourceOperatorAPI           = taxonomy.SourceOperatorAPI
	SourceCLI                   = taxonomy.SourceCLI
	SourceAIDefense             = taxonomy.SourceAIDefense
	SourceCodeGuard             = taxonomy.SourceCodeGuard
	SourceScanner               = taxonomy.SourceScanner
	SourceConnector             = taxonomy.SourceConnector
	SourceOTelReceiver          = taxonomy.SourceOTelReceiver
	SourceWatcher               = taxonomy.SourceWatcher
	SourceSystem                = taxonomy.SourceSystem
)

func Buckets() []Bucket { return taxonomy.Buckets() }

func IsBucket(bucket Bucket) bool { return taxonomy.IsBucket(bucket) }

func Signals() []Signal { return taxonomy.Signals() }

func IsSignal(signal Signal) bool { return taxonomy.IsSignal(signal) }

func Severities() []Severity { return taxonomy.Severities() }

func NormalizeSeverity(value string) SeverityNormalization { return taxonomy.NormalizeSeverity(value) }

func NormalizeLegacyAuditSeverity(action ProducerKey, value string) SeverityNormalization {
	return taxonomy.NormalizeLegacyAuditSeverity(action, value)
}

func SeverityRank(severity Severity) (int, bool) { return taxonomy.SeverityRank(severity) }

func Outcomes() []Outcome { return taxonomy.Outcomes() }

func IsOutcome(outcome Outcome) bool { return taxonomy.IsOutcome(outcome) }

func FieldClasses() []FieldClass { return taxonomy.FieldClasses() }

func IsFieldClass(fieldClass FieldClass) bool { return taxonomy.IsFieldClass(fieldClass) }

func ValidateStableToken(field, value string) error {
	return taxonomy.ValidateStableToken(field, value)
}

func IsStableToken(value string) bool { return taxonomy.IsStableToken(value) }

func BuiltInSources() []Source { return taxonomy.BuiltInSources() }

func IsBuiltInSource(source Source) bool { return taxonomy.IsBuiltInSource(source) }

// EventIdentity is the routing identity of one canonical signal family.
type EventIdentity struct {
	Bucket Bucket
	Signal Signal
	Name   EventName
}

func (identity EventIdentity) Validate() error {
	if !IsBucket(identity.Bucket) {
		return fmt.Errorf("unknown bucket %q", identity.Bucket)
	}
	if !IsSignal(identity.Signal) {
		return fmt.Errorf("unknown signal %q", identity.Signal)
	}
	if err := identity.Name.Validate(); err != nil {
		return err
	}
	if !IsRegisteredEventIdentity(identity) {
		return fmt.Errorf("event identity is not registered for bucket %q and signal %q", identity.Bucket, identity.Signal)
	}
	return nil
}
