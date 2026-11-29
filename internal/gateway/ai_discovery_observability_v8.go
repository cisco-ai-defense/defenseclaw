// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/pipeline"
	"github.com/defenseclaw/defenseclaw/internal/observability/router"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
	"github.com/defenseclaw/defenseclaw/internal/telemetry"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
	"github.com/defenseclaw/defenseclaw/internal/version"
	"go.opentelemetry.io/otel/trace"
)

const aiDiscoveryV8Producer = "inventory.ai_discovery"

type aiDiscoveryV8Runtime interface {
	sidecarRuntimeEmitter
	otlpGeneratedMetricRuntime
	StartAIDiscoveryTrace(
		context.Context,
		observability.SpanAIDiscoveryInput,
	) (context.Context, *observabilityruntime.AIDiscoveryTrace, error)
}

type aiDiscoveryV8Adapter struct {
	runtime aiDiscoveryV8Runtime
	// publishGate is the managed_enterprise change gate, nil in every other
	// deployment mode. A nil gate never suppresses, so the lifecycle-delta
	// contract for non-managed modes is unaffected.
	publishGate *managedInventoryPublishState
	// secureClient is the resolved Secure Client profile
	// (cfg.SecureClientIntegration()), never a user-writable key. Only that
	// profile exports local model identity (defenseclaw.ai.model.*) and the
	// snapshot completeness fields on ai.discovery.completed (Spec 016); every
	// other mode emits exactly what it did before.
	secureClient bool
}

func newAIDiscoveryV8Adapter(
	emitter sidecarRuntimeEmitter,
	gate *managedInventoryPublishState,
	secureClient bool,
) inventory.AIDiscoveryObservabilityV8 {
	runtime, ok := emitter.(aiDiscoveryV8Runtime)
	if !ok || runtime == nil {
		return nil
	}
	return &aiDiscoveryV8Adapter{runtime: runtime, publishGate: gate, secureClient: secureClient}
}

// aiDiscoveryV8SnapshotSummary carries the Secure Client completeness fields
// of one scan's ai.discovery.completed record.
type aiDiscoveryV8SnapshotSummary struct {
	published         bool
	localModelSignals int64
}

// aiDiscoveryV8LocalModelExport is the defenseclaw.ai.model.* projection of one
// local_model signal, already normalized to the registry vocabularies.
type aiDiscoveryV8LocalModelExport struct {
	id, key, provider, status, format, modality, owner, relevance observability.Optional[string]
	sizeBytes                                                     observability.Optional[int64]
}

// aiDiscoveryV8SecureClient reports the resolved Secure Client profile of a
// possibly nil configuration.
func aiDiscoveryV8SecureClient(cfg *config.Config) bool {
	return cfg != nil && cfg.SecureClientIntegration()
}

func aiDiscoveryV8LocalModelFields(signal inventory.AISignal) (aiDiscoveryV8LocalModelExport, bool) {
	if signal.Category != inventory.SignalLocalModel || signal.Model == nil {
		return aiDiscoveryV8LocalModelExport{}, false
	}
	model := signal.Model
	provider := inventory.NormalizeLocalModelProvider(model.Provider)
	out := aiDiscoveryV8LocalModelExport{
		id:        aiDiscoveryV8OptionalText(inventory.LocalModelExportID(model.ID)),
		key:       aiDiscoveryV8OptionalText(inventory.LocalModelKey(model.Provider, model.ID)),
		provider:  aiDiscoveryV8OptionalText(provider),
		status:    aiDiscoveryV8OptionalText(inventory.NormalizeLocalModelStatus(model.Status)),
		format:    aiDiscoveryV8OptionalText(inventory.NormalizeLocalModelFormat(model.Format)),
		modality:  aiDiscoveryV8OptionalText(inventory.NormalizeLocalModelModality(model.Modality)),
		owner:     aiDiscoveryV8OptionalText(inventory.LocalModelExportOwner(model.OwnerApplication)),
		relevance: aiDiscoveryV8OptionalText(inventory.NormalizeLocalModelRelevance(model.Relevance)),
	}
	if model.SizeBytes > 0 {
		out.sizeBytes = observability.Present(model.SizeBytes)
	}
	return out, true
}

// aiDiscoveryV8EmitsSignal is the single predicate EmitReport uses to decide
// whether a signal's lifecycle record ships this scan, so the summary's
// local_model_signals counts exactly the records the loop sends.
func aiDiscoveryV8EmitsSignal(signal inventory.AISignal, managedSnapshot, signalsPublish bool) bool {
	isDelta := signal.State == inventory.AIStateNew ||
		signal.State == inventory.AIStateChanged || signal.State == inventory.AIStateGone
	return (isDelta || (managedSnapshot && signal.State == inventory.AIStateSeen)) &&
		(!managedSnapshot || signalsPublish)
}

func (adapter *aiDiscoveryV8Adapter) StartScan(
	ctx context.Context,
	start inventory.AIDiscoveryV8ScanStart,
) (context.Context, inventory.AIDiscoveryV8ScanTrace, error) {
	if adapter == nil || adapter.runtime == nil || ctx == nil || start.StartedAt.IsZero() {
		return ctx, nil, &sidecarObservabilityError{code: sidecarObservabilityInvalidBinding}
	}
	input := observability.SpanAIDiscoveryInput{
		Envelope:                          aiDiscoveryV8Envelope(ctx, "scan"),
		Outcome:                           observability.OutcomeFailed,
		Kind:                              "INTERNAL",
		StartTimeUnixNano:                 uint64(start.StartedAt.UTC().UnixNano()),
		Status:                            observability.NewTraceStatusOK(),
		DefenseClawAIDiscoveryScanID:      aiDiscoveryV8Optional(start.ScanID),
		DefenseClawAIDiscoverySource:      aiDiscoveryV8Optional(start.Source),
		DefenseClawAIDiscoveryPrivacyMode: aiDiscoveryV8Optional(start.PrivacyMode),
		DefenseClawRunID:                  aiDiscoveryV8Optional(gatewaylog.ProcessRunID()),
		ConditionOperationTerminal:        true,
	}
	startedContext, generated, err := adapter.runtime.StartAIDiscoveryTrace(ctx, input)
	if err != nil || generated == nil {
		return startedContext, nil, err
	}
	return startedContext, &aiDiscoveryV8ScanTrace{generated: generated, input: input}, nil
}

type aiDiscoveryV8ScanTrace struct {
	generated *observabilityruntime.AIDiscoveryTrace
	input     observability.SpanAIDiscoveryInput
}

type aiDiscoveryV8DetectorTrace struct {
	generated *observabilityruntime.AIDiscoveryDetectorTrace
	input     observability.SpanAIDiscoveryDetectorInput
}

func (trace *aiDiscoveryV8ScanTrace) StartDetector(
	start inventory.AIDiscoveryV8DetectorStart,
) (inventory.AIDiscoveryV8DetectorTrace, error) {
	if trace == nil || trace.generated == nil || start.StartedAt.IsZero() ||
		!observability.IsStableToken(start.Detector) {
		return nil, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
	}
	input := observability.SpanAIDiscoveryDetectorInput{
		Envelope:                       aiDiscoveryV8Envelope(trace.generated.Context(), "detector"),
		Outcome:                        observability.OutcomeFailed,
		Kind:                           "INTERNAL",
		StartTimeUnixNano:              uint64(start.StartedAt.UTC().UnixNano()),
		Status:                         observability.NewTraceStatusOK(),
		DefenseClawAIDiscoveryScanID:   aiDiscoveryV8Optional(start.ScanID),
		DefenseClawAIDiscoveryDetector: start.Detector,
		DefenseClawRunID:               aiDiscoveryV8Optional(gatewaylog.ProcessRunID()),
		ConditionOperationTerminal:     true,
	}
	generated, err := trace.generated.StartDetector(input)
	if err != nil || generated == nil {
		return nil, err
	}
	return &aiDiscoveryV8DetectorTrace{generated: generated, input: input}, nil
}

func (trace *aiDiscoveryV8DetectorTrace) End(result inventory.AIDiscoveryV8DetectorResult) error {
	if trace == nil || trace.generated == nil || result.EndedAt.IsZero() ||
		result.DurationMs < 0 || result.SignalsTotal < 0 || result.FilesScanned < 0 {
		return &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
	}
	input := trace.input
	input.EndTimeUnixNano = uint64(result.EndedAt.UTC().UnixNano())
	input.Outcome = observability.OutcomeCompleted
	input.DefenseClawAIDiscoveryDurationMs = observability.Present(result.DurationMs)
	input.DefenseClawAIDiscoverySignalsTotal = observability.Present(result.SignalsTotal)
	input.DefenseClawAIDiscoveryFilesScanned = observability.Present(result.FilesScanned)
	if result.Failed {
		input.Outcome = observability.OutcomeFailed
		input.Status = observability.NewTraceStatusError(observability.Present("detector_error"))
		input.ErrorType = observability.Present("detector_error")
		input.ConditionTechnicalFailure = true
	}
	return trace.generated.End(input)
}

func (trace *aiDiscoveryV8DetectorTrace) Abort() {
	if trace != nil && trace.generated != nil {
		trace.generated.Abort()
	}
}

func (trace *aiDiscoveryV8ScanTrace) End(report inventory.AIDiscoveryReport) error {
	if trace == nil || trace.generated == nil {
		return &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
	}
	summary := report.Summary
	if !aiDiscoveryV8SummaryValid(summary) {
		trace.generated.Abort()
		return &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
	}
	input := trace.input
	endedAt := time.Now().UTC()
	input.EndTimeUnixNano = uint64(endedAt.UnixNano())
	input.Outcome = observability.OutcomeCompleted
	input.DefenseClawAIDiscoveryScanID = aiDiscoveryV8Optional(summary.ScanID)
	input.DefenseClawAIDiscoverySource = aiDiscoveryV8Optional(summary.Source)
	input.DefenseClawAIDiscoveryPrivacyMode = aiDiscoveryV8Optional(summary.PrivacyMode)
	input.DefenseClawAIDiscoveryResult = aiDiscoveryV8Optional(summary.Result)
	input.DefenseClawAIDiscoveryDurationMs = observability.Present(summary.DurationMs)
	input.DefenseClawAIDiscoverySignalsTotal = observability.Present(int64(summary.TotalSignals))
	input.DefenseClawAIDiscoveryActiveSignals = observability.Present(int64(summary.ActiveSignals))
	input.DefenseClawAIDiscoveryNewSignals = observability.Present(int64(summary.NewSignals))
	input.DefenseClawAIDiscoveryChangedSignals = observability.Present(int64(summary.ChangedSignals))
	input.DefenseClawAIDiscoveryGoneSignals = observability.Present(int64(summary.GoneSignals))
	input.DefenseClawAIDiscoveryFilesScanned = observability.Present(int64(summary.FilesScanned))
	input.DefenseClawAIDiscoveryDedupeSuppressed = observability.Present(int64(summary.DedupeSuppressed))
	input.DefenseClawAIDiscoveryErrors = observability.Present(int64(summary.Errors))
	if summary.Errors > 0 || summary.Result == "partial" {
		input.Outcome = observability.OutcomePartial
		input.Status = observability.NewTraceStatusError(observability.Present("detector_error"))
		input.ErrorType = observability.Present("detector_error")
		input.ConditionTechnicalFailure = true
	}
	return trace.generated.End(input)
}

func (trace *aiDiscoveryV8ScanTrace) Abort() {
	if trace != nil && trace.generated != nil {
		trace.generated.Abort()
	}
}

func (adapter *aiDiscoveryV8Adapter) EmitReport(
	ctx context.Context,
	report inventory.AIDiscoveryReport,
	components []inventory.AIDiscoveryV8ComponentObservation,
) error {
	if adapter == nil || adapter.runtime == nil || ctx == nil || !aiDiscoveryV8SummaryValid(report.Summary) {
		return &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
	}
	managedSnapshot := ManagedEnterpriseActive()
	signalsPublish, signalsCycle, signalsDigest := adapter.resolveSignalsPublish(managedSnapshot, report)
	// The per-scan summary is the liveness signal ("device alive, inventory
	// unchanged, total = N") and stays unconditional in every mode, including a
	// fully suppressed managed cycle. Other modes emit it first, as before.
	// Secure Client emits it after the signal loop: its snapshot fields state
	// whether every signal of this scan reached the managed destination and how
	// many local_model records did, and AI Defense removes models only after a
	// complete, published scan, so the fields must come from record outcomes.
	var logErr error
	if !adapter.secureClient {
		_, logErr = adapter.emitSummaryLog(ctx, report.Summary, nil)
	}
	var acceptedLocalModels int64
	signalsErr := false
	ownerEmails := standaloneOwnerEmailObservations(report.Signals)
	for i, signal := range report.Signals {
		// Managed enterprise receives a complete endpoint snapshot, including
		// steady-state `seen` observations, but only on a cycle where the
		// inventory actually changed or the daily full bundle is due. Other modes
		// keep the historical lifecycle-delta contract.
		// Suppression is reachable only when this scan carried no
		// new/changed/gone signal (see resolveSignalsPublish), so no
		// lifecycle delta can be dropped here.
		if aiDiscoveryV8EmitsSignal(signal, managedSnapshot, signalsPublish) {
			outcome, err := adapter.emitSignalLog(ctx, report.Summary, signal)
			// Emit returns nil when the optional managed AI Defense projection fails,
			// so the outcome — not the error — is what says whether the managed
			// destination actually received this record. See
			// managedInventoryPublishRejected.
			rejected := managedInventoryPublishRejected(outcome)
			if rejected {
				signalsErr = true
			}
			if err != nil {
				signalsErr = true
				if logErr == nil {
					logErr = err
				}
			}
			if !rejected && err == nil && signal.Category == inventory.SignalLocalModel {
				acceptedLocalModels++
			}
		}
		if ownerEmails[i] {
			observed := signal
			observed.State = inventory.AIStateSeen
			if _, err := adapter.emitSignalLog(ctx, report.Summary, observed); err != nil && logErr == nil {
				logErr = err
			}
		}
	}
	if adapter.secureClient {
		// A rejected or failed record means this scan did not send every current
		// signal: the snapshot is not published and no removals may follow.
		snapshot := &aiDiscoveryV8SnapshotSummary{published: managedSnapshot && signalsPublish && !signalsErr}
		if snapshot.published {
			snapshot.localModelSignals = acceptedLocalModels
		}
		summaryOutcome, err := adapter.emitSummaryLog(ctx, report.Summary, snapshot)
		if err != nil && logErr == nil {
			logErr = err
		}
		// The summary carries the snapshot marker. A managed rejection arrives
		// as a nil error, so read the outcome as the signal path does: a lost
		// summary degrades the cycle and leaves the digest unrecorded, and the
		// next scan republishes the records and the summary.
		if err != nil || managedInventoryPublishRejected(summaryOutcome) {
			signalsErr = true
		}
	}
	if signalsPublish && signalsCycle != nil {
		if signalsErr {
			signalsCycle.markDegraded()
		} else {
			signalsCycle.recordPublished(managedInventorySignalsKey, signalsDigest, len(report.Signals))
		}
	}
	signalsCycle.commit()
	for _, component := range components {
		if !component.HasLifecycleChange {
			continue
		}
		if err := adapter.emitComponentConfidenceLog(ctx, report.Summary, component); err != nil && logErr == nil {
			logErr = err
		}
	}
	if inv := report.IDEInventory; inv != nil && !inv.Carried {
		skipped := 0
		emitPlugin := func(plugin inventory.IDEPlugin) {
			err := adapter.emitIDEPluginLog(ctx, report.Summary, plugin)
			if errors.Is(err, errIDEPluginSkipped) {
				skipped++
			} else if err != nil && logErr == nil {
				logErr = err
			}
		}
		for _, plugin := range inv.Plugins {
			if plugin.State == inventory.AIStateNew || plugin.State == inventory.AIStateChanged {
				emitPlugin(plugin)
			}
		}
		for _, plugin := range inv.Removed {
			emitPlugin(plugin)
		}
		if skipped > 0 {
			fmt.Fprintf(os.Stderr, "[ai_discovery] %d ide.plugin records skipped: the plugin id or product is outside the registered syntax (the CLI and the ide_plugins gauge still count them)\n", skipped)
		}
	}
	metricErr := adapter.emitMetrics(ctx, report, components)
	if logErr != nil {
		return logErr
	}
	return metricErr
}

// resolveSignalsPublish decides whether the per-signal snapshot ships this scan.
//
// Returns (true, nil, "") for every non-managed mode and whenever no gate is
// bound, so the historical behavior is reproduced without computing a digest or
// touching any state file.
//
// The lifecycle-count term is what makes a REMOVAL publish: `gone` signals are
// excluded from the digest input (they would otherwise keep the digest moving
// forever as the tombstone ages out), so without the count term a disappearance
// would be invisible to the gate. It also guarantees the gate can never drop a
// new / changed / gone record — the exact records non-managed modes emit.
func (adapter *aiDiscoveryV8Adapter) resolveSignalsPublish(
	managedSnapshot bool,
	report inventory.AIDiscoveryReport,
) (bool, *managedInventoryPublishCycle, string) {
	if !managedSnapshot || adapter == nil || adapter.publishGate == nil {
		return true, nil, ""
	}
	// bundleScope is false: this publisher covers only the signals snapshot, so
	// it must never satisfy the daily complete-bundle guarantee. The endpoint
	// inventory hook, which runs last in the same fanout and carries all six
	// collections, owns that stamp.
	cycle := adapter.publishGate.beginCycle(report.Summary.ScanID, time.Now().UTC(), false)
	// The digest is computed either way: publishing a lifecycle change must also
	// fingerprint the scan, or the cycle after the change would republish
	// forever instead of settling into suppression.
	digest := managedInventorySignalsDigest(managedInventorySignalsKey, report.Signals)
	lifecycleChanged := report.Summary.NewSignals+
		report.Summary.ChangedSignals+report.Summary.GoneSignals > 0
	if lifecycleChanged {
		return true, cycle, digest
	}
	return cycle.shouldPublish(managedInventorySignalsKey, digest), cycle, digest
}

// standaloneOwnerEmailObservations picks, on the standalone enterprise
// profile, the signals whose ai_component.observed record carries their
// owner's connector address this cycle: one per account and connector
// (Claude Code, Codex), its supported_connector signal when it has one. The
// standalone profile exports only lifecycle deltas, which carry no address,
// so with ai_discovery.include_user_email on no destination ever received
// it (GAP-0961, GAP-1099). Only a signal with an owner and an address read
// from that owner's own profile qualifies; the strict profile drops the
// address. The Secure Client profile already sends every observation.
func standaloneOwnerEmailObservations(signals []inventory.AISignal) map[int]bool {
	if ManagedEnterpriseActive() || !standaloneEnterpriseActive.Load() || !UserEmailCollectionEnabled() {
		return nil
	}
	chosen := map[string]int{}
	for i, signal := range signals {
		if signal.State == inventory.AIStateGone || discoveryUserEmail(signal) == "" {
			continue
		}
		key := strings.ToUpper(signal.UserID) + "\x00" + strings.ToLower(strings.TrimSpace(signal.SupportedConnector))
		if prior, ok := chosen[key]; ok && (signals[prior].Category == inventory.SignalSupportedConnector ||
			signal.Category != inventory.SignalSupportedConnector) {
			continue
		}
		chosen[key] = i
	}
	out := make(map[int]bool, len(chosen))
	for _, i := range chosen {
		out[i] = true
	}
	return out
}

func (adapter *aiDiscoveryV8Adapter) emitSignalLog(
	ctx context.Context,
	summary inventory.AIDiscoverySummary,
	signal inventory.AISignal,
) (pipeline.LocalLogOutcome, error) {
	eventName := observability.EventName("ai_component.changed")
	switch signal.State {
	case inventory.AIStateNew:
		eventName = "ai_component.discovered"
	case inventory.AIStateChanged:
		eventName = "ai_component.changed"
	case inventory.AIStateSeen:
		eventName = "ai_component.observed"
	case inventory.AIStateGone:
		eventName = "ai_component.removed"
	default:
		return pipeline.LocalLogOutcome{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
	}
	if signal.SignalID == "" || signal.Category == "" {
		return pipeline.LocalLogOutcome{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
	}
	metadata, err := router.NewClassifiedLogMetadata(
		observability.ProducerGatewayEvent,
		observability.ProducerKey("ai_discovery"),
		observability.ClassificationContext{
			Bucket: observability.BucketAIDiscovery, EventName: eventName, RawSeverity: "INFO",
		},
		observability.SourceSystem,
		"",
		observability.ProducerKey("ai_discovery"),
	)
	if err != nil {
		return pipeline.LocalLogOutcome{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
	}
	outcome, err := adapter.runtime.Emit(ctx, metadata, func(snapshot observabilityruntime.EmitContext, admission router.Admission) (observability.Record, error) {
		if admission != router.AdmissionOrdinary || snapshot.Generation() > math.MaxInt64 {
			return observability.Record{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
		}
		builder, buildErr := aiDiscoveryV8Builder()
		if buildErr != nil {
			return observability.Record{}, buildErr
		}
		base := observability.LogAIComponentChangedInput{
			Envelope:                         aiDiscoveryV8EmitEnvelope(ctx, snapshot, "signal"),
			Severity:                         observability.Present(observability.SeverityInfo),
			LogLevel:                         observability.Present(observability.LogLevelInfo),
			DefenseClawAIComponentID:         signal.SignalID,
			DefenseClawAIComponentType:       signal.Category,
			DefenseClawAIDiscoveryDetector:   aiDiscoveryV8OptionalText(signal.Detector),
			DefenseClawAIDiscoverySignal:     aiDiscoveryV8OptionalText(signal.SignatureID),
			DefenseClawAIDiscoveryConfidence: observability.Present(aiDiscoveryV8Clamp(signal.Confidence)),
			DefenseClawAIDiscoveryScanID:     aiDiscoveryV8Optional(summary.ScanID),
			DefenseClawAIDiscoverySignalID:   aiDiscoveryV8Optional(signal.SignalID),
			DefenseClawAIDiscoverySource:     aiDiscoveryV8Optional(summary.Source),
			DefenseClawAIComponentVendor:     aiDiscoveryV8OptionalText(signal.Vendor),
			DefenseClawAIComponentProduct:    aiDiscoveryV8OptionalText(signal.Product),
			DefenseClawAIComponentLocation:   aiDiscoveryV8OptionalText(signal.Location),
			// A per-user scan's signal names the account it ran as, so the
			// lifecycle records can be split by user like the observations.
			UserID:                aiDiscoveryV8OptionalText(signal.UserID),
			DefenseClawUserIDKind: v8UserIDKind(discoveryUserIDKind(signal.UserID)),
			DefenseClawUserName:   v8UserName(inventoryTelemetryUserName(signal.UserID, signal.UserName), aiDiscoveryV8OptionalText),
			// The agent identity of the connector install the signal belongs
			// to, so discovery joins that agent's decisions.
			DefenseClawAgentIdentityID: agentIdentityV8(inventoryAgentIdentityID(signal.SupportedConnector, signal.UserID, signal.UserName)),
			// A sandbox scan's signal names the OpenShell sandbox it was found in.
			DefenseClawSandboxID:   aiDiscoveryV8Optional(signal.SandboxID),
			DefenseClawSandboxName: aiDiscoveryV8Optional(signal.SandboxName),
		}
		identity := inventoryIdentityFor(signal.UserID, signal.UserName)
		identity.applyTo(&base)
		if signal.Category == inventory.SignalLocalModel && signal.Model != nil && signal.Model.Provenance != nil {
			provenance := signal.Model.Provenance
			base.DefenseClawAIModelProvenancePublisher = aiDiscoveryV8OptionalText(provenance.Publisher)
			base.DefenseClawAIModelProvenanceCountryCode = aiDiscoveryV8OptionalText(provenance.CountryCode)
			// Local filenames, cache IDs, and embedded/config metadata can contain
			// operator-chosen names. Export lineage names only when they came from a
			// reviewed exact lineage or a successful public Hub lookup. Publisher,
			// country, and derivation evidence remain useful when names are withheld.
			if aiDiscoveryV8PublicLineageNames(provenance.Source) {
				base.DefenseClawAIModelProvenanceRootModel = aiDiscoveryV8OptionalText(provenance.RootModel)
				base.DefenseClawAIModelProvenanceBaseModels = aiDiscoveryV8OptionalStrings(provenance.BaseModels)
			}
			base.DefenseClawAIModelProvenanceQuantized = aiDiscoveryV8OptionalBool(provenance.Quantized)
			base.DefenseClawAIModelProvenanceQuantization = aiDiscoveryV8OptionalText(provenance.Quantization)
			base.DefenseClawAIModelProvenanceDistilled = aiDiscoveryV8OptionalBool(provenance.Distilled)
			base.DefenseClawAIModelProvenanceDerivation = aiDiscoveryV8OptionalText(provenance.Derivation)
			base.DefenseClawAIModelProvenanceSource = aiDiscoveryV8OptionalText(provenance.Source)
			base.DefenseClawAIModelProvenanceConfidence = aiDiscoveryV8OptionalText(provenance.Confidence)
		}
		// Model identity leaves the device only on the Secure Client profile
		// (Spec 016, approved 2026-11-20); every other mode keeps the
		// provenance-only record above.
		if adapter.secureClient {
			if model, ok := aiDiscoveryV8LocalModelFields(signal); ok {
				base.DefenseClawAIModelID = model.id
				base.DefenseClawAIModelKey = model.key
				base.DefenseClawAIModelProvider = model.provider
				base.DefenseClawAIModelStatus = model.status
				base.DefenseClawAIModelFormat = model.format
				base.DefenseClawAIModelSizeBytes = model.sizeBytes
				base.DefenseClawAIModelModality = model.modality
				base.DefenseClawAIModelOwnerApplication = model.owner
				base.DefenseClawAIModelRelevance = model.relevance
			}
		}
		switch eventName {
		case "ai_component.discovered":
			return builder.BuildLogAIComponentDiscovered(observability.LogAIComponentDiscoveredInput(base))
		case "ai_component.changed":
			return builder.BuildLogAIComponentChanged(base)
		case "ai_component.observed":
			observed := observability.LogAIComponentObservedInput{
				Envelope:                                 base.Envelope,
				Severity:                                 base.Severity,
				LogLevel:                                 base.LogLevel,
				DefenseClawAIComponentID:                 base.DefenseClawAIComponentID,
				DefenseClawAIComponentType:               base.DefenseClawAIComponentType,
				DefenseClawAIDiscoveryDetector:           base.DefenseClawAIDiscoveryDetector,
				DefenseClawAIDiscoverySignal:             base.DefenseClawAIDiscoverySignal,
				DefenseClawAIDiscoveryConfidence:         base.DefenseClawAIDiscoveryConfidence,
				DefenseClawAIDiscoveryScanID:             base.DefenseClawAIDiscoveryScanID,
				DefenseClawAIDiscoverySignalID:           base.DefenseClawAIDiscoverySignalID,
				DefenseClawAIDiscoverySource:             base.DefenseClawAIDiscoverySource,
				DefenseClawAIComponentVendor:             base.DefenseClawAIComponentVendor,
				DefenseClawAIComponentProduct:            base.DefenseClawAIComponentProduct,
				DefenseClawAIComponentLocation:           base.DefenseClawAIComponentLocation,
				UserID:                                   base.UserID,
				DefenseClawUserIDKind:                    base.DefenseClawUserIDKind,
				DefenseClawUserName:                      base.DefenseClawUserName,
				DefenseClawAIModelProvenancePublisher:    base.DefenseClawAIModelProvenancePublisher,
				DefenseClawAIModelProvenanceCountryCode:  base.DefenseClawAIModelProvenanceCountryCode,
				DefenseClawAIModelProvenanceRootModel:    base.DefenseClawAIModelProvenanceRootModel,
				DefenseClawAIModelProvenanceBaseModels:   base.DefenseClawAIModelProvenanceBaseModels,
				DefenseClawAIModelProvenanceQuantized:    base.DefenseClawAIModelProvenanceQuantized,
				DefenseClawAIModelProvenanceQuantization: base.DefenseClawAIModelProvenanceQuantization,
				DefenseClawAIModelProvenanceDistilled:    base.DefenseClawAIModelProvenanceDistilled,
				DefenseClawAIModelProvenanceDerivation:   base.DefenseClawAIModelProvenanceDerivation,
				DefenseClawAIModelProvenanceSource:       base.DefenseClawAIModelProvenanceSource,
				DefenseClawAIModelProvenanceConfidence:   base.DefenseClawAIModelProvenanceConfidence,
				DefenseClawAIModelID:                     base.DefenseClawAIModelID,
				DefenseClawAIModelKey:                    base.DefenseClawAIModelKey,
				DefenseClawAIModelProvider:               base.DefenseClawAIModelProvider,
				DefenseClawAIModelStatus:                 base.DefenseClawAIModelStatus,
				DefenseClawAIModelFormat:                 base.DefenseClawAIModelFormat,
				DefenseClawAIModelSizeBytes:              base.DefenseClawAIModelSizeBytes,
				DefenseClawAIModelModality:               base.DefenseClawAIModelModality,
				DefenseClawAIModelOwnerApplication:       base.DefenseClawAIModelOwnerApplication,
				DefenseClawAIModelRelevance:              base.DefenseClawAIModelRelevance,
				DefenseClawAgentIdentityID:               base.DefenseClawAgentIdentityID,
				DefenseClawSandboxID:                     base.DefenseClawSandboxID,
				DefenseClawSandboxName:                   base.DefenseClawSandboxName,
				// The owner's connector address, once per discovery cycle
				// (redaction drops it under strict).
				DefenseClawUserEmail: v8UserEmail(discoveryUserEmail(signal)),
			}
			identity.applyTo(&observed)
			return builder.BuildLogAIComponentObserved(observed)
		case "ai_component.removed":
			return builder.BuildLogAIComponentRemoved(observability.LogAIComponentRemovedInput(base))
		default:
			return observability.Record{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
		}
	})
	if err != nil {
		return outcome, err
	}
	// Human-readable info line for operators tailing gateway.err.log (macOS) /
	// gateway.log (Windows). Format matches the historical macOS convention:
	//   [ai_discovery:<category>] <state> <name> confidence=<0.NN>
	// One line per successfully-emitted signal (delta on all modes; also
	// `seen` on managed_enterprise where the caller ships snapshots every
	// cadence). Runs AFTER Emit so a runtime failure never claims an
	// emission that didn't reach the observability pipeline.
	//
	// displayName runs through aiDiscoverySanitizeLogValue at the log
	// boundary: signal.Product / .Name / .SignalID can be operator-authored
	// or catalog-driven; embedded CR/LF would inject synthetic log records,
	// and an unbounded length could produce multi-KB lines. Trim +
	// strip-controls + length cap defuse both.
	displayName := aiDiscoverySanitizeLogValue(signal.Product)
	if displayName == "" {
		displayName = aiDiscoverySanitizeLogValue(signal.Name)
	}
	if displayName == "" {
		displayName = aiDiscoverySanitizeLogValue(signal.SignalID)
	}
	if displayName == "" {
		displayName = "(unnamed)"
	}
	category := aiDiscoverySanitizeLogValue(signal.Category)
	state := aiDiscoverySanitizeLogValue(string(signal.State))
	fmt.Fprintf(
		os.Stderr,
		"[ai_discovery:%s] %s %s confidence=%.2f\n",
		category,
		state,
		displayName,
		aiDiscoveryV8Clamp(signal.Confidence),
	)
	return outcome, nil
}

// errIDEPluginSkipped marks a plugin whose id or product does not fit the
// registered attribute syntax; the record is dropped, never rewritten.
var errIDEPluginSkipped = errors.New("ide plugin outside the registered attribute syntax")

var (
	// IDE inventory accepts bounded Unicode text without control characters.
	// Keep the telemetry contract equally broad so valid plugin ids are emitted.
	ideV8PluginIDPattern = lazyregexp.New(`^[^\x00-\x1f\x7f-\x9f]+$`)
	ideV8VersionPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]*$`)
	ideV8ProductPattern  = lazyregexp.New(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	ideV8UserPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*$`)
	ideV8UserNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]*$`)
)

func ideV8UserName(value string) observability.Optional[string] {
	return ideV8Optional(value, ideV8UserNamePattern, 256)
}

// An NSS spelling remains on the inventory row for identity binding. When
// that spelling is outside the telemetry name syntax, use its account part
// for the POSIX display field; the verified principal stays separate.
func ideV8DisplayUserName(userID, fullName string) observability.Optional[string] {
	name := v8UserName(fullName, ideV8UserName)
	if name.IsPresent() || !identityFactsEnabled.Load() ||
		useridentity.KindForID(userID) != useridentity.KindPOSIXUID {
		return name
	}
	return v8UserName(inventoryTelemetryUserName(userID, fullName), ideV8UserName)
}

func ideV8Optional(value string, pattern *regexp.Regexp, limit int) observability.Optional[string] {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > limit || !pattern.MatchString(value) {
		return observability.Absent[string]()
	}
	return observability.Present(value)
}

// emitIDEPluginLog emits ide.plugin.{discovered,changed,removed} for one
// plugin. Plugin ids and versions are exported as they are; paths never
// leave the process (the row carries only their hashes, which this record
// does not use). A plugin whose id does not fit the attribute's syntax is
// skipped rather than rewritten, and reported as errIDEPluginSkipped.
func (adapter *aiDiscoveryV8Adapter) emitIDEPluginLog(
	ctx context.Context,
	summary inventory.AIDiscoverySummary,
	plugin inventory.IDEPlugin,
) error {
	var eventName observability.EventName
	switch plugin.State {
	case inventory.AIStateNew:
		eventName = observability.EventName(observability.TelemetryEventIdePluginDiscovered)
	case inventory.AIStateChanged:
		eventName = observability.EventName(observability.TelemetryEventIdePluginChanged)
	case inventory.AIStateGone:
		eventName = observability.EventName(observability.TelemetryEventIdePluginRemoved)
	default:
		return nil
	}
	pluginID := plugin.PluginID
	if strings.TrimSpace(pluginID) == "" || len(pluginID) > 256 ||
		!ideV8PluginIDPattern.MatchString(pluginID) || !ideV8ProductPattern.MatchString(plugin.Product) {
		return errIDEPluginSkipped
	}
	metadata, err := router.NewClassifiedLogMetadata(
		observability.ProducerGatewayEvent,
		observability.ProducerKey("ai_discovery"),
		observability.ClassificationContext{
			Bucket: observability.BucketAIDiscovery, EventName: eventName, RawSeverity: "INFO",
		},
		observability.SourceSystem,
		"",
		observability.ProducerKey("ai_discovery"),
	)
	if err != nil {
		return &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
	}
	_, err = adapter.runtime.Emit(ctx, metadata, func(snapshot observabilityruntime.EmitContext, admission router.Admission) (observability.Record, error) {
		if admission != router.AdmissionOrdinary || snapshot.Generation() > math.MaxInt64 {
			return observability.Record{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
		}
		builder, buildErr := aiDiscoveryV8Builder()
		if buildErr != nil {
			return observability.Record{}, buildErr
		}
		base := observability.LogIdePluginChangedInput{
			Envelope:                     aiDiscoveryV8EmitEnvelope(ctx, snapshot, "ide_plugin"),
			Severity:                     observability.Present(observability.SeverityInfo),
			LogLevel:                     observability.Present(observability.LogLevelInfo),
			DefenseClawIdeProduct:        plugin.Product,
			DefenseClawIdePluginID:       pluginID,
			DefenseClawIdePluginVersion:  ideV8Optional(plugin.Version, ideV8VersionPattern, 128),
			DefenseClawIdePluginEnabled:  aiDiscoveryV8OptionalText(plugin.Enabled),
			DefenseClawIdePluginAI:       observability.Present(plugin.IsAI),
			DefenseClawAIDiscoveryScanID: aiDiscoveryV8Optional(summary.ScanID),
			UserID:                       ideV8Optional(plugin.UserID, ideV8UserPattern, 256),
			DefenseClawUserIDKind:        v8UserIDKind(discoveryUserIDKind(plugin.UserID)),
			DefenseClawUserName:          ideV8DisplayUserName(plugin.UserID, plugin.UserName),
		}
		inventoryIdentityFor(plugin.UserID, plugin.UserName).applyTo(&base)
		switch plugin.State {
		case inventory.AIStateNew:
			return builder.BuildLogIdePluginDiscovered(observability.LogIdePluginDiscoveredInput(base))
		case inventory.AIStateChanged:
			return builder.BuildLogIdePluginChanged(base)
		default:
			return builder.BuildLogIdePluginRemoved(observability.LogIdePluginRemovedInput(base))
		}
	})
	return err
}

// ideGaugeEnabledStates are the registered defenseclaw.ide.plugin.enabled
// values.
var ideGaugeEnabledStates = [...]string{"client_side_unknown", "disabled", "enabled", "unknown"}

type ideGaugeKey struct {
	product, enabled string
	ai               bool
}

// ideGaugePoints is the defenseclaw.inventory.ide_plugins gauge of one
// inventory: the plugin count of every (product, enabled, ai) series of each
// IDE that has plugins now or lost one since the last scan, zeros included.
// A gauge series keeps exporting its last value until it is recorded again,
// so a combination that drops to zero (an IDE's last disabled plugin
// removed, a plugin enabled again) is recorded as 0 rather than skipped.
func ideGaugePoints(inv *inventory.IDEInventory) ([]ideGaugeKey, map[ideGaugeKey]int64) {
	if inv == nil {
		return nil, nil
	}
	product := func(p inventory.IDEPlugin) string {
		if !ideV8ProductPattern.MatchString(p.Product) {
			return "other"
		}
		return p.Product
	}
	counts := map[ideGaugeKey]int64{}
	for _, list := range [][]inventory.IDEPlugin{inv.Plugins, inv.Removed} {
		for _, p := range list {
			for _, enabled := range ideGaugeEnabledStates {
				for _, ai := range [...]bool{false, true} {
					counts[ideGaugeKey{product: product(p), enabled: enabled, ai: ai}] = 0
				}
			}
		}
	}
	for _, p := range inv.Plugins {
		counts[ideGaugeKey{product: product(p), enabled: p.Enabled, ai: p.IsAI}]++
	}
	keys := make([]ideGaugeKey, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.product != b.product {
			return a.product < b.product
		}
		if a.enabled != b.enabled {
			return a.enabled < b.enabled
		}
		return !a.ai && b.ai
	})
	return keys, counts
}

// emitIDEPluginMetricsV8 records the defenseclaw.inventory.ide_plugins
// gauge: the plugin count per IDE product, AI flag and enabled state.
func emitIDEPluginMetricsV8(recorder *aiDiscoveryV8MetricRecorder, inv *inventory.IDEInventory) {
	if inv == nil {
		return
	}
	// The unlabeled sample is the current total. Product series can persist
	// in the metric SDK after inventory is disabled, so dashboards must use
	// this sample for the aggregate instead of summing product series.
	recorder.record(observability.TelemetryInstrumentDefenseClawInventoryIdePlugins, func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
		return builder.BuildMetricDefenseClawInventoryIdePlugins(observability.MetricDefenseClawInventoryIdePluginsInput{
			Envelope: envelope, Value: int64(len(inv.Plugins)),
		})
	})
	keys, counts := ideGaugePoints(inv)
	for _, k := range keys {
		k, value := k, counts[k]
		recorder.record(observability.TelemetryInstrumentDefenseClawInventoryIdePlugins, func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
			return builder.BuildMetricDefenseClawInventoryIdePlugins(observability.MetricDefenseClawInventoryIdePluginsInput{
				Envelope: envelope, Value: value,
				DefenseClawIdeProduct:       observability.Present(k.product),
				DefenseClawIdePluginAI:      observability.Present(k.ai),
				DefenseClawIdePluginEnabled: aiDiscoveryV8OptionalText(k.enabled),
			})
		})
	}
}

// aiDiscoverySanitizeLogValue prepares a signal field for single-line stderr
// output: it trims surrounding whitespace, drops embedded control characters
// (defends against log-record injection via CR/LF/NUL in an operator-authored
// Product or Name), and caps the length so a hostile or misconfigured signal
// cannot inflate the info-log line to multi-KB. Returns "" for values that are
// empty after normalization so the caller can fall through its priority chain
// (Product -> Name -> SignalID -> "(unnamed)").
func aiDiscoverySanitizeLogValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			// Collapse any C0 control (incl. CR/LF/TAB/NUL) plus DEL to a
			// single ASCII space so the token stays readable but cannot
			// terminate the log line early.
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	const aiDiscoveryLogValueMaxLen = 128
	if len(out) > aiDiscoveryLogValueMaxLen {
		out = out[:aiDiscoveryLogValueMaxLen] + "…"
	}
	return out
}

func (adapter *aiDiscoveryV8Adapter) emitComponentConfidenceLog(
	ctx context.Context,
	summary inventory.AIDiscoverySummary,
	component inventory.AIDiscoveryV8ComponentObservation,
) error {
	if component.ComponentID == "" || component.ComponentType == "" {
		return &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
	}
	severity, logLevel := observability.SeverityInfo, observability.LogLevelInfo
	if component.Metrics.IdentityScore >= .7 && component.Metrics.PresenceScore <= .2 {
		severity, logLevel = observability.SeverityMedium, observability.LogLevelWarn
	}
	metadata, err := router.NewClassifiedLogMetadata(
		observability.ProducerGatewayEvent,
		observability.ProducerKey("ai_discovery"),
		observability.ClassificationContext{
			Bucket:    observability.BucketAIDiscovery,
			EventName: "ai_component.confidence.changed", RawSeverity: string(logLevel),
		},
		observability.SourceSystem,
		"",
		observability.ProducerKey("ai_discovery"),
	)
	if err != nil {
		return &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
	}
	_, err = adapter.runtime.Emit(ctx, metadata, func(snapshot observabilityruntime.EmitContext, admission router.Admission) (observability.Record, error) {
		if admission != router.AdmissionOrdinary || snapshot.Generation() > math.MaxInt64 {
			return observability.Record{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
		}
		builder, buildErr := aiDiscoveryV8Builder()
		if buildErr != nil {
			return observability.Record{}, buildErr
		}
		metrics := component.Metrics
		return builder.BuildLogAIComponentConfidenceChanged(observability.LogAIComponentConfidenceChangedInput{
			Envelope: aiDiscoveryV8EmitEnvelope(ctx, snapshot, "confidence"),
			Severity: observability.Present(severity), LogLevel: observability.Present(logLevel),
			DefenseClawAIComponentID:             component.ComponentID,
			DefenseClawAIComponentType:           component.ComponentType,
			DefenseClawAIDiscoveryScanID:         aiDiscoveryV8Optional(summary.ScanID),
			DefenseClawAIDiscoverySource:         aiDiscoveryV8Optional(summary.Source),
			DefenseClawAIComponentIdentityScore:  observability.Present(aiDiscoveryV8Clamp(metrics.IdentityScore)),
			DefenseClawAIComponentIdentityBand:   aiDiscoveryV8OptionalText(metrics.IdentityBand),
			DefenseClawAIComponentPresenceScore:  observability.Present(aiDiscoveryV8Clamp(metrics.PresenceScore)),
			DefenseClawAIComponentPresenceBand:   aiDiscoveryV8OptionalText(metrics.PresenceBand),
			DefenseClawAIComponentInstallCount:   observability.Present(int64(metrics.InstallCount)),
			DefenseClawAIComponentWorkspaceCount: observability.Present(int64(metrics.WorkspaceCount)),
			DefenseClawAIComponentDetectorCount:  observability.Present(int64(metrics.DetectorCount)),
			DefenseClawAIComponentPolicyVersion:  observability.Present(int64(metrics.PolicyVersion)),
		})
	})
	return err
}

func (adapter *aiDiscoveryV8Adapter) emitSummaryLog(
	ctx context.Context,
	summary inventory.AIDiscoverySummary,
	snapshot *aiDiscoveryV8SnapshotSummary,
) (pipeline.LocalLogOutcome, error) {
	var snapshotPublished observability.Optional[bool]
	var localModelSignals observability.Optional[int64]
	if snapshot != nil {
		snapshotPublished = observability.Present(snapshot.published)
		localModelSignals = observability.Present(snapshot.localModelSignals)
	}
	severity := "INFO"
	canonicalSeverity := observability.SeverityInfo
	logLevel := observability.LogLevelInfo
	outcome := observability.OutcomeCompleted
	if summary.Result == "partial" || summary.Errors > 0 {
		severity = "WARN"
		canonicalSeverity = observability.SeverityMedium
		logLevel = observability.LogLevelWarn
		outcome = observability.OutcomePartial
	}
	classification := observability.ClassificationContext{
		Bucket:    observability.BucketAIDiscovery,
		EventName: "ai.discovery.completed", RawSeverity: severity,
	}
	metadata, err := router.NewClassifiedLogMetadata(
		observability.ProducerGatewayEvent,
		observability.ProducerKey("ai_discovery"),
		classification,
		observability.SourceSystem,
		"",
		observability.ProducerKey("ai_discovery"),
	)
	if err != nil {
		return pipeline.LocalLogOutcome{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
	}
	emitOutcome, err := adapter.runtime.Emit(ctx, metadata, func(
		snapshot observabilityruntime.EmitContext,
		admission router.Admission,
	) (observability.Record, error) {
		if admission != router.AdmissionOrdinary || snapshot.Generation() > math.MaxInt64 {
			return observability.Record{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
		}
		builder, buildErr := aiDiscoveryV8Builder()
		if buildErr != nil {
			return observability.Record{}, buildErr
		}
		return builder.BuildLogAIDiscoveryCompleted(observability.LogAIDiscoveryCompletedInput{
			Envelope: aiDiscoveryV8EmitEnvelope(ctx, snapshot, "scan"),
			Severity: observability.Present(canonicalSeverity), LogLevel: observability.Present(logLevel),
			Outcome:                                 outcome,
			DefenseClawAIDiscoveryScanID:            summary.ScanID,
			DefenseClawAIDiscoverySource:            summary.Source,
			DefenseClawAIDiscoveryPrivacyMode:       summary.PrivacyMode,
			DefenseClawAIDiscoveryResult:            summary.Result,
			DefenseClawAIDiscoveryDurationMs:        summary.DurationMs,
			DefenseClawAIDiscoverySignalsTotal:      int64(summary.TotalSignals),
			DefenseClawAIDiscoveryActiveSignals:     int64(summary.ActiveSignals),
			DefenseClawAIDiscoveryNewSignals:        int64(summary.NewSignals),
			DefenseClawAIDiscoveryChangedSignals:    int64(summary.ChangedSignals),
			DefenseClawAIDiscoveryGoneSignals:       int64(summary.GoneSignals),
			DefenseClawAIDiscoveryFilesScanned:      int64(summary.FilesScanned),
			DefenseClawAIDiscoveryDedupeSuppressed:  int64(summary.DedupeSuppressed),
			DefenseClawAIDiscoveryErrors:            int64(summary.Errors),
			DefenseClawAIDiscoverySnapshotPublished: snapshotPublished,
			DefenseClawAIDiscoveryLocalModelSignals: localModelSignals,
		})
	})
	return emitOutcome, err
}

type aiDiscoveryV8MetricBuild func(
	*observability.FamilyBuilder,
	observability.FamilyEnvelopeInput,
) (observability.Record, error)

func (adapter *aiDiscoveryV8Adapter) recordMetric(
	ctx context.Context,
	family string,
	build aiDiscoveryV8MetricBuild,
) error {
	_, err := adapter.runtime.RecordGeneratedMetric(ctx, observability.EventName(family), func(
		snapshot observabilityruntime.EmitContext,
	) (observability.Record, error) {
		if snapshot.Generation() > math.MaxInt64 {
			return observability.Record{}, &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
		}
		builder, buildErr := aiDiscoveryV8Builder()
		if buildErr != nil {
			return observability.Record{}, buildErr
		}
		return build(builder, aiDiscoveryV8EmitEnvelope(ctx, snapshot, "metrics"))
	})
	return err
}

// RecordSQLiteBusyMetric preserves the inventory database contention counter
// without exposing the runtime's OTel provider to the inventory package.
func (adapter *aiDiscoveryV8Adapter) RecordSQLiteBusyMetric(
	ctx context.Context,
	operation string,
) error {
	operation = strings.TrimSpace(operation)
	if adapter == nil || adapter.runtime == nil || ctx == nil || operation == "" ||
		len(operation) > 256 {
		return &sidecarObservabilityError{code: sidecarObservabilityBuildFailed}
	}
	return adapter.recordMetric(
		ctx,
		observability.TelemetryInstrumentDefenseClawSqliteBusyRetries,
		func(
			builder *observability.FamilyBuilder,
			envelope observability.FamilyEnvelopeInput,
		) (observability.Record, error) {
			return builder.BuildMetricDefenseClawSqliteBusyRetries(
				observability.MetricDefenseClawSqliteBusyRetriesInput{
					Envelope: envelope, Value: 1,
					DefenseClawMetricOperation: observability.Present(operation),
				},
			)
		},
	)
}

type aiDiscoveryV8MetricRecorder struct {
	adapter *aiDiscoveryV8Adapter
	ctx     context.Context
	failed  bool
}

func (recorder *aiDiscoveryV8MetricRecorder) record(family string, build aiDiscoveryV8MetricBuild) {
	if recorder == nil || recorder.adapter == nil || recorder.ctx == nil {
		if recorder != nil {
			recorder.failed = true
		}
		return
	}
	if err := recorder.adapter.recordMetric(recorder.ctx, family, build); err != nil {
		recorder.failed = true
	}
}

func (recorder *aiDiscoveryV8MetricRecorder) result() error {
	if recorder != nil && recorder.failed {
		return &sidecarObservabilityError{code: sidecarObservabilityEmitFailed}
	}
	return nil
}

func (adapter *aiDiscoveryV8Adapter) emitMetrics(
	ctx context.Context,
	report inventory.AIDiscoveryReport,
	components []inventory.AIDiscoveryV8ComponentObservation,
) error {
	summary := report.Summary
	source := observability.Present(aiDiscoveryV8MetricLabel(summary.Source, "sidecar"))
	privacy := observability.Present(aiDiscoveryV8MetricLabel(summary.PrivacyMode, "enhanced"))
	result := observability.Present(aiDiscoveryV8MetricLabel(summary.Result, "ok"))
	recorder := &aiDiscoveryV8MetricRecorder{adapter: adapter, ctx: ctx}
	recorder.record(observability.TelemetryInstrumentDefenseClawAIDiscoveryRuns, func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
		return builder.BuildMetricDefenseClawAIDiscoveryRuns(observability.MetricDefenseClawAIDiscoveryRunsInput{Envelope: envelope, Value: 1, DefenseClawMetricPrivacyMode: privacy, DefenseClawMetricResult: result, DefenseClawMetricSource: source})
	})
	recorder.record(observability.TelemetryInstrumentDefenseClawAIDiscoveryDuration, func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
		return builder.BuildMetricDefenseClawAIDiscoveryDuration(observability.MetricDefenseClawAIDiscoveryDurationInput{Envelope: envelope, Value: float64(summary.DurationMs), DefenseClawMetricPrivacyMode: privacy, DefenseClawMetricResult: result, DefenseClawMetricSource: source})
	})
	recorder.record(observability.TelemetryInstrumentDefenseClawAIDiscoveryActiveSignals, func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
		return builder.BuildMetricDefenseClawAIDiscoveryActiveSignals(observability.MetricDefenseClawAIDiscoveryActiveSignalsInput{Envelope: envelope, Value: int64(summary.ActiveSignals), DefenseClawMetricPrivacyMode: privacy, DefenseClawMetricSource: source})
	})
	optionalCount := func(value int, family string, build func(*observability.FamilyBuilder, observability.FamilyEnvelopeInput, int64) (observability.Record, error)) {
		if value <= 0 {
			return
		}
		recorder.record(family, func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
			return build(builder, envelope, int64(value))
		})
	}
	optionalCount(summary.FilesScanned, observability.TelemetryInstrumentDefenseClawAIDiscoveryFilesScanned, func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput, value int64) (observability.Record, error) {
		return builder.BuildMetricDefenseClawAIDiscoveryFilesScanned(observability.MetricDefenseClawAIDiscoveryFilesScannedInput{Envelope: envelope, Value: value, DefenseClawMetricPrivacyMode: privacy, DefenseClawMetricResult: result, DefenseClawMetricSource: source})
	})
	optionalCount(summary.DedupeSuppressed, observability.TelemetryInstrumentDefenseClawAIDiscoveryDedupeSuppressed, func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput, value int64) (observability.Record, error) {
		return builder.BuildMetricDefenseClawAIDiscoveryDedupeSuppressed(observability.MetricDefenseClawAIDiscoveryDedupeSuppressedInput{Envelope: envelope, Value: value, DefenseClawMetricPrivacyMode: privacy, DefenseClawMetricResult: result, DefenseClawMetricSource: source})
	})
	emitSummarySignalCountsV8(recorder, summary, source, privacy, result)
	if summary.Errors > 0 {
		recorder.record(observability.TelemetryInstrumentDefenseClawAIDiscoveryErrors, func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
			return builder.BuildMetricDefenseClawAIDiscoveryErrors(observability.MetricDefenseClawAIDiscoveryErrorsInput{Envelope: envelope, Value: 1, DefenseClawMetricDetector: observability.Present("scan"), DefenseClawMetricReason: observability.Present("partial")})
		})
	}
	for _, signal := range report.Signals {
		if signal.State != inventory.AIStateNew && signal.State != inventory.AIStateChanged && signal.State != inventory.AIStateGone {
			continue
		}
		emitSignalMetricsV8(recorder, signal)
	}
	for _, component := range components {
		emitComponentMetricsV8(recorder, component.Metrics)
	}
	emitIDEPluginMetricsV8(recorder, report.IDEInventory)
	return recorder.result()
}

func emitSummarySignalCountsV8(recorder *aiDiscoveryV8MetricRecorder, summary inventory.AIDiscoverySummary, source, privacy, result observability.Optional[string]) {
	for _, item := range []struct {
		value  int
		family string
	}{{summary.NewSignals, observability.TelemetryInstrumentDefenseClawAIDiscoveryNewSignals}, {summary.GoneSignals, observability.TelemetryInstrumentDefenseClawAIDiscoveryGoneSignals}} {
		if item.value <= 0 {
			continue
		}
		value := int64(item.value)
		recorder.record(item.family, func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
			common := observability.MetricDefenseClawAIDiscoveryNewSignalsInput{Envelope: envelope, Value: value, DefenseClawMetricPrivacyMode: privacy, DefenseClawMetricResult: result, DefenseClawMetricSource: source}
			if item.family == observability.TelemetryInstrumentDefenseClawAIDiscoveryNewSignals {
				return builder.BuildMetricDefenseClawAIDiscoveryNewSignals(common)
			}
			return builder.BuildMetricDefenseClawAIDiscoveryGoneSignals(observability.MetricDefenseClawAIDiscoveryGoneSignalsInput(common))
		})
	}
}

func emitSignalMetricsV8(recorder *aiDiscoveryV8MetricRecorder, signal inventory.AISignal) {
	labels := observability.MetricDefenseClawAIDiscoverySignalsInput{
		Value:                             1,
		DefenseClawMetricSignalCategory:   observability.Present(aiDiscoveryV8MetricLabel(signal.Category, "unknown")),
		DefenseClawMetricAIVendor:         observability.Present(aiDiscoveryV8MetricLabel(signal.Vendor, "unknown")),
		DefenseClawMetricAIProduct:        observability.Present(aiDiscoveryV8MetricLabel(signal.Product, "unknown")),
		DefenseClawAIDiscoverySignalState: observability.Present(aiDiscoveryV8MetricLabel(signal.State, "seen")),
		DefenseClawMetricDetector:         observability.Present(aiDiscoveryV8MetricLabel(signal.Detector, "unknown")),
		DefenseClawMetricConfidence:       observability.Present(aiDiscoveryV8ConfidenceBucket(signal.Confidence)),
	}
	recorder.record(observability.TelemetryInstrumentDefenseClawAIDiscoverySignals, func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
		labels.Envelope = envelope
		return builder.BuildMetricDefenseClawAIDiscoverySignals(labels)
	})
	var family string
	switch signal.State {
	case inventory.AIStateNew, inventory.AIStateChanged:
		family = observability.TelemetryInstrumentDefenseClawAIDiscoveryNewSignals
	case inventory.AIStateGone:
		family = observability.TelemetryInstrumentDefenseClawAIDiscoveryGoneSignals
	default:
		return
	}
	recorder.record(family, func(builder *observability.FamilyBuilder, envelope observability.FamilyEnvelopeInput) (observability.Record, error) {
		if family == observability.TelemetryInstrumentDefenseClawAIDiscoveryNewSignals {
			input := observability.MetricDefenseClawAIDiscoveryNewSignalsInput{
				Envelope: envelope, Value: labels.Value,
				DefenseClawMetricAIProduct:        labels.DefenseClawMetricAIProduct,
				DefenseClawMetricAIVendor:         labels.DefenseClawMetricAIVendor,
				DefenseClawMetricConfidence:       labels.DefenseClawMetricConfidence,
				DefenseClawMetricDetector:         labels.DefenseClawMetricDetector,
				DefenseClawMetricSignalCategory:   labels.DefenseClawMetricSignalCategory,
				DefenseClawAIDiscoverySignalState: labels.DefenseClawAIDiscoverySignalState,
			}
			return builder.BuildMetricDefenseClawAIDiscoveryNewSignals(input)
		}
		input := observability.MetricDefenseClawAIDiscoveryGoneSignalsInput{
			Envelope: envelope, Value: labels.Value,
			DefenseClawMetricAIProduct:        labels.DefenseClawMetricAIProduct,
			DefenseClawMetricAIVendor:         labels.DefenseClawMetricAIVendor,
			DefenseClawMetricConfidence:       labels.DefenseClawMetricConfidence,
			DefenseClawMetricDetector:         labels.DefenseClawMetricDetector,
			DefenseClawMetricSignalCategory:   labels.DefenseClawMetricSignalCategory,
			DefenseClawAIDiscoverySignalState: labels.DefenseClawAIDiscoverySignalState,
		}
		return builder.BuildMetricDefenseClawAIDiscoveryGoneSignals(input)
	})
}

func emitComponentMetricsV8(recorder *aiDiscoveryV8MetricRecorder, component telemetry.AIComponentConfidenceAttrs) {
	ecosystem := observability.Present(aiDiscoveryV8MetricLabel(component.Ecosystem, "unknown"))
	name := observability.Present(aiDiscoveryV8MetricLabel(component.Name, "unknown"))
	framework := observability.Present(aiDiscoveryV8MetricLabel(component.Framework, "unknown"))
	identityBand := observability.Present(aiDiscoveryV8MetricLabel(component.IdentityBand, "unknown"))
	presenceBand := observability.Present(aiDiscoveryV8MetricLabel(component.PresenceBand, "unknown"))
	metrics := []struct {
		family string
		build  aiDiscoveryV8MetricBuild
	}{
		{observability.TelemetryInstrumentDefenseClawAIComponentsObservations, func(b *observability.FamilyBuilder, e observability.FamilyEnvelopeInput) (observability.Record, error) {
			return b.BuildMetricDefenseClawAIComponentsObservations(observability.MetricDefenseClawAIComponentsObservationsInput{Envelope: e, Value: 1, DefenseClawMetricEcosystem: ecosystem, DefenseClawMetricName: name, DefenseClawMetricIdentityBand: identityBand, DefenseClawMetricPresenceBand: presenceBand})
		}},
		{observability.TelemetryInstrumentDefenseClawAIComponentsInstalls, func(b *observability.FamilyBuilder, e observability.FamilyEnvelopeInput) (observability.Record, error) {
			return b.BuildMetricDefenseClawAIComponentsInstalls(observability.MetricDefenseClawAIComponentsInstallsInput{Envelope: e, Value: int64(component.InstallCount), DefenseClawMetricEcosystem: ecosystem, DefenseClawMetricName: name})
		}},
		{observability.TelemetryInstrumentDefenseClawAIComponentsWorkspaces, func(b *observability.FamilyBuilder, e observability.FamilyEnvelopeInput) (observability.Record, error) {
			return b.BuildMetricDefenseClawAIComponentsWorkspaces(observability.MetricDefenseClawAIComponentsWorkspacesInput{Envelope: e, Value: int64(component.WorkspaceCount), DefenseClawMetricEcosystem: ecosystem, DefenseClawMetricName: name})
		}},
		{observability.TelemetryInstrumentDefenseClawAIConfidenceIdentityScore, func(b *observability.FamilyBuilder, e observability.FamilyEnvelopeInput) (observability.Record, error) {
			return b.BuildMetricDefenseClawAIConfidenceIdentityScore(observability.MetricDefenseClawAIConfidenceIdentityScoreInput{Envelope: e, Value: aiDiscoveryV8Clamp(component.IdentityScore), DefenseClawMetricEcosystem: ecosystem, DefenseClawMetricName: name, DefenseClawMetricFramework: framework})
		}},
		{observability.TelemetryInstrumentDefenseClawAIConfidencePresenceScore, func(b *observability.FamilyBuilder, e observability.FamilyEnvelopeInput) (observability.Record, error) {
			return b.BuildMetricDefenseClawAIConfidencePresenceScore(observability.MetricDefenseClawAIConfidencePresenceScoreInput{Envelope: e, Value: aiDiscoveryV8Clamp(component.PresenceScore), DefenseClawMetricEcosystem: ecosystem, DefenseClawMetricName: name, DefenseClawMetricFramework: framework})
		}},
	}
	for _, metric := range metrics {
		recorder.record(metric.family, metric.build)
	}
}

func aiDiscoveryV8Envelope(ctx context.Context, phase string) observability.FamilyEnvelopeInput {
	correlation := observability.Correlation{RunID: gatewaylog.ProcessRunID(), SidecarInstanceID: gatewaylog.SidecarInstanceID()}
	if spanContext := trace.SpanContextFromContext(ctx); spanContext.IsValid() {
		correlation.TraceID = spanContext.TraceID().String()
		correlation.SpanID = spanContext.SpanID().String()
	}
	return observability.FamilyEnvelopeInput{Source: observability.SourceSystem, Action: "ai_discovery", Phase: phase, Correlation: correlation, Provenance: observability.FamilyProvenanceInput{Producer: aiDiscoveryV8Producer}}
}

func aiDiscoveryV8EmitEnvelope(ctx context.Context, snapshot observabilityruntime.EmitContext, phase string) observability.FamilyEnvelopeInput {
	envelope := aiDiscoveryV8Envelope(ctx, phase)
	envelope.Provenance.BinaryVersion = version.Current().BinaryVersion
	envelope.Provenance.ConfigGeneration = int64(snapshot.Generation())
	envelope.Provenance.ConfigDigest = snapshot.Digest()
	return envelope
}

func aiDiscoveryV8Builder() (*observability.FamilyBuilder, error) {
	return observability.NewFamilyBuilder(observability.ClockFunc(func() time.Time { return time.Now().UTC() }), observability.TimeOrderedOccurrenceIDs)
}

func aiDiscoveryV8Optional(value string) observability.Optional[string] {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 256 || !observability.IsStableToken(value) {
		return observability.Absent[string]()
	}
	return observability.Present(value)
}

func aiDiscoveryV8OptionalText(value string) observability.Optional[string] {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 4096 {
		return observability.Absent[string]()
	}
	return observability.Present(value)
}

func aiDiscoveryV8OptionalStrings(values []string) observability.Optional[[]string] {
	if len(values) == 0 {
		return observability.Absent[[]string]()
	}
	return observability.Present(append([]string(nil), values...))
}

func aiDiscoveryV8OptionalBool(value *bool) observability.Optional[bool] {
	if value == nil {
		return observability.Absent[bool]()
	}
	return observability.Present(*value)
}

func aiDiscoveryV8PublicLineageNames(source string) bool {
	switch source {
	case "catalog_exact", "huggingface_hub":
		return true
	default:
		return false
	}
}

func aiDiscoveryV8SummaryValid(summary inventory.AIDiscoverySummary) bool {
	return aiDiscoveryV8Optional(summary.ScanID).IsPresent() && aiDiscoveryV8Optional(summary.Source).IsPresent() && aiDiscoveryV8Optional(summary.PrivacyMode).IsPresent() && (summary.Result == "ok" || summary.Result == "partial") && summary.DurationMs >= 0 && summary.TotalSignals >= 0 && summary.ActiveSignals >= 0 && summary.NewSignals >= 0 && summary.ChangedSignals >= 0 && summary.GoneSignals >= 0 && summary.FilesScanned >= 0 && summary.DedupeSuppressed >= 0 && summary.Errors >= 0
}

func aiDiscoveryV8MetricLabel(value, fallback string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		value = fallback
	}
	if len(value) > 80 {
		value = value[:80]
	}
	return value
}
func aiDiscoveryV8ConfidenceBucket(value float64) string {
	if value >= .9 {
		return "high"
	}
	if value >= .7 {
		return "medium"
	}
	return "low"
}
func aiDiscoveryV8Clamp(value float64) float64 {
	if math.IsNaN(value) || value < 0 {
		return 0
	}
	if value > 1 {
		return 1
	}
	return value
}

var _ inventory.AIDiscoveryObservabilityV8 = (*aiDiscoveryV8Adapter)(nil)
var _ inventory.AIDiscoveryV8ScanTrace = (*aiDiscoveryV8ScanTrace)(nil)
var _ inventory.AIDiscoveryV8DetectorTrace = (*aiDiscoveryV8DetectorTrace)(nil)
