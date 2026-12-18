// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gatewaylog

// ErrorCode is the v7 standardized vocabulary for the `code` field on
// every EventError emission. The (Subsystem, Code) pair is stable and
// safe to alert on; adding a new code is a minor schema bump, removing
// or renaming one is breaking.
//
// The list is mirrored into:
//   - cli/defenseclaw/gateway_error_codes.py (codegen'd)
//   - schemas/scan-event.json / activity-event.json / audit-event.json
//     via the `code` enum
//   - scripts/check_error_codes.py (Go↔Python parity gate)
//
// Use the typed constant, never raw strings, to keep grep-ability high
// and catch typos at compile time.
type ErrorCode string

const (
	// Sink subsystem
	ErrCodeSinkDeliveryFailed ErrorCode = "SINK_DELIVERY_FAILED"
	ErrCodeSinkQueueFull      ErrorCode = "SINK_QUEUE_FULL"

	// Telemetry subsystem
	ErrCodeExportFailed ErrorCode = "EXPORT_FAILED"

	// Config subsystem
	ErrCodeConfigLoadFailed ErrorCode = "CONFIG_LOAD_FAILED"

	// Policy subsystem
	ErrCodePolicyLoadFailed ErrorCode = "POLICY_LOAD_FAILED"

	// Auth subsystem
	ErrCodeAuthInvalidToken  ErrorCode = "AUTH_INVALID_TOKEN"
	ErrCodeAuthMissingToken  ErrorCode = "AUTH_MISSING_TOKEN"
	ErrCodeAuthCSRFMismatch  ErrorCode = "AUTH_CSRF_MISMATCH"
	ErrCodeAuthOriginBlocked ErrorCode = "AUTH_ORIGIN_BLOCKED"

	// Correlation subsystem
	ErrCodeInvalidHeader ErrorCode = "INVALID_HEADER"

	// Cisco Inspect subsystem
	ErrCodeInvalidResponse ErrorCode = "INVALID_RESPONSE"

	// Subprocess (scanner/openshell) subsystem
	ErrCodeSubprocessExit ErrorCode = "SUBPROCESS_EXIT"

	// Webhook subsystem
	ErrCodeWebhookDeliveryFailed ErrorCode = "WEBHOOK_DELIVERY_FAILED"
	ErrCodeWebhookCooldown       ErrorCode = "WEBHOOK_COOLDOWN"

	// Quarantine subsystem
	ErrCodeFSMoveFailed ErrorCode = "FS_MOVE_FAILED"
	ErrCodeFSLinkFailed ErrorCode = "FS_LINK_FAILED"

	// Stream subsystem
	ErrCodeClientDisconnect ErrorCode = "CLIENT_DISCONNECT"
	ErrCodeUpstreamError    ErrorCode = "UPSTREAM_ERROR"
	ErrCodeStreamTimeout    ErrorCode = "STREAM_TIMEOUT"

	// SQLite subsystem
	ErrCodeSQLiteBusy ErrorCode = "SQLITE_BUSY"

	// Rejected-record store (observability.local.keep_rejected_records,
	// #1442): a batch of refused records could not be written to audit.db,
	// or refused records were dropped (queue full, per-run cap, generation
	// stopping) instead of kept.
	ErrCodeRejectedRecordStoreFailed ErrorCode = "REJECTED_RECORD_STORE_FAILED"
	ErrCodeRejectedRecordDropped     ErrorCode = "REJECTED_RECORD_DROPPED"

	// Any subsystem
	ErrCodePanicRecovered ErrorCode = "PANIC_RECOVERED"

	// Scanner subsystem (LiteLLM bridge)
	ErrCodeLLMBridgeError ErrorCode = "LLM_BRIDGE_ERROR"

	// Gatewaylog subsystem — runtime schema validator (writer.go)
	// caught a payload that does not satisfy
	// schemas/gateway-event-envelope.json. Always paired with
	// SubsystemGatewaylog. The offending event is dropped from
	// sinks BEFORE the EventError fires; a non-zero rate of this
	// code indicates a producer bug, not a transient I/O issue.
	ErrCodeSchemaViolation ErrorCode = "SCHEMA_VIOLATION"

	// Plugin subsystem — connector .so plugin loader (B3 / S0.1).
	// Each *Rejected code corresponds to a specific validatePlugin*
	// gate, so dashboards can split "missing manifest field" from
	// "permission too loose" from "owner mismatch". The plugin is
	// NEVER loaded when one of these fires; the .so file remains
	// on disk for forensic inspection.
	ErrCodePluginManifestInvalid  ErrorCode = "PLUGIN_MANIFEST_INVALID"
	ErrCodePluginPathRejected     ErrorCode = "PLUGIN_PATH_REJECTED"
	ErrCodePluginPermissionDenied ErrorCode = "PLUGIN_PERMISSION_DENIED"
	ErrCodePluginOwnerMismatch    ErrorCode = "PLUGIN_OWNER_MISMATCH"
	ErrCodePluginHashMismatch     ErrorCode = "PLUGIN_HASH_MISMATCH"
	ErrCodePluginLoadFailed       ErrorCode = "PLUGIN_LOAD_FAILED"

	// OpenShell subsystem — the NVIDIA OpenShell 0.1.x sandbox
	// integration. Always paired with SubsystemOpenShell.
	//   - UNAVAILABLE: the local OpenShell gateway or CLI is missing or
	//     unreachable.
	//   - VERSION_UNSUPPORTED: the installed release is outside the
	//     supported window (internal/sandbox/openshell/version.go).
	//   - PACK_INVALID: a sandbox policy pack failed strict loading.
	//   - ADMIN_VIOLATION: sandbox.admin refused a requested setting or
	//     runtime action (unblock, host port, mount, yolo, learn mode,
	//     harness).
	//   - POLICY_REJECTED: the gateway rejected a rendered sandbox policy.
	//   - SANDBOX_FAILED: a sandbox create/start/stop/delete failed.
	//   - IMAGE_BUILD_FAILED: the overlay image build or probe failed.
	//   - WATCH_FAILED: the WatchSandbox event stream failed or lost events.
	//   - LISTENER_FAILED: the sandbox hook ingress or egress proxy could
	//     not bind.
	//   - EGRESS_AUTH_FAILED: the sandbox egress proxy refused requests that
	//     presented an invalid proxy credential.
	//   - TELEMETRY_FAILED: the sandbox telemetry recorder refused a record.
	ErrCodeOpenShellUnavailable        ErrorCode = "OPENSHELL_UNAVAILABLE"
	ErrCodeOpenShellVersionUnsupported ErrorCode = "OPENSHELL_VERSION_UNSUPPORTED"
	ErrCodeOpenShellPackInvalid        ErrorCode = "OPENSHELL_PACK_INVALID"
	ErrCodeOpenShellAdminViolation     ErrorCode = "OPENSHELL_ADMIN_VIOLATION"
	ErrCodeOpenShellPolicyRejected     ErrorCode = "OPENSHELL_POLICY_REJECTED"
	ErrCodeOpenShellSandboxFailed      ErrorCode = "OPENSHELL_SANDBOX_FAILED"
	ErrCodeOpenShellImageBuildFailed   ErrorCode = "OPENSHELL_IMAGE_BUILD_FAILED"
	ErrCodeOpenShellWatchFailed        ErrorCode = "OPENSHELL_WATCH_FAILED"
	ErrCodeOpenShellListenerFailed     ErrorCode = "OPENSHELL_LISTENER_FAILED"
	ErrCodeOpenShellEgressAuthFailed   ErrorCode = "OPENSHELL_EGRESS_AUTH_FAILED"
	ErrCodeOpenShellTelemetryFailed    ErrorCode = "OPENSHELL_TELEMETRY_FAILED"

	// Emergency Stop subsystem — local emergency-stop store, sequence, and layer errors.
	ErrCodeEmergencyStopStateInvalid ErrorCode = "EMERGENCY_STOP_STATE_INVALID"
	ErrCodeEmergencyStopReplay       ErrorCode = "EMERGENCY_STOP_REPLAY"
	ErrCodeEmergencyStopChainGap     ErrorCode = "EMERGENCY_STOP_CHAIN_GAP"
	ErrCodeEmergencyStopLayerFailed  ErrorCode = "EMERGENCY_STOP_LAYER_FAILED"
)

// Subsystem is the v7 standardized vocabulary for the `subsystem` field
// on every EventError emission. Shared with audit.Subsystem via the
// curated action registry - see internal/audit/actions.go.
type Subsystem string

const (
	SubsystemSidecar      Subsystem = "sidecar"
	SubsystemWatcher      Subsystem = "watcher"
	SubsystemGateway      Subsystem = "gateway"
	SubsystemScanner      Subsystem = "scanner"
	SubsystemPolicy       Subsystem = "policy"
	SubsystemGuardrail    Subsystem = "guardrail"
	SubsystemAuth         Subsystem = "auth"
	SubsystemConfig       Subsystem = "config"
	SubsystemInspect      Subsystem = "inspect"
	SubsystemApprovals    Subsystem = "approvals"
	SubsystemSink         Subsystem = "sink"
	SubsystemTelemetry    Subsystem = "telemetry"
	SubsystemCorrelation  Subsystem = "correlation"
	SubsystemStream       Subsystem = "stream"
	SubsystemCiscoInspect Subsystem = "cisco-inspect"
	// SubsystemCiscoAIDExport marks failures in the managed
	// Cisco AI Defense telemetry (log) exporter path — the
	// custom OTel LogExporter that POSTs to
	// /api/v1/defenseclaw/events/ingest with a CMID bearer.
	// Paired with ErrCodeExportFailed. Distinct from the
	// generic "telemetry" subsystem so operators can alert
	// specifically on managed-sink breakage (auth vs
	// network vs ingest 5xx).
	SubsystemCiscoAIDExport Subsystem = "cisco-aid-export"
	SubsystemOpenShell      Subsystem = "openshell"
	SubsystemWebhook        Subsystem = "webhook"
	SubsystemQuarantine     Subsystem = "quarantine"
	SubsystemAgentRegistry  Subsystem = "agent-registry"
	SubsystemSQLite         Subsystem = "sqlite"
	SubsystemAdmission      Subsystem = "admission"
	SubsystemConfigMutation Subsystem = "config_mutation"
	// SubsystemPlugin marks the connector .so plugin loader. Paired
	// with the ErrCodePlugin* codes for B3 / S0.1 audit-pipeline
	// emissions when a plugin is rejected pre-load.
	SubsystemPlugin Subsystem = "plugin"
	// Gatewaylog subsystem — owned by the structured writer itself
	// (runtime schema validation, fanout panics, forced drops).
	SubsystemGatewaylog    Subsystem = "gatewaylog"
	SubsystemEmergencyStop Subsystem = "emergency-stop"
)

// AllErrorCodes returns every registered ErrorCode. Callers that need
// to enumerate (CI parity gate, JSON schema regeneration) should use
// this single source of truth rather than maintaining their own list.
func AllErrorCodes() []ErrorCode {
	return []ErrorCode{
		ErrCodeSinkDeliveryFailed,
		ErrCodeSinkQueueFull,
		ErrCodeExportFailed,
		ErrCodeConfigLoadFailed,
		ErrCodePolicyLoadFailed,
		ErrCodeAuthInvalidToken,
		ErrCodeAuthMissingToken,
		ErrCodeAuthCSRFMismatch,
		ErrCodeAuthOriginBlocked,
		ErrCodeInvalidHeader,
		ErrCodeInvalidResponse,
		ErrCodeSubprocessExit,
		ErrCodeWebhookDeliveryFailed,
		ErrCodeWebhookCooldown,
		ErrCodeFSMoveFailed,
		ErrCodeFSLinkFailed,
		ErrCodeClientDisconnect,
		ErrCodeUpstreamError,
		ErrCodeStreamTimeout,
		ErrCodeSQLiteBusy,
		ErrCodeRejectedRecordStoreFailed,
		ErrCodeRejectedRecordDropped,
		ErrCodePanicRecovered,
		ErrCodeLLMBridgeError,
		ErrCodeSchemaViolation,
		ErrCodeOpenShellUnavailable,
		ErrCodeOpenShellVersionUnsupported,
		ErrCodeOpenShellPackInvalid,
		ErrCodeOpenShellAdminViolation,
		ErrCodeOpenShellPolicyRejected,
		ErrCodeOpenShellSandboxFailed,
		ErrCodeOpenShellImageBuildFailed,
		ErrCodeOpenShellWatchFailed,
		ErrCodeOpenShellListenerFailed,
		ErrCodeOpenShellEgressAuthFailed,
		ErrCodeOpenShellTelemetryFailed,
		ErrCodeEmergencyStopStateInvalid,
		ErrCodeEmergencyStopReplay,
		ErrCodeEmergencyStopChainGap,
		ErrCodeEmergencyStopLayerFailed,
	}
}

// AllSubsystems returns every registered Subsystem.
func AllSubsystems() []Subsystem {
	return []Subsystem{
		SubsystemSidecar,
		SubsystemWatcher,
		SubsystemGateway,
		SubsystemScanner,
		SubsystemPolicy,
		SubsystemGuardrail,
		SubsystemAuth,
		SubsystemConfig,
		SubsystemInspect,
		SubsystemApprovals,
		SubsystemSink,
		SubsystemTelemetry,
		SubsystemCorrelation,
		SubsystemStream,
		SubsystemCiscoInspect,
		SubsystemCiscoAIDExport,
		SubsystemOpenShell,
		SubsystemWebhook,
		SubsystemQuarantine,
		SubsystemAgentRegistry,
		SubsystemSQLite,
		SubsystemAdmission,
		SubsystemConfigMutation,
		SubsystemPlugin,
		SubsystemGatewaylog,
		SubsystemEmergencyStop,
	}
}
