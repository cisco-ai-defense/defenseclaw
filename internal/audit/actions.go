// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package audit

import "strings"

// Action is the v7 curated registry of every audit-event `action`
// string emitted anywhere in DefenseClaw. Mirrors
// cli/defenseclaw/audit_actions.py (codegen'd) and drives
// schemas/audit-event.json's `action` enum.
//
// Rules:
//   - NEVER use a raw string literal at an audit.LogEvent call site.
//     Import this registry and use the typed constant.
//   - Adding a new action is a minor schema bump: append the
//     constant here, regenerate the schema (make check-schemas),
//     regenerate Python parity (make check-audit-actions).
//   - Removing or renaming a constant is a breaking change: bump
//     version.SchemaVersion and announce to downstream.
type Action string

const (
	// Lifecycle
	ActionInit  Action = "init"
	ActionStop  Action = "stop"
	ActionReady Action = "ready"

	// Scan pipeline
	ActionScan        Action = "scan"
	ActionScanStart   Action = "scan-start"
	ActionRescan      Action = "rescan"
	ActionRescanStart Action = "rescan-start"

	// Admission gate
	ActionBlock Action = "block"
	ActionAllow Action = "allow"
	ActionWarn  Action = "warn"

	// Quarantine / runtime enforcement
	ActionQuarantine Action = "quarantine"
	ActionRestore    Action = "restore"
	ActionDisable    Action = "disable"
	ActionEnable     Action = "enable"

	// Deploy / drift
	ActionDeploy Action = "deploy"
	ActionDrift  Action = "drift"

	// Network egress
	ActionNetworkEgressBlocked Action = "network-egress-blocked"
	ActionNetworkEgressAllowed Action = "network-egress-allowed"

	// Guardrail
	ActionGuardrailBlock Action = "guardrail-block"
	ActionGuardrailWarn  Action = "guardrail-warn"
	ActionGuardrailAllow Action = "guardrail-allow"

	// Approval flow
	ActionApprovalRequest Action = "approval-request"
	ActionApprovalGranted Action = "approval-granted"
	ActionApprovalDenied  Action = "approval-denied"

	// Tool runtime
	ActionToolCall   Action = "tool-call"
	ActionToolResult Action = "tool-result"

	// Operator mutations (v7 Activity)
	ActionConfigUpdate Action = "config-update"
	// ActionConfigBundleReceipt is the terminal receipt (confirmed or
	// failed) of a signed policy bundle on a standalone managed device
	// (log.config.bundle.receipt). The gateway emits it from the public
	// per-receipt public spool the enterprise lifecycle writes; it reports,
	// never enforces.
	ActionConfigBundleReceipt Action = "config.bundle.receipt"
	// ActionConfigTrustAnchorsChanged, ActionConfigSecretChanged and
	// ActionConfigSecretChangeFailed are a trust anchor install and a
	// protected credential set or removal on a standalone managed device
	// (log.config.trust_anchors.changed, log.config.secret.changed and
	// log.config.secret.change_failed). The root command writes a change
	// record into the change spool and the gateway reports it; the records
	// carry hashes, key ids and credential names, never a value.
	ActionConfigTrustAnchorsChanged Action = "config.trust_anchors.changed"
	ActionConfigSecretChanged       Action = "config.secret.changed"
	ActionConfigSecretChangeFailed  Action = "config.secret.change_failed"
	ActionPolicyUpdate              Action = "policy-update"
	ActionPolicyReload              Action = "policy-reload"
	ActionAction                    Action = "action" // generic action mutation (block/allow list update)
	ActionAckAlerts                 Action = "acknowledge-alerts"
	ActionDismissAlerts             Action = "dismiss-alerts"

	// ActionConfigMachineOwnerChanged, ActionConfigMachineOwnerProvisional
	// and ActionConfigMachineOwnerChangeFailed are a machine owner decision
	// a standalone managed device applied, applied provisionally, or could
	// not apply (log.config.machine_owner.*). The lifecycle
	// records them in the change spool and the gateway reports them; they
	// name profile and overlay keys, never an account.
	ActionConfigMachineOwnerChanged      Action = "config.machine_owner.changed"
	ActionConfigMachineOwnerProvisional  Action = "config.machine_owner.provisional"
	ActionConfigMachineOwnerChangeFailed Action = "config.machine_owner.change_failed"

	// Webhook / notifier
	ActionWebhookDelivered Action = "webhook-delivered"
	ActionWebhookFailed    Action = "webhook-failed"

	// Sink / telemetry health
	ActionSinkFailure  Action = "sink-failure"
	ActionSinkRestored Action = "sink-restored"

	// Runtime alert (LogAlert). Emitted when a subsystem flips a
	// signal the operator needs to see right away; the severity
	// field on the audit row carries WARN / HIGH / CRITICAL.
	ActionAlert Action = "alert"

	// Connector observability ingress (native OTLP and hook telemetry).
	// The OTLP-HTTP receiver in
	// internal/gateway/otel_ingest.go persists one row per
	// inbound batch so SIEM rollups can answer "is the connector
	// reporting?" without scanning Loki/Tempo. We split by signal
	// (logs/metrics/traces) plus a dedicated `malformed` action so
	// schema-drift events stay visible without poisoning the
	// happy-path counters. Severity defaults to INFO; malformed
	// payloads upgrade to WARN.
	ActionOTelIngestLogs      Action = "otel.ingest.logs"
	ActionOTelIngestMetrics   Action = "otel.ingest.metrics"
	ActionOTelIngestTraces    Action = "otel.ingest.traces"
	ActionOTelIngestMalformed Action = "otel.ingest.malformed"
	ActionConnectorHook       Action = "connector-hook"
	// ActionConnectorHookSynthetic is the hook audit row 0.8.x synthesized
	// from a Codex agent-turn-complete notify. Nothing writes it now (the
	// native Codex Stop hook records the turn end), and audit migration 33
	// purges the rows 0.x stored. It stays registered for the 0.8.x config
	// migration: an audit_sinks[].actions filter may name it, and the v7
	// exporter selection generated from this registry must map it, or a
	// filter naming only this action fails to migrate. Remove it with the
	// config_version 7 migration.
	ActionConnectorHookSynthetic Action = "connector-hook-synthetic"
	ActionAssetPolicy            Action = "asset-policy"

	// Connector hook self-heal. The hook config guard
	// (internal/gateway/hook_config_guard.go) watches each active
	// connector's agent config file (e.g. ~/.cursor/hooks.json,
	// ~/.claude/settings.json, ~/.codex/config.toml) and re-installs
	// the DefenseClaw hook block when a user removes it while the
	// gateway is running. Tampered records the detection; Repaired
	// records the successful re-install.
	ActionConnectorHookTampered Action = "connector-hook-tampered"
	ActionConnectorHookRepaired Action = "connector-hook-repaired"
	// The managed guardian retired a target after confirming its account
	// was removed. The enumerator may still carry the manifest row.
	ActionConnectorHookAccountRemoved Action = "connector-hook-account-removed"

	// ActionProtectedFileChanged records a change to a protected file (SSH
	// authorized keys, shell startup files, user autostart entries) that the
	// gateway's protected-file watch saw while an agent tool call was
	// running for that user: HIGH, with the agent session it can name, and
	// whether the file was restored (guardrail.protected_files.on_change).
	ActionProtectedFileChanged Action = "protected-file-changed"

	// ActionRightsOnlyHeal records that a standalone Windows managed file
	// (the Claude Code managed policy drop-in, the Codex requirements.toml
	// or config.yaml) whose access list let an account other than the
	// administrators change it, while its content still matched
	// DefenseClaw's record, was written again as a new administrator-only
	// file. HIGH, with the file, the principal the drift let in and the
	// component that healed it. Content drift is refused, never healed.
	ActionRightsOnlyHeal Action = "rights-only-heal"

	// ActionEnterpriseExemptUser records that a standalone enterprise hook
	// call came from an account enterprise.enrollment.exempt_users lists: it
	// is allowed and inspected but not enrolled. At most one row per account
	// and connector each ten minutes (GAP-0832).
	ActionEnterpriseExemptUser Action = "enterprise-exempt-user"

	// ActionIdentityRefreshCompleted records one `enterprise identity
	// refresh` run of a managed gateway: how many accounts it re-read,
	// changed, failed or skipped, its duration and the OS cache flush.
	// It never names an account.
	ActionIdentityRefreshCompleted Action = "identity-refresh-completed"

	// Codex notify webhook (agent-turn-complete et al.). The
	// notify-bridge.sh shim installed by the codex connector POSTs
	// codex's raw JSON arg to /api/v1/codex/notify after every
	// turn (https://developers.openai.com/codex/config-advanced).
	// We persist:
	//   - codex.notify.<type>  for known/sanitized type values
	//   - codex.notify         when the body has no `type` field
	//   - codex.notify.malformed when JSON parse fails
	// `agent-turn-complete` is by far the most common type today;
	// it is registered explicitly so dashboards have a stable
	// label without reading sanitization output.
	ActionCodexNotify                  Action = "codex.notify"
	ActionCodexNotifyAgentTurnComplete Action = "codex.notify.agent-turn-complete"
	ActionCodexNotifyMalformed         Action = "codex.notify.malformed"

	// OpenShell sandbox telemetry. Each action is the producer key of one
	// typed SandboxRecorder operation (sandbox_v8.go) and always names its
	// generated family explicitly, so a bare LogAction with one of these
	// keys is rejected rather than guessed.
	ActionSandboxLifecycle Action = "sandbox-lifecycle"
	ActionSandboxWorkspace Action = "sandbox-workspace"
	ActionSandboxEgress    Action = "sandbox-egress"
	ActionSandboxApproval  Action = "sandbox-approval"
	ActionSandboxPolicy    Action = "sandbox-policy"
	ActionSandboxHealth    Action = "sandbox-health"
	ActionSandboxFinding   Action = "sandbox-finding"
	ActionSandboxActivity  Action = "sandbox-activity"
	ActionSandboxProcess   Action = "sandbox-process"

	// ActionSubstrateSecretChanged is the producer key of one typed
	// SandboxRecorder.RecordSubstrateSecretChange (substrate_secret_v8.go):
	// a person's Substrate secret value or binding was set, removed, added,
	// approved, denied or expired (log.substrate.secret.changed). It never
	// carries the value.
	ActionSubstrateSecretChanged Action = "substrate.secret.changed"

	// Managed (identity-based, enterprise) sandbox records. The dotted keys
	// are the producer keys of sandbox_policy_v8.go: a profile re-match, a
	// network rule the managed layer did not render, and the refusals and
	// alerts of the require-sandbox gate, foreign sandboxes and containers
	// and OpenShell settings drift.
	ActionSandboxPolicyRematched   Action = "sandbox.policy.rematched"
	ActionSandboxPolicyForeignRule Action = "sandbox.policy.foreign_rule"
	ActionSandboxManaged           Action = "sandbox.managed"

	// Sidecar lifecycle and bootstrap instrumentation. These actions
	// describe gateway-side startup, shutdown, WebSocket connectivity,
	// and watcher decisions that are proxied through the sidecar.
	ActionSidecarStart                Action = "sidecar-start"
	ActionSidecarStop                 Action = "sidecar-stop"
	ActionSidecarConnected            Action = "sidecar-connected"
	ActionSidecarDisconnected         Action = "sidecar-disconnected"
	ActionSidecarWatcherVerdict       Action = "sidecar-watcher-verdict"
	ActionSidecarWatcherDisable       Action = "sidecar-watcher-disable"
	ActionSidecarWatcherDisablePlugin Action = "sidecar-watcher-disable-plugin"
	ActionSidecarWatcherBlockMCP      Action = "sidecar-watcher-block-mcp"
	ActionBootstrap                   Action = "bootstrap"

	// Watcher lifecycle instrumentation. These actions describe the
	// filesystem watcher and the install gate outcomes for skills,
	// plugins, and MCP servers.
	ActionWatchStart                Action = "watch-start"
	ActionWatchStop                 Action = "watch-stop"
	ActionWatcherBlock              Action = "watcher-block"
	ActionInstallDetected           Action = "install-detected"
	ActionInstallRejected           Action = "install-rejected"
	ActionInstallAllowed            Action = "install-allowed"
	ActionInstallAllowedSkipEnforce Action = "install-allowed-skip-enforce"
	ActionInstallClean              Action = "install-clean"
	ActionInstallWarning            Action = "install-warning"
	ActionInstallScanError          Action = "install-scan-error"
	ActionInstallEnforced           Action = "install-enforced"
	ActionInstallBlocked            Action = "install-blocked"
	ActionInstallDep                Action = "install-dep"

	// Gateway session router instrumentation. These actions track
	// stream/session/router health, tool calls/results, approval flow,
	// and runtime prompt or tool alerts observed by the gateway.
	ActionGatewayReady                Action = "gateway-ready"
	ActionGatewaySessionMessage       Action = "gateway-session-message"
	ActionGatewaySessionPromptAlert   Action = "gateway-session-prompt-alert"
	ActionGatewaySessionError         Action = "gateway-session-error"
	ActionGatewayChatError            Action = "gateway-chat-error"
	ActionGatewayAgentStart           Action = "gateway-agent-start"
	ActionGatewayAgentEnd             Action = "gateway-agent-end"
	ActionGatewayAgentError           Action = "gateway-agent-error"
	ActionGatewayToolCall             Action = "gateway-tool-call"
	ActionGatewayToolCallBlocked      Action = "gateway-tool-call-blocked"
	ActionGatewayToolCallFlagged      Action = "gateway-tool-call-flagged"
	ActionGatewayToolCallJudgeFlagged Action = "gateway-tool-call-judge-flagged"
	ActionGatewayToolResult           Action = "gateway-tool-result"
	ActionGatewayApprovalRequested    Action = "gateway-approval-requested"
	ActionGatewayApprovalDenied       Action = "gateway-approval-denied"
	ActionGatewayApprovalGranted      Action = "gateway-approval-granted"
	ActionGatewayApprovalPending      Action = "gateway-approval-pending"
	ActionGatewayMultiTurnInjection   Action = "gateway-multi-turn-injection"
	ActionGatewayDown                 Action = "gateway-down"
	ActionGatewayRecovered            Action = "gateway-recovered"
	ActionGatewayDegraded             Action = "gateway-degraded"
	ActionToolResultPIIAlert          Action = "tool-result-pii-alert"

	// Gateway judge-bodies / judge-store sidecar lifecycle. These
	// actions track the optional judge-response body store and the
	// async judge-response persistence store as the gateway sidecar
	// opens them, falls back to audit.db, drains on shutdown, and
	// reports close failures.
	ActionGatewayJudgeBodiesReady        Action = "gateway.judge_bodies.ready"
	ActionGatewayJudgeBodiesFallback     Action = "gateway.judge_bodies.fallback"
	ActionGatewayJudgeBodiesCloseSkipped Action = "gateway.judge_bodies.close_skipped"
	ActionGatewayJudgeBodiesCloseError   Action = "gateway.judge_bodies.close_error"
	ActionGatewayJudgeStoreDrainTimeout  Action = "gateway.judge_store.drain_timeout"

	// Guardrail and inspect instrumentation. These actions describe
	// proxy health, verdict/inspection rows, OPA evaluation, guardrail
	// config changes, inspect-tool decisions, and judge summaries.
	ActionGuardrailStart              Action = "guardrail-start"
	ActionGuardrailHealthy            Action = "guardrail-healthy"
	ActionGuardrailVerdict            Action = "guardrail-verdict"
	ActionGuardrailInspection         Action = "guardrail-inspection"
	ActionGuardrailOPAInspection      Action = "guardrail-opa-inspection"
	ActionGuardrailOPAVerdict         Action = "guardrail-opa-verdict"
	ActionGuardrailConfigReload       Action = "guardrail-config-reload"
	ActionGuardrailDegraded           Action = "guardrail-degraded"
	ActionGuardrailLaunder            Action = "guardrail-launder"
	ActionGuardrailNotifyInject       Action = "guardrail-notify-inject"
	ActionGuardrailToolCallParseError Action = "guardrail-tool-call-parse-error"
	ActionGuardrailToolCallInspect    Action = "guardrail-tool-call-inspect"
	ActionGuardrailDisable            Action = "guardrail-disable"
	ActionGuardrailEnable             Action = "guardrail-enable"
	ActionGuardrailFailMode           Action = "guardrail-fail-mode"
	ActionGuardrailHILT               Action = "guardrail-hilt"
	ActionGuardrailBlockMessage       Action = "guardrail-block-message"
	ActionLLMJudgeResponse            Action = "llm-judge-response"
	ActionInspectToolConfirm          Action = "inspect-tool-confirm"
	ActionInspectToolBlock            Action = "inspect-tool-block"
	ActionInspectToolAlert            Action = "inspect-tool-alert"
	ActionInspectToolAllow            Action = "inspect-tool-allow"
	ActionInspectToolTimeout          Action = "inspect-tool-timeout" // no verdict within the scan budget (504); the caller decides by its fail mode
	ActionInspectRequestConfirm       Action = "inspect-request-confirm"
	ActionInspectRequestBlock         Action = "inspect-request-block"
	ActionInspectRequestAlert         Action = "inspect-request-alert"
	ActionInspectRequestAllow         Action = "inspect-request-allow"
	ActionInspectRequestTimeout       Action = "inspect-request-timeout"
	ActionInspectResponseConfirm      Action = "inspect-response-confirm"
	ActionInspectResponseBlock        Action = "inspect-response-block"
	ActionInspectResponseAlert        Action = "inspect-response-alert"
	ActionInspectResponseAllow        Action = "inspect-response-allow"
	ActionInspectResponseTimeout      Action = "inspect-response-timeout"
	ActionInspectToolResponseConfirm  Action = "inspect-tool-response-confirm"
	ActionInspectToolResponseBlock    Action = "inspect-tool-response-block"
	ActionInspectToolResponseAlert    Action = "inspect-tool-response-alert"
	ActionInspectToolResponseAllow    Action = "inspect-tool-response-allow"
	ActionInspectToolResponseTimeout  Action = "inspect-tool-response-timeout"
	ActionInspectReveal               Action = "inspect-reveal"

	// Setup, operator, API, and sink instrumentation. These actions
	// describe CLI setup/doctor/init/upgrade flows, REST API mutations,
	// sink/auth failures, and operator mutations for skills, plugins,
	// MCP servers, tools, policies, and registries.
	ActionAPIAuthFailure           Action = "api-auth-failure"
	ActionAPIConfigPatch           Action = "api-config-patch"
	ActionAPIEnforceAllow          Action = "api-enforce-allow"
	ActionAPIEnforceBlock          Action = "api-enforce-block"
	ActionAPIEnforceUnblock        Action = "api-enforce-unblock"
	ActionAPIMCPScan               Action = "api-mcp-scan"
	ActionAPIPluginDisable         Action = "api-plugin-disable"
	ActionAPIPluginEnable          Action = "api-plugin-enable"
	ActionAPIPluginScan            Action = "api-plugin-scan"
	ActionAPISkillDisable          Action = "api-skill-disable"
	ActionAPISkillEnable           Action = "api-skill-enable"
	ActionAPISkillFetch            Action = "api-skill-fetch"
	ActionAPISkillScan             Action = "api-skill-scan"
	ActionSinkFlushError           Action = "sink-flush-error"
	ActionSetupSkillScanner        Action = "setup-skill-scanner"
	ActionSetupMCPScanner          Action = "setup-mcp-scanner"
	ActionSetupGateway             Action = "setup-gateway"
	ActionSetupGuardrail           Action = "setup-guardrail"
	ActionSetupHookConnector       Action = "setup-hook-connector"
	ActionSetupConnectorMode       Action = "setup-connector-mode"
	ActionSetupRedactionToggle     Action = "setup-redaction-toggle"
	ActionSetupRedactionPolicy     Action = "setup-redaction-policy"
	ActionSetupNotificationsToggle Action = "setup-notifications-toggle"
	ActionSetupNotificationsSet    Action = "setup-notifications-set"
	ActionSetupSplunk              Action = "setup-splunk"
	ActionSetupObservability       Action = "setup-observability"
	ActionSetupLocalObservability  Action = "setup-local-observability"
	ActionSetupWebhook             Action = "setup-webhook"
	ActionSetupRouting             Action = "setup-routing"
	ActionRoutingListenerRefused   Action = "routing.listener_refused"  // route-only caller refused (auth boundary, not a guardrail block)
	ActionRoutingAdminDenied       Action = "routing.admin_denied"      // routing.admin refused the model request (a routing decision, not a guardrail block)
	ActionRoutingSensitiveRefused  Action = "routing.sensitive_refused" // routing.sensitive refused a request no local model could take (not a guardrail block)
	ActionDoctor                   Action = "doctor"
	ActionUpgrade                  Action = "upgrade"
	ActionInitGateway              Action = "init-gateway"
	ActionInitGuardrail            Action = "init-guardrail"
	ActionInitNotificationsToggle  Action = "init-notifications-toggle"
	ActionInitSidecar              Action = "init-sidecar"
	ActionPolicyCreate             Action = "policy-create"
	ActionPolicyActivate           Action = "policy-activate"
	ActionPolicyDelete             Action = "policy-delete"
	ActionRegistryAdd              Action = "registry-add"
	ActionRegistryEdit             Action = "registry-edit"
	ActionRegistryRemove           Action = "registry-remove"
	ActionRegistrySync             Action = "registry-sync"
	ActionRegistryRequire          Action = "registry-require"
	ActionRegistryApprove          Action = "registry-approve"
	ActionRegistryReject           Action = "registry-reject"
	ActionScanEnforced             Action = "scan-enforced"
	ActionScanFinding              Action = "scan-finding"
	ActionDismissAlert             Action = "dismiss-alert"
	ActionSkillBlock               Action = "skill-block"
	ActionSkillUnblock             Action = "skill-unblock"
	ActionSkillAllow               Action = "skill-allow"
	ActionSkillDisable             Action = "skill-disable"
	ActionSkillEnable              Action = "skill-enable"
	ActionSkillQuarantine          Action = "skill-quarantine"
	ActionSkillRestore             Action = "skill-restore"
	ActionPluginInstall            Action = "plugin-install"
	ActionPluginRemove             Action = "plugin-remove"
	ActionPluginBlock              Action = "plugin-block"
	ActionPluginAllow              Action = "plugin-allow"
	ActionPluginDisable            Action = "plugin-disable"
	ActionPluginEnable             Action = "plugin-enable"
	ActionPluginQuarantine         Action = "plugin-quarantine"
	ActionPluginRestore            Action = "plugin-restore"
	ActionPluginUnblock            Action = "plugin-unblock"
	ActionBlockMCP                 Action = "block-mcp"
	ActionAllowMCP                 Action = "allow-mcp"
	ActionMCPUnblock               Action = "mcp-unblock"
	ActionMCPSet                   Action = "mcp-set"
	ActionMCPSetBlocked            Action = "mcp-set-blocked"
	ActionMCPUnset                 Action = "mcp-unset"
	ActionToolBlock                Action = "tool-block"
	ActionToolAllow                Action = "tool-allow"
	ActionToolUnblock              Action = "tool-unblock"

	// Fleet (Edge Connector IoT device management). These actions track
	// device registration, heartbeat processing, verdict decisions,
	// policy pushes, emergency commands, decommissioning, and device
	// alerts detected by the fleet manager's anomaly monitor.
	ActionFleetDeviceRegistered                    Action = "fleet.device.registered"
	ActionFleetDeviceHeartbeat                     Action = "fleet.device.heartbeat"
	ActionFleetDeviceOffline                       Action = "fleet.device.offline"
	ActionFleetDeviceDecommission                  Action = "fleet.device.decommission"
	ActionFleetDeviceCommand                       Action = "fleet.device.command"
	ActionFleetPolicyPush                          Action = "fleet.policy.push"
	ActionFleetPolicyEmergency                     Action = "fleet.policy.emergency"
	ActionFleetThreatIntel                         Action = "fleet.threat_intel.push"
	ActionFleetAlert                               Action = "fleet.alert"
	ActionFleetDeviceReregistered                  Action = "fleet.device.reregistered"
	ActionFleetTokenRotated                        Action = "fleet.token.rotated"
	ActionFleetDeviceKeyRotated                    Action = "fleet.device.key_rotated"
	ActionFleetDeviceCredentialProvisionAuthorized Action = "fleet.device.credential_provision_authorized"
	ActionFleetDeviceDecommissionAuthorized        Action = "fleet.device.decommission_authorized"

	// Local Emergency Stop lifecycle and out-of-band enforcement rows.
	ActionEmergencyStopEngage   Action = "emergency-stop-engage"
	ActionEmergencyStopRelease  Action = "emergency-stop-release"
	ActionEmergencyStopExpire   Action = "emergency-stop-expire"
	ActionEmergencyStopRefuse   Action = "emergency-stop-refuse"
	ActionEmergencyStopInvalid  Action = "emergency-stop-invalid"
	ActionEmergencyStopEnforced Action = "emergency-stop-enforced"
)

// AllActions returns every registered audit action. Used by
// scripts/check_audit_actions.py (Go↔Python parity gate) and by
// schemas/audit-event.json codegen.
func AllActions() []Action {
	return []Action{
		ActionInit,
		ActionStop,
		ActionReady,
		ActionScan,
		ActionScanStart,
		ActionRescan,
		ActionRescanStart,
		ActionBlock,
		ActionAllow,
		ActionWarn,
		ActionQuarantine,
		ActionRestore,
		ActionDisable,
		ActionEnable,
		ActionDeploy,
		ActionDrift,
		ActionNetworkEgressBlocked,
		ActionNetworkEgressAllowed,
		ActionGuardrailBlock,
		ActionGuardrailWarn,
		ActionGuardrailAllow,
		ActionApprovalRequest,
		ActionApprovalGranted,
		ActionApprovalDenied,
		ActionToolCall,
		ActionToolResult,
		ActionConfigUpdate,
		ActionConfigBundleReceipt,
		ActionConfigTrustAnchorsChanged,
		ActionConfigSecretChanged,
		ActionConfigSecretChangeFailed,
		ActionConfigMachineOwnerChanged,
		ActionConfigMachineOwnerProvisional,
		ActionConfigMachineOwnerChangeFailed,
		ActionPolicyUpdate,
		ActionPolicyReload,
		ActionAction,
		ActionAckAlerts,
		ActionDismissAlerts,
		ActionWebhookDelivered,
		ActionWebhookFailed,
		ActionSinkFailure,
		ActionSinkRestored,
		ActionAlert,
		ActionOTelIngestLogs,
		ActionOTelIngestMetrics,
		ActionOTelIngestTraces,
		ActionOTelIngestMalformed,
		ActionConnectorHook,
		ActionConnectorHookSynthetic,
		ActionAssetPolicy,
		ActionConnectorHookTampered,
		ActionConnectorHookRepaired,
		ActionConnectorHookAccountRemoved,
		ActionProtectedFileChanged,
		ActionRightsOnlyHeal,
		ActionEnterpriseExemptUser,
		ActionIdentityRefreshCompleted,
		ActionCodexNotify,
		ActionCodexNotifyAgentTurnComplete,
		ActionCodexNotifyMalformed,
		ActionSandboxLifecycle,
		ActionSandboxWorkspace,
		ActionSandboxEgress,
		ActionSandboxApproval,
		ActionSandboxPolicy,
		ActionSandboxHealth,
		ActionSandboxFinding,
		ActionSandboxActivity,
		ActionSandboxProcess,
		ActionSubstrateSecretChanged,
		ActionSandboxPolicyRematched,
		ActionSandboxPolicyForeignRule,
		ActionSandboxManaged,
		ActionSidecarStart,
		ActionSidecarStop,
		ActionSidecarConnected,
		ActionSidecarDisconnected,
		ActionSidecarWatcherVerdict,
		ActionSidecarWatcherDisable,
		ActionSidecarWatcherDisablePlugin,
		ActionSidecarWatcherBlockMCP,
		ActionBootstrap,
		ActionWatchStart,
		ActionWatchStop,
		ActionWatcherBlock,
		ActionInstallDetected,
		ActionInstallRejected,
		ActionInstallAllowed,
		ActionInstallAllowedSkipEnforce,
		ActionInstallClean,
		ActionInstallWarning,
		ActionInstallScanError,
		ActionInstallEnforced,
		ActionInstallBlocked,
		ActionInstallDep,
		ActionGatewayReady,
		ActionGatewaySessionMessage,
		ActionGatewaySessionPromptAlert,
		ActionGatewaySessionError,
		ActionGatewayChatError,
		ActionGatewayAgentStart,
		ActionGatewayAgentEnd,
		ActionGatewayAgentError,
		ActionGatewayToolCall,
		ActionGatewayToolCallBlocked,
		ActionGatewayToolCallFlagged,
		ActionGatewayToolCallJudgeFlagged,
		ActionGatewayToolResult,
		ActionGatewayApprovalRequested,
		ActionGatewayApprovalDenied,
		ActionGatewayApprovalGranted,
		ActionGatewayApprovalPending,
		ActionGatewayMultiTurnInjection,
		ActionGatewayDown,
		ActionGatewayRecovered,
		ActionGatewayDegraded,
		ActionToolResultPIIAlert,
		ActionGatewayJudgeBodiesReady,
		ActionGatewayJudgeBodiesFallback,
		ActionGatewayJudgeBodiesCloseSkipped,
		ActionGatewayJudgeBodiesCloseError,
		ActionGatewayJudgeStoreDrainTimeout,
		ActionGuardrailStart,
		ActionGuardrailHealthy,
		ActionGuardrailVerdict,
		ActionGuardrailInspection,
		ActionGuardrailOPAInspection,
		ActionGuardrailOPAVerdict,
		ActionGuardrailConfigReload,
		ActionGuardrailDegraded,
		ActionGuardrailLaunder,
		ActionGuardrailNotifyInject,
		ActionGuardrailToolCallParseError,
		ActionGuardrailToolCallInspect,
		ActionGuardrailDisable,
		ActionGuardrailEnable,
		ActionGuardrailFailMode,
		ActionGuardrailHILT,
		ActionGuardrailBlockMessage,
		ActionLLMJudgeResponse,
		ActionInspectToolConfirm,
		ActionInspectToolBlock,
		ActionInspectToolAlert,
		ActionInspectToolAllow,
		ActionInspectToolTimeout,
		ActionInspectRequestConfirm,
		ActionInspectRequestBlock,
		ActionInspectRequestAlert,
		ActionInspectRequestAllow,
		ActionInspectRequestTimeout,
		ActionInspectResponseConfirm,
		ActionInspectResponseBlock,
		ActionInspectResponseAlert,
		ActionInspectResponseAllow,
		ActionInspectResponseTimeout,
		ActionInspectToolResponseConfirm,
		ActionInspectToolResponseBlock,
		ActionInspectToolResponseAlert,
		ActionInspectToolResponseAllow,
		ActionInspectToolResponseTimeout,
		ActionInspectReveal,
		ActionAPIAuthFailure,
		ActionAPIConfigPatch,
		ActionAPIEnforceAllow,
		ActionAPIEnforceBlock,
		ActionAPIEnforceUnblock,
		ActionAPIMCPScan,
		ActionAPIPluginDisable,
		ActionAPIPluginEnable,
		ActionAPIPluginScan,
		ActionAPISkillDisable,
		ActionAPISkillEnable,
		ActionAPISkillFetch,
		ActionAPISkillScan,
		ActionSinkFlushError,
		ActionSetupSkillScanner,
		ActionSetupMCPScanner,
		ActionSetupGateway,
		ActionSetupGuardrail,
		ActionSetupHookConnector,
		ActionSetupConnectorMode,
		ActionSetupRedactionToggle,
		ActionSetupRedactionPolicy,
		ActionSetupNotificationsToggle,
		ActionSetupNotificationsSet,
		ActionSetupSplunk,
		ActionSetupObservability,
		ActionSetupLocalObservability,
		ActionSetupWebhook,
		ActionSetupRouting,
		ActionRoutingListenerRefused,
		ActionRoutingAdminDenied,
		ActionRoutingSensitiveRefused,
		ActionDoctor,
		ActionUpgrade,
		ActionInitGateway,
		ActionInitGuardrail,
		ActionInitNotificationsToggle,
		ActionInitSidecar,
		ActionPolicyCreate,
		ActionPolicyActivate,
		ActionPolicyDelete,
		ActionRegistryAdd,
		ActionRegistryEdit,
		ActionRegistryRemove,
		ActionRegistrySync,
		ActionRegistryRequire,
		ActionRegistryApprove,
		ActionRegistryReject,
		ActionScanEnforced,
		ActionScanFinding,
		ActionDismissAlert,
		ActionSkillBlock,
		ActionSkillUnblock,
		ActionSkillAllow,
		ActionSkillDisable,
		ActionSkillEnable,
		ActionSkillQuarantine,
		ActionSkillRestore,
		ActionPluginInstall,
		ActionPluginRemove,
		ActionPluginBlock,
		ActionPluginAllow,
		ActionPluginDisable,
		ActionPluginEnable,
		ActionPluginQuarantine,
		ActionPluginRestore,
		ActionPluginUnblock,
		ActionBlockMCP,
		ActionAllowMCP,
		ActionMCPUnblock,
		ActionMCPSet,
		ActionMCPSetBlocked,
		ActionMCPUnset,
		ActionToolBlock,
		ActionToolAllow,
		ActionToolUnblock,
		ActionFleetDeviceRegistered,
		ActionFleetDeviceHeartbeat,
		ActionFleetDeviceOffline,
		ActionFleetDeviceDecommission,
		ActionFleetDeviceCommand,
		ActionFleetPolicyPush,
		ActionFleetPolicyEmergency,
		ActionFleetThreatIntel,
		ActionFleetAlert,
		ActionFleetDeviceReregistered,
		ActionFleetTokenRotated,
		ActionFleetDeviceKeyRotated,
		ActionFleetDeviceCredentialProvisionAuthorized,
		ActionFleetDeviceDecommissionAuthorized,
		ActionEmergencyStopEngage,
		ActionEmergencyStopRelease,
		ActionEmergencyStopExpire,
		ActionEmergencyStopRefuse,
		ActionEmergencyStopInvalid,
		ActionEmergencyStopEnforced,
	}
}

// IsKnownActionPrefix reports whether s belongs to a curated
// dynamic-suffix family (today: codex.notify.<sanitized-type>).
// Callers persisting events with operator-derived suffixes — e.g.
// the codex notify handler that builds "codex.notify.<type>"
// from the inbound payload — should accept the value if either
// IsKnownAction(s) or IsKnownActionPrefix(s) returns true.
//
// The dynamic suffix is bounded by sanitizeNotifyType (max 64
// chars, [a-z0-9._-] only) so the Action column does not become
// a high-cardinality field on accident.
func IsKnownActionPrefix(s string) bool {
	const codexNotifyPrefix = "codex.notify."
	if !strings.HasPrefix(s, codexNotifyPrefix) {
		return false
	}
	// Suffix must be non-empty and within sanitizeNotifyType's
	// allow-list. Re-deriving the rule here keeps audit/actions.go
	// independent of internal/gateway and prevents the validator
	// from drifting if the notify schema is extended.
	suffix := s[len(codexNotifyPrefix):]
	if suffix == "" || len(suffix) > 64 {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		switch {
		case c >= 'a' && c <= 'z',
			c >= '0' && c <= '9',
			c == '-' || c == '_' || c == '.':
			continue
		default:
			return false
		}
	}
	return true
}

// IsKnownAction reports whether s is a registered action. Callers
// that accept audit actions from untrusted surfaces (CLI args, HTTP
// payloads, plugin RPC) should reject unknown values rather than
// silently passing them through to SQLite.
//
// For dynamic suffix families (codex.notify.<sanitized-type>), use
// IsKnownActionPrefix in addition to (or instead of) this check.
func IsKnownAction(s string) bool {
	for _, a := range AllActions() {
		if string(a) == s {
			return true
		}
	}
	return false
}
