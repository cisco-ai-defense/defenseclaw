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
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/claudecodepath"
	gatewayconnector "github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/notifier"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	observabilityredaction "github.com/defenseclaw/defenseclaw/internal/observability/redaction"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/scanner"
)

type claudeCodeHookRequest struct {
	watchHome            string
	managedWatch         bool
	reportedCWD          string                 // cwd as sent, before hookCWDForContext; names watch paths only (GAP-0066)
	reportedNewCWD       string                 // new_cwd as sent, same use
	HookEventName        string                 `json:"hook_event_name"`
	SessionID            string                 `json:"session_id,omitempty"`
	TurnID               string                 `json:"turn_id,omitempty"`
	MessageID            string                 `json:"message_id,omitempty"`
	TranscriptPath       string                 `json:"transcript_path,omitempty"`
	CWD                  string                 `json:"cwd,omitempty"`
	PermissionMode       string                 `json:"permission_mode,omitempty"`
	Model                string                 `json:"model,omitempty"`
	Source               string                 `json:"source,omitempty"`
	AgentID              string                 `json:"agent_id,omitempty"`
	AgentType            string                 `json:"agent_type,omitempty"`
	OldCWD               string                 `json:"old_cwd,omitempty"`
	NewCWD               string                 `json:"new_cwd,omitempty"`
	Directory            string                 `json:"directory,omitempty"`
	WorktreePath         string                 `json:"worktree_path,omitempty"`
	ToolName             string                 `json:"tool_name,omitempty"`
	ToolUseID            string                 `json:"tool_use_id,omitempty"`
	ToolInput            map[string]interface{} `json:"tool_input,omitempty"`
	ToolResponse         interface{}            `json:"tool_response,omitempty"`
	ToolCalls            interface{}            `json:"tool_calls,omitempty"`
	Prompt               string                 `json:"prompt,omitempty"`
	ExpansionType        string                 `json:"expansion_type,omitempty"`
	CommandName          string                 `json:"command_name,omitempty"`
	CommandArgs          string                 `json:"command_args,omitempty"`
	CommandSource        string                 `json:"command_source,omitempty"`
	StopHookActive       bool                   `json:"stop_hook_active,omitempty"`
	LastAssistantMessage string                 `json:"last_assistant_message,omitempty"`
	Error                string                 `json:"error,omitempty"`
	ErrorDetails         string                 `json:"error_details,omitempty"`
	Message              string                 `json:"message,omitempty"`
	Delta                string                 `json:"delta,omitempty"`
	DisplayIndex         int                    `json:"index,omitempty"`
	DisplayFinal         bool                   `json:"final,omitempty"`
	Title                string                 `json:"title,omitempty"`
	FilePath             string                 `json:"file_path,omitempty"`
	LoadReason           string                 `json:"load_reason,omitempty"`
	MemoryType           string                 `json:"memory_type,omitempty"`
	MCPServerName        string                 `json:"mcp_server_name,omitempty"`
	ElicitationAction    string                 `json:"action,omitempty"`
	URL                  string                 `json:"url,omitempty"`
	ScanComponents       bool                   `json:"scan_components,omitempty"`
	Bridge               map[string]interface{} `json:"bridge,omitempty"`
	Payload              map[string]interface{} `json:"-"`
	// sandboxView is the binding's filesystem view for a sandbox request and
	// nil for host traffic. Path-reading helpers go through it instead of the
	// host filesystem (see sandbox_hook_scope.go).
	sandboxView *sandboxauth.FSView
	// guestCWD is a sandbox request's working directory in the guest's
	// namespace (sandboxHookGuestCWD); CWD is its host mount.
	guestCWD string
	// aidToolCallDeclared comes from the hook contract the dispatcher
	// resolved for this request, never from the body.
	aidToolCallDeclared bool
	// aidToolResultDeclared likewise, for a tool result sent as the tool
	// message answering its call (HookProfileCarriesAIDToolResult).
	aidToolResultDeclared bool
}

type claudeCodeHookResponse struct {
	agentInspectSSPResults string
	Action                 string                 `json:"action"`
	RawAction              string                 `json:"raw_action,omitempty"`
	Severity               string                 `json:"severity"`
	Reason                 string                 `json:"reason,omitempty"`
	Findings               []string               `json:"findings,omitempty"`
	Mode                   string                 `json:"mode"`
	WouldBlock             bool                   `json:"would_block"`
	AdditionalContext      string                 `json:"additional_context,omitempty"`
	ClaudeCodeOutput       map[string]interface{} `json:"claude_code_output,omitempty"`
	// EvaluationID joins this hook response to the matching audit
	// row + per-finding scan_findings rows. Additive — older
	// connector hook scripts ignore the field.
	EvaluationID string `json:"evaluation_id,omitempty"`
	// RuleIDs are the top detection rule_ids that drove this
	// verdict (capped at 8). Lets operators correlate a block
	// without joining against scan_findings. Additive.
	RuleIDs   []string `json:"rule_ids,omitempty"`
	RuleNames []string `json:"-"`
	// RedactionEnabled carries the cloud-controlled per-inspection
	// redaction directive back through the unified dispatch so
	// finalizeAgentHookAnswer can honor it on the hook_decision event +
	// audit row. Never serialized on the hook response wire.
	RedactionEnabled *bool `json:"-"`
	// CompanionRedactionEnabled is the cloud directive for a distinct canonical
	// companion event (currently a SubagentStart task prompt). Present keeps a
	// nil directive distinct from no companion override, so managed projection
	// can fail closed for that prompt without inheriting the event directive.
	CompanionRedactionEnabled *bool `json:"-"`
	CompanionRedactionPresent bool  `json:"-"`
	// ReasonRedactionEnabled scopes SourceReason when a merged companion
	// inspection supplied it. The hook event content keeps its own directive.
	ReasonRedactionEnabled *bool `json:"-"`
	ReasonRedactionPresent bool  `json:"-"`
	// InspectedContent is the exact event content sent to AI Defense when the
	// hook has no companion canonical prompt/tool event. It stays in-process so
	// the hook_decision emitter can publish the generated, centrally-redacted
	// gen_ai.input.messages field without changing the connector response.
	InspectedContent        string `json:"-"`
	InspectedContentPresent bool   `json:"-"`
	SourceReason            string `json:"-"`
	SuppressNotification    bool   `json:"-"`
	aiDefenseEnforced       bool
	// laneVerdict carries ToolInspectVerdict.laneVerdict: a scan lane
	// (Cisco AI Defense, LLM judge) took part in the verdict. The
	// sandbox-unblock lift (liftUnblockedDestinations) refuses to lift
	// a response flagged this way, since destination rules alone did
	// not decide the verdict. Never serialized on the wire.
	laneVerdict bool
}

var inspectedAuthorizationCredential = regexp.MustCompile(`(?i)((?:\bauthorization["']?[ \t]*[:=][ \t]*["']?)?\b(?:bearer|basic)(?:[ \t]+|\\(?:u0020|u0009|t)))([A-Za-z0-9._~+/=-]+)`)

// redactInspectedAuthorizationCredentials removes Basic and Bearer values from the telemetry
// copy of submitted event content when AI Defense supplied no redaction
// directive. The submitted payload itself is unchanged; an explicit cloud
// directive remains authoritative at the downstream projection boundary.
func redactInspectedAuthorizationCredentials(content string) string {
	return inspectedAuthorizationCredential.ReplaceAllStringFunc(content, func(match string) string {
		parts := inspectedAuthorizationCredential.FindStringSubmatchIndex(match)
		if len(parts) < 6 {
			return match
		}
		prefix, credential := match[:parts[4]], match[parts[4]:parts[5]]
		lowerPrefix := strings.ToLower(prefix)
		// Explicit Authorization headers are credentials even when malformed,
		// and Bearer values are opaque by definition. A bare Basic phrase is
		// only a credential when it decodes to the RFC 7617 user:password form.
		token := credential
		if !strings.Contains(lowerPrefix, "authorization") && strings.Contains(lowerPrefix, "basic") {
			// Sentence punctuation is not part of a bare Basic value. Accept the
			// standard/raw and URL-safe encodings seen in connector text.
			token = strings.TrimRight(credential, ".")
			decoded, ok := decodeInspectedBasicCredential(token)
			if !ok || !strings.Contains(string(decoded), ":") {
				return match
			}
		}
		return prefix + redaction.ForSinkEntity(token) + credential[len(token):] + match[parts[5]:]
	})
}

func decodeInspectedBasicCredential(token string) ([]byte, bool) {
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		decoded, err := encoding.DecodeString(token)
		if err == nil {
			return decoded, true
		}
	}
	return nil, false
}

func redactInspectedTelemetryCredentials(content string) string {
	content = redactInspectedAuthorizationCredentials(content)
	return observabilityredaction.RedactURLQueryCredentialsForCompatibility(content)
}

// Claude Code hook traffic flows through the unified pipeline at
// handleAgentHook("claudecode"); the profile-runtime registry invokes
// the connector-specific evaluator kept below. The pipeline's shared
// concerns — audit envelope refresh, dispatch metric, dedup, trace
// propagation, and v8 observability emissions — live in exactly one place
// (handleAgentHook) so per-connector handlers cannot drift apart on
// any of those signals. The evaluator stamps the unified-pipeline
// correlation keys (resp.EvaluationID / resp.RuleIDs) on its return
// value so downstream tooling and the audit envelope receive them.

func (a *APIServer) evaluateClaudeCodeHook(ctx context.Context, req claudeCodeHookRequest) claudeCodeHookResponse {
	req = req.withWatchHome(ctx)
	// Keep authenticated lifecycle state current even while inspection is
	// disabled so a live same-session re-enable cannot lose active-file authority.
	activeAgentContext := a.applyClaudeCodeActiveAgentContext(ctx, req)
	ctx = a.withInstructionStartup(ctx, "claudecode", req.SessionID, activeAgentContext)
	a.mcpSessionStarted(ctx, "claudecode", req.SessionID, req.HookEventName, req.Source)
	mode := sandboxHookMode(ctx, "claudecode", a.claudeCodeMode(ctx))
	// Sandbox hooks are always judged, and enforced (see evaluateAgentHook).
	if a.scannerCfg != nil && !sandboxHookForConnector(ctx, "claudecode") && !a.claudeCodeEnabled() {
		return claudeCodeResponseFor(req, "allow", "allow", "NONE", "", nil, mode, false)
	}
	t0 := time.Now()

	verdict := &ToolInspectVerdict{Action: "allow", Severity: "NONE", Findings: []string{}}
	cfg := a.decisionConfig(ctx)
	ctx = withCascadeTrace(ctx, cfg, "claudecode")
	var assetDecisions []runtimeAssetDecision
	var inspectedContent string
	var companionRedactionEnabled *bool
	var companionRedactionPresent bool
	var reasonRedactionEnabled *bool
	var reasonRedactionPresent bool
	var inspectedContentPresent bool
	switch req.HookEventName {
	case "SessionStart":
		// The project's skill folders are admitted before the first prompt
		// can load one (GAP-1063).
		a.noteProjectSkillFolders(ctx, "claudecode", req.CWD)
		if req.ScanComponents || (cfg != nil && cfg.ConnectorHookConfig("claudecode").ScanOnSessionStart) {
			count := a.scanClaudeCodeComponents(ctx, req)
			if count > 0 {
				verdict = &ToolInspectVerdict{
					Action:   "allow",
					Severity: "INFO",
					Reason:   fmt.Sprintf("scanned %d Claude Code component(s)", count),
					Findings: []string{"CLAUDE-CODE-COMPONENT-SCAN"},
				}
			}
		}
	case "UserPromptSubmit", "UserPromptExpansion":
		// The user's typed prompt is the task the tool judge weighs later
		// tool calls against (SESSION_USER_INTENT). Only the turn-start
		// event seeds it, as on the generic and Codex paths: an expansion
		// carries command text the user did not type, so it must not
		// replace the task. Secure Client keeps the judge input of main.
		intentEvent := isToolJudgeIntentEvent(req.HookEventName) && !a.managedAIDOnly() && (cfg == nil || !cfg.SecureClientIntegration())
		verdict = a.inspectMessageContent(ctx, claudeCodeContentInspectRequest(
			claudeCodePromptContent(req), "prompt",
		))
		if intentEvent {
			a.observeUserTurn(ctx, req.Prompt, req.Prompt, req.CWD, verdict)
			a.observeAlignmentTurn(ctx, "claudecode", req.Prompt, verdict)
		}
		if req.HookEventName == "UserPromptExpansion" {
			assetDecisions = append(assetDecisions, a.claudeCodePromptExpansionAssetDecisions(ctx, req)...)
		}
	case "PreToolUse", "PermissionRequest":
		toolName := claudeCodeToolName(req)
		toolArgs := claudeCodeToolArgs(req)
		actionTool, resourceIdentity := trustedToolActionFromContext(
			ctx, "claudecode", toolName, toolName,
		)
		actionTool = claudeCodeTrustedActionTool(toolName, actionTool)
		toolRequest := &ToolInspectRequest{
			Tool:          toolName,
			Args:          toolArgs,
			Direction:     "tool_call",
			Connector:     "claudecode",
			MCPServerName: req.MCPServerName,
			callerCWD:     req.CWD,
			toolUseID:     req.ToolUseID,

			aidToolCallDeclared: req.aidToolCallDeclared,
			toolNameIsLabel:     strings.TrimSpace(req.ToolName) == "",
			toolArgsAbsent:      req.ToolInput == nil,
			hookEvent:           req.HookEventName,
		}
		// Cowork's VM shell, web fetch and browser navigation are judged as
		// Bash, WebFetch and a WebFetch URL (claudeCodeCoworkInspectionFor).
		// Secure Client keeps the request of main (coworkInspected).
		actionArgs, shellTool := toolArgs, toolName
		var coworkDialect actionfacts.Dialect
		var coworkDeny *ToolInspectVerdict
		if cowork, ok := claudeCodeCoworkInspectionUnder(cfg, toolName, toolArgs, req.Payload); ok {
			actionTool, actionArgs, shellTool, coworkDialect = cowork.actionTool, cowork.args, cowork.actionTool, cowork.dialect
			if cowork.requestTool != "" {
				toolRequest.Tool, resourceIdentity = cowork.requestTool, ""
				// The native name and its server keep their static denies
				// and MCP server blocks: a deny of either wins.
				coworkDeny = a.claudeCodeCoworkNativeDeny(ctx, strings.TrimSpace(toolName), req.CWD)
			}
		}
		command, commandTool := sandboxShellCommand(ctx, "claudecode", req.HookEventName, shellTool, actionTool, actionArgs)
		actionInput := actionfacts.Input{
			Tool:                                     actionTool,
			Args:                                     actionArgs,
			CWD:                                      req.CWD,
			ActiveHome:                               hookActiveHome(ctx),
			WindowsHookHost:                          windowsHookHost() && !isSandboxHookRequest(ctx),
			CurrentWindowsDrive:                      reportedWindowsDrive(req.reportedCWD),
			ToolResourceIdentity:                     resourceIdentity,
			CredentialLineageHMACKey:                 activeToolValueLineageProcessKey.material,
			ActiveAgentFiles:                         activeAgentContext.files,
			ActiveAgentFilesCaseInsensitive:          activeAgentContext.caseInsensitiveFiles,
			ActiveAgentFilesCaseInsensitiveUncertain: activeAgentContext.caseInsensitiveUncertain,
			ActiveAgentFilesUncertain:                activeAgentContext.uncertain,
		}
		windowsReadings := a.agentHookWindowsDialectHint(ctx)
		if windowsReadings {
			actionInput.DialectHint = claudeCodeWindowsShellDialect(actionInput)
		}
		if coworkDialect != "" {
			// The Cowork shell runs in a Linux VM on every host.
			actionInput.DialectHint = coworkDialect
			windowsReadings = false
		}
		actionInput.WindowsPowerShellShell = windowsReadings && windowsToolRunsPowerShell("claudecode", shellTool)
		if coworkDeny != nil {
			verdict = coworkDeny
		} else {
			verdict = a.inspectSandboxShellToolPolicyCtx(ctx, toolRequest, trustedActionRequest{
				Input:                         actionInput,
				LegacyText:                    string(toolArgs),
				Connector:                     "claudecode",
				sessionID:                     req.SessionID,
				EnforcementCapable:            true,
				ManagedHookOverflowHold:       managedWindowsHookOverflowHold(ctx, a.scannerCfg, "claudecode", runtime.GOOS),
				SkipLocalFilesystemResolution: isSandboxHookRequest(ctx),
				ResolvedWriteTargets:          commandHookResolvedWrites(ctx, cfg, actionfacts.Input{Tool: actionTool, Args: actionArgs, CWD: req.CWD}),
				ShellStartup:                  shellStartupFromContext(ctx),
				ActiveAgentFileIdentities:     activeAgentContext.identities,
				SandboxGuestCWD:               req.guestCWD,
				windowsDialectReadings:        windowsReadings,
				record:                        toolChainRecorderFromContext(ctx),
			}, command, commandTool)
		}
		verdict = mergeToolInspectVerdicts(verdict, a.inspectClaudeCodeCoworkPageContent(ctx, req))
		// Cowork's own workspace shell and fetch are no MCP server the user
		// configured: no MCP admission or server policy applies to them.
		if !coworkInspected(cfg) || !claudeCodeCoworkNativeTool(req) {
			if decision, matched := a.claudeCodeMCPAssetDecision(ctx, req); matched {
				assetDecisions = append(assetDecisions, runtimeAssetDecision{targetType: "mcp", decision: decision})
			}
		}
		if decision, matched := a.claudeCodeSkillAssetDecision(ctx, req); matched {
			assetDecisions = append(assetDecisions, runtimeAssetDecision{targetType: "skill", decision: decision})
		}
		if decision, matched := a.claudeCodePluginAssetDecision(ctx, req); matched {
			assetDecisions = append(assetDecisions, runtimeAssetDecision{targetType: "plugin", decision: decision})
		}
	case "PostToolUse", "PostToolUseFailure", "PermissionDenied", "PostToolBatch":
		verdict = a.inspectClaudeCodeToolResult(ctx, req, mode)
		// Cowork's own workspace shell and fetch are no MCP server the user
		// configured: no MCP admission or server policy applies to them.
		if !coworkInspected(cfg) || !claudeCodeCoworkNativeTool(req) {
			if decision, matched := a.claudeCodeMCPAssetDecision(ctx, req); matched {
				assetDecisions = append(assetDecisions, runtimeAssetDecision{targetType: "mcp", decision: decision})
			}
		}
		if decision, matched := a.claudeCodeSkillAssetDecision(ctx, req); matched {
			assetDecisions = append(assetDecisions, runtimeAssetDecision{targetType: "skill", decision: decision})
		}
		if decision, matched := a.claudeCodePluginAssetDecision(ctx, req); matched {
			assetDecisions = append(assetDecisions, runtimeAssetDecision{targetType: "plugin", decision: decision})
		}
	case "MessageDisplay":
		// Anthropic sends the displayed assistant text incrementally in delta.
		// DefenseClaw registers this event async, so findings are observation
		// only and can never retract text already being displayed.
		verdict = a.inspectMessageContent(ctx, &ToolInspectRequest{Tool: "message", Content: req.Delta, Direction: "response", Connector: "claudecode", assistantDisplay: true})
	case "StopFailure":
		// StopFailure's inspected error/error_details are distinct from the
		// optional last_assistant_message emitted as a model.response companion.
		// Retain the normalized submitted error content on hook_decision even when a
		// model-response companion has the same text. Destinations may collect
		// guardrail.evaluation without model.io and still need the inspected evidence.
		inspectedContent = claudeCodeToolOutput(req)
		if !a.managedAIDOnly() {
			inspectedContent = withoutBlockMessageEcho(cfg, "claudecode", inspectedContent)
		}
		verdict = a.inspectMessageContent(ctx, &ToolInspectRequest{
			Tool: "message", Content: inspectedContent, Direction: "tool_result", Connector: "claudecode",
			blockMessageEchoNormalized: !a.managedAIDOnly(),
		})
	case "Stop", "SubagentStop", "SessionEnd":
		if !req.StopHookActive && cfg != nil && cfg.ConnectorHookConfig("claudecode").ScanOnStop {
			verdict = a.scanClaudeCodeChangedFiles(ctx, req)
		}
	case "InstructionsLoaded", "ConfigChange", "FileChanged":
		verdict = a.scanClaudeCodeEventFile(ctx, req)
		if verdict == nil {
			inspectedContent = claudeCodeEventContent(req)
			inspectReq := claudeCodeContentInspectRequest(inspectedContent, "prompt")
			// A FileChanged note on a state or settings file Claude Code keeps
			// for itself is housekeeping: the path is the only text, the event
			// cannot block, and the judge read it as sensitive file access
			// (GAP-2623). Rules and AID still scan it; the event is recorded.
			inspectReq.skipJudge = req.HookEventName == "FileChanged" && claudeCodeOwnStateFile(req.FilePath)
			verdict = a.inspectMessageContent(ctx, inspectReq)
		}
	case "SubagentStart":
		// The task has a companion prompt event. Retain submitted event text
		// only when it contains content distinct from that prompt. Without a
		// reported task, the companion uses a synthetic lifecycle fallback,
		// so any nonempty connector event text is distinct.
		eventContent := claudeCodeEventContent(req)
		canonicalPrompt := claudeCodeSubagentPrompt(req, "")
		if strings.TrimSpace(eventContent) == "" {
			verdict = a.inspectMessageContent(ctx, claudeCodeContentInspectRequest(canonicalPrompt, "prompt"))
		} else {
			verdict = a.inspectMessageContent(ctx, claudeCodeContentInspectRequest(eventContent, "prompt"))
			if strings.TrimSpace(canonicalPrompt) != "" &&
				strings.TrimSpace(canonicalPrompt) != strings.TrimSpace(eventContent) {
				eventRedactionEnabled := verdict.RedactionEnabled
				promptVerdict := a.inspectMessageContent(ctx, claudeCodeContentInspectRequest(canonicalPrompt, "prompt"))
				reasonFromPrompt := promptVerdict != nil &&
					guardrailSeverityRank(promptVerdict.Severity) > guardrailSeverityRank(verdict.Severity)
				if promptVerdict != nil {
					companionRedactionEnabled = promptVerdict.RedactionEnabled
				}
				companionRedactionPresent = true
				verdict = mergeCodexToolResultVerdicts(verdict, promptVerdict)
				// The merged action covers both inspections, but the hook_decision
				// content is eventContent. Keep its directive scoped to that text.
				verdict.RedactionEnabled = eventRedactionEnabled
				if reasonFromPrompt {
					reasonRedactionEnabled = promptVerdict.RedactionEnabled
					reasonRedactionPresent = true
				}
			}
		}
		if strings.TrimSpace(eventContent) != "" && strings.TrimSpace(eventContent) != strings.TrimSpace(canonicalPrompt) {
			inspectedContent = eventContent
		}
	case "CwdChanged", "DirectoryAdded", "WorktreeRemove",
		"TaskCreated", "TaskCompleted", "TeammateIdle",
		"PreCompact", "PostCompact", "Elicitation", "ElicitationResult", "Notification":
		inspectedContent = claudeCodeEventContent(req)
		verdict = a.inspectMessageContent(ctx, claudeCodeContentInspectRequest(
			inspectedContent, "prompt",
		))
	}
	if strings.TrimSpace(inspectedContent) != "" && verdict != nil && verdict.aiDefenseSubmitted &&
		cfg != nil && cfg.Guardrail.IncludeHookEventContent {
		inspectedContentPresent = true
	} else {
		// Do not retain or emit content handled only by local rules or the
		// optional judge: the canonical field is evidence of AID submission.
		// Submitted content is exported only with the opt-in
		// guardrail.include_hook_event_content (off by default); the
		// inspection above ran either way, so the verdict does not depend on it.
		inspectedContent = ""
	}

	// Inject the cloud-controlled per-inspection redaction directive
	// onto the context so the downstream emit choke points and the OS
	// toast honor it (managed_enterprise only; no-op otherwise).
	// A link walk stopped at its size bound before it met a link is an alert
	// in the tool verdict, never an asset block (foldSkillWalkAlerts).
	verdict, assetDecisions = foldSkillWalkAlerts(verdict, assetDecisions, req.HookEventName)
	ctx = withRedactionDecision(ctx, verdict.RedactionEnabled)
	verdict = a.applyCascadeFinal(ctx, "claudecode", hookCascadeSurface(req.HookEventName), req.HookEventName, claudeCodeToolName(req), verdict)
	// The alignment check adds its own finding after the pipeline decided
	// (cascade lane alignment, off by default).
	verdict = a.applyAlignmentLane(ctx, "claudecode", req.HookEventName, claudeCodeToolName(req), req.ToolUseID, string(claudeCodeToolArgs(req)), req.CWD, verdict)

	rawAction := hookRawActionForVerdict(verdict)
	rawActionBeforeAssets := rawAction
	effectiveRawAction := normalizeCodexAction(verdict.Action)
	action := effectiveRawAction
	stateMutation := a.hookActionMustEnforce(ctx, verdict) && claudeCodeCanEnforce(req)
	wouldBlock := rawAction == "block" && (mode != "action" || effectiveRawAction != "block") && !stateMutation
	if effectiveRawAction == "block" && !claudeCodeCanEnforce(req) {
		action = "allow"
		wouldBlock = true
	} else if mode != "action" && effectiveRawAction == "block" && !stateMutation {
		action = "allow"
	}
	if mode != "action" && (effectiveRawAction == "alert" || effectiveRawAction == "confirm") {
		action = "allow"
	}
	if mode == "action" && effectiveRawAction == "confirm" && req.HookEventName != "PreToolUse" {
		action = "alert"
	}
	aiDefenseEnforced := verdict.aiDefenseBlock && action == "block"
	for _, asset := range assetDecisions {
		mergedAction, mergedRawAction, mergedSeverity, mergedReason, mergedFindings, assetWouldBlock := mergeAssetDecision(
			asset.decision, true, asset.targetType, req.HookEventName, action, rawAction, verdict.Severity, verdict.Reason, verdict.Findings,
		)
		action = mergedAction
		rawAction = mergedRawAction
		verdict.Severity = mergedSeverity
		verdict.Reason = mergedReason
		verdict.Findings = mergedFindings
		if assetWouldBlock {
			wouldBlock = true
		}
	}
	// Fan the rule-level findings through the unified runtime
	// finding pipeline so SIEM sees one EventScanFinding per
	// matched rule and the correlator gets a chance to upgrade
	// the verdict on multi-step attack flows. scanner="hook-rules".
	// Done before finalization so the eventual OS toast, audit row, and HTTP
	// response carry the same evaluation_id + rule_ids.
	evalCtx := a.emitClaudeCodeHookRuleFindings(ctx, req, verdict, time.Since(t0))
	// A configured block message (the guardrail profile of the request, then
	// the global guardrail) replaces the agent-facing reason on blocks, as on
	// the generic hook path. Secure Client keeps the verdict reason (issue
	// #1092).
	reason, policy := verdict.Reason, sinkPolicyFor(ctx, verdict.RedactionEnabled)
	if reasonRedactionPresent && ManagedEnterpriseActive() {
		policy = managedSinkPolicy(reasonRedactionEnabled)
	}
	if !a.managedAIDOnly() {
		reason, policy = resolveHookBlockReasonForConfig(a.decisionConfig(ctx), "claudecode", req.HookEventName, action, reason,
			evalCtx.RuleIDs, policy)
	}
	// Claude Code shows the native ask only in its default (Manual) mode; in
	// any other mode the ask would run the call or be refused without the
	// reason, so the confirmation blocks with the next step (GAP-0371). The
	// reason was resolved as a confirmation, so no block message replaces it.
	if action == "confirm" && req.HookEventName == "PreToolUse" && !gatewayconnector.ClaudeCodeModeCanAsk(req.PermissionMode) {
		action = decisionConfirmWithoutAsk(verdict, "block")
	}
	resp := claudeCodeResponseFor(req, action, rawAction, verdict.Severity, reason, verdict.Findings, mode, wouldBlock, policy)
	// A tool result cannot be unread. When it carries text aimed at the
	// agent, the answer (a PostToolUse block in strict, context otherwise)
	// tells the agent not to follow it (GAP-0605). It is added to the
	// agent-facing text after the display reason is shaped, which keeps
	// only the rule names.
	if gatewayconnector.ToolResultEvent(req.HookEventName) && rawAction != "allow" && verdictHasPromptInjection(verdict) {
		resp.Reason = gatewayconnector.WithToolResultInjectionGuidance(resp.Reason)
		if resp.AdditionalContext != "" {
			resp.AdditionalContext = gatewayconnector.WithToolResultInjectionGuidance(resp.AdditionalContext)
		}
		resp.ClaudeCodeOutput = claudeCodeOutput(req, resp.Action, resp.RawAction, resp.Reason, resp.AdditionalContext)
	}
	// The alert-only SQL rule says so in the chat, as on the Codex and generic
	// hook paths, so block_at is not read as a way to turn it into a block
	// (GAP-0914). Secure Client keeps the plain finding line.
	if action == "alert" && hasAlertOnlySQLFinding(verdict.Findings) {
		if cfg := a.decisionConfig(ctx); cfg == nil || !cfg.SecureClientIntegration() {
			resp.AdditionalContext = strings.TrimSpace(resp.AdditionalContext + sqlAlertOnlyHookNotice)
			resp.ClaudeCodeOutput = claudeCodeOutput(req, resp.Action, resp.RawAction, resp.Reason, resp.AdditionalContext)
		}
	}
	resp.SourceReason = verdict.Reason
	// Stamp the unified-pipeline correlation keys so the agent-hook
	// dispatch wrapper (claudeCodeResponseToAgentHookResponse) and
	// the audit envelope (HookAuditEnvelope.EvaluationID / RuleIDs)
	// both see them without a second pass.
	resp.EvaluationID = evalCtx.EvaluationID
	resp.RuleIDs = hookResponseRuleIDs(evalCtx.RuleIDs, rawActionBeforeAssets, assetDecisions)
	resp.RuleNames = hookResponseRuleNames(resp.RuleIDs, evalCtx)
	resp.RedactionEnabled = verdict.RedactionEnabled
	resp.agentInspectSSPResults = verdict.agentInspectSSPResults
	resp.CompanionRedactionEnabled = companionRedactionEnabled
	resp.CompanionRedactionPresent = companionRedactionPresent
	resp.ReasonRedactionEnabled = reasonRedactionEnabled
	resp.ReasonRedactionPresent = reasonRedactionPresent
	resp.InspectedContent = inspectedContent
	resp.InspectedContentPresent = inspectedContentPresent
	resp.SuppressNotification = hookNotificationCoveredByAssetPolicy(rawActionBeforeAssets, assetDecisions)
	resp.aiDefenseEnforced = aiDefenseEnforced && resp.Action == "block"
	resp.laneVerdict = verdict.laneVerdict
	return resp
}

func (req claudeCodeHookRequest) withWatchHome(ctx context.Context) claudeCodeHookRequest {
	if managedCallerWatchContext(ctx) {
		req.watchHome = trustedActiveHome(ctx)
		req.managedWatch = true
	}
	return req
}

// managedWatchRoot is the project a managed caller's Claude Code watches when
// the gateway service account cannot resolve it (sanitizeHookCWD returns ""
// for a directory in another user's home on Linux and macOS). The reported
// directory is kept lexically only inside the verified caller's home, as the
// unified pipeline's managedWatchCWD does. It names watch paths only; policy
// reads still use the resolved CWD (GAP-0066).
func (req claudeCodeHookRequest) managedWatchRoot() string {
	if !req.managedWatch || req.sandboxView != nil || req.watchHome == "" || req.watchHome == unresolvedCallerHome {
		return ""
	}
	cwd := req.reportedNewCWD
	if cwd == "" {
		cwd = req.reportedCWD
	}
	if !insideHome(req.watchHome, cwd) {
		return ""
	}
	return filepath.Clean(cwd)
}

// managedCallerWatchContext reports a request served on behalf of another
// account: a call on the managed hook socket (the verified peer; that
// server's base context carries no service-account mark) or a call to a
// service-account gateway's TCP API. Its watch paths come from the verified
// caller, never from the gateway's own environment (GAP-0066).
func managedCallerWatchContext(ctx context.Context) bool {
	if _, ok := managedHookPeerFromContext(ctx); ok {
		return true
	}
	return serviceAccountGatewayFromContext(ctx)
}

// dispatchClaudeCodeHookNotification fires a user-session OS toast
// for any non-allow verdict the hook produced. Routing is:
//
//   - action=="block"            → notifier.OnBlock
//   - rawAction=="block" and we did not actually enforce (observe
//     mode, or the hook event is not enforceable) → OnWouldBlock
//   - rawAction=="confirm"       → OnApprovalPending
//
// All callers receive the same audit-shaped subtitle (source +
// severity + connector + hook event) so operators can tell the
// surface from the toast without opening the audit log. The reason
// is run through redaction.ForSinkReason before display so a
// regex-match verdict carrying echoed user content (PII, secrets)
// does not land verbatim on the screen — this matches how proxy.go
// and hilt.go feed the same dispatcher.
// dispatchClaudeCodeHookNotification follows the same routing
// contract documented on dispatchAgentHookNotification. The
// rawAction=="confirm" && action!="confirm" branch covers observe
// mode (claudecode's PreToolUse response is permissionDecision=allow
// in observe mode, so no chat ask is issued) — those toasts go
// through OnWouldBlock with WouldAsk=true so a single
// notifications.block_would_block=false silences all observe-mode
// noise without affecting real native asks.
func (a *APIServer) dispatchClaudeCodeHookNotification(ctx context.Context, req claudeCodeHookRequest, action, rawAction, severity, reason string, wouldBlock bool, evalCtx hookEvaluationContext, policy ...redaction.SinkPolicy) {
	if action == "block" {
		a.dispatchHookBlockWebhook(ctx, "claudecode", req.ToolName, req.HookEventName, severity, reason, evalCtx.RuleIDs)
	}
	if a == nil || a.notifier == nil {
		return
	}
	target := strings.TrimSpace(req.ToolName)
	if target == "" {
		target = req.HookEventName
	}
	// Honor the cloud-controlled per-inspection redaction policy
	// (all-sinks scope, managed_enterprise only) when a caller passes
	// one; otherwise keep compatibility redaction while allowing exact
	// compiled-in rule metadata through for operator triage.
	safeReason := notificationDisplayReason(reason, notificationSinkPolicy(policy))
	base := notifier.BlockEvent{
		Source:       notifier.SourceHook,
		Target:       target,
		Reason:       safeReason,
		Severity:     severity,
		Connector:    "claudecode",
		Event:        req.HookEventName,
		EvaluationID: evalCtx.EvaluationID,
		RuleIDs:      evalCtx.RuleIDs,
	}
	switch {
	case action == "block":
		a.notifier.OnBlock(base)
	case rawAction == "block" && (wouldBlock || action != "block"):
		a.notifier.OnWouldBlock(base)
	case action == "confirm":
		a.notifier.OnApprovalPending(notifier.ApprovalEvent{
			Subject:      fmt.Sprintf("%s (%s)", target, req.HookEventName),
			Reason:       safeReason,
			Severity:     severity,
			Source:       notifier.SourceHook,
			Connector:    "claudecode",
			Event:        req.HookEventName,
			EvaluationID: evalCtx.EvaluationID,
			RuleIDs:      evalCtx.RuleIDs,
		})
	case rawAction == "confirm":
		evt := base
		evt.WouldAsk = true
		a.notifier.OnWouldBlock(evt)
	}
}

// claudeCodeEnabled returns true when the claude-code hook handler
// should evaluate inspection rules. Selecting the claudecode connector
// is a sufficient opt-in — no second `claude_code.enabled: true` is
// needed — because the connector's Setup() has already installed the
// hooks into ~/.claude/settings.json. An explicit claude_code.enabled
// flag still wins for operators who run claudecode alongside a
// different selected connector (e.g. test harnesses).
func (a *APIServer) claudeCodeEnabled() bool {
	cfg := a.runtimeConfigSnapshot()
	if cfg == nil {
		return false
	}
	// Per-connector explicit disable wins over every enable signal below:
	// `guardrail disable --connector claudecode` yields allow-without-scan
	// even though claudecode stays in guardrail.connectors (policy retained
	// for re-enable). Defense-in-depth alongside the boot-loop teardown.
	// EffectiveEnabled defaults to true ⇒ no-op for single-connector
	// installs and any connector never explicitly disabled.
	if cfg.ConnectorDisabled("claudecode") {
		return false
	}
	hookCfg := cfg.ConnectorHookConfig("claudecode")
	if hookCfg.Enabled {
		return true
	}
	if a.health != nil && a.health.HasConnectorSource("claudecode", "automatic") && cfg.ApplicationProtection.EffectiveEnabled("claudecode") {
		return true
	}
	// Multi-connector: membership in guardrail.connectors opts claudecode
	// in even when it is not the singular primary (no-op for single).
	if cfg.Guardrail.HasConnector("claudecode") {
		return true
	}
	return cfg.Guardrail.NamesConnector("claudecode")
}

func (a *APIServer) claudeCodeMode(ctx context.Context) string {
	// The request's guardrail profile, when one applies, replaces the live
	// configuration (see guardrail_profile.go).
	return a.decisionConfigFrom(ctx, a.runtimeConfigSnapshot()).HookModeForConnector("claudecode")
}

func claudeCodeResponseFor(req claudeCodeHookRequest, action, rawAction, severity, reason string, findings []string, mode string, wouldBlock bool, policy ...redaction.SinkPolicy) claudeCodeHookResponse {
	if severity == "" {
		severity = "NONE"
	}
	if action == "" {
		action = "allow"
	}
	if rawAction == "" {
		rawAction = action
	}
	// A confirmation blocked because the permission mode cannot ask keeps the
	// confirmation wording and adds the next step (GAP-0371).
	noAsk := req.HookEventName == "PreToolUse" && action == "block" && strings.EqualFold(rawAction, "confirm")
	reasonAction := action
	if noAsk {
		reasonAction = "confirm"
	}
	safeReason := agentDisplayReason(reason, notificationSinkPolicy(policy))
	safeReason = agentVerdictReason(reasonAction, reason, safeReason, notificationSinkPolicy(policy))
	safeReason = agentObservedReason(reasonAction, reason, safeReason, notificationSinkPolicy(policy))
	if noAsk {
		safeReason = gatewayconnector.ClaudeCodeNoAskReason(safeReason, req.PermissionMode)
	}
	// wouldBlock remains a shadow-telemetry signal for post-result events, but
	// the connector cannot enforce those events. Do not describe an advisory
	// result as something Claude would block in action mode.
	additional := claudeCodeAdditionalContext(
		rawAction, severity, safeReason, wouldBlock && claudeCodeCanEnforce(req),
	)
	resp := claudeCodeHookResponse{
		Action:            action,
		RawAction:         rawAction,
		Severity:          severity,
		Reason:            safeReason,
		Findings:          findings,
		Mode:              mode,
		WouldBlock:        wouldBlock,
		AdditionalContext: additional,
		SourceReason:      reason,
	}
	resp.ClaudeCodeOutput = claudeCodeOutput(req, action, rawAction, safeReason, additional)
	return resp
}

func claudeCodeCanEnforce(req claudeCodeHookRequest) bool {
	// Claude Code reports ConfigChange for managed policy updates too, but
	// explicitly ignores blocking decisions for policy_settings. Treating that
	// response as enforced would create false-positive block telemetry.
	if req.HookEventName == "ConfigChange" && strings.EqualFold(strings.TrimSpace(req.Source), "policy_settings") {
		return false
	}

	// PostToolUse honours decision=block: Claude Code gives the reason to
	// the model with the result. The result was already read, so the block
	// tells the agent (and, through systemMessage, the user) instead of
	// withholding it (GAP-0605).
	switch req.HookEventName {
	case "UserPromptSubmit", "UserPromptExpansion", "PreToolUse", "PermissionRequest",
		"PostToolUse",
		"TaskCreated", "TaskCompleted", "Stop", "SubagentStop", "TeammateIdle",
		"ConfigChange", "PreCompact", "Elicitation", "ElicitationResult":
		return true
	default:
		return false
	}
}

func claudeCodeOutput(req claudeCodeHookRequest, action, rawAction, reason, additional string) map[string]interface{} {
	event := req.HookEventName
	if action == "confirm" && event == "PreToolUse" {
		return map[string]interface{}{"hookSpecificOutput": map[string]interface{}{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       "ask",
			"permissionDecisionReason": reasonOrDefaultClaudeCode(reason),
		}}
	}
	if action == "block" && event == "PreToolUse" && strings.EqualFold(rawAction, "confirm") {
		reason = gatewayconnector.ClaudeCodeNoAskReason(reason, req.PermissionMode)
	}
	if action == "block" {
		switch event {
		case "PreToolUse":
			return map[string]interface{}{"hookSpecificOutput": map[string]interface{}{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       "deny",
				"permissionDecisionReason": reasonOrDefaultClaudeCode(reason),
			}}
		case "PermissionRequest":
			return map[string]interface{}{"hookSpecificOutput": map[string]interface{}{
				"hookEventName": "PermissionRequest",
				"decision": map[string]interface{}{
					"behavior": "deny",
					"message":  reasonOrDefaultClaudeCode(reason),
				},
			}}
		case "SessionStart", "TaskCreated", "TaskCompleted", "TeammateIdle":
			// These team/task events use exit 2 + stderr as event-specific
			// feedback. SessionStart also uses exit 2 + stderr: a JSON
			// decision:block is not a native SessionStart block and caused
			// hookexec to replace the identity refusal with a generic error.
			return nil
		case "Elicitation":
			return map[string]interface{}{"hookSpecificOutput": map[string]interface{}{
				"hookEventName": "Elicitation",
				"action":        "decline",
				"content":       map[string]interface{}{},
			}}
		case "ElicitationResult":
			return map[string]interface{}{"hookSpecificOutput": map[string]interface{}{
				"hookEventName": "ElicitationResult",
				"action":        "decline",
				"content":       map[string]interface{}{},
			}}
		case "PostToolUse":
			// The model reads the reason with the result it already has; the
			// user sees only systemMessage (GAP-0605).
			out := map[string]interface{}{"decision": "block", "reason": reasonOrDefaultClaudeCode(reason)}
			if notice := gatewayconnector.ToolResultUserNotice(action, reason, additional); notice != "" {
				out["systemMessage"] = notice
			}
			return out
		default:
			return map[string]interface{}{"decision": "block", "reason": reasonOrDefaultClaudeCode(reason)}
		}
	}
	watchRoot := strings.TrimSpace(req.NewCWD)
	// A managed caller's new_cwd the service cannot resolve still names
	// the new project; it does not fall back to the old one (GAP-0066).
	if watchRoot == "" && (!req.managedWatch || req.reportedNewCWD == "") {
		watchRoot = req.CWD
	}
	if watchRoot == "" {
		watchRoot = req.managedWatchRoot()
	}
	if event == "SessionStart" {
		output := map[string]interface{}{
			"hookEventName": "SessionStart",
			"watchPaths":    claudeCodeWatchPathsForRequest(req, watchRoot),
		}
		if additional != "" {
			output["additionalContext"] = additional
		}
		return map[string]interface{}{"hookSpecificOutput": output}
	}
	if event == "CwdChanged" || event == "FileChanged" {
		// Claude Code reads watchPaths of these events only inside
		// hookSpecificOutput; a top-level key is ignored (GAP-2288).
		out := map[string]interface{}{"hookSpecificOutput": map[string]interface{}{
			"hookEventName": event,
			"watchPaths":    claudeCodeWatchPathsForRequest(req, watchRoot),
		}}
		if additional != "" {
			out["systemMessage"] = additional
		}
		return out
	}
	if additional == "" {
		return nil
	}
	switch event {
	case "UserPromptSubmit", "UserPromptExpansion", "PostToolUse", "PostToolUseFailure",
		"PostToolBatch", "SubagentStart", "SubagentStop":
		out := map[string]interface{}{"hookSpecificOutput": map[string]interface{}{
			"hookEventName":     event,
			"additionalContext": additional,
		}}
		// additionalContext reaches the model only; a result finding also
		// shows the user a line (GAP-0605).
		if gatewayconnector.ToolResultEvent(event) {
			if notice := gatewayconnector.ToolResultUserNotice(action, reason, additional); notice != "" {
				out["systemMessage"] = notice
			}
		}
		return out
	default:
		return map[string]interface{}{"systemMessage": additional}
	}
}

func claudeCodeAdditionalContext(rawAction, severity, reason string, wouldBlock bool) string {
	if rawAction == "allow" || rawAction == "" {
		return ""
	}
	if strings.HasPrefix(reason, "DefenseClaw is still scanning MCP server ") ||
		strings.HasPrefix(reason, "DefenseClaw could not read admission for MCP server ") ||
		strings.HasPrefix(reason, mcpAdmissionAllowedLead) {
		return reason
	}
	lead := "DefenseClaw observed"
	finding := fmt.Sprintf("a %s Claude Code hook finding", severity)
	if wouldBlock {
		// A full clause cannot take the article that follows "observed".
		lead = "DefenseClaw would block this in action mode:"
		finding = fmt.Sprintf("%s Claude Code hook finding", severity)
	}
	if reason == "" {
		return fmt.Sprintf("%s %s.", lead, finding)
	}
	return fmt.Sprintf("%s %s: %s", lead, finding, reason)
}

func reasonOrDefaultClaudeCode(reason string) string {
	if strings.TrimSpace(reason) == "" {
		return "Blocked by DefenseClaw Claude Code policy."
	}
	return reason
}

// claudeCodeOmniGentShellTool is OmniGent's shell tool as Claude Code names
// it when OmniGent's claude harness runs Claude Code: the MCP tool
// sys_os_shell of the "omnigent" server, {"command": "..."}. DefenseClaw no
// longer ships an OmniGent connector (#1182), but OmniGent itself still runs
// Claude Code with this server, so the Claude Code connector keeps the alias.
const claudeCodeOmniGentShellTool = "mcp__omnigent__sys_os_shell"

// claudeCodeTrustedActionTool names the tool the trusted-action parser sees.
// OmniGent's MCP shell tool is the same shell shape under another name;
// unmapped, its commands parsed to no command facts, so a CRITICAL command
// rule stayed an unproven candidate and the nested Claude Code PreToolUse
// allowed the call (GAP-1055). This is a name alias like
// agentHookTrustedActionTool's, not a capability grant.
func claudeCodeTrustedActionTool(toolName, actionTool string) string {
	if strings.TrimSpace(toolName) == claudeCodeOmniGentShellTool {
		return "shell"
	}
	return actionTool
}

func claudeCodeToolName(req claudeCodeHookRequest) string {
	if strings.TrimSpace(req.ToolName) != "" {
		return req.ToolName
	}
	return "ClaudeCodeTool"
}

// claudeCodeAgentTool is the name of Claude Code's subagent tool (Task in
// releases before the 2.1.154 contract floor).
const claudeCodeAgentTool = "Agent"

// claudeCodeSpawnedAgentID is the subagent a finished Agent call ran. Claude
// Code's PostToolUse for its Agent tool reports it as tool_response.agentId,
// the agent_id every hook of that subagent carries; a backgrounded call
// reports it at launch, with status async_launched (measured on 2.1.156,
// #957). Any other tool's response is that tool's output and names no agent.
func claudeCodeSpawnedAgentID(req claudeCodeHookRequest) string {
	if req.HookEventName != "PostToolUse" || req.ToolName != claudeCodeAgentTool ||
		strings.TrimSpace(req.MCPServerName) != "" {
		return ""
	}
	response, _ := req.ToolResponse.(map[string]interface{})
	return firstHookIdentityString(response, "agentId")
}

// claudeCodeBatchCall is one call of a PostToolBatch.
type claudeCodeBatchCall struct {
	ToolName  string `json:"tool_name"`
	ToolUseID string `json:"tool_use_id,omitempty"`
}

// maxClaudeCodeBatchCalls bounds the calls read from one PostToolBatch.
const maxClaudeCodeBatchCalls = 64

// claudeCodeToolBatch names a PostToolBatch's tool record. Claude Code sends
// it once every call of one model turn is resolved, after each call's own
// PostToolUse or PostToolUseFailure, and lists the calls in tool_calls by the
// tool_name and tool_use_id their PreToolUse carried; a call the user refused
// at Claude's permission prompt appears only here (measured on 2.1.156,
// #957). The event names no tool of its own and is no call's result: it is
// recorded as a tool_batch whose input lists its calls by name and ID, under
// an ID derived from theirs. A call's own name and ID would count the call
// twice, and give a failed call a second outcome, "completed", next to its
// PostToolUseFailure.
func claudeCodeToolBatch(req claudeCodeHookRequest) (calls []claudeCodeBatchCall, toolName, toolID string) {
	items, _ := req.ToolCalls.([]interface{})
	ids := make([]string, 0, len(items))
	for _, item := range items {
		if len(calls) == maxClaudeCodeBatchCalls {
			break
		}
		entry, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		call := claudeCodeBatchCall{
			ToolName:  firstHookIdentityString(entry, "tool_name"),
			ToolUseID: firstHookIdentityString(entry, "tool_use_id"),
		}
		if call.ToolName == "" {
			continue
		}
		calls = append(calls, call)
		ids = append(ids, call.ToolUseID)
	}
	if len(calls) == 0 {
		return nil, claudeCodeToolBatchName, ""
	}
	return calls, claudeCodeToolBatchName, stableLLMEventID("tool", append([]string{"claudecode", req.SessionID, "batch"}, ids...)...)
}

// claudeCodeToolBatchName labels a PostToolBatch's tool record.
const claudeCodeToolBatchName = "tool_batch"

// claudeCodeToolBatchArguments is the input a PostToolBatch's tool record
// carries: the batch's calls by name and ID.
func claudeCodeToolBatchArguments(calls []claudeCodeBatchCall) string {
	if len(calls) == 0 {
		return "{}"
	}
	body, err := json.Marshal(map[string]interface{}{"tool_calls": calls})
	if err != nil {
		return "{}"
	}
	return string(body)
}

func claudeCodeToolArgs(req claudeCodeHookRequest) json.RawMessage {
	if req.ToolInput == nil {
		return json.RawMessage(`{}`)
	}
	b, err := gatewayconnector.MarshalToolArgs(req.ToolInput)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

// claudeCodeContentInspectRequest applies the content boundary used by the
// Codex hook path to Claude Code prompts, event payloads, and tool results.
// These values are observations or returned bytes, not executable tool-call
// arguments; command/path/C2 rules belong to inspectTrustedToolPolicyCtx,
// where the typed tool invocation can be proven. Keeping the boundary here
// prevents source snippets such as "rm -rf /" from becoming a CRITICAL
// command finding on PostToolBatch while retaining trust, secret, and PII
// detection on untrusted content.
func claudeCodeContentInspectRequest(content, direction string) *ToolInspectRequest {
	return claudeCodeContentInspectRequestWithScope(content, direction, ruleContentScopeUntrusted)
}

func claudeCodeContentInspectRequestWithScope(content, direction string, scope ruleContentScope) *ToolInspectRequest {
	return &ToolInspectRequest{
		Tool:         "message",
		Content:      content,
		Direction:    direction,
		Connector:    "claudecode",
		contentScope: scope,
	}
}

// inspectClaudeCodeToolResult keeps Claude Code's result path aligned with
// the Codex provenance boundary. Only a standalone PostToolUse response with
// a typed tool name/input can enter the existing physical source proof. Batch,
// failure, denial, and mixed payloads remain untrusted because their bytes
// cannot be attributed to one verified source without guessing.
func (a *APIServer) inspectClaudeCodeToolResult(
	ctx context.Context,
	req claudeCodeHookRequest,
	mode string,
) *ToolInspectVerdict {
	content := claudeCodeToolOutput(req)
	if req.HookEventName == "PostToolUse" {
		for _, j := range a.hookSessionJudges(ctx) {
			j.ObserveToolResult(ctx, content) // decision_model.history_tool_results only
		}
	}
	// The tool-result judges get the call this output answers (judge_packet.go).
	ctx = withToolResultCall(ctx, req.ToolName, req.ToolInput)
	call := a.claudeCodeAIDToolResultCall(ctx, req)
	// The output once is built only for the call AID gets it as the answer of:
	// with the AID lane off there is none, and the hook path does no extra work.
	output := ""
	if call != nil {
		output = claudeCodeAIDToolOutput(req)
	}
	if sandboxToolResultUntrusted(ctx) || req.HookEventName != "PostToolUse" || req.ToolResponse == nil ||
		req.ToolCalls != nil || strings.TrimSpace(req.Error) != "" ||
		strings.TrimSpace(req.ErrorDetails) != "" || strings.TrimSpace(req.ToolName) == "" {
		return a.inspectMessageContent(ctx, claudeCodeToolResultInspectRequest(
			content, ruleContentScopeUntrusted, call, output,
		))
	}

	provenanceReq := codexHookRequest{
		HookEventName: req.HookEventName,
		CWD:           req.CWD,
		ToolName:      req.ToolName,
		ToolInput:     req.ToolInput,
		ToolResponse:  req.ToolResponse,
		MCPServerName: req.MCPServerName,
		Payload:       req.Payload,
	}.withTrustedActiveHome(ctx)
	strictScope := codexToolResultContentScope(provenanceReq)
	if mode == "action" || strictScope == ruleContentScopeSource {
		return a.inspectMessageContent(ctx, claudeCodeToolResultInspectRequest(
			content, strictScope, call, output,
		))
	}

	switch codexObserveWorkspaceSourceProofForRequest(provenanceReq) {
	case codexObserveSourceComplete:
		return a.inspectMessageContent(ctx, claudeCodeToolResultInspectRequest(
			content, ruleContentScopeSource, call, output,
		))
	case codexObserveSourceMixedStatus:
		source, untrusted, ok := codexSplitAttributedSourceResult(req.ToolResponse, req.CWD)
		return a.inspectClaudeCodeSegmentedToolResult(ctx, content, output, source, untrusted, ok, call)
	case codexObserveSourceVerifiedDiff:
		pathspecs, ok := codexObserveGitDiffPathspecsForRequest(provenanceReq)
		if !ok {
			return a.inspectMessageContent(ctx, claudeCodeToolResultInspectRequest(
				content, ruleContentScopeUntrusted, call, output,
			))
		}
		source, untrusted, ok := codexSplitVerifiedGitDiffResult(
			req.ToolResponse, req.CWD, pathspecs,
		)
		return a.inspectClaudeCodeSegmentedToolResult(ctx, content, output, source, untrusted, ok, call)
	default:
		return a.inspectMessageContent(ctx, claudeCodeToolResultInspectRequest(
			content, ruleContentScopeUntrusted, call, output,
		))
	}
}

func (a *APIServer) inspectClaudeCodeSegmentedToolResult(
	ctx context.Context,
	fallback, output, source, untrusted string,
	ok bool,
	call *ToolInspectRequest,
) *ToolInspectVerdict {
	if !ok {
		return a.inspectMessageContent(ctx, claudeCodeToolResultInspectRequest(
			fallback, ruleContentScopeUntrusted, call, output,
		))
	}
	var sourceVerdict, untrustedVerdict *ToolInspectVerdict
	if source != "" {
		sourceReq := claudeCodeToolResultInspectRequest(source, ruleContentScopeSource, call, "")
		sourceReq.toolResultSegment = true
		sourceVerdict = a.inspectMessageContent(ctx, sourceReq)
	}
	if untrusted != "" {
		untrustedReq := claudeCodeToolResultInspectRequest(untrusted, ruleContentScopeUntrusted, call, "")
		untrustedReq.toolResultSegment = true
		untrustedVerdict = a.inspectMessageContent(ctx, untrustedReq)
	}
	return mergeCodexToolResultVerdicts(sourceVerdict, untrustedVerdict)
}

// claudeCodeToolResultInspectRequest is the tool-result request for content,
// answering call (nil when AID is not sent tool results). output is the text
// AID's tool message carries in place of content ("" for content itself).
func claudeCodeToolResultInspectRequest(content string, scope ruleContentScope, call *ToolInspectRequest, output string) *ToolInspectRequest {
	req := claudeCodeContentInspectRequestWithScope(content, "tool_result", scope)
	req.toolResultOf = call
	req.aidToolOutput = output
	return req
}

// claudeCodeAIDToolResultCall is the call a tool-result event answers, as the
// PreToolUse branch of evaluateClaudeCodeHook describes it to AID; nil when the
// AID hook lane is off.
func (a *APIServer) claudeCodeAIDToolResultCall(ctx context.Context, req claudeCodeHookRequest) *ToolInspectRequest {
	if !a.aidHookSurfaceWired(ctx) {
		return nil
	}
	return &ToolInspectRequest{
		Tool:                claudeCodeToolName(req),
		Args:                claudeCodeToolArgs(req),
		Direction:           "tool_call",
		Connector:           "claudecode",
		toolUseID:           req.ToolUseID,
		aidToolCallDeclared: req.aidToolResultDeclared,
		toolNameIsLabel:     strings.TrimSpace(req.ToolName) == "",
		toolArgsAbsent:      req.ToolInput == nil,
		hookEvent:           req.HookEventName,
	}
}

func claudeCodePromptContent(req claudeCodeHookRequest) string {
	parts := []string{req.Prompt, req.CommandName, req.CommandArgs}
	return strings.Join(nonEmptyStrings(parts...), "\n")
}

func claudeCodeToolOutput(req claudeCodeHookRequest) string {
	parts := []string{claudeCodeString(req.ToolResponse), claudeCodeString(req.ToolCalls), req.Error, req.ErrorDetails}
	return strings.Join(nonEmptyStrings(parts...), "\n")
}

// claudeCodeAIDToolOutput is claudeCodeToolOutput with each object once
// (aidToolOutputText): the text AID's tool message carries. A failed call's
// output is its error, then its error details.
func claudeCodeAIDToolOutput(req claudeCodeHookRequest) string {
	parts := []string{aidToolOutputText(req.ToolResponse), aidToolOutputText(req.ToolCalls), req.Error, req.ErrorDetails}
	return strings.Join(nonEmptyStrings(parts...), "\n")
}

// claudeCodeOwnStateFile reports whether path is a file Claude Code keeps
// for itself: ~/.claude.json (and its backups) or a file under a .claude
// folder (settings, sessions, todos). It looks at the name only; nothing
// here trusts the file contents.
func claudeCodeOwnStateFile(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return false
	}
	clean := filepath.ToSlash(filepath.Clean(path))
	if strings.HasPrefix(strings.ToLower(filepath.Base(clean)), ".claude.json") {
		return true
	}
	for _, part := range strings.Split(filepath.ToSlash(filepath.Dir(clean)), "/") {
		if strings.EqualFold(part, ".claude") {
			return true
		}
	}
	return false
}

func claudeCodeEventContent(req claudeCodeHookRequest) string {
	fields := []string{
		req.Message,
		req.Delta,
		req.Title,
		req.FilePath,
		req.Source,
		req.LoadReason,
		req.MemoryType,
		req.MCPServerName,
		req.ElicitationAction,
		req.URL,
		req.AgentID,
		req.AgentType,
		req.OldCWD,
		req.NewCWD,
		req.Directory,
		req.WorktreePath,
		req.LastAssistantMessage,
		claudeCodePayloadString(req.Payload, "content"),
		claudeCodePayloadString(req.Payload, "compact_summary"),
		claudeCodePayloadString(req.Payload, "custom_instructions"),
		claudeCodePayloadString(req.Payload, "task_subject"),
		claudeCodePayloadString(req.Payload, "task_description"),
		claudeCodePayloadString(req.Payload, "reason"),
	}
	return strings.Join(nonEmptyStrings(fields...), "\n")
}

// claudeCodeSubagentPrompt selects the same reported task for inspection and
// the companion prompt event. The emitter supplies its lifecycle fallback
// when Claude Code reports no task, prompt, or description.
func claudeCodeSubagentPrompt(req claudeCodeHookRequest, fallback string) string {
	if prompt := firstString(req.Payload, "task", "prompt", "description"); prompt != "" {
		return prompt
	}
	return fallback
}

func nonEmptyStrings(values ...string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			out = append(out, v)
		}
	}
	return out
}

func claudeCodeString(v interface{}) string {
	return structuredHookContentString(v)
}

func claudeCodePayloadString(payload map[string]interface{}, key string) string {
	if payload == nil {
		return ""
	}
	return claudeCodeString(payload[key])
}

func (a *APIServer) scanClaudeCodeEventFile(ctx context.Context, req claudeCodeHookRequest) *ToolInspectVerdict {
	target := strings.TrimSpace(req.FilePath)
	if target == "" {
		return nil
	}
	if !filepath.IsAbs(target) && req.CWD != "" {
		target = filepath.Join(req.CWD, target)
	}
	if req.sandboxView == nil && managed.RequireWindowsGatewayPathOutsideUserProfiles(target) != nil {
		return nil
	}
	rulesDir := ""
	if cfg := a.decisionConfig(ctx); cfg != nil {
		rulesDir = cfg.Scanners.CodeGuard
	}
	var result *scanner.ScanResult
	if req.sandboxView != nil {
		// The payload names a sandbox path (or a path under the mapped
		// working directory); read it only inside the mounted project.
		results := sandboxCodeGuardScan(ctx, req.sandboxView, rulesDir, []string{target})
		if len(results) == 0 {
			noteSandboxCoverageGap(ctx, sandboxGapEventFileUnreadable)
			return nil
		}
		result = results[0]
	} else {
		// The payload names the file; it is read as the hook path reads an
		// operand, so a file on another machine's share (or behind a link
		// into one) is never opened: the event is then judged by its text
		// (rel-1-0-10:GAP-1074).
		resolved, err := hookpaths.EvalSymlinks(target)
		if err != nil {
			return nil
		}
		target = resolved
		info, err := hookpaths.Stat(target)
		if err != nil || info.IsDir() {
			return nil
		}
		cg := scanner.NewCodeGuardScanner(rulesDir)
		result, err = cg.Scan(ctx, target)
		if err != nil {
			return nil
		}
	}
	if a.logger != nil {
		_ = a.logger.LogScanWithCorrelation(ctx, result, "", ScanCorrelationFromContext(ctx))
	}
	if len(result.Findings) == 0 || result.MaxSeverity() == scanner.SeverityInfo {
		return &ToolInspectVerdict{Action: "allow", Severity: "NONE", Findings: []string{}}
	}
	findings := make([]string, 0, len(result.Findings))
	for _, f := range result.Findings {
		findings = append(findings, firstNonEmpty(f.RuleID, f.ID))
		if len(findings) >= 20 {
			break
		}
	}
	maxSeverity := result.MaxSeverity()
	action := "alert"
	if maxSeverity == scanner.SeverityCritical || maxSeverity == scanner.SeverityHigh {
		action = "block"
	}
	return &ToolInspectVerdict{
		Action:   action,
		Severity: string(maxSeverity),
		Reason:   codeGuardHookReason(claudeCodeCodeGuardEventPlace(req.HookEventName), findings),
		Findings: findings,
	}
}

func (a *APIServer) scanClaudeCodeChangedFiles(ctx context.Context, req claudeCodeHookRequest) *ToolInspectVerdict {
	targets := a.claudeCodeStopTargets(ctx, req)
	if len(targets) == 0 {
		return &ToolInspectVerdict{Action: "allow", Severity: "NONE", Findings: []string{}}
	}

	rulesDir := ""
	if cfg := a.decisionConfig(ctx); cfg != nil {
		rulesDir = cfg.Scanners.CodeGuard
	}
	var results []*scanner.ScanResult
	if req.sandboxView != nil {
		results = sandboxCodeGuardScan(ctx, req.sandboxView, rulesDir, targets)
	} else {
		cg := scanner.NewCodeGuardScanner(rulesDir)
		for _, target := range targets {
			result, err := cg.Scan(ctx, target)
			if err != nil {
				continue
			}
			results = append(results, result)
		}
	}
	maxSeverity := scanner.SeverityInfo
	findings := []string{}
	for _, result := range results {
		if a.logger != nil {
			_ = a.logger.LogScanWithCorrelation(ctx, result, "", ScanCorrelationFromContext(ctx))
		}
		if result.MaxSeverity() != scanner.SeverityInfo && scanner.CompareSeverity(result.MaxSeverity(), maxSeverity) > 0 {
			maxSeverity = result.MaxSeverity()
		}
		for _, f := range result.Findings {
			findings = append(findings, firstNonEmpty(f.RuleID, f.ID))
			if len(findings) >= 20 {
				break
			}
		}
	}
	if len(findings) == 0 {
		return &ToolInspectVerdict{Action: "allow", Severity: "NONE", Findings: []string{}}
	}
	action := "alert"
	if maxSeverity == scanner.SeverityCritical || maxSeverity == scanner.SeverityHigh {
		action = "block"
	}
	return &ToolInspectVerdict{
		Action:   action,
		Severity: string(maxSeverity),
		Reason:   codeGuardHookReason(codeGuardPlaceClaudeChanged, findings),
		Findings: findings,
	}
}

func (a *APIServer) claudeCodeStopTargets(ctx context.Context, req claudeCodeHookRequest) []string {
	if req.sandboxView != nil {
		var scanPaths []string
		if cfg := a.decisionConfig(ctx); cfg != nil {
			scanPaths = cfg.ConnectorHookConfig("claudecode").ScanPaths
		}
		return sandboxStopTargets(ctx, req.sandboxView, req.CWD, scanPaths)
	}
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if !filepath.IsAbs(p) && req.CWD != "" {
			p = filepath.Join(req.CWD, p)
		}
		if seen[p] {
			return
		}
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			seen[p] = true
			out = append(out, p)
		}
	}
	if cfg := a.decisionConfig(ctx); cfg != nil {
		for _, p := range cfg.ConnectorHookConfig("claudecode").ScanPaths {
			add(p)
		}
	}
	changedFiles, gitErr := gitChangedFiles(ctx, req.CWD)
	if gitErr != nil {
		fmt.Fprintf(os.Stderr, "[claude-code-hook] WARNING: git scan failed: %v — scanning configured paths only\n", gitErr)
	}
	for _, p := range changedFiles {
		add(p)
	}
	if len(out) > 200 {
		return out[:200]
	}
	return out
}

func (a *APIServer) scanClaudeCodeComponents(ctx context.Context, req claudeCodeHookRequest) int {
	if a.scannerCfg == nil {
		return 0
	}
	if req.sandboxView != nil {
		// Component targets are the host user's Claude home plus workspace
		// trees found by walking up with git. Neither applies to a sandbox,
		// and the skill/plugin/MCP scanners are subprocesses that must not be
		// pointed at an agent-writable tree on the host.
		noteSandboxCoverageGap(ctx, sandboxGapComponentScanSkipped)
		return 0
	}
	if !req.ScanComponents && !a.claudeCodeComponentScanDue(ctx) {
		return 0
	}
	targets := claudeCodeComponentTargets(req.CWD)
	count := 0
	for component, paths := range targets {
		for _, p := range paths {
			if managed.RequireWindowsGatewayPathOutsideUserProfiles(p) != nil {
				continue
			}
			if _, err := os.Stat(p); err != nil {
				continue
			}
			if a.scanClaudeCodeComponent(ctx, component, p) {
				count++
			}
		}
	}
	return count
}

func (a *APIServer) claudeCodeComponentScanDue(ctx context.Context) bool {
	interval := 60 * time.Minute
	if cfg := a.decisionConfig(ctx); cfg != nil && cfg.ConnectorHookConfig("claudecode").ComponentScanIntervalMinutes > 0 {
		interval = time.Duration(cfg.ConnectorHookConfig("claudecode").ComponentScanIntervalMinutes) * time.Minute
	}
	a.claudeCodeMu.Lock()
	defer a.claudeCodeMu.Unlock()
	if !a.claudeCodeLastComponentScan.IsZero() && time.Since(a.claudeCodeLastComponentScan) < interval {
		return false
	}
	a.claudeCodeLastComponentScan = time.Now()
	return true
}

// claudeCodeComponentTargets returns expanded, deduplicated targets for
// runtime scanning. This is the detailed counterpart of
// ClaudeCodeConnector.ComponentTargets() (which returns structural parent
// directories for the fsnotify watcher and CLI). Changes to the directory
// layout should be reflected in both places.
func claudeCodeComponentTargets(cwd string) map[string][]string {
	targets := map[string][]string{
		"skill":   {},
		"plugin":  {},
		"mcp":     {},
		"agent":   {},
		"command": {},
		"memory":  {},
		"config":  {},
	}
	claudeHome := gatewayconnector.ClaudeCodeConfigDir()
	userSkills := filepath.Join(claudeHome, "skills")
	targets["skill"] = append(targets["skill"], claudePlainSkillDirs(userSkills)...)
	userCommands := claudeCommandFiles(filepath.Join(claudeHome, "commands"))
	targets["skill"] = append(targets["skill"], userCommands...)
	// Marketplace cache presence does not prove the active version: Claude
	// retains orphaned versions for 14 days. Do not turn stale cache copies
	// into protected HookRuntime evidence. The host semantic inventory owns
	// marketplace installed/version/enable attribution.
	targets["plugin"] = append(targets["plugin"], claudeSkillsPluginDirs(userSkills)...)
	userAgents := filepath.Join(claudeHome, "agents")
	if managed.RequireWindowsGatewayPathOutsideUserProfiles(userAgents) == nil {
		targets["agent"] = append(targets["agent"], claudecodepath.AgentFiles(userAgents)...)
	}
	targets["command"] = append(targets["command"], userCommands...)
	targets["mcp"] = append(targets["mcp"], existingFiles(gatewayconnector.ClaudeCodeMCPStatePath())...)
	targets["config"] = append(targets["config"], existingFiles(
		filepath.Join(claudeHome, "settings.json"),
		filepath.Join(claudeHome, "CLAUDE.md"),
		filepath.Join(claudeHome, "rules"),
	)...)
	targets["config"] = append(targets["config"], childDirs(filepath.Join(claudeHome, "rules"))...)
	if managed.RequireWindowsGatewayPathOutsideUserProfiles(claudeHome) == nil &&
		(cwd == "" || managed.RequireWindowsGatewayPathOutsideUserProfiles(cwd) == nil) {
		memory := claudecodepath.ResolveAutoMemory(claudeHome, cwd, nil)
		if memory.Path != "" && managed.RequireWindowsGatewayPathOutsideUserProfiles(memory.Path) == nil {
			targets["memory"] = append(targets["memory"], existingFiles(memory.Path)...)
			targets["memory"] = append(targets["memory"], claudecodepath.AutoMemoryFiles(memory)...)
		}
	}
	if cwd == "" || managed.RequireWindowsGatewayPathOutsideUserProfiles(cwd) == nil {
		for _, workspaceSkills := range gatewayconnector.ClaudeCodeProjectSkillDirs(cwd) {
			targets["skill"] = append(targets["skill"], claudePlainSkillDirs(workspaceSkills)...)
			targets["plugin"] = append(targets["plugin"], claudeSkillsPluginDirs(workspaceSkills)...)
		}
		for _, projectAgents := range gatewayconnector.ClaudeCodeProjectAgentDirs(cwd) {
			if managed.RequireWindowsGatewayPathOutsideUserProfiles(projectAgents) == nil {
				targets["agent"] = append(targets["agent"], claudecodepath.AgentFiles(projectAgents)...)
			}
		}
	}
	for _, root := range workspaceCodexRoots(cwd) {
		claudeDir := filepath.Join(root, ".claude")
		projectCommands := claudeCommandFiles(filepath.Join(claudeDir, "commands"))
		targets["skill"] = append(targets["skill"], projectCommands...)
		targets["command"] = append(targets["command"], projectCommands...)
		targets["mcp"] = append(targets["mcp"], existingFiles(filepath.Join(root, ".mcp.json"))...)
		targets["config"] = append(targets["config"], existingFiles(
			filepath.Join(root, "CLAUDE.md"),
			filepath.Join(root, "CLAUDE.local.md"),
			filepath.Join(claudeDir, "CLAUDE.md"),
			filepath.Join(claudeDir, "settings.json"),
			filepath.Join(claudeDir, "settings.local.json"),
			filepath.Join(claudeDir, "rules"),
		)...)
		targets["config"] = append(targets["config"], childDirs(filepath.Join(claudeDir, "rules"))...)
	}
	for k, paths := range targets {
		targets[k] = uniqueExistingPaths(paths)
	}
	return targets
}

func claudePluginManifestPath(root string) string {
	return filepath.Join(root, ".claude-plugin", "plugin.json")
}

func claudeSkillsPluginDirs(root string) []string {
	if managed.RequireWindowsGatewayPathOutsideUserProfiles(root) != nil {
		return nil
	}
	var plugins []string
	for _, candidate := range claudecodepath.SkillDirs(root) {
		manifest := claudePluginManifestPath(candidate)
		if managed.RequireWindowsGatewayPathOutsideUserProfiles(candidate) != nil ||
			managed.RequireWindowsGatewayPathOutsideUserProfiles(manifest) != nil {
			continue
		}
		if info, err := os.Lstat(manifest); err == nil &&
			info.Mode().IsRegular() {
			plugins = append(plugins, candidate)
		}
	}
	return plugins
}

func claudePlainSkillDirs(root string) []string {
	if managed.RequireWindowsGatewayPathOutsideUserProfiles(root) != nil {
		return nil
	}
	var skills []string
	for _, candidate := range claudecodepath.SkillDirs(root) {
		manifest := claudePluginManifestPath(candidate)
		if managed.RequireWindowsGatewayPathOutsideUserProfiles(candidate) != nil ||
			managed.RequireWindowsGatewayPathOutsideUserProfiles(manifest) != nil {
			continue
		}
		if _, err := os.Lstat(manifest); err == nil {
			continue
		}
		skills = append(skills, candidate)
	}
	return skills
}

func claudeCommandFiles(root string) []string {
	if managed.RequireWindowsGatewayPathOutsideUserProfiles(root) != nil {
		return nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	commands := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".md") {
			continue
		}
		path := filepath.Join(root, entry.Name())
		if managed.RequireWindowsGatewayPathOutsideUserProfiles(path) != nil {
			continue
		}
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
			commands = append(commands, path)
		}
	}
	return commands
}

func (a *APIServer) scanClaudeCodeComponent(ctx context.Context, component, target string) bool {
	if a.scannerCfg == nil {
		return false
	}
	var (
		result *scanner.ScanResult
		err    error
	)
	// The live config: scanner and llm edits reload hot.
	cfg := a.liveConfig()
	scanCtx, cancel := context.WithTimeout(ctx, componentScanTimeout(cfg, component))
	defer cancel()
	switch component {
	case "skill":
		ss := scanner.NewSkillScannerFromLLM(
			cfg.Scanners.SkillScanner,
			cfg.ResolveLLM("scanners.skill"),
			cfg.CiscoAIDefense,
		)
		ss.SecureClient = cfg.SecureClientIntegration()
		result, err = ss.Scan(scanCtx, target)
	case "plugin":
		ps := scanner.NewPluginScanner(cfg.Scanners.PluginScanner)
		ps.Connector = "claudecode"
		ps.LLM = cfg.ResolveLLM("scanners.plugin")
		result, err = ps.Scan(scanCtx, target)
	case "mcp":
		ms := scanner.NewMCPScannerFromLLM(
			cfg.Scanners.MCPScanner,
			cfg.ResolveLLM("scanners.mcp"),
			cfg.CiscoAIDefense,
		)
		ms.RulePack = scanner.MCPRulePackFor(cfg, "claudecode")
		result, err = ms.Scan(scanCtx, target)
	default:
		rulesDir := ""
		if cfg := a.decisionConfig(ctx); cfg != nil {
			rulesDir = cfg.Scanners.CodeGuard
		}
		cg := scanner.NewCodeGuardScanner(rulesDir)
		result, err = cg.Scan(scanCtx, target)
	}
	if err != nil {
		return false
	}
	if result != nil && a.logger != nil {
		_ = a.logger.LogScanWithCorrelation(ctx, result, "", ScanCorrelationFromContext(ctx))
	}
	return true
}

// claudeCodeWindowsShellDialect is the shell Claude Code runs a Windows tool
// call in, where the call leaves no doubt (GAP-0147, GAP-1717): its
// PowerShell tool runs PowerShell, and its Bash tool runs Git Bash, so a Bash
// call whose text the POSIX grammar reads alone (no Windows or PowerShell
// spelling, hookpaths.GitBashReadsAlone) is read as POSIX. Any other Bash
// call keeps no hint and every reading counts, as before: PowerShell or cmd
// text sent to the Bash tool, an MSYS drive path
// (TestWindowsConnectorContractCompoundRegistryPersistencePerDialect,
// TestR105GAP0768WindowsGitBashWriteToLoadedClaudeMD).
func claudeCodeWindowsShellDialect(input actionfacts.Input) actionfacts.Dialect {
	switch input.Tool {
	case "PowerShell":
		return actionfacts.DialectPowerShell
	case "Bash":
		var args struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input.Args, &args) == nil && hookpaths.GitBashReadsAlone(args.Command, input.ActiveHome) {
			return actionfacts.DialectPOSIX
		}
	}
	return ""
}
