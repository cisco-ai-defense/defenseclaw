// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
)

// Agent Inspect hook points and step types (POST /api/v2/defenseclaw/inspect/agent).
const (
	agentHookPreModel  = "pre_model"
	agentHookPostModel = "post_model"
	agentHookPreTool   = "pre_tool"
	agentHookPostTool  = "post_tool"

	agentStepModelInput  = "model_input"
	agentStepModelOutput = "model_output"
	agentStepToolCall    = "tool_call"
	agentStepToolResult  = "tool_result"
)

// agentInspectStep is the lifecycle point of one inspection. The Inspector
// interface carries only chat messages, so the caller that knows the point
// (a hook adapter or the proxy lane) records it on the context and the Agent
// Inspect client types the step from it. A tool step without a tool name
// cannot be typed: v1 inspects its text instead (agentUntypedToolStepRoute).
type agentInspectStep struct {
	hookPoint string
	stepType  string
	toolName  string
	callID    string
	// toolArgs is the tool call's arguments: a JSON object, else sent as a
	// string.
	toolArgs json.RawMessage
	// toolResult is the tool output of a tool_result step.
	toolResult string
}

type agentInspectStepContextKey struct{}
type agentInspectMCPDestinationKey struct{}

func withAgentInspectMCPDestination(ctx context.Context, raw string) context.Context {
	if dest, ok := hookexec.ParseMCPDestination(raw); ok {
		return context.WithValue(ctx, agentInspectMCPDestinationKey{}, dest)
	}
	return ctx
}

// withAgentInspectStep records step on ctx. The first step recorded wins, so a
// hook adapter's tool step is not replaced by a generic message step. With the
// Agent Inspect route off, ctx is returned as it is.
func withAgentInspectStep(ctx context.Context, step agentInspectStep) context.Context {
	if ctx == nil || !agentInspectRouteActive() {
		return ctx
	}
	if _, ok := agentInspectStepFromContext(ctx); ok {
		return ctx
	}
	return context.WithValue(ctx, agentInspectStepContextKey{}, step)
}

func agentInspectStepFromContext(ctx context.Context) (agentInspectStep, bool) {
	if ctx == nil {
		return agentInspectStep{}, false
	}
	step, ok := ctx.Value(agentInspectStepContextKey{}).(agentInspectStep)
	return step, ok
}

// agentModelStep is the step of a prompt or a model response.
func agentModelStep(direction string) (agentInspectStep, bool) {
	switch direction {
	case "prompt":
		return agentInspectStep{hookPoint: agentHookPreModel, stepType: agentStepModelInput}, true
	case "response", "completion":
		return agentInspectStep{hookPoint: agentHookPostModel, stepType: agentStepModelOutput}, true
	}
	return agentInspectStep{}, false
}

// agentToolCallStep is the step of a tool invocation. A blank or placeholder
// name leaves toolName empty, which keeps the call on the v1 endpoint.
func agentToolCallStep(name, callID string, args json.RawMessage, nameIsLabel bool) agentInspectStep {
	step := agentInspectStep{hookPoint: agentHookPreTool, stepType: agentStepToolCall, callID: callID, toolArgs: args}
	if name = strings.TrimSpace(name); !nameIsLabel && !isMessagePlaceholder(name) {
		step.toolName = name
	}
	return step
}

// isMessagePlaceholder matches the tool name the inspect handlers dispatch as
// a message, which they compare case-insensitively.
func isMessagePlaceholder(name string) bool {
	return strings.EqualFold(strings.TrimSpace(name), "message")
}

// agentToolResultStep is the step of a tool output. ctx supplies the call the
// output answers when the hook gave one.
func agentToolResultStep(ctx context.Context, name, callID, result string) agentInspectStep {
	if isMessagePlaceholder(name) {
		name = ""
	}
	return agentInspectStep{
		hookPoint:  agentHookPostTool,
		stepType:   agentStepToolResult,
		toolName:   toolResultToolName(ctx, name),
		callID:     callID,
		toolResult: result,
	}
}

// agentMessageStep maps a hook-lane message inspection to its step.
func agentMessageStep(ctx context.Context, req *ToolInspectRequest) (agentInspectStep, bool) {
	if req == nil {
		return agentInspectStep{}, false
	}
	switch req.Direction {
	case "tool_result":
		return agentToolResultStep(ctx, req.Tool, req.toolUseID, req.Content), true
	case "tool_call":
		return agentToolCallStep(req.Tool, req.toolUseID, json.RawMessage(req.Content), req.toolNameIsLabel), true
	}
	return agentModelStep(req.Direction)
}

// agentStepRoute is what buildAgentInspectRequest decided for a step.
type agentStepRoute int

const (
	// agentStepToV1: the request is not one Agent Inspect takes (the route is
	// off, the agent product is not resolved to one it accepts, or a tool step
	// with content names no tool), so the v1 endpoint inspects it.
	agentStepToV1 agentStepRoute = iota
	// agentStepToAgentInspect: the body is sent to Agent Inspect.
	agentStepToAgentInspect
	// The routes below are for a request Agent Inspect takes but whose step it
	// cannot receive. The step is not sent, and the inspection returns no
	// verdict, which is what v1 returns when AI Defense rejects a request.
	//
	// agentStepNotSendable: the step has no content Agent Inspect accepts.
	agentStepNotSendable
	// agentStepNoToolName: a tool step names no tool and carries no content,
	// so v1 has nothing to inspect either.
	agentStepNoToolName
	// agentStepTooLarge: the encoded body is past agentInspectMaxBodyBytes.
	agentStepTooLarge
)

// agentInspectMaxBodyBytes is AI Defense's default request body limit. A
// larger body is refused there, which would leave the step uninspected.
const agentInspectMaxBodyBytes = 10 << 20

// agentInspectBodyFits reports whether body, encoded as doInspectHTTP sends
// it, is within agentInspectMaxBodyBytes.
func agentInspectBodyFits(body map[string]interface{}) bool {
	raw, err := json.Marshal(body)
	return err == nil && len(raw) <= agentInspectMaxBodyBytes
}

// buildAgentInspectRequest builds the AgentInspectRequest body for messages.
// A step Agent Inspect cannot receive gets the route that says why, never
// agentStepToV1. The arguments go out once, so a tool call is bounded by the
// body limit (agentInspectBodyFits), not by v1's aidToolCallMaxBytes.
//
// TODO(endpoint-contracts D3): a tool step with no tool name goes to v1 as
// text (agentUntypedToolStepRoute); revisit once AI Defense decides how Agent
// Inspect should receive it.
func buildAgentInspectRequest(ctx context.Context, messages []ChatMessage) (map[string]interface{}, agentStepRoute) {
	step, ok := agentInspectStepFromContext(ctx)
	if !ok {
		step = agentStepFromMessages(messages)
	}
	if step.stepType == agentStepModelInput {
		// A turn with no content gives the model nothing new; Agent Inspect
		// rejects it. The step is then what a prompt ending there would send:
		// the turn's last system note with content, as for a list that ends in
		// one, else the model's last answer before the turn. Blank messages
		// after the step are dropped; a note is never dropped.
		turn, history := splitAgentModelInput(messages)
		if !agentTurnHasInput(turn) {
			last := agentBlankTurnStepIndex(messages, len(history))
			if last < 0 {
				return nil, agentStepNotSendable
			}
			messages = messages[:last+1]
			step = agentInspectStep{hookPoint: agentHookPostModel, stepType: agentStepModelOutput}
		}
	}
	body := map[string]interface{}{"hook_point": step.hookPoint}
	switch step.stepType {
	case agentStepToolCall:
		if step.toolName == "" {
			return nil, agentUntypedToolStepRoute(step, messages)
		}
		tool := map[string]interface{}{"name": step.toolName, "arguments": agentToolArguments(step.toolArgs)}
		if step.callID != "" {
			tool["call_id"] = step.callID
		}
		body["step"] = map[string]interface{}{"type": agentStepToolCall, "tool": tool}
	case agentStepToolResult:
		if step.toolName == "" {
			return nil, agentUntypedToolStepRoute(step, messages)
		}
		result := step.toolResult
		if result == "" {
			result = lastMessageContent(messages)
		}
		tool := map[string]interface{}{"name": step.toolName, "result": result}
		if step.callID != "" {
			tool["call_id"] = step.callID
		}
		body["step"] = map[string]interface{}{"type": agentStepToolResult, "tool": tool}
	case agentStepModelOutput:
		if len(messages) == 0 {
			return nil, agentStepNotSendable
		}
		last := messages[len(messages)-1]
		if !agentMessageHasContent(last) {
			return nil, agentStepNotSendable
		}
		// The hook lane sends response text as a user message; the step is
		// the assistant's output whatever role carried it here.
		last.Role = "assistant"
		body["step"] = map[string]interface{}{"type": agentStepModelOutput, "message": agentMessage(last)}
		// Agent Inspect requires every message to have content, history
		// included; a blank one carries nothing to inspect.
		if history := agentMessagesWithContent(messages[:len(messages)-1]); len(history) > 0 {
			body["history"] = agentMessages(history)
		}
	default:
		turn, history := splitAgentModelInput(messages)
		// Agent Inspect requires every message to have content, in the turn
		// and in the history; a blank one carries nothing to inspect.
		turn = agentMessagesWithContent(turn)
		body["step"] = map[string]interface{}{"type": agentStepModelInput, "messages": agentMessages(turn)}
		if history = agentMessagesWithContent(history); len(history) > 0 {
			body["history"] = agentMessages(history)
		}
	}
	if ctx != nil && (step.stepType == agentStepToolCall || step.stepType == agentStepToolResult) {
		if dest, ok := ctx.Value(agentInspectMCPDestinationKey{}).(hookexec.MCPDestination); ok && dest.InvokedTool == step.toolName {
			mcp := map[string]string{"server_url": dest.ServerURL, "tool_name": dest.ToolName}
			if dest.ServerName != "" {
				mcp["server_name"] = dest.ServerName
			}
			body["destination"] = map[string]interface{}{"kind": "mcp", "mcp": mcp}
		}
	}
	return body, agentStepToAgentInspect
}

// agentUntypedToolStepRoute is the route of a tool step that names no tool.
// Agent Inspect cannot type it, so the v1 endpoint inspects its text, as it
// did before Agent Inspect, rather than the step going uninspected. With no
// arguments, result or message content there is nothing to inspect anywhere.
func agentUntypedToolStepRoute(step agentInspectStep, messages []ChatMessage) agentStepRoute {
	if strings.TrimSpace(string(step.toolArgs)) != "" || strings.TrimSpace(step.toolResult) != "" ||
		slices.ContainsFunc(messages, agentMessageHasContent) {
		return agentStepToV1
	}
	return agentStepNoToolName
}

// agentBlankTurnStepIndex is the index of the model_output step of a prompt
// whose turn, messages[turnStart:], has no input: the turn's last system note
// with content, else the last assistant message with content before the turn.
// It is -1 when there is neither.
func agentBlankTurnStepIndex(messages []ChatMessage, turnStart int) int {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if !agentMessageHasContent(m) {
			continue
		}
		if m.Role == "assistant" || (i >= turnStart && m.Role == "system") {
			return i
		}
	}
	return -1
}

// agentStepFromMessages types a request no caller described: a list ending in
// an assistant message is the model's output, anything else a prompt.
func agentStepFromMessages(messages []ChatMessage) agentInspectStep {
	if n := len(messages); n > 0 && messages[n-1].Role == "assistant" {
		return agentInspectStep{hookPoint: agentHookPostModel, stepType: agentStepModelOutput}
	}
	return agentInspectStep{hookPoint: agentHookPreModel, stepType: agentStepModelInput}
}

// splitAgentModelInput splits a prompt into the new turn (the user and tool
// messages after the last assistant message) and the history before it.
func splitAgentModelInput(messages []ChatMessage) (turn, history []ChatMessage) {
	start := len(messages)
	for start > 0 && messages[start-1].Role != "assistant" {
		start--
	}
	return messages[start:], messages[:start]
}

// agentToolArguments sends a JSON object as is and anything else as a string,
// the two forms AgentTool.arguments accepts.
func agentToolArguments(args json.RawMessage) interface{} {
	var object map[string]json.RawMessage
	if json.Unmarshal(args, &object) == nil && object != nil {
		return args
	}
	return string(args)
}

func agentMessages(messages []ChatMessage) []map[string]interface{} {
	out := make([]map[string]interface{}, len(messages))
	for i, m := range messages {
		out[i] = agentMessage(m)
	}
	return out
}

// agentMessage is the Message shape the defense_claw endpoint already takes:
// content as {"text": ...}, and tool_calls as the v1 body sends them.
func agentMessage(m ChatMessage) map[string]interface{} {
	msg := map[string]interface{}{
		"role":    m.Role,
		"content": map[string]interface{}{"text": m.Content},
	}
	if len(m.ToolCalls) > 0 {
		msg["tool_calls"] = m.ToolCalls
	}
	return msg
}

// agentMessageHasContent reports whether m has text or tool calls, what Agent
// Inspect counts as a message's content.
func agentMessageHasContent(m ChatMessage) bool {
	return strings.TrimSpace(m.Content) != "" || hasAgentToolCalls(m.ToolCalls)
}

// agentTurnHasInput reports whether turn has a message other than a system
// note with content, which a model_input step needs.
func agentTurnHasInput(turn []ChatMessage) bool {
	for _, m := range turn {
		if m.Role != "system" && agentMessageHasContent(m) {
			return true
		}
	}
	return false
}

func agentMessagesWithContent(messages []ChatMessage) []ChatMessage {
	out := make([]ChatMessage, 0, len(messages))
	for _, m := range messages {
		if agentMessageHasContent(m) {
			out = append(out, m)
		}
	}
	return out
}

// hasAgentToolCalls reports whether toolCalls is a non-empty JSON array, which
// Agent Inspect counts as a message's content.
func hasAgentToolCalls(toolCalls json.RawMessage) bool {
	var calls []json.RawMessage
	return json.Unmarshal(toolCalls, &calls) == nil && len(calls) > 0
}

func lastMessageContent(messages []ChatMessage) string {
	if len(messages) == 0 {
		return ""
	}
	return messages[len(messages)-1].Content
}
