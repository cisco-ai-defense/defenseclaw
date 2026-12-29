// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import "github.com/defenseclaw/defenseclaw/internal/avcagentid"

type quarantineProduct int

const (
	productClaudeCode quarantineProduct = iota
	productCodex
	productCursor
	productCopilot
	productCount
)

var productConnectors = [productCount]string{
	productClaudeCode: "claudecode",
	productCodex:      "codex",
	productCursor:     "cursor",
	productCopilot:    "copilot",
}

func connectorProduct(connector string) (quarantineProduct, bool) {
	for product, name := range productConnectors {
		if name == connector {
			return quarantineProduct(product), true
		}
	}
	return 0, false
}

// SupportsConnectorOn lists products with a managed Secure Client hook on the
// platform. Discovery and inventory also report products outside this list.
func SupportsConnectorOn(goos, connector string) bool {
	_, ok := connectorProduct(connector)
	return ok && (goos == "darwin" || goos == "windows")
}

// SupportsProductKey reports whether a discovered product has Secure Client
// quarantine enforcement. AID may also send directives for other products.
func SupportsProductKey(productKey string) bool {
	for _, connector := range productConnectors {
		if avcagentid.ProductKey(connector) == productKey {
			return true
		}
	}
	return false
}

// CanBlockHook covers the native hooks that can prevent a new action. Callers
// also enforce the installed platform and the authenticated hook contract.
func CanBlockHook(connector, event string) bool {
	switch connector {
	case "claudecode":
		return event == "UserPromptSubmit" || event == "UserPromptExpansion" || event == "PreToolUse" || event == "PermissionRequest"
	case "codex":
		return event == "UserPromptSubmit" || event == "PreToolUse" || event == "PermissionRequest"
	case "cursor":
		switch event {
		case "beforeSubmitPrompt", "preToolUse", "beforeShellExecution", "beforeMCPExecution",
			"beforeReadFile", "beforeTabFileRead", "subagentStart":
			return true
		}
	case "copilot":
		return event == "preToolUse" || event == "permissionRequest"
	}
	return false
}

// AddNativeTurnStop asks the harness to stop at the current hook when its
// protocol supports that alongside a native denial. Other events retain their
// normal block output. In particular, Codex treats continue on PreToolUse as
// an invalid reply even if the same reply also denies the tool.
func AddNativeTurnStop(connector, event string, output map[string]any) {
	if output == nil {
		return
	}
	switch {
	case connector == "claudecode" && event == "PreToolUse":
		output["continue"] = false
		output["stopReason"] = Message
	case connector == "copilot" && event == "permissionRequest":
		output["interrupt"] = true
	}
}
