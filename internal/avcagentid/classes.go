// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package avcagentid

import "strings"

// ClassTableVersion names the revision of the class tables below. Bump it
// when an entry changes.
const ClassTableVersion = 2

// classSlugs maps a DefenseClaw connector to the class slug the endpoint
// visibility agent's knowledge base uses for the product the connector is
// named for. Every form factor of that product (CLI, desktop app, editor
// extension) shares one slug; the form factor is the install's Type. A
// connector that is not listed has no known class and gets no AVC agent ID.
var classSlugs = map[string]string{
	"amp":         "sourcegraph-amp",
	"antigravity": "antigravity",
	"claudecode":  "claude-code",
	"codex":       "openai-codex",
	"copilot":     "github-copilot",
	"cursor":      "cursor",
	"devin":       "devin",
	"hermes":      "hermes",
	"kiro":        "kiro",
	"openclaw":    "openclaw",
	"opencode":    "opencode",
	"zeptoclaw":   "zeptoclaw",
}

// applicationClassSlugs overrides a connector's slug for a desktop app the
// knowledge base classes as another product: Claude.app is Claude Desktop,
// not Claude Code.
var applicationClassSlugs = map[string]string{
	"claudecode": "claude-desktop",
}

// extensionClassSlugs is the class slug of each editor extension ID
// (publisher.name) the knowledge base classes. An extension that is not
// listed, such as Cursor's own language extensions, is not an agent install
// and gets no AVC agent ID.
var extensionClassSlugs = map[string]string{
	"anthropic.claude-code": "claude-code",
	"github.copilot":        "github-copilot",
	"github.copilot-chat":   "github-copilot-chat",
	"openai.chatgpt":        "openai-codex",
}

// ClassSlug is the class slug of connector, or "" for a connector with no
// known class.
func ClassSlug(connector string) string {
	return classSlugs[strings.ToLower(strings.TrimSpace(connector))]
}

// InstallClassSlug is the class slug of one install of connector at
// location with form factor typ, or "" when the install has no known class.
// An editor extension is classed by its extension ID (the last segment of
// its location) and a desktop app may be classed as another product of the
// same vendor; anything else takes the connector's slug.
func InstallClassSlug(connector, location string, typ Type) string {
	connector = strings.ToLower(strings.TrimSpace(connector))
	if ClassSlug(connector) == "" {
		return ""
	}
	switch typ {
	case TypeIDEExtension:
		id := strings.ToLower(location)
		if i := strings.LastIndexAny(id, `/\`); i >= 0 {
			id = id[i+1:]
		}
		if slug := extensionClassSlugs[id]; slug != "" {
			return slug
		}
		for extension, slug := range extensionClassSlugs {
			version, found := strings.CutPrefix(id, extension+"-")
			if found && version != "" && version[0] >= '0' && version[0] <= '9' {
				return slug
			}
		}
		return ""
	case TypeApp:
		if slug, ok := applicationClassSlugs[connector]; ok && strings.HasSuffix(strings.ToLower(location), ".app") {
			return slug
		}
	}
	return ClassSlug(connector)
}

// ClassID is the agent class ID of slug (urn:cisco:avc:agent-class:<slug>),
// or "" for an invalid slug.
func ClassID(slug string) string {
	if !validSlug(slug) {
		return ""
	}
	return ClassIDPrefix + slug
}

// validSlug accepts a lowercase slug: letters, digits and single inner
// hyphens.
func validSlug(slug string) bool {
	if slug == "" || len(slug) > 64 || slug[0] == '-' || slug[len(slug)-1] == '-' {
		return false
	}
	for i := 0; i < len(slug); i++ {
		c := slug[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
