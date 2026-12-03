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

package config

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// The sandbox key table: the one place that knows where each sandbox key
// lives in a config_version 10 document and where config_version 9 (and the
// Secure Client config_version 8) kept it. The in-memory model is always the
// config_version 10 shape; readers of an older document map it here, and
// writers translate a key path to the target document's version here.
const (
	// ConfigVersionV10 moved the openshell: block to sandbox: (one sandbox
	// model for every backend) and enterprise.openshell to
	// enterprise.sandbox.openshell.
	ConfigVersionV10 = 10

	// SandboxKey is the sandbox block (config_version 10).
	SandboxKey = "sandbox"
	// SandboxOpenShellKey holds the keys only the OpenShell backend reads.
	SandboxOpenShellKey = SandboxKey + ".openshell"
	// EnterpriseSandboxOpenShellKey is the managed OpenShell provisioning
	// block (config_version 10).
	EnterpriseSandboxOpenShellKey = "enterprise.sandbox.openshell"

	// LegacySandboxKey is the block config_version 9 and older kept the
	// sandbox keys in.
	LegacySandboxKey = "openshell"
	// LegacyEnterpriseOpenShellKey is enterprise.sandbox.openshell before
	// config_version 10.
	LegacyEnterpriseOpenShellKey = "enterprise.openshell"
)

// sandboxSharedKeys are the children of a config_version 9 openshell: block
// that config_version 10 keeps directly under sandbox:, because every
// backend reads them. Every other child moves to sandbox.openshell.
var sandboxSharedKeys = map[string]bool{
	"enabled": true, "ingress_port": true, "pack": true, "pack_dir": true, "profile": true, "yolo": true,
	"llm": true, "workdir": true, "egress": true, "approvals": true, "vault": true, "resources": true,
	"harnesses": true, "wrappers": true, "mcp": true, "admin": true,
}

// SandboxOpenShellOnlyKeys are the config_version 10 sandbox.openshell
// children: the OpenShell-only keys config_version 9 held directly under
// openshell:.
var SandboxOpenShellOnlyKeys = []string{
	"binary", "gateway", "egress_port", "keep_headless", "image", "token_delivery", "trusted_ca_bundle",
	"upstream_telemetry",
}

// IsSandboxSharedKey reports whether key (a direct child of the sandbox
// block) is shared by every backend.
func IsSandboxSharedKey(key string) bool { return sandboxSharedKeys[key] }

// SandboxBlockBeforeV10Message is the one refusal of a config_version 10
// sandbox block (sandbox:, or enterprise.sandbox: when enterprise is true)
// in a config_version 8 or 9 file: it names the block, the block that
// version keeps those settings in, and `defenseclaw config migrate`, which
// moves the file to config_version 10. The Python
// sandbox_keys.sandbox_block_before_v10_message returns the same text
// (testdata/sandbox_block_messages.json pins both).
func SandboxBlockBeforeV10Message(version int, enterprise bool) string {
	block, legacy := SandboxKey, LegacySandboxKey
	if enterprise {
		block, legacy = "enterprise."+SandboxKey, LegacyEnterpriseOpenShellKey
	}
	return fmt.Sprintf("config_version %d files keep the sandbox settings under `%s:`, not `%s:`; "+
		"move them there, or run `defenseclaw config migrate` to move config.yaml to config_version %d, which reads `%s:`",
		version, legacy, block, ConfigVersionV10, block)
}

// V10RetiredKeySummary is the refusal of a config_version 9 sandbox block
// (openshell:, enterprise.openshell) in a config_version 10 file, and
// SandboxBlockInV10Action what to do instead. The Python
// sandbox_keys.sandbox_version_shape_error returns "<summary>; <action>"
// (testdata/sandbox_block_messages.json pins both).
const V10RetiredKeySummary = "a retired configuration key is not accepted in config_version 10"

// SandboxBlockInV10Action is the action of the V10RetiredKeySummary refusal
// of openshell: (or enterprise.openshell when enterprise is true).
func SandboxBlockInV10Action(enterprise bool) string {
	if enterprise {
		return "use " + EnterpriseSandboxOpenShellKey
	}
	return "move its keys under sandbox (the OpenShell-only keys under sandbox.openshell); " +
		"`defenseclaw config migrate` does this for a config_version 9 file"
}

// SandboxKeyV9 returns the config_version 9 spelling of a config_version 10
// key path. A path outside the sandbox blocks is returned unchanged. ok is
// false for a path config_version 9 cannot hold (sandbox.backend, a whole
// sandbox or sandbox.openshell block, enterprise.sandbox itself).
func SandboxKeyV9(path string) (string, bool) {
	switch {
	case path == SandboxKey || path == SandboxOpenShellKey || path == "enterprise.sandbox":
		return "", false
	case strings.HasPrefix(path, SandboxOpenShellKey+"."):
		return LegacySandboxKey + strings.TrimPrefix(path, SandboxOpenShellKey), true
	case strings.HasPrefix(path, SandboxKey+"."):
		rest := strings.TrimPrefix(path, SandboxKey+".")
		head, _, _ := strings.Cut(rest, ".")
		if !sandboxSharedKeys[head] {
			return "", false
		}
		return LegacySandboxKey + "." + rest, true
	case path == EnterpriseSandboxOpenShellKey || strings.HasPrefix(path, EnterpriseSandboxOpenShellKey+"."):
		return LegacyEnterpriseOpenShellKey + strings.TrimPrefix(path, EnterpriseSandboxOpenShellKey), true
	case strings.HasPrefix(path, "enterprise.sandbox."):
		return "", false
	}
	return path, true
}

// SandboxKeyV10 returns the config_version 10 spelling of a config_version 9
// key path. A path outside the old blocks is returned unchanged. ok is false
// for the whole openshell: block, whose children split between sandbox and
// sandbox.openshell.
func SandboxKeyV10(path string) (string, bool) {
	switch {
	case path == LegacySandboxKey:
		return "", false
	case strings.HasPrefix(path, LegacySandboxKey+"."):
		rest := strings.TrimPrefix(path, LegacySandboxKey+".")
		head, _, _ := strings.Cut(rest, ".")
		if sandboxSharedKeys[head] {
			return SandboxKey + "." + rest, true
		}
		return SandboxOpenShellKey + "." + rest, true
	case path == LegacyEnterpriseOpenShellKey || strings.HasPrefix(path, LegacyEnterpriseOpenShellKey+"."):
		return EnterpriseSandboxOpenShellKey + strings.TrimPrefix(path, LegacyEnterpriseOpenShellKey), true
	}
	return path, true
}

// SandboxKeyFor returns the spelling of the config_version 10 key path in a
// document of the given config_version (see SandboxKeyV9).
func SandboxKeyFor(configVersion int, path string) (string, bool) {
	if configVersion >= ConfigVersionV10 {
		return path, true
	}
	return SandboxKeyV9(path)
}

// SandboxDisplayKey is SandboxKeyFor for messages: the key as the user's file
// of that version spells it, or the config_version 10 key when the older
// version has no spelling for it.
func SandboxDisplayKey(configVersion int, path string) string {
	if p, ok := SandboxKeyFor(configVersion, path); ok {
		return p
	}
	return path
}

// DocumentConfigVersion is the config_version a parsed root mapping
// declares, or 0 when it declares none an integer can hold.
func DocumentConfigVersion(root *yaml.Node) int {
	value := v8YAMLMapValue(root, "config_version")
	if value == nil || value.Kind != yaml.ScalarNode {
		return 0
	}
	version, err := strconv.Atoi(strings.TrimSpace(value.Value))
	if err != nil {
		return 0
	}
	return version
}

// sandboxSectionKey is the top-level key that holds the sandbox block in a
// parsed root mapping: openshell before config_version 10, sandbox from 10.
func sandboxSectionKey(root *yaml.Node) string {
	if DocumentConfigVersion(root) >= ConfigVersionV10 {
		return SandboxKey
	}
	return LegacySandboxKey
}

// sandboxSectionNode is the sandbox block of a parsed root mapping, at the
// key its config_version uses, or nil.
func sandboxSectionNode(root *yaml.Node) *yaml.Node {
	return v8YAMLMapValue(root, sandboxSectionKey(root))
}

// enterpriseOpenShellNode is the managed OpenShell provisioning block of a
// parsed root mapping, at the path its config_version uses, or nil.
func enterpriseOpenShellNode(root *yaml.Node) *yaml.Node {
	enterprise := v8YAMLMapValue(root, "enterprise")
	if DocumentConfigVersion(root) >= ConfigVersionV10 {
		return v8YAMLMapValue(v8YAMLMapValue(enterprise, "sandbox"), "openshell")
	}
	return v8YAMLMapValue(enterprise, "openshell")
}

// LegacySandboxConflictError is a document that holds a sandbox block in
// both its config_version 9 and its config_version 10 place.
type LegacySandboxConflictError struct {
	Old, New string
	Line     int
}

func (e *LegacySandboxConflictError) Error() string {
	return fmt.Sprintf("config: %s and %s are both set (line %d); keep only %s", e.Old, e.New, e.Line, e.New)
}

// mapKeyIndex is the index in mapping.Content of the key node named key, or
// -1.
func mapKeyIndex(mapping *yaml.Node, key string) int {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return -1
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return i
		}
	}
	return -1
}

// MapLegacySandboxNode rewrites, in place, a parsed root mapping's
// openshell: block to sandbox: (the shared keys directly, every other key
// under sandbox.openshell) and enterprise.openshell to
// enterprise.sandbox.openshell. Node lines and columns are kept, so a
// message about a moved value still points at the user's line. It refuses a
// root that already holds the new block next to the old one, and reports
// whether it changed anything. The caller decides which documents to map:
// the loader maps every document below config_version 10, MigrateV10 maps
// the file it migrates.
func MapLegacySandboxNode(root *yaml.Node) (bool, error) {
	if root == nil || root.Kind != yaml.MappingNode {
		return false, nil
	}
	changed := false
	if i := mapKeyIndex(root, LegacySandboxKey); i >= 0 {
		if j := mapKeyIndex(root, SandboxKey); j >= 0 {
			return false, &LegacySandboxConflictError{Old: LegacySandboxKey, New: SandboxKey, Line: root.Content[j].Line}
		}
		key, value := root.Content[i], root.Content[i+1]
		key.Value = SandboxKey
		if value.Kind == yaml.MappingNode {
			var shared, backend []*yaml.Node
			for k := 0; k+1 < len(value.Content); k += 2 {
				if sandboxSharedKeys[value.Content[k].Value] {
					shared = append(shared, value.Content[k], value.Content[k+1])
				} else {
					backend = append(backend, value.Content[k], value.Content[k+1])
				}
			}
			if len(backend) > 0 {
				line, column := backend[0].Line, backend[0].Column
				shared = append(shared,
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: LegacySandboxKey, Line: line, Column: column},
					&yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: backend, Line: line, Column: column})
			}
			value.Content = shared
		}
		changed = true
	}
	if enterprise := v8YAMLMapValue(root, "enterprise"); enterprise != nil && enterprise.Kind == yaml.MappingNode {
		if i := mapKeyIndex(enterprise, "openshell"); i >= 0 {
			if j := mapKeyIndex(enterprise, "sandbox"); j >= 0 {
				return false, &LegacySandboxConflictError{Old: LegacyEnterpriseOpenShellKey, New: "enterprise.sandbox", Line: enterprise.Content[j].Line}
			}
			key, value := enterprise.Content[i], enterprise.Content[i+1]
			line, column := key.Line, key.Column
			enterprise.Content[i] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "sandbox", Line: line, Column: column}
			enterprise.Content[i+1] = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Line: value.Line, Column: value.Column,
				Content: []*yaml.Node{key, value}}
			changed = true
		}
	}
	return changed, nil
}

// MapLegacySandboxSource returns raw in the config_version 10 sandbox shape
// for the typed decode: a document below config_version 10 has its
// openshell: and enterprise.openshell blocks mapped (MapLegacySandboxNode)
// and is encoded again; any other document, or one that does not parse
// (the loader reports that itself), is returned as it is. The file is never
// changed: only `defenseclaw config migrate` writes the new shape.
func MapLegacySandboxSource(raw []byte) ([]byte, error) {
	if !bytes.Contains(raw, []byte("openshell")) {
		return raw, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return raw, nil
	}
	root := v8DocumentRoot(&doc)
	if root == nil || root.Kind != yaml.MappingNode || DocumentConfigVersion(root) >= ConfigVersionV10 {
		return raw, nil
	}
	changed, err := MapLegacySandboxNode(root)
	if err != nil || !changed {
		return raw, err
	}
	var out bytes.Buffer
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(2)
	if err := encoder.Encode(&doc); err != nil {
		return nil, fmt.Errorf("config: map the openshell block onto sandbox: %w", err)
	}
	if err := encoder.Close(); err != nil {
		return nil, fmt.Errorf("config: map the openshell block onto sandbox: %w", err)
	}
	return out.Bytes(), nil
}

// V10OnlySandboxKeyError is a config_version 10 sandbox key that
// config_version 9 has no place for, such as a backend other than
// openshell.
type V10OnlySandboxKeyError struct {
	Path string
	Line int
}

func (e *V10OnlySandboxKeyError) Error() string {
	return fmt.Sprintf("config: %s (line %d) has no config_version 9 form; remove it first", e.Path, e.Line)
}

// MapSandboxNodeToV9 is the inverse of MapLegacySandboxNode: it rewrites, in
// place, a parsed root mapping's sandbox: block to openshell: (the
// sandbox.openshell keys back at its top level) and
// enterprise.sandbox.openshell to enterprise.openshell. sandbox.backend:
// openshell is dropped, because OpenShell is the only backend
// config_version 9 knows; any other value, and any other key config_version
// 9 cannot hold, is refused (V10OnlySandboxKeyError) and nothing is
// changed.
func MapSandboxNodeToV9(root *yaml.Node) (bool, error) {
	if root == nil || root.Kind != yaml.MappingNode {
		return false, nil
	}
	type move struct {
		at      int
		content []*yaml.Node
	}
	var top *move
	if i := mapKeyIndex(root, SandboxKey); i >= 0 {
		if j := mapKeyIndex(root, LegacySandboxKey); j >= 0 {
			return false, &LegacySandboxConflictError{Old: LegacySandboxKey, New: SandboxKey, Line: root.Content[j].Line}
		}
		value := root.Content[i+1]
		top = &move{at: i}
		if value.Kind == yaml.MappingNode {
			for k := 0; k+1 < len(value.Content); k += 2 {
				name, child := value.Content[k], value.Content[k+1]
				switch {
				case name.Value == "openshell":
					if child.Kind != yaml.MappingNode {
						if child.Tag == "!!null" {
							continue
						}
						return false, &V10OnlySandboxKeyError{Path: SandboxOpenShellKey, Line: name.Line}
					}
					top.content = append(top.content, child.Content...)
				case name.Value == "backend":
					if child.Kind != yaml.ScalarNode || (child.Value != "openshell" && child.Tag != "!!null") {
						return false, &V10OnlySandboxKeyError{Path: SandboxKey + ".backend", Line: name.Line}
					}
				case sandboxSharedKeys[name.Value]:
					top.content = append(top.content, name, child)
				default:
					return false, &V10OnlySandboxKeyError{Path: SandboxKey + "." + name.Value, Line: name.Line}
				}
			}
		}
	}
	var ent *move
	enterprise := v8YAMLMapValue(root, "enterprise")
	if i := mapKeyIndex(enterprise, "sandbox"); i >= 0 {
		if j := mapKeyIndex(enterprise, "openshell"); j >= 0 {
			return false, &LegacySandboxConflictError{Old: LegacyEnterpriseOpenShellKey, New: "enterprise.sandbox", Line: enterprise.Content[j].Line}
		}
		value := enterprise.Content[i+1]
		ent = &move{at: i}
		if value.Kind == yaml.MappingNode {
			for k := 0; k+1 < len(value.Content); k += 2 {
				if value.Content[k].Value != "openshell" {
					return false, &V10OnlySandboxKeyError{Path: "enterprise.sandbox." + value.Content[k].Value, Line: value.Content[k].Line}
				}
				ent.content = []*yaml.Node{value.Content[k], value.Content[k+1]}
			}
		}
	}
	if top != nil {
		root.Content[top.at].Value = LegacySandboxKey
		if value := root.Content[top.at+1]; value.Kind == yaml.MappingNode {
			value.Content = top.content
		}
	}
	if ent != nil {
		if len(ent.content) == 2 {
			enterprise.Content[ent.at], enterprise.Content[ent.at+1] = ent.content[0], ent.content[1]
		} else {
			enterprise.Content = append(enterprise.Content[:ent.at], enterprise.Content[ent.at+2:]...)
		}
	}
	return top != nil || ent != nil, nil
}

// cloneYAMLNode is a deep copy of n.
func cloneYAMLNode(n *yaml.Node) *yaml.Node {
	if n == nil {
		return nil
	}
	c := *n
	c.Content = make([]*yaml.Node, len(n.Content))
	for i, child := range n.Content {
		c.Content[i] = cloneYAMLNode(child)
	}
	return &c
}

// SandboxSection returns a copy of the sandbox block of a parsed root
// mapping in the config_version 10 shape, whatever version the document
// is, or nil when it has none.
func SandboxSection(root *yaml.Node) (*yaml.Node, error) {
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, nil
	}
	key := sandboxSectionKey(root)
	section := v8YAMLMapValue(root, key)
	if section == nil {
		return nil, nil
	}
	if key == SandboxKey {
		return cloneYAMLNode(section), nil
	}
	tmp := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: LegacySandboxKey}, cloneYAMLNode(section)}}
	if _, err := MapLegacySandboxNode(tmp); err != nil {
		return nil, err
	}
	return tmp.Content[1], nil
}

// SandboxSectionFor returns the top-level key and the value that hold
// section (a config_version 10 sandbox block, as SandboxSection returns
// it) in a document of the given config_version.
func SandboxSectionFor(configVersion int, section *yaml.Node) (string, *yaml.Node, error) {
	if configVersion >= ConfigVersionV10 || section == nil {
		return SandboxKey, section, nil
	}
	tmp := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: SandboxKey}, cloneYAMLNode(section)}}
	if _, err := MapSandboxNodeToV9(tmp); err != nil {
		return "", nil, err
	}
	return LegacySandboxKey, tmp.Content[1], nil
}
