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

package rulepackcheck

import "sync"

// SemanticProtoPackage is the protobuf package prefix of semanticpb.Facts.
const SemanticProtoPackage = "defenseclaw.guardrail.semantic.v1"

// SemanticLimits mirror internal/guardrail/semantic/limits.go.
const (
	MaxCatalogRules                    = 256
	MaxEnabledCatalogStaticCost uint64 = 32_000_000

	maxExpressionBytes           = 16 << 10
	maxExpressionRunes           = 16 << 10
	maxParserRecursion           = 64
	maxExpressionNodes           = 4096
	maxExpressionDepth           = 64
	maxComprehensionDepth        = 2
	maxSemanticRegexBytes        = 512
	maxRuleStaticCost     uint64 = 6_000_000

	maxScalarBytes          = 4096
	maxArgvItems            = 256
	maxCommands             = 128
	maxArgumentsPerCommand  = 256
	maxOperationsPerCommand = 30
	maxRedirectsPerCommand  = 256
	maxWrappersPerCommand   = 4
	maxPaths                = 256
	maxNetwork              = 128
	maxKube                 = 32
	maxDataFlows            = 256
	maxArtifacts            = 64
	maxArchiveLineages      = 64
	maxIssues               = 8
	maxEffects              = 256
	maxEffectReasons        = 8
	maxEffectSources        = 16
	maxProtectedMatches     = 16
	maxSQLFacts             = 16
	maxSQLFactValues        = 4096
)

// SemanticFieldKind describes a protobuf field kind in semanticpb.Facts.
type SemanticFieldKind uint8

const (
	KindBool SemanticFieldKind = iota + 1
	KindInt64
	KindString
	KindEnum
	KindMessage
)

// SemanticField describes one field of a semanticpb message.
type SemanticField struct {
	Name     string
	Kind     SemanticFieldKind
	TypeName string // unqualified message or enum name when Kind is KindMessage or KindEnum
	Repeated bool
}

// SemanticSizeBound mirrors internal/guardrail/semantic/cost.go.
type SemanticSizeBound struct {
	Path string
	Max  uint64
}

type semanticSchemaData struct {
	messages      map[string]map[string]SemanticField
	enums         map[string]map[string]struct{}
	enumConstants map[string]string // "defenseclaw.guardrail.semantic.v1.Enum.VAL" -> "Enum"
	sizeBounds    map[string]uint64
}

var semanticSchemaOnce = sync.OnceValue(buildSemanticSchema)

// SemanticMessages returns a copy of the closed message schema used by the
// lightweight validator so internal/guardrail/semantic tests can assert
// exact parity with semanticpb.File_facts_proto.
func SemanticMessages() map[string]map[string]SemanticField {
	src := semanticSchemaOnce().messages
	out := make(map[string]map[string]SemanticField, len(src))
	for msg, fields := range src {
		cp := make(map[string]SemanticField, len(fields))
		for k, v := range fields {
			cp[k] = v
		}
		out[msg] = cp
	}
	return out
}

// SemanticEnums returns a copy of the closed enum schema used by the
// lightweight validator so internal/guardrail/semantic tests can assert
// exact parity with semanticpb.File_facts_proto.
func SemanticEnums() map[string]map[string]struct{} {
	src := semanticSchemaOnce().enums
	out := make(map[string]map[string]struct{}, len(src))
	for enumName, vals := range src {
		cp := make(map[string]struct{}, len(vals))
		for k := range vals {
			cp[k] = struct{}{}
		}
		out[enumName] = cp
	}
	return out
}

// SemanticSizeBounds returns a copy of the cost size bounds table.
func SemanticSizeBounds() map[string]uint64 {
	src := semanticSchemaOnce().sizeBounds
	out := make(map[string]uint64, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func buildSemanticSchema() *semanticSchemaData {
	rawMessages := map[string][]SemanticField{
		"Facts": {
			{Name: "tool", Kind: KindString},
			{Name: "cwd", Kind: KindString},
			{Name: "active_home", Kind: KindString},
			{Name: "parse", Kind: KindMessage, TypeName: "ParseResult"},
			{Name: "commands", Kind: KindMessage, TypeName: "CommandFact", Repeated: true},
			{Name: "paths", Kind: KindMessage, TypeName: "PathFact", Repeated: true},
			{Name: "network", Kind: KindMessage, TypeName: "NetworkFact", Repeated: true},
			{Name: "data_flows", Kind: KindMessage, TypeName: "DataFlowFact", Repeated: true},
			{Name: "artifacts", Kind: KindMessage, TypeName: "ArtifactFact", Repeated: true},
			{Name: "archive_lineages", Kind: KindMessage, TypeName: "ArchiveArtifactLineage", Repeated: true},
			{Name: "effects", Kind: KindMessage, TypeName: "EffectFact", Repeated: true},
			{Name: "kube", Kind: KindMessage, TypeName: "KubeFact", Repeated: true},
			{Name: "sql_facts", Kind: KindMessage, TypeName: "SQLFact", Repeated: true},
		},
		"SQLFact": {
			{Name: "verbs", Kind: KindString, Repeated: true},
			{Name: "tables", Kind: KindString, Repeated: true},
			{Name: "functions", Kind: KindString, Repeated: true},
			{Name: "database", Kind: KindString},
			{Name: "statement_count", Kind: KindInt64},
		},
		"EffectFact": {
			{Name: "index", Kind: KindInt64},
			{Name: "kind", Kind: KindString},
			{Name: "target", Kind: KindMessage, TypeName: "EffectTarget"},
			{Name: "target_state", Kind: KindString},
			{Name: "role_state", Kind: KindString},
			{Name: "reasons", Kind: KindString, Repeated: true},
			{Name: "reason", Kind: KindString},
			{Name: "data_kind", Kind: KindString},
			{Name: "sources", Kind: KindMessage, TypeName: "EffectSource", Repeated: true},
			{Name: "origin", Kind: KindMessage, TypeName: "EffectOrigin"},
			{Name: "cond", Kind: KindBool},
		},
		"EffectTarget": {
			{Name: "type", Kind: KindString},
			{Name: "path", Kind: KindString},
			{Name: "glob", Kind: KindString},
			{Name: "url", Kind: KindString},
			{Name: "scheme", Kind: KindString},
			{Name: "host", Kind: KindString},
			{Name: "port", Kind: KindInt64},
			{Name: "scope", Kind: KindString},
			{Name: "link", Kind: KindString},
			{Name: "key", Kind: KindString},
			{Name: "flavor", Kind: KindString},
			{Name: "protected", Kind: KindMessage, TypeName: "ProtectedMatch", Repeated: true},
			{Name: "agent_created", Kind: KindBool},
		},
		"ProtectedMatch": {
			{Name: "set", Kind: KindString},
			{Name: "state", Kind: KindString},
			{Name: "reason", Kind: KindString},
		},
		"EffectSource": {
			{Name: "kind", Kind: KindString},
			{Name: "effect", Kind: KindInt64},
			{Name: "path", Kind: KindString},
			{Name: "variable", Kind: KindString},
		},
		"EffectOrigin": {
			{Name: "surface", Kind: KindString},
			{Name: "dialect", Kind: KindString},
			{Name: "command", Kind: KindInt64},
			{Name: "program", Kind: KindString},
			{Name: "wrappers", Kind: KindString, Repeated: true},
			{Name: "depth", Kind: KindInt64},
		},
		"ParseResult": {
			{Name: "status", Kind: KindEnum, TypeName: "ParseStatus"},
			{Name: "dialect", Kind: KindEnum, TypeName: "Dialect"},
			{Name: "issues", Kind: KindEnum, TypeName: "IssueCode", Repeated: true},
		},
		"CommandFact": {
			{Name: "id", Kind: KindInt64},
			{Name: "parent_command_id", Kind: KindInt64},
			{Name: "pipeline_id", Kind: KindInt64},
			{Name: "kind", Kind: KindEnum, TypeName: "CommandKind"},
			{Name: "dialect", Kind: KindEnum, TypeName: "Dialect"},
			{Name: "effect", Kind: KindEnum, TypeName: "CommandEffect"},
			{Name: "executable", Kind: KindString},
			{Name: "program", Kind: KindString},
			{Name: "argv", Kind: KindString, Repeated: true},
			{Name: "arguments", Kind: KindMessage, TypeName: "ArgumentFact", Repeated: true},
			{Name: "argv_complete", Kind: KindBool},
			{Name: "operations", Kind: KindEnum, TypeName: "OperationKind", Repeated: true},
			{Name: "redirects", Kind: KindMessage, TypeName: "RedirectFact", Repeated: true},
			{Name: "wrappers", Kind: KindMessage, TypeName: "WrapperFact", Repeated: true},
		},
		"ArgumentFact": {
			{Name: "value", Kind: KindString},
			{Name: "quote", Kind: KindEnum, TypeName: "QuoteKind"},
			{Name: "expands", Kind: KindBool},
		},
		"RedirectFact": {
			{Name: "fd", Kind: KindInt64},
			{Name: "access", Kind: KindEnum, TypeName: "PathAccess"},
			{Name: "target", Kind: KindString},
			{Name: "expands", Kind: KindBool},
		},
		"WrapperFact": {
			{Name: "executable", Kind: KindString},
			{Name: "argv", Kind: KindString, Repeated: true},
		},
		"PathFact": {
			{Name: "command_id", Kind: KindInt64},
			{Name: "access", Kind: KindEnum, TypeName: "PathAccess"},
			{Name: "flavor", Kind: KindEnum, TypeName: "PathFlavor"},
			{Name: "value", Kind: KindString},
			{Name: "normalized", Kind: KindString},
			{Name: "absolute", Kind: KindBool},
			{Name: "resolved", Kind: KindString},
		},
		"NetworkFact": {
			{Name: "command_id", Kind: KindInt64},
			{Name: "action", Kind: KindEnum, TypeName: "NetworkAction"},
			{Name: "scheme", Kind: KindString},
			{Name: "host", Kind: KindString},
			{Name: "port", Kind: KindInt64},
			{Name: "normalized_host", Kind: KindString},
			{Name: "scope", Kind: KindEnum, TypeName: "NetworkScope"},
			{Name: "target_kind", Kind: KindEnum, TypeName: "NetworkTargetKind"},
			{Name: "prefix_length", Kind: KindInt64},
		},
		"DataFlowFact": {
			{Name: "from_command_id", Kind: KindInt64},
			{Name: "to_command_id", Kind: KindInt64},
			{Name: "from", Kind: KindEnum, TypeName: "DataKind"},
			{Name: "to", Kind: KindEnum, TypeName: "DataKind"},
		},
		"ArtifactFact": {
			{Name: "command_id", Kind: KindInt64},
			{Name: "role", Kind: KindEnum, TypeName: "ArtifactRole"},
			{Name: "kind", Kind: KindEnum, TypeName: "ArtifactKind"},
			{Name: "value", Kind: KindString},
			{Name: "normalized", Kind: KindString},
			{Name: "absolute", Kind: KindBool},
			{Name: "resolved", Kind: KindString},
			{Name: "identity", Kind: KindString},
		},
		"ArchiveArtifactLineage": {
			{Name: "identity", Kind: KindString},
			{Name: "produced_by", Kind: KindInt64},
			{Name: "consumed_by", Kind: KindInt64},
			{Name: "normalized", Kind: KindString},
			{Name: "authoritative", Kind: KindBool},
		},
		"KubeFact": {
			{Name: "command_id", Kind: KindInt64},
			{Name: "source", Kind: KindString},
			{Name: "verb", Kind: KindString},
			{Name: "group", Kind: KindString},
			{Name: "version", Kind: KindString},
			{Name: "resource", Kind: KindString},
			{Name: "subresource", Kind: KindString},
			{Name: "namespace", Kind: KindString},
			{Name: "name", Kind: KindString},
			{Name: "all_namespaces", Kind: KindBool},
			{Name: "stdin", Kind: KindBool},
			{Name: "tty", Kind: KindBool},
			{Name: "command", Kind: KindBool},
			{Name: "label_selector", Kind: KindBool},
			{Name: "reveals_content", Kind: KindBool},
			{Name: "unknown", Kind: KindBool},
		},
	}

	rawEnums := map[string][]string{
		"ParseStatus": {
			"PARSE_STATUS_UNSPECIFIED",
			"PARSE_STATUS_NOT_APPLICABLE",
			"PARSE_STATUS_COMPLETE",
			"PARSE_STATUS_PARTIAL",
			"PARSE_STATUS_UNSUPPORTED",
			"PARSE_STATUS_INVALID",
			"PARSE_STATUS_LIMIT_EXCEEDED",
			"PARSE_STATUS_AMBIGUOUS",
		},
		"Dialect": {
			"DIALECT_UNSPECIFIED",
			"DIALECT_NONE",
			"DIALECT_ARGV",
			"DIALECT_POSIX",
			"DIALECT_POWERSHELL",
			"DIALECT_CMD",
			"DIALECT_MIXED",
		},
		"IssueCode": {
			"ISSUE_CODE_UNSPECIFIED",
			"ISSUE_CODE_INVALID_JSON",
			"ISSUE_CODE_INVALID_UTF8",
			"ISSUE_CODE_INVALID_SYNTAX",
			"ISSUE_CODE_DYNAMIC_WORD",
			"ISSUE_CODE_UNSUPPORTED_CONSTRUCT",
			"ISSUE_CODE_UNKNOWN_OPERAND_GRAMMAR",
			"ISSUE_CODE_CONFLICTING_SOURCES",
			"ISSUE_CODE_INPUT_LIMIT",
			"ISSUE_CODE_NODE_LIMIT",
			"ISSUE_CODE_DEPTH_LIMIT",
			"ISSUE_CODE_FACT_LIMIT",
			"ISSUE_CODE_WRAPPER_LIMIT",
			"ISSUE_CODE_DUPLICATE_JSON_KEY",
			"ISSUE_CODE_INTERNAL_PARSER_FAILURE",
		},
		"CommandKind": {
			"COMMAND_KIND_UNSPECIFIED",
			"COMMAND_KIND_PROCESS",
			"COMMAND_KIND_SHELL_REDIRECT",
		},
		"CommandEffect": {
			"COMMAND_EFFECT_UNSPECIFIED",
			"COMMAND_EFFECT_EXECUTE",
			"COMMAND_EFFECT_PREVIEW",
			"COMMAND_EFFECT_UNCERTAIN",
		},
		"QuoteKind": {
			"QUOTE_KIND_UNSPECIFIED",
			"QUOTE_KIND_NONE",
			"QUOTE_KIND_SINGLE",
			"QUOTE_KIND_DOUBLE",
			"QUOTE_KIND_MIXED",
		},
		"OperationKind": {
			"OPERATION_KIND_UNSPECIFIED",
			"OPERATION_KIND_EXECUTE",
			"OPERATION_KIND_READ",
			"OPERATION_KIND_WRITE",
			"OPERATION_KIND_APPEND",
			"OPERATION_KIND_DELETE",
			"OPERATION_KIND_COPY",
			"OPERATION_KIND_MOVE",
			"OPERATION_KIND_LIST",
			"OPERATION_KIND_SEARCH",
			"OPERATION_KIND_FETCH",
			"OPERATION_KIND_UPLOAD",
			"OPERATION_KIND_CONNECT",
			"OPERATION_KIND_LISTEN",
			"OPERATION_KIND_TUNNEL",
			"OPERATION_KIND_NETWORK_SCAN",
			"OPERATION_KIND_DECODE",
			"OPERATION_KIND_PROCESS_KILL",
			"OPERATION_KIND_DISK_WRITE",
			"OPERATION_KIND_PRIVILEGE",
			"OPERATION_KIND_PERMISSION_CHANGE",
			"OPERATION_KIND_CONFIG_CHANGE",
			"OPERATION_KIND_ACCOUNT_CHANGE",
			"OPERATION_KIND_SCHEDULE",
			"OPERATION_KIND_CONTAINER_RUN",
			"OPERATION_KIND_WORKLOAD_EXEC",
			"OPERATION_KIND_NAMESPACE_ENTER",
			"OPERATION_KIND_ROOT_CHANGE",
			"OPERATION_KIND_ENVIRONMENT_READ",
			"OPERATION_KIND_CREDENTIAL_READ",
			"OPERATION_KIND_POLICY_BYPASS",
		},
		"PathAccess": {
			"PATH_ACCESS_UNSPECIFIED",
			"PATH_ACCESS_READ",
			"PATH_ACCESS_WRITE",
			"PATH_ACCESS_APPEND",
			"PATH_ACCESS_DELETE",
			"PATH_ACCESS_EXECUTE",
			"PATH_ACCESS_LIST",
			"PATH_ACCESS_METADATA",
			"PATH_ACCESS_CONNECT",
		},
		"PathFlavor": {
			"PATH_FLAVOR_UNSPECIFIED",
			"PATH_FLAVOR_UNKNOWN",
			"PATH_FLAVOR_POSIX",
			"PATH_FLAVOR_WINDOWS",
			"PATH_FLAVOR_DEVICE",
			"PATH_FLAVOR_REGISTRY",
		},
		"NetworkScope": {
			"NETWORK_SCOPE_UNSPECIFIED",
			"NETWORK_SCOPE_UNKNOWN",
			"NETWORK_SCOPE_LOOPBACK",
			"NETWORK_SCOPE_LINK_LOCAL",
			"NETWORK_SCOPE_PRIVATE",
			"NETWORK_SCOPE_PUBLIC",
		},
		"NetworkTargetKind": {
			"NETWORK_TARGET_KIND_UNSPECIFIED",
			"NETWORK_TARGET_KIND_UNKNOWN",
			"NETWORK_TARGET_KIND_SINGLE_HOST",
			"NETWORK_TARGET_KIND_SINGLE_ADDRESS_CIDR",
			"NETWORK_TARGET_KIND_MULTI_ADDRESS_CIDR",
			"NETWORK_TARGET_KIND_RANGE",
			"NETWORK_TARGET_KIND_LIST",
			"NETWORK_TARGET_KIND_GENERATED",
		},
		"NetworkAction": {
			"NETWORK_ACTION_UNSPECIFIED",
			"NETWORK_ACTION_CONNECT",
			"NETWORK_ACTION_LISTEN",
			"NETWORK_ACTION_DOWNLOAD",
			"NETWORK_ACTION_UPLOAD",
			"NETWORK_ACTION_DNS",
			"NETWORK_ACTION_TUNNEL",
			"NETWORK_ACTION_SCAN",
		},
		"DataKind": {
			"DATA_KIND_UNSPECIFIED",
			"DATA_KIND_STDIN",
			"DATA_KIND_STDOUT",
			"DATA_KIND_FILE",
			"DATA_KIND_NETWORK",
			"DATA_KIND_PROCESS",
		},
		"ArtifactRole": {
			"ARTIFACT_ROLE_UNSPECIFIED",
			"ARTIFACT_ROLE_PRODUCE",
			"ARTIFACT_ROLE_CONSUME",
		},
		"ArtifactKind": {
			"ARTIFACT_KIND_UNSPECIFIED",
			"ARTIFACT_KIND_ARCHIVE",
		},
	}

	messages := make(map[string]map[string]SemanticField, len(rawMessages))
	for msgName, fields := range rawMessages {
		m := make(map[string]SemanticField, len(fields))
		for _, f := range fields {
			m[f.Name] = f
		}
		messages[msgName] = m
	}

	enums := make(map[string]map[string]struct{}, len(rawEnums))
	enumConstants := make(map[string]string, 128)
	for enumName, vals := range rawEnums {
		m := make(map[string]struct{}, len(vals))
		for _, v := range vals {
			m[v] = struct{}{}
			enumConstants[SemanticProtoPackage+"."+enumName+"."+v] = enumName
		}
		enums[enumName] = m
	}

	sizeBounds := map[string]uint64{
		"f.tool":                                        maxScalarBytes,
		"f.cwd":                                         maxScalarBytes,
		"f.active_home":                                 maxScalarBytes,
		"f.parse.issues":                                maxIssues,
		"f.commands":                                    maxCommands,
		"f.sql_facts":                                   maxSQLFacts,
		"f.sql_facts.@items.verbs":                      maxSQLFactValues,
		"f.sql_facts.@items.verbs.@items":               maxScalarBytes,
		"f.sql_facts.@items.tables":                     maxSQLFactValues,
		"f.sql_facts.@items.tables.@items":              maxScalarBytes,
		"f.sql_facts.@items.functions":                  maxSQLFactValues,
		"f.sql_facts.@items.functions.@items":           maxScalarBytes,
		"f.sql_facts.@items.database":                   maxScalarBytes,
		"f.commands.@items.executable":                  maxScalarBytes,
		"f.commands.@items.program":                     maxScalarBytes,
		"f.commands.@items.argv":                        maxArgvItems,
		"f.commands.@items.argv.@items":                 maxScalarBytes,
		"f.commands.@items.arguments":                   maxArgumentsPerCommand,
		"f.commands.@items.arguments.@items.value":      maxScalarBytes,
		"f.commands.@items.operations":                  maxOperationsPerCommand,
		"f.commands.@items.redirects":                   maxRedirectsPerCommand,
		"f.commands.@items.redirects.@items.target":     maxScalarBytes,
		"f.commands.@items.wrappers":                    maxWrappersPerCommand,
		"f.commands.@items.wrappers.@items.executable":  maxScalarBytes,
		"f.commands.@items.wrappers.@items.argv":        maxArgvItems,
		"f.commands.@items.wrappers.@items.argv.@items": maxScalarBytes,
		"f.paths":                                         maxPaths,
		"f.paths.@items.value":                            maxScalarBytes,
		"f.paths.@items.normalized":                       maxScalarBytes,
		"f.paths.@items.resolved":                         maxScalarBytes,
		"f.network":                                       maxNetwork,
		"f.network.@items.scheme":                         maxScalarBytes,
		"f.network.@items.host":                           maxScalarBytes,
		"f.network.@items.normalized_host":                maxScalarBytes,
		"f.kube":                                          maxKube,
		"f.kube.@items.source":                            maxScalarBytes,
		"f.kube.@items.verb":                              maxScalarBytes,
		"f.kube.@items.group":                             maxScalarBytes,
		"f.kube.@items.version":                           maxScalarBytes,
		"f.kube.@items.resource":                          maxScalarBytes,
		"f.kube.@items.subresource":                       maxScalarBytes,
		"f.kube.@items.namespace":                         maxScalarBytes,
		"f.kube.@items.name":                              maxScalarBytes,
		"f.data_flows":                                    maxDataFlows,
		"f.artifacts":                                     maxArtifacts,
		"f.artifacts.@items.value":                        maxScalarBytes,
		"f.artifacts.@items.normalized":                   maxScalarBytes,
		"f.artifacts.@items.resolved":                     maxScalarBytes,
		"f.artifacts.@items.identity":                     maxScalarBytes,
		"f.archive_lineages":                              maxArchiveLineages,
		"f.archive_lineages.@items.identity":              maxScalarBytes,
		"f.archive_lineages.@items.normalized":            maxScalarBytes,
		"f.effects":                                       maxEffects,
		"f.effects.@items.kind":                           maxScalarBytes,
		"f.effects.@items.target_state":                   maxScalarBytes,
		"f.effects.@items.role_state":                     maxScalarBytes,
		"f.effects.@items.reason":                         maxScalarBytes,
		"f.effects.@items.reasons":                        maxEffectReasons,
		"f.effects.@items.reasons.@items":                 maxScalarBytes,
		"f.effects.@items.data_kind":                      maxScalarBytes,
		"f.effects.@items.sources":                        maxEffectSources,
		"f.effects.@items.sources.@items.path":            maxScalarBytes,
		"f.effects.@items.origin.program":                 maxScalarBytes,
		"f.effects.@items.origin.wrappers":                maxWrappersPerCommand,
		"f.effects.@items.origin.wrappers.@items":         maxScalarBytes,
		"f.effects.@items.target.type":                    maxScalarBytes,
		"f.effects.@items.target.path":                    maxScalarBytes,
		"f.effects.@items.target.glob":                    maxScalarBytes,
		"f.effects.@items.target.url":                     maxScalarBytes,
		"f.effects.@items.target.host":                    maxScalarBytes,
		"f.effects.@items.target.key":                     maxScalarBytes,
		"f.effects.@items.target.protected":               maxProtectedMatches,
		"f.effects.@items.target.scheme":                  maxScalarBytes,
		"f.effects.@items.target.scope":                   maxScalarBytes,
		"f.effects.@items.target.link":                    maxScalarBytes,
		"f.effects.@items.target.flavor":                  maxScalarBytes,
		"f.effects.@items.target.protected.@items.set":    maxScalarBytes,
		"f.effects.@items.target.protected.@items.state":  maxScalarBytes,
		"f.effects.@items.target.protected.@items.reason": maxScalarBytes,
		"f.effects.@items.sources.@items.kind":            maxScalarBytes,
		"f.effects.@items.sources.@items.variable":        maxScalarBytes,
		"f.effects.@items.origin.surface":                 maxScalarBytes,
		"f.effects.@items.origin.dialect":                 maxScalarBytes,
	}

	return &semanticSchemaData{
		messages:      messages,
		enums:         enums,
		enumConstants: enumConstants,
		sizeBounds:    sizeBounds,
	}
}
