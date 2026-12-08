// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"gopkg.in/yaml.v3"
)

// settingsReferenceURL is the enterprise settings reference.
const settingsReferenceURL = config.EnterpriseSettingsReferenceURL

var configHeaderPattern = lazyregexp.New(`headers(?:\["([^"]+)"\]|\.([A-Za-z0-9_.-]+))$`)

// plainConfigProblem renders an invalid enum value or an unstored protected
// credential as one plain sentence: the file and line, the field, the value
// and the fix. The raw diagnostic leads with the validator's rule id, a
// JSONPath and the YAML node type ("(received object)"), and for an enum it
// does not show the rejected value (GAP-1944, GAP-1948).
func (e *Env) plainConfigProblem(err error, source string, raw []byte) (string, bool) {
	where := source
	if where == "" {
		where = e.Layout.ConfigPath
	}
	var yamlErr *config.V8YAMLError
	if errors.As(err, &yamlErr) {
		field := configField(yamlErr.Path)
		message := yamlErr.Summary
		switch yamlErr.Code {
		case config.V8YAMLErrorDuplicateKey:
			message = field + " appears twice; merge the definitions into one"
		case config.V8YAMLErrorInvalidUTF8:
			message = "the file is not valid UTF-8; save it as UTF-8"
		case config.V8YAMLErrorVersionUnsupported:
			message = fmt.Sprintf("config_version is not supported by this installation; use config_version %s, or install a matching enterprise package",
				supportedConfigVersionRange())
		case config.V8YAMLErrorVersionRequired, config.V8YAMLErrorVersionInvalid:
			message = fmt.Sprintf("config_version is required; add `config_version: %d` (or `config_version: %d`) as the first line of the file",
				config.ConfigVersionV9, config.MaxSupportedConfigVersion)
		case config.V8YAMLErrorVersionUpgrade:
			message = fmt.Sprintf("the file uses an older config_version; write it in config_version %s format",
				supportedConfigVersionRange())
		case config.V8YAMLErrorLegacyKeyForbidden:
			message = field + " is a retired key; remove or migrate it in the administrator's config"
		default:
			if yamlErr.Action != "" {
				message += "; " + yamlErr.Action
			}
		}
		return fmt.Sprintf("%s%s: %s", where, lineSuffix(yamlErr.Line), strings.TrimRight(message, ". ")), true
	}
	var schemaErr *config.V8SchemaError
	if errors.As(err, &schemaErr) && schemaErr.Keyword == "enum" && strings.HasPrefix(schemaErr.Expected, "one of ") {
		names, ok := schemaErr.EnumChoices()
		if !ok {
			return "", false
		}
		if schemaErr.Path == "$.deployment_mode" {
			names = []string{"managed_enterprise"}
		}
		is := "is not an allowed value"
		if value, ok := yamlScalarAt(raw, schemaErr.Line, schemaErr.Column); ok {
			is = fmt.Sprintf("is %q", value)
		}
		return fmt.Sprintf("%s%s: %s %s; allowed values: %s. The settings reference: %s",
			where, lineSuffix(schemaErr.Line), configField(schemaErr.Path), is, strings.Join(names, ", "), settingsReferenceURL), true
	}
	if errors.As(err, &schemaErr) {
		field := configField(schemaErr.Path)
		reason := "has an invalid value"
		if schemaErr.Keyword == "additionalProperties" {
			reason = "is an unknown setting"
			if retired, ok := schemaErr.RetiredKeyMessage(); ok {
				return fmt.Sprintf("%s%s: %s. The settings reference: %s", where, lineSuffix(schemaErr.Line), retired, settingsReferenceURL), true
			}
		} else if schemaErr.Keyword == "pattern" {
			switch {
			case strings.HasSuffix(field, ".rule_pack"), strings.Contains(field, ".custom_packs.") && !strings.HasSuffix(field, ".digest"):
				reason = "must start with a lowercase letter or digit and use only lowercase letters, digits, - or _ (at most 64 characters)"
			case strings.HasSuffix(field, ".digest"):
				reason = "must be sha256: followed by 64 lowercase hexadecimal characters"
			case strings.HasSuffix(field, ".block_at"), strings.HasSuffix(field, ".alert_at"):
				reason = "must be one of CRITICAL, HIGH, MEDIUM, LOW"
			case strings.HasPrefix(schemaErr.Expected, "an agent identity"), strings.HasPrefix(schemaErr.Expected, "one of "):
				// The assignment, the value and the form (GAP-0829), or the
				// words a severity takes (GAP-0760).
				reason = "must be " + schemaErr.Expected
				if value, ok := yamlScalarAt(raw, schemaErr.Line, schemaErr.Column); ok {
					reason = fmt.Sprintf("is %q; it must be %s", value, schemaErr.Expected)
				}
			case strings.HasSuffix(field, "openshell.trusted_ca_bundle"): // the config_version 9 and 10 paths both end so
				// The managed rule (config.validateManagedTrustedCABundle),
				// not the per-user ~/ form the schema also allows (rel-1-0-4 GAP-0590).
				reason = "must be an absolute path: a managed configuration needs an absolute path to an administrator-owned file"
			case schemaErr.Expected != "" && schemaErr.Expected != "a value matching the schema-declared pattern":
				reason = "must be " + schemaErr.Expected
			default:
				reason = "does not match the setting's required format"
			}
		} else if schemaErr.Keyword == "not" && strings.HasPrefix(schemaErr.Expected, "either ") {
			// Two fields that exclude each other (GAP-0940).
			if name, ok := yamlMappingNameAt(raw, schemaErr.Line, schemaErr.Column); ok {
				field = fmt.Sprintf("%s (destination %q)", field, name)
			}
			reason = "sets both; set " + schemaErr.Expected
		} else if schemaErr.Keyword == "required" && len(schemaErr.Missing) > 0 {
			// The key that is missing, and what it takes (GAP-0498).
			reason = fmt.Sprintf("is missing %s (required)", strings.Join(schemaErr.Missing, ", "))
			if _, takes, ok := strings.Cut(schemaErr.Expected, ": "); ok && len(schemaErr.Missing) == 1 {
				reason += fmt.Sprintf("; add %s: %s", schemaErr.Missing[0], takes)
			}
		} else if schemaErr.Expected != "" {
			reason = "must be " + schemaErr.Expected
		}
		return fmt.Sprintf("%s%s: %s %s. The settings reference: %s", where, lineSuffix(schemaErr.Line), field, reason, settingsReferenceURL), true
	}
	var secretErr *config.V8SecretReferenceError
	var semanticErr *config.V8SemanticError
	if errors.As(err, &secretErr) && secretErr.Credential && errors.As(err, &semanticErr) {
		name := secretErr.Reference
		subject := "the field " + configField(secretErr.Path)
		if match := configHeaderPattern.FindStringSubmatch(secretErr.Path); match != nil {
			subject = "the header " + match[1] + match[2]
			if secretErr.Destination != "" {
				subject = fmt.Sprintf("the %s destination's header %s", secretErr.Destination, match[1]+match[2])
			}
		}
		state := "which is not stored"
		if _, statErr := os.Lstat(e.P(filepath.Join(e.Layout.SecretsDir, name))); statErr == nil {
			state = "which is stored but failed the permission check (it must be a regular root-owned file only root can read)"
		}
		// secret set refuses without a value source (GAP-2241).
		store := "`printf '%s' \"$VALUE\" | " + filepath.Join(e.Layout.BinDir, binGateway) + " enterprise secret set --name " + name +
			" --from-stdin` (or --from-file <root-only file>)"
		return fmt.Sprintf("%s%s: %s uses protected credential %q, %s; store it with %s, or remove the reference",
			where, lineSuffix(semanticErr.Line), subject, name, state, store), true
	}
	if errors.As(err, &semanticErr) {
		reason := strings.TrimRight(semanticErr.Summary, ". ")
		if semanticErr.Action != "" && !strings.Contains(semanticErr.Action, "defenseclaw config reference") {
			reason += "; " + strings.TrimRight(semanticErr.Action, ". ")
		}
		return fmt.Sprintf("%s%s: %s: %s. The settings reference: %s", where, lineSuffix(semanticErr.Line), configField(semanticErr.Path), reason, settingsReferenceURL), true
	}
	return "", false
}

// supportedConfigVersionRange describes the supported administrator
// config_version range (for example "9 or 10") so version error messages stay
// aligned with config.MaxSupportedConfigVersion.
func supportedConfigVersionRange() string {
	if config.MaxSupportedConfigVersion <= config.ConfigVersionV9 {
		return fmt.Sprintf("%d", config.ConfigVersionV9)
	}
	if config.MaxSupportedConfigVersion == config.ConfigVersionV9+1 {
		return fmt.Sprintf("%d or %d", config.ConfigVersionV9, config.MaxSupportedConfigVersion)
	}
	return fmt.Sprintf("%d-%d", config.ConfigVersionV9, config.MaxSupportedConfigVersion)
}

// PlainConfigRefusal is plainConfigProblem for `config validate` on a
// managed host, so it words a refusal the way ensure does (GAP-0087).
func (e *Env) PlainConfigRefusal(err error, source string, raw []byte) (string, bool) {
	return e.plainConfigProblem(err, source, raw)
}

var errManagedEnvReference = errors.New("an observability destination reads a secret from an environment variable")

// managedEnvReferenceProblem refuses a destination secret read from an
// environment variable whether or not it is set: the lifecycle writes each
// service environment itself, so the gateway never sees one. With the
// variable set in the shell that ran ensure the config passed, was applied,
// and the gateway failed to start into a rollback; unset, the refusal gave
// per-user advice (GAP-0939).
func (e *Env) managedEnvReferenceProblem(raw []byte, source string) (string, bool) {
	where := source
	if where == "" {
		where = e.Layout.ConfigPath
	}
	store := "with `" + filepath.Join(e.Layout.BinDir, binGateway) + " enterprise secret set --name <name> --from-stdin`"
	return config.ScanManagedEnvSecretReferences(raw).Refusal(where, store, settingsReferenceURL)
}

func lineSuffix(line int) string {
	if line <= 0 {
		return ""
	}
	return fmt.Sprintf(" line %d", line)
}

func configField(path string) string {
	field := strings.TrimPrefix(strings.TrimPrefix(path, "$"), ".")
	if field == "" {
		return "the document"
	}
	return field
}

// yamlMappingNameAt returns the name: of the mapping at line:column of raw
// (a destination), at most 60 bytes.
func yamlMappingNameAt(raw []byte, line, column int) (string, bool) {
	if line <= 0 || column <= 0 {
		return "", false
	}
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil {
		return "", false
	}
	var name string
	var walk func(*yaml.Node) bool
	walk = func(node *yaml.Node) bool {
		if node == nil {
			return false
		}
		if node.Kind == yaml.MappingNode && node.Line == line && node.Column == column {
			for index := 0; index+1 < len(node.Content); index += 2 {
				if key, value := node.Content[index], node.Content[index+1]; key.Value == "name" && value.Kind == yaml.ScalarNode {
					name = value.Value
				}
			}
			return true
		}
		for _, child := range node.Content {
			if walk(child) {
				return true
			}
		}
		return false
	}
	if !walk(&doc) || name == "" {
		return "", false
	}
	if len(name) > 60 {
		name = strings.ToValidUTF8(name[:57], "") + "..."
	}
	return name, true
}

// yamlScalarAt returns the scalar at line:column of raw, at most 60 bytes.
func yamlScalarAt(raw []byte, line, column int) (string, bool) {
	if line <= 0 || column <= 0 {
		return "", false
	}
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil {
		return "", false
	}
	var found *yaml.Node
	var walk func(*yaml.Node)
	walk = func(node *yaml.Node) {
		if node == nil || found != nil {
			return
		}
		if node.Kind == yaml.ScalarNode && node.Line == line && node.Column == column {
			found = node
			return
		}
		for _, child := range node.Content {
			walk(child)
		}
	}
	walk(&doc)
	if found == nil {
		return "", false
	}
	value := found.Value
	if len(value) > 60 {
		value = strings.ToValidUTF8(value[:57], "") + "..."
	}
	return value, true
}
