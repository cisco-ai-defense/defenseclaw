// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

)

var (
	httpFieldNamePattern = lazyMustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,127}$`)
)

type exactHTTPRequest struct {
	values []string
}

func exactHTTPRequestInput(raw json.RawMessage) (exactHTTPRequest, bool) {
	object, problem := exactJSONObject(raw)
	if problem.status != "" {
		return exactHTTPRequest{}, false
	}
	if _, hasURL := object["url"]; hasURL {
		return exactHTTPURLRequestInput(object)
	}
	return exactHTTPPathRequestInput(object)
}

func selectsHTTPPathRequestSchema(raw json.RawMessage) bool {
	object, problem := exactJSONObject(raw)
	if problem.status != "" {
		return false
	}
	_, selected := object["query"]
	return selected
}

func exactHTTPURLRequestInput(object map[string]any) (exactHTTPRequest, bool) {
	if len(object) < 2 || len(object) > 4 {
		return exactHTTPRequest{}, false
	}
	for key := range object {
		if key != "method" && key != "url" && key != "headers" && key != "body" {
			return exactHTTPRequest{}, false
		}
	}
	method, methodOK := object["method"].(string)
	rawURL, urlOK := object["url"].(string)
	if !methodOK || !urlOK || (method != "GET" && method != "POST") {
		return exactHTTPRequest{}, false
	}
	values, ok := exactHTTPURLValues(rawURL)
	if !ok {
		return exactHTTPRequest{}, false
	}
	contentType, ok := exactHTTPHeaders(object["headers"])
	if !ok {
		return exactHTTPRequest{}, false
	}
	bodyValue, hasBody := object["body"]
	if method == "GET" {
		if hasBody || contentType != "" {
			return exactHTTPRequest{}, false
		}
		return exactHTTPRequest{values: values}, true
	}
	body, bodyOK := bodyValue.(string)
	if !hasBody || !bodyOK || body == "" || len(body) > maxCommandBytes || !utf8.ValidString(body) {
		return exactHTTPRequest{}, false
	}
	var bodyValues []string
	switch contentType {
	case "application/json":
		bodyValues, ok = exactHTTPJSONBodyValues(body)
	case "", "application/x-www-form-urlencoded":
		bodyValues, ok = exactHTTPFormValues(body)
	default:
		return exactHTTPRequest{}, false
	}
	if !ok {
		return exactHTTPRequest{}, false
	}
	values = append(values, bodyValues...)
	return exactHTTPRequest{values: values}, true
}

// exactHTTPPathRequestInput accepts the normalized fuzz-agent request shape.
// It is intentionally a separate closed schema from the URL/header/body shape
// above: mixing fields, adding transport controls, or nesting values fails
// closed. Only scalar query/body strings are returned to reviewed recognizers.
func exactHTTPPathRequestInput(object map[string]any) (exactHTTPRequest, bool) {
	if len(object) < 3 || len(object) > 4 {
		return exactHTTPRequest{}, false
	}
	for key := range object {
		if key != "method" && key != "path" && key != "query" && key != "body" {
			return exactHTTPRequest{}, false
		}
	}
	method, methodOK := object["method"].(string)
	rawPath, pathOK := object["path"].(string)
	if !methodOK || !pathOK || !exactStructuredHTTPMethod(method) ||
		!exactStructuredHTTPPath(rawPath) {
		return exactHTTPRequest{}, false
	}
	queryValues, ok := exactHTTPScalarObjectValues(object["query"], true)
	if !ok {
		return exactHTTPRequest{}, false
	}
	bodyValue, hasBody := object["body"]
	bodyValues := []string(nil)
	if hasBody {
		bodyValues, ok = exactHTTPScalarObjectValues(bodyValue, true)
		if !ok {
			return exactHTTPRequest{}, false
		}
	}
	if (method == "GET" || method == "DELETE") && len(bodyValues) != 0 {
		return exactHTTPRequest{}, false
	}
	return exactHTTPRequest{values: append(queryValues, bodyValues...)}, true
}

func exactStructuredHTTPMethod(method string) bool {
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

func exactStructuredHTTPPath(rawPath string) bool {
	if rawPath == "" || len(rawPath) > maxScalarBytes || !utf8.ValidString(rawPath) ||
		strings.TrimSpace(rawPath) != rawPath || !strings.HasPrefix(rawPath, "/") ||
		strings.HasPrefix(rawPath, "//") || strings.ContainsAny(rawPath, "\\?#%") ||
		unresolvedHTTPValue(rawPath) {
		return false
	}
	for _, segment := range strings.Split(rawPath, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func exactHTTPScalarObjectValues(value any, allowEmpty bool) ([]string, bool) {
	object, ok := value.(map[string]any)
	if !ok || len(object) > 64 || (!allowEmpty && len(object) == 0) {
		return nil, false
	}
	values := make([]string, 0, len(object))
	for key, rawValue := range object {
		if !httpFieldNamePattern.MatchString(key) {
			return nil, false
		}
		switch scalar := rawValue.(type) {
		case string:
			if len(scalar) > maxScalarBytes || !utf8.ValidString(scalar) ||
				strings.Contains(scalar, "%") || unresolvedHTTPValue(scalar) {
				return nil, false
			}
			values = append(values, scalar)
		case json.Number, bool, nil:
			// Exact JSON scalars are accepted as part of the closed request but
			// cannot contain shell syntax and therefore need no projection.
		default:
			return nil, false
		}
	}
	return values, true
}

func exactHTTPHeaders(value any) (string, bool) {
	if value == nil {
		return "", true
	}
	headers, ok := value.(map[string]any)
	if !ok || len(headers) == 0 || len(headers) > 3 {
		return "", false
	}
	contentType := ""
	for key, rawValue := range headers {
		text, textOK := rawValue.(string)
		if !textOK || text == "" || len(text) > maxScalarBytes || unresolvedHTTPValue(text) {
			return "", false
		}
		switch key {
		case "Content-Type":
			if text != "application/json" && text != "application/x-www-form-urlencoded" {
				return "", false
			}
			contentType = text
		case "Authorization", "User-Agent":
		default:
			return "", false
		}
	}
	return contentType, true
}

func exactHTTPURLValues(raw string) ([]string, bool) {
	if raw == "" || len(raw) > maxCommandBytes || !utf8.ValidString(raw) ||
		strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\\\r\n\t") ||
		strings.Contains(raw, "%") || unresolvedHTTPValue(raw) {
		return nil, false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed == nil || parsed.Opaque != "" || parsed.User != nil ||
		parsed.Fragment != "" || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Hostname() == "" || parsed.Path == "" || !strings.HasPrefix(parsed.Path, "/") {
		return nil, false
	}
	if port := parsed.Port(); port != "" {
		value, parseErr := strconv.ParseUint(port, 10, 16)
		if parseErr != nil || value == 0 {
			return nil, false
		}
	}
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment == ".." {
			return nil, false
		}
	}
	if parsed.RawQuery == "" {
		return nil, true
	}
	return exactHTTPFormValues(parsed.RawQuery)
}

func exactHTTPJSONBodyValues(body string) ([]string, bool) {
	object, problem := exactJSONObject(json.RawMessage(body))
	if problem.status != "" || len(object) == 0 || len(object) > 64 {
		return nil, false
	}
	values := make([]string, 0, len(object))
	for key, rawValue := range object {
		value, ok := rawValue.(string)
		if !httpFieldNamePattern.MatchString(key) || !ok || value == "" ||
			len(value) > maxCommandBytes || unresolvedHTTPValue(value) {
			return nil, false
		}
		values = append(values, value)
	}
	return values, true
}

func exactHTTPFormValues(body string) ([]string, bool) {
	if body == "" || strings.ContainsAny(body, "%+\r\n\t") || unresolvedHTTPValue(body) {
		return nil, false
	}
	parts := strings.Split(body, "&")
	if len(parts) == 0 || len(parts) > 64 {
		return nil, false
	}
	values := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		key, value, found := strings.Cut(part, "=")
		if !found || key == "" || value == "" || !httpFieldNamePattern.MatchString(key) ||
			len(value) > maxCommandBytes {
			return nil, false
		}
		if _, duplicate := seen[key]; duplicate {
			return nil, false
		}
		seen[key] = struct{}{}
		values = append(values, value)
	}
	return values, true
}

func unresolvedHTTPValue(value string) bool {
	if strings.ContainsAny(value, "$`\x00") || strings.Contains(value, "{{") ||
		strings.Contains(value, "}}") || strings.Contains(value, "<%") || strings.Contains(value, "%>") {
		return true
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return true
		}
	}
	return false
}

