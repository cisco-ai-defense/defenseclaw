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
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

// A sandboxed Claude Code's model calls go around DefenseClaw's egress
// proxy, and OpenShell's records of them carry no answer, so a model API
// that rejects the sandbox's key was named only when Claude Code gave up
// minutes later and its StopFailure hook arrived (sandbox-visibility
// GAP-0378). Claude Code's own telemetry, which the sandbox exports to the
// ingress, has one api_error log record per failed request, retries
// included: the first one with HTTP 401 tells the manager, so the feed and
// the status name the rejected key within seconds. Only 401 counts: a 403
// can be OpenShell refusing a request that carries a credential placeholder
// (GAP-0354). The body is read, never changed, and passed on as it came.

// sandboxModelAPIErrorEvent is the event.name of Claude Code's log record of
// a failed model API request (claude_code.api_error).
const sandboxModelAPIErrorEvent = "api_error"

// sandboxModelAPIErrorTap hands the manager a rejected model key that a
// claudecode binding's OTLP logs report (OnModelAPIError).
func sandboxModelAPIErrorTap(st *sandboxIngressState, next http.Handler) http.Handler {
	if st == nil || st.onModelAPIError == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route, ok := sandboxIngressRouteFrom(r.Context())
		binding, bound := sandboxauth.FromContext(r.Context())
		if !ok || route != sandboxauth.RouteOTLP || !bound || binding.Connector != "claudecode" || r.Body == nil ||
			!strings.HasSuffix(r.URL.Path, "/v1/logs") || normalizedContentType(r.Header.Get("Content-Type")) != "application/json" {
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeSandboxIngressError(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			writeSandboxIngressError(w, http.StatusBadRequest, "the request body could not be read")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if status := rejectedModelKeyStatus(body, r.Header.Get("Content-Encoding")); status != 0 {
			st.onModelAPIError(SandboxHookDecision{BindingID: binding.ID, SandboxName: binding.SandboxName,
				Connector: binding.Connector, Event: sandboxModelAPIErrorEvent, ModelStatus: status})
		}
		next.ServeHTTP(w, r)
	})
}

// otlpJSONLogs is the part of an OTLP-JSON logs request the tap reads.
type otlpJSONLogs struct {
	ResourceLogs []struct {
		ScopeLogs []struct {
			LogRecords []struct {
				Attributes []struct {
					Key   string `json:"key"`
					Value struct {
						StringValue *string         `json:"stringValue"`
						IntValue    json.RawMessage `json:"intValue"`
					} `json:"value"`
				} `json:"attributes"`
			} `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
}

// rejectedModelKeyStatus is 401 when the OTLP-JSON logs body (identity or
// gzip) holds an api_error record with status_code 401, else 0.
func rejectedModelKeyStatus(body []byte, encoding string) int {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return 0
		}
		decoded, err := io.ReadAll(io.LimitReader(zr, maxMaskDecodedBytes+1))
		if err != nil || len(decoded) > maxMaskDecodedBytes {
			return 0
		}
		body = decoded
	default:
		return 0
	}
	var logs otlpJSONLogs
	if json.Unmarshal(body, &logs) != nil {
		return 0
	}
	for _, rl := range logs.ResourceLogs {
		for _, sl := range rl.ScopeLogs {
			for _, rec := range sl.LogRecords {
				event, status := "", ""
				for _, a := range rec.Attributes {
					value := ""
					if a.Value.StringValue != nil {
						value = *a.Value.StringValue
					} else if len(a.Value.IntValue) > 0 {
						value = strings.Trim(string(a.Value.IntValue), `"`)
					}
					switch a.Key {
					case "event.name":
						event = value
					case "status_code":
						status = value
					}
				}
				if event == sandboxModelAPIErrorEvent {
					if code, err := strconv.Atoi(strings.TrimSpace(status)); err == nil && code == http.StatusUnauthorized {
						return code
					}
				}
			}
		}
	}
	return 0
}
