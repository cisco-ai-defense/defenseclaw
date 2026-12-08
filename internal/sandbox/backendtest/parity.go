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

package backendtest

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// Admitted is how a create request was admitted: the effective policy it
// runs with (pack digest and profile), or the refusal (API code and text).
type Admitted struct {
	PackDigest string
	Profile    string
	Code       string
	Text       string
}

// AdmittedOf is the Admitted of a create's answer.
func AdmittedOf(sb *sandboxapi.Sandbox, err error) Admitted {
	if err != nil {
		if ae := sandboxapi.AsError(err); ae != nil {
			return Admitted{Code: ae.Code, Text: ae.Message}
		}
		return Admitted{Code: sandboxapi.CodeInternal, Text: err.Error()}
	}
	if sb == nil {
		return Admitted{Code: "none"}
	}
	return Admitted{PackDigest: sb.PackDigest, Profile: sb.Profile}
}

// ParityCase is one create request of the parity suite; the backend under
// test fills its name and project.
type ParityCase struct {
	Name    string
	Request sandboxapi.CreateRequest
}

// ParityCases are the create requests every backend admits exactly as the
// shared admission (internal/sandbox/admission) and credential plan
// (internal/sandbox/credplan) do: profiles, flags, an unknown pack and LLM
// credentials the plan refuses.
func ParityCases() []ParityCase {
	return []ParityCase{
		{"default", sandboxapi.CreateRequest{Harness: "claudecode"}},
		{"strict", sandboxapi.CreateRequest{Harness: "claudecode", Profile: "strict"}},
		{"balanced-no-mcp", sandboxapi.CreateRequest{Harness: "claudecode", Profile: "balanced", NoMCP: true}},
		{"open-yolo", sandboxapi.CreateRequest{Harness: "claudecode", Profile: "open", Yolo: true}},
		{"unknown-profile", sandboxapi.CreateRequest{Harness: "claudecode", Profile: "no-such-profile"}},
		{"unknown-pack", sandboxapi.CreateRequest{Harness: "claudecode", Pack: "no-such-pack"}},
		{"llm-unknown-profile", sandboxapi.CreateRequest{Harness: "claudecode",
			LLM: &sandboxapi.LLMCredential{Profile: "no-such-llm", Credentials: map[string]string{"X_API_KEY": "v"}}}},
		{"llm-missing-key", sandboxapi.CreateRequest{Harness: "claudecode",
			LLM: &sandboxapi.LLMCredential{Profile: "defenseclaw-anthropic", Credentials: map[string]string{}}}},
	}
}

// RunParity requires, for every case, that the backend's own create
// (backend) admits it as the shared admission and credential plan do
// (direct). Each backend's tests supply both for its own fake; the
// OpenShell manager runs it today, Strands Box joins in E5.
func RunParity(t *testing.T, cases []ParityCase, backend, direct func(t *testing.T, c ParityCase) Admitted) {
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			want := direct(t, c)
			if got := backend(t, c); got != want {
				t.Fatalf("the backend admitted %+v, the shared admission %+v", got, want)
			}
		})
	}
}
