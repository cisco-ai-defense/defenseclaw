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

//go:build !windows

package manager

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestHostMintedBedrockSurvivesSandboxRecord(t *testing.T) {
	e := newEnv(t, nil)
	e.run()
	sb := e.create(sandboxapi.CreateRequest{Name: "bedrock-minted", LLM: &sandboxapi.LLMCredential{
		Profile: profiles.ClaudeBedrockMantleID, BedrockRegion: "us-east-1", HostMintedBedrock: true,
		Credentials: map[string]string{"ANTHROPIC_API_KEY": "test-bedrock-key"},
	}})
	if !sb.Launch.HostMintedBedrock || !e.get(sb.Name).Launch.HostMintedBedrock {
		t.Fatalf("sandbox lost host mint choice: %+v", sb.Launch)
	}
	updated, err := e.m.Start(t.Context(), sb.Name, sandboxapi.StartRequest{RefreshOnly: true, LLM: &sandboxapi.LLMCredential{
		Profile: profiles.ClaudeBedrockMantleID, BedrockRegion: "us-east-1", HostMintedBedrock: true,
		Credentials: map[string]string{"ANTHROPIC_API_KEY": "test-fresh-bedrock-key"},
	}})
	if err != nil || updated.Session != sb.Session || updated.Phase != "ready" {
		t.Fatalf("refresh-only changed the running session: %+v, %v", updated, err)
	}
	p, err := e.client.GetProvider(t.Context(), sb.Name+"-llm")
	if err != nil || p.Spec.Credentials["ANTHROPIC_API_KEY"] != "test-fresh-bedrock-key" {
		t.Fatalf("provider key was not renewed: %+v, %v", p, err)
	}
}
