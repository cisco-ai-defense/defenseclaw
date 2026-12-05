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

package sandboxcli

import (
	"os"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/openshell/harness"
)

// This test also compiles at the release base. There, explicit Bedrock has
// no host-side mint path, so it fails before the fix.
func TestExplicitBedrockMintsFromAWSChain(t *testing.T) {
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/config")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/credentials")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_ACCESS_KEY_ID", "TESTACCESS")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret")
	t.Setenv("AWS_SESSION_TOKEN", "test-session")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv(EnvBedrockToken, "")
	a := &App{Getenv: os.Getenv}
	spec, _ := harness.Get("claudecode")
	got, err := a.detectLLM(spec, LLMBedrock, llmFromFlag, "us-east-1", nil)
	if err != nil || got.Credential == nil {
		t.Fatalf("host AWS chain did not mint a Bedrock key: %v", err)
	}
	key := got.Credential.Credentials["ANTHROPIC_API_KEY"]
	if _, ok := bedrockKeyExpiry(key); !ok {
		t.Fatal("credential is not a short-term Bedrock API key")
	}
}
