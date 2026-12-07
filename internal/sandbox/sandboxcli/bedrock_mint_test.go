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
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBedrockKeyPresignedOnHost(t *testing.T) {
	now := time.Date(2026, 12, 5, 1, 0, 0, 0, time.UTC)
	creds := aws.Credentials{AccessKeyID: "TESTACCESS", SecretAccessKey: "test-secret", SessionToken: "session", CanExpire: true, Expires: now.Add(10 * time.Minute)}
	key, err := presignBedrockKey(context.Background(), creds, "us-east-1", now)
	if err != nil {
		t.Fatal(err)
	}
	expires, ok := bedrockKeyExpiry(key)
	if !ok || !expires.Equal(now.Add(9*time.Minute)) {
		t.Fatalf("key expiry = %s, %v", expires, ok)
	}
	if strings.Contains(key, creds.SecretAccessKey) || strings.Contains(key, creds.SessionToken) {
		t.Fatal("raw AWS credentials leaked into key")
	}
	encoded := strings.TrimPrefix(key, bedrockShortTermPrefix)
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse("https://" + string(decoded))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Host != "bedrock.amazonaws.com" || q.Get("Action") != "CallWithBearerToken" || q.Get("Version") != "1" ||
		q.Get("X-Amz-Expires") != "540" || q.Get("X-Amz-Signature") == "" || q.Get("X-Amz-Security-Token") != creds.SessionToken ||
		!strings.Contains(q.Get("X-Amz-Credential"), "/us-east-1/bedrock/aws4_request") {
		t.Fatal("presigned token is not the Bedrock bearer-token request")
	}
}

func TestExplicitBedrockMintsAndRefreshes(t *testing.T) {
	ta := newTestApp(t, "")
	count := 0
	ta.BedrockKey = func(_ context.Context, region string) (string, error) {
		if region != "us-east-1" {
			t.Fatalf("region = %q", region)
		}
		count++
		return "bedrock-api-key-test", nil
	}
	spec, _ := harness.Get("claudecode")
	got, err := ta.detectLLM(spec, LLMBedrock, llmFromFlag, "us-east-1", nil)
	if err != nil || got.Credential == nil || !got.Credential.HostMintedBedrock || count != 1 {
		t.Fatalf("run mint = %+v, %v, calls %d", got, err, count)
	}
	ta.BedrockKey = func(context.Context, string) (string, error) { return "", errors.New("test failure") }
	if _, err := ta.detectLLM(spec, LLMBedrock, llmFromFlag, "us-east-1", nil); err == nil {
		t.Fatal("run accepted a failed key renewal")
	}
}

func TestBedrockStartRenewsOrRefuses(t *testing.T) {
	ta := newTestApp(t, "")
	count := 0
	ta.BedrockKey = func(context.Context, string) (string, error) {
		count++
		return "bedrock-api-key-fresh", nil
	}
	sb := &sandboxapi.Sandbox{Harness: "claudecode", Launch: sandboxapi.Launch{CredentialProfile: profiles.ClaudeBedrockMantleID, BedrockRegion: "us-east-1", HostMintedBedrock: true}}
	for range 2 {
		got, err := ta.currentModelCredential(sb)
		if err != nil || got == nil || got.Credentials["ANTHROPIC_API_KEY"] != "bedrock-api-key-fresh" {
			t.Fatalf("renewal = %+v, %v", got, err)
		}
	}
	if count != 2 {
		t.Fatalf("start/connect minted %d keys", count)
	}
	ta.BedrockKey = func(context.Context, string) (string, error) { return "", errors.New("session expired") }
	if got, err := ta.currentModelCredential(sb); err == nil || got != nil {
		t.Fatalf("failed renewal = %+v, %v", got, err)
	}
	sb.Launch.HostMintedBedrock = false
	if got, err := ta.currentModelCredential(sb); err != nil || got != nil {
		t.Fatalf("auto Bedrock changed to host mint: %+v, %v", got, err)
	}
}

// A connect to a running sandbox renews its gateway provider before the
// attached harness makes a model call. Refresh-only must leave that running
// session intact; the harness sees only its provider placeholder.
func TestBedrockRunningHarnessUsesRenewedKey(t *testing.T) {
	sb := sampleSandbox("bedrock-running")
	sb.Session = 7
	sb.Launch.CredentialProfile = profiles.ClaudeBedrockMantleID
	sb.Launch.BedrockRegion = "us-east-1"
	sb.Launch.HostMintedBedrock = true
	ta := newTestApp(t, "", sb)
	ta.daemon.modelKeys = map[string]string{sb.Name: "old-key"}
	ta.BedrockKey = func(context.Context, string) (string, error) { return "renewed-key", nil }
	var usedKey string
	ta.term.during = func() { usedKey = ta.daemon.modelKeys[sb.Name] }
	ta.ok(t, ta.Connect(context.Background(), ConnectOptions{Name: sb.Name}))
	if usedKey != "renewed-key" {
		t.Fatalf("running harness used %q after renewal", usedKey)
	}
	var req sandboxapi.StartRequest
	bodies := ta.bodies("POST", sb.Name+"/start")
	if len(bodies) != 1 || json.Unmarshal([]byte(bodies[0]), &req) != nil || !req.RefreshOnly ||
		req.LLM == nil || req.LLM.Credentials["ANTHROPIC_API_KEY"] != "renewed-key" {
		t.Fatalf("running sandbox renewal request = %+v", req)
	}
	if got := ta.daemon.sandboxes[sb.Name].Session; got != 7 {
		t.Fatalf("refresh-only restarted session: %d", got)
	}
	for _, argv := range ta.term.runs {
		for _, arg := range argv {
			if strings.Contains(arg, "renewed-key") {
				t.Fatal("host key appeared in sandbox harness argv")
			}
		}
	}
}
