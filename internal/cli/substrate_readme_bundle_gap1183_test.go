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

package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/substrate/bundle"
)

// TestGAP1183ChartReadmeBundleSigns: the config.yaml of the chart README's
// "Signed policy bundles" section signs with the command it gives
// (--platform linux) and is a Substrate policy apply accepts. Before, the
// README described a config.yaml that sign refused.
func TestGAP1183ChartReadmeBundleSigns(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "helm", "defenseclaw-substrate", "README.md"))
	if err != nil {
		t.Fatalf("chart README not found (moved? update this test): %v", err)
	}
	// A Windows checkout (core.autocrlf=true, as on Windows Native CI and
	// the native test boxes) gives this README CRLF line ends: parse it
	// as text, not as LF bytes.
	section := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if i := strings.Index(section, "## Signed policy bundles"); i >= 0 {
		section = section[i:]
	} else {
		t.Fatal("README has no Signed policy bundles section")
	}
	if j := strings.Index(section[3:], "\n## "); j >= 0 {
		section = section[:j+3]
	}
	start := strings.Index(section, "```yaml\n")
	if start < 0 {
		t.Fatal("the Signed policy bundles section gives no config.yaml example")
	}
	body := section[start+len("```yaml\n"):]
	end := strings.Index(body, "```")
	if end < 0 {
		t.Fatal("unterminated yaml block")
	}
	yamlText := body[:end]
	for _, want := range []string{"--platform linux", "deployment_mode: managed_enterprise", "config_version: 9", "not_substrate_policy", "**Launcher atespaces.**", "DEFENSECLAW_ENTERPRISE_PROFILE=standalone"} {
		if !strings.Contains(section, want) {
			t.Errorf("README section does not say %q", want)
		}
	}
	if _, err := bundle.ParsePolicy([]byte(yamlText), &config.Config{}); err != nil {
		t.Fatalf("bundle apply would refuse the README example: %v", err)
	}

	if runtime.GOOS != "linux" {
		// sign checks config_version 9 against the managed profile of the
		// signing host, not of --platform: on a Windows or macOS host a
		// managed document that names no profile resolves to secure_client,
		// which config_version 9 refuses. A Substrate bundle cannot name
		// the profile (bundle apply refuses an enterprise block), so pin
		// the signing host to standalone, as the README tells Windows and
		// macOS signers to, until sign resolves the profile for --platform
		// (rel-1-0-10 GAP-2463).
		t.Setenv(managed.EnterpriseProfileEnv, managed.ProfileStandalone)
	}
	e := newBundleCLIEnv(t)
	in := filepath.Join(e.dir, "readme-policy")
	if err := os.MkdirAll(in, 0o755); err != nil {
		t.Fatal(err)
	}
	writeBundleTestFile(t, filepath.Join(in, "config.yaml"), []byte(yamlText))
	out, code := runBundle(t, "sign", "--in", in, "--out", filepath.Join(e.dir, "readme.dcbundle"), "--platform", "linux",
		"--tenant", "acme", "--device-group", "eng", "--version", "3", "--created-by", "operator:alice",
		"--key", filepath.Join(e.dir, "key.pem"), "--key-id", "k1", "--json")
	if code != 0 {
		t.Fatalf("the README example does not sign: exit %d\n%s", code, out)
	}
}
