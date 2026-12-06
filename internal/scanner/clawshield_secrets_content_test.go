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

package scanner

import (
	"strings"
	"testing"
)

func TestClawShieldSecretsScanContentMatchesInMemoryBytes(t *testing.T) {
	s := NewClawShieldSecretsScanner()
	key := "AKIA" + strings.Repeat("Q", 16)
	findings := s.ScanContent("config/app.ini", []byte("aws_access_key_id = "+key+"\n"))
	if len(findings) == 0 {
		t.Fatal("expected an AWS key finding")
	}
	f := findings[0]
	if f.RuleID != "CS-SEC-AWS-KEY" || f.Severity != SeverityCritical {
		t.Fatalf("finding = %s/%s, want CS-SEC-AWS-KEY/CRITICAL", f.RuleID, f.Severity)
	}
	if !strings.HasPrefix(f.Location, "config/app.ini") {
		t.Fatalf("location %q does not name the in-memory path", f.Location)
	}
	if strings.Contains(f.Description, key) {
		t.Fatal("description must carry a truncated value, not the full secret")
	}
	if got := s.ScanContent("README.md", []byte("nothing to see here\n")); len(got) != 0 {
		t.Fatalf("clean content produced %d findings", len(got))
	}
}

func TestClawShieldAWSSecretRequiresKeyName(t *testing.T) {
	s := NewClawShieldSecretsScanner()
	value := strings.Repeat("Q7", 20)
	for _, content := range []string{
		`"integrity": "sha512-` + value + `"`,
		`"integrity": "sha512-` + strings.Repeat("z", 24) + "key" + value + `"`,
		"notasecretkey=" + value,
	} {
		for _, finding := range s.ScanContent("package-lock.json", []byte(content)) {
			if finding.RuleID == "CS-SEC-AWS-SECRET" {
				t.Fatalf("integrity hash flagged as AWS secret: %q", content)
			}
		}
	}
	for _, name := range []string{"aws_secret_access_key", "secret_access_key", "SecretAccessKey", "PROD_AWS_SECRET_ACCESS_KEY", "TF_VAR_aws_secret_access_key"} {
		for _, secret := range []string{value, strings.Repeat("Q7", 19) + "Q=", strings.Repeat("Q7", 19) + "Q/"} {
			findings := s.ScanContent("config.ini", []byte(name+"="+secret+"\n"))
			found := false
			for _, finding := range findings {
				found = found || finding.RuleID == "CS-SEC-AWS-SECRET"
			}
			if !found {
				t.Fatalf("labeled AWS secret %q with terminal %q not found", name, secret[len(secret)-1:])
			}
		}
		for _, longer := range []string{strings.Repeat("Q7", 21), strings.Repeat("Q", 38) + "/QQQQ"} {
			for _, finding := range s.ScanContent("config.ini", []byte(name+"="+longer+"\n")) {
				if finding.RuleID == "CS-SEC-AWS-SECRET" {
					t.Fatalf("longer base64 run flagged as a 40-byte AWS secret for %q", name)
				}
			}
		}
	}
	for _, content := range []string{
		"aws configure set aws_secret_access_key " + value,
		"aws configure set aws_secret_access_key \"" + value + "\"",
		"setenv AWS_SECRET_ACCESS_KEY \"" + value + "\"",
		"--aws-secret-access-key '" + value + "'",
		"-SecretKey \"" + value + "\"",
		"aws_secret_access_key:\n\"" + value + "\"",
		"<SecretAccessKey>\n" + value + "</SecretAccessKey>",
		"ENV AWS_SECRET_ACCESS_KEY " + value,
		"aws-secret-access-key: " + value,
		"cloud.aws.credentials.secret-key=" + value,
		"setenv AWS_SECRET_ACCESS_KEY " + value,
		"secretAccessKey := \"" + value + "\"",
		"s3SecretKey=" + value,
		"minioSecretKey=" + value,
		"MinIOSecretKey=" + value,
		"DOSecretKey=" + value,
		"myAwsSecretKey=" + value,
		"prodSecretAccessKey=" + value,
		"<SecretAccessKey>" + value + "</SecretAccessKey>",
		"'secret_key' => '" + value + "'",
	} {
		found := false
		for _, finding := range s.ScanContent("config.ini", []byte(content)) {
			found = found || finding.RuleID == "CS-SEC-AWS-SECRET"
		}
		if !found {
			t.Fatalf("AWS secret in common assignment form was missed: %q", content)
		}
	}
	sts := `{"AccessKeyId":"ASIA` + strings.Repeat("A", 16) + `","SecretAccessKey":"` + value + `"}`
	spans := s.ScanContentSpans([]byte(sts))
	if len(spans) != 1 || sts[spans[0].Start:spans[0].End] != value {
		t.Fatalf("STS secret value span = %+v, want only the credential", spans)
	}
	adjacent := "SecretAccessKey=" + value + "\nSecretAccessKey=" + strings.Repeat("R9", 20) + "\n"
	findings := s.ScanContent("config.ini", []byte(adjacent))
	secretFindings := 0
	for _, finding := range findings {
		if finding.RuleID == "CS-SEC-AWS-SECRET" {
			secretFindings++
		}
	}
	spans = s.ScanContentSpans([]byte(adjacent))
	if secretFindings != 2 || len(spans) != 2 ||
		adjacent[spans[0].Start:spans[0].End] != value ||
		adjacent[spans[1].Start:spans[1].End] != strings.Repeat("R9", 20) {
		t.Fatalf("adjacent secrets findings=%d spans=%+v", secretFindings, spans)
	}
}
