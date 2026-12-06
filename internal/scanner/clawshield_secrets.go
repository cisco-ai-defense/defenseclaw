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
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/secretshape"
)

// ClawShieldSecretsScanner detects leaked credentials and API keys across 13+ providers.
// Ported from github.com/Jason-Cyr/OpenClawSecurity — all logic runs natively in-process.
type ClawShieldSecretsScanner struct{}

func NewClawShieldSecretsScanner() *ClawShieldSecretsScanner { return &ClawShieldSecretsScanner{} }

func (s *ClawShieldSecretsScanner) Name() string               { return "clawshield-secrets" }
func (s *ClawShieldSecretsScanner) Version() string            { return "1.0.0" }
func (s *ClawShieldSecretsScanner) SupportedTargets() []string { return []string{"skill", "code"} }

type csSecretRule struct {
	id          string
	provider    string
	pattern     *lazyregexp.Regexp
	severity    Severity
	remediation string
}

var csSecretRules = []csSecretRule{
	// AWS
	{id: "CS-SEC-AWS-KEY", provider: "aws", pattern: lazyregexp.New(`\bAKIA[0-9A-Z]{16}\b`), severity: SeverityCritical, remediation: "Rotate the key and store in AWS Secrets Manager or environment variables"},
	{id: "CS-SEC-AWS-SECRET", provider: "aws", pattern: lazyregexp.New(`(?:[A-Za-z0-9](?:Aws|AWS)(?i:Secret[-_. ]?(?:Access[-_. ]?)?Key)|[A-Za-z0-9](?:Secret|SECRET)(?i:[-_. ]?(?:Access[-_. ]?)?Key)|(?i:(?:^|[^A-Za-z0-9])(?:aws[-_. ]?)?secret[-_. ]?(?:access[-_. ]?)?key))(?:['"]?[ \t]*(?::=|=>|[:=])[ \t\r\n]*['"]?|[ \t]+['"]?|>[ \t\r\n]*['"]?)[A-Za-z0-9/+=]{40}`), severity: SeverityCritical, remediation: "Rotate the secret and use IAM roles or environment variables"},
	{id: "CS-SEC-AWS-SESSION", provider: "aws", pattern: lazyregexp.New(`(?i)aws_session_token['":\s=]*[A-Za-z0-9/+=]{100,}`), severity: SeverityCritical, remediation: "Session tokens are short-lived; rotate immediately and audit access"},
	{id: "CS-SEC-AWS-ARN", provider: "aws", pattern: lazyregexp.New(`\barn:aws:[a-z0-9\-]+:[a-z0-9\-]*:[0-9]{12}:[a-zA-Z0-9\-_/:.]+\b`), severity: SeverityMedium, remediation: "Avoid hardcoding ARNs; use configuration or IAM roles"},

	// GCP
	{id: "CS-SEC-GCP-KEY", provider: "gcp", pattern: lazyregexp.New(`\bAIza[0-9A-Za-z\-_]{35}\b`), severity: SeverityHigh, remediation: "Revoke the key in GCP console and use Workload Identity"},
	{id: "CS-SEC-GCP-SA", provider: "gcp", pattern: lazyregexp.New(`"type"\s*:\s*"service_account"`), severity: SeverityCritical, remediation: "Never commit service account JSON; use Workload Identity Federation"},
	{id: "CS-SEC-GCP-OAUTH", provider: "gcp", pattern: lazyregexp.New(`(?i)client_secret['":\s=]*[A-Za-z0-9\-_]{24,}`), severity: SeverityHigh, remediation: "Rotate the OAuth client secret and store in Secret Manager"},

	// Azure
	{id: "CS-SEC-AZ-STORAGE", provider: "azure", pattern: lazyregexp.New(`(?i)(?:DefaultEndpointsProtocol|AccountKey)\s*=\s*[A-Za-z0-9+/=]{44,}`), severity: SeverityCritical, remediation: "Rotate the storage key and use Managed Identity"},
	{id: "CS-SEC-AZ-CONN", provider: "azure", pattern: lazyregexp.New(`(?i)(?:Server|Data Source)\s*=\s*[^;]+;\s*(?:User ID|Password)\s*=\s*[^;]+`), severity: SeverityCritical, remediation: "Use Azure AD authentication instead of connection string passwords"},
	{id: "CS-SEC-AZ-SECRET", provider: "azure", pattern: lazyregexp.New(`(?i)(?:azure|AZURE)[\w_]*(?:SECRET|KEY|PASSWORD)['":\s=]*[A-Za-z0-9\-_.~]{30,}`), severity: SeverityHigh, remediation: "Store in Azure Key Vault; use Managed Identity to access"},
	{id: "CS-SEC-AZ-SAS", provider: "azure", pattern: lazyregexp.New(`\bsig=[A-Za-z0-9%+/=]{30,}&`), severity: SeverityHigh, remediation: "Use short-lived SAS tokens and regenerate immediately"},

	// GitHub
	{id: "CS-SEC-GH-PAT", provider: "github", pattern: lazyregexp.New(`\bghp_[A-Za-z0-9]{36}\b`), severity: SeverityCritical, remediation: "Revoke the token at github.com/settings/tokens"},
	{id: "CS-SEC-GH-OAUTH", provider: "github", pattern: lazyregexp.New(`\bgho_[A-Za-z0-9]{36}\b`), severity: SeverityCritical, remediation: "Revoke the OAuth token via GitHub API"},
	{id: "CS-SEC-GH-FINE", provider: "github", pattern: lazyregexp.New(`\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b`), severity: SeverityCritical, remediation: "Revoke the fine-grained PAT at github.com/settings/tokens"},
	{id: "CS-SEC-GH-APP", provider: "github", pattern: lazyregexp.New(`\bghs_[A-Za-z0-9]{36}\b`), severity: SeverityHigh, remediation: "Regenerate the GitHub App installation token"},
	{id: "CS-SEC-GH-REFRESH", provider: "github", pattern: lazyregexp.New(`\bghr_[A-Za-z0-9]{36}\b`), severity: SeverityCritical, remediation: "Revoke the refresh token via GitHub API"},

	// GitLab
	{id: "CS-SEC-GL-PAT", provider: "gitlab", pattern: lazyregexp.New(`\bglpat-[A-Za-z0-9\-_]{20,}\b`), severity: SeverityCritical, remediation: "Revoke at gitlab.com/-/profile/personal_access_tokens"},
	{id: "CS-SEC-GL-PROJ", provider: "gitlab", pattern: lazyregexp.New(`\bglptt-[A-Za-z0-9\-_]{20,}\b`), severity: SeverityHigh, remediation: "Revoke the project token in GitLab project settings"},
	{id: "CS-SEC-GL-OAUTH", provider: "gitlab", pattern: lazyregexp.New(`\bglsoat-[A-Za-z0-9\-_]{20,}\b`), severity: SeverityCritical, remediation: "Revoke the OAuth token via GitLab API"},

	// Slack
	{id: "CS-SEC-SLACK-BOT", provider: "slack", pattern: lazyregexp.New(`\bxoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,}\b`), severity: SeverityCritical, remediation: "Revoke the bot token in Slack app settings"},
	{id: "CS-SEC-SLACK-USER", provider: "slack", pattern: lazyregexp.New(`\bxoxp-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,}\b`), severity: SeverityCritical, remediation: "Revoke the user token in Slack app settings"},
	{id: "CS-SEC-SLACK-WH", provider: "slack", pattern: lazyregexp.New(`https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+`), severity: SeverityHigh, remediation: "Regenerate the webhook URL in Slack app settings"},

	// Stripe
	{id: "CS-SEC-STRIPE-LIVE", provider: "stripe", pattern: lazyregexp.New(`\bsk_live_[A-Za-z0-9]{24,}\b`), severity: SeverityCritical, remediation: "Roll the key in Stripe dashboard immediately"},
	{id: "CS-SEC-STRIPE-TEST", provider: "stripe", pattern: lazyregexp.New(`\bsk_test_[A-Za-z0-9]{24,}\b`), severity: SeverityMedium, remediation: "Test keys have limited risk but should still be kept out of source"},
	{id: "CS-SEC-STRIPE-PUB", provider: "stripe", pattern: lazyregexp.New(`\bpk_(?:live|test)_[A-Za-z0-9]{24,}\b`), severity: SeverityLow, remediation: "Publishable keys are public-facing but confirm intended exposure"},
	{id: "CS-SEC-STRIPE-RESTR", provider: "stripe", pattern: lazyregexp.New(`\brk_live_[A-Za-z0-9]{24,}\b`), severity: SeverityHigh, remediation: "Roll the restricted key in Stripe dashboard"},

	// Twilio
	{id: "CS-SEC-TWILIO-SID", provider: "twilio", pattern: lazyregexp.New(`\bAC[0-9a-f]{32}\b`), severity: SeverityHigh, remediation: "Rotate credentials in Twilio console"},
	{id: "CS-SEC-TWILIO-AUTH", provider: "twilio", pattern: lazyregexp.New(`(?i)twilio[\w_]*(?:auth|token)['":\s=]*[0-9a-f]{32}`), severity: SeverityCritical, remediation: "Rotate the auth token in Twilio console"},
	{id: "CS-SEC-TWILIO-KEY", provider: "twilio", pattern: lazyregexp.New(`\bSK[0-9a-f]{32}\b`), severity: SeverityHigh, remediation: "Revoke the API key in Twilio console"},

	// SendGrid
	{id: "CS-SEC-SENDGRID", provider: "sendgrid", pattern: lazyregexp.New(`\bSG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}\b`), severity: SeverityCritical, remediation: "Revoke the API key in SendGrid settings"},

	// Mailgun
	{id: "CS-SEC-MAILGUN", provider: "mailgun", pattern: lazyregexp.New(`\bkey-[A-Za-z0-9]{32}\b`), severity: SeverityCritical, remediation: "Revoke the API key in Mailgun settings"},

	// NPM / PyPI
	{id: "CS-SEC-NPM", provider: "npm", pattern: lazyregexp.New(`\bnpm_[A-Za-z0-9]{36}\b`), severity: SeverityCritical, remediation: "Revoke the token at npmjs.com/settings/tokens"},
	{id: "CS-SEC-PYPI", provider: "pypi", pattern: lazyregexp.New(`\bpypi-[A-Za-z0-9\-_]{50,}\b`), severity: SeverityCritical, remediation: "Revoke the token at pypi.org/manage/account/token/"},

	// Generic
	{id: "CS-SEC-KEY-RSA", provider: "generic", pattern: lazyregexp.New(`-----BEGIN RSA PRIVATE KEY-----`), severity: SeverityCritical, remediation: "Remove the private key; use a certificate store or secrets manager"},
	{id: "CS-SEC-KEY-EC", provider: "generic", pattern: lazyregexp.New(`-----BEGIN EC PRIVATE KEY-----`), severity: SeverityCritical, remediation: "Remove the private key; use a certificate store or secrets manager"},
	{id: "CS-SEC-KEY-DSA", provider: "generic", pattern: lazyregexp.New(`-----BEGIN DSA PRIVATE KEY-----`), severity: SeverityCritical, remediation: "Remove the private key; use a certificate store or secrets manager"},
	{id: "CS-SEC-KEY-GENERIC", provider: "generic", pattern: lazyregexp.New(`-----BEGIN PRIVATE KEY-----`), severity: SeverityCritical, remediation: "Remove the private key; use a certificate store or secrets manager"},
	{id: "CS-SEC-JWT", provider: "generic", pattern: lazyregexp.New(`\beyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_.+/=]+\b`), severity: SeverityHigh, remediation: "Do not hardcode JWT tokens; they expire but may encode sensitive claims"},
	{id: "CS-SEC-BASIC-AUTH", provider: "generic", pattern: lazyregexp.New(`(?i)(?:authorization|auth)\s*[:=]\s*basic\s+[A-Za-z0-9+/=]{10,}`), severity: SeverityHigh, remediation: "Never hardcode Basic auth credentials; use environment variables"},
	{id: "CS-SEC-BEARER", provider: "generic", pattern: lazyregexp.New(`(?i)(?:authorization|auth)\s*[:=]\s*bearer\s+[A-Za-z0-9\-_.+/=]{20,}`), severity: SeverityHigh, remediation: "Do not hardcode bearer tokens; load from environment at runtime"},
	{id: "CS-SEC-PASSWORD", provider: "generic", pattern: lazyregexp.New(`(?i)(?:password|passwd|pwd)\s*[=:]\s*[^\s;,'"]{8,}`), severity: SeverityHigh, remediation: "Move passwords to environment variables or a secrets manager"},
}

func (s *ClawShieldSecretsScanner) Scan(ctx context.Context, target string) (*ScanResult, error) {
	if err := requireScannerTargetPath(target); err != nil {
		return nil, err
	}
	start := time.Now()
	result := &ScanResult{Scanner: s.Name(), Target: target, Timestamp: start}

	strict := completeScanRequired(ctx)
	files, err := csCollectTextFiles(target, strict)
	if err != nil {
		return nil, fmt.Errorf("scanner: clawshield-secrets: %w", err)
	}

	for _, f := range files {
		content, err := os.ReadFile(f)
		if err != nil {
			if strict {
				return nil, fmt.Errorf("scanner: clawshield-secrets: %w", incompleteScan(f, err))
			}
			continue
		}
		result.Findings = append(result.Findings, csSecretsScanContent(content, f)...)
	}

	result.Duration = time.Since(start)
	return result, nil
}

// ScanContent applies the secret rules to one in-memory file. path is only
// used for finding locations. Callers that hold file bytes already (sandbox
// workspace review, git blobs) use it instead of Scan's directory walk.
func (s *ClawShieldSecretsScanner) ScanContent(path string, content []byte) []Finding {
	return csSecretsScanContent(content, path)
}

func csSecretsScanContent(content []byte, path string) []Finding {
	text := string(content)
	var findings []Finding

	for _, rule := range csSecretRules {
		matches := rule.pattern.FindAllStringIndex(text, -1)
		for _, loc := range matches {
			if rule.id == "CS-SEC-AWS-SECRET" && !csAWSSecretEndsAt(text, loc[1]) {
				continue
			}
			if strings.HasPrefix(rule.id, "CS-SEC-KEY-") && !secretshape.ValidPrivateKeyPEMAt(text, loc[0]) {
				continue
			}
			match := text[loc[0]:loc[1]]
			findings = append(findings, Finding{
				ID:          rule.id,
				RuleID:      rule.id,
				Severity:    rule.severity,
				Title:       fmt.Sprintf("Secret detected: %s (%s)", rule.id, rule.provider),
				Description: fmt.Sprintf("Matched value: %s", csTruncateSecret(match)),
				Location:    csLocation(path, content, loc[0]),
				Remediation: rule.remediation,
				Scanner:     "clawshield-secrets",
				Tags:        []string{"secret", rule.provider, "clawshield"},
			})
		}
	}

	return findings
}

// csAWSSecretEndsAt rejects a 40-character prefix of a longer base64 run.
// Keeping the separator outside the regex also lets FindAll see the next
// key-value pair immediately after a newline or semicolon.
func csAWSSecretEndsAt(text string, end int) bool {
	if end >= len(text) {
		return true
	}
	c := text[end]
	return (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') &&
		(c < '0' || c > '9') && c != '/' && c != '+' && c != '='
}

// csTruncateSecret shows first 8 + "..." + last 4 chars for audit logging.
func csTruncateSecret(s string) string {
	if len(s) <= 16 {
		return s[:4] + "..." + s[len(s)-2:]
	}
	return s[:8] + "..." + s[len(s)-4:]
}
