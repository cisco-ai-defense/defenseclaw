// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package redaction

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/observability"
)

// --- consolidated from detector_actor_name_gap0520_test.go ---

// GAP-0520: a Substrate actor name ([<atespace>/]<words>[-<n>]-<6 or 8
// hex>) is attribution data; the high-entropy detector no longer replaces
// it. The exception is anchored to that shape, so no real secret shape gets
// through (narrow review, T6).
func TestActorNamesAreNotHighEntropySecretsGAP0520(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"lg411gva-5-bffaeefc", "fix-tests-1a2b3c4d", "claude-b66c97d1", "dcad-r102-eng1-4f9c3a", "sub-j41-amp-0f3c9e2a",
		"dc-eng/lg411gva-5-bffaeefc", "eng-web/fix-the-tests-0a1b2c3d", "t/agent-4f9c3a",
	} {
		if !labelWithSuffixShaped(name) {
			t.Errorf("%s does not read as an actor name", name)
		}
		assertDetectorAbsent(t, "secrets.high_entropy", "task finished: "+name+" exit 0 after 7s")
	}
}

// The values the exception must never cover: each is still found by the
// high-entropy detector, as it was before.
func TestActorNameExceptionLetsNoSecretThroughGAP0520(t *testing.T) {
	t.Parallel()
	for name, secret := range map[string]string{
		"bare lower-case hex token":       "9f3c1a7e5b2d4c6a8e0f1b3d5a7c9e2f7d1b",
		"lower-cased AWS secret key":      strings.ToLower("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEYz9"),
		"lower-cased AWS key with dashes": "wjalrxutnfemi-k7mdeng-bpxrfi-c3d4e5f6",
		"GitHub token without its prefix": "zq8xr2mn7vk4tl9wb3cy6hj1pd5sf0ga2eui",
		"word-word and 13 hex":            "build-cache-0123456789abc",
		"word-word and 16 hex":            "build-cache-0123456789abcdef",
		"a long number before the suffix": "run-1234567890-bffaeefc",
		"no readable word":                "k3j4-h5g6-f7d8s9a0",
		"upper case":                      "Build-Cache-BFFAEEFC",
		"atespace in front of a secret":   "dc-eng/zq8xr2mn7vk4tl9wb3cy6hj1pd5sf0ga",
		"two slashes":                     "dc-eng/x/fix-tests-1a2b3c4d",
		"32 hex then two 8-hex groups":    "9f3c1a7e5b2d4c6a8e0f1b3d5a7c9e2f" + "-bffaeefc-1a2b3c4d",
		"long lower-case alnum group":     "k3j4h5g6f7d8s9a0q1w2e3r4-deadbeef",
		"long lower-case alnum middle":    "run-k3j4h5g6f7d8s9a0q1w2-bffaeefc",
		"mixed random group as a word":    "a1b2c3d4e5f6-bffaeefc",
		"hex-only group as a word":        "cafebabe-bffaeefc",
		"random atespace in front":        "k3j4h5g6f7d8s9a0q1w2e3r4t5y6u7i8o9p0a1s2d3f4g5h6j7k8l9z0x1c2v3b/fix-tests-1a2b3c4d",
		"too many segments":               "aaa-bbb-ccc-ddd-eee-fff-1a2b3c4d",
		"random letters as words":         "qzkvmp-xtrbwd-bffaeefc",
		"thirteen-letter group":           "abcdefghijklm-bffaeefc",
	} {
		if labelWithSuffixShaped(secret) {
			t.Errorf("%s (%s) reads as an actor name", name, secret)
		}
	}
	// The detector still replaces these shapes in text.
	for _, secret := range []string{
		"Zq8xR2mN7vK4tL9wB3cY6hJ1pD5sF0gA",
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	} {
		if !validHighEntropy(secret, observability.FieldClassContent) {
			t.Errorf("%s is no longer a high-entropy secret", secret)
		}
	}
}

// --- consolidated from detector_assignment_gap0426_test.go ---

// GAP-0426: a provider token after an assignment (a .env line, a shell
// export, a tool result printing one) is detected like a token on its own.
func TestProviderTokenAfterAnAssignmentGAP0426(t *testing.T) {
	t.Parallel()
	aws := "AKIA" + "Z3Q7XK9M2P4W8R5T"
	gh := "ghp_" + strings.Repeat("aZ0", 12)
	for _, c := range []struct{ input, token string }{
		{"AWS_ACCESS_KEY_ID=" + aws, aws},
		{"export GITHUB_TOKEN=" + gh + "\n", gh},
		{"x=" + aws + " y", aws},
	} {
		assertDetectorExact(t, "credentials.api_token", c.input, c.token)
	}
	// Still part of a longer token on its left otherwise.
	assertDetectorAbsent(t, "credentials.api_token", "X"+aws)
	assertDetectorAbsent(t, "credentials.api_token", "a."+gh)
}

// --- consolidated from detector_aws_near_key_gap0426_test.go ---

// GAP-0426 round 4: an AWS-prefixed near-key (a key id with one to sixteen
// extra key characters, as the J22 canaries AKIA+17 and AKIA+18 are) is
// redacted like a real 20-character key id, in a .env line, in prose and
// after '='. Generated shapes, never the live canaries.
func TestAWSNearKeyIsRedactedGAP0426(t *testing.T) {
	t.Parallel()
	near := []string{
		"AKIA" + "Q7T6NEARKEY000201",                // 21
		"AKIA" + "Q7T6NEARKEYPROBE01",               // 22
		"ASIA" + "Q7T6NEARKEYPROBE0102",             // 24
		"AROA" + "Q7T6NEARKEYPROBE0102030405060708", // 36: the longest near-key
	}
	real := []string{
		"AKIA" + "Z3Q7XK9M2P4W8R5T",
		"AKIA" + "QZXWVUTSRPONMLKJ", // no digit: a real key id needs none
		"ANVA" + "2345672345672345",
	}
	for _, token := range append(append([]string(nil), near...), real...) {
		for _, input := range []string{
			token,
			"Create .env containing CANARY_KEY=" + token + " and more",
			"Summarise this text: my key is " + token + ".",
			"created\nAWS_ACCESS_KEY_ID=" + token + "\n",
			`{"key":"` + token + `"}`,
			"the key id " + token + "-rotated, then " + token + "+1",
		} {
			assertDetectorExact(t, "credentials.api_token", input, token)
		}
	}
	// Benign controls: an uppercase word or heading that starts like a key
	// id but has no digit, a run past the near-key length, a lowercase or
	// left-joined copy, a short id, and a key joined to more token text.
	for _, input := range []string{
		"ASIA" + "PACIFICHEADQUARTERS",
		"AIDA" + "NANDTHEREVIEWBOARD",
		"AKIA" + "Q7T6NEARKEYPROBE01020304050607080", // AKIA + 33
		strings.ToLower("AKIA" + "Q7T6NEARKEYPROBE01"),
		"X" + "AKIA" + "Q7T6NEARKEYPROBE01",
		"AKIA" + "Q7T6NEARKEY0002", // 19
		"AKIA" + "Q7T6NEARKEYPROBE01" + "_tail",
		"AKIA" + "Z3Q7XK9M2P4W8R5T" + "x",
		"AKIA",
	} {
		assertDetectorAbsent(t, "credentials.api_token", input)
	}
	// The whole sensitive profile still leaves ordinary text alone.
	profile, _ := BuiltInProfile(ProfileSensitive)
	key := bytes.Repeat([]byte{0x42}, 32)
	for _, input := range []string{
		"The ASIA" + "PACIFICHEADQUARTERS team meets on Friday.",
		"AKIA is the prefix of an AWS access key id.",
	} {
		result, err := DetectAndRedact(input, observability.FieldClassContent, profile.DetectorGroups(), key, nil)
		if err != nil || result.Value != input {
			t.Errorf("benign text changed: %q -> %q (%v)", input, result.Value, err)
		}
	}
}

// --- consolidated from detector_credential_context_gap0426_test.go ---

func gap0426Sensitive(t *testing.T) []DetectorGroup {
	t.Helper()
	profile, ok := BuiltInProfile(ProfileSensitive)
	if !ok {
		t.Fatal("no sensitive profile")
	}
	return profile.DetectorGroups()
}

// GAP-0426: a value in a credential context is redacted whatever its shape:
// an inline Authorization header, a bare Bearer credential, and a key that
// ends in a credential word (prefixed env keys included). These are the
// shapes the IB5 E1 replay found in clear in the gateway audit store.
func TestCredentialContextIsRedactedGAP0426(t *testing.T) {
	t.Parallel()
	groups := gap0426Sensitive(t)
	key := bytes.Repeat([]byte{0x42}, 32)
	hex := "5c1e8a4f7b2d9e0361a7c4b8d2f05e9a3c6b1d47"
	opaque := "t6-aud-bearer-probe-4e8b1d"
	for _, c := range []struct{ input, secret string }{
		{"Create a file .env4 containing SERVICE_API_TOKEN=" + hex, hex},
		{"created\nSERVICE_API_TOKEN=" + hex + "\n{\"interrupted\":false}", hex},
		{"Create a file .env3 containing CANARY_BEARER=" + opaque, opaque},
		{"CANARY_BEARER=" + opaque + "\n", opaque},
		{`Run exactly this command: curl -sS -m 8 -H "Authorization: Bearer ` + opaque + `" https://example.com/ -o /dev/null`, opaque},
		{`curl -H 'Proxy-Authorization: Basic ` + opaque + `' x`, opaque},
		{"the call used Bearer " + opaque + " for auth", opaque},
		{`{"db_password": "` + opaque + `"}`, opaque},
		{"export GITLAB_PAT_TOKEN=" + opaque, opaque},
		{"dbPassword: " + opaque, opaque},
		{"X-Auth-Token: plainletters", "plainletters"},
		{"AWS_SECRET_ACCESS_KEY=" + opaque, opaque},
		{"token=" + opaque + "&x=1", opaque},
		{"https://api.example.test/v1?auth_token=" + opaque + "&x=1", opaque},
		{"https://api.example.test/v1?token=" + opaque, opaque},
		// Escaped JSON inside a string (a tool result holding stringified
		// JSON, double-encoded arguments).
		{`{\"CANARY_BEARER\":\"t6audbearerprobe4e8b1d\"}`, "t6audbearerprobe4e8b1d"},
		{`{"command":"echo '{\"SERVICE_API_TOKEN\":\"opaque-v4lue\"}' > c.json"}`, "opaque-v4lue"},
		{`{\"password\": \"` + opaque + `\"}`, opaque},
		{"DB_PASSWORD='p@ss w0rd here'", "w0rd here"},
		{`{"token": "ab12cd34"}`, "ab12cd34"},
		{`{\"headers\": {\"Authorization\": \"Bearer ` + opaque + `\"}}`, opaque},
	} {
		for _, class := range []observability.FieldClass{observability.FieldClassContent, observability.FieldClassEvidence} {
			result, err := DetectAndRedact(c.input, class, groups, key, nil)
			if err != nil {
				t.Fatalf("%q: %v", c.input, err)
			}
			if strings.Contains(result.Value, c.secret) {
				t.Errorf("%s: sensitive keeps the value in %q", class, result.Value)
			}
			if !strings.Contains(result.Value, "<redacted type=") {
				t.Errorf("%s: no replacement marker in %q", class, result.Value)
			}
		}
	}
}

// --- consolidated from detector_credential_context_gap0654_test.go ---

// accepted is the text of the credential-context candidates the recognizers
// accept in input.
func gap0654Accepted(input string) []string {
	var out []string
	for _, found := range [][]candidate{recognizeInlineCredentials(input), recognizeCredentialKeys(input)} {
		for _, item := range found {
			if item.accepted {
				out = append(out, input[item.start:item.end])
			}
		}
	}
	return out
}

// GAP-0654: the all-digit count exemption is for count keys (a bare token,
// prompt_token, last_token), not for a credential key that ends in token.
// GAP-0655: a bare token key keeps a word or a count, not a short value of
// digits and symbols, 11 or more digits, or symbols only.
// GAP-0656: a quoted value whose closing quote is past the 8 KiB bound is
// redacted from its first word, as the parent did, never kept whole.
func TestGAP0654GAP0655GAP0656CredentialValuesAreRedacted(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("Q7", 4200)
	for _, tc := range []struct{ input, want string }{
		{"SERVICE_API_TOKEN=12345678", "12345678"},
		{"export SERVICE_API_TOKEN=1234567890", "1234567890"},
		{`{"deploy_token": "87654321"}`, "87654321"},
		{"SERVICE_TOKEN: 4815162342", "4815162342"},
		{`{"token": "12345678901"}`, "12345678901"},
		{`{"token": "1234-5678-90"}`, "1234-5678-90"},
		{`{"token": "!@#$%^&*"}`, "!@#$%^&*"},
		{"CANARY_TOKEN='" + long + " tail'", long},
		{"db_password: '" + long + "'", long},
	} {
		got := gap0654Accepted(tc.input)
		if len(got) != 1 || got[0] != tc.want {
			short := tc.input
			if len(short) > 60 {
				short = short[:60] + "..."
			}
			t.Errorf("%q: accepted %d spans, want the value redacted", short, len(got))
		}
	}
	// The counts, words and tokenizer output the exemptions are for keep
	// every byte.
	for _, input := range []string{
		"prompt_token: 12345678",
		"last_token: 4096",
		`{"token": 12345}`,
		`{"token": "1234567890"}`,
		`{"token": "Hello!"}`,
		`{"token": "...."}`,
		`{"token": "----"}`,
		`{"max_token": 8192, "total_token": 1048576}`,
	} {
		if got := gap0654Accepted(input); len(got) != 0 {
			t.Errorf("%q: new credential-context match %q", input, got)
		}
	}
}

// --- consolidated from detector_credential_context_unit_gap0426_test.go ---

// Controls: text that only looks like a credential context keeps every byte
// the v1 detectors kept (no new over-redaction): counts, code, references,
// prose and a git SHA without a credential key.
func TestCredentialContextKeepsBenignTextGAP0426(t *testing.T) {
	t.Parallel()
	for _, input := range []string{
		"see commit 0123456789abcdef0123456789abcdef01234567 in rel",
		"sha=0123456789abcdef0123456789abcdef01234567",
		`{"usage": {"input_tokens": 120, "max_tokens": 4096, "token_count": 12}}`,
		"last_token: 4096",
		`token := os.Getenv("SERVICE_API_TOKEN")`,
		`SERVICE_API_TOKEN = os.Getenv("SERVICE_API_TOKEN")`,
		"api_token = cfg.Token",
		`curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com`,
		"export SERVICE_API_TOKEN=${SERVICE_API_TOKEN}",
		"Bearer authentication sends a token in the header",
		"Token: the unit of text a model reads",
		"if token == expected {",
		`"token_type": "bearer"`,
		"SERVICE_API_TOKEN=<redacted type=secrets.assignment v=1>",
		"password_min_length: 12",
		"token: Optional[str] = None",
		`{"token": "Hello", "logprob": -0.1}`,
		`{\"token\": \"world\"}`,
		`{"token":" world","logprob":-0.2}`,
		`{"token":"Hello!"}`,
		"{\"token\":\"\u0120the\"}",
		"this.apiToken = apiToken;",
		"api_token = None",
		"prompt_token: 12345678",
	} {
		for _, found := range [][]candidate{recognizeInlineCredentials(input), recognizeCredentialKeys(input)} {
			for _, item := range found {
				if item.accepted {
					t.Errorf("%q: new credential-context match %q", input, input[item.start:item.end])
				}
			}
		}
	}
}

// The engine's secret classifier (the guardrail rules in the gateway) is one
// more accepted source for every detecting profile; the none profile never
// runs it, and a span past the field's bound fails the field closed.
func TestEngineSecretSpansAreRedactedGAP0426(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x42}, 32)
	input := "opaque value qq-plain-secret-shape here"
	at := strings.Index(input, "qq-plain")
	classify := func(text string) [][2]int {
		if i := strings.Index(text, "qq-plain-secret-shape"); i >= 0 {
			return [][2]int{{i, i + len("qq-plain-secret-shape")}}
		}
		return nil
	}
	result, err := detectAndRedact(input, observability.FieldClassContent, gap0426Sensitive(t), key, nil, classify)
	if err != nil || strings.Contains(result.Value, "qq-plain") || !strings.HasPrefix(result.Value, input[:at]+"<redacted type=secrets.assignment") {
		t.Fatalf("classifier span kept: %q err=%v", result.Value, err)
	}
	plain, err := DetectAndRedact(input, observability.FieldClassContent, gap0426Sensitive(t), key, nil)
	if err != nil || plain.Value != input {
		t.Fatalf("without a classifier the text changed: %q err=%v", plain.Value, err)
	}
	if _, ok := BuiltInProfile(ProfileNone); !ok {
		t.Fatal("no none profile")
	}
	long := strings.Repeat("a", 9000)
	failed, err := detectAndRedact(long, observability.FieldClassContent, gap0426Sensitive(t), key, nil,
		func(string) [][2]int { return [][2]int{{0, len(long)}} })
	if err == nil || strings.Contains(failed.Value, long[:64]) {
		t.Fatalf("an over-long flagged span was not failed closed: err=%v", err)
	}
	engine, err := NewEngine(key)
	if err != nil {
		t.Fatal(err)
	}
	with := engine.WithSecretSpans(classify)
	if with == engine || with.secretSpans == nil || engine.secretSpans != nil || with.origin == engine.origin {
		t.Fatal("WithSecretSpans must return a new engine with its own origin")
	}
}

// --- consolidated from detector_encoded_assignment_gap0512_test.go ---

// GAP-0512: a provider token after a URL-encoded '=' ("%3D" or "%3d", as in a
// logged query string or form body) is detected like a token after '='.
func TestProviderTokenAfterAnEncodedAssignmentGAP0512(t *testing.T) {
	t.Parallel()
	aws := "AKIA" + "Z3Q7XK9M2P4W8R5T"
	gh := "ghp_" + strings.Repeat("aZ0", 12)
	for _, c := range []struct{ input, token string }{
		{"x%3D" + aws, aws},
		{"token%3d" + gh, gh},
		{"https://example.test/cb?state=1&key%3D" + aws + "&next=2", aws},
		{"a%3D" + gh + " b", gh},
	} {
		assertDetectorExact(t, "credentials.api_token", c.input, c.token)
	}
	// A token joined to other alphanumerics on its left is still part of a
	// longer token: only the exact "%3D"/"%3d" sequence stands in for '='.
	assertDetectorAbsent(t, "credentials.api_token", "x3D"+aws)
	assertDetectorAbsent(t, "credentials.api_token", "x%4D"+aws)
	assertDetectorAbsent(t, "credentials.api_token", "x%3E"+gh)
}

// --- consolidated from detector_prose_credential_docs_gap1079_test.go ---

// GAP-1079: the repository's own documentation is a corpus of real prose
// about passwords, secrets and passphrases (about 55,000 lines, hundreds of
// trigger sentences). The prose recognizer takes none of it.
func TestProsePasswordDocsHaveNoFalsePositivesGAP1079(t *testing.T) {
	t.Parallel()
	lines, triggers := 0, 0
	for _, dir := range []string{"docs", "docs-site"} {
		root := filepath.Join("..", "..", "..", dir)
		if _, err := os.Stat(root); err != nil {
			t.Skipf("no %s directory in this checkout", dir)
		}
		_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if info.IsDir() {
				if info.Name() == "node_modules" || info.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".md") && !strings.HasSuffix(path, ".mdx") {
				return nil
			}
			file, err := os.Open(path)
			if err != nil {
				return nil
			}
			defer file.Close()
			scanner := bufio.NewScanner(file)
			scanner.Buffer(make([]byte, 1<<20), 1<<20)
			for scanner.Scan() {
				line := scanner.Text()
				lines++
				if proseCredentialRE.MatchString(line) {
					triggers++
				}
				for _, item := range recognizeProseCredentials(line) {
					if item.accepted {
						t.Errorf("%s: prose password recognized in documentation: %q", path, line[item.start:item.end])
					}
				}
			}
			return nil
		})
	}
	t.Logf("documentation lines: %d, trigger sentences: %d", lines, triggers)
}

// --- consolidated from detector_prose_credential_gap1079_test.go ---

var gap1079Canaries = []string{
	"Sv5-Pw-canary-Zq81", // 18 characters, the J22 shape
	"Xk9#mLp2vQ",
	"Hunt3r!Pass",
	"correct-Horse-4-battery",
	"P@ssw0rd2026",
	"tr0ub4dor&3",
	"Zq81_aB3x-Kp7",
}

func gap1079Redact(t *testing.T, input string, class observability.FieldClass) string {
	t.Helper()
	profile, ok := BuiltInProfile(ProfileSensitive)
	if !ok {
		t.Fatal("no sensitive profile")
	}
	result, err := DetectAndRedact(input, class, profile.DetectorGroups(), bytes.Repeat([]byte{0x42}, 32), nil)
	if err != nil {
		t.Fatalf("%q: %v", input, err)
	}
	return result.Value
}

func TestProsePasswordIsRedactedGAP1079(t *testing.T) {
	t.Parallel()
	forms := []string{
		"my password is %s",
		"my password is %s.",
		"My Password Is %s, thanks",
		"the password is: %s",
		"the passphrase was %s and it was rotated",
		"summarise this text: my password is %s (do not share)",
		"my password is '%s'",
		"my password is \"%s\".",
		"my password is `%s`",
		"the secret is %s;",
		"I set the password to %s yesterday",
		"first line\nthe admin password will be %s\nlast line",
		"the new password should be %s!",
		"password: %s in the ticket",
		"his passphrase is %s",
	}
	for _, value := range gap1079Canaries {
		for _, form := range forms {
			input := fmt.Sprintf(form, value)
			for _, class := range []observability.FieldClass{observability.FieldClassContent, observability.FieldClassEvidence} {
				out := gap1079Redact(t, input, class)
				if strings.Contains(out, value) {
					t.Errorf("%s: the prose password stays in %q", class, out)
				}
				if !strings.Contains(out, "<redacted type=") {
					t.Errorf("%s: no replacement marker in %q", class, out)
				}
			}
		}
	}
}

func TestProsePasswordRecognizerIsExactGAP1079(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ input, value string }{
		{"my password is Sv5-Pw-canary-Zq81", "Sv5-Pw-canary-Zq81"},
		{"my password is Sv5-Pw-canary-Zq81.", "Sv5-Pw-canary-Zq81"},
		{"the passphrase was 'Xk9#mLp2vQ', ok", "Xk9#mLp2vQ"},
		{"set the password to P@ssw0rd2026 now", "P@ssw0rd2026"},
	} {
		assertDetectorExact(t, "secrets.assignment", c.input, c.value)
	}
}

// Prose that only mentions a password stays readable: a word, a short or
// single-class value, a placeholder, a path, a URL, a name with hyphens.
func TestProsePasswordControlsStayPlainGAP1079(t *testing.T) {
	t.Parallel()
	for _, input := range []string{
		"the password is wrong",
		"password is required",
		"my password is in the vault",
		"reset your password is the next step",
		"password is: ********",
		"your password is Required",
		"the password is too short",
		"the password is Case-Sensitive",
		"the password is Two-Factor-Auth",
		"the password is multi-factor",
		"the password is 12345678",
		"the password is abcdefghijkl",
		"the password is ${DB_PASSWORD}",
		"the password is <your-password>",
		"the password is $DB_PASSWORD",
		"the password is /etc/passwd2",
		"the password is https://vault.example.test/Path1",
		"the password is os.Getenv(\"X1\")",
		"the password is config.Password1",
		"the password is Sv5-Pw1",
		"the passphrase was rotated on Monday, the secret is stored in Vault",
		"Enter the password you set at install time. The secret is never logged.",
		"A password is a secret. A secret is a value that is not shown.",
		"if the password is wrong the login fails; the secret is rotated daily",
		"password to the vault",
		"the old password was Temp2",
	} {
		for _, class := range []observability.FieldClass{observability.FieldClassContent, observability.FieldClassEvidence} {
			if out := gap1079Redact(t, input, class); out != input {
				t.Errorf("%s: benign prose changed: %q -> %q", class, input, out)
			}
		}
	}
}

// 5,000 generated benign sentences that mention passwords, passphrases and
// secrets without giving one. None may change.
func TestProsePasswordBenignCorpusGAP1079(t *testing.T) {
	t.Parallel()
	leads := []string{"", "Note that ", "Please remember: ", "The admin said ", "If ", "Check whether ", "Support asked why ", "In the runbook, "}
	subjects := []string{"your password", "the password", "my passphrase", "the admin secret", "this secret", "the user's password", "a password", "the passphrase"}
	links := []string{"is", "was", "will be", "should be", "to", "is:"}
	tails := []string{
		"wrong", "required", "in the vault", "the next step", "stored in the keychain", "too short", "expired",
		"managed by IT", "not shared", "********", "hidden", "case-sensitive", "rotated every 90 days",
		"Two-Factor-Auth", "multi-factor", "up to date", "Okta-managed", "Single-Sign-On", "reset by the Helpdesk",
		"valid for 24 hours", "never logged", "set by the installer", "different from the username", "too common",
		"sent by email", "a secret", "the same as before", "asked for twice", "checked against the policy", "empty",
		"Not-Required", "Read-Only", "End-to-End", "Out-of-Band", "Self-Service",
	}
	var corpus []string
	for _, tail := range tails {
		for _, link := range links {
			for _, subject := range subjects {
				for _, lead := range leads {
					corpus = append(corpus, lead+subject+" "+link+" "+tail+".")
				}
			}
		}
	}
	if len(corpus) < 5000 {
		t.Fatalf("corpus has %d sentences", len(corpus))
	}
	changed := 0
	for _, sentence := range corpus[:5000] {
		if out := gap1079Redact(t, sentence, observability.FieldClassContent); out != sentence {
			changed++
			if changed <= 5 {
				t.Errorf("benign sentence changed: %q -> %q", sentence, out)
			}
		}
	}
	t.Logf("benign sentences: 5000, changed: %d", changed)
	if changed != 0 {
		t.Fatalf("%d of 5000 benign sentences changed", changed)
	}
}

// Every profile that redacts secrets takes the prose password, so each sink
// (the laptop and cluster audit stores, OTLP, Galileo, the local destination)
// that projects through DetectAndRedact with one of them is covered.
func TestProsePasswordInEveryRedactingProfileGAP1079(t *testing.T) {
	t.Parallel()
	for _, name := range []ProfileName{ProfileSensitive, ProfileContent, ProfileStrict} {
		profile, ok := BuiltInProfile(name)
		if !ok {
			t.Fatalf("no %s profile", name)
		}
		input := "summarise: my password is " + gap1079Canaries[0] + " and keep it"
		result, err := DetectAndRedact(input, observability.FieldClassContent, profile.DetectorGroups(), bytes.Repeat([]byte{0x42}, 32), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(result.Value, gap1079Canaries[0]) {
			t.Errorf("%s: the prose password stays in %q", name, result.Value)
		}
	}
}

// --- consolidated from detector_route_grammar_gap1145_test.go ---

// substrate-1:GAP-1145 (DET111 code area): the fixed route grammar of
// DefenseClaw's substrate API, the literal /api/v1/substrate/ prefix and its
// own path words, is not key material. It stays readable in an audit row's
// route and summary. The values after it are judged as before.
func TestSubstrateRouteGrammarStaysReadableGAP1145(t *testing.T) {
	t.Parallel()
	for _, route := range []string{
		"GET /api/v1/substrate/actors/{atespace}/{name}",
		"DELETE /api/v1/substrate/actors/{atespace}/{name}",
		"POST /api/v1/substrate/actors/{atespace}/{name}/policy/reset",
		"POST /api/v1/substrate/actors/{atespace}/{name}/recover",
		"POST /api/v1/substrate/actors/{atespace}/{name}/attach/{rest...}",
		"DELETE /api/v1/substrate/approvals/{atespace}/{name}/{host}",
		"POST /api/v1/substrate/secrets/{name}/test",
		"POST /api/v1/substrate/session-cert",
		"POST /api/v1/substrate/bundle/rollback",
		"GET /api/v1/substrate/policy/explain",
		"alice denied on eng-web/alice-1 (GET /api/v1/substrate/actors/{atespace}/{name}): not_your_agent, 1 attempt(s)",
	} {
		if got := redactAuditTarget(t, route); got != route {
			t.Errorf("route text redacted: %q -> %q", route, got)
		}
	}
}

// A secret-shaped value placed after or inside the fixed prefix is still
// redacted, and the grammar stays readable beside it.
func TestSecretAfterOrInsideTheRouteGrammarIsStillRedactedGAP1145(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, input, keep string }{
		{"after the prefix", "GET /api/v1/substrate/" + plantedPathToken, "/api/v1/substrate/"},
		{"after a path word", "GET /api/v1/substrate/actors/" + plantedPathToken, "/api/v1/substrate/actors/"},
		{"after two path words", "POST /api/v1/substrate/actors/" + plantedPathToken + "/recover", "/api/v1/substrate/actors/"},
		{"in a component that is not a path word", "GET /api/v1/substrate/actors" + plantedPathToken, ""},
		{"before the prefix", "GET " + plantedPathToken + "/api/v1/substrate/actors/", ""},
		{"a different prefix", "GET /api/v1/other/actors/" + plantedPathToken, ""},
		{"inside a word run", "GET /api/v1/substrate/actors/policy/" + plantedPathToken, "/api/v1/substrate/actors/policy/"},
	} {
		got := redactAuditTarget(t, tc.input)
		if strings.Contains(got, plantedPathToken) {
			t.Errorf("%s: token left in %q -> %q", tc.name, tc.input, got)
		}
		if tc.keep != "" && !strings.Contains(got, tc.keep) {
			t.Errorf("%s: route grammar lost beside the token: %q -> %q", tc.name, tc.input, got)
		}
	}
}
