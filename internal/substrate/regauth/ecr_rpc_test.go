// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package regauth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
)

func testAWSConfig() aws.Config {
	return aws.Config{
		Region: "us-east-1",
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
				SessionToken:    "test-session-token",
			}, nil
		}),
	}
}

func TestECREndpointURL(t *testing.T) {
	ctx := context.Background()
	override := "https://ecr.internal.example/"
	got, err := ecrEndpointURL(ctx, aws.Config{BaseEndpoint: &override}, "us-east-1", false)
	if err != nil {
		t.Fatalf("ecrEndpointURL BaseEndpoint err: %v", err)
	}
	if got != override {
		t.Fatalf("BaseEndpoint override = %q, want %q", got, override)
	}
	cases := []struct {
		region string
		fips   bool
		want   string
	}{
		{"us-east-1", false, "https://api.ecr.us-east-1.amazonaws.com/"},
		{"us-east-1", true, "https://api.ecr-fips.us-east-1.amazonaws.com/"},
		{"us-gov-west-1", true, "https://api.ecr-fips.us-gov-west-1.amazonaws.com/"},
		{"cn-north-1", false, "https://api.ecr.cn-north-1.amazonaws.com.cn/"},
	}
	for _, tc := range cases {
		got, err := ecrEndpointURL(ctx, aws.Config{}, tc.region, tc.fips)
		if err != nil {
			t.Errorf("ecrEndpointURL(%q, %v) err: %v", tc.region, tc.fips, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ecrEndpointURL(%q, %v) = %q, want %q", tc.region, tc.fips, got, tc.want)
		}
	}
}

func TestECREndpointURLServiceOverrideAndIgnoreSetting(t *testing.T) {
	ctx := context.Background()

	t.Run("AWS_ENDPOINT_URL_ECR alone overrides public regional endpoint", func(t *testing.T) {
		t.Setenv("AWS_ENDPOINT_URL_ECR", "https://vpce-ecr.internal.example")
		t.Setenv("AWS_ENDPOINT_URL", "")
		t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "")
		cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion("us-east-1"))
		if err != nil {
			t.Fatalf("LoadDefaultConfig: %v", err)
		}
		got, err := ecrEndpointURL(ctx, cfg, "us-east-1", false)
		if err != nil {
			t.Fatalf("ecrEndpointURL: %v", err)
		}
		if got != "https://vpce-ecr.internal.example" {
			t.Fatalf("got %q, want %q", got, "https://vpce-ecr.internal.example")
		}
	})

	t.Run("AWS_ENDPOINT_URL_ECR takes precedence over global AWS_ENDPOINT_URL", func(t *testing.T) {
		t.Setenv("AWS_ENDPOINT_URL_ECR", "https://vpce-ecr.internal.example")
		t.Setenv("AWS_ENDPOINT_URL", "https://global.internal.example")
		t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "")
		cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion("us-east-1"))
		if err != nil {
			t.Fatalf("LoadDefaultConfig: %v", err)
		}
		got, err := ecrEndpointURL(ctx, cfg, "us-east-1", false)
		if err != nil {
			t.Fatalf("ecrEndpointURL: %v", err)
		}
		if got != "https://vpce-ecr.internal.example" {
			t.Fatalf("got %q, want %q", got, "https://vpce-ecr.internal.example")
		}
	})

	t.Run("AWS_ENDPOINT_URL global fallback works when ECR-specific is unset", func(t *testing.T) {
		t.Setenv("AWS_ENDPOINT_URL_ECR", "")
		t.Setenv("AWS_ENDPOINT_URL", "https://global.internal.example")
		t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "")
		cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion("us-east-1"))
		if err != nil {
			t.Fatalf("LoadDefaultConfig: %v", err)
		}
		got, err := ecrEndpointURL(ctx, cfg, "us-east-1", false)
		if err != nil {
			t.Fatalf("ecrEndpointURL: %v", err)
		}
		if got != "https://global.internal.example" {
			t.Fatalf("got %q, want %q", got, "https://global.internal.example")
		}
	})

	t.Run("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true disables service and global overrides", func(t *testing.T) {
		t.Setenv("AWS_ENDPOINT_URL_ECR", "https://vpce-ecr.internal.example")
		t.Setenv("AWS_ENDPOINT_URL", "https://global.internal.example")
		t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true")
		cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion("us-east-1"))
		if err != nil {
			t.Fatalf("LoadDefaultConfig: %v", err)
		}
		got, err := ecrEndpointURL(ctx, cfg, "us-east-1", false)
		if err != nil {
			t.Fatalf("ecrEndpointURL: %v", err)
		}
		if got != "https://api.ecr.us-east-1.amazonaws.com/" {
			t.Fatalf("got %q, want default regional endpoint", got)
		}
	})

	t.Run("shared config service-specific ecr endpoint", func(t *testing.T) {
		cfgFile := filepath.Join(t.TempDir(), "config")
		content := "[default]\nservices = corp\n\n[services corp]\necr =\n  endpoint_url = https://shared-ecr.internal.example\n"
		if err := os.WriteFile(cfgFile, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("AWS_CONFIG_FILE", cfgFile)
		t.Setenv("AWS_ENDPOINT_URL_ECR", "")
		t.Setenv("AWS_ENDPOINT_URL", "")
		t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "")
		cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion("us-west-2"))
		if err != nil {
			t.Fatalf("LoadDefaultConfig: %v", err)
		}
		got, err := ecrEndpointURL(ctx, cfg, "us-west-2", false)
		if err != nil {
			t.Fatalf("ecrEndpointURL: %v", err)
		}
		if got != "https://shared-ecr.internal.example" {
			t.Fatalf("got %q, want %q", got, "https://shared-ecr.internal.example")
		}
	})
}

func TestECREndpointURLPreservesConfiguredFIPS(t *testing.T) {
	ctx := context.Background()

	t.Run("AWS_USE_FIPS_ENDPOINT=true selects FIPS for standard dkr.ecr host", func(t *testing.T) {
		t.Setenv("AWS_USE_FIPS_ENDPOINT", "true")
		t.Setenv("AWS_ENDPOINT_URL_ECR", "")
		t.Setenv("AWS_ENDPOINT_URL", "")
		cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion("us-east-1"))
		if err != nil {
			t.Fatalf("LoadDefaultConfig: %v", err)
		}
		got, err := ecrEndpointURL(ctx, cfg, "us-east-1", false)
		if err != nil {
			t.Fatalf("ecrEndpointURL: %v", err)
		}
		if got != "https://api.ecr-fips.us-east-1.amazonaws.com/" {
			t.Fatalf("got %q, want FIPS endpoint", got)
		}
	})

	t.Run("shared config use_fips_endpoint=true selects FIPS", func(t *testing.T) {
		cfgFile := filepath.Join(t.TempDir(), "config")
		if err := os.WriteFile(cfgFile, []byte("[default]\nuse_fips_endpoint = true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("AWS_CONFIG_FILE", cfgFile)
		t.Setenv("AWS_USE_FIPS_ENDPOINT", "")
		t.Setenv("AWS_ENDPOINT_URL_ECR", "")
		t.Setenv("AWS_ENDPOINT_URL", "")
		cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion("us-east-1"))
		if err != nil {
			t.Fatalf("LoadDefaultConfig: %v", err)
		}
		got, err := ecrEndpointURL(ctx, cfg, "us-east-1", false)
		if err != nil {
			t.Fatalf("ecrEndpointURL: %v", err)
		}
		if got != "https://api.ecr-fips.us-east-1.amazonaws.com/" {
			t.Fatalf("got %q, want FIPS endpoint", got)
		}
	})

	t.Run("AWS_USE_FIPS_ENDPOINT=false overrides shared config use_fips_endpoint=true", func(t *testing.T) {
		cfgFile := filepath.Join(t.TempDir(), "config")
		if err := os.WriteFile(cfgFile, []byte("[default]\nuse_fips_endpoint = true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("AWS_CONFIG_FILE", cfgFile)
		t.Setenv("AWS_USE_FIPS_ENDPOINT", "false")
		t.Setenv("AWS_ENDPOINT_URL_ECR", "")
		t.Setenv("AWS_ENDPOINT_URL", "")
		cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion("us-east-1"))
		if err != nil {
			t.Fatalf("LoadDefaultConfig: %v", err)
		}
		got, err := ecrEndpointURL(ctx, cfg, "us-east-1", false)
		if err != nil {
			t.Fatalf("ecrEndpointURL: %v", err)
		}
		if got != "https://api.ecr.us-east-1.amazonaws.com/" {
			t.Fatalf("got %q, want standard regional endpoint", got)
		}
	})

	t.Run("explicit dkr.ecr-fips host stays FIPS", func(t *testing.T) {
		t.Setenv("AWS_USE_FIPS_ENDPOINT", "false")
		t.Setenv("AWS_ENDPOINT_URL_ECR", "")
		t.Setenv("AWS_ENDPOINT_URL", "")
		cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion("us-east-1"))
		if err != nil {
			t.Fatalf("LoadDefaultConfig: %v", err)
		}
		got, err := ecrEndpointURL(ctx, cfg, "us-east-1", true)
		if err != nil {
			t.Fatalf("ecrEndpointURL: %v", err)
		}
		if got != "https://api.ecr-fips.us-east-1.amazonaws.com/" {
			t.Fatalf("got %q, want FIPS endpoint", got)
		}
	})
}

func TestFetchECRAuthorizationTokenSigV4AndParse(t *testing.T) {
	var gotMethod, gotTarget, gotCT, gotAuth, gotToken, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotTarget = r.Header.Get("X-Amz-Target")
		gotCT = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		gotToken = r.Header.Get("X-Amz-Security-Token")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = w.Write([]byte(`{"authorizationData":[{"authorizationToken":"` + b64("AWS:"+marker) + `","expiresAt":1800000000.5}]}`))
	}))
	defer srv.Close()

	user, pass, exp, err := fetchECRAuthorizationToken(context.Background(), testAWSConfig(), srv.URL, "us-east-1", srv.Client())
	if err != nil {
		t.Fatalf("fetchECRAuthorizationToken failed: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method = %q, want POST", gotMethod)
	}
	if gotTarget != ecrGetAuthTokenTarget {
		t.Fatalf("X-Amz-Target = %q, want %q", gotTarget, ecrGetAuthTokenTarget)
	}
	if gotCT != "application/x-amz-json-1.1" {
		t.Fatalf("Content-Type = %q", gotCT)
	}
	if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 ") || !strings.Contains(gotAuth, "/us-east-1/ecr/aws4_request") {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if gotToken != "test-session-token" {
		t.Fatalf("X-Amz-Security-Token = %q", gotToken)
	}
	if gotBody != "{}" {
		t.Fatalf("body = %q, want {}", gotBody)
	}
	if user != "AWS" || pass != marker {
		t.Fatalf("creds = %q/%q", user, pass)
	}
	wantExp := time.Unix(1800000000, 500_000_000).UTC()
	if !exp.Equal(wantExp) {
		t.Fatalf("expiresAt = %v, want %v", exp, wantExp)
	}
}

func TestFetchECRAuthorizationTokenErrors(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"http 403", http.StatusForbidden, `{"__type":"AccessDeniedException","message":"` + marker + `"}`},
		{"bad json", http.StatusOK, `not-json`},
		{"empty list", http.StatusOK, `{"authorizationData":[]}`},
		{"bad base64", http.StatusOK, `{"authorizationData":[{"authorizationToken":"!!bad!!"}]}`},
		{"no colon", http.StatusOK, `{"authorizationData":[{"authorizationToken":"` + b64("nocolon") + `"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			_, _, _, err := fetchECRAuthorizationToken(context.Background(), testAWSConfig(), srv.URL, "us-east-1", srv.Client())
			if err == nil {
				t.Fatal("expected error")
			}
			if strings.Contains(err.Error(), marker) {
				t.Fatalf("error leaked secret: %v", err)
			}
		})
	}
}
