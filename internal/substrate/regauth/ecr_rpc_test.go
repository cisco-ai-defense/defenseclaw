// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package regauth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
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
	override := "https://ecr.internal.example/"
	if got := ecrEndpointURL(aws.Config{BaseEndpoint: &override}, "us-east-1", false); got != override {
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
		if got := ecrEndpointURL(aws.Config{}, tc.region, tc.fips); got != tc.want {
			t.Errorf("ecrEndpointURL(%q, %v) = %q, want %q", tc.region, tc.fips, got, tc.want)
		}
	}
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
