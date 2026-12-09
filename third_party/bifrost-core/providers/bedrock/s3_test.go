package bedrock

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestUploadToS3EndpointSignsAndUploads(t *testing.T) {
	var gotMethod, gotCT, gotHash, gotAuth, gotToken string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotCT = r.Header.Get("Content-Type")
		gotHash = r.Header.Get("x-amz-content-sha256")
		gotAuth = r.Header.Get("Authorization")
		gotToken = r.Header.Get("X-Amz-Security-Token")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tok := "session-tok"
	payload := []byte("{\"recordId\":\"1\"}\n")
	if err := uploadToS3Endpoint(
		context.Background(),
		"AKIAIOSFODNN7EXAMPLE",
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		&tok,
		"us-east-1",
		"my-bucket",
		"bifrost-batch-input/job.jsonl",
		srv.URL+"/bifrost-batch-input/job.jsonl",
		payload,
		srv.Client(),
	); err != nil {
		t.Fatalf("uploadToS3Endpoint failed: %v", err)
	}
	if gotMethod != http.MethodPut {
		t.Fatalf("method = %q, want PUT", gotMethod)
	}
	if gotCT != "application/jsonl" {
		t.Fatalf("Content-Type = %q, want application/jsonl", gotCT)
	}
	if gotHash == "" {
		t.Fatal("missing x-amz-content-sha256 header")
	}
	if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 ") || !strings.Contains(gotAuth, "/us-east-1/s3/aws4_request") {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if gotToken != tok {
		t.Fatalf("X-Amz-Security-Token = %q, want %q", gotToken, tok)
	}
	if string(gotBody) != string(payload) {
		t.Fatalf("body = %q, want %q", gotBody, payload)
	}
}

func TestUploadToS3EndpointReturnsErrorOnHTTPFailureWithoutRetrying4xx(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("AccessDenied"))
	}))
	defer srv.Close()

	err := uploadToS3Endpoint(
		context.Background(),
		"AKIAIOSFODNN7EXAMPLE",
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		nil,
		"us-east-1",
		"my-bucket",
		"k.jsonl",
		srv.URL+"/k.jsonl",
		[]byte("{}"),
		srv.Client(),
	)
	if err == nil {
		t.Fatal("expected error on 403")
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("403 attempts = %d, want 1 (must not retry non-transient 4xx)", got)
	}
}

func TestUploadToS3EndpointRetriesTransient503WithFreshBodyAndSignature(t *testing.T) {
	origDelay := s3RetryBaseDelay
	s3RetryBaseDelay = time.Millisecond
	t.Cleanup(func() { s3RetryBaseDelay = origDelay })

	var attempts atomic.Int32
	var bodies []string
	var authHeaders []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("SlowDown"))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	payload := []byte("{\"recordId\":\"retry-ok\"}\n")
	if err := uploadToS3Endpoint(
		context.Background(),
		"AKIAIOSFODNN7EXAMPLE",
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		nil,
		"us-east-1",
		"my-bucket",
		"k.jsonl",
		srv.URL+"/k.jsonl",
		payload,
		srv.Client(),
	); err != nil {
		t.Fatalf("expected transient 503 recovery on attempt 3, got err: %v", err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
	for i, body := range bodies {
		if body != string(payload) {
			t.Fatalf("attempt %d body = %q, want %q", i+1, body, payload)
		}
		if !strings.HasPrefix(authHeaders[i], "AWS4-HMAC-SHA256 ") {
			t.Fatalf("attempt %d missing SigV4 header: %q", i+1, authHeaders[i])
		}
	}
}

func TestDefaultS3HTTPClientHasNoHardTotalTimeout(t *testing.T) {
	if defaultS3HTTPClient.Timeout != 0 {
		t.Fatalf("defaultS3HTTPClient.Timeout = %v, want 0 (must rely on caller context + transport phase timeouts)", defaultS3HTTPClient.Timeout)
	}
	tr, ok := defaultS3HTTPClient.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatal("defaultS3HTTPClient.Transport must be *http.Transport")
	}
	if tr.TLSHandshakeTimeout <= 0 || tr.ResponseHeaderTimeout <= 0 {
		t.Fatalf("expected transport phase timeouts, got TLS=%v ResponseHeader=%v", tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout)
	}
}

func TestS3ObjectURLPartitionsAndPathStyleForDottedBuckets(t *testing.T) {
	cases := []struct {
		region string
		bucket string
		key    string
		want   string
	}{
		{"us-east-1", "my-bucket", "dir/f.jsonl", "https://my-bucket.s3.us-east-1.amazonaws.com/dir/f.jsonl"},
		{"cn-north-1", "my-bucket", "dir/f.jsonl", "https://my-bucket.s3.cn-north-1.amazonaws.com.cn/dir/f.jsonl"},
		{"us-gov-west-1", "my-bucket", "dir/f.jsonl", "https://my-bucket.s3.us-gov-west-1.amazonaws.com/dir/f.jsonl"},
		{"us-east-1", "company.batch.inputs", "dir/f.jsonl", "https://s3.us-east-1.amazonaws.com/company.batch.inputs/dir/f.jsonl"},
		{"eu-west-1", "batch.data", "/output/job.jsonl", "https://s3.eu-west-1.amazonaws.com/batch.data/output/job.jsonl"},
		{"cn-north-1", "company.batch.inputs", "dir/f.jsonl", "https://s3.cn-north-1.amazonaws.com.cn/company.batch.inputs/dir/f.jsonl"},
	}
	for _, tc := range cases {
		got, err := s3ObjectURL(tc.region, tc.bucket, tc.key)
		if err != nil {
			t.Errorf("s3ObjectURL(%q, %q, %q) unexpected error: %v", tc.region, tc.bucket, tc.key, err)
			continue
		}
		if got != tc.want {
			t.Errorf("s3ObjectURL(%q, %q, %q) = %q, want %q", tc.region, tc.bucket, tc.key, got, tc.want)
		}
		parsed, err := url.Parse(got)
		if err != nil {
			t.Errorf("url.Parse(%q): %v", got, err)
			continue
		}
		if !strings.HasSuffix(parsed.Hostname(), ".amazonaws.com") && !strings.HasSuffix(parsed.Hostname(), ".amazonaws.com.cn") {
			t.Errorf("unexpected host %q for %q", parsed.Hostname(), got)
		}
	}
}

func TestS3ObjectURLRejectsInvalidBucketAndAuthorityInjection(t *testing.T) {
	badBuckets := []string{
		"",
		"ab",
		"attacker.example#",
		"attacker.example?x=1",
		"attacker.example/foo",
		"user@attacker.example",
		"attacker.example:8443",
		"bad..bucket",
		"-leading-hyphen",
		"trailing-hyphen-",
		".leading-dot",
		"trailing-dot.",
		"bucket with spaces",
	}
	for _, bucket := range badBuckets {
		if got, err := s3ObjectURL("us-east-1", bucket, "output/job.jsonl"); err == nil {
			t.Errorf("s3ObjectURL(us-east-1, %q) succeeded with %q, want error", bucket, got)
		}
	}

	// Verify uploadToS3 fails before making any network request when output_s3_uri contains authority injection.
	bucket, key := parseS3URI("s3://attacker.example#/output/job.jsonl")
	if err := uploadToS3(context.Background(), "AKIA", "SECRET", nil, "us-east-1", bucket, key, []byte("{}")); err == nil {
		t.Fatal("uploadToS3 accepted authority-injected bucket")
	}
}
