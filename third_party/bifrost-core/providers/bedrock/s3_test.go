package bedrock

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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

func TestUploadToS3EndpointReturnsErrorOnHTTPFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
}

func TestS3ObjectURLPartitions(t *testing.T) {
	cases := []struct {
		region string
		want   string
	}{
		{"us-east-1", "https://b.s3.us-east-1.amazonaws.com/dir/f.jsonl"},
		{"cn-north-1", "https://b.s3.cn-north-1.amazonaws.com.cn/dir/f.jsonl"},
		{"us-gov-west-1", "https://b.s3.us-gov-west-1.amazonaws.com/dir/f.jsonl"},
	}
	for _, tc := range cases {
		if got := s3ObjectURL(tc.region, "b", "dir/f.jsonl"); got != tc.want {
			t.Errorf("s3ObjectURL(%q) = %q, want %q", tc.region, got, tc.want)
		}
	}
}
