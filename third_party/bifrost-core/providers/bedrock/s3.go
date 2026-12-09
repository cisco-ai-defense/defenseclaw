package bedrock

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

const (
	s3UploadMaxAttempts = 3
	s3MaxRetryAfter     = 5 * time.Second
)

var (
	// s3RetryBaseDelay is the initial exponential backoff delay between
	// transient S3 PUT retries; overridden in tests.
	s3RetryBaseDelay = 200 * time.Millisecond

	// defaultS3HTTPClient imposes transport phase timeouts without a fixed
	// total-request Timeout so large, progressing batch uploads are governed
	// by the caller context deadline instead of a hard 60s ceiling.
	defaultS3HTTPClient = &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}
)

func s3PartitionSuffix(region string) string {
	switch {
	case strings.HasPrefix(region, "cn-"):
		return "amazonaws.com.cn"
	case strings.HasPrefix(region, "us-iso-"):
		return "c2s.ic.gov"
	case strings.HasPrefix(region, "us-isob-"):
		return "sc2s.sgov.gov"
	case strings.HasPrefix(region, "eu-isoe-"):
		return "cloud.adc-e.uk"
	case strings.HasPrefix(region, "us-isof-"):
		return "csp.hci.ic.gov"
	default:
		return "amazonaws.com"
	}
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isLowerASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// validateS3BucketName validates an S3 bucket name before inserting it into an
// HTTPS URL so URL delimiters (#, ?, /, @, :, whitespace, etc.) or path
// traversal segments cannot alter the destination authority or path.
func validateS3BucketName(bucket string) error {
	if len(bucket) < 3 || len(bucket) > 63 {
		return fmt.Errorf("invalid s3 bucket name %q: length must be between 3 and 63 characters", bucket)
	}
	if !isASCIIAlphaNum(bucket[0]) || !isASCIIAlphaNum(bucket[len(bucket)-1]) {
		return fmt.Errorf("invalid s3 bucket name %q: must begin and end with a letter or digit", bucket)
	}
	if strings.Contains(bucket, "..") {
		return fmt.Errorf("invalid s3 bucket name %q: must not contain consecutive dots", bucket)
	}
	for i := 0; i < len(bucket); i++ {
		c := bucket[i]
		if !isASCIIAlphaNum(c) && c != '-' && c != '.' {
			return fmt.Errorf("invalid s3 bucket name %q: disallowed character %q", bucket, c)
		}
	}
	return nil
}

func validateAWSRegion(region string) error {
	if len(region) == 0 || len(region) > 64 {
		return fmt.Errorf("invalid aws region %q", region)
	}
	if !isLowerASCIIAlphaNum(region[0]) || !isLowerASCIIAlphaNum(region[len(region)-1]) {
		return fmt.Errorf("invalid aws region %q", region)
	}
	for i := 0; i < len(region); i++ {
		c := region[i]
		if !isLowerASCIIAlphaNum(c) && c != '-' {
			return fmt.Errorf("invalid aws region %q", region)
		}
	}
	return nil
}

// canUseVirtualHostedS3Bucket reports whether bucket is safe for virtual-hosted
// HTTPS addressing under S3's single-label wildcard TLS certificate
// (*.s3.<region>.<suffix>). Bucket names containing dots or uppercase letters
// must use regional path-style addressing.
func canUseVirtualHostedS3Bucket(bucket string) bool {
	if len(bucket) < 3 || len(bucket) > 63 {
		return false
	}
	if !isLowerASCIIAlphaNum(bucket[0]) || !isLowerASCIIAlphaNum(bucket[len(bucket)-1]) {
		return false
	}
	for i := 0; i < len(bucket); i++ {
		c := bucket[i]
		if !isLowerASCIIAlphaNum(c) && c != '-' {
			return false
		}
	}
	return true
}

func s3ObjectURL(region, bucket, key string) (string, error) {
	if err := validateAWSRegion(region); err != nil {
		return "", err
	}
	if err := validateS3BucketName(bucket); err != nil {
		return "", err
	}
	escapedKey := escapeS3KeyForURL(strings.TrimPrefix(key, "/"))
	suffix := s3PartitionSuffix(region)
	if canUseVirtualHostedS3Bucket(bucket) {
		return fmt.Sprintf("https://%s.s3.%s.%s/%s", bucket, region, suffix, escapedKey), nil
	}
	return fmt.Sprintf("https://s3.%s.%s/%s/%s", region, suffix, url.PathEscape(bucket), escapedKey), nil
}

func isRetryableS3Status(status int) bool {
	return status == http.StatusRequestTimeout ||
		status == http.StatusTooManyRequests ||
		(status >= http.StatusInternalServerError && status <= 599)
}

func s3RetryDelay(attempt int, retryAfterHeader string) time.Duration {
	if retryAfterHeader != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(retryAfterHeader)); err == nil && secs > 0 {
			d := time.Duration(secs) * time.Second
			if d > s3MaxRetryAfter {
				return s3MaxRetryAfter
			}
			return d
		}
	}
	d := s3RetryBaseDelay << attempt
	if d > s3MaxRetryAfter {
		return s3MaxRetryAfter
	}
	return d
}

// uploadToS3 uploads content to an S3 bucket using SigV4-signed HTTP PUT
// without linking the full aws-sdk-go-v2/service/s3 client.
func uploadToS3(
	ctx context.Context,
	accessKey, secretKey string,
	sessionToken *string,
	region string,
	bucket, key string,
	content []byte,
) *schemas.BifrostError {
	reqURL, err := s3ObjectURL(region, bucket, key)
	if err != nil {
		return providerUtils.NewBifrostOperationError(fmt.Sprintf("invalid s3 destination: %s/%s", bucket, key), err)
	}
	return uploadToS3Endpoint(ctx, accessKey, secretKey, sessionToken, region, bucket, key, reqURL, content, nil)
}

func uploadToS3Endpoint(
	ctx context.Context,
	accessKey, secretKey string,
	sessionToken *string,
	region string,
	bucket, key, reqURL string,
	content []byte,
	client *http.Client,
) *schemas.BifrostError {
	var cfg aws.Config
	var err error

	if accessKey != "" && secretKey != "" {
		tok := ""
		if sessionToken != nil {
			tok = *sessionToken
		}
		cfg, err = config.LoadDefaultConfig(ctx,
			config.WithRegion(region),
			config.WithCredentialsProvider(aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{
					AccessKeyID:     accessKey,
					SecretAccessKey: secretKey,
					SessionToken:    tok,
				}, nil
			})),
		)
	} else {
		cfg, err = config.LoadDefaultConfig(ctx, config.WithRegion(region))
	}
	if err != nil {
		return providerUtils.NewBifrostOperationError("failed to load aws config for s3", err)
	}

	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return providerUtils.NewBifrostOperationError("failed to retrieve aws credentials for s3", err)
	}

	sum := sha256.Sum256(content)
	payloadHash := hex.EncodeToString(sum[:])

	httpClient := client
	if httpClient == nil {
		httpClient = defaultS3HTTPClient
	}

	var lastErr *schemas.BifrostError
	for attempt := 0; attempt < s3UploadMaxAttempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, reqURL, bytes.NewReader(content))
		if err != nil {
			return providerUtils.NewBifrostOperationError(fmt.Sprintf("failed to build s3 put request: %s/%s", bucket, key), err)
		}
		req.Header.Set("Content-Type", "application/jsonl")
		req.Header.Set("x-amz-content-sha256", payloadHash)
		req.ContentLength = int64(len(content))

		if err := v4.NewSigner().SignHTTP(ctx, creds, req, payloadHash, "s3", region, time.Now()); err != nil {
			return providerUtils.NewBifrostOperationError(fmt.Sprintf("failed to sign s3 put request: %s/%s", bucket, key), err)
		}

		resp, doErr := httpClient.Do(req)
		if doErr != nil {
			lastErr = providerUtils.NewBifrostOperationError(fmt.Sprintf("failed to upload to s3: %s/%s", bucket, key), doErr)
			if ctx.Err() != nil || attempt == s3UploadMaxAttempts-1 {
				return lastErr
			}
			timer := time.NewTimer(s3RetryDelay(attempt, ""))
			select {
			case <-ctx.Done():
				timer.Stop()
				return providerUtils.NewBifrostOperationError(fmt.Sprintf("failed to upload to s3: %s/%s", bucket, key), ctx.Err())
			case <-timer.C:
			}
			continue
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			return nil
		}

		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		retryAfter := resp.Header.Get("Retry-After")
		_ = resp.Body.Close()

		lastErr = providerUtils.NewProviderAPIError(
			fmt.Sprintf("failed to upload to s3: %s/%s (status %d): %s", bucket, key, resp.StatusCode, strings.TrimSpace(string(body))),
			nil,
			resp.StatusCode,
			nil,
			nil,
		)
		if !isRetryableS3Status(resp.StatusCode) || attempt == s3UploadMaxAttempts-1 {
			return lastErr
		}
		timer := time.NewTimer(s3RetryDelay(attempt, retryAfter))
		select {
		case <-ctx.Done():
			timer.Stop()
			return providerUtils.NewBifrostOperationError(fmt.Sprintf("failed to upload to s3: %s/%s", bucket, key), ctx.Err())
		case <-timer.C:
		}
	}
	return lastErr
}

// generateBatchInputS3Key generates a unique S3 key for batch input files.
func generateBatchInputS3Key(jobName string) string {
	timestamp := time.Now().UnixNano()
	return fmt.Sprintf("bifrost-batch-input/%s-%d.jsonl", jobName, timestamp)
}

// deriveInputS3URIFromOutput derives an input S3 URI from the output S3 URI.
// It uses the same bucket but with a different path for input files.
func deriveInputS3URIFromOutput(outputS3URI, inputKey string) string {
	bucket, _ := parseS3URI(outputS3URI)
	return fmt.Sprintf("s3://%s/%s", bucket, inputKey)
}

// ConvertBedrockRequestsToJSONL converts batch request items to JSONL format for Bedrock.
// Bedrock uses a specific format for batch inference requests.
func ConvertBedrockRequestsToJSONL(requests []schemas.BatchRequestItem, modelID *string) ([]byte, error) {
	// Model ID is required for Bedrock batch JSONL conversion
	if modelID == nil || *modelID == "" {
		return nil, fmt.Errorf("modelID is required for Bedrock batch JSONL conversion")
	}
	// Initialize the buffer
	var buf bytes.Buffer

	// Iterate over the requests
	for _, req := range requests {
		// Build the Bedrock batch request format. modelId belongs at the job
		// level, not inside modelInput, so the record only carries recordId and
		// the raw model invocation body.
		modelInput := map[string]interface{}{}
		bedrockReq := map[string]interface{}{
			"recordId":   req.CustomID,
			"modelInput": modelInput,
		}

		// If the request has a body, use it as the model input parameters
		if req.Body != nil {
			for k, v := range req.Body {
				if k != "model" { // model is set at the job level, not per-record
					modelInput[k] = v
				}
			}
		} else if req.Params != nil {
			for k, v := range req.Params {
				if k != "model" {
					modelInput[k] = v
				}
			}
		}

		// Marshal the request as a JSON line
		line, err := providerUtils.MarshalSorted(bedrockReq)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal batch request item %s: %w", req.CustomID, err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}

	return buf.Bytes(), nil
}
