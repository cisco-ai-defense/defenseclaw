package bedrock

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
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

func s3ObjectURL(region, bucket, key string) string {
	return fmt.Sprintf("https://%s.s3.%s.%s/%s", bucket, region, s3PartitionSuffix(region), escapeS3KeyForURL(key))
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
	return uploadToS3Endpoint(ctx, accessKey, secretKey, sessionToken, region, bucket, key, s3ObjectURL(region, bucket, key), content, nil)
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

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, reqURL, bytes.NewReader(content))
	if err != nil {
		return providerUtils.NewBifrostOperationError(fmt.Sprintf("failed to build s3 put request: %s/%s", bucket, key), err)
	}
	sum := sha256.Sum256(content)
	payloadHash := hex.EncodeToString(sum[:])
	req.Header.Set("Content-Type", "application/jsonl")
	req.Header.Set("x-amz-content-sha256", payloadHash)
	req.ContentLength = int64(len(content))

	if err := v4.NewSigner().SignHTTP(ctx, creds, req, payloadHash, "s3", region, time.Now()); err != nil {
		return providerUtils.NewBifrostOperationError(fmt.Sprintf("failed to sign s3 put request: %s/%s", bucket, key), err)
	}

	httpClient := client
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return providerUtils.NewBifrostOperationError(fmt.Sprintf("failed to upload to s3: %s/%s", bucket, key), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return providerUtils.NewProviderAPIError(fmt.Sprintf("failed to upload to s3: %s/%s (status %d): %s", bucket, key, resp.StatusCode, strings.TrimSpace(string(body))), nil, resp.StatusCode, nil, nil)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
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
