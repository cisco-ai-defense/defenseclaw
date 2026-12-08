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

package sandboxcli

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
)

// mintBedrockKey uses the invoking account's AWS chain. The signed URL is
// itself the short-term credential; never include an SDK error, which may
// contain credential-provider details, in CLI output.
func (a *App) mintBedrockKey(region string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if a.BedrockKey != nil {
		key, err := a.BedrockKey(ctx, region)
		if err != nil || key == "" {
			return "", errors.New("cannot mint a short-term Bedrock API key: configure this account's AWS profile, SSO session, or instance role on the host")
		}
		return key, nil
	}
	if region == "" {
		region = profiles.DefaultBedrockRegion
	}
	if !awsRegionValid(region) {
		return "", errors.New("bedrock region is invalid")
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return "", errors.New("cannot load this account's AWS credentials for Bedrock: configure an AWS profile, SSO session, or instance role on the host")
	}
	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return "", errors.New("cannot get this account's AWS credentials for Bedrock: refresh the host AWS profile or SSO session, or check the instance role")
	}
	key, err := presignBedrockKey(ctx, creds, region, time.Now())
	if err != nil {
		return "", fmt.Errorf("cannot mint a short-term Bedrock API key: %w", err)
	}
	return key, nil
}

func awsRegionValid(region string) bool {
	if len(region) < 4 || len(region) > 32 || strings.HasPrefix(region, "-") || strings.HasSuffix(region, "-") {
		return false
	}
	for _, c := range region {
		if c != '-' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func presignBedrockKey(ctx context.Context, creds aws.Credentials, region string, now time.Time) (string, error) {
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return "", errors.New("AWS credentials are incomplete")
	}
	const lifetime = 12 * time.Hour
	expires := lifetime
	if creds.CanExpire && creds.Expires.Before(now.Add(lifetime)) {
		expires = creds.Expires.Sub(now) - time.Minute
	}
	if expires < time.Minute {
		return "", errors.New("AWS session expires too soon; refresh the host credentials")
	}
	u := &url.URL{Scheme: "https", Host: "bedrock.amazonaws.com", Path: "/"}
	q := u.Query()
	q.Set("Action", "CallWithBearerToken")
	q.Set("X-Amz-Expires", strconv.Itoa(int(expires/time.Second)))
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), nil)
	if err != nil {
		return "", errors.New("cannot prepare Bedrock signing request")
	}
	empty := sha256.Sum256(nil)
	signed, _, err := v4.NewSigner().PresignHTTP(ctx, creds, req, hex.EncodeToString(empty[:]), "bedrock", region, now)
	if err != nil {
		return "", errors.New("bedrock signing failed")
	}
	return bedrockShortTermPrefix + base64.StdEncoding.EncodeToString([]byte(strings.TrimPrefix(signed, "https://")+"&Version=1")), nil
}
