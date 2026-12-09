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

package regauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/substrate/attest"
)

// ECR token timing: a token is valid for 12 hours; it is replaced half an
// hour before it expires, and a failed fetch is not retried for 30 seconds
// (every verification in that window fails retryable, never anonymously).
const (
	ecrRefreshBefore        = 30 * time.Minute
	ecrRetryAfter           = 30 * time.Second
	ecrFetchTimeout         = 30 * time.Second
	ecrServiceSDKID         = "ECR"
	ecrGetAuthTokenTarget   = "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken"
	ecrGetAuthTokenBody     = "{}"
	ecrMaxResponseBodyBytes = 1 << 20
)

var ecrEmptyObjectSHA256 = func() string {
	sum := sha256.Sum256([]byte(ecrGetAuthTokenBody))
	return hex.EncodeToString(sum[:])
}()

// ECRFetcher gets an ECR login for a region: the user, the password and
// when it expires.
type ECRFetcher func(ctx context.Context, region string, fips bool) (user, password string, expires time.Time, err error)

// ECR logs in to the listed Amazon ECR registry hosts with
// ecr:GetAuthorizationToken, using the AWS SDK default credential chain
// (on EKS: IRSA or EKS Pod Identity on the pod's ServiceAccount). A host
// that is not listed gets no login, even another ECR host.
type ECR struct {
	hosts map[string]ecrHost
	fetch ECRFetcher
	now   func() time.Time

	mu    sync.Mutex
	cache map[string]ecrToken
}

type ecrHost struct {
	region string
	fips   bool
}

type ecrToken struct {
	cred    attest.Credential
	expires time.Time
	err     error
	at      time.Time
	// failedAt is the last failed refresh of a token that is still valid.
	failedAt time.Time
}

// NewECR returns the source for hosts (config.ParseECRRegistryHost form;
// other names are ignored, config validation refuses them). A nil fetch is
// the AWS SDK default credential chain + SigV4 GetAuthorizationToken RPC.
func NewECR(hosts []string, fetch ECRFetcher) *ECR {
	if fetch == nil {
		fetch = sdkECRLogin
	}
	e := &ECR{hosts: map[string]ecrHost{}, fetch: fetch, now: time.Now, cache: map[string]ecrToken{}}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if _, region, fips, ok := config.ParseECRRegistryHost(h); ok {
			e.hosts[h] = ecrHost{region: region, fips: fips}
		}
	}
	return e
}

// Credential implements attest.CredentialSource.
func (e *ECR) Credential(ctx context.Context, host string) (attest.Credential, bool, error) {
	host = strings.ToLower(host)
	h, ok := e.hosts[host]
	if !ok {
		return attest.Credential{}, false, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	t, have := e.cache[host]
	switch {
	case have && t.err == nil && now.Before(t.expires.Add(-ecrRefreshBefore)):
		return t.cred, true, nil
	case have && t.err == nil && now.Before(t.expires) && now.Sub(t.failedAt) < ecrRetryAfter:
		return t.cred, true, nil
	case have && t.err != nil && now.Sub(t.at) < ecrRetryAfter:
		return attest.Credential{}, false, t.err
	}
	fctx, cancel := context.WithTimeout(ctx, ecrFetchTimeout)
	defer cancel()
	user, pass, exp, err := e.fetch(fctx, h.region, h.fips)
	if err == nil && (user == "" || pass == "") {
		err = errors.New("the authorization data is empty")
	}
	if err != nil {
		// A token that is still valid outlives a failed refresh.
		if have && t.err == nil && now.Before(t.expires) {
			t.failedAt = now
			e.cache[host] = t
			return t.cred, true, nil
		}
		err = fmt.Errorf("amazon ECR login for %s: %w", host, err)
		e.cache[host] = ecrToken{err: err, at: now}
		return attest.Credential{}, false, err
	}
	if exp.IsZero() {
		exp = now.Add(time.Hour)
	}
	c := attest.Credential{Username: user, Password: pass}
	e.cache[host] = ecrToken{cred: c, expires: exp, at: now}
	return c, true, nil
}

func ecrPartitionSuffix(region string) string {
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

type serviceBaseEndpointProvider interface {
	GetServiceBaseEndpoint(ctx context.Context, sdkID string) (string, bool, error)
}

type useFIPSEndpointProvider interface {
	GetUseFIPSEndpoint(ctx context.Context) (aws.FIPSEndpointState, bool, error)
}

func resolveECRServiceEndpoint(ctx context.Context, cfg aws.Config) (string, bool, error) {
	ignore, found, err := awsconfig.GetIgnoreConfiguredEndpoints(ctx, cfg.ConfigSources)
	if err != nil {
		return "", false, err
	}
	if found && ignore {
		return "", false, nil
	}
	for _, src := range cfg.ConfigSources {
		p, ok := src.(serviceBaseEndpointProvider)
		if !ok {
			continue
		}
		ep, ok, err := p.GetServiceBaseEndpoint(ctx, ecrServiceSDKID)
		if err != nil {
			return "", false, err
		}
		if ok {
			ep = strings.TrimSpace(ep)
			if ep != "" {
				return ep, true, nil
			}
		}
	}
	if cfg.BaseEndpoint != nil {
		if ep := strings.TrimSpace(*cfg.BaseEndpoint); ep != "" {
			return ep, true, nil
		}
	}
	return "", false, nil
}

func resolveECRUseFIPS(ctx context.Context, cfg aws.Config, explicitFIPS bool) (bool, error) {
	if explicitFIPS {
		return true, nil
	}
	for _, src := range cfg.ConfigSources {
		p, ok := src.(useFIPSEndpointProvider)
		if !ok {
			continue
		}
		state, found, err := p.GetUseFIPSEndpoint(ctx)
		if err != nil {
			return false, err
		}
		if found {
			return state == aws.FIPSEndpointStateEnabled, nil
		}
	}
	return false, nil
}

func ecrEndpointURL(ctx context.Context, cfg aws.Config, region string, fips bool) (string, error) {
	if ep, ok, err := resolveECRServiceEndpoint(ctx, cfg); err != nil {
		return "", err
	} else if ok {
		return ep, nil
	}
	useFIPS, err := resolveECRUseFIPS(ctx, cfg, fips)
	if err != nil {
		return "", err
	}
	prefix := "api.ecr"
	if useFIPS {
		prefix = "api.ecr-fips"
	}
	return fmt.Sprintf("https://%s.%s.%s/", prefix, region, ecrPartitionSuffix(region)), nil
}

type ecrAuthTokenResponse struct {
	AuthorizationData []struct {
		AuthorizationToken string  `json:"authorizationToken"`
		ExpiresAt          float64 `json:"expiresAt"`
	} `json:"authorizationData"`
}

// sdkECRLogin is ecr:GetAuthorizationToken through the default chain using
// SigV4-signed JSON 1.1 RPC so the gateway does not link the full
// aws-sdk-go-v2/service/ecr client.
func sdkECRLogin(ctx context.Context, region string, fips bool) (string, string, time.Time, error) {
	opts := []func(*awsconfig.LoadOptions) error{awsconfig.WithRegion(region)}
	if fips {
		opts = append(opts, awsconfig.WithUseFIPSEndpoint(aws.FIPSEndpointStateEnabled))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return "", "", time.Time{}, err
	}
	endpoint, err := ecrEndpointURL(ctx, cfg, region, fips)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return fetchECRAuthorizationToken(ctx, cfg, endpoint, region, nil)
}

func fetchECRAuthorizationToken(
	ctx context.Context,
	cfg aws.Config,
	endpoint, region string,
	httpClient *http.Client,
) (string, string, time.Time, error) {
	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return "", "", time.Time{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewBufferString(ecrGetAuthTokenBody))
	if err != nil {
		return "", "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", ecrGetAuthTokenTarget)
	req.ContentLength = int64(len(ecrGetAuthTokenBody))

	if err := v4.NewSigner().SignHTTP(ctx, creds, req, ecrEmptyObjectSHA256, "ecr", region, time.Now()); err != nil {
		return "", "", time.Time{}, err
	}

	var resp *http.Response
	if httpClient != nil {
		resp, err = httpClient.Do(req)
	} else if cfg.HTTPClient != nil {
		resp, err = cfg.HTTPClient.Do(req)
	} else {
		resp, err = (&http.Client{Timeout: ecrFetchTimeout}).Do(req)
	}
	if err != nil {
		return "", "", time.Time{}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, ecrMaxResponseBodyBytes))
	if err != nil {
		return "", "", time.Time{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", time.Time{}, fmt.Errorf("ecr GetAuthorizationToken returned HTTP %d", resp.StatusCode)
	}

	var out ecrAuthTokenResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return "", "", time.Time{}, errors.New("ecr GetAuthorizationToken response is not valid JSON")
	}
	if len(out.AuthorizationData) == 0 || out.AuthorizationData[0].AuthorizationToken == "" {
		return "", "", time.Time{}, errors.New("no authorization data")
	}
	ad := out.AuthorizationData[0]
	raw, err := base64.StdEncoding.DecodeString(ad.AuthorizationToken)
	if err != nil {
		return "", "", time.Time{}, errors.New("the authorization token is not base64")
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", "", time.Time{}, errors.New("the authorization token is not user:password")
	}
	var expiresAt time.Time
	if ad.ExpiresAt > 0 && !math.IsNaN(ad.ExpiresAt) && !math.IsInf(ad.ExpiresAt, 0) {
		sec, frac := math.Modf(ad.ExpiresAt)
		expiresAt = time.Unix(int64(sec), int64(frac*float64(time.Second))).UTC()
	}
	return user, pass, expiresAt, nil
}
