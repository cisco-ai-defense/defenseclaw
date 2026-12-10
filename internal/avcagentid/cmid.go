// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package avcagentid

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
)

// The device segment of an AVC agent ID is the device claim of the gateway's
// own Cisco cloud management token. The token is a PASETO v2.public token:
// "v2.public." then the unpadded base64url encoding of the JSON claims
// followed by a 64-byte Ed25519 signature, then optionally "." and a
// footer. A v2.public payload is signed, not encrypted, so the gateway can
// read the claim from the token its own credential library returned. The
// signature is not checked here: the token comes from the local library,
// and AI Defense verifies the same token on every request and rejects a
// AVC agent ID whose device is not the token's.

const (
	pasetoV2PublicPrefix = "v2.public."
	ed25519SignatureSize = 64
	// maxTokenBytes bounds the token this package decodes.
	maxTokenBytes = 16 << 10
)

// deviceClaims are the claims that name the device, in the order AI
// Defense's API gateway reads them.
var deviceClaims = []string{"UCID", "ucid", "cmid_ucid", "cmidUcid"}

var (
	errNotV2Public   = errors.New("not a PASETO v2.public token")
	errMalformed     = errors.New("malformed token payload")
	errNoDeviceClaim = errors.New("token carries no device claim")
)

// CMIDFromToken returns the device claim of token, with its case kept.
func CMIDFromToken(token string) (string, error) {
	token = strings.TrimSpace(token)
	if len(token) > maxTokenBytes {
		return "", errMalformed
	}
	body, ok := strings.CutPrefix(token, pasetoV2PublicPrefix)
	if !ok {
		return "", errNotV2Public
	}
	if dot := strings.IndexByte(body, '.'); dot >= 0 {
		body = body[:dot]
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(raw) <= ed25519SignatureSize {
		return "", errMalformed
	}
	var claims map[string]any
	if err := json.Unmarshal(raw[:len(raw)-ed25519SignatureSize], &claims); err != nil {
		return "", errMalformed
	}
	for _, name := range deviceClaims {
		value, _ := claims[name].(string)
		if value = strings.TrimSpace(value); value == "" {
			continue
		}
		if cmid := NormalizeCMID(value); cmid != "" {
			return cmid, nil
		}
		return "", errMalformed
	}
	return "", errNoDeviceClaim
}

// CMIDCache holds the device ID decoded from the latest token. A token is
// decoded once: the cache keeps a digest of the last token it saw, never
// the token. A new token that carries no valid claim keeps the last good
// device ID, which is the device the gateway runs on.
type CMIDCache struct {
	mu        sync.RWMutex
	lastToken [sha256.Size]byte
	seen      bool
	cmid      string
}

// Observe records token and returns the current device ID and whether it
// changed.
func (c *CMIDCache) Observe(token string) (string, bool) {
	if c == nil || strings.TrimSpace(token) == "" {
		return c.CMID(), false
	}
	digest := sha256.Sum256([]byte(token))
	c.mu.RLock()
	same := c.seen && digest == c.lastToken
	current := c.cmid
	c.mu.RUnlock()
	if same {
		return current, false
	}
	cmid, err := CMIDFromToken(token)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastToken, c.seen = digest, true
	if err != nil || cmid == c.cmid {
		return c.cmid, false
	}
	c.cmid = cmid
	return cmid, true
}

// Seed sets the device ID persisted by an earlier run, unless a token has
// named one already.
func (c *CMIDCache) Seed(cmid string) {
	if c == nil {
		return
	}
	cmid = NormalizeCMID(cmid)
	if cmid == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cmid == "" {
		c.cmid = cmid
	}
}

// CMID is the current device ID, or "" when none is known.
func (c *CMIDCache) CMID() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cmid
}
