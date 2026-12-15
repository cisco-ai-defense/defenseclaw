// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// defenseClawInspectUserRejectedTTL is how long an endpoint that rejected
// the identity fields is sent requests without them before they are tried
// again, so an AI Defense upgrade that accepts them is picked up.
const defenseClawInspectUserRejectedTTL = time.Hour

// defenseClawInspectUserRejected maps an endpoint to the time it last
// rejected a request that carried the identity fields.
var defenseClawInspectUserRejected sync.Map
var defenseClawInspectAgentRejected sync.Map

func defenseClawInspectUserRejectedRecently(endpoint string, now time.Time) bool {
	return inspectIdentityRejectedRecently(&defenseClawInspectUserRejected, endpoint, now)
}

func inspectIdentityRejectedRecently(rejections *sync.Map, endpoint string, now time.Time) bool {
	value, ok := rejections.Load(endpoint)
	if !ok {
		return false
	}
	at, ok := value.(time.Time)
	if !ok || now.Sub(at) >= defenseClawInspectUserRejectedTTL {
		rejections.Delete(endpoint)
		return false
	}
	return true
}

// attachDefenseClawInspectUser adds metadata.user and dc_metadata.user to a
// defense_claw inspection payload when the request carries a Secure Client
// identity block, and reports whether it added identity fields. metadata.user
// is the one string AI Defense keys on: the UPN, otherwise the SID or uid.
// The full block, with how far each value is proven, goes in
// dc_metadata.user. Under the AI Defense 2.0 contracts dc_metadata.agent
// names the product surface the request comes from (avcAgentInspectBlock).
// The validation fallback retries without that block before dropping user
// identity. A panic leaves the payload as it was.
func attachDefenseClawInspectUser(ctx context.Context, payload map[string]interface{}, endpoint string) (sent bool) {
	if payload == nil {
		return false
	}
	user, ok := secureClientUserFromContext(ctx)
	agent := avcAgentInspectBlock(ctx)
	now := time.Now()
	ok = ok && !defenseClawInspectUserRejectedRecently(endpoint, now)
	if agent != nil && inspectIdentityRejectedRecently(&defenseClawInspectAgentRejected, endpoint, now) {
		agent = nil
	}
	if !ok && agent == nil {
		return false
	}
	defer func() {
		if r := recover(); r != nil {
			delete(payload, "metadata")
			delete(payload, "dc_metadata")
			sent = false
			secureClientUserWarnf("inspection sent without its end user after a panic: %v", r)
		}
	}()
	dcMetadata := map[string]interface{}{}
	if ok {
		block := map[string]interface{}{
			"id":           user.ID,
			"id_kind":      user.IDKind,
			"id_assurance": string(user.Assurance),
		}
		if user.Name != "" {
			block["name"] = user.Name
		}
		if user.UPN != "" {
			block["upn"] = user.UPN
		}
		key := user.UPN
		if key == "" {
			key = user.ID
		}
		payload["metadata"] = map[string]interface{}{"user": key}
		dcMetadata["user"] = block
	}
	if agent != nil {
		dcMetadata["agent"] = agent
	}
	payload["dc_metadata"] = dcMetadata
	return true
}

type defenseClawInspectIdentityRetry struct {
	droppedAgent bool
	droppedUser  bool
}

func defenseClawInspectUserFallback(sent bool, payload map[string]interface{}, retry *defenseClawInspectIdentityRetry) func() *ScanVerdict {
	if !sent {
		return nil
	}
	return func() *ScanVerdict {
		if metadata, _ := payload["dc_metadata"].(map[string]interface{}); metadata["agent"] != nil {
			delete(metadata, "agent")
			if len(metadata) == 0 {
				delete(payload, "dc_metadata")
			}
			retry.droppedAgent = true
			fmt.Fprintln(defaultLogWriter, "  [cisco-ai-defense] HTTP 400/422 with the agent fields, retrying without them")
			return nil
		}
		delete(payload, "metadata")
		delete(payload, "dc_metadata")
		retry.droppedUser = true
		fmt.Fprintf(defaultLogWriter, "  [cisco-ai-defense] HTTP 400/422 with the end-user fields, retrying without them\n")
		return nil
	}
}

// A successful fallback identifies the last block removed as the one the
// endpoint would not accept. Otherwise the reason stays unknown.
func (retry defenseClawInspectIdentityRetry) recordRejection(verdict *ScanVerdict, endpoint string) {
	if verdict == nil {
		return
	}
	if retry.droppedUser {
		defenseClawInspectUserRejected.Store(endpoint, time.Now())
	} else if retry.droppedAgent {
		defenseClawInspectAgentRejected.Store(endpoint, time.Now())
	}
}
