// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
)

// aidQuarantineEnrollment is established by the installed enrollment owner.
// The config response carries directives for the authenticated origin but does
// not identify the AI Defense tenant or tell us an enrollment was replaced.
type aidQuarantineEnrollment struct {
	origin string
	device agentquarantine.Enrollment
}

// syncAIDQuarantinePoll hands one authenticated poll to the durable applier.
// The caller supplies the current trusted enrollment and a reporter for the
// local publication receipt. Enforcement outcomes are a separate observation.
func syncAIDQuarantinePoll(
	ctx context.Context,
	poll aidEndpointPoll,
	scope aidQuarantineEnrollment,
	applier *agentquarantine.DirectiveApplier,
	report agentquarantine.DirectiveReceiptReporter,
) error {
	if len(poll.killSwitch) == 0 || bytes.Equal(bytes.TrimSpace(poll.killSwitch), []byte("null")) {
		return nil
	}
	if applier == nil || scope.origin == "" || scope.origin != poll.origin ||
		scope.device.TenantID == "" || scope.device.CMID == "" || scope.device.CMID != poll.deviceCMID {
		return errors.New("AI Defense quarantine poll has no matching trusted enrollment")
	}
	body, ok := decodeExactTrustedJSONObject(poll.killSwitch)
	if !ok {
		return errors.New("invalid AI Defense quarantine directive batch")
	}
	raw, present := body["directives"]
	if !present {
		return nil
	}
	var directives []json.RawMessage
	if err := json.Unmarshal(raw, &directives); err != nil || len(directives) > 64 {
		return errors.New("invalid AI Defense quarantine directive batch")
	}
	verified := make([]agentquarantine.Directive, 0, len(directives))
	for _, directive := range directives {
		row, ok := decodeExactTrustedJSONObject(directive)
		if !ok {
			return errors.New("invalid AI Defense quarantine directive")
		}
		var surfaceID string
		var enabled *bool
		var revision int64
		if json.Unmarshal(row["surface_id"], &surfaceID) != nil ||
			json.Unmarshal(row["enabled"], &enabled) != nil || enabled == nil ||
			json.Unmarshal(row["revision"], &revision) != nil || revision < 1 {
			return errors.New("invalid AI Defense quarantine directive target or revision")
		}
		cmid, product, ok := avcagentid.ParseProductSurfaceID(surfaceID)
		if !ok || cmid != scope.device.CMID {
			return errors.New("invalid AI Defense quarantine directive target")
		}
		if !agentquarantine.SupportsProductKey(product) {
			continue
		}
		verified = append(verified, agentquarantine.Directive{
			TenantID: scope.device.TenantID, SurfaceID: surfaceID,
			Revision: uint64(revision), Engaged: *enabled,
		})
	}
	if len(verified) == 0 {
		return nil
	}
	return applier.SyncVerified(ctx, func(_ context.Context, device agentquarantine.Enrollment) ([]agentquarantine.Directive, error) {
		if device != scope.device {
			return nil, errors.New("AI Defense quarantine applier has a different enrollment")
		}
		return verified, nil
	}, report)
}
