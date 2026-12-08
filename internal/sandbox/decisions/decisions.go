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

// Package decisions keeps a sandbox user's lasting egress decisions
// outside managed mode, for every sandbox backend: an "always" allow or
// unblock joins sandbox.egress.unblocked and an "always" block
// sandbox.egress.block in config.yaml; a session decision keeps nothing.
// In managed mode the managed gateway keeps them (the backend asks its
// authority), and a manager without one keeps none for future sandboxes.
package decisions

import (
	"context"
	"errors"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
)

// Persister writes "always" decisions to config.yaml.
type Persister interface {
	// AllowAlways adds host to sandbox.egress.unblocked (never
	// sandbox.egress.allow, which also opens private addresses).
	AllowAlways(ctx context.Context, host string) error
	// BlockAlways adds host to sandbox.egress.block.
	BlockAlways(ctx context.Context, host string) error
}

// Keep keeps a decision of kind about host with scope, outside the managed
// gateway: managed is a manager under a managed configuration that has no
// authority to keep decisions (a session decision keeps nothing; an
// "always" one is refused); otherwise an "always" decision goes to p (nil
// refuses it) and a session decision keeps nothing. stored reports that
// the decision was kept.
func Keep(ctx context.Context, p Persister, managed bool, kind, host, scope string) (stored bool, err error) {
	if managed {
		if scope == sandboxrelay.DecisionScopeSession {
			return false, nil
		}
		return false, &sandboxapi.Error{Code: sandboxapi.CodeAdminViolation, Message: sandboxapi.AdminMessage,
			Detail: "the configuration is administrator-owned; decisions cannot be kept for future sandboxes"}
	}
	switch {
	case kind == sandboxrelay.DecisionEgressBlock && scope == sandboxrelay.DecisionScopeAlways:
		return true, persist(ctx, p, host, true)
	case scope == sandboxrelay.DecisionScopeAlways:
		return true, persist(ctx, p, host, false)
	}
	return false, nil
}

func persist(ctx context.Context, p Persister, host string, block bool) error {
	if p == nil {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "always decisions cannot be saved: the configuration is not writable by the daemon")
	}
	var err error
	if block {
		err = p.BlockAlways(ctx, host)
	} else {
		err = p.AllowAlways(ctx, host)
	}
	if err != nil {
		return persistError(err)
	}
	return nil
}

func persistError(err error) error {
	var e *sandboxapi.Error
	if errors.As(err, &e) {
		return e
	}
	return &sandboxapi.Error{Code: sandboxapi.CodeInternal, Message: "save the decision to config.yaml", Detail: err.Error()}
}
