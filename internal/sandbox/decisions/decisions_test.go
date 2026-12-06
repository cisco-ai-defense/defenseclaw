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

package decisions

import (
	"context"
	"errors"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
)

type persister struct {
	allow, block []string
	err          error
}

func (p *persister) AllowAlways(_ context.Context, host string) error {
	p.allow = append(p.allow, host)
	return p.err
}

func (p *persister) BlockAlways(_ context.Context, host string) error {
	p.block = append(p.block, host)
	return p.err
}

// An "always" allow, unblock or block is written to config.yaml; a session
// decision keeps nothing; a managed configuration without an authority
// keeps none and refuses "always"; no writable configuration refuses it.
func TestKeep(t *testing.T) {
	ctx := context.Background()
	p := &persister{}
	for _, c := range []struct {
		kind, scope string
		stored      bool
	}{
		{sandboxrelay.DecisionEgressAllow, sandboxrelay.DecisionScopeAlways, true},
		{sandboxrelay.DecisionUnblock, sandboxrelay.DecisionScopeAlways, true},
		{sandboxrelay.DecisionEgressBlock, sandboxrelay.DecisionScopeAlways, true},
		{sandboxrelay.DecisionEgressAllow, sandboxrelay.DecisionScopeSession, false},
	} {
		stored, err := Keep(ctx, p, false, c.kind, "a.example", c.scope)
		if err != nil || stored != c.stored {
			t.Errorf("Keep(%s, %s) = %v, %v", c.kind, c.scope, stored, err)
		}
	}
	if len(p.allow) != 2 || len(p.block) != 1 {
		t.Fatalf("written allow %v block %v", p.allow, p.block)
	}
	if stored, err := Keep(ctx, p, true, sandboxrelay.DecisionEgressAllow, "a.example", sandboxrelay.DecisionScopeSession); stored || err != nil {
		t.Fatalf("managed session = %v, %v", stored, err)
	}
	if _, err := Keep(ctx, p, true, sandboxrelay.DecisionEgressAllow, "a.example", sandboxrelay.DecisionScopeAlways); !sandboxapi.IsCode(err, sandboxapi.CodeAdminViolation) {
		t.Fatalf("managed always = %v", err)
	}
	if _, err := Keep(ctx, nil, false, sandboxrelay.DecisionEgressAllow, "a.example", sandboxrelay.DecisionScopeAlways); !sandboxapi.IsCode(err, sandboxapi.CodeUnavailable) {
		t.Fatalf("no configuration = %v", err)
	}
	p.err = errors.New("disk full")
	if _, err := Keep(ctx, p, false, sandboxrelay.DecisionEgressBlock, "a.example", sandboxrelay.DecisionScopeAlways); !sandboxapi.IsCode(err, sandboxapi.CodeInternal) {
		t.Fatalf("write failure = %v", err)
	}
}
