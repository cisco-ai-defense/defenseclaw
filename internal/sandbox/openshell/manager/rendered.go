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

package manager

import (
	"context"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/policy"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// renderedPolicyFile is the one file of an OpenShell sandbox's rendered
// policy.
const renderedPolicyFile = "policy.yaml"

// RenderedPolicy is the policy OpenShell enforces for one of this daemon's
// sandboxes now, read from its gateway as enforceApprovedRules reads it:
// not re-rendered from the record, which misses the image's user, the
// gateway port, host ports, mounts and every approve and host-port change
// since create (an unblock is DefenseClaw's own egress decision and does
// not change the OpenShell policy). A name that is not one of this daemon's
// DefenseClaw sandboxes is not found, so no other sandbox on the gateway
// can be read through it.
func (m *Manager) RenderedPolicy(ctx context.Context, name string) (*sandboxapi.RenderedPolicy, error) {
	if _, err := m.box(name); err != nil {
		return nil, err
	}
	gw, err := m.gateway(ctx)
	if err != nil {
		return nil, err
	}
	cfg, err := gw.Client.SandboxConfig(ctx, name)
	if err != nil {
		return nil, upstream("read the policy of sandbox "+name, err)
	}
	if cfg == nil || cfg.Policy == nil {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUpstream, "OpenShell holds no policy for sandbox %s", name)
	}
	// Written as OpenShell holds it, not validated as a policy DefenseClaw
	// would create: a policy changed outside DefenseClaw is the drift this
	// read exists to show. What the file format cannot carry is named in
	// Unshown, by field, never by value.
	doc, unshown, err := policy.MarshalYAML(cfg.Policy)
	if err != nil {
		return nil, sandboxapi.Errorf(sandboxapi.CodeInternal, "write the policy of sandbox %s as YAML: %v", name, err)
	}
	return &sandboxapi.RenderedPolicy{
		Backend: sandboxbackend.OpenShell, Sandbox: name, Source: sandboxapi.RenderedSourceLive,
		Files: []sandboxapi.RenderedFile{{Name: renderedPolicyFile, Format: sandboxapi.FormatOpenShellPolicyYAML, Content: string(doc), Unshown: unshown}},
	}, nil
}
