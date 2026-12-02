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

package sandboxapi

import (
	"context"
	"net/http"
	"net/url"
)

// PathPolicyRendered serves `sandbox policy show --rendered`: GET with
// ?name=<sandbox>, the backend-native policy one of the caller's sandboxes
// runs with now.
const PathPolicyRendered = "/api/v1/sandbox/policy/rendered"

// The sources of a RenderedPolicy.
const (
	// RenderedSourceLive: read from the backend now (OpenShell: the policy
	// its gateway enforces, every approve, unblock and host-port change
	// since create included).
	RenderedSourceLive = "live"
	// RenderedSourcePending: written for the backend, which applies it at
	// the sandbox's next start (a backend without live policy reload).
	RenderedSourcePending = "pending"
)

// FormatOpenShellPolicyYAML is OpenShell's sandbox policy YAML.
const FormatOpenShellPolicyYAML = "openshell-policy-yaml"

// RenderedPolicy is the backend-native policy of one sandbox, as one or
// more files. testdata/rendered_policy.schema.json pins the shape.
type RenderedPolicy struct {
	Backend string         `json:"backend"`
	Sandbox string         `json:"sandbox"`
	Source  string         `json:"source"`
	Files   []RenderedFile `json:"files"`
}

// RenderedFile is one file of a RenderedPolicy.
type RenderedFile struct {
	Name    string `json:"name"`
	Format  string `json:"format"`
	Content string `json:"content"`
	// Unshown names what the backend holds for this file that its format
	// cannot carry (a field or a value with no key in the file format), by
	// field name only, never by value: Content is not the whole live policy
	// when it is set.
	Unshown []string `json:"unshown,omitempty"`
}

// RenderedPolicy asks the daemon for the live policy of sandbox name.
func (c *Client) RenderedPolicy(ctx context.Context, name string) (*RenderedPolicy, error) {
	var out RenderedPolicy
	if err := c.do(ctx, http.MethodGet, PathPolicyRendered, url.Values{"name": {name}}, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
