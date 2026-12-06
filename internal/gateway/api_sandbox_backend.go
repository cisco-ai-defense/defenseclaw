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

package gateway

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// stampSandboxBackends fills a status's configured backend and the
// backends set up, from this daemon's configuration.
func (a *APIServer) stampSandboxBackends(st *sandboxapi.Status) {
	if st == nil {
		return
	}
	st.Backends = sandboxapi.SetUpBackends(a.runtimeConfigSnapshot())
	st.Backend = a.configuredSandboxBackend()
}

// configuredSandboxBackend is sandbox.backend, else OpenShell ("" for a
// value this build does not have, which config validation refuses).
func (a *APIServer) configuredSandboxBackend() string {
	configured := ""
	if cfg := a.runtimeConfigSnapshot(); cfg != nil {
		configured = cfg.Sandbox.Backend
	}
	name, err := sandboxbackend.Resolve("", configured)
	if err != nil {
		return ""
	}
	return name
}

// checkSandboxBackend refuses the backend a create, ready or explain
// request uses when this daemon has not set it up. An omitted request
// backend means the configured default, including when that runtime is
// unavailable. The
// daemon's own configuration decides, never the command's: on a managed
// computer the command runs with a synthetic configuration and the
// organization's setting holds.
func (a *APIServer) checkSandboxBackend(requested string) error {
	cfg := a.runtimeConfigSnapshot()
	if strings.TrimSpace(requested) == "" {
		requested = sandboxbackend.Default
		if cfg != nil && strings.TrimSpace(cfg.Sandbox.Backend) != "" {
			requested = cfg.Sandbox.Backend
		}
	}
	managed, requestAccess := false, ""
	if cfg != nil {
		managed = cfg.StandaloneEnterprise()
		requestAccess = cfg.Sandbox.Admin.RequestAccess
	}
	if r := sandboxapi.CheckBackend(requested, sandboxapi.SetUpBackends(cfg), managed, requestAccess); r != nil {
		return r.APIError()
	}
	return nil
}
