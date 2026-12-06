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
	"context"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// stampSandboxBackends fills a status's configured backend and the runtimes
// actually registered with the live controller.
func (a *APIServer) stampSandboxBackends(st *sandboxapi.Status, controller ...SandboxController) {
	if st == nil {
		return
	}
	cfg := a.runtimeConfigSnapshot()
	st.Backends = registeredSandboxBackends(cfg, controller...)
	st.Backend = resolveConfiguredSandboxBackend(cfg)
}

func (a *APIServer) sandboxContextForName(ctx context.Context, name string, controller SandboxController) (context.Context, error) {
	cfg := a.runtimeConfigSnapshot()
	if resolveConfiguredSandboxBackend(cfg) == "" {
		return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "the configured sandbox backend is invalid")
	}
	if strings.TrimSpace(name) != "" {
		return ctx, nil
	}
	configured, selected, registered := selectedRegisteredSandboxBackend(cfg, controller)
	if selected == "" {
		managed, requestAccess := false, ""
		if cfg != nil {
			managed = cfg.StandaloneEnterprise()
			requestAccess = cfg.Sandbox.Admin.RequestAccess
		}
		if refusal := sandboxapi.CheckBackend(configured, registered, managed, requestAccess); refusal != nil {
			return nil, refusal.APIError()
		}
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "no sandbox backend is registered")
	}
	return backend.WithBackendSelection(ctx, selected), nil
}

// selectedRegisteredSandboxBackend preserves a registered OpenShell path
// when Box is configured but has no runtime yet. Unnamed global policy calls
// and status must not hide the still-usable OpenShell controller.
func selectedRegisteredSandboxBackend(cfg *config.Config, controller SandboxController) (configured, selected string, registered []string) {
	configured = resolveConfiguredSandboxBackend(cfg)
	registered = registeredSandboxBackends(cfg, controller)
	if slices.Contains(registered, configured) {
		return configured, configured, registered
	}
	if configured != "" && slices.Contains(registered, sandboxbackend.OpenShell) {
		return configured, sandboxbackend.OpenShell, registered
	}
	return configured, "", registered
}

// resolveConfiguredSandboxBackend is sandbox.backend, else OpenShell.
// An invalid value yields an empty name and cannot select a fallback.
func resolveConfiguredSandboxBackend(cfg *config.Config) string {
	configured := ""
	if cfg != nil {
		configured = cfg.Sandbox.Backend
	}
	name, err := sandboxbackend.Resolve("", configured)
	if err != nil {
		return ""
	}
	return name
}

// checkedSandboxBackend resolves and checks one request against one daemon
// configuration snapshot. An omitted request backend means the configured
// default, including when that runtime is unavailable. The returned name is
// the name the controller must dispatch, even after a configuration reload.
func (a *APIServer) checkedSandboxBackend(requested string, controller ...SandboxController) (string, error) {
	return checkedSandboxBackendWithConfig(a.runtimeConfigSnapshot(), requested, controller...)
}

// checkedSandboxBackendWithConfig pins admission to the same configuration
// snapshot the caller uses to dispatch. Even an explicit request refuses an
// invalid daemon default; other routes cannot silently bypass bad config.
func checkedSandboxBackendWithConfig(cfg *config.Config, requested string, controller ...SandboxController) (string, error) {
	requested = strings.TrimSpace(requested)
	configured := ""
	if cfg != nil {
		configured = cfg.Sandbox.Backend
	}
	resolved, err := sandboxbackend.Resolve("", configured)
	if err != nil {
		return "", sandboxapi.Errorf(sandboxapi.CodeInvalid, "the configured sandbox backend is invalid")
	}
	if requested == "" {
		requested = resolved
	}
	managed, requestAccess := false, ""
	if cfg != nil {
		managed = cfg.StandaloneEnterprise()
		requestAccess = cfg.Sandbox.Admin.RequestAccess
	}
	if r := sandboxapi.CheckBackend(requested, registeredSandboxBackends(cfg, controller...), managed, requestAccess); r != nil {
		return "", r.APIError()
	}
	return requested, nil
}

// A configured backend is advertised only when the live controller has that
// backend. A standalone controller keeps the original OpenShell-only path.
func registeredSandboxBackends(cfg *config.Config, controller ...SandboxController) []string {
	if len(controller) != 0 && controller[0] != nil {
		if registered, ok := controller[0].(interface{ RegisteredBackends() []string }); ok {
			return registered.RegisteredBackends()
		}
	}
	return sandboxapi.SetUpBackends(cfg)
}
