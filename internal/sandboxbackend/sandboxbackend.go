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

// Package sandboxbackend is the table of sandbox backends this build knows:
// their names (the values of sandbox.backend and --backend), display names
// and capabilities. It imports nothing of DefenseClaw, so config, sandboxapi
// and the CLI all read one list (cli/defenseclaw/sandbox_backends.py mirrors
// it).
package sandboxbackend

import (
	"fmt"
	"maps"
	"strings"
)

// OpenShell is the NVIDIA OpenShell backend, the default.
const OpenShell = "openshell"

// Box is the Strands Box backend. Its runtime is registered separately.
const Box = "box"

// Default is the backend when neither --backend nor sandbox.backend names one.
const Default = OpenShell

// Capability names one thing a backend can or cannot do. The set is closed:
// a new backend sets values, it adds no names.
type Capability string

// The capabilities, in the order `sandbox backends` lists them.
const (
	// HostPorts: `sandbox run --host-port` (a sandbox reaches a port on this computer).
	HostPorts Capability = "host_ports"
	// ProcessTree: `sandbox ps --tree` and `run --process-tree`.
	ProcessTree Capability = "process_tree"
	// Context: `sandbox run --context`.
	Context Capability = "context"
	// Copy: `sandbox run --copy` (the run works on a copy of the project).
	Copy Capability = "copy"
	// CPU and Memory: `sandbox run --cpu` and `--memory`.
	CPU    Capability = "cpu"
	Memory Capability = "memory"
	// ResourceLimits: a pack or administrator limit (admin.max_resources) is enforced.
	ResourceLimits Capability = "resource_limits"
	// Images: harness images (`sandbox image`, `run --no-build`).
	Images Capability = "images"
	// KernelFeed: `sandbox kernel-feed`.
	KernelFeed Capability = "kernel_feed"
	// PolicySuggest: `sandbox policy suggest` (the backend triages blocked requests).
	PolicySuggest Capability = "policy_suggest"
	// Discover: `sandbox discover` (sandboxes this DefenseClaw did not create).
	Discover Capability = "discover"
	// EndVM: `sandbox start --end-vm`.
	EndVM Capability = "end_vm"
	// LivePolicyReload: an approval or unblock applies to a running sandbox,
	// not only at its next start.
	LivePolicyReload Capability = "live_policy_reload"
	// URLRules and AskHosts: the url_rules and ask_hosts keys are enforced.
	URLRules Capability = "url_rules"
	AskHosts Capability = "ask_hosts"
)

// Capabilities is every capability name, in listing order.
var Capabilities = []Capability{
	HostPorts, ProcessTree, Context, Copy, CPU, Memory, ResourceLimits, Images, KernelFeed,
	PolicySuggest, Discover, EndVM, LivePolicyReload, URLRules, AskHosts,
}

// Info is one backend of the table.
type Info struct {
	// Name is the value of sandbox.backend and --backend.
	Name string
	// DisplayName is the name messages use ("OpenShell").
	DisplayName string
	// Preview marks a backend shipped as a preview.
	Preview bool
	// Capabilities holds every name of Capabilities.
	Capabilities map[Capability]bool
}

// Label is the display name, with "(preview)" for a preview backend.
func (i Info) Label() string {
	if i.Preview {
		return i.DisplayName + " (preview)"
	}
	return i.DisplayName
}

// Can reports whether the backend has a capability.
func (i Info) Can(c Capability) bool { return i.Capabilities[c] }

var table = []Info{
	{
		Name:        OpenShell,
		DisplayName: "OpenShell",
		Capabilities: map[Capability]bool{
			HostPorts: true, ProcessTree: true, Context: true, Copy: true, CPU: true, Memory: true,
			ResourceLimits: true, Images: true, KernelFeed: true, PolicySuggest: true, Discover: true,
			EndVM: true, LivePolicyReload: true,
			// url_rules and ask_hosts are Agent Substrate keys; OpenShell ignores them.
			URLRules: false, AskHosts: false,
		},
	},
	{
		Name: Box, DisplayName: "Strands Box", Preview: true,
		// E3 makes the backend known, but no runtime capability is exposed
		// until the implementation that enforces it is registered.
		Capabilities: map[Capability]bool{
			HostPorts: false, ProcessTree: false, Context: false, Copy: false,
			CPU: false, Memory: false, ResourceLimits: false, Images: false,
			KernelFeed: false, PolicySuggest: false, Discover: false, EndVM: false,
			LivePolicyReload: false, URLRules: false, AskHosts: false,
		},
	},
}

// All returns a copy of the table, in listing order.
func All() []Info {
	out := make([]Info, len(table))
	for i, info := range table {
		info.Capabilities = maps.Clone(info.Capabilities)
		out[i] = info
	}
	return out
}

// Names returns the backend names, in listing order.
func Names() []string {
	names := make([]string, len(table))
	for i, info := range table {
		names[i] = info.Name
	}
	return names
}

// Lookup returns the backend called name.
func Lookup(name string) (Info, bool) {
	for _, info := range table {
		if info.Name == name {
			info.Capabilities = maps.Clone(info.Capabilities)
			return info, true
		}
	}
	return Info{}, false
}

// UnknownError is a backend name this build does not have.
type UnknownError struct{ Name string }

func (e *UnknownError) Error() string {
	return fmt.Sprintf("unknown sandbox backend %q; this build has: %s", e.Name, strings.Join(Names(), ", "))
}

// Resolve is the backend a command uses: --backend when given, else
// sandbox.backend, else Default. Both are trimmed; an unknown name is an
// *UnknownError.
func Resolve(flag, configured string) (string, error) {
	name := strings.TrimSpace(flag)
	if name == "" {
		name = strings.TrimSpace(configured)
	}
	if name == "" {
		return Default, nil
	}
	if _, ok := Lookup(name); !ok {
		return "", &UnknownError{Name: name}
	}
	return name, nil
}
