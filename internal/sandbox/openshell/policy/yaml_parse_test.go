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

package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	v1 "github.com/ai-openshell/sdk-go/openshell/v1"
	"gopkg.in/yaml.v3"
)

// ParseYAML is the test oracle of the file format: strict parsing of what
// MarshalYAML writes restores the exact typed policy.

// ParseYAML decodes one OpenShell policy document strictly: unknown keys,
// trailing documents and unknown enum values are errors, and the result must
// pass Validate.
func ParseYAML(data []byte) (*v1.SandboxPolicy, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var doc yamlPolicy
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("openshell policy: decode yaml: %w", err)
	}
	var trailing interface{}
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("openshell policy: yaml holds more than one document")
	}
	p := &v1.SandboxPolicy{Version: doc.Version, NetworkPolicies: map[string]v1.NetworkPolicyRule{}}
	if doc.Filesystem != nil {
		p.Filesystem = &v1.FilesystemPolicy{
			IncludeWorkdir: doc.Filesystem.IncludeWorkdir,
			ReadOnly:       doc.Filesystem.ReadOnly,
			ReadWrite:      doc.Filesystem.ReadWrite,
		}
	}
	if doc.Landlock != nil {
		p.Landlock = &v1.LandlockPolicy{Compatibility: doc.Landlock.Compatibility}
	}
	if doc.Process != nil {
		p.Process = &v1.ProcessPolicy{RunAsUser: doc.Process.RunAsUser, RunAsGroup: doc.Process.RunAsGroup}
	}
	for name, rule := range doc.NetworkPolicies {
		out := v1.NetworkPolicyRule{Name: name}
		for _, ep := range rule.Endpoints {
			tls, okTLS := reverseLookup(tlsNames, ep.TLS)
			enforcement, okEnforcement := reverseLookup(enforcementNames, ep.Enforcement)
			access, okAccess := reverseLookup(accessNames, ep.Access)
			if !okTLS || !okEnforcement || !okAccess {
				return nil, fmt.Errorf("openshell policy: rule %q endpoint %s has an unknown tls, enforcement or access value", name, ep.Host)
			}
			out.Endpoints = append(out.Endpoints, v1.PolicyNetworkEndpoint{
				Host:        ep.Host,
				Port:        ep.Port,
				Ports:       ep.Ports,
				Protocol:    ep.Protocol,
				TLS:         tls,
				Enforcement: enforcement,
				Access:      access,
				AllowedIPs:  ep.AllowedIPs,
				Path:        ep.Path,
			})
		}
		for _, b := range rule.Binaries {
			out.Binaries = append(out.Binaries, v1.PolicyNetworkBinary{Path: b.Path})
		}
		p.NetworkPolicies[name] = out
	}
	if err := Validate(p); err != nil {
		return nil, err
	}
	return p, nil
}

func reverseLookup[K comparable](m map[K]string, name string) (K, bool) {
	for k, v := range m {
		if v == name {
			return k, true
		}
	}
	var zero K
	return zero, false
}
