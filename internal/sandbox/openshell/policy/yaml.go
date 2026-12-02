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
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"unicode"

	v1 "github.com/ai-openshell/sdk-go/openshell/v1"
	"gopkg.in/yaml.v3"
)

// The YAML form is the OpenShell policy file format accepted by
// `openshell sandbox create --policy` and `openshell policy set`. Only the
// fields DefenseClaw renders are modelled; MarshalYAML names every other
// field a policy holds instead of writing it.

type yamlPolicy struct {
	Version         uint32              `yaml:"version"`
	Filesystem      *yamlFilesystem     `yaml:"filesystem_policy,omitempty"`
	Landlock        *yamlLandlock       `yaml:"landlock,omitempty"`
	Process         *yamlProcess        `yaml:"process,omitempty"`
	NetworkPolicies map[string]yamlRule `yaml:"network_policies"`
}

type yamlFilesystem struct {
	IncludeWorkdir bool     `yaml:"include_workdir"`
	ReadOnly       []string `yaml:"read_only,omitempty"`
	ReadWrite      []string `yaml:"read_write,omitempty"`
}

type yamlLandlock struct {
	Compatibility string `yaml:"compatibility"`
}

type yamlProcess struct {
	RunAsUser  string `yaml:"run_as_user,omitempty"`
	RunAsGroup string `yaml:"run_as_group,omitempty"`
}

type yamlRule struct {
	Endpoints []yamlEndpoint `yaml:"endpoints"`
	Binaries  []yamlBinary   `yaml:"binaries"`
}

type yamlEndpoint struct {
	Host        string   `yaml:"host"`
	Port        uint32   `yaml:"port,omitempty"`
	Ports       []uint32 `yaml:"ports,omitempty"`
	Protocol    string   `yaml:"protocol,omitempty"`
	TLS         string   `yaml:"tls,omitempty"`
	Enforcement string   `yaml:"enforcement,omitempty"`
	Access      string   `yaml:"access,omitempty"`
	AllowedIPs  []string `yaml:"allowed_ips,omitempty"`
	Path        string   `yaml:"path,omitempty"`
}

type yamlBinary struct {
	Path string `yaml:"path"`
}

var (
	tlsNames = map[v1.NetworkTLSMode]string{
		v1.NetworkTLSModeUnspecified: "",
		v1.NetworkTLSModeSkip:        "skip",
	}
	enforcementNames = map[v1.NetworkEnforcementMode]string{
		v1.NetworkEnforcementModeUnspecified: "",
		v1.NetworkEnforcementModeEnforce:     "enforce",
		v1.NetworkEnforcementModeAudit:       "audit",
	}
	accessNames = map[v1.NetworkAccessPreset]string{
		v1.NetworkAccessPresetUnspecified: "",
		v1.NetworkAccessPresetReadOnly:    "read-only",
		v1.NetworkAccessPresetReadWrite:   "read-write",
		v1.NetworkAccessPresetFull:        "full",
	}
)

// The fields of each policy type the YAML form carries; MarshalYAML names
// every other set field (unshownFields).
var (
	shownPolicy     = []string{"Version", "Filesystem", "Landlock", "Process", "NetworkPolicies"}
	shownFilesystem = []string{"IncludeWorkdir", "ReadOnly", "ReadWrite"}
	shownLandlock   = []string{"Compatibility"}
	shownProcess    = []string{"RunAsUser", "RunAsGroup"}
	shownRule       = []string{"Name", "Endpoints", "Binaries"}
	shownEndpoint   = []string{"Host", "Port", "Ports", "Protocol", "TLS", "Enforcement", "Access", "AllowedIPs", "Path"}
	shownBinary     = []string{"Path"}
)

// MarshalYAML writes a policy in the OpenShell policy file format as it is,
// with no create-time Validate: the live policy of a sandbox can hold what
// DefenseClaw never renders (landlock best_effort, no process identity, a
// policy set outside DefenseClaw), and it still shows. A set field the
// file format has no key for (L7 rules, credential settings, middlewares)
// and an enum value it has no name for are never dropped silently: unshown
// names each one, by field name only, never by its value, which can hold
// credential settings.
func MarshalYAML(p *v1.SandboxPolicy) (doc []byte, unshown []string, err error) {
	if p == nil {
		return nil, nil, fmt.Errorf("openshell policy: no policy to write")
	}
	out := yamlPolicy{Version: p.Version, NetworkPolicies: map[string]yamlRule{}}
	unshown = unshownFields("", *p, shownPolicy)
	if f := p.Filesystem; f != nil {
		out.Filesystem = &yamlFilesystem{IncludeWorkdir: f.IncludeWorkdir, ReadOnly: f.ReadOnly, ReadWrite: f.ReadWrite}
		unshown = append(unshown, unshownFields("filesystem_policy", *f, shownFilesystem)...)
	}
	if l := p.Landlock; l != nil {
		out.Landlock = &yamlLandlock{Compatibility: l.Compatibility}
		unshown = append(unshown, unshownFields("landlock", *l, shownLandlock)...)
	}
	if pr := p.Process; pr != nil {
		out.Process = &yamlProcess{RunAsUser: pr.RunAsUser, RunAsGroup: pr.RunAsGroup}
		unshown = append(unshown, unshownFields("process", *pr, shownProcess)...)
	}
	names := make([]string, 0, len(p.NetworkPolicies))
	for name := range p.NetworkPolicies {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		rule := p.NetworkPolicies[name]
		where := fmt.Sprintf("rule %q", name)
		unshown = append(unshown, unshownFields(where, rule, shownRule)...)
		r := yamlRule{}
		for _, ep := range rule.Endpoints {
			at := where + " endpoint " + ep.Host
			y := yamlEndpoint{Host: ep.Host, Port: ep.Port, Ports: ep.Ports, Protocol: ep.Protocol, AllowedIPs: ep.AllowedIPs, Path: ep.Path}
			var odd []string
			var ok bool
			if y.TLS, ok = tlsNames[ep.TLS]; !ok {
				odd = append(odd, "tls")
			}
			if y.Enforcement, ok = enforcementNames[ep.Enforcement]; !ok {
				odd = append(odd, "enforcement")
			}
			if y.Access, ok = accessNames[ep.Access]; !ok {
				odd = append(odd, "access")
			}
			if len(odd) > 0 {
				unshown = append(unshown, at+": "+strings.Join(odd, ", ")+" (a value the file format has no name for)")
			}
			unshown = append(unshown, unshownFields(at, ep, shownEndpoint)...)
			r.Endpoints = append(r.Endpoints, y)
		}
		for _, b := range rule.Binaries {
			r.Binaries = append(r.Binaries, yamlBinary{Path: b.Path})
			unshown = append(unshown, unshownFields(where+" binary "+b.Path, b, shownBinary)...)
		}
		out.NetworkPolicies[name] = r
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(out); err != nil {
		return nil, nil, fmt.Errorf("openshell policy: encode yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, nil, fmt.Errorf("openshell policy: encode yaml: %w", err)
	}
	return buf.Bytes(), unshown, nil
}

// unshownFields is one line naming the set fields of struct v outside
// shown, as YAML-style keys after where ("" for the policy itself), or
// nothing. A field the SDK adds later is named too, never dropped.
func unshownFields(where string, v any, shown []string) []string {
	rv := reflect.ValueOf(v)
	var set []string
	for i := 0; i < rv.NumField(); i++ {
		f := rv.Type().Field(i)
		if !f.IsExported() || rv.Field(i).IsZero() || slices.Contains(shown, f.Name) {
			continue
		}
		set = append(set, snakeCase(f.Name))
	}
	if len(set) == 0 {
		return nil
	}
	if where == "" {
		return []string{strings.Join(set, ", ")}
	}
	return []string{where + ": " + strings.Join(set, ", ")}
}

// snakeCase spells a Go field name as a YAML key: CredentialBinding is
// credential_binding, JSONRPCMaxBodyBytes is jsonrpc_max_body_bytes,
// AllowedIPs is allowed_ips (a plural acronym stays one word).
func snakeCase(name string) string {
	r := []rune(name)
	var b strings.Builder
	for i, c := range r {
		nextLower := i+1 < len(r) && unicode.IsLower(r[i+1]) && !(r[i+1] == 's' && i+2 == len(r))
		if i > 0 && unicode.IsUpper(c) && (unicode.IsLower(r[i-1]) || nextLower) {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToLower(c))
	}
	return b.String()
}
