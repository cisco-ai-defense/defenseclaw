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

//go:build !windows

package manager

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/admission"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backendtest"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/credplan"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// The OpenShell manager admits every parity case as the shared admission
// and credential plan do: same pack digest and profile, or the same
// refusal code and text.
func TestOpenShellCreateAdmissionParity(t *testing.T) {
	e := newEnv(t, nil)
	e.run()
	request := func(c backendtest.ParityCase) sandboxapi.CreateRequest {
		req := c.Request
		req.Name, req.Project = "par-"+c.Name, e.otherProject("par-"+c.Name)
		if len(req.Name) > 19 {
			req.Name = req.Name[:19]
		}
		return req
	}
	backendtest.RunParity(t, backendtest.ParityCases(),
		func(t *testing.T, c backendtest.ParityCase) backendtest.Admitted {
			return backendtest.AdmittedOf(e.m.Create(t.Context(), request(c)))
		},
		func(t *testing.T, c backendtest.ParityCase) backendtest.Admitted {
			req := request(c)
			name := config.NormalizeConnectorName(req.Harness)
			spec, ok := harness.Get(name)
			if !ok {
				t.Fatalf("harness %s", req.Harness)
			}
			project, err := realProject(req.Project)
			must(t, err)
			gw, err := e.m.driverGateway(t.Context())
			must(t, err)
			flags := runFlags{Pack: req.Pack, Profile: req.Profile, Copy: req.Copy, Safe: req.Safe, Yolo: req.Yolo,
				Unmask: req.Unmask, HostPorts: req.HostPorts, NoMCP: req.NoMCP, Learn: req.Learn}
			eff, violations, err := admission.Resolve(e.config(), flags.packs(name, project, gatewayFacts{Port: gw.Port, Driver: gw.Driver}), t.Logf)
			if err != nil {
				return backendtest.AdmittedOf(nil, err)
			}
			if v := packs.FirstFatal(violations); v != nil {
				return refusalOf(v)
			}
			if req.LLM != nil {
				// The variables come from the OpenShell provider profile (the
				// image's probed binaries only pin it, so any list will do).
				vars := func(id string) ([]credplan.Var, error) {
					p, err := profiles.Render(id, profiles.Input{Binaries: []string{"/usr/bin/true"}, BedrockRegion: req.LLM.BedrockRegion})
					if err != nil {
						return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "%v", err)
					}
					var out []credplan.Var
					for _, c := range p.Spec.Credentials {
						for _, env := range c.EnvVars {
							out = append(out, credplan.Var{Env: env, Required: c.Required})
						}
					}
					return out, nil
				}
				if _, err := credplan.PlanLLM(spec, req.LLM, vars); err != nil {
					return backendtest.AdmittedOf(nil, err)
				}
			}
			return backendtest.Admitted{PackDigest: eff.Pack.Digest, Profile: eff.Profile}
		})
}

// refusalOf is the API refusal of a policy violation, as every backend
// words it.
func refusalOf(v *packs.Violation) backendtest.Admitted {
	if v.Admin() {
		msg := v.Message
		if msg == "" {
			msg = sandboxapi.AdminMessage
		}
		return backendtest.Admitted{Code: sandboxapi.CodeAdminViolation, Text: msg}
	}
	return backendtest.Admitted{Code: sandboxapi.CodePolicyViolation, Text: v.Message}
}
