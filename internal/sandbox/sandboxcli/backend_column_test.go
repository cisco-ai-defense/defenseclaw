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

package sandboxcli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// With one backend set up the list has no BACKEND column (step 1 output
// unchanged); with two it names each sandbox's backend, an empty one (an
// older daemon) as OpenShell and a value this build does not know as text.
func TestListBackendColumnOnlyWithSeveralBackends(t *testing.T) {
	ta := newTestApp(t, "", sampleSandbox("a-box"))
	ta.daemon.status.Backends = []string{"openshell"}
	ta.ok(t, ta.List(bg, OutputText))
	if out := ta.output(); strings.Contains(out, "BACKEND") {
		t.Fatalf("one backend, but a BACKEND column:\n%s", out)
	}

	ta = newTestApp(t, "", sampleSandbox("a-box"))
	b := sampleSandbox("b-box")
	b.Backend = "elsewhere\x1b[2J"
	ta.daemon.add(b)
	ta.daemon.status.Backends = []string{"openshell", "elsewhere"}
	ta.ok(t, ta.List(bg, OutputText))
	out := ta.output()
	lines := strings.Split(out, "\n")
	if !strings.HasPrefix(lines[0], "NAME") || !strings.Contains(lines[0], "HARNESS") ||
		strings.Index(lines[0], "BACKEND") < strings.Index(lines[0], "HARNESS") || strings.Index(lines[0], "BACKEND") > strings.Index(lines[0], "PHASE") {
		t.Fatalf("header %q", lines[0])
	}
	has(t, out, "OpenShell", "elsewhere")
	if strings.Contains(out, "\x1b") {
		t.Fatalf("a backend value printed a terminal escape:\n%q", out)
	}
}

func TestListJSONCarriesTheBackend(t *testing.T) {
	sb := sampleSandbox("a-box")
	sb.Backend = "openshell"
	ta := newTestApp(t, "", sb)
	ta.ok(t, ta.List(bg, OutputJSON))
	var got struct {
		Sandboxes []sandboxapi.Sandbox `json:"sandboxes"`
	}
	if err := json.Unmarshal(ta.out.Bytes(), &got); err != nil || len(got.Sandboxes) != 1 || got.Sandboxes[0].Backend != "openshell" {
		t.Fatalf("list json = %s, %v", ta.output(), err)
	}
}

func TestDoctorJSONNamesTheBackend(t *testing.T) {
	ta := newTestApp(t, "")
	_ = ta.RunDoctor(bg, DoctorOptions{Output: OutputJSON})
	var got struct {
		Backend string `json:"backend"`
	}
	if err := json.Unmarshal(ta.out.Bytes(), &got); err != nil || got.Backend != "openshell" {
		t.Fatalf("doctor json backend = %q, %v\n%s", got.Backend, err, ta.output())
	}
}
