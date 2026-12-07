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
	"bytes"
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

var updateBackendRefusals = flag.Bool("update-backend-refusals", false, "rewrite testdata/backend_refusals.golden")

// TestBackendRefusalsGolden pins every backend refusal text.
func TestBackendRefusalsGolden(t *testing.T) {
	cases := []struct {
		name string
		r    *BackendRefusal
	}{
		{"unknown backend", CheckBackend("future", []string{"openshell"}, false, "")},
		{"unknown backend with escapes", CheckBackend("bo\x1b[31mx\nnext line", []string{"openshell"}, false, "")},
		{"known backend not set up", CheckBackend("openshell", []string{"elsewhere"}, false, "")},
		{"known backend, nothing set up", CheckBackend("openshell", nil, false, "")},
		{"managed, not set up", CheckBackend("openshell", []string{"elsewhere"}, true, "it-security@example.com")},
		{"managed, not set up, no contact", CheckBackend("openshell", []string{"elsewhere"}, true, "")},
		{"capability (step 6 form)", &BackendRefusal{Code: ReasonBackendCapability, What: "--memory", Backend: "openshell",
			Why: "it sets no memory limit.", Fix: "Leave --memory out."}},
		{"box separate command", BoxExecRefusal()},
		{"box run before runtime registration", CheckBackend("box", []string{"openshell"}, false, "")},
		{"managed box run before runtime registration", CheckBackend("box", []string{"openshell"}, true, "it-security@example.com")},
	}
	box := func(what, why, fix string) *BackendRefusal {
		return &BackendRefusal{Code: ReasonBackendNotSetUp, Backend: sandboxbackend.Box,
			What: what, Why: why, Fix: fix}
	}
	for _, tc := range []struct {
		name, what, why, fix string
	}{
		{"box Team ID pin", "this download", "its Team ID pin check failed for box", "Nothing was installed; use `--backend openshell`."},
		{"box hardened runtime pin", "this download", "its hardened runtime pin check failed for box", "Nothing was installed; use `--backend openshell`."},
		{"box binary SHA-256 pin", "this download", "its SHA-256 pin check failed for box", "Nothing was installed; use `--backend openshell`."},
		{"box Linux archive SHA-256 pin", "this download", "its SHA-256 pin check failed for the Linux tarball", "Nothing was installed; use `--backend openshell`."},
		{"box Linux binary SHA-256 pin", "this download", "its SHA-256 pin check failed for box", "Nothing was installed; use `--backend openshell`."},
		{"box changed installed binary", "this command", "the installed box no longer matches its SHA-256 pin", "Run `defenseclaw sandbox setup --backend box --install` again."},
		{"box Windows or WSL2", "this command", "Strands Box is unsupported on Windows and WSL2 in this build", "Use `--backend openshell`."},
		{"box unsupported macOS", "this command", "Strands Box requires macOS 15 or later on Apple silicon in this build", "Use `--backend openshell`."},
		{"box managed host", "this command", "your organization has not enabled Strands Box on this computer", "Use `--backend openshell`; ask your administrator for access."},
		{"box admin runtime", "this command", "the sandbox administrator does not allow the box runtime", "Use a runtime your administrator allows."},
		{"box failed Linux x86-64 facts", "this command", "its IPv6 guard check did not pass on Linux x86_64 in this build", "Use `--backend openshell`; this build does not support Strands Box on Linux x86_64."},
		{"box failed Linux arm64 facts", "this command", "its DNS before permit check did not pass on Linux arm64 in this build", "Use `--backend openshell`; this build does not support Strands Box on Linux arm64."},
		{"box failed macOS arm64 facts", "this command", "its IPv6 by-name address guard check did not pass on macOS arm64 in this build", "Use `--backend openshell`; this build does not support Strands Box on macOS arm64."},
	} {
		cases = append(cases, struct {
			name string
			r    *BackendRefusal
		}{tc.name, box(tc.what, tc.why, tc.fix)})
	}
	var b strings.Builder
	for _, c := range cases {
		if c.r == nil {
			t.Fatalf("%s: no refusal", c.name)
		}
		b.WriteString("== " + c.name + "\n" + c.r.Error() + "\n")
	}
	got := b.String()
	golden := filepath.Join("testdata", "backend_refusals.golden")
	if *updateBackendRefusals {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read %s (run with -update-backend-refusals to create it): %v", golden, err)
	}
	if got != string(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))) {
		t.Fatalf("backend refusal texts drifted from %s (rerun with -update-backend-refusals after review):\n%s", golden, got)
	}
	if strings.Contains(got, "\x1b") {
		t.Fatal("a refusal printed a terminal escape")
	}
}

func TestCheckBackendPasses(t *testing.T) {
	for _, requested := range []string{"", "  ", "openshell", " openshell "} {
		if r := CheckBackend(requested, []string{"openshell"}, false, ""); r != nil {
			t.Errorf("CheckBackend(%q) = %v; want nil", requested, r)
		}
	}
}

// The refusal travels as backend_unsupported, HTTP 400: not unavailable,
// which means "not connected now" and is retried by activity -f.
func TestBackendRefusalOnTheWire(t *testing.T) {
	e := CheckBackend("openshell", []string{"elsewhere"}, false, "").APIError()
	if e.Code != CodeBackendUnsupported || e.HTTPStatus() != http.StatusBadRequest ||
		!strings.HasSuffix(e.Message, "(reason: sandbox."+ReasonBackendNotSetUp+")") {
		t.Fatalf("wire error = %+v (status %d)", e, e.HTTPStatus())
	}
	e = CheckBackend("box", []string{"openshell"}, false, "").APIError()
	if e.Code != CodeBackendUnsupported || e.HTTPStatus() != http.StatusBadRequest ||
		!strings.HasSuffix(e.Message, "(reason: sandbox."+ReasonBackendPreviewRun+")") {
		t.Fatalf("wire error = %+v (status %d)", e, e.HTTPStatus())
	}
}

func TestSetUpBackends(t *testing.T) {
	cfg := config.DefaultConfig()
	for name, c := range map[string]*config.Config{"nil": nil, "default": cfg} {
		if got := SetUpBackends(c); !slices.Equal(got, []string{sandboxbackend.OpenShell}) {
			t.Errorf("%s: SetUpBackends = %v", name, got)
		}
	}
	bad := config.DefaultConfig()
	bad.Sandbox.Backend = "nonesuch"
	if got := SetUpBackends(bad); got != nil {
		t.Errorf("unknown sandbox.backend: SetUpBackends = %v; want none", got)
	}
	box := config.DefaultConfig()
	box.Sandbox.Backend = sandboxbackend.Box
	if got := SetUpBackends(box); !slices.Equal(got, []string{sandboxbackend.OpenShell}) {
		t.Errorf("Box without a registered runtime: SetUpBackends = %v; want OpenShell only", got)
	}
	for _, managed := range []bool{false, true} {
		if refusal := CheckBackend(sandboxbackend.Box, SetUpBackends(box), managed, ""); refusal == nil ||
			refusal.Code != ReasonBackendPreviewRun || !strings.Contains(refusal.Error(), BoxRunsUnsupported) {
			t.Errorf("Box before runtime registration (managed=%t) = %v; want the Preview run refusal", managed, refusal)
		}
	}
}

// The request fields are omitted when empty, so a command given no
// --backend sends what an older daemon accepts.
func TestBackendRequestFieldsAreOmittedWhenEmpty(t *testing.T) {
	for _, v := range []any{CreateRequest{Harness: "codex"}, ReadyRequest{}} {
		raw, err := json.Marshal(v)
		if err != nil || bytes.Contains(raw, []byte("backend")) {
			t.Errorf("%T = %s, %v", v, raw, err)
		}
	}
	if q := (ExplainRequest{}).Query(); q.Has("backend") {
		t.Errorf("explain query = %v", q)
	}
	req := ExplainRequest{Backend: "openshell", Harness: "codex"}
	if got := ParseExplainQuery(req.Query()); got.Backend != "openshell" || got.Harness != "codex" {
		t.Errorf("explain round trip = %+v", got)
	}
}

// TestBackendsReportMatchesSchema pins `sandbox backends --json`.
func TestBackendsReportMatchesSchema(t *testing.T) {
	raw, err := os.ReadFile("testdata/backends.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("backends.schema.json", bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	schema, err := c.Compile("backends.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	keys := func(m any) []string {
		var out []string
		for k := range m.(map[string]any) {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	if got, want := jsonTags(t, BackendsReport{}), keys(doc["properties"]); !reflect.DeepEqual(got, want) {
		t.Fatalf("BackendsReport fields %v, schema %v", got, want)
	}
	row := doc["$defs"].(map[string]any)["row"].(map[string]any)
	if got, want := jsonTags(t, BackendRow{}), keys(row["properties"]); !reflect.DeepEqual(got, want) {
		t.Fatalf("BackendRow fields %v, schema %v", got, want)
	}
	var caps []string
	for _, c := range sandboxbackend.Capabilities {
		caps = append(caps, string(c))
	}
	sort.Strings(caps)
	capSchema := row["properties"].(map[string]any)["capabilities"]
	if got := keys(capSchema.(map[string]any)["properties"]); !reflect.DeepEqual(got, caps) {
		t.Fatalf("schema capabilities %v, table %v", got, caps)
	}

	on := true
	full := BackendsReport{Backends: []BackendRow{{
		Name: "openshell", DisplayName: "OpenShell", Installed: true, Version: "0.1.9", Supported: ">=0.1.6 <0.2.0",
		VersionSupported: true, Platform: BackendPlatformSupported, Driver: "docker", Configured: true, Enabled: &on,
		Capabilities: map[string]bool{},
	}}}
	for _, c := range caps {
		full.Backends[0].Capabilities[c] = true
	}
	managedRow := full.Backends[0]
	managedRow.Enabled, managedRow.Platform, managedRow.PlatformReason = nil, BackendPlatformRefused, "not here"
	for _, rep := range []BackendsReport{full, {Managed: true, Backends: []BackendRow{managedRow}}, {Backends: []BackendRow{}}} {
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(v); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	extra := full
	extra.Backends = []BackendRow{full.Backends[0]}
	extra.Backends[0].Capabilities = map[string]bool{"teleport": true}
	raw, _ = json.Marshal(extra)
	var v any
	_ = json.Unmarshal(raw, &v)
	if schema.Validate(v) == nil {
		t.Error("the schema accepted a capability the table does not have")
	}
}

// Status, setup, doctor and the run refusal give one next step: the config
// key off managed computers, the organization's contact on them.
func TestUnregisteredBackendReasonMatchesTheBoxRunRefusal(t *testing.T) {
	if got := UnregisteredBackendReason(sandboxbackend.OpenShell, false, ""); got != "not set up" {
		t.Fatalf("OpenShell reason = %q", got)
	}
	for _, managed := range []bool{false, true} {
		got := UnregisteredBackendReason(sandboxbackend.Box, managed, "it-security@example.com")
		fix := BoxRunRefusal(managed, "it-security@example.com").Fix
		first, _, _ := strings.Cut(fix, "\n")
		if !strings.HasPrefix(got, BoxRunsUnsupported+". ") || !strings.Contains(got, first) {
			t.Fatalf("managed=%t: reason %q does not share the refusal's next step %q", managed, got, first)
		}
		if managed && (strings.Contains(got, "sandbox.backend: openshell") || !strings.Contains(got, "it-security@example.com")) {
			t.Fatalf("managed reason tells the user to change the organization's setting: %q", got)
		}
	}
}
