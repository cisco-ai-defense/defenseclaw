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

package sandboxbackend

import (
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	for _, tc := range []struct{ flag, configured, want, err string }{
		{"", "", OpenShell, ""},
		{"", "openshell", OpenShell, ""},
		{" openshell ", "", OpenShell, ""},
		{"openshell", "elsewhere", OpenShell, ""},
		{"", "box", Box, ""},
		{"box", "openshell", Box, ""},
	} {
		got, err := Resolve(tc.flag, tc.configured)
		if tc.err != "" {
			var unknown *UnknownError
			if !errors.As(err, &unknown) || err.Error() != tc.err {
				t.Errorf("Resolve(%q, %q) = %q, %v; want error %q", tc.flag, tc.configured, got, err, tc.err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("Resolve(%q, %q) = %q, %v; want %q", tc.flag, tc.configured, got, err, tc.want)
		}
	}
}

func TestBoxPreviewHasNoUnimplementedCapabilities(t *testing.T) {
	box, ok := Lookup(Box)
	if !ok || box.DisplayName != "Strands Box" || !box.Preview {
		t.Fatalf("Box table entry = %+v, found %t", box, ok)
	}
	for _, capability := range Capabilities {
		if box.Can(capability) {
			t.Errorf("Box advertises %s before its runtime enforces it", capability)
		}
	}
}

// Every backend sets every capability: the set is closed, so a new backend
// changes values, not names.
func TestEveryBackendSetsEveryCapability(t *testing.T) {
	seen := map[Capability]bool{}
	for _, c := range Capabilities {
		if seen[c] {
			t.Fatalf("capability %q listed twice", c)
		}
		seen[c] = true
	}
	for _, info := range All() {
		if info.Name == "" || info.DisplayName == "" {
			t.Fatalf("backend without a name: %+v", info)
		}
		if len(info.Capabilities) != len(Capabilities) {
			t.Errorf("%s sets %d capabilities, want %d", info.Name, len(info.Capabilities), len(Capabilities))
		}
		for _, c := range Capabilities {
			if _, ok := info.Capabilities[c]; !ok {
				t.Errorf("%s does not set %s", info.Name, c)
			}
		}
	}
	if _, ok := Lookup(Default); !ok {
		t.Fatalf("the default %q is not in the table", Default)
	}
}

// All and Lookup hand out copies.
func TestTableIsNotShared(t *testing.T) {
	All()[0].Capabilities[HostPorts] = false
	info, _ := Lookup(OpenShell)
	info.Capabilities[Copy] = false
	if again, _ := Lookup(OpenShell); !again.Can(HostPorts) || !again.Can(Copy) {
		t.Fatal("a caller changed the table")
	}
}

// The package stays a leaf: config imports it, so it must import nothing of
// DefenseClaw (or config and sandboxapi would form a cycle).
func TestImportsNothingOfDefenseClaw(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range f.Imports {
			path, _ := strconv.Unquote(spec.Path.Value)
			if strings.HasPrefix(path, "github.com/defenseclaw/") {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
}
