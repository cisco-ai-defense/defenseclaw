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
	"os"
	"reflect"
	"sort"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

func TestRenderedPolicyMatchesSchema(t *testing.T) {
	raw, err := os.ReadFile("testdata/rendered_policy.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("rendered_policy.schema.json", bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	schema, err := c.Compile("rendered_policy.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var props []string
	for k := range doc["properties"].(map[string]any) {
		props = append(props, k)
	}
	sort.Strings(props)
	if got := jsonTags(t, RenderedPolicy{}); !reflect.DeepEqual(got, props) {
		t.Fatalf("RenderedPolicy fields %v, schema %v", got, props)
	}
	item := doc["properties"].(map[string]any)["files"].(map[string]any)["items"].(map[string]any)
	var fileProps []string
	for k := range item["properties"].(map[string]any) {
		fileProps = append(fileProps, k)
	}
	sort.Strings(fileProps)
	if got := jsonTags(t, RenderedFile{}); !reflect.DeepEqual(got, fileProps) {
		t.Fatalf("RenderedFile fields %v, schema %v", got, fileProps)
	}
	for _, rp := range []RenderedPolicy{
		{Backend: "openshell", Sandbox: "dc-claude-a", Source: RenderedSourceLive,
			Files: []RenderedFile{{Name: "policy.yaml", Format: FormatOpenShellPolicyYAML, Content: "version: 1\n"}}},
		{Backend: "elsewhere", Sandbox: "dc-claude-b", Source: RenderedSourcePending,
			Files: []RenderedFile{{Name: "a.toml", Format: "a", Content: ""}, {Name: "b.dw", Format: "b", Content: "x"}}},
	} {
		b, _ := json.Marshal(rp)
		var v any
		_ = json.Unmarshal(b, &v)
		if err := schema.Validate(v); err != nil {
			t.Errorf("%s: %v", b, err)
		}
	}
	b, _ := json.Marshal(RenderedPolicy{Backend: "openshell", Sandbox: "x", Source: "cached", Files: []RenderedFile{}})
	var v any
	_ = json.Unmarshal(b, &v)
	if schema.Validate(v) == nil {
		t.Error("the schema accepted an unknown source and no files")
	}
}
