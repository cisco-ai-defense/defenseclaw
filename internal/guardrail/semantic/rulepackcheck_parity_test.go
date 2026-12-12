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

package semantic

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/rulepackcheck"
	"google.golang.org/protobuf/reflect/protoreflect"
	"gopkg.in/yaml.v3"
)

// TestRulePackCheckSchemaMatchesProtoDescriptor pins that the lightweight
// hook-binary semantic schema in internal/rulepackcheck stays 100% in sync
// with semanticpb.File_facts_proto and semantic/cost.go.
func TestRulePackCheckSchemaMatchesProtoDescriptor(t *testing.T) {
	file := semanticpb.File_facts_proto
	if got, want := rulepackcheck.SemanticProtoPackage, string(file.Package()); got != want {
		t.Fatalf("SemanticProtoPackage = %q, want %q", got, want)
	}
	if rulepackcheck.MaxCatalogRules != MaxCatalogRules {
		t.Fatalf("MaxCatalogRules = %d, want %d", rulepackcheck.MaxCatalogRules, MaxCatalogRules)
	}
	if rulepackcheck.MaxEnabledCatalogStaticCost != MaxEnabledCatalogStaticCost {
		t.Fatalf("MaxEnabledCatalogStaticCost = %d, want %d", rulepackcheck.MaxEnabledCatalogStaticCost, MaxEnabledCatalogStaticCost)
	}

	gotMsgs := rulepackcheck.SemanticMessages()
	wantMsgs := make(map[string]protoreflect.MessageDescriptor)
	for i := 0; i < file.Messages().Len(); i++ {
		m := file.Messages().Get(i)
		wantMsgs[string(m.Name())] = m
	}
	if len(gotMsgs) != len(wantMsgs) {
		t.Fatalf("message count = %d, want %d", len(gotMsgs), len(wantMsgs))
	}
	for msgName, desc := range wantMsgs {
		gotFields, ok := gotMsgs[msgName]
		if !ok {
			t.Errorf("missing message %q in rulepackcheck schema", msgName)
			continue
		}
		if len(gotFields) != desc.Fields().Len() {
			t.Errorf("message %s field count = %d, want %d", msgName, len(gotFields), desc.Fields().Len())
		}
		for i := 0; i < desc.Fields().Len(); i++ {
			f := desc.Fields().Get(i)
			gf, ok := gotFields[string(f.Name())]
			if !ok {
				t.Errorf("missing field %s.%s in rulepackcheck schema", msgName, f.Name())
				continue
			}
			var wantKind rulepackcheck.SemanticFieldKind
			var wantType string
			switch f.Kind() {
			case protoreflect.BoolKind:
				wantKind = rulepackcheck.KindBool
			case protoreflect.Int64Kind:
				wantKind = rulepackcheck.KindInt64
			case protoreflect.StringKind:
				wantKind = rulepackcheck.KindString
			case protoreflect.EnumKind:
				wantKind = rulepackcheck.KindEnum
				wantType = string(f.Enum().Name())
			case protoreflect.MessageKind:
				wantKind = rulepackcheck.KindMessage
				wantType = string(f.Message().Name())
			default:
				t.Fatalf("unexpected proto field kind %v on %s.%s", f.Kind(), msgName, f.Name())
			}
			if gf.Kind != wantKind || gf.TypeName != wantType || gf.Repeated != f.IsList() {
				t.Errorf("field %s.%s = %+v, want kind=%v type=%q repeated=%v",
					msgName, f.Name(), gf, wantKind, wantType, f.IsList())
			}
		}
	}

	gotEnums := rulepackcheck.SemanticEnums()
	if len(gotEnums) != file.Enums().Len() {
		t.Fatalf("enum count = %d, want %d", len(gotEnums), file.Enums().Len())
	}
	for i := 0; i < file.Enums().Len(); i++ {
		e := file.Enums().Get(i)
		gotVals, ok := gotEnums[string(e.Name())]
		if !ok {
			t.Errorf("missing enum %q in rulepackcheck schema", e.Name())
			continue
		}
		if len(gotVals) != e.Values().Len() {
			t.Errorf("enum %s value count = %d, want %d", e.Name(), len(gotVals), e.Values().Len())
		}
		for j := 0; j < e.Values().Len(); j++ {
			v := string(e.Values().Get(j).Name())
			if _, ok := gotVals[v]; !ok {
				t.Errorf("missing enum value %s.%s in rulepackcheck schema", e.Name(), v)
			}
		}
	}

	gotBounds := rulepackcheck.SemanticSizeBounds()
	if len(gotBounds) != len(semanticSizeBounds) {
		t.Fatalf("size bounds count = %d, want %d", len(gotBounds), len(semanticSizeBounds))
	}
	for _, b := range semanticSizeBounds {
		if got, ok := gotBounds[b.path]; !ok || got != b.max {
			t.Errorf("size bound %q = (%d, %v), want %d", b.path, got, ok, b.max)
		}
	}
}

// TestRulePackCheckExpressionParityWithCELCompiler verifies that
// rulepackcheck.CheckSemanticExpression agrees with semantic.Compiler on
// every expression in policies/ and on positive/negative admission cases.
func TestRulePackCheckExpressionParityWithCELCompiler(t *testing.T) {
	compiler, err := NewCompiler()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Every expression in policies/**.yaml.
	policiesRoot := filepath.Join("..", "..", "..", "policies")
	checked := 0
	err = filepath.WalkDir(policiesRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || filepath.Ext(p) != ".yaml" {
			return walkErr
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var doc struct {
			Rules []struct {
				ID         string `yaml:"id"`
				Expression string `yaml:"expression"`
			} `yaml:"rules"`
		}
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return nil
		}
		for _, r := range doc.Rules {
			if r.Expression == "" {
				continue
			}
			checked++
			_, celCode := compiler.Compile(r.Expression)
			_, liteCode := rulepackcheck.CheckSemanticExpression(r.Expression)
			celOK := celCode == CompileOK
			liteOK := liteCode == rulepackcheck.CompileOK
			if celOK != liteOK {
				t.Errorf("%s (%s): cel=%q lite=%q\nexpr: %s", p, r.ID, celCode, liteCode, r.Expression)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 100 {
		t.Fatalf("expected at least 100 policy expressions, checked %d", checked)
	}
	t.Logf("verified parity across %d policy expressions", checked)

	// 2. Positive and negative admission cases (matching TestCompilerAdmissionAndCache).
	cases := []struct {
		name string
		expr string
	}{
		{"invalid UTF-8", string([]byte{0xff})},
		{"expression bytes", strings.Repeat("x", maxExpressionBytes+1)},
		{"parser recursion", strings.Repeat("(", maxParserRecursion+1) + "true" + strings.Repeat(")", maxParserRecursion+1)},
		{"syntax", `f.tool ==`},
		{"unknown field", `f.unknown == "x"`},
		{"bad cel outage fixture", `f.no_such_field == 1`},
		{"JSON field alias", `f.activeHome == "/home/operator"`},
		{"non Boolean", `f.tool`},
		{"surface plus", `f.tool + "x" == "y"`},
		{"message equality", `f.parse == f.parse`},
		{"message inequality", `f.parse != f.parse`},
		{"list equality", `f.commands == f.commands`},
		{"message membership", `f.parse in [f.parse]`},
		{"list membership", `f.commands in [f.commands]`},
		{"enum integer", `f.parse.status == 2`},
		{"cross enum", `f.parse.status == defenseclaw.guardrail.semantic.v1.Dialect.DIALECT_POSIX`},
		{"mixed enum list", `f.commands.exists(c, c.operations.exists(o, o in [5, ` + operationDelete + `]))`},
		{"dynamic regex", `f.tool.matches(f.cwd)`},
		{"global regex", `matches(f.tool, "^exec$")`},
		{"regex size", fmt.Sprintf(`f.tool.matches(%q)`, strings.Repeat("x", maxRegexBytes+1))},
		{"regex syntax", `f.tool.matches("[")`},
		{"comprehension depth", `f.commands.exists(c, c.arguments.exists(a, c.wrappers.exists(w, w.executable == a.value)))`},
		{"AST nodes", `[` + strings.Repeat("0,", maxExpressionNodes) + `0] == [0]`},
		{"same enum", `f.commands.exists(c, ` + operationDelete + ` in c.operations)`},
		{"enum list", `f.commands.exists(c, c.operations.exists(o, o in [` + operationDelete + `]))`},
		{"depth two", `f.commands.exists(c, c.arguments.exists(a, a.value == "x"))`},
		{"literal regex", `f.tool.matches("^exec$")`},
		{"scalar list", `"exec" in [f.tool]`},
		{"protected 1-arg", `f.effects.exists(e, protected(e.target) == "known")`},
		{"protected 2-arg", `f.effects.exists(e, protected(e.target, "ssh_keys") == "known")`},
		{"protected bad arg", `protected(f.tool) == "known"`},
		{"outage fixture valid", `f.commands.exists(c, c.program == "w1-fixture-tool")`},
		{"raw string", `f.tool.matches(r"^exec\d+$")`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, celCode := compiler.Compile(tc.expr)
			_, liteCode := rulepackcheck.CheckSemanticExpression(tc.expr)
			celOK := celCode == CompileOK
			liteOK := liteCode == rulepackcheck.CompileOK
			if celOK != liteOK {
				t.Errorf("parity mismatch: cel=%q lite=%q", celCode, liteCode)
			}
		})
	}
}
