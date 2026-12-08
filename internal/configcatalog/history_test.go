// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package configcatalog

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestParseHistoryRejectsUnorderedReleases(t *testing.T) {
	for _, raw := range []string{
		`{"releases":["1.0.11","1.0.10"],"introduced":{"a":"1.0.10"}}`,
		`{"releases":["1.0.11","1.0.11"],"introduced":{"a":"1.0.11"}}`,
	} {
		if _, err := ParseHistory([]byte(raw)); err == nil {
			t.Errorf("accepted duplicate or out-of-order release history: %s", raw)
		}
	}
}

func TestEnumHistoryStartsWithBaselineThenFloorsNewAndReintroducedValues(t *testing.T) {
	schema := func(values ...string) []byte {
		t.Helper()
		data, err := json.Marshal(map[string]any{"properties": map[string]any{
			"mode": map[string]any{"type": "string", "enum": values},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	h := &History{Releases: []string{"1.0.11"}, Introduced: map[string]string{"mode": "1.0.11"}}
	if err := h.RecordRelease("1.0.12", schema("a")); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(h.EnumValues["mode"], []string{`"a"`}) || len(h.EnumIntroduced) != 0 {
		t.Fatalf("first value baseline = %v, introductions %v", h.EnumValues, h.EnumIntroduced)
	}
	setting := Setting{Path: "mode", Enum: []any{"a", "b"}}
	if err := applyEnumHistoryFloors(&setting, h, "1.0.13"); err != nil {
		t.Fatal(err)
	}
	if setting.EnumMinProductVersion["b"] != "1.0.13" {
		t.Errorf("unrecorded new value floor = %v", setting.EnumMinProductVersion)
	}
	if err := h.RecordRelease("1.0.13", schema("a", "b")); err != nil {
		t.Fatal(err)
	}
	if h.EnumIntroduced["mode"][`"b"`] != "1.0.13" {
		t.Errorf("recorded new value floor = %v", h.EnumIntroduced)
	}
	setting = Setting{Path: "mode", Enum: []any{"a", "b"}}
	if err := applyEnumHistoryFloors(&setting, h, "1.0.14"); err != nil {
		t.Fatal(err)
	}
	if setting.EnumMinProductVersion["b"] != "1.0.13" {
		t.Errorf("recorded value floor changed = %v", setting.EnumMinProductVersion)
	}
	if err := h.RecordRelease("1.0.14", schema("a")); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.EnumIntroduced["mode"][`"b"`]; ok {
		t.Error("removed value kept its old floor")
	}
	if err := h.RecordRelease("1.0.15", schema("a", "b")); err != nil {
		t.Fatal(err)
	}
	if h.EnumIntroduced["mode"][`"b"`] != "1.0.15" {
		t.Errorf("reintroduced value floor = %v", h.EnumIntroduced)
	}
	encoded, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHistory(encoded); err != nil {
		t.Fatalf("recorded history does not parse: %v", err)
	}
}

func TestEnumHistoryRejectsCatalogKeyCollision(t *testing.T) {
	setting := Setting{Path: "mode", Enum: []any{"10", float64(10)}}
	if err := applyEnumHistoryFloors(&setting, &History{}, "1.0.12"); err == nil {
		t.Fatal("string and numeric enum values share a catalog floor key")
	}
}

func TestEmptyEnumBaselineSurvivesHistoryRoundTrip(t *testing.T) {
	h := &History{Releases: []string{"1.0.11"}, Introduced: map[string]string{}}
	if err := h.RecordRelease("1.0.12", []byte(`{"properties":{"mode":{"type":"string"}}}`)); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseHistory(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.EnumValues == nil {
		t.Fatal("recorded empty enum baseline was lost")
	}
}

func TestEnumListMemberGetsNextReleaseFloor(t *testing.T) {
	schema := func(values ...string) []byte {
		t.Helper()
		data, err := json.Marshal(map[string]any{"properties": map[string]any{
			"controls": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": values}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	h := &History{Releases: []string{"1.0.11"}, Introduced: map[string]string{"controls": "1.0.11"}}
	if err := h.RecordRelease("1.0.12", schema("a")); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(h.EnumValues["controls"], []string{`"a"`}) {
		t.Fatalf("list member baseline = %v", h.EnumValues["controls"])
	}
	if err := h.RecordRelease("1.0.13", schema("a", "b")); err != nil {
		t.Fatal(err)
	}
	var root schemaNode
	if err := json.Unmarshal(schema("a", "b"), &root); err != nil {
		t.Fatal(err)
	}
	leaves, err := flattenSchema(root)
	if err != nil {
		t.Fatal(err)
	}
	leaf := leaves["controls"]
	if leaf.kind != "enum_list" || !slices.Equal(leaf.enum, []any{"a", "b"}) {
		t.Fatalf("flattened list values = kind %s enum %v", leaf.kind, leaf.enum)
	}
	setting := Setting{Path: "controls", Enum: leaf.enum}
	if err := applyEnumHistoryFloors(&setting, h, "1.0.14"); err != nil {
		t.Fatal(err)
	}
	if setting.EnumMinProductVersion["b"] != "1.0.13" {
		t.Errorf("new list member floor = %v", setting.EnumMinProductVersion)
	}
}

func TestEnumMapValueGetsNextReleaseFloor(t *testing.T) {
	schema := func(values ...string) []byte {
		t.Helper()
		data, err := json.Marshal(map[string]any{"properties": map[string]any{
			"responses": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string", "enum": values}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	h := &History{Releases: []string{"1.0.11"}, Introduced: map[string]string{"responses": "1.0.11"}}
	if err := h.RecordRelease("1.0.12", schema("report")); err != nil {
		t.Fatal(err)
	}
	if err := h.RecordRelease("1.0.13", schema("report", "refuse")); err != nil {
		t.Fatal(err)
	}
	var root schemaNode
	if err := json.Unmarshal(schema("report", "refuse"), &root); err != nil {
		t.Fatal(err)
	}
	leaves, err := flattenSchema(root)
	if err != nil {
		t.Fatal(err)
	}
	leaf := leaves["responses"]
	if leaf.kind != "map" || !slices.Equal(leaf.enum, []any{"report", "refuse"}) {
		t.Fatalf("flattened map values = kind %s enum %v", leaf.kind, leaf.enum)
	}
	setting := Setting{Path: "responses", Enum: leaf.enum}
	if err := applyEnumHistoryFloors(&setting, h, "1.0.14"); err != nil {
		t.Fatal(err)
	}
	if setting.EnumMinProductVersion["refuse"] != "1.0.13" {
		t.Errorf("new map value floor = %v", setting.EnumMinProductVersion)
	}
}

func TestVariantChoicesGetNextReleaseFloors(t *testing.T) {
	schema := func(newValues bool) []byte {
		t.Helper()
		values := func(old, next string) []any {
			out := []any{old}
			if newValues {
				out = append(out, next)
			}
			return out
		}
		bucketVariants := []any{
			map[string]any{"const": []any{"*"}},
			map[string]any{"type": "array", "items": map[string]any{"enum": values("security.finding", "model.usage")}},
		}
		if newValues {
			bucketVariants = append(bucketVariants, map[string]any{"const": []any{"all"}})
		}
		data, err := json.Marshal(map[string]any{"properties": map[string]any{
			"action": map[string]any{"oneOf": []any{
				map[string]any{"type": "string", "enum": values("allow", "audit")},
				map[string]any{"type": "object", "properties": map[string]any{"install": map[string]any{"enum": values("block", "report")}}},
			}},
			"buckets": map[string]any{"oneOf": bucketVariants},
			"analyzers": map[string]any{"anyOf": []any{
				map[string]any{"type": "string"},
				map[string]any{"type": "array", "items": map[string]any{"enum": values("api", "readiness")}},
			}},
			"responses": map[string]any{"type": "object", "additionalProperties": map[string]any{"anyOf": []any{
				map[string]any{"enum": values("allow", "audit")},
			}}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	h := &History{Releases: []string{"1.0.11"}, Introduced: map[string]string{}}
	if err := h.RecordRelease("1.0.12", schema(false)); err != nil {
		t.Fatal(err)
	}
	if err := h.RecordRelease("1.0.13", schema(true)); err != nil {
		t.Fatal(err)
	}
	var root schemaNode
	if err := json.Unmarshal(schema(true), &root); err != nil {
		t.Fatal(err)
	}
	leaves, err := flattenSchema(root)
	if err != nil {
		t.Fatal(err)
	}
	for path, value := range map[string]string{
		"action": "audit", "buckets": "model.usage",
		"analyzers": "readiness", "responses": "audit",
	} {
		leaf, ok := leaves[path]
		if !ok {
			t.Errorf("missing variant path %s", path)
			continue
		}
		setting := Setting{Path: path, Enum: leaf.enum, VariantFieldChoices: leaf.variantFields, WholeListChoices: leaf.wholeListChoices}
		if err := applyEnumHistoryFloors(&setting, h, "1.0.14"); err != nil {
			t.Fatal(err)
		}
		if setting.EnumMinProductVersion[value] != "1.0.13" {
			t.Errorf("%s value %s floor = %v", path, value, setting.EnumMinProductVersion)
		}
		if path == "action" && setting.VariantFieldMinProductVersion["install"]["report"] != "1.0.13" {
			t.Errorf("action install field floor = %v", setting.VariantFieldMinProductVersion)
		}
		if path == "buckets" && setting.WholeListMinProductVersion[`["all"]`] != "1.0.13" {
			t.Errorf("new whole-list constant floor = %v", setting.WholeListMinProductVersion)
		}
	}
	if _, exists := leaves["action.install"]; exists {
		t.Error("object branch field became an independent setting")
	}
}
