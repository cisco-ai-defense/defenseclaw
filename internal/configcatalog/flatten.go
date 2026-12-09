// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package configcatalog

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// schemaNode is one decoded JSON Schema object.
type schemaNode = map[string]any

// leaf is one flattened config.yaml key.
type leaf struct {
	path string
	kind string
	// raw is the subschema at the key's position, before $ref resolution:
	// the value schema a console editor validates against.
	raw any
	// resolved is raw with $ref and allOf resolved.
	resolved         schemaNode
	refs             []string
	enum             []any
	variantFields    map[string][]any
	wholeListChoices []any
	removedIn        any
	deprecated       bool
}

// flattener walks the configuration schema into leaf keys. Maps of objects
// are named <key>, lists of objects [], and lists of discriminated objects
// [kind=X]. A list of objects is a key itself (edited as one value) and its
// item fields are keys too.
type flattener struct {
	root   schemaNode
	leaves map[string]*leaf
}

const maxFlattenDepth = 14

func flattenSchema(root schemaNode) (map[string]*leaf, error) {
	props, ok := root["properties"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("schema has no top-level properties")
	}
	f := &flattener{root: root, leaves: map[string]*leaf{}}
	for _, key := range sortedKeys(props) {
		if err := f.walk(key, props[key], walkFlags{}, 0); err != nil {
			return nil, err
		}
	}
	return f.leaves, nil
}

type walkFlags struct {
	removedIn  any
	deprecated bool
}

// deref resolves $ref chains (sibling keywords override the target's) and
// merges allOf parts (properties of an earlier part win; conditionals are
// left out). It returns the resolved node and the $defs names it passed.
func (f *flattener) deref(n any) (schemaNode, []string, error) {
	return f.derefDepth(n, 0)
}

func (f *flattener) derefDepth(n any, depth int) (schemaNode, []string, error) {
	if depth > maxFlattenDepth {
		return nil, nil, fmt.Errorf("schema reference depth exceeds %d", maxFlattenDepth)
	}
	node, ok := n.(map[string]any)
	if !ok {
		return schemaNode{}, nil, nil
	}
	var refs []string
	seen := map[string]bool{}
	for {
		ref, ok := node["$ref"].(string)
		if !ok {
			break
		}
		if seen[ref] {
			return nil, nil, fmt.Errorf("cyclic $ref %s", ref)
		}
		seen[ref] = true
		ptr := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
		if len(ptr) == 2 && ptr[0] == "$defs" {
			refs = append(refs, ptr[1])
		} else {
			refs = append(refs, strings.Join(ptr, "/"))
		}
		var target any = f.root
		for _, part := range ptr {
			part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
			m, ok := target.(map[string]any)
			if !ok {
				return nil, nil, fmt.Errorf("unresolvable $ref %s", ref)
			}
			if target, ok = m[part]; !ok {
				return nil, nil, fmt.Errorf("unresolvable $ref %s", ref)
			}
		}
		base, ok := target.(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("$ref %s is not an object", ref)
		}
		merged := make(schemaNode, len(base)+len(node))
		for k, v := range base {
			merged[k] = v
		}
		for k, v := range node {
			if k != "$ref" {
				merged[k] = v
			}
		}
		node = merged
	}
	parts, ok := node["allOf"].([]any)
	if !ok {
		return node, refs, nil
	}
	merged := make(schemaNode, len(node))
	for k, v := range node {
		if k != "allOf" {
			merged[k] = v
		}
	}
	props := map[string]any{}
	if own, ok := merged["properties"].(map[string]any); ok {
		for k, v := range own {
			props[k] = v
		}
	}
	for _, part := range parts {
		p, r, err := f.derefDepth(part, depth+1)
		if err != nil {
			return nil, nil, err
		}
		refs = append(refs, r...)
		for _, k := range sortedKeys(p) {
			switch k {
			case "properties":
				pp, _ := p[k].(map[string]any)
				for pk, pv := range pp {
					if _, set := props[pk]; !set {
						props[pk] = pv
					}
				}
			case "if", "then", "else", "oneOf", "anyOf", "not", "required":
			default:
				if _, set := merged[k]; !set {
					merged[k] = p[k]
				}
			}
		}
	}
	if len(props) > 0 {
		merged["properties"] = props
	}
	return merged, refs, nil
}

func hasRef(refs []string, names ...string) bool {
	for _, r := range refs {
		for _, n := range names {
			if r == n {
				return true
			}
		}
	}
	return false
}

func scalarKind(n schemaNode, refs []string) string {
	switch {
	case hasRef(refs, "credentialName", "secretCredentialRef"):
		return "credential"
	case hasRef(refs, "duration"):
		return "duration"
	case hasRef(refs, "envNameOrEmpty", "envName"):
		return "env_name"
	}
	if _, ok := n["enum"]; ok {
		return "enum"
	}
	if _, ok := n["const"]; ok {
		return "enum"
	}
	switch t, _ := n["type"].(string); t {
	case "string", "boolean", "integer", "number":
		return t
	}
	return ""
}

type variant struct {
	node schemaNode
	refs []string
}

func (f *flattener) variants(n schemaNode) ([]variant, bool, error) {
	for _, k := range []string{"oneOf", "anyOf"} {
		list, ok := n[k].([]any)
		if !ok {
			continue
		}
		out := make([]variant, 0, len(list))
		for _, v := range list {
			node, refs, err := f.deref(v)
			if err != nil {
				return nil, false, err
			}
			out = append(out, variant{node, refs})
		}
		return out, true, nil
	}
	return nil, false, nil
}

func (f *flattener) emit(path string, raw any, n schemaNode, refs []string, kind string, flags walkFlags) *leaf {
	if existing, ok := f.leaves[path]; ok {
		// The same key reached twice (overlapping variants): the first wins.
		return existing
	}
	l := &leaf{path: path, kind: kind, raw: raw, resolved: n, refs: refs}
	if e, ok := n["enum"].([]any); ok {
		l.enum = e
	} else if c, ok := n["const"]; ok {
		l.enum = []any{c}
	}
	l.deprecated, _ = n["deprecated"].(bool)
	if flags.removedIn != nil {
		l.removedIn = flags.removedIn
	}
	if flags.deprecated {
		l.deprecated = true
	}
	f.leaves[path] = l
	return l
}

func (f *flattener) walk(path string, raw any, parent walkFlags, depth int) error {
	n, refs, err := f.deref(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	flags := parent
	// A referenced definition can also be used by a new path. Removal belongs
	// to the property at this path, not every path that resolves to its schema.
	if local, ok := raw.(map[string]any); ok {
		if r, ok := local["x-defenseclaw-removed-in"]; ok && r != nil {
			flags.removedIn = r
		}
	}
	if d, _ := n["deprecated"].(bool); d {
		flags.deprecated = true
	}
	if depth > maxFlattenDepth {
		f.emit(path, raw, n, refs, "json", flags)
		return nil
	}
	vs, hasVariants, err := f.variants(n)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	_, hasProps := n["properties"]
	t, _ := n["type"].(string)
	if hasVariants && !hasProps {
		return f.walkVariants(path, raw, n, refs, vs, flags, depth)
	}
	ap, apIsObject := n["additionalProperties"].(map[string]any)
	if t == "object" || hasProps || apIsObject {
		props, _ := n["properties"].(map[string]any)
		for _, k := range sortedKeys(props) {
			if b, isBool := props[k].(bool); isBool && !b {
				continue
			}
			child := k
			if path != "" {
				child = path + "." + k
			}
			if err := f.walk(child, props[k], flags, depth+1); err != nil {
				return err
			}
		}
		switch {
		case apIsObject:
			a, _, err := f.deref(ap)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			_, aProps := a["properties"]
			_, aMap := a["additionalProperties"].(map[string]any)
			av, aVariants, err := f.variants(a)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			at, _ := a["type"].(string)
			if (at == "object" || aProps || (aVariants && len(av) > 0)) && (aProps || aMap) {
				return f.walk(path+".<key>", ap, flags, depth+1)
			}
			valueEnum, hasValueEnum := a["enum"].([]any)
			if !hasValueEnum {
				if value, ok := a["const"]; ok {
					valueEnum, hasValueEnum = []any{value}, true
				}
			}
			if aVariants && !hasValueEnum {
				valueEnum, err = f.variantChoices(av)
				if err != nil {
					return fmt.Errorf("%s: map value choices: %w", path, err)
				}
				hasValueEnum = len(valueEnum) != 0
			}
			if hasValueEnum {
				if len(valueEnum) == 0 {
					return fmt.Errorf("%s: map value enum has no values", path)
				}
				if _, hasWholeEnum := n["enum"]; hasWholeEnum {
					return fmt.Errorf("%s: whole-map and value enums need separate catalog values", path)
				}
			}
			_, existed := f.leaves[path]
			leaf := f.emit(path, raw, n, refs, "map", flags)
			if hasValueEnum && !existed {
				leaf.enum = valueEnum
			}
		case len(props) == 0:
			f.emit(path, raw, n, refs, "object", flags)
		}
		return nil
	}
	if t == "array" {
		items := n["items"]
		it, ir, err := f.deref(items)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		_, itProps := it["properties"]
		iv, _, err := f.variants(it)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		variantObjects := false
		for _, v := range iv {
			if _, ok := v.node["properties"]; ok {
				variantObjects = true
			}
		}
		if itType, _ := it["type"].(string); itType == "object" || itProps || variantObjects {
			f.emit(path, raw, n, refs, "object_list", flags)
			if items == nil {
				items = schemaNode{}
			}
			return f.walk(path+"[]", items, flags, depth+1)
		}
		kind := "string_list"
		itemValues, hasItemEnum := it["enum"].([]any)
		if !hasItemEnum {
			if value, ok := it["const"]; ok {
				itemValues, hasItemEnum = []any{value}, true
			}
		}
		if hasItemEnum {
			if len(itemValues) == 0 {
				return fmt.Errorf("%s: item enum has no values", path)
			}
			if _, hasListEnum := n["enum"]; hasListEnum {
				return fmt.Errorf("%s: whole-list and item enums need separate catalog values", path)
			}
			kind = "enum_list"
		}
		if hasRef(ir, "credentialName") {
			if hasItemEnum {
				return fmt.Errorf("%s: credential list also has an item enum", path)
			}
			kind = "credential_list"
		}
		_, existed := f.leaves[path]
		leaf := f.emit(path, raw, n, refs, kind, flags)
		if hasItemEnum && !existed {
			leaf.enum = itemValues
		} else if !existed {
			itemVariants, hasVariants, err := f.variants(it)
			if err != nil {
				return fmt.Errorf("%s: item choices: %w", path, err)
			}
			if hasVariants {
				leaf.enum, err = f.variantChoices(itemVariants)
				if err != nil {
					return fmt.Errorf("%s: item choices: %w", path, err)
				}
			}
		}
		return nil
	}
	kind := scalarKind(n, refs)
	if _, isList := n["type"].([]any); isList {
		kind = "union"
	}
	if kind == "" {
		kind = "json"
	}
	f.emit(path, raw, n, refs, kind, flags)
	return nil
}

// walkVariants flattens a oneOf/anyOf node without its own properties.
func (f *flattener) walkVariants(path string, raw any, n schemaNode, refs []string, vs []variant, flags walkFlags, depth int) error {
	// Discriminated objects (observability destinations) recurse per kind.
	var kinds []string
	objects := 0
	for _, v := range vs {
		props, ok := v.node["properties"].(map[string]any)
		if !ok {
			continue
		}
		objects++
		kindProp, _ := props["kind"].(map[string]any)
		if c, ok := kindProp["const"].(string); ok && c != "" {
			kinds = append(kinds, c)
		} else {
			kinds = append(kinds, "")
		}
	}
	if objects > 0 && objects == len(vs) && !containsEmpty(kinds) {
		variantsRaw := variantList(raw, n)
		for i, k := range kinds {
			child := path + "[kind=" + k + "]"
			if strings.HasSuffix(path, "[]") {
				child = strings.ReplaceAll(path, "[]", "[kind="+k+"]")
			}
			// raw for the variant: its own entry in the oneOf/anyOf list.
			var vraw any = vs[i].node
			if i < len(variantsRaw) {
				vraw = variantsRaw[i]
			}
			if err := f.walk(child, vraw, flags, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	// Mixed scalar/object unions keep the object fields as choices on the
	// parent key. A partial object is not an independently valid config key.
	fields := map[string][]any{}
	if objects > 0 {
		for _, v := range vs {
			props, _ := v.node["properties"].(map[string]any)
			for _, name := range sortedKeys(props) {
				field, _, err := f.deref(props[name])
				if err != nil {
					return err
				}
				values, _ := field["enum"].([]any)
				if value, ok := field["const"]; ok {
					values = append(values, value)
				}
				if nested, ok, err := f.variants(field); err != nil {
					return err
				} else if ok {
					more, err := f.variantChoices(nested)
					if err != nil {
						return err
					}
					values = append(values, more...)
				}
				for _, value := range values {
					key, err := enumHistoryKey(value)
					if err != nil {
						return err
					}
					found := false
					for _, prior := range fields[name] {
						priorKey, err := enumHistoryKey(prior)
						if err != nil {
							return err
						}
						if priorKey == key {
							found = true
							break
						}
					}
					if !found {
						fields[name] = append(fields[name], value)
					}
				}
			}
		}
	}
	choices, err := f.variantChoices(vs)
	if err != nil {
		return fmt.Errorf("%s: variant choices: %w", path, err)
	}
	allScalar := true
	types := map[string]bool{}
	for _, v := range vs {
		if scalarKind(v.node, v.refs) == "" {
			allScalar = false
		}
		t, _ := v.node["type"].(string)
		if t != "" {
			types[t] = true
		} else if value, ok := v.node["const"]; ok {
			types[valueType(value)] = true
		} else if values, ok := v.node["enum"].([]any); ok {
			for _, value := range values {
				types[valueType(value)] = true
			}
		} else if _, ok := v.node["properties"]; ok {
			types["object"] = true
		}
	}
	onlyStrings := objects == 0
	for t := range types {
		if t != "string" && t != "" {
			onlyStrings = false
		}
	}
	parentScalar := scalarKind(n, refs) != ""
	if allScalar || onlyStrings || parentScalar {
		_, exclusive := n["oneOf"]
		enum := variantEnum(vs, exclusive)
		kind := "string"
		switch {
		case hasRef(refs, "duration"):
			kind = "duration"
		case hasRef(refs, "envNameOrEmpty", "envName"):
			kind = "env_name"
		case enum != nil && allEnumKinds(vs):
			kind = "enum"
		case n["type"] == "integer":
			kind = "integer"
		case n["type"] == "number":
			kind = "number"
		}
		if len(types) > 1 && kind != "duration" && kind != "env_name" {
			kind = "union"
		}
		l := f.emit(path, raw, n, refs, kind, flags)
		if enum != nil {
			l.enum = enum
		} else {
			l.enum = choices
		}
		return nil
	}
	onlyArrays := true
	for t := range types {
		if t != "array" && t != "" {
			onlyArrays = false
		}
	}
	if onlyArrays {
		items, whole, finite, err := f.listVariantChoices(vs)
		if err != nil {
			return fmt.Errorf("%s: list choices: %w", path, err)
		}
		kind := "string_list"
		if finite && len(whole) == 0 && len(items) > 0 {
			kind = "enum_list"
		}
		l := f.emit(path, raw, n, refs, kind, flags)
		l.enum, l.wholeListChoices = items, whole
		return nil
	}
	l := f.emit(path, raw, n, refs, "union", flags)
	l.enum, l.variantFields = choices, fields
	return nil
}

func (f *flattener) listVariantChoices(vs []variant) ([]any, []any, bool, error) {
	items := map[string]any{}
	whole := map[string]any{}
	finite := true
	for _, v := range vs {
		if list, ok := v.node["const"].([]any); ok {
			key, err := enumHistoryKey(list)
			if err != nil {
				return nil, nil, false, err
			}
			whole[key] = list
			continue
		}
		item, _, err := f.deref(v.node["items"])
		if err != nil {
			return nil, nil, false, err
		}
		values, ok := item["enum"].([]any)
		if !ok {
			if value, hasConst := item["const"]; hasConst {
				values, ok = []any{value}, true
			}
		}
		if !ok {
			finite = false
			if nested, hasVariants, err := f.variants(item); err != nil {
				return nil, nil, false, err
			} else if hasVariants {
				values, err = f.variantChoices(nested)
				if err != nil {
					return nil, nil, false, err
				}
			}
		}
		for _, value := range values {
			key, err := enumHistoryKey(value)
			if err != nil {
				return nil, nil, false, err
			}
			items[key] = value
		}
	}
	toValues := func(m map[string]any) []any {
		out := make([]any, 0, len(m))
		for _, key := range sortedKeys(m) {
			out = append(out, m[key])
		}
		return out
	}
	return toValues(items), toValues(whole), finite, nil
}

// variantChoices collects finite scalar and list-member choices from variant
// branches. An open branch can accept more values; value_schema remains the
// validation authority for each setting.
func (f *flattener) variantChoices(vs []variant) ([]any, error) {
	choices := map[string]any{}
	add := func(value any) error {
		key, err := enumHistoryKey(value)
		if err != nil {
			return err
		}
		choices[key] = value
		return nil
	}
	for _, v := range vs {
		if values, ok := v.node["enum"].([]any); ok {
			for _, value := range values {
				if list, ok := value.([]any); ok {
					for _, item := range list {
						if err := add(item); err != nil {
							return nil, err
						}
					}
				} else {
					if err := add(value); err != nil {
						return nil, err
					}
				}
			}
		} else if value, ok := v.node["const"]; ok {
			if list, ok := value.([]any); ok {
				for _, item := range list {
					if err := add(item); err != nil {
						return nil, err
					}
				}
			} else if _, object := value.(map[string]any); !object {
				if err := add(value); err != nil {
					return nil, err
				}
			}
		}
		if items, ok := v.node["items"]; ok {
			item, _, err := f.deref(items)
			if err != nil {
				return nil, err
			}
			if values, ok := item["enum"].([]any); ok {
				for _, value := range values {
					if err := add(value); err != nil {
						return nil, err
					}
				}
			} else if value, ok := item["const"]; ok {
				if err := add(value); err != nil {
					return nil, err
				}
			}
		}
	}
	keys := sortedKeys(choices)
	out := make([]any, 0, len(keys))
	for _, key := range keys {
		out = append(out, choices[key])
	}
	return out, nil
}

// variantList is the raw oneOf/anyOf list at raw's position, or the
// resolved one when raw reaches it through a $ref.
func variantList(raw any, n schemaNode) []any {
	if m, ok := raw.(map[string]any); ok {
		for _, k := range []string{"oneOf", "anyOf"} {
			if list, ok := m[k].([]any); ok {
				return list
			}
		}
	}
	for _, k := range []string{"oneOf", "anyOf"} {
		if list, ok := n[k].([]any); ok {
			return list
		}
	}
	return nil
}

func containsEmpty(values []string) bool {
	for _, v := range values {
		if v == "" {
			return true
		}
	}
	return false
}

func allEnumKinds(vs []variant) bool {
	for _, v := range vs {
		if scalarKind(v.node, v.refs) != "enum" {
			return false
		}
	}
	return true
}

// variantEnum collects the variants' enum and scalar const values. For oneOf,
// values admitted by multiple branches are excluded.
func variantEnum(vs []variant, exclusive bool) []any {
	seen := map[string]any{}
	counts := map[string]int{}
	for _, v := range vs {
		if e, ok := v.node["enum"].([]any); ok {
			for _, x := range e {
				seen[enumKey(x)] = x
				counts[enumKey(x)]++
			}
		} else if c, ok := v.node["const"]; ok {
			switch c.(type) {
			case []any, map[string]any:
			default:
				seen[enumKey(c)] = c
				counts[enumKey(c)]++
			}
		} else if exclusive {
			// A non-finite branch may also accept a value in a finite branch.
			return nil
		}
	}
	if exclusive {
		for key := range seen {
			if counts[key] != 1 {
				delete(seen, key)
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return enumText(seen[keys[i]]) < enumText(seen[keys[j]]) })
	out := make([]any, len(keys))
	for i, k := range keys {
		out[i] = seen[k]
	}
	return out
}

func enumKey(v any) string { return fmt.Sprintf("%T:%v", v, v) }

func enumText(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case bool:
		if x {
			return "True"
		}
		return "False"
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case string:
		return x
	}
	return fmt.Sprint(v)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
