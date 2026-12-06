// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// cField is one field of a policy.h struct as the C compiler lays it out.
type cField struct {
	name        string
	typ         string // a scalar type or "struct x"
	size, align int    // of one element
	count       int    // elements (1 for a scalar)
	offset      int
}

type cStruct struct {
	fields      []cField
	size, align int
}

// encodedStructs are the structs the Go encoder writes; decodedStructs the
// event key and value the Lua decoder reads from the shield's map.
var (
	encodedStructs = []string{"dc_glob", "dc_pattern", "dc_agent", "dc_target", "dc_anchor", "dc_shield_policy"}
	decodedStructs = []string{"dc_event_key", "dc_event"}
)

var (
	cStructRe = regexp.MustCompile(`(?ms)^struct (\w+) \{\n(.*?)^\};`)
	cFieldRe  = regexp.MustCompile(`^\s*(struct \w+|__u8|__u16|__u32|__u64|char)\s+(\w+)(?:\[([^\]]+)\])?;`)
	cOffsetRe = regexp.MustCompile(`_Static_assert\(__builtin_offsetof\(struct (\w+), (\w+)\) == (\d+), "[\w.]+"\);`)
	cSizeRe   = regexp.MustCompile(`_Static_assert\(sizeof\(struct (\w+)\) == (\d+), "\w+"\);`)
	cDefineRe = regexp.MustCompile(`(?m)^#define\s+(DC_\w+)\s+(\d+)\b`)
)

// cLayout lays out policy.h's structs with the C rules the shield is built
// with (natural alignment, little-endian, no packing).
func cLayout(src string) (map[string]cStruct, error) {
	defines := map[string]int{}
	for _, m := range cDefineRe.FindAllStringSubmatch(src, -1) {
		defines[m[1]], _ = strconv.Atoi(m[2])
	}
	count := func(expr string) (int, error) {
		n := 1
		for _, factor := range strings.Split(expr, "*") {
			factor = strings.TrimSpace(factor)
			if v, err := strconv.Atoi(factor); err == nil {
				n *= v
			} else if v, ok := defines[factor]; ok {
				n *= v
			} else {
				return 0, fmt.Errorf("array size %q", expr)
			}
		}
		return n, nil
	}
	scalar := map[string]int{"__u8": 1, "char": 1, "__u16": 2, "__u32": 4, "__u64": 8}
	structs := map[string]cStruct{}
	for _, m := range cStructRe.FindAllStringSubmatch(src, -1) {
		var s cStruct
		s.align = 1
		for _, line := range strings.Split(m[2], "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			f := cFieldRe.FindStringSubmatch(line)
			if f == nil {
				return nil, fmt.Errorf("struct %s: unread line %q", m[1], line)
			}
			field := cField{name: f[2], typ: f[1], count: 1}
			if size, ok := scalar[f[1]]; ok {
				field.size, field.align = size, size
			} else if inner, ok := structs[strings.TrimPrefix(f[1], "struct ")]; ok {
				field.size, field.align = inner.size, inner.align
			} else {
				return nil, fmt.Errorf("struct %s: unknown type %s", m[1], f[1])
			}
			if f[3] != "" {
				n, err := count(f[3])
				if err != nil {
					return nil, fmt.Errorf("struct %s: %w", m[1], err)
				}
				field.count = n
			}
			field.offset = (s.size + field.align - 1) / field.align * field.align
			s.size = field.offset + field.size*field.count
			s.align = max(s.align, field.align)
			s.fields = append(s.fields, field)
		}
		s.size = (s.size + s.align - 1) / s.align * s.align
		structs[m[1]] = s
	}
	return structs, nil
}

// checkPolicyHeader returns every disagreement between policy.h's field
// declarations, its _Static_assert lines and the Go encoder.
func checkPolicyHeader(src string) []error {
	var errs []error
	structs, err := cLayout(src)
	if err != nil {
		return []error{err}
	}
	asserted := map[string]int{}
	for _, m := range cOffsetRe.FindAllStringSubmatch(src, -1) {
		asserted[m[1]+"."+m[2]], _ = strconv.Atoi(m[3])
	}
	for _, m := range cSizeRe.FindAllStringSubmatch(src, -1) {
		asserted["sizeof "+m[1]], _ = strconv.Atoi(m[2])
	}
	for _, name := range append(slices.Clone(encodedStructs), decodedStructs...) {
		s, ok := structs[name]
		if !ok {
			errs = append(errs, fmt.Errorf("policy.h has no struct %s", name))
			continue
		}
		if got, ok := asserted["sizeof "+name]; !ok || got != s.size {
			errs = append(errs, fmt.Errorf("sizeof(struct %s) is %d; its _Static_assert says %d (present %v)", name, s.size, got, ok))
		}
		for _, f := range s.fields {
			if f.name == "pad" {
				continue
			}
			if got, ok := asserted[name+"."+f.name]; !ok || got != f.offset {
				errs = append(errs, fmt.Errorf("%s.%s is at %d; its _Static_assert says %d (present %v)", name, f.name, f.offset, got, ok))
			}
		}
	}
	if len(errs) > 0 {
		return errs
	}
	return append(errs, checkEncoderAgainst(structs)...)
}

// checkEncoderAgainst encodes a policy whose every field holds a distinct
// value and reads each field back at its C offset.
func checkEncoderAgainst(structs map[string]cStruct) []error {
	exact, err := ParseGlob("abcd")
	if err != nil {
		return []error{err}
	}
	wild, err := ParseGlob("pre*suffx")
	if err != nil {
		return []error{err}
	}
	p := Policy{
		Agents:  []Agent{{Exe: Pattern{Part: [Depth]Glob{wild, exact}}, Connector: 0xa1a2a3a4}},
		Targets: []Target{{File: Pattern{Part: [Depth]Glob{exact, wild}}, Connectors: 0xb1b2b3b4, Rule: 0x0003, Ops: OpOpenRead | OpUnlink, Enforce: true}},
		Anchors: []Anchor{{Agent: 0, File: FileID{Dev: 259<<20 | 7, Ino: 0x0102030405060708}}},
	}
	out, err := p.MarshalBinary()
	if err != nil {
		return []error{err}
	}
	le := binary.LittleEndian
	u16 := func(v uint16) []byte { return le.AppendUint16(nil, v) }
	u32 := func(v uint32) []byte { return le.AppendUint32(nil, v) }
	u64 := func(v uint64) []byte { return le.AppendUint64(nil, v) }
	pad := func(s string) []byte { return append([]byte(s), make([]byte, GlobMax-len(s))...) }
	globFields := func(base string, g Glob) map[string][]byte {
		return map[string][]byte{
			base + ".prefix": pad(g.Prefix), base + ".suffix": pad(g.Suffix),
			base + ".prefix_len": {byte(len(g.Prefix))}, base + ".suffix_len": {byte(len(g.Suffix))},
			base + ".wildcard": {byte(btoi(g.Wildcard))}, base + ".used": {byte(btoi(g.Used))},
		}
	}
	want := map[string][]byte{
		"version": u32(PolicyVersion), "nr_agents": u32(1), "nr_targets": u32(1), "nr_anchors": u32(1),
		"agents[0].connector":   u32(0xa1a2a3a4),
		"targets[0].connectors": u32(0xb1b2b3b4), "targets[0].rule": u16(3), "targets[0].ops": u16(uint16(OpOpenRead | OpUnlink)),
		"targets[0].enforce": {1},
		"anchors[0].ino":     u64(0x0102030405060708), "anchors[0].dev": u32(259<<20 | 7), "anchors[0].agent": u32(0),
	}
	for i, g := range []Glob{wild, exact} {
		for k, v := range globFields(fmt.Sprintf("agents[0].exe.part[%d]", i), g) {
			want[k] = v
		}
	}
	for i, g := range []Glob{exact, wild} {
		for k, v := range globFields(fmt.Sprintf("targets[0].file.part[%d]", i), g) {
			want[k] = v
		}
	}
	var errs []error
	covered := map[string]bool{}
	for field, value := range want {
		at, leaf, err := cOffset(structs, "dc_shield_policy", field)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		covered[leaf] = true
		if at+len(value) > len(out) || !bytes.Equal(out[at:at+len(value)], value) {
			errs = append(errs, fmt.Errorf("%s at C offset %d: Go wrote %x, want %x", field, at, out[at:min(at+len(value), len(out))], value))
		}
	}
	for _, name := range encodedStructs {
		for _, f := range structs[name].fields {
			if _, nested := structs[strings.TrimPrefix(f.typ, "struct ")]; !nested && f.name != "pad" && !covered[name+"."+f.name] {
				errs = append(errs, fmt.Errorf("no encoder check for %s.%s", name, f.name))
			}
		}
	}
	return errs
}

// cOffset resolves "a[1].b.c" from struct root to its offset and its leaf
// "struct.field".
func cOffset(structs map[string]cStruct, root, field string) (int, string, error) {
	at, current := 0, root
	parts := strings.Split(field, ".")
	for i, part := range parts {
		name, index := part, 0
		if open := strings.Index(part, "["); open >= 0 {
			name = part[:open]
			index, _ = strconv.Atoi(strings.TrimSuffix(part[open+1:], "]"))
		}
		s := structs[current]
		var found *cField
		for j := range s.fields {
			if s.fields[j].name == name {
				found = &s.fields[j]
			}
		}
		if found == nil || index >= found.count {
			return 0, "", fmt.Errorf("struct %s has no field %s", current, part)
		}
		at += found.offset + index*found.size
		if i == len(parts)-1 {
			return at, current + "." + name, nil
		}
		current = strings.TrimPrefix(found.typ, "struct ")
	}
	return at, "", nil
}

var (
	luaSizeRe    = regexp.MustCompile(`(?m)^local (KEY_SIZE|VALUE_SIZE) = (\d+)$`)
	luaDroppedRe = regexp.MustCompile(`(?m)^local RULE_DROPPED = (\d+)\b`)
	luaDropKeyRe = regexp.MustCompile(`key:u16\((\d+)\) == RULE_DROPPED`)
	luaReadRe    = regexp.MustCompile(`(\w+) = (key|value):(u8|u16|u32|u64|cstring)\((\d+)(?:, (\d+))?\)`)
)

// luaFields are the decoder's record fields and the C field each reads.
var luaFields = map[string]string{
	"tgid": "dc_event_key.tgid", "rule": "dc_event_key.rule", "op": "dc_event_key.op",
	"count": "dc_event.count", "dropped": "dc_event.count", "first_ns": "dc_event.first_ns", "last_ns": "dc_event.last_ns",
	"pid": "dc_event.pid", "uid": "dc_event.uid", "enforced": "dc_event.enforced", "comm": "dc_event.comm", "target": "dc_event.target",
}

// checkDecoderAgainst returns every disagreement between the Lua decoder's
// reads (offset and width in the key or value bytes) and the C layout, and
// every C field of the key and value the decoder does not read.
func checkDecoderAgainst(src, lua string) []error {
	structs, err := cLayout(src)
	if err != nil {
		return []error{err}
	}
	var errs []error
	sizes := map[string]int{}
	for _, m := range luaSizeRe.FindAllStringSubmatch(lua, -1) {
		sizes[m[1]], _ = strconv.Atoi(m[2])
	}
	if sizes["KEY_SIZE"] != structs["dc_event_key"].size || sizes["VALUE_SIZE"] != structs["dc_event"].size {
		errs = append(errs, fmt.Errorf("decoder sizes %v; C key %d value %d", sizes, structs["dc_event_key"].size, structs["dc_event"].size))
	}
	defines := map[string]string{}
	for _, m := range cDefineRe.FindAllStringSubmatch(src, -1) {
		defines[m[1]] = m[2]
	}
	if m := luaDroppedRe.FindStringSubmatch(lua); m == nil || m[1] != defines["DC_RULE_DROPPED"] {
		errs = append(errs, fmt.Errorf("decoder RULE_DROPPED %v; policy.h DC_RULE_DROPPED %s", m, defines["DC_RULE_DROPPED"]))
	}
	field := func(leaf string) (cField, bool) {
		name, member, _ := strings.Cut(leaf, ".")
		for _, f := range structs[name].fields {
			if f.name == member {
				return f, true
			}
		}
		return cField{}, false
	}
	rule, _ := field("dc_event_key.rule")
	if m := luaDropKeyRe.FindStringSubmatch(lua); m == nil || m[1] != strconv.Itoa(rule.offset) {
		errs = append(errs, fmt.Errorf("decoder finds the drop record at key offset %v; dc_event_key.rule is at %d", m, rule.offset))
	}
	width := map[string]int{"u8": 1, "u16": 2, "u32": 4, "u64": 8}
	read := map[string]bool{}
	for _, m := range luaReadRe.FindAllStringSubmatch(lua, -1) {
		leaf, ok := luaFields[m[1]]
		if !ok {
			errs = append(errs, fmt.Errorf("decoder field %s reads no known C field", m[1]))
			continue
		}
		f, _ := field(leaf)
		buffer := map[string]string{"key": "dc_event_key", "value": "dc_event"}[m[2]]
		at, _ := strconv.Atoi(m[4])
		n := width[m[3]]
		if m[3] == "cstring" {
			n, _ = strconv.Atoi(m[5])
		}
		if !strings.HasPrefix(leaf, buffer+".") || at != f.offset || n != f.size*f.count {
			errs = append(errs, fmt.Errorf("decoder %s reads %d bytes at %s offset %d; C %s is %d bytes at %d",
				m[1], n, m[2], at, leaf, f.size*f.count, f.offset))
		}
		read[leaf] = true
	}
	for _, name := range decodedStructs {
		for _, f := range structs[name].fields {
			if f.name != "pad" && !read[name+"."+f.name] {
				errs = append(errs, fmt.Errorf("the decoder does not read %s.%s", name, f.name))
			}
		}
	}
	return errs
}

func readPolicyHeader(t *testing.T) string {
	t.Helper()
	return readShieldFile(t, "policy.h")
}

func readShieldFile(t *testing.T, name string) string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "shields", "defenseclaw-agent-shield", name))
	if err != nil {
		t.Fatal(err)
	}
	// The native Windows test checkout can use CRLF. The header's C layout
	// declarations and assertions are the same after newline normalization.
	return strings.ReplaceAll(string(src), "\r\n", "\n")
}

// The decoder reads every field of the shield's event key and value at the
// offset and width policy.h asserts; a field that moves fails in C (the
// asserts) or here (the decoder), and a reordered same-size field in both.
func TestLayoutAssertsMatchTheDecoder(t *testing.T) {
	src, lua := readPolicyHeader(t), readShieldFile(t, "decoders/events.lua")
	for _, err := range checkPolicyHeader(src) {
		t.Error(err)
	}
	for _, err := range checkDecoderAgainst(src, lua) {
		t.Error(err)
	}
	pid := "\t__u32\tpid;\n"
	uid := "\t__u32\tuid;\n"
	if !strings.Contains(src, pid+uid) {
		t.Fatal("policy.h lost the dc_event pid and uid lines")
	}
	swapped := strings.Replace(src, pid+uid, uid+pid, 1)
	if errs := checkPolicyHeader(swapped); len(errs) == 0 {
		t.Error("a pid/uid swap passed the asserts")
	}
	followed := strings.NewReplacer("dc_event, pid) == 24", "dc_event, pid) == 28", "dc_event, uid) == 28", "dc_event, uid) == 24").Replace(swapped)
	if errs := checkPolicyHeader(followed); len(errs) != 0 {
		t.Fatalf("followed asserts: %v", errs)
	}
	if errs := checkDecoderAgainst(followed, lua); len(errs) == 0 {
		t.Error("a pid/uid swap with its asserts edited passed the decoder check")
	}
	if errs := checkDecoderAgainst(src, strings.Replace(lua, "target = value:cstring(56, 64)", "target = value:cstring(56, 63)", 1)); len(errs) == 0 {
		t.Error("a decoder that reads a shorter target passed")
	}
	if errs := checkDecoderAgainst(src, strings.Replace(lua, "\t\t\t\tcomm = value:cstring(40, 16),\n", "", 1)); len(errs) == 0 {
		t.Error("a decoder that skips comm passed")
	}
}

// policy.h asserts every offset the encoder writes; the asserts, the field
// declarations and the encoder agree, so neither side moves alone.
func TestLayoutAssertsMatchTheEncoder(t *testing.T) {
	src := readPolicyHeader(t)
	for _, err := range checkPolicyHeader(src) {
		t.Error(err)
	}
	structs, err := cLayout(src)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{"dc_glob": globSize, "dc_pattern": patternSize, "dc_agent": agentSize,
		"dc_target": targetSize, "dc_anchor": anchorSize, "dc_shield_policy": PolicySize} {
		if structs[name].size != want {
			t.Errorf("sizeof(struct %s) = %d, Go %d", name, structs[name].size, want)
		}
	}
	for field, want := range map[string]int{"agents": agentsAt, "targets": targetsAt, "anchors": anchorsAt} {
		if at, _, err := cOffset(structs, "dc_shield_policy", field); err != nil || at != want {
			t.Errorf("dc_shield_policy.%s at %d (%v), Go %d", field, at, err, want)
		}
	}
}

// A same-size swap of two fields fails, whether or not the asserts are
// edited to follow it.
func TestLayoutSwapFails(t *testing.T) {
	src := readPolicyHeader(t)
	swap := func(s, a, b string) string {
		if !strings.Contains(s, a+b) {
			t.Fatalf("policy.h lost the lines %q%q", a, b)
		}
		return strings.Replace(s, a+b, b+a, 1)
	}
	wildcard := "\t__u8\twildcard;\t/* 1: prefix*suffix; 0: exactly prefix then suffix */\n"
	used := "\t__u8\tused;\t\t/* 0: the part matches anything */\n"
	rule := "\t__u16\t\t\trule;\t\t/* index into the build's rule table */\n"
	ops := "\t__u16\t\t\tops;\t\t/* DC_OP_* */\n"
	dev := "\t__u32\tdev;\t\t/* inode->i_sb->s_dev: major << 20 | minor */\n"
	agent := "\t__u32\tagent;\t\t/* index into agents */\n"
	followed := func(s string, pairs ...[2]string) string {
		for _, pair := range pairs {
			a := fmt.Sprintf("%s) == ", pair[0])
			b := fmt.Sprintf("%s) == ", pair[1])
			s = strings.ReplaceAll(s, a, "@@")
			s = strings.ReplaceAll(s, b, a)
			s = strings.ReplaceAll(s, "@@", b)
		}
		return s
	}
	for name, drifted := range map[string]string{
		"wildcard/used":          swap(src, wildcard, used),
		"rule/ops":               swap(src, rule, ops),
		"dev/agent":              swap(src, dev, agent),
		"wildcard/used followed": followed(swap(src, wildcard, used), [2]string{"wildcard", "used"}),
		"rule/ops followed":      followed(swap(src, rule, ops), [2]string{"rule", "ops"}),
		"dev/agent followed":     followed(swap(src, dev, agent), [2]string{"dev", "agent"}),
	} {
		if errs := checkPolicyHeader(drifted); len(errs) == 0 {
			t.Errorf("%s: the drifted header passed", name)
		}
	}
}

// Shirudo stops a decoder after 1,000,000 Lua instructions, and the shield's
// map holds 4096 entries: about 244 instructions an entry. The decoder reads
// every field with one host call on a page_slots slot; a Lua loop over the
// hex (one or more per field, as the decoder once had) cost several thousand
// an entry, so a full map, its drop record included, was never exported.
func TestDecoderReadsFieldsInCNotByteByByte(t *testing.T) {
	lua := readShieldFile(t, "decoders/events.lua")
	if got := decoderLoops(lua); got != 1 {
		t.Fatalf("decoder has %d loops; want only the loop over the map entries", got)
	}
	if !strings.Contains(lua, "shirudo.page_slots(") {
		t.Fatal("decoder does not read its slots through shirudo.page_slots")
	}
	for _, helper := range []string{"string.byte(", "tonumber(", "string.char("} {
		if strings.Contains(lua, helper) {
			t.Errorf("decoder decodes hex in Lua (%s)", helper)
		}
	}
	old := lua + "\nlocal function cstring(hex, off, len)\n\tfor i = 0, len - 1 do\n\tend\nend\n"
	if decoderLoops(old) == 1 {
		t.Fatal("a byte loop passed the loop count")
	}
}

// decoderLoops counts the for and while loops of Lua source, comments cut.
func decoderLoops(lua string) int {
	n := 0
	for _, line := range strings.Split(lua, "\n") {
		if code, _, _ := strings.Cut(line, "--"); luaLoopRe.MatchString(code) {
			n++
		}
	}
	return n
}

var luaLoopRe = regexp.MustCompile(`(^|\s)(for|while)\s`)
