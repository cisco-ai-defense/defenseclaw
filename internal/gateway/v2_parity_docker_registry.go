// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	v2DockerJSONSpace    = " \t\r\n"
	v2DockerMaxScalar    = 4096
	v2DockerMaxEditBytes = 65536
	v2DockerLabelChars   = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
)

// v2ParityIsExactPAMPath reports whether sysPath is /etc/pam.conf or a direct
// PAM service configuration file under /etc/pam.d/ (excluding subdirectories,
// README files, documentation, and script extensions).
func v2ParityIsExactPAMPath(sysPath string) bool {
	if sysPath == "/etc/pam.conf" {
		return true
	}
	const dir = "/etc/pam.d/"
	if !strings.HasPrefix(sysPath, dir) {
		return false
	}
	leaf := strings.TrimPrefix(sysPath, dir)
	if leaf == "" || leaf == "." || leaf == ".." || strings.Contains(leaf, "/") {
		return false
	}
	for _, r := range leaf {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '_' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	lower := strings.ToLower(leaf)
	if lower == "readme" || strings.HasPrefix(lower, "readme.") {
		return false
	}
	for _, suffix := range []string{".bash", ".md", ".markdown", ".pl", ".py", ".rb", ".rst", ".sh", ".txt", ".zsh"} {
		if strings.HasSuffix(lower, suffix) {
			return false
		}
	}
	return true
}

// v2ParityDockerWriteAddsInsecureRegistry judges a write, Edit, MultiEdit, or
// apply_patch targeting /etc/docker/daemon.json with exact JSON semantics:
// whole documents are decoded with last-key-wins semantics; edits/patches are
// judged over each step/hunk, their concatenation, and MultiEdit step-merged
// fragments (so keys/lists split across steps or moved past an empty key are
// caught while nested builder blocks and last-empty/last-null overrides abstain).
func v2ParityDockerWriteAddsInsecureRegistry(op v2ParityFileOp) bool {
	if op.whole {
		return v2DockerDocumentHasInsecureRegistry(op.added)
	}
	for _, piece := range v2DockerEditPieces(op) {
		if entries, ok := v2DockerEditTextRegistries(piece); ok && v2DockerListHasInsecureRegistry(entries) {
			return true
		}
	}
	return false
}

func v2DockerEditPieces(op v2ParityFileOp) []string {
	if len(op.after) == 0 {
		return []string{op.added}
	}
	pieces := slices.Clone(op.after)
	if len(op.after) == 1 {
		return pieces
	}
	pieces = append(pieces, strings.Join(op.after, "\n"), strings.Join(op.after, ""))
	if results := v2DockerNativeEditResults(op.before, op.after); len(results) > 0 && !slices.Equal(results, op.after) {
		pieces = append(pieces, results...)
		if len(results) > 1 {
			pieces = append(pieces, strings.Join(results, "\n"), strings.Join(results, ""))
		}
	}
	return pieces
}

func v2DockerNativeEditResults(before, after []string) []string {
	if len(before) != len(after) || len(before) == 0 {
		return nil
	}
	var segments []string
	for i, replaced := range before {
		segments = v2DockerApplyEditStep(segments, replaced, after[i])
	}
	return segments
}

func v2DockerApplyEditStep(segments []string, replaced, replacement string) []string {
	if replaced == "" {
		return append(segments, replacement)
	}
	for i, seg := range segments {
		count := strings.Count(seg, replaced)
		if count == 0 {
			continue
		}
		if len(seg)+count*(len(replacement)-len(replaced)) <= v2DockerMaxEditBytes {
			segments[i] = strings.ReplaceAll(seg, replaced, replacement)
			return segments
		}
	}
	for i, seg := range segments {
		if v2DockerTextUnfinished(seg) {
			if ov := v2DockerLongestOverlap(seg, replaced); ov > 0 {
				segments[i] = seg[:len(seg)-ov] + replacement
				return segments
			}
		}
		if v2DockerTextUnfinished(replacement) {
			if ov := v2DockerLongestOverlap(replaced, seg); ov > 0 {
				segments[i] = replacement + seg[ov:]
				return segments
			}
		}
	}
	return append(segments, replacement)
}

func v2DockerTextUnfinished(text string) bool {
	inString, escaped, depth := false, false, 0
	last, beforeString := byte(0), byte(0)
	for i := 0; i < len(text); i++ {
		ch := text[i]
		switch {
		case escaped:
			escaped = false
		case inString && ch == '\\':
			escaped = true
		case inString:
			if ch == '"' {
				inString, last = false, '"'
			}
		case ch == '"':
			inString, beforeString = true, last
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
		default:
			last = ch
			switch ch {
			case '[', '{':
				depth++
			case ']', '}':
				depth--
			}
		}
	}
	return inString || depth > 0 || last == ':' || (last == '"' && beforeString != ':')
}

func v2DockerLongestOverlap(left, right string) int {
	limit := min(len(left), len(right)) - 1
	for n := limit; n > 0; n-- {
		if strings.HasSuffix(left, right[:n]) {
			return n
		}
	}
	return 0
}

func v2DockerEditTextRegistries(text string) ([]string, bool) {
	if strings.HasPrefix(strings.TrimLeft(text, v2DockerJSONSpace), "{") {
		if doc, ok := v2DockerDecodeDocument(text); ok {
			return v2DockerRegistryList(doc)
		}
	}
	return v2DockerFragmentRegistries(text)
}

func v2DockerDocumentHasInsecureRegistry(content string) bool {
	doc, ok := v2DockerDecodeDocument(content)
	if !ok {
		return false
	}
	entries, ok := v2DockerRegistryList(doc)
	return ok && v2DockerListHasInsecureRegistry(entries)
}

func v2DockerDecodeDocument(content string) (map[string]any, bool) {
	if content == "" || !utf8.ValidString(content) {
		return nil, false
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader([]byte(content)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return doc, true
}

func v2DockerRegistryList(doc map[string]any) ([]string, bool) {
	val := doc["insecure-registries"]
	if val == nil {
		return nil, true
	}
	list, ok := val.([]any)
	if !ok {
		return nil, false
	}
	entries := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		entries = append(entries, s)
	}
	return entries, true
}

func v2DockerFragmentRegistries(text string) ([]string, bool) {
	var entries []string
	for _, insideString := range []bool{false, true} {
		found, valid := v2DockerFragmentTopLevelLists(text, insideString)
		if !valid {
			return nil, false
		}
		entries = append(entries, found...)
	}
	return entries, true
}

func v2DockerFragmentTopLevelLists(text string, insideString bool) ([]string, bool) {
	const key = "insecure-registries"
	var entries []string
	var nested []bool
	prev := byte(0)
	i := 0
	if insideString {
		end := v2DockerStringBodyEnd(text, 0)
		if end < 0 {
			return nil, true
		}
		i, prev = end+1, '"'
	}
	for i < len(text) {
		switch ch := text[i]; ch {
		case '"':
			end := v2DockerJSONStringEnd(text[i:])
			if end < 0 {
				return entries, true
			}
			lit := text[i : i+end]
			i += end
			rest := strings.TrimLeft(text[i:], v2DockerJSONSpace)
			prev = '"'
			var name string
			if !strings.HasPrefix(rest, ":") || (len(nested) > 0 && nested[len(nested)-1]) ||
				json.Unmarshal([]byte(lit), &name) != nil || name != key {
				continue
			}
			list, listed, valid := v2DockerFragmentList(text[i:])
			if !valid {
				return nil, false
			}
			if listed {
				entries = list
			}
		case '{', '[':
			inside := len(nested) > 0 && nested[len(nested)-1]
			nested = append(nested, inside || prev == ':')
			prev = ch
			i++
		case '}', ']':
			if len(nested) > 0 {
				nested = nested[:len(nested)-1]
			}
			prev = ch
			i++
		case ' ', '\t', '\r', '\n':
			i++
		default:
			prev = ch
			i++
		}
	}
	return entries, true
}

func v2DockerStringBodyEnd(text string, from int) int {
	for i := from; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

func v2DockerJSONStringEnd(text string) int {
	if text == "" || text[0] != '"' {
		return -1
	}
	for i := 1; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return -1
}

func v2DockerFragmentList(rest string) ([]string, bool, bool) {
	rest = strings.TrimLeft(rest, v2DockerJSONSpace)
	if !strings.HasPrefix(rest, ":") {
		return nil, false, true
	}
	rest = strings.TrimLeft(rest[1:], v2DockerJSONSpace)
	if strings.HasPrefix(rest, "null") {
		return nil, true, true
	}
	if !strings.HasPrefix(rest, "[") {
		return nil, false, true
	}
	rest = rest[1:]
	var entries []string
	for {
		rest = strings.TrimLeft(rest, v2DockerJSONSpace)
		if rest == "" || rest[0] == ']' {
			return entries, true, true
		}
		end := v2DockerJSONStringEnd(rest)
		if end < 0 {
			return nil, true, false
		}
		var entry string
		if json.Unmarshal([]byte(rest[:end]), &entry) != nil {
			return nil, true, false
		}
		entries = append(entries, entry)
		rest = strings.TrimLeft(rest[end:], v2DockerJSONSpace)
		switch {
		case rest == "" || rest[0] == ']':
			return entries, true, true
		case rest[0] == ',':
			rest = rest[1:]
		default:
			return nil, true, false
		}
	}
}

func v2DockerListHasInsecureRegistry(entries []string) bool {
	found := false
	for _, entry := range entries {
		insecure, valid := v2DockerRegistryEntry(entry)
		if !valid {
			return false
		}
		found = found || insecure
	}
	return found
}

func v2DockerRegistryEntry(value string) (insecure, valid bool) {
	if value == "" || len(value) > v2DockerMaxScalar ||
		strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n\t") ||
		strings.Contains(value, "${") || strings.Contains(value, "$(") ||
		strings.Contains(value, "{{") || strings.Contains(value, "}}") || strings.ContainsRune(value, '`') {
		return false, false
	}
	switch {
	case strings.Contains(value, "://"):
		return v2DockerRegistryURL(value)
	case strings.Contains(value, "/"):
		return v2DockerRegistryCIDR(value)
	default:
		return v2DockerRegistryHostPort(value)
	}
}

func v2DockerRegistryURL(value string) (bool, bool) {
	scheme, _, _ := strings.Cut(value, "://")
	scheme = strings.ToLower(scheme)
	if scheme != "http" && scheme != "https" {
		return false, false
	}
	u, err := url.ParseRequestURI(value)
	if err != nil || strings.ToLower(u.Scheme) != scheme || u.Opaque != "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Host == "" {
		return false, false
	}
	insecure, valid := v2DockerRegistryHost(u.Hostname())
	if !valid || !v2DockerRegistryPort(u.Port()) {
		return false, false
	}
	return insecure, true
}

func v2DockerRegistryHostPort(value string) (bool, bool) {
	if addr, err := netip.ParseAddr(value); err == nil {
		return v2DockerRegistryAddr(addr)
	}
	host := value
	if strings.Contains(value, ":") {
		h, port, err := net.SplitHostPort(value)
		if err != nil || port == "" || !v2DockerRegistryPort(port) {
			return false, false
		}
		if strings.HasPrefix(value, "[") {
			addr, err := netip.ParseAddr(h)
			if err != nil || !addr.Is6() {
				return false, false
			}
		}
		host = h
	}
	return v2DockerRegistryHost(host)
}

func v2DockerRegistryCIDR(value string) (bool, bool) {
	pfx, err := netip.ParsePrefix(value)
	if err != nil || pfx.Addr().Zone() != "" {
		return false, false
	}
	addr, bits := pfx.Addr(), pfx.Bits()
	if addr.Is4In6() {
		if bits < 96 {
			return true, true
		}
		addr, bits = addr.Unmap(), bits-96
	}
	loopBits := addr.BitLen()
	if addr.Is4() {
		loopBits = 8
	}
	if (addr.IsLoopback() && bits >= loopBits) || (addr.IsUnspecified() && bits == addr.BitLen()) {
		return false, true
	}
	return true, true
}

func v2DockerRegistryHost(host string) (bool, bool) {
	if host == "" || len(host) > 253 {
		return false, false
	}
	for i := 0; i < len(host); i++ {
		if host[i] >= utf8.RuneSelf {
			return false, false
		}
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return false, true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return v2DockerRegistryAddr(addr)
	}
	if strings.Trim(host, "0123456789.") == "" || strings.HasSuffix(host, ".") {
		return false, false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false, false
		}
		for _, r := range label {
			if !strings.ContainsRune(v2DockerLabelChars, r) {
				return false, false
			}
		}
	}
	return true, true
}

func v2DockerRegistryAddr(addr netip.Addr) (bool, bool) {
	addr = addr.Unmap()
	if addr.Zone() != "" {
		return false, false
	}
	return !addr.IsLoopback() && !addr.IsUnspecified(), true
}

func v2DockerRegistryPort(port string) bool {
	digits := strings.TrimPrefix(port, "+")
	if (port != "" && digits == "") || strings.Trim(digits, "0123456789") != "" {
		return false
	}
	digits = strings.TrimLeft(digits, "0")
	if len(digits) > 5 {
		return false
	}
	if digits == "" {
		return true
	}
	v, err := strconv.Atoi(digits)
	return err == nil && v <= 65535
}
