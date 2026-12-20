// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisebundle

import (
	"bytes"
	"errors"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// Machine owner overlays.
//
// config.yaml carries the default policy's machine-level settings at their
// normal paths and names one overlay per other policy:
//
//	enterprise:
//	  owner_selection:
//	    population: enrolled
//	    overlays: {eng-strict: policies/machine/eng-strict.yaml}
//	guardrail:
//	  profiles:
//	    engineering: {priority: 1, machine_overlay: eng-strict, ...}
//
// An overlay is a partial config with machine-level keys only, listed in
// the manifest and covered by its file hashes and signature like every
// other bundle file. The effective config of a machine is config.yaml
// deep-merged with the overlay of the machine owner's profile: mappings
// merge key by key and any other value, a list included, replaces the one
// below it. WithOwnerOverlay builds that config as the bundle's config.yaml,
// so the schema, the loaders, the managed checks, the digest and the
// activation check read it as they read any bundle config.

// CodeOverlayRefused refuses a bundle whose owner overlay is not a partial
// config of machine-level keys, or whose effective config with the overlay
// does not load or pass the managed checks. The detail names the overlay
// and the key or the check.
const CodeOverlayRefused Code = "overlay_refused"

// WarnDigestOwnerOverlay says the installed config is config.yaml with the
// machine owner's overlay: the signed digest is config.yaml's own, so the
// device confirms the digest it computes for the effective config, and
// files[] hashes still bind every byte.
const WarnDigestOwnerOverlay = "digest_owner_overlay"

// ownerOverlayForbidden are the keys an overlay never sets, as dotted
// segments. Guardrail and application protection settings can be inherited
// by a person's profile, so changing them with the machine owner would
// silently change another person's policy. Enrollment determines which
// people count toward ownership and must not depend on the current owner.
// Selection, trust, pinned and device-identity keys also remain in the base
// config. Credentials are references (the inline-secret checks refuse a
// literal), listed in secret_refs.
var ownerOverlayForbidden = [][]string{
	{"config_version"}, {"deployment_mode"}, {"data_dir"},
	{"guardrail"}, {"application_protection"}, {"emergency_stop"},
	{"enterprise", "owner_selection"}, {"enterprise", "enrollment"}, {"enterprise", "trust"}, {"enterprise", "profile"},
	{"enterprise", "identity"}, {"enterprise", "account_join"}, {"enterprise", "cowork_vm_sensor"},
	{"gateway", "device_key_file"}, {"gateway", "api_bind"}, {"gateway", "api_port"}, {"gateway", "token"},
}

// OwnerOverlays returns enterprise.owner_selection.overlays of the bundle's
// config.yaml (key to bundle path), nil when it names none. It reads the
// YAML only; the loader validates the block.
func OwnerOverlays(b *Bundle) (map[string]string, error) {
	raw, ok := b.Files[ConfigName]
	if !ok {
		return nil, refuse(CodeFileMissing, ConfigName, "the bundle has no config.yaml")
	}
	doc, err := parseConfigNode(raw)
	if err != nil {
		return nil, err
	}
	node := nodeAtFold(doc, "enterprise", "owner_selection", "overlays")
	if node == nil {
		return nil, nil
	}
	if node = resolveAlias(node); node.Kind != yaml.MappingNode {
		return nil, nil
	}
	out := map[string]string{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		value := resolveAlias(node.Content[i+1])
		if value.Kind == yaml.ScalarNode {
			out[node.Content[i].Value] = value.Value
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// OwnerOverlayKeys are the overlay keys of the bundle, sorted.
func OwnerOverlayKeys(b *Bundle) ([]string, error) {
	overlays, err := OwnerOverlays(b)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(overlays))
	for key := range overlays {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys, nil
}

// WithOwnerOverlay returns b with config.yaml deep-merged with the overlay
// key names (WithOwnerOverlay(b, "") is b itself, byte for byte). The other
// files are shared, read-only. The overlay must be a bundle file that
// config.yaml lists, a mapping of machine-level keys only, with no YAML
// anchors or aliases; anything else refuses with overlay_refused.
func WithOwnerOverlay(b *Bundle, key string) (*Bundle, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return b, nil
	}
	overlays, err := OwnerOverlays(b)
	if err != nil {
		return nil, err
	}
	path, ok := overlays[key]
	if !ok {
		return nil, refuse(CodeOverlayRefused, "enterprise.owner_selection.overlays", "config.yaml lists no overlay %s", safePath(key))
	}
	raw, ok := b.Files[path]
	if !ok {
		return nil, refuse(CodeFileMissing, path, "enterprise.owner_selection.overlays.%s names it, but the bundle has no such file", safePath(key))
	}
	// YAML v3 retains CR characters in comments from CRLF inputs and emits
	// an extra blank line for each one. Bundle bytes remain signed as read;
	// normalize only the derived config so Windows and Unix render alike.
	overlay, err := parseOwnerOverlay(path, bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")))
	if err != nil {
		return nil, err
	}
	base, err := parseConfigNode(bytes.ReplaceAll(b.Files[ConfigName], []byte("\r\n"), []byte("\n")))
	if err != nil {
		return nil, err
	}
	// YAML aliases may share a mapping with another config key. Expand them
	// before changing a branch so an overlay cannot alter an unlisted key.
	base, err = expandOwnerYAMLAliases(base, map[*yaml.Node]bool{}, 0)
	if err != nil {
		return nil, refuse(CodeOverlayRefused, path, "config.yaml has a cyclic or too-deep YAML alias")
	}
	mergeYAMLMapping(base.Content[0], overlay.Content[0])
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(base); err != nil {
		return nil, refuse(CodeOverlayRefused, path, "config.yaml with this overlay cannot be encoded")
	}
	if err := enc.Close(); err != nil {
		return nil, refuse(CodeOverlayRefused, path, "config.yaml with this overlay cannot be encoded")
	}
	if out.Len() > maxConfigBytes {
		return nil, refuse(CodeOverlayRefused, path, "config.yaml with this overlay is larger than %d bytes", maxConfigBytes)
	}
	files := make(map[string][]byte, len(b.Files))
	for name, data := range b.Files {
		files[name] = data
	}
	files[ConfigName] = out.Bytes()
	return &Bundle{Manifest: b.Manifest, Signature: b.Signature, Files: files}, nil
}

// expandOwnerYAMLAliases gives every mapping its own nodes. The bound also
// rejects recursive aliases before they can exhaust the stack.
func expandOwnerYAMLAliases(node *yaml.Node, active map[*yaml.Node]bool, depth int) (*yaml.Node, error) {
	if depth > 128 || node == nil {
		return nil, errors.New("YAML alias depth")
	}
	if node.Kind == yaml.AliasNode {
		return expandOwnerYAMLAliases(node.Alias, active, depth+1)
	}
	if active[node] {
		return nil, errors.New("cyclic YAML alias")
	}
	active[node] = true
	defer delete(active, node)
	copy := *node
	copy.Anchor = ""
	copy.Alias = nil
	copy.Content = make([]*yaml.Node, 0, len(node.Content))
	for _, child := range node.Content {
		cloned, err := expandOwnerYAMLAliases(child, active, depth+1)
		if err != nil {
			return nil, err
		}
		copy.Content = append(copy.Content, cloned)
	}
	return &copy, nil
}

// parseOwnerOverlay parses an overlay and refuses what it may not hold.
func parseOwnerOverlay(path string, raw []byte) (*yaml.Node, error) {
	if len(raw) > maxConfigBytes {
		return nil, refuse(CodeOverlayRefused, path, "larger than %d bytes", maxConfigBytes)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, refuse(CodeOverlayRefused, path, "not valid YAML")
	}
	if doc.Kind == 0 {
		// An empty overlay: the machine keeps config.yaml's settings.
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, refuse(CodeOverlayRefused, path, "not a YAML mapping")
	}
	var bad *Error
	var visit func(node *yaml.Node, segments []string) bool
	visit = func(node *yaml.Node, segments []string) bool {
		if node.Kind == yaml.AliasNode || node.Anchor != "" {
			bad = refuse(CodeOverlayRefused, path, "%s uses a YAML anchor or alias; an overlay spells every value out", safePath(dotted(segments)))
			return false
		}
		switch node.Kind {
		case yaml.SequenceNode:
			for _, child := range node.Content {
				if !visit(child, segments) {
					return false
				}
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(node.Content); i += 2 {
				name := node.Content[i].Value
				if name == "<<" {
					bad = refuse(CodeOverlayRefused, path, "%s uses a YAML merge key; an overlay spells every value out", safePath(dotted(segments)))
					return false
				}
				next := append(append([]string(nil), segments...), name)
				if forbiddenOverlayKey(next) {
					bad = refuse(CodeOverlayRefused, path,
						"sets %s, which an overlay may not set (selection, profile, trust, rule composition and device keys come from config.yaml)",
						safePath(dotted(next)))
					return false
				}
				if !visit(node.Content[i+1], next) {
					return false
				}
			}
		}
		return true
	}
	if !visit(doc.Content[0], nil) {
		return nil, bad
	}
	return &doc, nil
}

// forbiddenOverlayKey reports whether segments (a key path, any case) is,
// or is below, an ownerOverlayForbidden key.
func forbiddenOverlayKey(segments []string) bool {
	for _, rule := range ownerOverlayForbidden {
		if len(segments) < len(rule) {
			continue
		}
		match := true
		for i, want := range rule {
			if !strings.EqualFold(segments[i], want) {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// OwnerOverlayAllowsPath reports whether a catalog path may occur in a
// machine-owner overlay according to the overlay's key restrictions. The
// signer still validates the key's value and the effective configuration.
func OwnerOverlayAllowsPath(path string) bool {
	if path == "" {
		return false
	}
	segments := strings.Split(path, ".")
	for _, segment := range segments {
		if segment == "" {
			return false
		}
	}
	return !forbiddenOverlayKey(segments)
}

func dotted(segments []string) string {
	if len(segments) == 0 {
		return "(top level)"
	}
	return strings.Join(segments, ".")
}

// mergeYAMLMapping merges the mapping over into base: a key both hold as a
// mapping merges recursively; any other value of over (a scalar, a list, a
// null, a mapping over a non-mapping) replaces base's. Keys compare without
// case, as the loader folds them; a new key keeps over's spelling.
func mergeYAMLMapping(base, over *yaml.Node) {
	for i := 0; i+1 < len(over.Content); i += 2 {
		key, value := over.Content[i], over.Content[i+1]
		found := -1
		for j := 0; j+1 < len(base.Content); j += 2 {
			if strings.EqualFold(base.Content[j].Value, key.Value) {
				found = j
				break
			}
		}
		if found < 0 {
			base.Content = append(base.Content, key, value)
			continue
		}
		existing := base.Content[found+1]
		if existing.Kind == yaml.MappingNode && value.Kind == yaml.MappingNode {
			mergeYAMLMapping(existing, value)
			continue
		}
		base.Content[found+1] = value
	}
}

// nodeAtFold is nodeAt with keys compared without case.
func nodeAtFold(node *yaml.Node, path ...string) *yaml.Node {
	for node != nil && node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		node = node.Content[0]
	}
	for _, part := range path {
		if node == nil {
			return nil
		}
		if node = resolveAlias(node); node.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for i := 0; i+1 < len(node.Content); i += 2 {
			if strings.EqualFold(node.Content[i].Value, part) {
				next = node.Content[i+1]
				break
			}
		}
		node = next
	}
	return node
}

// OwnerOverlayFiles are the bundle paths config.yaml lists as overlays,
// sorted ("" entries and duplicates left out).
func OwnerOverlayFiles(b *Bundle) ([]string, error) {
	overlays, err := OwnerOverlays(b)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, path := range overlays {
		if path != "" && !seen[path] {
			seen[path] = true
			out = append(out, path)
		}
	}
	sort.Strings(out)
	return out, nil
}

// EffectiveConfigVariants renders config.yaml against root alone (overlay
// "") and with each overlay it lists, in that order. The installed config of
// a device that took this bundle is exactly one of them.
func EffectiveConfigVariants(b *Bundle, root string) (overlays []string, rendered [][]byte, err error) {
	base, err := RenderConfig(b, root)
	if err != nil {
		return nil, nil, err
	}
	overlays, rendered = []string{""}, [][]byte{base}
	keys, err := OwnerOverlayKeys(b)
	if err != nil {
		return nil, nil, err
	}
	for _, key := range keys {
		eff, err := WithOwnerOverlay(b, key)
		if err != nil {
			return nil, nil, err
		}
		raw, err := RenderConfig(eff, root)
		if err != nil {
			return nil, nil, err
		}
		overlays, rendered = append(overlays, key), append(rendered, raw)
	}
	return overlays, rendered, nil
}

// MatchEffectiveConfig reports which effective config of the bundle,
// rendered against root, raw is: the overlay key ("" for config.yaml
// alone) and true, or false when it is none of them. The base rendering is
// tried first, so a bundle without overlays costs one render, as before.
func MatchEffectiveConfig(b *Bundle, root string, raw []byte, preferred string) (string, bool) {
	try := func(key string) bool {
		eff, err := WithOwnerOverlay(b, key)
		if err != nil {
			return false
		}
		rendered, err := RenderConfig(eff, root)
		return err == nil && bytes.Equal(rendered, raw)
	}
	if try("") {
		return "", true
	}
	keys, err := OwnerOverlayKeys(b)
	if err != nil || len(keys) == 0 {
		return "", false
	}
	if preferred != "" && try(preferred) {
		return preferred, true
	}
	for _, key := range keys {
		if key != preferred && try(key) {
			return key, true
		}
	}
	return "", false
}

// overlayRefusal makes err, a refusal of config.yaml with the overlay key,
// an overlay_refused that names the overlay.
func overlayRefusal(key string, err error) error {
	var e *Error
	if errors.As(err, &e) && e.Code == CodeOverlayRefused {
		return err
	}
	detail := err.Error()
	if errors.As(err, &e) {
		detail = e.Detail
		if e.Path != "" && e.Path != ConfigName {
			detail = e.Path + ": " + detail
		}
	}
	return refuse(CodeOverlayRefused, "enterprise.owner_selection.overlays."+safePath(key),
		"config.yaml with overlay %s: %s", safePath(key), boundedDetail(detail))
}

// checkOwnerOverlays loads config.yaml with each overlay it lists, for each
// platform, through load (the signer's standard layout or the device's),
// and runs the managed checks on it: every effective config a device of the
// bundle can install must be one it accepts. minProductVersion, when floor
// is set, is the signed minimum each effective config's keys must meet
// (the signer's CheckKeyProductFloor). It returns the overlay keys.
func checkOwnerOverlays(b *Bundle, platforms []string, load func(eff *Bundle, platform string) (*config.Config, []byte, error),
	floor bool, minProductVersion string) ([]string, error) {
	keys, err := OwnerOverlayKeys(b)
	if err != nil || len(keys) == 0 {
		return nil, err
	}
	for _, key := range keys {
		eff, err := WithOwnerOverlay(b, key)
		if err != nil {
			return nil, overlayRefusal(key, err)
		}
		for _, platform := range platforms {
			cfg, rendered, err := load(eff, platform)
			if err != nil {
				return nil, overlayRefusal(key, err)
			}
			if err := validateTargetConfig(eff, cfg, rendered, []string{platform}); err != nil {
				return nil, overlayRefusal(key, err)
			}
			if floor {
				if err := CheckKeyProductFloor(cfg, eff.Files[ConfigName], minProductVersion); err != nil {
					return nil, overlayRefusal(key, err)
				}
			}
		}
	}
	return keys, nil
}
