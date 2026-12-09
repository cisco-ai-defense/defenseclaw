// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisebundle_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
)

// ownerBundleConfig is the control plane's current-mode render on the test bundle: priority selection, a default profile
// without priority, ranked profiles and two overlays.
func ownerBundleConfig(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "policies"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "guardrail", "default")); err != nil {
		t.Skipf("policies not found: %v", err)
	}
	return `config_version: 9
deployment_mode: managed_enterprise
enterprise:
  profile: standalone
  tetragon:
    mode: observe
  owner_selection:
    population: enrolled
    overlays:
      eng-strict: policies/machine/eng-strict.yaml
      hot-only: policies/machine/hot-only.yaml
guardrail:
  enabled: true
  mode: observe
  profile_selection: priority
  default_profile: default
  profiles:
    default: {mode: observe}
    engineering: {mode: action, priority: 1, machine_overlay: eng-strict}
    contractors: {mode: action, priority: 2, machine_overlay: hot-only}
  profile_assignments:
    - {profile: engineering, match: {groups: [eng]}}
    - {profile: contractors, match: {groups: [contractors]}}
ai_discovery:
  enabled: true
  signature_packs:
    - discovery/signature-packs/team.json
  confidence_policy_path: discovery/confidence.yaml
  runtime:
    enabled: true
    enable_host_plane: true
` + fmt.Sprintf("policy_dir: %q\n", dir)
}

const (
	// engStrictOverlay changes a restart key (enterprise.*) and replaces a
	// list.
	engStrictOverlay = "# eng-strict machine settings\nenterprise:\n  tetragon:\n    mode: enforce\nai_discovery:\n  signature_packs: []\n"
	// hotOnlyOverlay changes a hot key only.
	hotOnlyOverlay = "ai_discovery:\n  runtime:\n    enable_host_plane: false\n"
)

func writeOwnerBundle(t *testing.T, configYAML string, overlays map[string]string) (string, *enterprisebundle.Bundle) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "bundle")
	files := map[string]string{
		"config.yaml":                         configYAML,
		"discovery/signature-packs/team.json": `{"version":1}`,
		"discovery/confidence.yaml":           "version: 1\n",
	}
	for name, body := range overlays {
		files[name] = body
	}
	for name, body := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := enterprisebundle.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	return root, b
}

func defaultOverlays() map[string]string {
	return map[string]string{"policies/machine/eng-strict.yaml": engStrictOverlay, "policies/machine/hot-only.yaml": hotOnlyOverlay}
}

func yamlMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := yaml.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWithOwnerOverlayDeepMergesAndReplacesLists(t *testing.T) {
	_, b := writeOwnerBundle(t, ownerBundleConfig(t), defaultOverlays())
	same, err := enterprisebundle.WithOwnerOverlay(b, "")
	if err != nil || same != b {
		t.Fatalf("no overlay must be the bundle itself, got %v %v", same, err)
	}
	eff, err := enterprisebundle.WithOwnerOverlay(b, "eng-strict")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(eff.Files["config.yaml"], b.Files["config.yaml"]) {
		t.Fatal("the overlay changed nothing")
	}
	got := yamlMap(t, eff.Files["config.yaml"])
	enterprise := got["enterprise"].(map[string]any)
	if enterprise["tetragon"].(map[string]any)["mode"] != "enforce" || enterprise["profile"] != "standalone" {
		t.Fatalf("enterprise = %v, want tetragon.mode enforce merged beside profile", enterprise)
	}
	discovery := got["ai_discovery"].(map[string]any)
	if packs := discovery["signature_packs"].([]any); len(packs) != 0 {
		t.Fatalf("a list is replaced, not concatenated: %v", packs)
	}
	if discovery["confidence_policy_path"] != "discovery/confidence.yaml" || discovery["runtime"].(map[string]any)["enable_host_plane"] != true {
		t.Fatalf("keys the overlay does not set are kept: %v", discovery)
	}
	if !reflect.DeepEqual(got["guardrail"], yamlMap(t, b.Files["config.yaml"])["guardrail"]) {
		t.Fatal("the overlay must not change the guardrail selection block")
	}
	// The other files are shared, unchanged.
	if !bytes.Equal(eff.Files["discovery/confidence.yaml"], b.Files["discovery/confidence.yaml"]) || !bytes.Equal(b.Files["config.yaml"], []byte(ownerBundleConfig(t))) {
		t.Fatal("WithOwnerOverlay changed a file of the bundle it read")
	}
}

func TestOwnerOverlayRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		overlay string
		want    string
	}{
		"profiles":               {"guardrail:\n  profiles:\n    x: {mode: action}\n", "sets guardrail"},
		"assignments":            {"guardrail:\n  profile_assignments: []\n", "sets guardrail"},
		"default profile":        {"guardrail:\n  default_profile: x\n", "sets guardrail"},
		"selection":              {"guardrail:\n  profile_selection: strictest\n", "sets guardrail"},
		"inherited mode":         {"guardrail:\n  mode: observe\n", "sets guardrail"},
		"inherited threshold":    {"guardrail:\n  block_at: HIGH\n", "sets guardrail"},
		"inherited hilt":         {"guardrail:\n  hilt: false\n", "sets guardrail"},
		"connector policy":       {"guardrail:\n  connectors:\n    codex:\n      mode: observe\n", "sets guardrail"},
		"rule pack":              {"guardrail:\n  rule_pack: strict\n", "sets guardrail"},
		"protections":            {"guardrail:\n  rules:\n    protections: [x]\n", "sets guardrail"},
		"connector rule list":    {"guardrail:\n  connectors:\n    codex:\n      rules:\n        enable: [X-1]\n", "sets guardrail"},
		"application protection": {"application_protection:\n  guardrail:\n    mode: observe\n", "sets application_protection"},
		"owner selection":        {"enterprise:\n  owner_selection: {population: enrolled}\n", "sets enterprise.owner_selection"},
		"enrollment":             {"enterprise:\n  enrollment:\n    mode: auto\n", "sets enterprise.enrollment"},
		"trust":                  {"enterprise:\n  trust:\n    mode: signed\n", "sets enterprise.trust"},
		"identity":               {"enterprise:\n  identity:\n    trusted_connectors: [claudecode]\n", "sets enterprise.identity"},
		"profile pin":            {"enterprise:\n  profile: secure_client\n", "sets enterprise.profile"},
		"config version":         {"config_version: 8\n", "sets config_version"},
		"deployment mode":        {"deployment_mode: unmanaged_byod\n", "sets deployment_mode"},
		"device key":             {"gateway:\n  device_key_file: /tmp/k\n", "sets gateway.device_key_file"},
		"case folded":            {"Guardrail:\n  Profiles: {}\n", "sets Guardrail"},
		"anchor":                 {"ai_discovery: &a\n  enabled: true\nobservability: *a\n", "anchor or alias"},
		"merge key":              {"ai_discovery:\n  <<: {enabled: true}\n", "merge key"},
		"not a mapping":          {"- a\n- b\n", "not a YAML mapping"},
	} {
		t.Run(name, func(t *testing.T) {
			overlays := defaultOverlays()
			overlays["policies/machine/eng-strict.yaml"] = tc.overlay
			_, b := writeOwnerBundle(t, ownerBundleConfig(t), overlays)
			_, err := enterprisebundle.WithOwnerOverlay(b, "eng-strict")
			if enterprisebundle.CodeOf(err) != enterprisebundle.CodeOverlayRefused || !strings.Contains(errString(err), tc.want) {
				t.Fatalf("got %v, want overlay_refused containing %q", err, tc.want)
			}
		})
	}
	_, b := writeOwnerBundle(t, ownerBundleConfig(t), map[string]string{"policies/machine/hot-only.yaml": hotOnlyOverlay})
	if _, err := enterprisebundle.WithOwnerOverlay(b, "eng-strict"); enterprisebundle.CodeOf(err) != enterprisebundle.CodeFileMissing {
		t.Fatalf("a missing overlay file: %v, want file_missing", err)
	}
	if _, err := enterprisebundle.WithOwnerOverlay(b, "nobody"); enterprisebundle.CodeOf(err) != enterprisebundle.CodeOverlayRefused {
		t.Fatalf("an unlisted overlay: %v, want overlay_refused", err)
	}
}

// The overlay paths stay bundle-relative in the rendered config: the
// runtime never opens them, and the loader checks their shape.
func TestRenderConfigKeepsOverlayPathsRelative(t *testing.T) {
	root, b := writeOwnerBundle(t, ownerBundleConfig(t), defaultOverlays())
	rendered, err := enterprisebundle.RenderConfig(b, root)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rendered, []byte("eng-strict: policies/machine/eng-strict.yaml")) {
		t.Fatalf("overlay path rendered: %s", rendered)
	}
	if !bytes.Contains(rendered, []byte(filepath.ToSlash(root)+"/discovery/confidence.yaml")) && !bytes.Contains(rendered, []byte(root)) {
		t.Fatalf("other bundle paths must still render: %s", rendered)
	}
}

func ownerComposeInput(t *testing.T, root string, b *enterprisebundle.Bundle) enterprisebundle.ComposeInput {
	return enterprisebundle.ComposeInput{
		Bundle: b, Root: root, BundleID: tamperBundleID, TenantID: "acme", DeviceGroup: "eng", Version: 5,
		Platforms: []string{enterprisebundle.PlatformLinux}, CreatedAt: signedAt, CreatedBy: "operator:alice",
		MinProductVersion: config.ProfileSelectionMinProductVersion, ProductVersion: config.ProfileSelectionMinProductVersion, HostPlatform: enterprisebundle.PlatformLinux, Digester: digester,
	}
}

// Sign checks every effective config: config.yaml with each overlay must
// load and pass the managed checks, at the signed floor.
func TestComposeChecksEveryOwnerOverlay(t *testing.T) {
	root, b := writeOwnerBundle(t, ownerBundleConfig(t), defaultOverlays())
	if _, _, err := enterprisebundle.Compose(context.Background(), ownerComposeInput(t, root, b)); err != nil {
		t.Fatalf("a valid owner bundle: %v", err)
	}
	in := ownerComposeInput(t, root, b)
	in.MinProductVersion = "1.0.10"
	if _, _, err := enterprisebundle.Compose(context.Background(), in); !strings.Contains(errString(err), config.ProfileSelectionMinProductVersion) {
		t.Fatalf("floor 1.0.10: %v, want the %s refusal", err, config.ProfileSelectionMinProductVersion)
	}
	overlays := defaultOverlays()
	overlays["policies/machine/hot-only.yaml"] = "ai_discovery:\n  no_such_key: true\n"
	root, b = writeOwnerBundle(t, ownerBundleConfig(t), overlays)
	_, _, err := enterprisebundle.Compose(context.Background(), ownerComposeInput(t, root, b))
	if enterprisebundle.CodeOf(err) != enterprisebundle.CodeOverlayRefused || !strings.Contains(errString(err), "hot-only") {
		t.Fatalf("an overlay the schema refuses: %v, want overlay_refused naming hot-only", err)
	}
	// A literal secret in an overlay is an inline secret, as in config.yaml.
	overlays = defaultOverlays()
	overlays["policies/machine/hot-only.yaml"] = "gateway:\n  token: s3cr3t-value\n"
	root, b = writeOwnerBundle(t, ownerBundleConfig(t), overlays)
	if _, _, err := enterprisebundle.Compose(context.Background(), ownerComposeInput(t, root, b)); enterprisebundle.CodeOf(err) != enterprisebundle.CodeInlineSecret &&
		enterprisebundle.CodeOf(err) != enterprisebundle.CodeOverlayRefused {
		t.Fatalf("a literal token in an overlay: %v, want a refusal", err)
	}
}

// An overlay's credential references are listed in secret_refs, so a device
// checks them before the bundle applies, whoever owns the machine.
func TestBundleCredentialsIncludeOverlays(t *testing.T) {
	overlays := defaultOverlays()
	overlays["policies/machine/hot-only.yaml"] = "cisco_ai_defense:\n  api_key_env: AID_KEY\nenterprise:\n  inspection:\n    ai_defense:\n      enabled: true\n      credential: aid-key\n"
	_, b := writeOwnerBundle(t, ownerBundleConfig(t), overlays)
	names, err := enterprisebundle.BundleCredentials(b)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(names, "aid-key") {
		t.Fatalf("BundleCredentials = %v, want the overlay's aid-key", names)
	}
}

func TestCommentOnlyOwnerOverlayHasNoSecrets(t *testing.T) {
	overlays := defaultOverlays()
	overlays["policies/machine/hot-only.yaml"] = "# no machine changes\n"
	_, b := writeOwnerBundle(t, ownerBundleConfig(t), overlays)
	if err := enterprisebundle.CheckInlineSecrets(b); err != nil {
		t.Fatal(err)
	}
	if _, err := enterprisebundle.BundleCredentials(b); err != nil {
		t.Fatal(err)
	}
	if _, err := enterprisebundle.WithOwnerOverlay(b, "hot-only"); err != nil {
		t.Fatal(err)
	}
}

func TestEffectiveConfigVariantsAndMatch(t *testing.T) {
	root, b := writeOwnerBundle(t, ownerBundleConfig(t), defaultOverlays())
	keys, variants, err := enterprisebundle.EffectiveConfigVariants(b, root)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(keys, []string{"", "eng-strict", "hot-only"}) || len(variants) != 3 {
		t.Fatalf("variants %v", keys)
	}
	for i, raw := range variants {
		if got, ok := enterprisebundle.MatchEffectiveConfig(b, root, raw, ""); !ok || got != keys[i] {
			t.Fatalf("MatchEffectiveConfig(variant %q) = %q %v", keys[i], got, ok)
		}
	}
	if _, ok := enterprisebundle.MatchEffectiveConfig(b, root, append(variants[1], '#'), ""); ok {
		t.Fatal("bytes no variant renders must not match")
	}
}

// The restart decision of an owner change is the managed classifier on the
// two effective configs: an overlay that changes a restart key restarts the
// gateway, one that changes hot keys only does not.
func TestOwnerChangeRestartsOnlyForRestartKeys(t *testing.T) {
	root, b := writeOwnerBundle(t, ownerBundleConfig(t), defaultOverlays())
	keys, variants, err := enterprisebundle.EffectiveConfigVariants(b, root)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string][]byte{}
	for i, key := range keys {
		byKey[key] = variants[i]
	}
	restart, err := configwrite.ManagedConfigRestartRequired(byKey[""], byKey["eng-strict"], configwrite.ManagedDefaults{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(restart, func(k string) bool { return strings.HasPrefix(k, "enterprise.tetragon") }) {
		t.Fatalf("default -> eng-strict restart keys %v, want enterprise.tetragon", restart)
	}
	restart, err = configwrite.ManagedConfigRestartRequired(byKey[""], byKey["hot-only"], configwrite.ManagedDefaults{})
	if err != nil {
		t.Fatal(err)
	}
	if len(restart) != 0 {
		t.Fatalf("default -> hot-only restart keys %v, want none", restart)
	}
	// The owner_selection block itself is hot.
	restart = configwrite.ManagedRestartRequired([]string{"enterprise.owner_selection.overlays.x"})
	if len(restart) != 0 {
		t.Fatalf("an overlay map change restarts: %v", restart)
	}
}

// Verify checks every overlay on the device and reports their keys.
func TestVerifyChecksOwnerOverlays(t *testing.T) {
	root, b := writeOwnerBundle(t, ownerBundleConfig(t), defaultOverlays())
	in := ownerComposeInput(t, root, b)
	_, raw, err := enterprisebundle.Compose(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	f := &fixture{key: key, in: in, raw: raw}
	signed := f.signed(t, raw)
	vin := f.input(t, signed, anchors(t, "acme", []string{"eng"}, 0, activeKey("k1", key.Public())))
	vin.ProductVersion = config.ProfileSelectionMinProductVersion
	res, err := enterprisebundle.Verify(context.Background(), vin)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.OwnerOverlays, []string{"eng-strict", "hot-only"}) || res.Config == nil || !res.Config.OwnerSelectionEnabled() {
		t.Fatalf("verify overlays %v config %v", res.OwnerOverlays, res.Config != nil)
	}
}

// The gateway admits an installed config only when a signed bundle in the
// store renders it: config.yaml alone, or with one of the overlays it lists.
func TestSignedActivationAcceptsAnOwnerOverlay(t *testing.T) {
	root, b := writeOwnerBundle(t, ownerBundleConfig(t), defaultOverlays())
	in := ownerComposeInput(t, root, b)
	_, raw, err := enterprisebundle.Compose(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	f := &fixture{key: key, in: in, raw: raw}
	signed := f.signed(t, raw)
	bundlesDir := t.TempDir()
	name := enterprisebundle.VersionDirName(in.Version, in.BundleID)
	dir := filepath.Join(bundlesDir, name)
	for file, data := range map[string][]byte{enterprisebundle.ManifestName: signed.Manifest, enterprisebundle.SignatureName: signed.Signature} {
		writeTestFile(t, filepath.Join(dir, file), data)
	}
	for file, data := range signed.Files {
		writeTestFile(t, filepath.Join(dir, filepath.FromSlash(file)), data)
	}
	stored, err := enterprisebundle.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	keys, variants, err := enterprisebundle.EffectiveConfigVariants(stored, dir)
	if err != nil {
		t.Fatal(err)
	}
	a := anchors(t, "acme", []string{"eng"}, 0, activeKey("k1", key.Public()))
	anchorsRaw := []byte("anchors")
	activation := enterprisebundle.ActivationInput{BundlesDir: bundlesDir, Anchors: a, AnchorsRaw: anchorsRaw, Platform: enterprisebundle.PlatformLinux}
	for i, rendered := range variants {
		v, refusal := enterprisebundle.CheckSignedActivation(activation, in.BundleID, in.Version, name, "k1", rendered)
		if refusal != nil || v.Overlay != keys[i] {
			t.Fatalf("variant %q: %v (overlay %q)", keys[i], refusal, v.Overlay)
		}
	}
	// Bytes no signed overlay renders are refused.
	forged := bytes.Replace(variants[1], []byte("mode: enforce"), []byte("mode: off"), 1)
	if _, refusal := enterprisebundle.CheckSignedActivation(activation, in.BundleID, in.Version, name, "k1", forged); refusal == nil {
		t.Fatal("an edited effective config was admitted")
	}
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// A config.yaml without an enterprise block, or with an owner_selection
// that lists nothing, has no overlays (and costs one YAML parse).
func TestOwnerOverlaysOfAConfigWithoutThem(t *testing.T) {
	for _, cfg := range []string{"config_version: 9\n", "config_version: 9\nenterprise:\n  profile: standalone\n",
		"config_version: 9\nenterprise:\n  owner_selection: {population: enrolled}\n", "config_version: 9\nenterprise: null\n"} {
		b := &enterprisebundle.Bundle{Files: map[string][]byte{"config.yaml": []byte(cfg)}}
		if overlays, err := enterprisebundle.OwnerOverlays(b); err != nil || overlays != nil {
			t.Fatalf("%q: overlays %v, %v", cfg, overlays, err)
		}
		if same, err := enterprisebundle.WithOwnerOverlay(b, ""); err != nil || same != b {
			t.Fatalf("%q: no overlay changed the bundle", cfg)
		}
	}
}
