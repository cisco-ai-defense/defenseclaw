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

package config

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func writeOpenShellConfig(t *testing.T, section string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, DefaultConfigName)
	raw := "config_version: 8\ndata_dir: " + dir + "\n" + section
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOpenShellLoaderDefaults(t *testing.T) {
	path := writeOpenShellConfig(t, "")
	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	o := cfg.Sandbox
	if o.Enabled {
		t.Fatal("sandbox.enabled must default to false")
	}
	if o.OpenShell.Binary != "openshell" || o.OpenShell.EffectiveBinary() != "openshell" {
		t.Fatalf("binary = %q", o.OpenShell.Binary)
	}
	if want := filepath.Join(cfg.DataDir, "policies", "sandbox"); o.PackDir != want {
		t.Fatalf("pack_dir = %q, want %q", o.PackDir, want)
	}
	if o.Workdir.GitDepth != 200 || o.Workdir.OnExit != "ask" {
		t.Fatalf("workdir defaults = %+v", o.Workdir)
	}
	if u := o.Workdir.UndoIgnored; u.Enabled || u.MaxMB != 500 || strings.Join(u.Dirs, ",") != "node_modules,.venv,venv" {
		t.Fatalf("undo_ignored defaults = %+v", u)
	}
	if u := (SandboxUndoIgnoredConfig{}); u.EffectiveMaxBytes() != 500<<20 || strings.Join(u.EffectiveDirs(), ",") != "node_modules,.venv,venv" {
		t.Fatalf("undo_ignored effective defaults = %d, %v", u.EffectiveMaxBytes(), u.EffectiveDirs())
	}
	if o.Approvals.DebounceMs != 3000 || !o.Approvals.AgentProposalsEnabled() {
		t.Fatalf("approvals defaults = %+v", o.Approvals)
	}
	if o.OpenShell.TokenDelivery != "provider" {
		t.Fatalf("token_delivery = %q", o.OpenShell.TokenDelivery)
	}
	if o.LLM != "auto" {
		t.Fatalf("llm = %q, want auto", o.LLM)
	}
	// Pack-governed keys stay unset so the selected pack supplies them.
	if o.Pack != "" || o.Profile != "" || o.Yolo != nil || o.Workdir.Mode != "" ||
		o.Workdir.MaxUploadMB != 0 || len(o.Egress.Ports) != 0 || o.Egress.LargeUploadMB != 0 ||
		o.Egress.BlockLargeUploads || o.Egress.Feed != "" || o.MCP.Import != nil {
		t.Fatalf("pack-governed keys received loader defaults: %+v", o)
	}
	if !o.Admin.IsZero() {
		t.Fatalf("admin defaults = %+v", o.Admin)
	}
	if (SandboxAdminConfig{BlockLargeUploads: true}).IsZero() {
		t.Fatal("admin.block_large_uploads alone must count as a constraint")
	}
	if got, want := cfg.OpenShellIngressPort(), DefaultGatewayAPIPort+1; got != want {
		t.Fatalf("ingress port = %d, want %d", got, want)
	}
	if got, want := cfg.OpenShellEgressPort(), DefaultGatewayAPIPort+2; got != want {
		t.Fatalf("egress port = %d, want %d", got, want)
	}

	defaults := DefaultConfig().Sandbox
	defaults.PackDir = o.PackDir
	if !reflect.DeepEqual(defaults, o) {
		t.Fatalf("DefaultConfig().OpenShell diverges from loader defaults\ndefault: %+v\nloaded:  %+v", defaults, o)
	}

	if _, err := LoadFromFile(writeOpenShellConfig(t, "openshell:\n  ingress_port: 19001\n  egress_port: 19001\n")); err == nil ||
		!strings.Contains(err.Error(), "config: openshell:") {
		t.Fatalf("LoadFromFile() = %v, want an openshell validation error", err)
	}

	// An explicit empty pack_dir keeps no custom pack directory in both Go
	// loaders; cli/defenseclaw/config.py reads it the same way.
	path = writeOpenShellConfig(t, "openshell:\n  pack_dir: ''\n")
	for name, load := range map[string]func(string) (*Config, error){
		"LoadFromFile": LoadFromFile, "LoadRuntimeV8File": LoadRuntimeV8File,
	} {
		cfg, err := load(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if cfg.Sandbox.PackDir != "" {
			t.Fatalf("%s: pack_dir = %q, want empty", name, cfg.Sandbox.PackDir)
		}
	}
}

func TestOpenShellRetiredMiddlewareIsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultConfigName)
	raw := []byte("config_version: 9\nopenshell:\n  middleware: {enabled: true}\n  token_delivery: env\n")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, load := range map[string]func(string) (*Config, error){
		"ordinary": LoadFromFile, "runtime": LoadRuntimeV8File,
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := load(path)
			if err != nil {
				t.Fatalf("1.0.6 config did not load: %v", err)
			}
			if cfg.Sandbox.OpenShell.TokenDelivery != "env" {
				t.Fatalf("adjacent token_delivery = %q, want env", cfg.Sandbox.OpenShell.TokenDelivery)
			}
			encoded, err := yaml.Marshal(cfg.Sandbox)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(encoded, []byte("middleware:")) {
				t.Fatal("retired key is still emitted by the config model")
			}
		})
	}
}

func TestOpenShellTokenDeliveryWithoutRetiredKey(t *testing.T) {
	path := writeOpenShellConfig(t, "openshell:\n  token_delivery: env\n")
	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Sandbox.OpenShell.TokenDelivery != "env" {
		t.Fatalf("token_delivery = %q, want env", cfg.Sandbox.OpenShell.TokenDelivery)
	}
}

// openShellTestRoot is an absolute root on this OS: "/", or the temp
// directory's volume ("C:" plus a backslash).
func openShellTestRoot() string {
	return filepath.VolumeName(os.TempDir()) + string(filepath.Separator)
}

// TestOpenShellFullSectionLoads decodes every key of the section and round
// trips it through YAML.
func TestOpenShellFullSectionLoads(t *testing.T) {
	binary := filepath.Join(openShellTestRoot(), "usr", "bin", "openshell")
	packDir := filepath.Join(openShellTestRoot(), "etc", "defenseclaw", "packs")
	path := writeOpenShellConfig(t, `gateway:
  api_port: 19000
openshell:
  enabled: true
  binary: '`+binary+`'
  gateway: {name: openshell, workspace: team}
  egress_port: 19500
  pack: balanced
  pack_dir: '`+packDir+`'
  profile: strict
  yolo: false
  llm: bedrock
  keep_headless: true
  workdir: {mode: copy, masks: ['.env*'], unmask: [.env.example], max_upload_mb: 100, git_depth: 50, on_exit: keep, undo_ignored: {enabled: true, max_mb: 64, dirs: [vendor]}}
  egress: {block: [paste.example], allow: ['*.npmjs.org'], unblocked: [webhook.site], ports: [443, 8443], large_upload_mb: 10, block_large_uploads: true, feed: none}
  image: {base: 'registry.example/base@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', harness_versions: {codex: 0.146.0}}
  approvals: {debounce_ms: 1500, agent_proposals: false}
  resources: {cpu: '2', memory: 4Gi}
  harnesses: [claude-code, codex]
  wrappers: [claudecode]
  mcp: {import: false, host_ports: [5432]}
  upstream_telemetry: true
  token_delivery: env
  admin:
    required_pack: strict
    min_profile: balanced
    allow_yolo: false
    allow_mount: true
    allowed_harnesses: [codex]
    egress_block: ['*.ngrok.io']
    egress_allow_only: ['*.corp.example']
    block_large_uploads: true
    require_copy_for: [/src/customer-*]
    max_resources: {cpu: 500m, memory: 8Gi}
    locked: [profile, yolo]
`)
	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	o := cfg.Sandbox
	f := false
	tr := true
	want := SandboxConfig{
		Enabled: true,
		Backend: "openshell",
		Pack:    "balanced",
		PackDir: packDir,
		Profile: "strict",
		Yolo:    &f,
		LLM:     "bedrock",
		Workdir: SandboxWorkdirConfig{Mode: "copy", Masks: []string{".env*"}, Unmask: []string{".env.example"}, MaxUploadMB: 100, GitDepth: 50, OnExit: "keep",
			UndoIgnored: SandboxUndoIgnoredConfig{Enabled: true, MaxMB: 64, Dirs: []string{"vendor"}}},
		Egress:    SandboxEgressConfig{Block: []string{"paste.example"}, Allow: []string{"*.npmjs.org"}, Unblocked: []string{"webhook.site"}, Ports: []int{443, 8443}, LargeUploadMB: 10, BlockLargeUploads: true, Feed: "none"},
		Approvals: SandboxApprovalsConfig{DebounceMs: 1500, AgentProposals: &f},
		Resources: SandboxResourcesConfig{CPU: "2", Memory: "4Gi"},
		Harnesses: []string{"claude-code", "codex"},
		Wrappers:  []string{"claudecode"},
		MCP:       SandboxMCPConfig{Import: &f, HostPorts: []int{5432}},
		Admin: SandboxAdminConfig{
			RequiredPack:      "strict",
			MinProfile:        "balanced",
			AllowYolo:         &f,
			AllowMount:        &tr,
			AllowedHarnesses:  []string{"codex"},
			EgressBlock:       []string{"*.ngrok.io"},
			EgressAllowOnly:   []string{"*.corp.example"},
			BlockLargeUploads: true,
			RequireCopyFor:    []string{"/src/customer-*"},
			MaxResources:      SandboxResourcesConfig{CPU: "500m", Memory: "8Gi"},
			Locked:            []string{"profile", "yolo"},
		},
		OpenShell: SandboxOpenShellConfig{Binary: binary, Gateway: OpenShellGatewayConfig{Name: "openshell", Workspace: "team"}, EgressPort: 19500, KeepHeadless: true, Image: OpenShellImageConfig{Base: "registry.example/base@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", HarnessVersions: map[string]string{"codex": "0.146.0"}}, TokenDelivery: "env", UpstreamTelemetry: true},
	}
	if !reflect.DeepEqual(o, want) {
		t.Fatalf("decoded openshell section\n got: %+v\nwant: %+v", o, want)
	}
	if o.Approvals.AgentProposalsEnabled() {
		t.Fatal("agent_proposals: false must disable agent proposals")
	}
	if got := cfg.OpenShellIngressPort(); got != 19001 {
		t.Fatalf("ingress port = %d, want api_port+1", got)
	}
	if got := cfg.OpenShellEgressPort(); got != 19500 {
		t.Fatalf("egress port = %d, want the explicit port", got)
	}
	if !o.Admin.IsLocked("yolo") || o.Admin.IsLocked("pack") {
		t.Fatalf("locked keys = %v", o.Admin.Locked)
	}
	// Config.Save writes the section with omitempty: a zero section adds no
	// openshell block, and an explicit one survives a round trip unchanged.
	if data, err := yaml.Marshal(SandboxConfig{}); err != nil || strings.TrimSpace(string(data)) != "{}" {
		t.Fatalf("zero section marshals to %q, %v", data, err)
	}
	var out SandboxConfig
	data, err := yaml.Marshal(o)
	if err == nil {
		err = yaml.Unmarshal(data, &out)
	}
	if err != nil || !reflect.DeepEqual(o, out) {
		t.Fatalf("round trip changed the section: %v\n in: %+v\nout: %+v\nyaml:\n%s", err, o, out, data)
	}
}

func TestOpenShellValidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*SandboxConfig)
		want string
	}{
		{"same ports", func(o *SandboxConfig) { o.IngressPort, o.OpenShell.EgressPort = 19001, 19001 }, "must differ"},
		{"port range", func(o *SandboxConfig) { o.OpenShell.EgressPort = 70000 }, "egress_port"},
		{"profile", func(o *SandboxConfig) { o.Profile = "wide" }, "profile"},
		{"workdir mode", func(o *SandboxConfig) { o.Workdir.Mode = "overlay" }, "workdir.mode"},
		{"on exit", func(o *SandboxConfig) { o.Workdir.OnExit = "delete" }, "workdir.on_exit"},
		{"feed", func(o *SandboxConfig) { o.Egress.Feed = "custom" }, "egress.feed"},
		{"token delivery", func(o *SandboxConfig) { o.OpenShell.TokenDelivery = "file" }, "token_delivery"},
		{"llm", func(o *SandboxConfig) { o.LLM = "vertex" }, "llm"},
		{"negative upload", func(o *SandboxConfig) { o.Workdir.MaxUploadMB = -1 }, "max_upload_mb"},
		{"undo_ignored cap", func(o *SandboxConfig) { o.Workdir.UndoIgnored.MaxMB = -1 }, "workdir.undo_ignored.max_mb"},
		{"undo_ignored path", func(o *SandboxConfig) { o.Workdir.UndoIgnored.Dirs = []string{"node_modules", "web/node_modules"} }, "workdir.undo_ignored.dirs[1]"},
		{"undo_ignored git", func(o *SandboxConfig) { o.Workdir.UndoIgnored.Dirs = []string{".git"} }, "workdir.undo_ignored.dirs[0]"},
		{"absolute mask", func(o *SandboxConfig) { o.Workdir.Masks = []string{".env", "/srv/app/.env"} }, "workdir.masks[1]"},
		{"escaping unmask", func(o *SandboxConfig) { o.Workdir.Unmask = []string{"../../secrets/app.key"} }, "workdir.unmask[0]"},
		{"proxy port zero", func(o *SandboxConfig) { o.Egress.Ports = []int{0} }, "egress.ports[0]"},
		{"host port", func(o *SandboxConfig) { o.MCP.HostPorts = []int{65536} }, "mcp.host_ports[0]"},
		{"inner wildcard", func(o *SandboxConfig) { o.Egress.Allow = []string{"a.*.example"} }, "egress.allow[0]"},
		{"unblocked glob", func(o *SandboxConfig) { o.Egress.Unblocked = []string{"ok.example", "a.*.example"} }, "egress.unblocked[1]"},
		{"harness", func(o *SandboxConfig) { o.Harnesses = []string{"claude code"} }, "harnesses[0]"},
		{"image harness", func(o *SandboxConfig) { o.OpenShell.Image.HarnessVersions = map[string]string{"bad name": "1"} }, "image.harness_versions"},
		{"dotted image harness", func(o *SandboxConfig) {
			o.OpenShell.Image.HarnessVersions = map[string]string{"claude.code": "1"}
		}, "image.harness_versions"},
		{"relative binary", func(o *SandboxConfig) { o.OpenShell.Binary = "bin/openshell" }, "binary"},
		{"working directory binary", func(o *SandboxConfig) { o.OpenShell.Binary = "./openshell" }, "binary"},
		{"backslash binary", func(o *SandboxConfig) { o.OpenShell.Binary = `tools\openshell.exe` }, "binary"},
		{"home binary", func(o *SandboxConfig) { o.OpenShell.Binary = "~/bin/openshell" }, "binary"},
		{"cpu", func(o *SandboxConfig) { o.Resources.CPU = "0" }, "resources.cpu"},
		{"memory", func(o *SandboxConfig) { o.Resources.Memory = "4GB" }, "resources.memory"},
		{"admin profile", func(o *SandboxConfig) { o.Admin.MinProfile = "none" }, "admin.min_profile"},
		{"admin locked", func(o *SandboxConfig) { o.Admin.Locked = []string{"enabled"} }, "admin.locked[0]"},
		{"admin max", func(o *SandboxConfig) { o.Admin.MaxResources.CPU = "lots" }, "admin.max_resources.cpu"},
		{"relative copy glob", func(o *SandboxConfig) {
			o.Admin.RequireCopyFor = []string{"/src/customer-*", "customer-*"}
		}, "admin.require_copy_for[1]"},
		{"every host blocked", func(o *SandboxConfig) { o.Egress.Block = []string{"*"} }, "egress.block[0]"},
		{"admin allow-only everything", func(o *SandboxConfig) { o.Admin.EgressAllowOnly = []string{"*"} }, "admin.egress_allow_only[0]"},
		{"admin block", func(o *SandboxConfig) { o.Admin.EgressBlock = []string{"x.example/path"} }, "admin.egress_block[0]"},
		{"pack digest format", func(o *SandboxConfig) {
			o.Admin.RequiredPack, o.Admin.RequiredPackDigest = "strict", "sha256:ABC"
		}, "admin.required_pack_digest"},
		{"pack digest without a pack", func(o *SandboxConfig) {
			o.Admin.RequiredPackDigest = "sha256:" + strings.Repeat("a", 64)
		}, "needs admin.required_pack"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := DefaultConfig().Sandbox
			tc.edit(&o)
			err := o.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want an error mentioning %q", err, tc.want)
			}
		})
	}

	valid := DefaultConfig().Sandbox
	valid.Workdir.Masks = []string{".env.*", "secrets/**", "**/*.pem"}
	valid.Workdir.Unmask = []string{".env.example", "./certs/dev.pem"}
	valid.Egress.Block = []string{"Paste.Example.", "*.ngrok.io", "203.0.113.9", "[2001:db8::1]", "198.51.100.0/24"}
	valid.Admin.RequireCopyFor = []string{"/src/customer-*", "~/clients/*", "**/customer-*"}
	valid.Resources = SandboxResourcesConfig{CPU: "1.5", Memory: "512Mi"}
	valid.Admin.Locked = append([]string(nil), OpenShellLockableKeys...)
	valid.Admin.RequiredPack, valid.Admin.RequiredPackDigest = "strict", "sha256:"+strings.Repeat("0f", 32)
	valid.OpenShell.Image.HarnessVersions = map[string]string{"codex": "0.146.0", "claude_code-2": "1"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid section rejected: %v", err)
	}
	for _, binary := range []string{"", "openshell", " openshell-0.1 ", "openshell.exe",
		filepath.Join(openShellTestRoot(), "opt", "openshell", "bin", "openshell")} {
		o := DefaultConfig().Sandbox
		o.OpenShell.Binary = binary
		if err := o.Validate(); err != nil {
			t.Errorf("binary %q rejected: %v", binary, err)
		}
	}
	var nilSection *SandboxConfig
	if err := nilSection.Validate(); err != nil {
		t.Fatalf("nil section: %v", err)
	}
}

func TestConfigValidateOpenShellListeners(t *testing.T) {
	config := func(edit func(*Config)) *Config {
		cfg := DefaultConfig()
		cfg.Gateway.APIPort = 18970
		cfg.Guardrail.Port = 4000
		cfg.Sandbox.Enabled = true
		if edit != nil {
			edit(cfg)
		}
		return cfg
	}
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string // "" is valid
	}{
		{"derived ports", nil, ""},
		{"explicit distinct ports", func(c *Config) { c.Sandbox.IngressPort, c.Sandbox.OpenShell.EgressPort = 19001, 19002 }, ""},
		{"default api port", func(c *Config) { c.Gateway.APIPort = 0 }, ""},
		{"ingress on the derived egress port", func(c *Config) { c.Sandbox.IngressPort = 18972 }, "resolve to the same port 18972"},
		{"egress on the derived ingress port", func(c *Config) { c.Sandbox.OpenShell.EgressPort = 18971 }, "resolve to the same port 18971"},
		{"egress on the api port", func(c *Config) { c.Sandbox.OpenShell.EgressPort = 18970 }, "egress_port 18970 collides with gateway.api_port"},
		{"ingress on the guardrail port", func(c *Config) { c.Sandbox.IngressPort = 4000 }, "ingress_port 4000 collides with guardrail.port"},
		{"derived port on the guardrail port", func(c *Config) { c.Guardrail.Port = 18972 }, "egress_port 18972 collides with guardrail.port"},
		{"derived port out of range", func(c *Config) { c.Gateway.APIPort = 65535 }, "leaves no room"},
		{"explicit ports near the top", func(c *Config) {
			c.Gateway.APIPort, c.Sandbox.IngressPort, c.Sandbox.OpenShell.EgressPort = 65535, 65533, 65534
		}, ""},
		{"disabled integration binds nothing", func(c *Config) {
			c.Sandbox.Enabled = false
			c.Guardrail.Port, c.Sandbox.OpenShell.EgressPort = 18971, 18970
		}, ""},
		{"section errors come first", func(c *Config) {
			c.Sandbox.Enabled = false
			c.Sandbox.Profile = "wide"
		}, "profile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := config(tc.edit).ValidateOpenShell()
			if tc.want == "" && err != nil {
				t.Fatalf("ValidateOpenShell() = %v", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("ValidateOpenShell() = %v, want an error mentioning %q", err, tc.want)
			}
		})
	}
	var nilConfig *Config
	if err := nilConfig.ValidateOpenShell(); err != nil {
		t.Fatalf("nil config: %v", err)
	}
}

// The same cases as TestOpenShellValidation.test_project_globs in
// cli/tests/test_config_openshell.py.
func TestValidateOpenShellProjectGlob(t *testing.T) {
	for _, glob := range []string{
		".env", " .env.* ", "secrets/**", "**/*.pem", "a/b/c.key", "./certs/dev.pem", "a..b", "..env", "db:backup",
		strings.Repeat("a", MaxOpenShellProjectGlobBytes),
	} {
		if err := ValidateOpenShellProjectGlob(glob); err != nil {
			t.Errorf("ValidateOpenShellProjectGlob(%q) = %v", glob, err)
		}
	}
	for _, glob := range []string{
		"", "  ", "/srv/app/.env", "~/notes.txt", "~notes", `certs\dev.pem`, "../x", "a/../b", "a/..", "..",
		"C:/work/.env", "c:env", "a\x00b", strings.Repeat("a", MaxOpenShellProjectGlobBytes+1),
	} {
		if err := ValidateOpenShellProjectGlob(glob); err == nil {
			t.Errorf("ValidateOpenShellProjectGlob(%q) accepted", glob)
		}
	}
	if err := ValidateOpenShellProjectGlobs("workdir.unmask", []string{".env.example", "/x"}); err == nil ||
		!strings.HasPrefix(err.Error(), "workdir.unmask[1]: ") {
		t.Fatalf("list error = %v", err)
	}
}

// #946: a host name on openshell.admin.egress_block covers its subdomains.
func TestOpenShellAdminBlockPatterns(t *testing.T) {
	for _, tc := range []struct {
		in, want []string
	}{
		{nil, []string{}},
		{[]string{"example.net"}, []string{"example.net", "*.example.net"}},
		{[]string{" Example.NET. ", "*.example.net", "example.net"}, []string{"example.net", "*.example.net"}},
		{[]string{"*.ngrok.io"}, []string{"*.ngrok.io"}},
		{[]string{"www.example.org"}, []string{"www.example.org", "*.www.example.org"}},
		{[]string{"203.0.113.7", "[2001:db8::1]", "198.51.100.0/24"}, []string{"203.0.113.7", "2001:db8::1", "198.51.100.0/24"}},
		// Validation refuses these; they are kept as written, not widened.
		{[]string{"x.example/path", ""}, []string{"x.example/path"}},
	} {
		got := OpenShellAdminBlockPatterns(tc.in)
		if strings.Join(got, ",") != strings.Join(tc.want, ",") || got == nil {
			t.Errorf("OpenShellAdminBlockPatterns(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseOpenShellEgressPattern(t *testing.T) {
	for in, want := range map[string]string{
		"Paste.Example.":       "paste.example",
		" *.NGROK.io ":         "*.ngrok.io",
		"_dmarc.example":       "_dmarc.example",
		"1.2.example":          "1.2.example",
		"203.0.113.9":          "203.0.113.9",
		"[2001:DB8::1]":        "2001:db8::1",
		"2001:0db8:0000::0001": "2001:db8::1",
		"::ffff:203.0.113.9":   "203.0.113.9",
		"[::ffff:cb00:7109]":   "203.0.113.9",
		"10.1.2.3/8":           "10.0.0.0/8",
		"2001:db8:1::/48":      "2001:db8:1::/48",
		"::ffff:192.0.2.0/120": "192.0.2.0/24",
		"0.0.0.0/0":            "0.0.0.0/0",
		"2001:db8::1/128":      "2001:db8::1",
		"198.51.100.7/32":      "198.51.100.7",
	} {
		got, err := ParseOpenShellEgressPattern(in)
		if err != nil || got.String() != want || NormalizeOpenShellEgressPattern(in) != want {
			t.Errorf("ParseOpenShellEgressPattern(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"", " ", "*", "**.example", "a.*.example", "*.", "paste.example:443", "https://x.example", "x.example/path",
		"example.com..", "-bad.example", strings.Repeat("a", 64) + ".example", ":::1", "fe80::1%eth0",
		"01.2.3.4", "999.1.1.1", "127.1", "2130706433", "0x7f000001", "203.0.113.9.", "*.203.0.113.9", "*.[::1]",
		"10.0.0.0/33", "10.0.0.0/08", "10.0.0.0/", "10.0.0.0/-1", "::ffff:10.0.0.0/80", "[2001:db8::]/32",
		"fe80::%eth0/64", "example.com/24", "2001:db8::/129", "10.0.0.0/255.0.0.0",
	} {
		if err := ValidateOpenShellEgressPattern(bad); err == nil {
			t.Errorf("ValidateOpenShellEgressPattern(%q) accepted", bad)
		}
	}

	parse := func(s string) OpenShellEgressPattern {
		t.Helper()
		p, err := ParseOpenShellEgressPattern(s)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct {
		pattern, host string
		want          bool
	}{
		{"example.com", "Example.COM.", true},
		{"example.com", "a.example.com", false},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"203.0.113.9", "::ffff:203.0.113.9", true},
		{"203.0.113.9", "[::ffff:cb00:7109]", true},
		{"2001:db8::1", "2001:0DB8:0:0::1", true},
		{"10.0.0.0/8", "10.200.3.4", true},
		{"10.0.0.0/8", "::ffff:10.200.3.4", true},
		{"10.0.0.0/8", "11.0.0.1", false},
		{"2001:db8::/32", "[2001:db8:ffff::1]", true},
		{"2001:db8::/32", "2001:db9::1", false},
		// Names never match addresses, and addresses never match names.
		{"10.0.0.0/8", "ten.example", false},
		{"203.0.113.9", "203.0.113.9.nip.example", false},
	} {
		host, addr := NormalizeOpenShellHost(tc.host)
		if got := parse(tc.pattern).Matches(host, addr); got != tc.want {
			t.Errorf("%q matches %q = %v, want %v", tc.pattern, tc.host, got, tc.want)
		}
	}
	for _, tc := range []struct {
		outer, inner string
		want         bool
	}{
		{"*.example.com", "*.example.com", true},
		{"*.example.com", "*.a.example.com", true},
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "example.com", false},
		{"a.example.com", "*.a.example.com", false},
		{"10.0.0.0/8", "10.1.0.0/16", true},
		{"10.0.0.0/8", "10.1.2.3", true},
		{"10.1.0.0/16", "10.0.0.0/8", false},
		{"10.0.0.0/8", "ten.example", false},
		{"::ffff:10.0.0.0/104", "10.9.0.0/16", true},
	} {
		if got := parse(tc.outer).Covers(parse(tc.inner)); got != tc.want {
			t.Errorf("%q covers %q = %v, want %v", tc.outer, tc.inner, got, tc.want)
		}
	}
}

func TestValidateOpenShellCopyPattern(t *testing.T) {
	for _, pattern := range []string{
		"/src/customer-*", " /src/customer-* ", "~", "~/clients/*", "**", "**/customer-*", "C:/src/*", `C:\src\*`,
		"/src/[a-c]*", `/srv/\*literal`, "/src/[^x]y", `/src/[\]a]x`,
	} {
		if err := ValidateOpenShellCopyPattern(pattern); err != nil {
			t.Errorf("ValidateOpenShellCopyPattern(%q) = %v", pattern, err)
		}
	}
	for _, pattern := range []string{
		"", "  ", "customer-*", "*/customer-acme", "src/client-*", "./src", "~clients", "C:src", "*",
		"/src/customer-[ab", "/src/[]x]", "/src/[a-]", "/src/[-a]", `/src/customer\`, "/src/a\x00b",
	} {
		if err := ValidateOpenShellCopyPattern(pattern); err == nil {
			t.Errorf("ValidateOpenShellCopyPattern(%q) accepted", pattern)
		}
	}
}

func TestParseOpenShellQuantities(t *testing.T) {
	for in, want := range map[string]int64{"2": 2000, "1.5": 1500, "0.25": 250, "500m": 500, " 3 ": 3000} {
		got, err := ParseOpenShellCPU(in)
		if err != nil || got != want {
			t.Fatalf("ParseOpenShellCPU(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "0", "0m", "-1", "1.2345", "2cores", "1e3"} {
		if _, err := ParseOpenShellCPU(bad); err == nil {
			t.Fatalf("ParseOpenShellCPU(%q) accepted", bad)
		}
	}
	for in, want := range map[string]int64{
		"1024": 1024, "1k": 1000, "1Ki": 1024, "512Mi": 512 << 20, "4Gi": 4 << 30, "2G": 2_000_000_000, "1Ti": 1 << 40,
	} {
		got, err := ParseOpenShellMemory(in)
		if err != nil || got != want {
			t.Fatalf("ParseOpenShellMemory(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "0", "4GB", "1.5Gi", "-1Mi", "999999999999999Ti"} {
		if _, err := ParseOpenShellMemory(bad); err == nil {
			t.Fatalf("ParseOpenShellMemory(%q) accepted", bad)
		}
	}
}

func TestPolicyConnectorsUnionsSandboxHarnesses(t *testing.T) {
	cfg := &Config{}
	if got := cfg.PolicyConnectors(); len(got) != 0 {
		t.Fatalf("unconfigured PolicyConnectors() = %v", got)
	}
	cfg.Sandbox.Harnesses = []string{"Codex", "claude-code", " "}
	if got, want := cfg.PolicyConnectors(), []string{"claudecode", "codex"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("harness-only PolicyConnectors() = %v, want %v", got, want)
	}
	cfg.Guardrail.Connectors = map[string]PerConnectorGuardrailConfig{"codex": {}, "cursor": {}}
	if got, want := cfg.PolicyConnectors(), []string{"claudecode", "codex", "cursor"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("PolicyConnectors() = %v, want %v", got, want)
	}
	if got, want := cfg.ActiveConnectors(), []string{"codex", "cursor"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ActiveConnectors() must not include sandbox harnesses: %v", got)
	}
	var nilCfg *Config
	if got := nilCfg.PolicyConnectors(); got != nil {
		t.Fatalf("nil PolicyConnectors() = %v", got)
	}
}

func TestOpenShellProfileRank(t *testing.T) {
	if OpenShellProfileRank("open") >= OpenShellProfileRank("balanced") || OpenShellProfileRank("balanced") >= OpenShellProfileRank("strict") {
		t.Fatal("profile ranks must order open < balanced < strict")
	}
	if OpenShellProfileRank("") != -1 || OpenShellProfileRank("Strict") != -1 {
		t.Fatal("unknown profiles must rank -1")
	}
}
