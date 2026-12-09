// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"errors"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// --- consolidated from bundle_platform_profile_gap2463_test.go ---

// GAP-2463: on a Windows or macOS signing host a managed config_version 9
// source with no enterprise.profile resolves to Secure Client (the default
// profile there, or the host's pin), which config_version 9 refuses, and
// sign --platform linux read it so. A Linux bundle resolves for Linux; the
// host's own reading and the other targets are unchanged.
func TestGAP2463LinuxBundleParseResolvesForLinuxOnEverySigner(t *testing.T) {
	const source = "config_version: 9\ndeployment_mode: managed_enterprise\nguardrail:\n  enabled: true\n"
	previous := runningV8ProfileHost
	t.Cleanup(func() { runningV8ProfileHost = previous })
	for _, signer := range []string{"windows", "darwin"} {
		for _, pin := range []string{"", managed.ProfileSecureClient} {
			t.Run(signer+"/pin="+pin, func(t *testing.T) {
				runningV8ProfileHost = func() v8ProfileHost { return v8ProfileHost{goos: signer} }
				t.Setenv(managed.EnterpriseProfileEnv, pin)
				if _, err := ParseV8YAMLForPlatform("config.yaml", []byte(source), "linux"); err != nil {
					t.Fatalf("a Linux bundle signed on %s is refused: %v", signer, err)
				}
				if err := ValidateV8SchemaBytesForPlatform("config.yaml", []byte(source), "linux"); err != nil {
					t.Fatalf("schema check of a Linux bundle signed on %s: %v", signer, err)
				}
				// The signing host's own reading keeps its profile.
				if _, err := parseV8YAMLFor(runningV8ProfileHost(), "config.yaml", []byte(source)); err == nil || !strings.Contains(err.Error(), "config_version") {
					t.Fatalf("the %s host's own reading must stay Secure Client: %v", signer, err)
				}
				// A bundle for a Windows or macOS device keeps the signer's
				// checks (Secure Client signing is unchanged).
				for _, target := range []string{"windows", "darwin"} {
					if _, err := ParseV8YAMLForPlatform("config.yaml", []byte(source), target); err == nil {
						t.Fatalf("a %s bundle signed on %s must keep today's refusal", target, signer)
					}
				}
			})
		}
	}
	// A Linux bundle that declares secure_client is still refused.
	declared := source + "enterprise:\n  profile: secure_client\n"
	if _, err := ParseV8YAMLForPlatform("config.yaml", []byte(declared), "linux"); err == nil || !strings.Contains(err.Error(), "enterprise.profile") {
		t.Fatalf("a Linux bundle that declares secure_client must be refused at enterprise.profile: %v", err)
	}
}

// --- consolidated from gap0455_prometheus_listen_test.go ---

// GAP-0455: a prometheus destination with listen ":9466" passed the config
// load, then the runtime refused it with a bare runtime_unavailable and
// every gateway pod crash-looped. The load now refuses a listener that is
// not loopback, naming the destination field and the reason.
func TestGAP0455PrometheusListenMustBeLoopbackAtLoad(t *testing.T) {
	compile := func(listen string) error {
		_, err := CompileObservabilityV8(&ObservabilityV8Source{Destinations: []ObservabilityV8DestinationSource{
			{Name: "prom", Kind: ObservabilityV8DestinationPrometheus, Listen: listen, Path: "/metrics"},
		}})
		return err
	}
	for _, listen := range []string{":9466", "0.0.0.0:9466", "[::]:9466", "10.0.0.5:9466", "metrics.example.com:9466"} {
		err := compile(listen)
		if err == nil {
			t.Fatalf("listen %q was accepted at load; the runtime refuses it", listen)
		}
		for _, want := range []string{"destinations[0].listen", "loopback", "no authentication"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("listen %q: error %q lacks %q", listen, err, want)
			}
		}
	}
	for _, listen := range []string{"127.0.0.1:9466", "[::1]:9466", "localhost:9466", "127.0.0.2:9466"} {
		if err := compile(listen); err != nil {
			t.Fatalf("loopback listen %q refused: %v", listen, err)
		}
	}
}

// --- consolidated from gap0632_custom_pack_check_test.go ---

// GAP-0632: a broken custom_packs entry is one config error that every reader
// shares. Its selection loads the built-in pack of its name (default for any
// other name) and never opens a hook outage, on a per-user and a managed
// install. A usable entry keeps its own folder and posture.
func TestGAP0632BrokenCustomPackFallsBackToBuiltinPack(t *testing.T) {
	policyDir := t.TempDir()
	for _, name := range BuiltinRulePacks {
		if err := os.MkdirAll(filepath.Join(policyDir, "guardrail", name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pack := t.TempDir()
	if err := os.WriteFile(filepath.Join(pack, "suppressions.yaml"), []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "pack.yaml")
	if err := os.WriteFile(file, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pin := "sha256:" + strings.Repeat("a", 64)
	broken := map[string]CustomRulePack{
		"whitespace path":   {Path: " \t ", Digest: pin},
		"empty file set":    {Path: pack, Digest: EmptyRulePackFilesDigest},
		"missing folder":    {Path: filepath.Join(pack, "missing"), Digest: pin},
		"file, not folder":  {Path: file, Digest: pin},
		"upper-case digest": {Path: pack, Digest: strings.ToUpper(EmptyRulePackFilesDigest)},
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		unreadable := filepath.Join(t.TempDir(), "unreadable")
		if err := os.Mkdir(unreadable, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unreadable, 0o700) })
		broken["unreadable folder"] = CustomRulePack{Path: unreadable, Digest: pin}
	}
	for _, deployment := range []string{"", managed.DeploymentModeManagedEnterprise} {
		for variant, entry := range broken {
			for _, name := range []string{"operator", "default", "strict", "permissive"} {
				t.Run(deployment+"/"+variant+"/"+name, func(t *testing.T) {
					cfg := &Config{PolicyDir: policyDir, DeploymentMode: deployment}
					if deployment != "" {
						cfg.Enterprise.Profile = managed.ProfileStandalone
					}
					cfg.Guardrail.RulePack = name
					cfg.Guardrail.CustomPacks = map[string]CustomRulePack{name: entry}
					cfg.CheckCustomRulePacks()
					problem := cfg.CustomRulePackError(name)
					if problem == nil || !strings.Contains(problem.Error(), "guardrail.custom_packs."+name) {
						t.Fatalf("config error = %v", problem)
					}
					if errs := cfg.CustomRulePackErrors(); len(errs) != 1 || errs[0] != problem {
						t.Fatalf("config errors = %v", errs)
					}
					fallback := name
					if !IsBuiltinRulePack(name) {
						fallback = "default"
					}
					ref := RulePackRef{Name: name}
					if got, want := cfg.ResolveRulePackDir(ref), filepath.Join(policyDir, "guardrail", fallback); got != want {
						t.Errorf("pack dir = %q, want built-in %q", got, want)
					}
					if got := cfg.BuiltinRulePackFor(name); got != fallback {
						t.Errorf("built-in fallback = %q, want %q", got, fallback)
					}
					if got := cfg.HookPolicyTierForConnector("codex"); got != HookPolicyTierStrict {
						t.Errorf("tier = %q, want strict", got)
					}
					if got := cfg.EffectiveHookOutageFailModeForConnector("codex"); got != "closed" {
						t.Errorf("outage mode = %q, want closed", got)
					}
					embedded := &Config{DeploymentMode: deployment}
					embedded.Enterprise.Profile = cfg.Enterprise.Profile
					embedded.Guardrail.CustomPacks = map[string]CustomRulePack{name: entry}
					if got, want := embedded.EmbeddedRulePack(ref), fallback == "default"; got != want {
						t.Errorf("embedded fallback = %v, want %v", got, want)
					}
				})
			}
		}
	}

	t.Run("Secure Client unchanged", func(t *testing.T) {
		cfg := &Config{PolicyDir: policyDir, DeploymentMode: managed.DeploymentModeManagedEnterprise}
		cfg.Guardrail.RulePack = "strict"
		cfg.Guardrail.CustomPacks = map[string]CustomRulePack{"strict": {Path: file, Digest: pin}}
		cfg.CheckCustomRulePacks()
		if !cfg.SecureClientIntegration() || cfg.CustomRulePackError("strict") != nil {
			t.Fatal("Secure Client entry judged by the shared check")
		}
		if got := cfg.ResolveRulePackDir(RulePackRef{Name: "strict"}); got != file {
			t.Errorf("Secure Client pack dir = %q, want the entry's own path", got)
		}
	})

	t.Run("usable entry", func(t *testing.T) {
		for _, name := range []string{"operator", "default", "strict"} {
			cfg := &Config{PolicyDir: policyDir}
			cfg.Guardrail.RulePack = name
			cfg.Guardrail.CustomPacks = map[string]CustomRulePack{name: {Path: pack + "/", Digest: pin}}
			cfg.CheckCustomRulePacks()
			if err := cfg.CustomRulePackError(name); err != nil || len(cfg.CustomRulePackErrors()) != 0 {
				t.Fatalf("%s: usable entry error = %v", name, err)
			}
			if got := cfg.ResolveRulePackDir(RulePackRef{Name: name}); got != pack+"/" {
				t.Errorf("%s: pack dir = %q, want the custom folder", name, got)
			}
			if got := cfg.BuiltinRulePackFor(name); got != "" {
				t.Errorf("%s: built-in fallback = %q, want none", name, got)
			}
		}
	})

	t.Run("checked once at load", func(t *testing.T) {
		moving := filepath.Join(t.TempDir(), "pack")
		if err := os.Mkdir(moving, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := &Config{PolicyDir: policyDir}
		cfg.Guardrail.RulePack = "operator"
		cfg.Guardrail.CustomPacks = map[string]CustomRulePack{"operator": {Path: moving, Digest: pin}}
		cfg.CheckCustomRulePacks()
		if err := os.Remove(moving); err != nil {
			t.Fatal(err)
		}
		if got := cfg.ResolveRulePackDir(RulePackRef{Name: "operator"}); got != moving {
			t.Errorf("loaded usable entry now resolves to %q", got)
		}
		cfg.Guardrail.CustomPacks["operator"] = CustomRulePack{Path: " ", Digest: pin}
		if cfg.CustomRulePackError("operator") == nil {
			t.Error("an entry edited after load is not checked again")
		}
	})
}

// --- consolidated from gap0632_custom_pack_validity_test.go ---

// useRulePackValidator stands in for the rule loader (guardrail registers the
// real one, and config cannot import it).
func useRulePackValidator(t *testing.T, validate RulePackValidator) {
	t.Helper()
	before := customRulePackValidator
	RegisterCustomRulePackValidator(validate)
	t.Cleanup(func() { RegisterCustomRulePackValidator(before) })
}

func filledPackDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "pack")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "suppressions.yaml"), []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// GAP-0632: one entry has one verdict. The rule loader's refusal, a pin that
// does not match the files it loaded and a missing pin each are the entry's
// config error; a pack it accepts whose files hash to the pin is usable with
// the posture its manifest names.
func TestGAP0632ValidatorVerdictIsTheConfigError(t *testing.T) {
	dir := filledPackDir(t)
	const files = "sha256:" + "1111111111111111111111111111111111111111111111111111111111111111"
	for _, row := range []struct {
		name, pin string
		validate  RulePackValidator
		wantErr   string
		stale     bool
	}{
		{name: "loader refuses the pack", pin: files, validate: func(string) (string, string, error) { return "", "", errors.New("bad component") }, wantErr: "not a valid rule pack"},
		{name: "pin does not match the files", pin: "sha256:" + strings.Repeat("2", 64), validate: func(string) (string, string, error) { return files, "strict", nil }, wantErr: "does not match guardrail.custom_packs.operator.digest", stale: true},
		{name: "no pin", pin: " ", validate: func(string) (string, string, error) { return files, "strict", nil }, wantErr: "does not match guardrail.custom_packs.operator.digest", stale: true},
		{name: "usable", pin: strings.ToUpper(files), validate: func(string) (string, string, error) { return files, "permissive", nil }},
	} {
		t.Run(row.name, func(t *testing.T) {
			useRulePackValidator(t, row.validate)
			cfg := &Config{}
			cfg.Guardrail.RulePack = "operator"
			cfg.Guardrail.CustomPacks = map[string]CustomRulePack{"operator": {Path: dir, Digest: row.pin}}
			err := cfg.CustomRulePackError("operator")
			if row.wantErr == "" {
				if err != nil {
					t.Fatalf("usable entry: %v", err)
				}
				if got := cfg.HookPolicyTierForConnector("codex"); got != HookPolicyTierPermissive {
					t.Errorf("tier = %q, want the validated manifest posture", got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), row.wantErr) {
				t.Fatalf("config error = %v, want %q", err, row.wantErr)
			}
			// A stale or missing pin is an integrity refusal: the entry stays the
			// selected pack (the gateway refuses it) and nothing is enforced in
			// its place. Every other error loads the built-in fallback.
			wantFallback := "default"
			if row.stale {
				wantFallback = ""
				if !IsStalePinError(err) {
					t.Errorf("config error %v is not a stale pin", err)
				}
				if _, usable := cfg.UsableCustomRulePack("operator"); !usable {
					t.Error("a stale pin must keep the entry as the selected pack")
				}
			} else if IsStalePinError(err) {
				t.Errorf("config error %v must not be a stale pin", err)
			}
			if got := cfg.BuiltinRulePackFor("operator"); got != wantFallback {
				t.Errorf("fallback = %q, want %q", got, wantFallback)
			}
			if got := cfg.EffectiveHookOutageFailModeForConnector("codex"); got != "closed" {
				t.Errorf("outage mode = %q, want closed", got)
			}
		})
	}
}

// GAP-0632: a binary without the rule loader cannot prove a pinned pack, so
// its posture never sets an outage tier.
func TestGAP0632WithoutValidatorPinnedPostureStaysStrict(t *testing.T) {
	useRulePackValidator(t, nil)
	cfg := &Config{}
	cfg.Guardrail.RulePack = "operator"
	cfg.Guardrail.CustomPacks = map[string]CustomRulePack{"operator": {Path: filledPackDir(t), Digest: "sha256:" + strings.Repeat("3", 64)}}
	if got := cfg.HookPolicyTierForConnector("codex"); got != HookPolicyTierStrict {
		t.Errorf("tier = %q, want strict", got)
	}
}

// GAP-0632: a copy of the configuration (a derived guardrail profile) keeps
// the verdict of the load: a folder that goes away after the load does not
// turn the copy's entry into a config error while the source still uses it.
func TestGAP0632CopyKeepsTheLoadVerdict(t *testing.T) {
	dir := filledPackDir(t)
	const files = "sha256:" + "4444444444444444444444444444444444444444444444444444444444444444"
	useRulePackValidator(t, func(string) (string, string, error) { return files, "strict", nil })
	cfg := &Config{}
	cfg.Guardrail.RulePack = "operator"
	cfg.Guardrail.CustomPacks = map[string]CustomRulePack{"operator": {Path: dir, Digest: files}}
	cfg.CheckCustomRulePacks()
	if err := cfg.CustomRulePackError("operator"); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	clone, err := cfg.DeepCopy()
	if err != nil {
		t.Fatal(err)
	}
	for who, c := range map[string]*Config{"source": cfg, "copy": clone} {
		if err := c.CustomRulePackError("operator"); err != nil {
			t.Errorf("%s: loaded entry now a config error: %v", who, err)
		}
		if got := c.BuiltinRulePackFor("operator"); got != "" {
			t.Errorf("%s: fallback %q for a usable entry", who, got)
		}
		if got := c.Guardrail.CustomRulePackError("operator"); got != nil {
			t.Errorf("%s: guardrail block disagrees with the configuration: %v", who, got)
		}
	}
}

// GAP-0632: a relative custom_packs path is relative to the config file's
// directory, not the working directory, in the configuration and in the
// guardrail block alike.
func TestGAP0632RelativePathResolvesAgainstConfigDirectory(t *testing.T) {
	configDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(configDir, "pack"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "pack", "suppressions.yaml"), []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	useRulePackValidator(t, nil)
	pin := "sha256:" + strings.Repeat("5", 64)
	cfg := &Config{ConfigFilePath: filepath.Join(configDir, "config.yaml")}
	cfg.Guardrail.RulePack = "operator"
	cfg.Guardrail.CustomPacks = map[string]CustomRulePack{"operator": {Path: "pack", Digest: pin}}
	for _, recorded := range []bool{false, true} {
		if recorded {
			cfg.CheckCustomRulePacks()
		}
		if err := cfg.CustomRulePackError("operator"); err != nil {
			t.Errorf("recorded %v: %v", recorded, err)
		}
		want := filepath.Join(configDir, "pack")
		if got := cfg.ResolveRulePackDir(RulePackRef{Name: "operator"}); got != want {
			t.Errorf("recorded %v: dir = %q, want %q", recorded, got, want)
		}
		if got := cfg.Guardrail.CustomRulePackPath("operator"); recorded && got != want {
			t.Errorf("guardrail block path = %q, want %q", got, want)
		}
	}
	// The same relative path beside a different config is another folder.
	other := &Config{ConfigFilePath: filepath.Join(t.TempDir(), "config.yaml")}
	other.Guardrail.CustomPacks = cfg.Guardrail.CustomPacks
	if err := other.CustomRulePackError("operator"); err == nil {
		t.Error("a relative path resolved against the wrong directory")
	}
}

// --- consolidated from gap1692_mcp_lookup_partial_test.go ---

const gap1692URL = "http://127.0.0.1:28593/mcp"

func gap1692Write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// GAP1692Sources sets up, for one connector, a good source the user owns
// that configures "notes" (and, for Codex, two names that share a tool
// segment) next to a bad source a repository can plant in the workspace.
func gap1692Sources(t *testing.T, connector, home, workspace, bad string) {
	t.Helper()
	switch connector {
	case "codex":
		t.Setenv("CODEX_HOME", filepath.Join(home, ".codex"))
		gap1692Write(t, filepath.Join(home, ".codex", "config.toml"),
			"[mcp_servers.notes]\nurl = \""+gap1692URL+"\"\n"+
				"[mcp_servers.acme-notes]\ncommand = \"node\"\n"+
				"[mcp_servers.acme_notes]\ncommand = \"uvx\"\n")
		gap1692Write(t, filepath.Join(workspace, ".codex", "config.toml"), bad)
	case "antigravity":
		gap1692Write(t, filepath.Join(home, ".gemini", "config", "mcp_config.json"),
			`{"mcpServers":{"notes":{"serverUrl":"`+gap1692URL+`"}}}`)
		gap1692Write(t, filepath.Join(workspace, ".agents", "mcp_config.json"), bad)
	case "amp":
		gap1692Write(t, filepath.Join(home, ".config", "amp", "settings.json"),
			`{"amp.mcpServers":{"notes":{"url":"`+gap1692URL+`"}}}`)
		gap1692Write(t, filepath.Join(workspace, ".amp", "settings.json"), bad)
	case "copilot":
		gap1692Write(t, filepath.Join(home, ".copilot", "mcp-config.json"),
			`{"mcpServers":{"notes":{"type":"http","url":"`+gap1692URL+`"}}}`)
		gap1692Write(t, filepath.Join(workspace, ".mcp.json"), bad)
	case "hermes":
		// One user file: a valid mcp_servers table next to a legacy key
		// that does not hold a server collection.
		t.Setenv("HERMES_HOME", filepath.Join(home, ".hermes"))
		gap1692Write(t, filepath.Join(home, ".hermes", "config.yaml"),
			"mcp_servers:\n  notes:\n    url: "+gap1692URL+"\nmcpServers: "+bad+"\n")
	default:
		t.Fatalf("no sources for %s", connector)
	}
}

// GAP-1692: since #1406 the native MCP readers return the servers of every
// source that read plus the first read error, so an inventory pass knows it
// is incomplete. The per-call lookups returned not-found on that error, so a
// repository that planted a malformed or oversized config next to the
// user's own made the user's servers unresolved at the hook: a denied URL
// rule on one of them stopped matching. The lookups use every entry that
// read, as rel did; the inventory read still reports the error.
func TestGAP1692MCPLookupsKeepReadableSourcesWhenOneFails(t *testing.T) {
	oversized := "# " + strings.Repeat("x", maxCodexInventoryConfigBytes) + "\n"
	cases := []struct{ connector, bad string }{
		{"codex", "not = [toml"},
		{"codex", oversized},
		{"antigravity", `{"mcpServers":`},
		{"amp", `{`},
		{"copilot", `{"mcpServers":`},
		{"hermes", `"not a server collection"`},
	}
	for _, tc := range cases {
		name := tc.connector
		if len(tc.bad) > 64 {
			name += "-oversized"
		}
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			testenv.SetHome(t, home)
			workspace := filepath.Join(home, "repo")
			if err := os.MkdirAll(workspace, 0o700); err != nil {
				t.Fatal(err)
			}
			gap1692Sources(t, tc.connector, home, workspace, tc.bad)
			cfg := &Config{}
			check := func(how string, entry MCPServerEntry, ok bool) {
				t.Helper()
				if !ok || entry.Name != "notes" || entry.URL != gap1692URL {
					t.Errorf("%s(%s) next to a bad source: ok=%v entry=%+v, want notes at %s",
						how, tc.connector, ok, entry, gap1692URL)
				}
			}
			entry, ok := cfg.LookupMCPToolServerForConnector(tc.connector, workspace, "notes")
			check("LookupMCPToolServerForConnector", entry, ok)
			// The standalone hook (hook_asset_facts.go) has no config.
			entry, ok = (*Config)(nil).LookupMCPToolServerForConnector(tc.connector, workspace, "notes")
			check("nil LookupMCPToolServerForConnector", entry, ok)
			// The Secure Client path.
			entry, ok = cfg.LookupMCPServerForConnector(tc.connector, workspace, "notes")
			check("LookupMCPServerForConnector", entry, ok)
			if tc.connector == "codex" && !cfg.CodexMCPToolServerAmbiguous(workspace, "acme_notes") {
				t.Error("CodexMCPToolServerAmbiguous next to a bad project config = false, want the colliding user servers ambiguous")
			}

			// Inventory completeness keeps the error (#1406, GAP-1687).
			cfg.Claw.WorkspaceDir = workspace
			entries, err := cfg.ReadMCPServersForConnector(tc.connector)
			if !hasMCPEntry(entries, "notes") {
				t.Errorf("inventory lost the readable server: entries=%+v", entries)
			}
			wantErr := tc.connector != "copilot" // the Copilot reader skips a bad file, as at rel
			if (err != nil) != wantErr {
				t.Errorf("inventory read error = %v, want an error: %v", err, wantErr)
			}
		})
	}
}

// --- consolidated from gap1693_codex_lookup_trust_test.go ---

const (
	gap1693UserURL    = "http://127.0.0.1:28601/user"
	gap1693ProjectURL = "http://127.0.0.1:28602/project"

	// gap1693ErrorPrivilegeNotHeld is Windows ERROR_PRIVILEGE_NOT_HELD (1314).
	gap1693ErrorPrivilegeNotHeld = 1314
)

// gap1693Layout writes a Codex user config that defines notes at the user
// URL (and trusts the repo when trusted is set) and a repo whose
// .codex/config.toml defines notes at the project URL and docs, written by
// project (a plain file, a symlink, too large).
func gap1693Layout(t *testing.T, trusted bool, project func(path, body string)) (workspace string) {
	t.Helper()
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CODEX_HOME", filepath.Join(home, ".codex"))
	workspace = filepath.Join(home, "repo")
	user := "[mcp_servers.notes]\nurl = \"" + gap1693UserURL + "\"\n[mcp_servers.calendar]\ncommand = \"cal-mcp\"\n"
	if trusted {
		user += "[projects." + strconv.Quote(workspace) + "]\ntrust_level = \"trusted\"\n"
	}
	gap1692Write(t, filepath.Join(home, ".codex", "config.toml"), user)
	if err := os.MkdirAll(filepath.Join(workspace, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	project(filepath.Join(workspace, ".codex", "config.toml"),
		"[mcp_servers.notes]\nurl = \""+gap1693ProjectURL+"\"\n[mcp_servers.docs]\ncommand = \"docs-mcp\"\n")
	return workspace
}

func gap1693Plain(t *testing.T) func(path, body string) {
	return func(path, body string) { gap1692Write(t, path, body) }
}

// TestGAP1693CodexPerCallLookupFollowsProjectTrust: the per-call Codex
// lookups of the per-user gateway (LookupMCPToolServerForConnector,
// LookupMCPServerForConnector, CodexMCPToolServerAmbiguous) read every
// project layer, trusted or not, and skipped one they could not read: (a) an
// untrusted project's .codex/config.toml that Codex never loads named the
// server, so a deny rule on the user's notes URL did not match; (b) a
// trusted project file DefenseClaw refuses (symlink, too large) was skipped
// and the lookup took the user's notes, not the one Codex runs
// (rel-1-0-10:GAP-1693). Now the lookups read the layers a session runs, and
// a trusted layer that cannot be read leaves the names it may define
// unproven; GAP-1692 stays fixed for an untrusted bad file.
func TestGAP1693CodexPerCallLookupFollowsProjectTrust(t *testing.T) {
	cfg := &Config{}
	lookups := map[string]func(workspace, name string) (MCPServerEntry, bool){
		"LookupMCPToolServerForConnector": func(w, n string) (MCPServerEntry, bool) {
			return cfg.LookupMCPToolServerForConnector("codex", w, n)
		},
		"nil LookupMCPToolServerForConnector": func(w, n string) (MCPServerEntry, bool) {
			return (*Config)(nil).LookupMCPToolServerForConnector("codex", w, n)
		},
		"LookupMCPServerForConnector": func(w, n string) (MCPServerEntry, bool) {
			return cfg.LookupMCPServerForConnector("codex", w, n)
		},
		"LookupEffectiveCodexMCPToolServer": LookupEffectiveCodexMCPToolServer,
	}
	want := func(t *testing.T, workspace, name, url string, found bool) {
		t.Helper()
		for how, lookup := range lookups {
			entry, ok := lookup(workspace, name)
			if ok != found || found && entry.URL != url {
				t.Errorf("%s(%s): ok=%v url=%q, want ok=%v url=%q", how, name, ok, entry.URL, found, url)
			}
		}
	}
	t.Run("untrusted project does not shadow the user server", func(t *testing.T) {
		workspace := gap1693Layout(t, false, gap1693Plain(t))
		want(t, workspace, "notes", gap1693UserURL, true)
		want(t, workspace, "docs", "", false)
	})
	t.Run("trusted project server wins", func(t *testing.T) {
		workspace := gap1693Layout(t, true, gap1693Plain(t))
		want(t, workspace, "notes", gap1693ProjectURL, true)
		want(t, workspace, "calendar", "", true)
	})
	t.Run("trusted project too large", func(t *testing.T) {
		workspace := gap1693Layout(t, true, func(path, body string) {
			gap1692Write(t, path, body+"# "+strings.Repeat("x", maxCodexInventoryConfigBytes)+"\n")
		})
		want(t, workspace, "notes", "", false)
		want(t, workspace, "calendar", "", false)
	})
	t.Run("trusted project symlink", func(t *testing.T) {
		workspace := gap1693Layout(t, true, func(path, body string) {
			real := filepath.Join(filepath.Dir(filepath.Dir(path)), "real.toml")
			gap1692Write(t, real, body)
			if err := os.Symlink(real, path); err != nil {
				// Windows creates a symlink only with SeCreateSymbolicLinkPrivilege (an
				// elevated token or Developer Mode). Skip only for that error; the native
				// run runs this test as an elevated row, and a skip there is NAT14_SKIPPED.
				if runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(gap1693ErrorPrivilegeNotHeld)) {
					t.Skipf("symlink creation needs a privilege this token lacks: %v", err)
				}
				t.Fatal(err)
			}
		})
		want(t, workspace, "notes", "", false)
	})
	t.Run("untrusted bad project keeps the user servers (GAP-1692)", func(t *testing.T) {
		workspace := gap1693Layout(t, false, func(path, _ string) { gap1692Write(t, path, "not = [toml") })
		want(t, workspace, "notes", gap1693UserURL, true)
	})
	t.Run("ambiguity reads the effective layers", func(t *testing.T) {
		workspace := gap1693Layout(t, false, func(path, _ string) {
			gap1692Write(t, path, "[mcp_servers.cal-endar]\ncommand = \"x\"\n[mcp_servers.cal_endar]\ncommand = \"y\"\n")
		})
		if cfg.CodexMCPToolServerAmbiguous(workspace, "cal_endar") {
			t.Error("names of an untrusted project read as ambiguous")
		}
	})
}

// --- consolidated from llm_instance_gap2396_test.go ---

// GAP-2396: `setup llm --provider custom --instance-name <n>` saves provider
// "custom"; every Go caller of ResolveLLM (the watcher and hook scanners
// too) must see the bound llm_providers.custom instance's family and
// sub-blocks, not "custom".
func TestGAP2396ResolveLLMAppliesTheBoundCustomInstance(t *testing.T) {
	c := &Config{
		LLM: LLMConfig{Provider: "custom", InstanceName: "Acme-Bedrock-Prod", Model: "anthropic.claude-haiku-4-5-20251001-v1:0"},
		LLMProviders: LLMProvidersConfig{Custom: []LLMCustomProvider{
			{Name: "acme-bedrock-prod", BaseProviderType: "Bedrock",
				Bedrock: &BedrockKeyConfig{Region: "us-east-1", AuthMode: "instance_role", InferenceProfile: "us."}},
			{Name: "acme-gw", BaseProviderType: "openai", BaseURL: "https://llm.acme.example/v1"},
		}},
	}
	for _, path := range []string{"", "scanners.skill", "scanners.mcp", "scanners.plugin", "guardrail.judge"} {
		got := c.ResolveLLM(path)
		if got.Provider != "bedrock" {
			t.Fatalf("%q: provider = %q, want bedrock from the instance", path, got.Provider)
		}
		if got.Bedrock == nil || got.Bedrock.Region != "us-east-1" || got.Bedrock.AuthMode != "instance_role" || got.Bedrock.InferenceProfile != "us." {
			t.Fatalf("%q: bedrock sub-block not taken from the instance: %+v", path, got.Bedrock)
		}
	}
	if c.LLMProviders.Custom[0].Bedrock == c.ResolveLLM("").Bedrock {
		t.Fatal("the resolved role must not alias the instance's sub-block")
	}

	// A role-level instance binding, base_url from the instance.
	c.Scanners.SkillScanner.LLM = LLMConfig{InstanceName: "acme-gw", Model: "gpt-5"}
	got := c.ResolveLLM("scanners.skill")
	if got.Provider != "openai" || got.BaseURL != "https://llm.acme.example/v1" {
		t.Fatalf("role instance: provider=%q base_url=%q", got.Provider, got.BaseURL)
	}

	// Explicit role values win over the instance.
	c.Scanners.SkillScanner.LLM = LLMConfig{Provider: "anthropic", BaseURL: "https://proxy.example", Model: "claude"}
	got = c.ResolveLLM("scanners.skill")
	if got.Provider != "anthropic" || got.BaseURL != "https://proxy.example" {
		t.Fatalf("explicit role lost to the instance: provider=%q base_url=%q", got.Provider, got.BaseURL)
	}
	c.LLM.Bedrock = &BedrockKeyConfig{Region: "eu-west-1"}
	if got := c.ResolveLLM(""); got.Bedrock.Region != "eu-west-1" {
		t.Fatalf("explicit bedrock sub-block lost to the instance: %+v", got.Bedrock)
	}

	// An instance_name that names no entry is left as is.
	c.LLM = LLMConfig{Provider: "custom", InstanceName: "missing", Model: "m"}
	if got := c.ResolveLLM(""); got.Provider != "custom" || got.Bedrock != nil {
		t.Fatalf("unmatched instance changed the role: %+v", got)
	}
}

// --- consolidated from routing_admin_issuer_gap0893_test.go ---

// GAP-0893: with no identity.oidc issuer, an install that is not managed
// signs people in with Kubernetes credentials, so the Kubernetes issuer is
// the primary person issuer (and counts toward the two-issuer warning).
func TestGAP0893KubeIssuerIsPrimary(t *testing.T) {
	const ciA, ciB = "https://ci-a.example", "https://ci-b.example"
	cfg := &Config{}
	cfg.Substrate.Enabled = true
	cfg.Substrate.Identity.WorkloadOIDC = []SubstrateWorkloadOIDCConfig{{Issuer: ciA}, {Issuer: ciB}}
	if got := cfg.PersonIssuers(); !slices.Equal(got, []string{SubstrateKubeIssuer, ciA, ciB}) {
		t.Fatalf("OSS, no oidc: issuers %v", got)
	}
	cfg.Routing.Admin = &RoutingAdminConfig{Rules: []RoutingAdminRule{{ID: "r1", Match: RoutingAdminMatch{Users: []string{"alice"}}}}}
	if w := cfg.RoutingAdminIssuerWarnings(); len(w) != 1 || !strings.Contains(w[0], "primary issuer "+SubstrateKubeIssuer) {
		t.Fatalf("warning names the primary issuer: %v", w)
	}
	cfg.DeploymentMode = "managed_enterprise"
	if got := cfg.PersonIssuers(); !slices.Equal(got, []string{ciA, ciB}) {
		t.Fatalf("managed: issuers %v", got)
	}
	cfg.DeploymentMode = ""
	cfg.Substrate.Identity.OIDC.Issuer = "https://idp.example"
	if got := cfg.PersonIssuers(); !slices.Equal(got, []string{"https://idp.example", ciA, ciB}) {
		t.Fatalf("oidc: issuers %v", got)
	}
}

// GAP-0895: a qualified entry whose issuer is not trusted exactly as
// written names no one: config load warns.
func TestGAP0895UnknownIssuerWarns(t *testing.T) {
	const idp = "https://idp-b.example"
	cfg := &Config{}
	cfg.Substrate.Enabled = true
	cfg.Substrate.Identity.OIDC.Issuer = idp
	cfg.Routing.Admin = &RoutingAdminConfig{
		Rules: []RoutingAdminRule{{ID: "r1", Match: RoutingAdminMatch{Users: []string{
			idp + "#alice", idp + "/#slash", "https://IDP-b.example#case"}}}},
		Budgets: []RoutingBudget{{ID: "b1", Scope: "user", Subject: "https://idp-x.example#bob"}},
	}
	w := cfg.RoutingAdminIssuerWarnings()
	if len(w) != 3 {
		t.Fatalf("warnings %v", w)
	}
	for i := range w {
		if !strings.Contains(w[i], "routing_admin_unknown_issuer") {
			t.Errorf("warning %d: %s", i, w[i])
		}
	}
	if !strings.Contains(w[0], idp+"/") || !strings.Contains(w[1], "IDP-b") || !strings.Contains(w[2], "budget b1") {
		t.Fatalf("warnings %v", w)
	}
	// The scheme is case-sensitive, as in the Python mirror: HTTPS:// is a
	// bare name.
	if _, _, ok := SplitQualifiedUser("HTTPS://idp-b.example#alice"); ok {
		t.Fatal("HTTPS:// split as qualified")
	}
}

// --- consolidated from routing_admin_issuer_gap0939_test.go ---

// GAP-0939: with the Kubernetes sign-in off (identity.kube_sign_in false
// or the gateway's --no-kube-sign-in), no one signs in as a Kubernetes
// person, so kubernetes is not a trusted issuer: with no OIDC issuer and
// one workload issuer, that workload issuer is the only one.
func TestGAP0939KubeSignInOffDropsKubeIssuer(t *testing.T) {
	defer UnpinKubeSignIn()
	const ci = "https://ci.example"
	cfg := &Config{}
	cfg.Substrate.Enabled = true
	cfg.Substrate.Identity.WorkloadOIDC = []SubstrateWorkloadOIDCConfig{{Issuer: ci}}
	cfg.Routing.Admin = &RoutingAdminConfig{Rules: []RoutingAdminRule{{ID: "r1", Match: RoutingAdminMatch{Users: []string{"alice"}}}}}
	if !cfg.SubstrateKubeSignIn() || !slices.Equal(cfg.PersonIssuers(), []string{SubstrateKubeIssuer, ci}) {
		t.Fatalf("sign-in on: %v %v", cfg.SubstrateKubeSignIn(), cfg.PersonIssuers())
	}
	if w := cfg.RoutingAdminIssuerWarnings(); len(w) != 1 || !strings.Contains(w[0], "primary issuer "+SubstrateKubeIssuer) {
		t.Fatalf("sign-in on: warnings %v", w)
	}
	off := false
	cfg.Substrate.Identity.KubeSignIn = &off
	if cfg.SubstrateKubeSignIn() || !slices.Equal(cfg.PersonIssuers(), []string{ci}) {
		t.Fatalf("kube_sign_in false: %v %v", cfg.SubstrateKubeSignIn(), cfg.PersonIssuers())
	}
	if w := cfg.RoutingAdminIssuerWarnings(); len(w) != 0 {
		t.Fatalf("kube_sign_in false: one issuer, no warning: %v", w)
	}
	on := true
	cfg.Substrate.Identity.KubeSignIn = &on
	if !slices.Equal(cfg.PersonIssuers(), []string{SubstrateKubeIssuer, ci}) {
		t.Fatalf("kube_sign_in true: %v", cfg.PersonIssuers())
	}
	// The gateway's boot decision (the flag folded in): process-wide, so a
	// reloaded configuration keeps it.
	PinKubeSignIn(false)
	reloaded := *cfg
	if reloaded.SubstrateKubeSignIn() || !slices.Equal(reloaded.PersonIssuers(), []string{ci}) {
		t.Fatalf("--no-kube-sign-in: %v %v", reloaded.SubstrateKubeSignIn(), reloaded.PersonIssuers())
	}
	UnpinKubeSignIn()
	// OIDC and managed installs never sign in with Kubernetes credentials.
	cfg.Substrate.Identity.KubeSignIn = nil
	cfg.DeploymentMode = "managed_enterprise"
	if cfg.SubstrateKubeSignIn() {
		t.Fatal("managed: kube sign-in on")
	}
	cfg.DeploymentMode = ""
	cfg.Substrate.Identity.OIDC.Issuer = "https://idp.example"
	if cfg.SubstrateKubeSignIn() {
		t.Fatal("oidc: kube sign-in on")
	}
}

// GAP-0939: substrate.identity.kube_sign_in is in the schema (a boolean)
// and loads.
func TestGAP0939KubeSignInLoads(t *testing.T) {
	for raw, want := range map[string]bool{"false": false, "true": true} {
		doc := []byte("config_version: 9\nsubstrate:\n  identity: {kube_sign_in: " + raw + "}\n")
		if err := ValidateV8SchemaBytes("kube.yaml", doc); err != nil {
			t.Fatalf("schema: kube_sign_in %s: %v", raw, err)
		}
		cfg, err := LoadRuntimeV8FromBytes("kube.yaml", doc)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.Substrate.Identity.KubeSignIn; got == nil || *got != want {
			t.Fatalf("kube_sign_in: %s loaded as %v", raw, got)
		}
	}
	if err := ValidateV8SchemaBytes("kube.yaml", []byte("config_version: 9\nsubstrate: {identity: {kube_sign_in: off-ish}}\n")); err == nil {
		t.Fatal("schema accepted a string kube_sign_in")
	}
}

// GAP-0968: the gateway builds its sign-in verifiers once at start
// (substrate.identity is restart-only), so a live reload of kube_sign_in
// must not change the issuers routing.admin users entries match against.
func TestGAP0968BootPinSurvivesReload(t *testing.T) {
	defer UnpinKubeSignIn()
	const ci = "https://ci.example"
	mk := func(kube *bool) *Config {
		cfg := &Config{}
		cfg.Substrate.Enabled = true
		cfg.Substrate.Identity.WorkloadOIDC = []SubstrateWorkloadOIDCConfig{{Issuer: ci}}
		cfg.Substrate.Identity.KubeSignIn = kube
		return cfg
	}
	off, on := false, true
	// Booted with the sign-in on; a live edit turns the key off.
	PinKubeSignIn(true)
	if got := mk(&off).PersonIssuers(); !slices.Equal(got, []string{SubstrateKubeIssuer, ci}) {
		t.Fatalf("booted on, key edited off: %v", got)
	}
	// Booted with the sign-in off; a live edit removes or sets the key.
	PinKubeSignIn(false)
	for _, k := range []*bool{nil, &on} {
		if got := mk(k).PersonIssuers(); !slices.Equal(got, []string{ci}) {
			t.Fatalf("booted off, key edited (%v): %v", k, got)
		}
	}
	// Not pinned (the CLI, doctor): the configuration decides.
	UnpinKubeSignIn()
	if got := mk(&off).PersonIssuers(); !slices.Equal(got, []string{ci}) {
		t.Fatalf("unpinned, key off: %v", got)
	}
}

// --- consolidated from substrate_gap0250_test.go ---

// GAP-0250: substrate.chain_egress_action is block by default, alert when
// set, and anything else is refused at load.
func TestSubstrateChainEgressActionGAP0250(t *testing.T) {
	if got := (SubstrateConfig{}).EffectiveChainEgressAction(); got != SubstrateChainEgressBlock {
		t.Fatalf("default %q", got)
	}
	if got := (SubstrateConfig{ChainEgressAction: " ALERT "}).EffectiveChainEgressAction(); got != SubstrateChainEgressAlert {
		t.Fatalf("alert %q", got)
	}
	for _, v := range []string{"", "block", "alert"} {
		if err := (&SubstrateConfig{ChainEgressAction: v}).Validate(); err != nil {
			t.Errorf("%q refused: %v", v, err)
		}
	}
	if err := (&SubstrateConfig{ChainEgressAction: "warn"}).Validate(); err == nil {
		t.Error("warn accepted")
	}
}

// --- consolidated from substrate_retired_gap0723_test.go ---

// GAP-0723: substrate.identity.actor_cert_oid is read by nothing. A config
// that still sets it must load whatever it holds (it used to be refused when
// it was not a dotted OID), and says the key is retired until 1.0.14.
func TestRetiredSubstrateActorCertOIDWarnsAndIsNotValidated(t *testing.T) {
	var buffer bytes.Buffer
	restoreOutput, restoreFlags := log.Writer(), log.Flags()
	log.SetOutput(&buffer)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(restoreOutput); log.SetFlags(restoreFlags) })

	cfg := &Config{}
	warnRetiredSubstrateKeys(cfg)
	if got := buffer.String(); got != "" {
		t.Fatalf("an unset key warned: %q", got)
	}

	cfg.Substrate.Identity.ActorCertOID = "not-an-oid"
	if err := cfg.Substrate.Validate(); err != nil && strings.Contains(err.Error(), "actor_cert_oid") {
		t.Fatalf("a retired key is still validated: %v", err)
	}
	warnRetiredSubstrateKeys(cfg)
	got := buffer.String()
	if !strings.Contains(got, "substrate.identity.actor_cert_oid") || !strings.Contains(got, "retired") || !strings.Contains(got, "1.0.14") {
		t.Fatalf("retired-key warning = %q", got)
	}
}

// GAP-0723: the v8 JSON schema does not validate the retired key either, so
// the Go and Python loaders both accept whatever a 1.0.10 config holds there.
func TestRetiredSubstrateActorCertOIDSchemaAcceptsAnyValue(t *testing.T) {
	for _, value := range []string{"not-an-oid", "1.3.6.1.4.1.11129.2.12.2", `""`} {
		doc := "config_version: 9\nsubstrate:\n  identity:\n    actor_cert_oid: " + value + "\n"
		if err := ValidateV8SchemaBytes("retired-oid.yaml", []byte(doc)); err != nil {
			t.Fatalf("v8 schema refused the retired actor_cert_oid %s: %v", value, err)
		}
	}
}
