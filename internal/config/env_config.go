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
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
)

// envConfigSkipTrustEnv gates fail-closed trust validation for
// LoadEnvConfigEndpoint. It is honored only under a test binary, so a
// production gateway that inherits the variable can never disable trust:
// only `go test` (via testing.Init) registers the `test.v` flag.
const envConfigSkipTrustEnv = "DEFENSECLAW_ENV_CONFIG_SKIP_TRUST"

// envConfigTrustWaived reports whether the caller opted out of trust
// validation. The waiver is intentionally test-binary-only.
func envConfigTrustWaived() bool {
	if os.Getenv(envConfigSkipTrustEnv) != "1" {
		return false
	}
	return flag.Lookup("test.v") != nil
}

// ResolveDefaultEnvConfigPath returns the canonical location AVC drops the
// DefenseClaw env config for each managed install. The file is authored (and re-
// authored, on upgrades and region changes) by the Cisco Secure Client
// AVC packaging pipeline. The installer reads it at install time; the
// gateway sidecar's ConfigManager re-reads it at every wake so region
// changes that arrive AFTER install take effect without a process
// restart.
//
// The implementation is defined per-platform in env_config_unix.go and
// env_config_windows.go. Windows resolves the protected ProgramData machine
// registration at runtime rather than assuming the system drive.

// envConfigEndpointKey is the JSON key that carries the AI Defense inspect
// origin. Kept in one place so it stays aligned with the shell installer's
// resolve_aid_endpoint() at packaging/macos/lib/installer_lib.sh.
const envConfigEndpointKey = "cisco_ai_defense_endpoint"

const envConfigAOProxyEndpointKey = "cisco_ai_defense_otel_proxy_endpoint"

// envConfigGenerationKey names the AI Defense generation of the tenant the
// endpoint enrolled in. Only Secure Client delivers env_config.json, so only
// a Secure Client gateway reads it (Config.AIDefense2).
const envConfigGenerationKey = "ai_defense_generation"

// AIDefenseGeneration2 is the ai_defense_generation value of an AI Defense
// 2.0 tenant.
const AIDefenseGeneration2 = "2"

// ErrEnvConfigMissing signals that env_config.json was not present on
// disk. Callers should treat this as "no override — fall through to the
// config.yaml value" rather than a hard failure; the AVC packaging
// contract permits the file to arrive AFTER DefenseClaw is installed.
var ErrEnvConfigMissing = errors.New("env_config: file not present")

// LoadEnvConfigEndpoint reads AVC's env_config.json at path, validates the
// cisco_ai_defense_endpoint field, and returns the origin as a string.
// Returns ("", ErrEnvConfigMissing) when path does not exist — this is
// the intended shape for pre-arrival installs. Any other failure
// (unreadable file, malformed JSON, missing key, invalid URL) returns a
// non-nil error and an empty string; callers should log and RETAIN the
// current effective endpoint rather than blowing away a working one.
//
// URL validation mirrors resolve_aid_endpoint()/_valid_aid_endpoint_url()
// in packaging/macos/lib/installer_lib.sh: HTTPS bare origin, no
// userinfo, no path (other than "" or "/"), no query, no fragment. A
// hostile env_config could otherwise exfiltrate tokens by pointing the
// bearer-authenticated inspect POSTs at an attacker-controlled host.
func LoadEnvConfigEndpoint(path string) (string, error) {
	env, err := LoadEnvConfig(path)
	return env.Endpoint, err
}

// EnvConfig is what the gateway reads from env_config.json.
type EnvConfig struct {
	// Endpoint is cisco_ai_defense_endpoint, validated.
	Endpoint string
	// AOProxyEndpoint is the optional managed AO proxy origin.
	AOProxyEndpoint string
	// AOProxyEndpointRejected reports an invalid AO override without rejecting inspection.
	AOProxyEndpointRejected bool
	// AIDefenseGeneration is ai_defense_generation: AIDefenseGeneration2
	// when the tenant runs AI Defense 2.0, "" for every other value or
	// when the key is absent (AI Defense 1.0).
	AIDefenseGeneration string
	// Presence lets an AVC value override API config even when it resolves to off.
	AIDefenseGenerationSet bool
	AOProxyEndpointSet     bool
}

// LoadEnvConfig is LoadEnvConfigEndpoint with every value the gateway reads.
// The generation never fails a load: a missing, non-string or unknown value
// is AI Defense 1.0, so an older or malformed key leaves the tenant on the
// contract it has today. On any error the result is empty.
func LoadEnvConfig(path string) (EnvConfig, error) {
	if strings.TrimSpace(path) == "" {
		return EnvConfig{}, ErrEnvConfigMissing
	}
	// Open once with no-symlink-follow so trust metadata and payload
	// come from the same inode. An attacker with write access on the
	// parent directory can otherwise swap the file between an
	// os.Stat trust check and a subsequent os.ReadFile call (TOCTOU),
	// and re-check-then-re-open would still be racy. openEnvConfig
	// is Unix-only in its strict form; Windows falls back to a
	// permissive open (env_config trust on Windows is a no-op — see
	// trustEnvConfigFilePlatform).
	f, err := openEnvConfig(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return EnvConfig{}, ErrEnvConfigMissing
		}
		return EnvConfig{}, fmt.Errorf("env_config: open %s: %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return EnvConfig{}, fmt.Errorf("env_config: fstat %s: %w", path, err)
	}
	// Trust check parallels _assert_trusted_env_config_file_or_die in
	// packaging/macos/install.sh: a bearer-token target endpoint is
	// only safe when the file it comes from was root-authored and not
	// world/group writable. Non-Unix stat is skipped — the managed
	// deploy target is macOS + Linux only.
	if err := trustEnvConfigFile(info); err != nil {
		return EnvConfig{}, fmt.Errorf("env_config: %s: %w", path, err)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return EnvConfig{}, fmt.Errorf("env_config: read %s: %w", path, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		return EnvConfig{}, fmt.Errorf("env_config: parse %s: %w", path, err)
	}
	raw, ok := payload[envConfigEndpointKey]
	if !ok {
		return EnvConfig{}, fmt.Errorf("env_config: %s missing %q", path, envConfigEndpointKey)
	}
	endpoint, ok := raw.(string)
	if !ok {
		return EnvConfig{}, fmt.Errorf("env_config: %s field %q is not a string", path, envConfigEndpointKey)
	}
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return EnvConfig{}, fmt.Errorf("env_config: %s field %q is empty", path, envConfigEndpointKey)
	}
	if err := ValidateAIDefenseEndpoint(endpoint); err != nil {
		return EnvConfig{}, fmt.Errorf("env_config: %s field %q: %w", path, envConfigEndpointKey, err)
	}
	generation, generationSet := payload[envConfigGenerationKey]
	env := EnvConfig{Endpoint: endpoint, AIDefenseGeneration: envConfigGeneration(generation), AIDefenseGenerationSet: generationSet}
	if raw, present := payload[envConfigAOProxyEndpointKey]; present {
		env.AOProxyEndpointSet = true
		value, ok := raw.(string)
		env.AOProxyEndpoint, _ = managedAOProxyOrigin(value)
		env.AOProxyEndpointRejected = !ok || (strings.TrimSpace(value) != "" && env.AOProxyEndpoint == "")
	}
	return env, nil
}

// envConfigGeneration accepts only the string "2"; anything else is 1.0.
func envConfigGeneration(raw any) string {
	if value, ok := raw.(string); ok && strings.TrimSpace(value) == AIDefenseGeneration2 {
		return AIDefenseGeneration2
	}
	return ""
}

// ValidateAIDefenseEndpoint accepts only https://host[:port] with no
// userinfo, path, query, or fragment. Keep in sync with
// _valid_aid_endpoint_url() in packaging/macos/lib/installer_lib.sh —
// there is a sync-guard test that fails CI if the rules drift.
func ValidateAIDefenseEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("not a valid URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("must be https (got %q)", u.Scheme)
	}
	if u.User != nil {
		return errors.New("must not contain userinfo")
	}
	if u.Host == "" {
		return errors.New("must contain a host")
	}
	// url.Parse folds `https://host` and `https://host/` identically;
	// reject anything with a real path segment.
	if p := strings.TrimPrefix(u.Path, "/"); p != "" {
		return errors.New("must be a bare origin (no path)")
	}
	if u.RawQuery != "" {
		return errors.New("must not contain a query string")
	}
	if u.Fragment != "" {
		return errors.New("must not contain a fragment")
	}
	// Belt-and-braces: url.Parse tolerates "https://" with an empty
	// host on some Go versions when the input is bare "https://".
	if strings.EqualFold(endpoint, "https://") {
		return errors.New("must contain a host")
	}
	// Restrict which hosts the installer / agent will trust. An
	// operator-controlled env_config.json is the only path to override
	// the default endpoint, so we allow the production Cisco AI Defense
	// hostnames plus loopback for local dev, and reject anything else.
	host := strings.ToLower(u.Hostname())
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return nil
	}
	if strings.HasSuffix(host, ".cisco.com") {
		return nil
	}
	return fmt.Errorf("host %q is not an AI Defense endpoint (must end in .cisco.com or be a loopback address)", host)
}

// trustEnvConfigFile enforces the runtime slice of the on-disk trust
// boundary the shell installer's _assert_trusted_env_config_file_or_die
// applies at install time:
//
//   - the file must be a regular file (not a symlink target, not a dir);
//   - it must be owned by root (uid 0);
//   - it must not be world/group writable.
//
// The env_config file feeds a bearer-authenticated endpoint into the
// gateway; a non-root or group/world-writable file at the canonical
// path lets a compromised operator retarget those authenticated POSTs.
//
// NOT parity with the install-time check: this runtime helper checks
// only the file itself, not the ancestor chain (parent dirs), symlink
// components in the path, or write-capable ACLs on any parent. The
// managed install layout under /opt/cisco/secureclient/defenseclaw is
// owned + mode-locked by the installer's ancestor-chain trust checks;
// once the daemon is running, our fail-closed posture is: the running
// process trusts that layout unless the file at env_config.json is
// itself untrusted. If AVC ever relocates env_config.json outside
// that ancestor-checked layout, a parallel ancestor-chain check would
// need to run here on every ConfigManager reload.
//
// When the gateway is NOT running as root (dev boxes, unit tests,
// opensource local runs) the uid/mode invariants can't hold, so we
// skip the check in that mode and rely on the caller to only wire
// LoadEnvConfigEndpoint on managed_enterprise where the sidecar runs
// as uid 0. Setting DEFENSECLAW_ENV_CONFIG_SKIP_TRUST=1 also disables
// the check — used by tests that need to exercise the parse path.
//
// On non-Unix platforms (env_config trust helpers live in
// env_config_unix.go / env_config_windows.go) the uid/mode check is
// a best-effort no-op — the managed deploy target is macOS + Linux.
func trustEnvConfigFile(info os.FileInfo) error {
	if info == nil {
		return errors.New("stat returned nil info")
	}
	if !info.Mode().IsRegular() {
		return errors.New("must be a regular file")
	}
	if envConfigTrustWaived() {
		return nil
	}
	return trustEnvConfigFilePlatform(info)
}
