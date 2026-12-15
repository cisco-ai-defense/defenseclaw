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

// Package connectormeta holds lightweight connector platform metadata, strict
// hook-contract resolution state, and bounded Codex/inventory file readers
// needed by internal/config without importing the full connector registry,
// embedded hook scripts, or shell/actionfacts analyzers.
package connectormeta

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"

	"github.com/pelletier/go-toml/v2"

	"github.com/defenseclaw/defenseclaw/internal/pathidentity"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// PlatformSupportStatus is the operator-facing availability state for a
// connector on an operating system.
type PlatformSupportStatus string

const (
	PlatformSupported    PlatformSupportStatus = "supported"
	PlatformPreview      PlatformSupportStatus = "preview"
	PlatformNotCertified PlatformSupportStatus = "not_certified"
	PlatformUnsupported  PlatformSupportStatus = "unsupported"
)

// PlatformSupport includes both the machine-readable state and the reason that
// setup/presentation surfaces show to the operator.
type PlatformSupport struct {
	Status PlatformSupportStatus
	Reason string
}

var builtinConnectorNames = map[string]struct{}{
	"openclaw":    {},
	"zeptoclaw":   {},
	"claudecode":  {},
	"codex":       {},
	"hermes":      {},
	"cursor":      {},
	"devin":       {},
	"copilot":     {},
	"antigravity": {},
	"opencode":    {},
	"amp":         {},
	"kiro":        {},
}

// IsKnownBuiltinConnector reports whether name is reserved by the compiled-in
// connector registry.
func IsKnownBuiltinConnector(name string) bool {
	_, ok := builtinConnectorNames[name]
	return ok
}

var proxyConnectors = map[string]struct{}{
	"openclaw":  {},
	"zeptoclaw": {},
}

// IsProxyConnector reports whether name is one of the proxy/plugin connectors
// (OpenClaw, ZeptoClaw) as opposed to a hook-based connector.
func IsProxyConnector(name string) bool {
	_, ok := proxyConnectors[name]
	return ok
}

// ProxyConnectors returns a copy of the proxy/plugin connector name set.
func ProxyConnectors() map[string]struct{} {
	out := make(map[string]struct{}, len(proxyConnectors))
	for k := range proxyConnectors {
		out[k] = struct{}{}
	}
	return out
}

// WindowsConnectorSupport returns a copy of the Windows connector availability
// table.
func WindowsConnectorSupport() map[string]PlatformSupport {
	out := make(map[string]PlatformSupport, len(windowsConnectorSupport))
	for k, v := range windowsConnectorSupport {
		out[k] = v
	}
	return out
}

// windowsConnectorSupport is the Go source of truth for native Windows
// connector availability. Keep it in exact parity with the Python
// cli/defenseclaw/platform_support.py WINDOWS_CONNECTOR_SUPPORT mapping.
var windowsConnectorSupport = map[string]PlatformSupport{
	"codex": {
		Status: PlatformSupported,
		Reason: "Codex CLI and the DefenseClaw hook entrypoint are supported on native Windows x64.",
	},
	"kiro": {
		Status: PlatformSupported,
		Reason: "Kiro IDE and Kiro CLI share hooks; ACP stdio mediation is supported on native Windows x64 when kiro-cli is present.",
	},
	"claudecode": {
		Status: PlatformSupported,
		Reason: "Claude Code and the DefenseClaw native executable hook entrypoint are supported on native Windows x64.",
	},
	"cursor": {
		Status: PlatformSupported,
		Reason: "Cursor Agent and the DefenseClaw PowerShell hook adapter are supported on native Windows x64.",
	},
	"devin": {
		Status: PlatformSupported,
		Reason: "Native Devin CLI lifecycle hooks are supported on Windows x64 using the pinned 3000.4.25 CLI; cloud Devin, proxy, native OTLP, and managed higher-layer enforcement are not covered.",
	},
	"copilot": {
		Status: PlatformSupported,
		Reason: "The DefenseClaw GitHub Copilot CLI integration is supported on native Windows x64.",
	},
	"antigravity": {
		Status: PlatformSupported,
		Reason: "The Antigravity integration is supported on native Windows x64.",
	},
	"opencode": {
		Status: PlatformSupported,
		Reason: "OpenCode V2 and the DefenseClaw plugin are supported on native Windows x64 using the reviewed @opencode/cli contract.",
	},
	"amp": {
		Status: PlatformSupported,
		Reason: "Amp and the DefenseClaw system policy plugin are supported on native Windows x64.",
	},
	"hermes": {
		Status: PlatformSupported,
		Reason: "Hermes native shell hooks use a direct DefenseClaw executable on native Windows x64; restart any open Hermes session after setup so it loads them.",
	},
	"openclaw": {
		Status: PlatformSupported,
		Reason: "OpenClaw 2026.8.35 or later is supported on native Windows x64 through its native plugin hooks (no guardrail proxy, no model response scan); managed Windows is not in this release.",
	},
	"zeptoclaw": {
		Status: PlatformUnsupported,
		Reason: "ZeptoClaw publishes macOS/Linux builds and its DefenseClaw integration requires the guardrail proxy.",
	},
}

// ConnectorSupportOnOS returns a supported/preview/not-certified/unsupported
// classification with a human-readable reason.
func ConnectorSupportOnOS(name, goos string) PlatformSupport {
	if goos == "windows" {
		if support, ok := windowsConnectorSupport[name]; ok {
			return support
		}
		return PlatformSupport{
			Status: PlatformNotCertified,
			Reason: "This connector has not completed native Windows x64 certification.",
		}
	}
	if name == "opencode" {
		if goos == "linux" || goos == "darwin" {
			return PlatformSupport{Status: PlatformSupported, Reason: "OpenCode V2 and the DefenseClaw plugin are supported on Linux and macOS using the reviewed @opencode/cli contract."}
		}
		return PlatformSupport{Status: PlatformPreview, Reason: "OpenCode V2 has not completed certification on this operating system."}
	}
	return PlatformSupport{
		Status: PlatformSupported,
		Reason: fmt.Sprintf("Connector setup is supported on %s.", goos),
	}
}

var strictHookContractResolution atomic.Bool

// SetStrictHookContractResolution turns exact-range hook contract matching on
// or off for this process.
func SetStrictHookContractResolution(enabled bool) {
	strictHookContractResolution.Store(enabled)
}

// StrictHookContractResolution reports whether this process refuses agent
// versions outside the exact tested range.
func StrictHookContractResolution() bool {
	return strictHookContractResolution.Load()
}

// CodexTOMLSyntaxError is a Codex config.toml syntax error with the 1-based
// line and column the parser stopped at. It unwraps to the parser's error.
type CodexTOMLSyntaxError struct {
	Line, Column int
	Err          error
}

func (e *CodexTOMLSyntaxError) Error() string {
	return fmt.Sprintf("line %d, column %d: %v", e.Line, e.Column, e.Err)
}

func (e *CodexTOMLSyntaxError) Unwrap() error { return e.Err }

// ParseCodexTOML decodes a Codex config.toml document, stripping a UTF-8 BOM
// and wrapping syntax errors with 1-based line and column positions.
func ParseCodexTOML(raw []byte, target interface{}) error {
	err := toml.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), target)
	var decode *toml.DecodeError
	if errors.As(err, &decode) {
		line, column := decode.Position()
		return &CodexTOMLSyntaxError{Line: line, Column: column, Err: err}
	}
	return err
}

var (
	userHomeDirFn           atomic.Pointer[func() string]
	codexConfigPathOverride atomic.Pointer[func() string]
	openReadOnlyFn          atomic.Pointer[func(string) (*os.File, error)]
)

// RegisterUserHomeDir wires connector.userHomeDir so WithUserHomeDir overrides
// apply when internal/gateway/connector is linked.
func RegisterUserHomeDir(fn func() string) {
	userHomeDirFn.Store(&fn)
}

// RegisterCodexConfigPathOverride wires connector.CodexConfigPathOverride.
func RegisterCodexConfigPathOverride(fn func() string) {
	codexConfigPathOverride.Store(&fn)
}

// RegisterOpenReadOnly wires connector.openNativeReadOnly for tests.
func RegisterOpenReadOnly(fn func(string) (*os.File, error)) {
	openReadOnlyFn.Store(&fn)
}

func effectiveUserHomeDir() string {
	if fn := userHomeDirFn.Load(); fn != nil && *fn != nil {
		return (*fn)()
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	return os.Getenv("HOME")
}

func homePath(parts ...string) string {
	home := strings.TrimSpace(effectiveUserHomeDir())
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = strings.TrimSpace(h)
		}
	}
	all := append([]string{home}, parts...)
	return filepath.Join(all...)
}

func codexHomeDir() string {
	home := strings.TrimSpace(os.Getenv("CODEX_HOME"))
	if home == "" {
		home = filepath.Join(strings.TrimSpace(effectiveUserHomeDir()), ".codex")
	}
	if home == "" {
		home = filepath.Join(".", ".codex")
	}
	if home == "~" {
		home = effectiveUserHomeDir()
	} else if strings.HasPrefix(home, "~/") || strings.HasPrefix(home, `~\`) {
		home = filepath.Join(effectiveUserHomeDir(), home[2:])
	}
	if !filepath.IsAbs(home) {
		if absolute, err := filepath.Abs(home); err == nil {
			home = absolute
		}
	}
	return filepath.Clean(home)
}

func codexConfigPath() string {
	if fn := codexConfigPathOverride.Load(); fn != nil && *fn != nil {
		if override := (*fn)(); override != "" {
			return override
		}
	}
	return filepath.Join(codexHomeDir(), "config.toml")
}

func openReadOnly(path string) (*os.File, error) {
	if fn := openReadOnlyFn.Load(); fn != nil && *fn != nil {
		return (*fn)(path)
	}
	return winpath.OpenReadShared(path)
}

func sameStableFile(left, right os.FileInfo) bool {
	return left != nil && right != nil && os.SameFile(left, right) && left.Size() == right.Size() &&
		left.Mode() == right.Mode() && left.ModTime().Equal(right.ModTime())
}

// ReadStableInventoryFile performs a bounded, no-reparse, stable-identity read
// for connector inventory parsers.
func ReadStableInventoryFile(path string, limit int64) ([]byte, bool) {
	if !pathHasNoReparsePoints(path) {
		return nil, false
	}
	before, err := pathidentity.LstatPinned(path)
	if err != nil || before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Size() > limit {
		return nil, false
	}
	file, err := openReadOnly(path)
	if err != nil {
		return nil, false
	}
	opened, statErr := file.Stat()
	body, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	closeErr := file.Close()
	if statErr != nil || readErr != nil || closeErr != nil || !sameStableFile(before, opened) ||
		int64(len(body)) > limit {
		return nil, false
	}
	after, err := os.Lstat(path)
	if err != nil || after.Mode()&os.ModeSymlink != 0 || !after.Mode().IsRegular() ||
		!sameStableFile(opened, after) || !pathHasNoReparsePoints(path) {
		return nil, false
	}
	return body, true
}

const codexMarketplaceMaxBytes = 1 << 20

// CodexPersonalSkillsPath returns the personal skill root. CODEX_HOME does not
// redirect this documented cross-agent location.
func CodexPersonalSkillsPath() string {
	return homePath(".agents", "skills")
}

func codexProjectRootMarkers() []string {
	raw, ok := ReadStableInventoryFile(codexConfigPath(), codexMarketplaceMaxBytes)
	if !ok {
		return []string{".git"}
	}
	var cfg map[string]interface{}
	if err := ParseCodexTOML(raw, &cfg); err != nil {
		return []string{".git"}
	}
	value, ok := cfg["project_root_markers"]
	if !ok {
		return []string{".git"}
	}
	var markers []string
	switch items := value.(type) {
	case []interface{}:
		markers = make([]string, 0, len(items))
		for _, item := range items {
			marker, ok := item.(string)
			if !ok {
				return []string{".git"}
			}
			if marker = strings.TrimSpace(marker); marker != "" {
				markers = append(markers, marker)
			}
		}
	case []string:
		markers = make([]string, 0, len(items))
		for _, marker := range items {
			if marker = strings.TrimSpace(marker); marker != "" {
				markers = append(markers, marker)
			}
		}
	default:
		return []string{".git"}
	}
	return markers
}

// CodexProjectLayerDirs returns discovered project layers from the active
// directory through the root selected by project_root_markers.
func CodexProjectLayerDirs(cwd string) []string {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		return nil
	}
	abs, err := filepath.Abs(cwd)
	if err != nil {
		return []string{filepath.Clean(cwd)}
	}
	abs = filepath.Clean(abs)
	markers := codexProjectRootMarkers()
	if len(markers) == 0 {
		return []string{abs}
	}
	roots := make([]string, 0, 4)
	for dir := abs; ; dir = filepath.Dir(dir) {
		roots = append(roots, dir)
		for _, marker := range markers {
			if _, err := os.Stat(filepath.Join(dir, marker)); err == nil {
				return roots
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return []string{abs}
		}
	}
}

// CodexPluginSourceDirs returns local plugin source directories declared by
// personal and repo marketplaces.
func CodexPluginSourceDirs(cwd string) []string {
	type marketplaceRoot struct {
		path string
		root string
	}
	var marketplaces []marketplaceRoot
	layers := CodexProjectLayerDirs(cwd)
	if len(layers) > 0 {
		repoRoot := layers[len(layers)-1]
		marketplaces = append(marketplaces,
			marketplaceRoot{
				path: filepath.Join(repoRoot, ".agents", "plugins", "marketplace.json"),
				root: repoRoot,
			},
			marketplaceRoot{
				path: filepath.Join(repoRoot, ".claude-plugin", "marketplace.json"),
				root: repoRoot,
			},
		)
	}
	if home := strings.TrimSpace(homePath()); home != "" {
		marketplaces = append(marketplaces, marketplaceRoot{
			path: filepath.Join(home, ".agents", "plugins", "marketplace.json"),
			root: home,
		})
	}

	var out []string
	seen := map[string]bool{}
	for _, marketplace := range marketplaces {
		for _, source := range codexMarketplaceLocalSources(marketplace.path, marketplace.root) {
			key := filepath.Clean(source)
			if runtime.GOOS == "windows" {
				key = strings.ToLower(key)
			}
			if !seen[key] {
				seen[key] = true
				out = append(out, source)
			}
		}
	}
	return out
}

func codexMarketplaceLocalSources(path, root string) []string {
	raw, ok := ReadStableInventoryFile(path, codexMarketplaceMaxBytes)
	if !ok {
		return nil
	}
	var catalog struct {
		Plugins []struct {
			Source json.RawMessage `json:"source"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal(raw, &catalog); err != nil {
		return nil
	}
	var out []string
	for _, plugin := range catalog.Plugins {
		var sourcePath string
		if err := json.Unmarshal(plugin.Source, &sourcePath); err != nil {
			var source struct {
				Kind string `json:"source"`
				Path string `json:"path"`
			}
			if err := json.Unmarshal(plugin.Source, &source); err != nil ||
				strings.TrimSpace(source.Kind) != "local" {
				continue
			}
			sourcePath = source.Path
		}
		if resolved, ok := codexResolveMarketplaceSource(root, sourcePath); ok {
			out = append(out, resolved)
		}
	}
	return out
}

func codexResolveMarketplaceSource(root, source string) (string, bool) {
	source = strings.TrimSpace(source)
	if !strings.HasPrefix(source, "./") {
		return "", false
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	targetAbs, err := filepath.Abs(filepath.Join(rootAbs, filepath.FromSlash(strings.TrimPrefix(source, "./"))))
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(rootAbs, targetAbs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	if validateNoReparsePathPlatform(targetAbs) != nil {
		return "", false
	}
	for current := targetAbs; ; current = filepath.Dir(current) {
		info, statErr := os.Lstat(current)
		if statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", false
		}
		if statErr != nil && !os.IsNotExist(statErr) {
			return "", false
		}
		if sameCodexInventoryPath(current, rootAbs) {
			break
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", false
		}
	}
	return filepath.Clean(targetAbs), true
}

func sameCodexInventoryPath(left, right string) bool {
	left = filepath.Clean(left)
	right = filepath.Clean(right)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(left, right)
	}
	return left == right
}
