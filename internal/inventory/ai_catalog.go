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

package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/inventory/aicatalog"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

const (
	defaultMaxSignaturePacks = 64
	defaultMaxSignatureBytes = 1024 * 1024
)

// AISignatureComponent is re-exported from internal/inventory/aicatalog.
type AISignatureComponent = aicatalog.AISignatureComponent

// AISignature is re-exported from internal/inventory/aicatalog.
type AISignature = aicatalog.AISignature

// AgentKindForSignature is re-exported from internal/inventory/aicatalog.
func AgentKindForSignature(sig AISignature) string {
	return aicatalog.AgentKindForSignature(sig)
}

// LoadAISignatures returns the embedded catalog after basic validation.
func LoadAISignatures() ([]AISignature, error) {
	return aicatalog.LoadAISignatures()
}

// AISignatureLoadOptions controls runtime catalog merging. The embedded
// catalog is always loaded first, followed by the configured pack paths and
// globs (ai_discovery.signature_packs, the only operator source since
// config_version 9) and optional workspace-local packs.
type AISignatureLoadOptions struct {
	// DataDir is the data directory whose signature-packs/*.json the Secure
	// Client profile still loads (issue #1092).
	DataDir        string
	SignaturePacks []string
	// PackDigests pins pack files by path (ai_discovery.signature_pack_digests).
	PackDigests map[string]string
	// RequireDigests refuses a pack without a pin (managed standalone).
	RequireDigests           bool
	AllowWorkspaceSignatures bool
	ScanRoots                []string
	DisabledSignatureIDs     []string
	HomeDir                  string
	WorkingDir               string
	MaxPacks                 int
	MaxPackBytes             int64
	// SecureClient loads the embedded catalog as 1.0.0 shipped it
	// (secureClientSignatures).
	SecureClient bool
}

// LoadAISignaturesForConfig loads the embedded catalog plus any configured
// operator packs. It is used by the sidecar so CLI/TUI config edits take
// effect on restart without rebuilding DefenseClaw.
func LoadAISignaturesForConfig(cfg *config.Config) ([]AISignature, error) {
	if cfg == nil {
		return LoadAISignatures()
	}
	home, _ := platformDiscoveryHomeDir()
	wd, _ := os.Getwd()
	dataDir := ""
	if cfg.SecureClientIntegration() {
		dataDir = cfg.DataDir
	}
	return LoadAISignaturesWithOptions(AISignatureLoadOptions{
		DataDir:                  dataDir,
		SignaturePacks:           append([]string{}, cfg.AIDiscovery.SignaturePacks...),
		PackDigests:              cfg.AIDiscovery.SignaturePackDigests,
		RequireDigests:           cfg.StandaloneEnterprise(),
		AllowWorkspaceSignatures: WorkspaceSignaturesAllowed(cfg),
		ScanRoots:                append([]string{}, cfg.AIDiscovery.ScanRoots...),
		DisabledSignatureIDs:     append([]string{}, cfg.AIDiscovery.DisabledSignatureIDs...),
		HomeDir:                  home,
		WorkingDir:               wd,
		SecureClient:             cfg.SecureClientIntegration(),
	})
}

// CheckSignaturePackPins refuses, on a managed standalone host, a configured
// signature pack file that the loader would skip: it does not match its pin in
// ai_discovery.signature_pack_digests, or it has none. The loader only logs
// the skip, so without this check an apply accepts a config whose pack never
// loads (GAP-0173). A pack file that is not there yet is not a pin problem.
func CheckSignaturePackPins(cfg *config.Config) error {
	if cfg == nil || !cfg.StandaloneEnterprise() {
		return nil
	}
	home, _ := platformDiscoveryHomeDir()
	packs, err := signaturePackPaths(AISignatureLoadOptions{SignaturePacks: cfg.AIDiscovery.SignaturePacks, HomeDir: home})
	if err != nil {
		return nil // reported when the catalog loads
	}
	pins := pinnedDigests(cfg.AIDiscovery.SignaturePackDigests, home, !cfg.SecureClientIntegration())
	for _, pack := range packs {
		raw, err := readAISignaturePackBytes(pack, defaultMaxSignatureBytes)
		if err != nil {
			continue
		}
		if refusal := pinRefusal(pins[signaturePinPath(pack, !cfg.SecureClientIntegration())], raw, true); refusal != "" {
			return &config.V8SemanticError{
				Path:     "$.ai_discovery.signature_pack_digests",
				Summary:  "signature pack " + pack + " would not load: " + refusal,
				Expected: "a sha256:<hex> digest of the pack file, keyed by its path",
				Action:   "pin the file's current digest (sha256sum), or restore the pack the pin was taken from",
			}
		}
	}
	return nil
}

// SignaturePackEntry resolves one ai_discovery.signature_packs entry the way
// the loader does (a ~ path, a directory of *.json, a glob). files are the
// pack files it names now (a plain path stays listed while the file is not
// there yet); watchDirs are the folders a new pack would appear in, none for
// an entry that names one file. A glob with wildcards in its folders
// (/packs/*/pack.json) is watched at its last folder without one and at
// every folder its wildcards match now (SignaturePackWildcardDirs), so a new
// matching folder, and then the pack in it, reloads the catalog (GAP-0858).
func SignaturePackEntry(entry string) (files []string, watchDirs []string) {
	home, _ := platformDiscoveryHomeDir()
	files, _ = expandSignaturePackCandidate(entry, home)
	expanded := expandHome(entry, home)
	if info, err := os.Stat(expanded); err == nil && info.IsDir() {
		return files, []string{filepath.Clean(expanded)}
	}
	if hasGlobMeta(expanded) {
		if dir := filepath.Dir(expanded); !hasGlobMeta(dir) {
			return files, []string{filepath.Clean(dir)}
		}
		return files, signaturePackGlobDirs(expanded)
	}
	if len(files) == 0 && expanded != "" {
		files = []string{expanded}
	}
	return files, nil
}

// maxSignaturePackWatchDirs bounds the folders one glob entry is watched at.
const maxSignaturePackWatchDirs = 256

// SignaturePackWildcardDirs are the folders the wildcards in the folder part
// of a glob entry match now, without its fixed base folder: they change when
// a matching folder is created or removed, which the generation digest
// records so the watch follows the new folder. Empty for every other entry.
func SignaturePackWildcardDirs(entry string) []string {
	home, _ := platformDiscoveryHomeDir()
	expanded := expandHome(entry, home)
	if !hasGlobMeta(filepath.Dir(expanded)) {
		return nil
	}
	if dirs := signaturePackGlobDirs(expanded); len(dirs) > 1 {
		return dirs[1:]
	}
	return nil
}

// signaturePackGlobDirs returns the last folder of pattern's folder part
// before its first wildcard, then the folders each wildcard level matches,
// at most maxSignaturePackWatchDirs in all.
func signaturePackGlobDirs(pattern string) []string {
	dir := filepath.Clean(filepath.Dir(pattern))
	sep := string(filepath.Separator)
	volume := filepath.VolumeName(dir)
	rest := dir[len(volume):]
	base := volume
	if strings.HasPrefix(rest, sep) {
		base += sep
	}
	parts := strings.Split(strings.Trim(rest, sep), sep)
	i := 0
	for ; i < len(parts) && !hasGlobMeta(parts[i]); i++ {
		base = filepath.Join(base, parts[i])
	}
	if base == "" || !filepath.IsAbs(base) {
		return nil
	}
	out := []string{filepath.Clean(base)}
	level := out
	for ; i < len(parts) && len(level) > 0; i++ {
		var next []string
		for _, parent := range level {
			if hasGlobMeta(parent) {
				continue // a matched name with wildcard characters cannot be globbed below
			}
			matches, err := filepath.Glob(filepath.Join(parent, parts[i]))
			if err != nil {
				return out
			}
			for _, match := range matches {
				if info, err := os.Stat(match); err == nil && info.IsDir() {
					next = append(next, filepath.Clean(match))
				}
			}
		}
		out = append(out, next...)
		if len(out) >= maxSignaturePackWatchDirs {
			return out[:maxSignaturePackWatchDirs]
		}
		level = next
	}
	return out
}

// Signature data added to the embedded catalog after 1.0.0. The Secure Client
// profile keeps the catalog of 1.0.0 (issue #1092), so secureClientSignatures
// removes it there.
var (
	postReleaseSignatureIDs = map[string]bool{"jetbrains-ai": true}
	postReleaseExtensionIDs = map[string]string{"codex": "openai.chatgpt", "claudecode": "anthropic.claude-code"}
)

// secureClientSignatures returns the embedded catalog as 1.0.0 shipped it:
// without the signatures and VS Code extension ids added since, and without
// the JetBrains, Zed and Vim plugin ids, which only the IDE inventory reads.
func secureClientSignatures(base []AISignature) []AISignature {
	out := make([]AISignature, 0, len(base))
	for _, sig := range base {
		if postReleaseSignatureIDs[sig.ID] {
			continue
		}
		if added := postReleaseExtensionIDs[sig.ID]; added != "" {
			sig.ExtensionIDs = slices.DeleteFunc(slices.Clone(sig.ExtensionIDs), func(id string) bool { return id == added })
		}
		sig.JetBrainsPluginIDs, sig.ZedExtensionIDs, sig.VimPlugins = nil, nil, nil
		out = append(out, sig)
	}
	return out
}

// LoadAISignaturesWithOptions merges all configured catalog sources and
// rejects duplicates or malformed packs before discovery starts.
func LoadAISignaturesWithOptions(opts AISignatureLoadOptions) ([]AISignature, error) {
	base, err := LoadAISignatures()
	if err != nil {
		return nil, err
	}
	if opts.SecureClient {
		base = secureClientSignatures(base)
	}
	disabled := normalizedSignatureIDSet(opts.DisabledSignatureIDs)
	merged := make([]AISignature, 0, len(base))
	seen := map[string]string{}
	for _, sig := range base {
		if disabled[sig.ID] {
			continue
		}
		merged = append(merged, sig)
		seen[sig.ID] = "builtin"
	}

	packs, err := signaturePackPaths(opts)
	if err != nil {
		return nil, err
	}
	maxPacks := opts.MaxPacks
	if maxPacks <= 0 {
		maxPacks = defaultMaxSignaturePacks
	}
	if len(packs) > maxPacks {
		return nil, fmt.Errorf("ai signature catalog: too many signature packs (%d > %d)", len(packs), maxPacks)
	}
	maxBytes := opts.MaxPackBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxSignatureBytes
	}
	pins := pinnedDigests(opts.PackDigests, opts.HomeDir, !opts.SecureClient)
	for _, packPath := range packs {
		raw, err := readAISignaturePackBytes(packPath, maxBytes)
		if err != nil {
			return nil, err
		}
		if refusal := pinRefusal(pins[signaturePinPath(packPath, !opts.SecureClient)], raw, opts.RequireDigests); refusal != "" {
			// A pack that is not the one the administrator pinned is not
			// loaded; the rest of the catalog still is.
			fmt.Fprintf(os.Stderr, "[ai-discovery] signature pack %s not loaded: %s\n", packPath, refusal)
			continue
		}
		sigs, err := parseAISignatureCatalog(packPath, raw)
		if err != nil {
			return nil, err
		}
		for _, sig := range sigs {
			if disabled[sig.ID] {
				continue
			}
			if prev := seen[sig.ID]; prev != "" {
				// This ID was introduced in the 1.0 builtin catalog. An older
				// operator pack with the same ID keeps its configured signature.
				if sig.ID != "jetbrains-ai" || prev != "builtin" || opts.SecureClient {
					return nil, fmt.Errorf("ai signature catalog: duplicate id %q in %s (already defined in %s)", sig.ID, packPath, prev)
				}
				for i := range merged {
					if merged[i].ID == sig.ID {
						merged[i] = sig
						break
					}
				}
				seen[sig.ID] = packPath
				continue
			}
			merged = append(merged, sig)
			seen[sig.ID] = packPath
		}
	}
	return merged, nil
}

func parseAISignatureCatalog(source string, raw []byte) ([]AISignature, error) {
	return aicatalog.ParseAISignatureCatalog(source, raw)
}

// pinnedDigests keys ai_discovery.signature_pack_digests by resolved path
// outside Secure Client. Secure Client keeps the legacy cleaned-path lookup.
func pinnedDigests(pins map[string]string, home string, resolve bool) map[string]string {
	out := make(map[string]string, len(pins))
	for path, digest := range pins {
		path = strings.TrimSpace(path)
		if strings.HasPrefix(path, "~/") && home != "" {
			path = filepath.Join(home, path[2:])
		}
		out[signaturePinPath(path, resolve)] = strings.ToLower(strings.TrimSpace(digest))
	}
	return out
}

// signaturePinPath matches Python Path.resolve for existing pack files and
// relative keys, including symlinked directories.
func signaturePinPath(path string, resolve bool) string {
	path = filepath.Clean(path)
	if !resolve {
		return path
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	if real, err := winpath.EvalLinks(abs); err == nil {
		return real
	}
	return abs
}

// pinRefusal is why raw may not load under the pinned digest want ("" when
// it may): a pin that does not match, or no pin where one is required.
func pinRefusal(want string, raw []byte, required bool) string {
	if want == "" {
		if required {
			return "a managed device loads only packs pinned in ai_discovery.signature_pack_digests"
		}
		return ""
	}
	sum := sha256.Sum256(raw)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != want {
		return "its digest " + got + " does not match the pinned " + want
	}
	return ""
}

func readAISignaturePackBytes(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("ai signature catalog: stat %s: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("ai signature catalog: %s is a directory", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("ai signature catalog: %s exceeds %d bytes", path, maxBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("ai signature catalog: read %s: %w", path, err)
	}
	return raw, nil
}

type signaturePackCandidate struct {
	path     string
	required bool
}

// WorkspaceSignaturesAllowed is ai_discovery.allow_workspace_signatures,
// forced off on a managed standalone host: a workspace pack is
// user-controlled input, and there the administrator config is the policy.
func WorkspaceSignaturesAllowed(cfg *config.Config) bool {
	return cfg != nil && cfg.AIDiscovery.AllowWorkspaceSignatures && !cfg.StandaloneEnterprise()
}

func signaturePackPaths(opts AISignatureLoadOptions) ([]string, error) {
	var candidates []signaturePackCandidate
	if opts.DataDir != "" {
		candidates = append(candidates, signaturePackCandidate{
			path: filepath.Join(opts.DataDir, "signature-packs", "*.json"),
		})
	}
	for _, p := range opts.SignaturePacks {
		candidates = append(candidates, signaturePackCandidate{path: p, required: true})
	}
	if opts.AllowWorkspaceSignatures {
		for _, root := range workspaceSignatureRoots(opts) {
			candidates = append(candidates, signaturePackCandidate{
				path: filepath.Join(root, ".defenseclaw", "ai-signatures.json"),
			})
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, candidate := range candidates {
		paths, err := expandSignaturePackCandidate(candidate.path, opts.HomeDir)
		if err != nil {
			return nil, err
		}
		if len(paths) == 0 && candidate.required {
			if opts.SecureClient {
				return nil, fmt.Errorf("ai signature catalog: signature pack path matched nothing: %s", candidate.path)
			}
			// A configured pack whose file is gone is left out, like one
			// that fails its pin: the rest of the catalog, and every other
			// key of the configuration generation, still applies (GAP-0232).
			// doctor and config set name it.
			fmt.Fprintf(os.Stderr, "[ai-discovery] signature pack %s not loaded: the path matches no file\n", candidate.path)
			continue
		}
		for _, p := range paths {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func workspaceSignatureRoots(opts AISignatureLoadOptions) []string {
	roots := append([]string{}, opts.ScanRoots...)
	if opts.WorkingDir != "" {
		roots = append(roots, opts.WorkingDir)
	}
	seen := map[string]bool{}
	var out []string
	for _, root := range roots {
		root = expandHome(root, opts.HomeDir)
		if root == "" {
			continue
		}
		abs, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		if !seen[abs] {
			seen[abs] = true
			out = append(out, abs)
		}
	}
	return out
}

func expandSignaturePackCandidate(pattern, home string) ([]string, error) {
	pattern = expandHome(pattern, home)
	if pattern == "" {
		return nil, nil
	}
	if info, err := os.Stat(pattern); err == nil && info.IsDir() {
		pattern = filepath.Join(pattern, "*.json")
	}
	if hasGlobMeta(pattern) {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return nil, fmt.Errorf("ai signature catalog: bad signature pack glob %s: %w", pattern, err)
		}
		return readableJSONFiles(matches), nil
	}
	if _, err := os.Stat(pattern); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("ai signature catalog: stat %s: %w", pattern, err)
	}
	return []string{pattern}, nil
}

func readableJSONFiles(paths []string) []string {
	var out []string
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		if strings.EqualFold(filepath.Ext(path), ".json") {
			out = append(out, path)
		}
	}
	return out
}

func expandHome(path, home string) string {
	path = strings.TrimSpace(path)
	if path == "" || path == "~" {
		if path == "~" {
			return home
		}
		return ""
	}
	if strings.HasPrefix(path, "~/") {
		if home == "" {
			if h, err := platformDiscoveryHomeDir(); err == nil {
				home = h
			}
		}
		if home != "" {
			return filepath.Join(home, strings.TrimPrefix(path, "~/"))
		}
	}
	return path
}

func hasGlobMeta(path string) bool {
	return strings.ContainsAny(path, "*?[")
}

func normalizedSignatureIDSet(ids []string) map[string]bool {
	out := map[string]bool{}
	for _, id := range ids {
		if normalized := normalizeAIID(id); normalized != "" {
			out[normalized] = true
		}
	}
	return out
}

func normalizeAISignature(sig *AISignature) {
	aicatalog.NormalizeAISignature(sig)
}

func validateAISignature(sig AISignature) error {
	return aicatalog.ValidateAISignature(sig)
}

func normalizeAIID(value string) string {
	return aicatalog.NormalizeAIID(value)
}

func normalizeAICategory(value string) string {
	return aicatalog.NormalizeAICategory(value)
}
