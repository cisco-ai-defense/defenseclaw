// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/legacyconnector"
)

// AgentInstall is one install of a supported coding agent that a managed
// full scan found, with its literal path. The gateway groups the observations
// by product for AI Defense 2.0. The discovery report itself does not serialize
// this field because the path can name a user's home.
type AgentInstall struct {
	// Connector is the supported connector of the agent's signature.
	Connector   string
	SignatureID string
	// Kind is the detector that found it: binary, application or
	// editor_extension.
	Kind string
	// Path is the literal path found: a binary on PATH or in an agent bin
	// folder, an application bundle, or an editor extension folder. It is
	// never resolved through links.
	Path string
	// Display is the privacy-reduced location (installLocation): "~/rel"
	// under a scanned home, else an absolute system path, else "".
	Display string
	// Vendor is the catalog vendor of the signature.
	Vendor string
	// Version is optional evidence tied to this exact installation.
	Version string
}

// SetAgentInstallCollection installs the gate that decides, on each full
// managed scan, whether the scan lists agent installs
// (AIDiscoveryReport.AgentInstalls). nil, the default, lists none.
func (s *ContinuousDiscoveryService) SetAgentInstallCollection(on func() bool) {
	if s == nil {
		return
	}
	s.managedInventoryEmitMu.Lock()
	s.agentInstallsOn = on
	s.managedInventoryEmitMu.Unlock()
}

// RequestAgentInstallScan queues a full scan on the running discovery worker
// when collection is enabled by a config reload. A pending full scan already
// covers the request. A service that has yet to run uses its startup scan.
func (s *ContinuousDiscoveryService) RequestAgentInstallScan() {
	s.lifecycleMu.Lock()
	running := s.lifecycleState == aiDiscoveryRunning
	s.lifecycleMu.Unlock()
	if running {
		select {
		case s.triggers <- nil:
		default:
		}
	}
}

func (s *ContinuousDiscoveryService) agentInstallCollectionOn() bool {
	if s == nil || !s.opts.ManagedEnterprise || s.sandbox != nil {
		return false
	}
	s.managedInventoryEmitMu.RLock()
	on := s.agentInstallsOn
	s.managedInventoryEmitMu.RUnlock()
	return on != nil && on()
}

// collectAgentInstalls lists every install of a catalog agent with a
// supported connector: its binaries on PATH and in each scanned home's and
// the machine's agent bin folders (as detectBinaries finds them), its macOS
// application bundles, and its editor extension folders. Paths retain their
// discovered spelling. The collector can read app bundle version metadata.
func (s *ContinuousDiscoveryService) collectAgentInstalls() ([]AgentInstall, bool) {
	var out []AgentInstall
	complete := true
	seen := map[string]bool{}
	add := func(sig AISignature, kind, path string) {
		if !filepath.IsAbs(path) {
			return
		}
		// Preserve the discovered spelling so IdFab can match the path to AVC.
		key := sig.SupportedConnector + "\x00" + path
		if seen[key] {
			return
		}
		seen[key] = true
		install := AgentInstall{
			Connector: sig.SupportedConnector, SignatureID: sig.ID, Kind: kind, Path: path,
			Display: s.installLocation(path), Vendor: sig.Vendor,
		}
		if kind == "application" && runtime.GOOS == "darwin" {
			install.Version = claudeDesktopBundleVersion(path)
		}
		out = append(out, install)
	}
	for _, sig := range s.catalog {
		if strings.TrimSpace(sig.SupportedConnector) == "" {
			continue
		}
		for _, bin := range sig.BinaryNames {
			path, lookupErr := s.lookPathForInventory(bin)
			complete = complete && !binaryLookupIncomplete(lookupErr)
			if path != "" && !errors.Is(lookupErr, exec.ErrDot) {
				add(sig, "binary", path)
			}
			if s.sandbox == nil {
				// LookPath skips unreadable PATH entries. Check the entries it
				// could have searched before selecting a binary.
				_, pathErr := lookPathInDirs(bin, filepath.SplitList(os.Getenv("PATH")))
				complete = complete && !binaryLookupIncomplete(pathErr)
			}
			installs, installErr := s.agentInstalls(bin)
			complete = complete && installErr == nil
			for _, path := range installs {
				add(sig, "binary", path)
			}
		}
		if runtime.GOOS == "darwin" {
			paths, readable := s.applicationBundles(sig.ApplicationNames)
			complete = complete && readable
			for _, path := range paths {
				add(sig, "application", path)
			}
		}
		extensionIDs := sig.ExtensionIDs
		if extra := s.agentInstallExtensions[sig.ID]; extra != "" && sig.SupportedConnector == sig.ID {
			extensionIDs = append(slices.Clone(extensionIDs), extra)
		}
		paths, readable := s.editorExtensionFolders(extensionIDs)
		complete = complete && readable
		for _, path := range paths {
			add(sig, "editor_extension", path)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Connector != out[j].Connector {
			return out[i].Connector < out[j].Connector
		}
		return out[i].Path < out[j].Path
	})
	return out, complete
}

// applicationBundles lists the macOS .app bundles in /Applications and each
// scanned home's Applications folder whose name matches one of names.
func (s *ContinuousDiscoveryService) applicationBundles(names []string) ([]string, bool) {
	if len(names) == 0 {
		return nil, true
	}
	roots := []string{"/Applications"}
	for _, home := range s.homesToScan() {
		roots = append(roots, filepath.Join(home, "Applications"))
	}
	var out []string
	complete := true
	for _, root := range roots {
		children, err := os.ReadDir(root)
		if err != nil {
			complete = complete && errors.Is(err, fs.ErrNotExist)
			continue
		}
		for _, child := range children {
			name := child.Name()
			if !child.IsDir() || !strings.HasSuffix(strings.ToLower(name), ".app") {
				continue
			}
			for _, want := range names {
				// The match detectApplications applies to the same names.
				if want = strings.ToLower(strings.TrimSpace(want)); want != "" && applicationNameMatches(strings.ToLower(name), want) {
					out = append(out, filepath.Join(root, name))
					break
				}
			}
		}
	}
	return out, complete
}

// editorExtensionFolders lists the editor extension folders, in each
// scanned home's VS Code family extensions folders, whose extension id is
// one of ids.
func (s *ContinuousDiscoveryService) editorExtensionFolders(ids []string) ([]string, bool) {
	if len(ids) == 0 {
		return nil, true
	}
	var out []string
	complete := true
	for _, home := range s.homesToScan() {
		for _, editor := range []string{".vscode", ".vscode-insiders", ".vscode-oss", ".vscode-server", ".vscode-server-insiders", ".vscodium", ".cursor", ".cursor-server", legacyconnector.InventoryDotDirs[0]} {
			root := filepath.Join(home, editor, "extensions")
			children, err := os.ReadDir(root)
			if err != nil {
				complete = complete && errors.Is(err, fs.ErrNotExist)
				continue
			}
			for _, child := range children {
				if !child.IsDir() {
					continue
				}
				entry := strings.ToLower(child.Name())
				for _, id := range ids {
					if editorExtensionNameMatches(entry, id) {
						out = append(out, filepath.Join(root, child.Name()))
						break
					}
				}
			}
		}
	}
	return out, complete
}
