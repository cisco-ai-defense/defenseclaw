// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

const maxSkillPluginCacheEntries = 4096

// skillScanPluginCurrent checks the exact registration captured at discovery.
// It ignores unrelated plugin changes and never opens another skill's files.
// Its receiver is the immutable profile from skillScanPackageContext.
func (s *ContinuousDiscoveryService) skillScanPluginCurrent(plugin *installedPlugin) bool {
	if plugin == nil {
		return true
	}
	switch plugin.signature {
	case "claudecode":
		var registry claudePluginRegistry
		registryPath := filepath.Join(plugin.agentDir, "plugins", "installed_plugins.json")
		if json.Unmarshal(s.readSkillScanPluginConfig(registryPath), &registry) != nil {
			return false
		}
		for _, install := range claudePluginInstalls(registry.Plugins[plugin.id]) {
			if filepath.Clean(install.InstallPath) == plugin.dir && install.Version == plugin.version {
				return true
			}
		}
		return false
	case "codex":
		var config codexPluginConfig
		configPath := filepath.Join(plugin.agentDir, "config.toml")
		data := s.readSkillScanPluginConfig(configPath)
		if data == nil || toml.Unmarshal(data, &config) != nil {
			return false
		}
		_, registered := config.Plugins[plugin.id]
		return registered && s.currentPluginCacheDirectory(plugin.dir, "")
	default:
		return plugin.cacheMarker == "" || s.currentPluginCacheDirectory(plugin.dir, plugin.cacheMarker)
	}
}

func (s *ContinuousDiscoveryService) readSkillScanPluginConfig(path string) []byte {
	parentPath, name := filepath.Dir(path), filepath.Base(path)
	trust := s.skillFolderTrust(path)
	parent, resolved, err := s.openSkillScanPluginParent(parentPath, trust)
	if err != nil {
		return nil
	}
	defer parent.Close()
	if !trust(parent, resolved) {
		return nil
	}
	file, err := safefile.OpenRegularChildNoFollow(parent, name)
	if err != nil {
		return nil
	}
	defer file.Close()
	if !trust(file, filepath.Join(resolved, name)) {
		return nil
	}
	_, data, _, err := safefile.HashOpenedRegularFileBoundedCapture(file, maxPluginRegistryBytes, maxPluginRegistryBytes)
	if err != nil {
		return nil
	}
	currentParent, currentPath, err := s.openSkillScanPluginParent(parentPath, trust)
	if err != nil {
		return nil
	}
	defer currentParent.Close()
	if !sameOpenedSkillFile(parent, currentParent) || !trust(currentParent, currentPath) {
		return nil
	}
	current, err := safefile.OpenRegularChildNoFollow(currentParent, name)
	if err != nil {
		return nil
	}
	defer current.Close()
	if !sameOpenedSkillFile(file, current) || !trust(current, filepath.Join(currentPath, name)) {
		return nil
	}
	return data
}

// openSkillScanPluginParent mirrors skill discovery's owner-trusted per-user
// ancestor lookup. A managed read never resolves links.
func (s *ContinuousDiscoveryService) openSkillScanPluginParent(path string, trust func(*os.File, string) bool) (*os.File, string, error) {
	if s.opts.ManagedEnterprise {
		dir, err := safefile.OpenDirectoryNoFollow(path)
		return dir, path, err
	}
	return safefile.OpenDirectoryResolved(path, trust)
}

// currentPluginCacheDirectory mirrors newestChildDir's ordering while
// bounding the cache listing and rejecting linked revisions or replacements.
func (s *ContinuousDiscoveryService) currentPluginCacheDirectory(path, marker string) bool {
	cachePath := filepath.Dir(path)
	trust := s.skillFolderTrust(path)
	cache, resolved, err := s.openSkillScanPluginParent(cachePath, trust)
	if err != nil {
		return false
	}
	defer cache.Close()
	if !trust(cache, resolved) {
		return false
	}
	version := filepath.Base(path)
	dir, err := safefile.OpenDirectoryChildNoFollow(cache, version)
	if err != nil {
		return false
	}
	defer dir.Close()
	info, err := cachedPluginVersionStat(dir, marker)
	if err != nil || info == nil || info.ModTime().UnixNano() <= 0 {
		return false
	}
	entries, err := cache.ReadDir(maxSkillPluginCacheEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > maxSkillPluginCacheEntries {
		return false
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || name == version || strings.HasPrefix(name, ".") {
			continue
		}
		candidate, err := safefile.OpenDirectoryChildNoFollow(cache, name)
		if err != nil {
			return false
		}
		other, err := cachedPluginVersionStat(candidate, marker)
		_ = candidate.Close()
		if err != nil {
			return false
		}
		if other != nil && (other.ModTime().After(info.ModTime()) || other.ModTime().Equal(info.ModTime()) && name < version) {
			return false
		}
	}
	currentCache, currentPath, err := s.openSkillScanPluginParent(cachePath, trust)
	if err != nil {
		return false
	}
	defer currentCache.Close()
	if !sameOpenedSkillFile(cache, currentCache) || !trust(currentCache, currentPath) {
		return false
	}
	current, err := safefile.OpenDirectoryChildNoFollow(currentCache, version)
	if err != nil {
		return false
	}
	defer current.Close()
	currentInfo, err := cachedPluginVersionStat(current, marker)
	return err == nil && currentInfo != nil && os.SameFile(info, currentInfo)
}

// cachedPluginVersionStat returns nil for an incomplete cache revision.
func cachedPluginVersionStat(dir *os.File, marker string) (os.FileInfo, error) {
	if marker != "" {
		_, regular, err := safefile.RegularChildSize(dir, marker)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil || !regular {
			return nil, err
		}
	}
	return dir.Stat()
}
