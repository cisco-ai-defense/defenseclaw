// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"archive/zip"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

var (
	// ErrSkillScanPackageUnavailable means the discovered skill can no longer
	// be read safely as the requested version or exceeds discovery's size
	// limits. Ownership and link metadata failures remain retryable.
	ErrSkillScanPackageUnavailable = errors.New("skill version unavailable for packaging")
	// ErrSkillScanPackageUnsupported means the skill cannot be represented
	// safely as a single-skill archive.
	ErrSkillScanPackageUnsupported = errors.New("skill cannot be packaged as a single skill")
)

type skillScanSourceKey struct {
	pathHash    string
	contentHash string
}

type skillScanSource struct {
	folder string
	plugin *installedPlugin
}

// rememberSkillScanSource is called with skillFactsMu held. The path remains
// local even when the corresponding inventory record uses only a path hash.
func (s *ContinuousDiscoveryService) rememberSkillScanSource(folder, identity string, facts AISkillFacts, plugin *installedPlugin) {
	if !s.opts.TrackSkillScanSources || facts.ManifestHash == "" {
		return
	}
	folder = filepath.Clean(folder)
	if !filepath.IsAbs(folder) || filepath.VolumeName(folder) != "" && strings.HasPrefix(folder, "\\\\") {
		return
	}
	if s.skillScanSources == nil {
		s.skillScanSources = make(map[skillScanSourceKey]skillScanSource)
	}
	key := skillScanSourceKey{pathHash: hashPath(identity), contentHash: facts.ContentHash}
	if _, exists := s.skillScanSources[key]; exists || len(s.skillScanSources) < maxSkillManifestFolders {
		s.skillScanSources[key] = skillScanSource{folder: folder, plugin: plugin}
	}
}

// BuildSkillScanPackage builds a deterministic ZIP of a skill from the last
// local discovery. pathHash and expectedHash come from the same skill evidence.
// The archive is returned only when the bounded reads reproduce that version.
// Versioned plugin skills also require a current installation.
// Callers must authorize any upload of the returned bytes.
func (s *ContinuousDiscoveryService) BuildSkillScanPackage(pathHash, expectedHash string) ([]byte, error) {
	if s.opts.DisableSkillContentHashes || !s.opts.TrackSkillScanSources {
		return nil, ErrSkillScanPackageUnavailable
	}
	source, profile, ok := s.skillScanPackageContext(pathHash, expectedHash)
	if !ok || !profile.skillScanPluginCurrent(source.plugin) {
		return nil, ErrSkillScanPackageUnavailable
	}
	folder := source.folder
	trusted := profile.skillFolderTrust(folder)
	opened := folder
	var root *os.File
	var err error
	if source.plugin != nil && profile.opts.ManagedEnterprise {
		root, err = safefile.OpenDirectoryNoFollow(folder)
	} else {
		root, opened, _, err = openSkillFolder(folder, trusted)
	}
	if err != nil {
		return nil, ErrSkillScanPackageUnavailable
	}
	defer root.Close()
	if !trusted(root, opened) {
		return nil, ErrSkillScanPackageUnavailable
	}
	archive := skillScanArchive{root: root, names: make(map[string]struct{})}
	walk := skillHashWalk{limit: maxSkillBytes, root: opened, trusted: trusted, archive: &archive}
	if err := walk.readDir(root, "", 0); err != nil {
		if errors.Is(err, ErrSkillScanPackageUnsupported) {
			return nil, ErrSkillScanPackageUnsupported
		}
		return nil, ErrSkillScanPackageUnavailable
	}
	if archive.manifestName == "" {
		return nil, ErrSkillScanPackageUnsupported
	}
	if walk.contentHash() != expectedHash {
		return nil, ErrSkillScanPackageUnavailable
	}

	sort.Slice(archive.files, func(i, j int) bool {
		return archive.files[i].name < archive.files[j].name
	})
	var buffer bytes.Buffer
	buffer.Grow(int(walk.consumed))
	writer := zip.NewWriter(&buffer)
	if archive.manifestName != "SKILL.md" {
		// The scanner requires SKILL.md. Preserve the original ASCII casing
		// so the service can independently reproduce the discovery digest.
		if err := writer.SetComment("defenseclaw-manifest-name:" + archive.manifestName); err != nil {
			return nil, ErrSkillScanPackageUnsupported
		}
	}
	archiveTime := time.Date(1980, time.January, 1, 0, 0, 0, 0, time.UTC)
	for _, file := range archive.files {
		// Store omits compressor-dependent bytes. The fixed timestamp
		// keeps each ZIP header independent of filesystem metadata.
		out, err := writer.CreateHeader(&zip.FileHeader{Name: file.name, Method: zip.Store, Modified: archiveTime})
		if err != nil {
			return nil, ErrSkillScanPackageUnsupported
		}
		if _, err := out.Write(file.body); err != nil {
			return nil, ErrSkillScanPackageUnsupported
		}
	}
	if err := writer.Close(); err != nil {
		return nil, ErrSkillScanPackageUnsupported
	}
	if !profile.skillScanPluginCurrent(source.plugin) {
		return nil, ErrSkillScanPackageUnavailable
	}
	return buffer.Bytes(), nil
}

// skillScanPackageContext captures the source and the profile state together,
// using discovery's scanMu -> skillFactsMu lock order. The private service
// holds only immutable trust inputs, including Windows profile owner records.
// Filesystem and plugin checks use it after releasing both discovery locks.
func (s *ContinuousDiscoveryService) skillScanPackageContext(pathHash, expectedHash string) (skillScanSource, *ContinuousDiscoveryService, bool) {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	profile := &ContinuousDiscoveryService{opts: AIDiscoveryOptions{
		HomeDir:           s.opts.HomeDir,
		HomeDirs:          append([]string(nil), s.opts.HomeDirs...),
		homeOwners:        append([]discoveryHomeOwner(nil), s.opts.homeOwners...),
		ManagedEnterprise: s.opts.ManagedEnterprise,
	}}
	s.skillFactsMu.Lock()
	defer s.skillFactsMu.Unlock()
	source, ok := s.skillScanSources[skillScanSourceKey{pathHash: pathHash, contentHash: expectedHash}]
	return source, profile, ok
}

type skillScanFile struct {
	name string
	body []byte
}

type skillScanArchive struct {
	root         *os.File
	names        map[string]struct{}
	manifestName string
	files        []skillScanFile
}

func (archive *skillScanArchive) acceptEntry(rel string, entry fs.DirEntry) error {
	if !fs.ValidPath(rel) || rel == "." || len(rel) > 1024 || strings.ContainsAny(rel, "\\:") ||
		!utf8.ValidString(rel) || containsUnicodeControl(rel) || strings.EqualFold(path.Base(rel), ".git") {
		return ErrSkillScanPackageUnsupported
	}
	key := strings.ToLower(rel)
	if _, exists := archive.names[key]; exists {
		return ErrSkillScanPackageUnsupported
	}
	archive.names[key] = struct{}{}
	if entry.IsDir() {
		if strings.EqualFold(rel, "SKILL.md") {
			return ErrSkillScanPackageUnsupported
		}
		return nil
	}
	if !entry.Type().IsRegular() {
		return ErrSkillScanPackageUnsupported
	}
	if strings.EqualFold(path.Base(rel), "SKILL.md") {
		if archive.manifestName != "" || strings.Contains(rel, "/") || !validSkillScanManifestName(rel) {
			return ErrSkillScanPackageUnsupported
		}
		archive.manifestName = rel
	}
	return nil
}

func validSkillScanManifestName(name string) bool {
	const canonical = "skill.md"
	if len(name) != len(canonical) {
		return false
	}
	for i := range len(canonical) {
		b := name[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != canonical[i] {
			return false
		}
	}
	return true
}

func (archive *skillScanArchive) addFile(rel string, data []byte) {
	// The cloud ZIP reader requires the uppercase basename. The discovery
	// digest still uses the actual filename so a local rename changes it.
	if strings.EqualFold(rel, "SKILL.md") {
		rel = "SKILL.md"
	}
	archive.files = append(archive.files, skillScanFile{name: rel, body: data})
}
