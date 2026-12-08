// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/assetfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/managed/mcpasuser"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
	"github.com/defenseclaw/defenseclaw/internal/watcher"
)

// enrolledWatchPollInterval is how often a managed gateway re-reads the
// enrolled users and their connector folders.
var enrolledWatchPollInterval = 30 * time.Second

// watcherUsesEnrolledUserDirs reports a standalone managed Windows gateway.
// Its own home is the service profile, which holds no skill or plugin, so
// its install watcher watches every enrolled user's connector folders, the
// set a per-user gateway watches for its user (GAP-0132). The enumerator
// grants the gateway service read access to those folders
// (connector.ComponentDirsForHome, GAP-0913); on Linux and
// macOS the service account has no such access, and the Secure Client
// profile is never standalone.
func watcherUsesEnrolledUserDirs(cfg *config.Config) bool {
	return runtime.GOOS == "windows" && cfg != nil && cfg.StandaloneEnterprise() && !cfg.SecureClientIntegration()
}

// serviceHomeDir is the gateway account's own profile.
func serviceHomeDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home
}

// enrolledWatchSet is what a managed gateway watches for its enrolled users.
type enrolledWatchSet struct {
	skillDirs  []string
	pluginDirs []string
	// skippedProfiles counts the enrolled skill and plugin folders inside
	// user profiles, which the LocalSystem gateway does not watch, and the
	// local MCP servers of an enrolled row without an account SID, which
	// cannot start as their user.
	skippedProfiles int
	// roots maps each watched folder to the connector that owns it.
	roots map[string]string
	// consumers lists every enrolled connector that loads each root, even
	// when several connectors share one watched folder.
	consumers []watcher.RootConsumer
	// connectors names each enrolled connector, once, even when it has no
	// folder to watch: it still depends on any explicit gateway.watcher dir.
	connectors []string
	// mcp is every enrolled user's MCP servers, tagged with the connector
	// and the user home.
	mcp []config.MCPServerEntry
	// live is what the running watcher reads; the poller refreshes it.
	live *enrolledMCPServers
	// owners names the account of each enrolled home (GAP-0575).
	owners []watcher.AssetOwner
	// denied holds, lowercased, the watched folders the gateway could not
	// stat. They stay watched, but are in dirsKey, so the poll restarts the
	// watcher once the enumerator grants access, and readable leaves them
	// out, so that watcher admits what they hold (GAP-0913).
	denied map[string]bool
	// mcpUnreadable holds, by mcpUnreadableKey, the enrolled users whose
	// Claude Code state (GAP-0829) or Kiro mcp.json (GAP-1468) the hook
	// enumerator could not read.
	mcpUnreadable map[string]enterprisehooks.ClaudeStateUnreadable
}

// scanAssetOwners names the account of each enrolled home of the watch set
// the gateway resolved last, so the scan API's rows name the user whose
// folder held a scanned asset, as the watcher's do (GAP-0575).
var scanAssetOwners atomic.Pointer[[]watcher.AssetOwner]

func publishScanAssetOwners(owners []watcher.AssetOwner) {
	copied := append([]watcher.AssetOwner(nil), owners...)
	scanAssetOwners.Store(&copied)
}

// mcpUnreadableKey is the key of a connector and an enrolled home.
func mcpUnreadableKey(connector, home string) string {
	return connector + "|" + strings.ToLower(filepath.Clean(home))
}

// mcpStatesUnreadable is mcpUnreadable of the enrolled watch set the gateway
// resolved last. The hook refuses those users' MCP tool calls of that
// connector: the gateway cannot see their servers, so it cannot admit them,
// and a changed server would run unscanned (GAP-0829, GAP-1468).
var mcpStatesUnreadable atomic.Pointer[map[string]enterprisehooks.ClaudeStateUnreadable]

func publishMCPStatesUnreadable(states map[string]enterprisehooks.ClaudeStateUnreadable) {
	mcpStatesUnreadable.Store(&states)
}

// mcpStateUnreadableFor returns the unreadable MCP server state of the
// connector for the enrolled user whose home is home.
func mcpStateUnreadableFor(connector, home string) (enterprisehooks.ClaudeStateUnreadable, bool) {
	states := mcpStatesUnreadable.Load()
	if states == nil || strings.TrimSpace(home) == "" {
		return enterprisehooks.ClaudeStateUnreadable{}, false
	}
	state, ok := (*states)[mcpUnreadableKey(connector, home)]
	return state, ok
}

// readable returns dirs without the folders the gateway could not stat.
func (e enrolledWatchSet) readable(dirs []string) []string {
	out := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		if !e.denied[strings.ToLower(dir)] {
			out = append(out, dir)
		}
	}
	return out
}

// enrolledMCPServers is the MCP server list a running watcher reads.
type enrolledMCPServers struct {
	mu      sync.RWMutex
	entries []config.MCPServerEntry
}

func (m *enrolledMCPServers) list() ([]config.MCPServerEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]config.MCPServerEntry(nil), m.entries...), nil
}

func (m *enrolledMCPServers) set(entries []config.MCPServerEntry) {
	m.mu.Lock()
	m.entries = append([]config.MCPServerEntry(nil), entries...)
	m.mu.Unlock()
}

func (e enrolledWatchSet) dirsKey() string {
	parts := make([]string, 0, len(e.roots)+len(e.skillDirs)+len(e.pluginDirs)+len(e.consumers))
	if e.skippedProfiles > 0 {
		parts = append(parts, fmt.Sprintf("skipped:%d", e.skippedProfiles))
	}
	for root, name := range e.roots {
		parts = append(parts, strings.ToLower(root)+"="+name)
	}
	for _, consumer := range e.consumers {
		parts = append(parts, consumer.Kind+":"+strings.ToLower(consumer.Path)+"="+consumer.Connector)
	}
	for _, dir := range e.skillDirs {
		parts = append(parts, "s:"+strings.ToLower(dir))
	}
	for _, dir := range e.pluginDirs {
		parts = append(parts, "p:"+strings.ToLower(dir))
	}
	for dir := range e.denied {
		parts = append(parts, "d:"+dir)
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

// mcpKey changes only when a server changes: the entries are sorted, as
// the Codex reader lists them in map order, which asked for a rescan on
// almost every poll.
func (e enrolledWatchSet) mcpKey() string {
	entries := append([]config.MCPServerEntry(nil), e.mcp...)
	sort.SliceStable(entries, func(i, j int) bool {
		return watcher.MCPEventPath(entries[i]) < watcher.MCPEventPath(entries[j])
	})
	raw, _ := json.Marshal(entries)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// newEnrolledWatchRoots returns the folders in dirs that the previous
// watcher of this process did not watch, and remembers dirs for the next.
// The first watcher of a process gets none: at gateway start the root
// markers decide what the startup rescan admits.
func (s *Sidecar) newEnrolledWatchRoots(dirs []string) []string {
	var added []string
	next := make(map[string]struct{}, len(dirs))
	for _, dir := range dirs {
		key := strings.ToLower(filepath.Clean(dir))
		next[key] = struct{}{}
		if _, seen := s.enrolledWatchRoots[key]; !seen && s.enrolledWatchRoots != nil {
			added = append(added, dir)
		}
	}
	s.enrolledWatchRoots = next
	return added
}

// resolveEnrolledWatchSet lists, for every user the hook guardian protects,
// the existing skill and plugin folders of that user's connector and the
// user's MCP servers. The folders are the connector's ComponentTargets for
// the gateway's own home, moved under the user's home; folders outside a
// home and folders that do not exist yet are left out (the watcher never
// creates folders in a user's profile; the next poll picks up new ones).
func resolveEnrolledWatchSet(cfg *config.Config, reg *connector.Registry, wcfg config.GatewayWatcherConfig, serviceHome string) enrolledWatchSet {
	return resolveEnrolledWatchSetWithStat(cfg, reg, wcfg, serviceHome, os.Stat)
}

func resolveEnrolledWatchSetWithStat(cfg *config.Config, reg *connector.Registry, wcfg config.GatewayWatcherConfig, serviceHome string, stat func(string) (os.FileInfo, error)) enrolledWatchSet {
	set := enrolledWatchSet{
		roots: map[string]string{}, live: &enrolledMCPServers{}, denied: map[string]bool{},
		mcpUnreadable: map[string]enterprisehooks.ClaudeStateUnreadable{},
	}
	defer func() { set.live.set(set.mcp) }()
	if cfg == nil || reg == nil || strings.TrimSpace(serviceHome) == "" {
		return set
	}
	authorization, _ := readManagedGuardianAuthorization(cfg.DataDir)
	if authorization == nil {
		return set
	}
	seenSkill := map[string]bool{}
	seenPlugin := map[string]bool{}
	seenMCP := map[string]bool{}
	type userConnector struct {
		home, connector, sid string
		// inProfile marks a home inside a user profile: the LocalSystem
		// gateway reads nothing there. Its skill and plugin folders are not
		// watched; its MCP servers come from the enumerator record and are
		// scanned as the user (#1164).
		inProfile bool
	}
	var targets []userConnector
	ownedHomes := map[string]bool{}
	for _, target := range authorization.ProtectedTargets {
		home := strings.TrimSpace(target.UserHome)
		if home == "" && target.Result != nil {
			home = strings.TrimSpace(target.Result.UserHome)
		}
		name := managedGuardianTargetConnector(target)
		if !target.OK || home == "" || name == "" || !filepath.IsAbs(home) {
			continue
		}
		inProfile := managed.RequireWindowsGatewayPathOutsideUserProfiles(home) != nil
		targets = append(targets, userConnector{filepath.Clean(home), name, strings.TrimSpace(target.SID), inProfile})
		if key := strings.ToLower(filepath.Clean(home)); !ownedHomes[key] {
			ownedHomes[key] = true
			owner := watcher.AssetOwner{Home: filepath.Clean(home), Name: strings.TrimSpace(target.User)}
			if sid := strings.TrimSpace(target.SID); sid != "" {
				owner.ID, owner.IDKind = sid, useridentity.KindWindowsSID
			}
			set.owners = append(set.owners, owner)
		}
	}
	// A folder several connectors list (Amp and OpenCode also read Claude
	// Code's ~/.claude/skills) belongs to the connector that owns its layout,
	// so the watcher applies that connector's rules (Claude Code's skills
	// and plugin cache, Hermes categories): owners claim first.
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].home != targets[j].home {
			return targets[i].home < targets[j].home
		}
		if pi, pj := enrolledRootPrecedence(targets[i].connector), enrolledRootPrecedence(targets[j].connector); pi != pj {
			return pi < pj
		}
		return targets[i].connector < targets[j].connector
	})
	for _, target := range targets {
		conn, ok := reg.Get(target.connector)
		if !ok {
			continue
		}
		if !slices.Contains(set.connectors, target.connector) {
			set.connectors = append(set.connectors, target.connector)
		}
		skillDirs, pluginDirs := connector.ComponentDirsForHome(conn, serviceHome, target.home)
		add := func(dirs []string, seen map[string]bool, out *[]string, kind string) {
			for _, userDir := range dirs {
				if managed.RequireWindowsGatewayPathOutsideUserProfiles(userDir) != nil {
					set.skippedProfiles++
					continue
				}
				key := strings.ToLower(userDir)
				if seen[key] {
					set.consumers = append(set.consumers, watcher.RootConsumer{Kind: kind, Path: userDir, Connector: target.connector})
					continue
				}
				info, err := stat(userDir)
				if errors.Is(err, os.ErrNotExist) || (err == nil && !info.IsDir()) {
					continue
				}
				if err != nil {
					fmt.Fprintf(os.Stderr, "[watcher] cannot stat enrolled directory %s: %v\n", userDir, err)
					set.denied[key] = true
				}
				seen[key] = true
				*out = append(*out, userDir)
				set.consumers = append(set.consumers, watcher.RootConsumer{Kind: kind, Path: userDir, Connector: target.connector})
				if _, owned := set.roots[userDir]; !owned {
					set.roots[userDir] = target.connector
				}
			}
		}
		if wcfg.Skill.Enabled {
			add(skillDirs, seenSkill, &set.skillDirs, "skill")
		}
		if wcfg.Plugin.Enabled {
			add(pluginDirs, seenPlugin, &set.pluginDirs, "plugin")
		}
		// A server is the user's and the connector's: another user's (or
		// connector's) server with the same name is admitted on its own.
		var entries []config.MCPServerEntry
		if !target.inProfile {
			// A Codex plugin that could not be read leaves the list partial,
			// as a spool record with an incomplete note does on Windows: the
			// servers that were read are admitted, the user's calls are not
			// refused, and inventory marks the connector incomplete
			// (readMCPServersUnderHomeForOSWithStatus).
			var partial error
			entries, partial = config.ReadUserMCPServersForHome(target.connector, target.home)
			if partial != nil {
				fmt.Fprintf(os.Stderr, "[watcher] %s MCP servers of %s are incomplete: %v\n", target.connector, target.home, partial)
			}
		}
		// The service cannot read these files of an enrolled user; the
		// enumerator publishes their servers (GAP-0424, GAP-1468). A record
		// it could not write or a file it could not read is recorded, not
		// taken for an empty list. A connector published for inventory only
		// is not admitted.
		if spoolDir := enrolledMCPSpoolDir(cfg, target.connector); spoolDir != "" && mcpasuser.PublishedConnector(target.connector) {
			servers, unreadable := enrolledSpoolMCPServers(spoolDir, target.connector, target.sid)
			entries = append(entries, servers...)
			if unreadable != nil {
				unreadable.Home = target.home
				set.mcpUnreadable[mcpUnreadableKey(target.connector, target.home)] = *unreadable
			}
		}
		for _, entry := range entries {
			entry.Home = target.home
			// An enrolled user's server never runs with the gateway's
			// rights: a local one starts as the user through the hook
			// enumerator, which starts only what it published, so any
			// other is refused there and blocked (#1164).
			entry.RunAsSID = target.sid
			if target.sid == "" {
				if entry.Command != "" && entry.URL == "" {
					set.skippedProfiles++
					continue
				}
				if !gatewayMCPEntryOutsideProfiles(entry) {
					set.skippedProfiles++
					continue
				}
			}
			key := watcher.MCPEventPath(entry)
			if entry.Name == "" || entry.Bundled || seenMCP[key] || !config.WatcherAdmitsMCPServer(entry) {
				continue
			}
			seenMCP[key] = true
			set.mcp = append(set.mcp, entry)
		}
	}
	return set
}

// gatewayMCPEntryOutsideProfiles checks filesystem locations passed from a
// watcher MCP entry to the scanner child. URLs and bare command names are
// not filesystem paths.
func gatewayMCPEntryOutsideProfiles(entry config.MCPServerEntry) bool {
	for _, path := range []string{entry.Home, entry.Project, entry.Source, entry.Command} {
		if filepath.IsAbs(path) && managed.RequireWindowsGatewayPathOutsideUserProfiles(path) != nil {
			return false
		}
	}
	cwd := entry.CWD
	if cwd != "" && !filepath.IsAbs(cwd) {
		base := entry.Project
		if base == "" {
			base = entry.Home
		}
		if base != "" {
			cwd = filepath.Join(base, cwd)
		}
	}
	return cwd == "" || managed.RequireWindowsGatewayPathOutsideUserProfiles(cwd) == nil
}

// enrolledMCPSpoolDir is the folder where the enumerator publishes the MCP
// servers of the connector enrolled users, or "" for a connector it does not
// publish (mcpasuser.PublishedConnectors). The service account reads nothing
// in a profile: ~/.claude.json holds the Claude Code user-scope and
// local-scope servers (GAP-0424), the guardian protects
// ~/.kiro/settings/mcp.json (GAP-1468), and Codex keeps its servers in
// config.toml under ~/.codex or CODEX_HOME (GAP-0686).
func enrolledMCPSpoolDir(cfg *config.Config, connectorName string) string {
	return enterprisehooks.MCPSpoolDir(managed.HookGuardianAuthorizationDir(cfg.DataDir), connectorName)
}

// enrolledSpoolMCPServers are the MCP servers the enumerator published in
// dir for the account sid. The marker is set when the enumerator could not
// read the user file either (GAP-0829). The enumerator publishes a record
// for every user it enrolls for the connector, an empty one when the user
// has no file, so a missing record is unreadable state too: the publication
// failed and the gateway does not know that user's servers (GAP-1298).
func enrolledSpoolMCPServers(dir, connectorName, sid string) ([]config.MCPServerEntry, *enterprisehooks.ClaudeStateUnreadable) {
	servers, unreadable, _ := enrolledSpoolMCPRecord(dir, connectorName, sid)
	return servers, unreadable
}

func enrolledSpoolMCPRecord(dir, connectorName, sid string) ([]config.MCPServerEntry, *enterprisehooks.ClaudeStateUnreadable, enterprisehooks.MCPSpoolPublication) {
	servers, unreadable, publication, err := enterprisehooks.ReadMCPSpoolRecord(dir, sid, connectorName, validateManagedGuardianAuthorization)
	if err != nil {
		reason := err.Error()
		if errors.Is(err, os.ErrNotExist) {
			reason = "MCP spool record missing"
		}
		return nil, &enterprisehooks.ClaudeStateUnreadable{
			Path:   filepath.Join(dir, strings.ToUpper(strings.TrimSpace(sid))+".json"),
			Reason: reason,
		}, enterprisehooks.MCPSpoolPublication{}
	}
	return servers, unreadable, publication
}

// enrolledSpoolMCPServersWhole reads sid's record in dir and reports whether
// it may be taken for the whole inventory. The enumerator writes the
// incomplete note before a partial record and removes it only after a full
// record replaces that one, so the note is checked on both sides of the read.
// Publishes between those checks (a partial one, then a full one) would
// still pass the partial record off as whole, so the record's generation is
// read before the first check and after the second and must not change. The
// record is not held open across the checks: the enumerator publishes by
// renaming a new record over it, which an open handle would refuse on
// Windows. A record an older enumerator wrote has no generation; it is read
// again instead and must be the same file with the same bytes.
func enrolledSpoolMCPServersWhole(dir, connectorName, sid string) ([]config.MCPServerEntry, *enterprisehooks.ClaudeStateUnreadable, bool) {
	generation, versioned, generationErr := enrolledSpoolMCPGeneration(dir, sid)
	incompleteBefore := enrolledSpoolMCPIncomplete(dir, sid)
	servers, unreadable, publication := enrolledSpoolMCPRecord(dir, connectorName, sid)
	if unreadable != nil {
		return servers, unreadable, false
	}
	if generationErr != nil || incompleteBefore || enrolledSpoolMCPIncomplete(dir, sid) {
		return servers, nil, false
	}
	generationAgain, versionedAgain, err := enrolledSpoolMCPGeneration(dir, sid)
	if versioned || versionedAgain || err != nil {
		return servers, nil, err == nil && versioned && versionedAgain && generationAgain == generation
	}
	_, again, publicationAgain := enrolledSpoolMCPRecord(dir, connectorName, sid)
	return servers, nil, again == nil && publication.Same(publicationAgain)
}

// enrolledSpoolMCPGeneration is the generation of sid's record in dir; ok is
// false for a record an older enumerator wrote without one.
func enrolledSpoolMCPGeneration(dir, sid string) (generation uint64, ok bool, err error) {
	return enterprisehooks.ReadMCPSpoolGeneration(dir, sid, validateManagedGuardianAuthorization)
}

// enrolledSpoolMCPIncomplete reports whether the enumerator published only
// part of sid's servers in dir (a Codex plugin it could not read). The
// servers it did publish stay admitted; inventory keeps the rows of the
// rest. A note that cannot be read or trusted counts as incomplete. Tests
// replace it.
var enrolledSpoolMCPIncomplete = func(dir, sid string) bool {
	note, err := enterprisehooks.ReadMCPSpoolIncomplete(dir, sid, validateManagedGuardianAuthorization)
	return err != nil || note != nil
}

// EnrolledWatchRoot is a skill or plugin folder a managed Windows gateway
// watches for an enrolled user, with that user's profile and SID.
type EnrolledWatchRoot struct {
	Dir, Home, SID string
}

// EnrolledWatchRoots lists the folders a managed Windows gateway watches for
// its enrolled users, as its watcher resolves them. The hook guardian removes
// a quarantined source only inside one of them (GAP-0202).
func EnrolledWatchRoots(cfg *config.Config) []EnrolledWatchRoot {
	if !watcherUsesEnrolledUserDirs(cfg) {
		return nil
	}
	set := resolveEnrolledWatchSet(cfg, connector.NewDefaultRegistry(), cfg.Gateway.Watcher, serviceHomeDir())
	authorization, _ := readManagedGuardianAuthorization(cfg.DataDir)
	if authorization == nil {
		return nil
	}
	var roots []EnrolledWatchRoot
	for dir := range set.roots {
		for _, target := range authorization.ProtectedTargets {
			home := strings.TrimSpace(target.UserHome)
			if home == "" && target.Result != nil {
				home = strings.TrimSpace(target.Result.UserHome)
			}
			if target.OK && strings.TrimSpace(target.SID) != "" && filepath.IsAbs(home) {
				if _, ok := connector.RebaseUnderHome(dir, home, home); ok {
					roots = append(roots, EnrolledWatchRoot{Dir: dir, Home: filepath.Clean(home), SID: strings.TrimSpace(target.SID)})
					break
				}
			}
		}
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i].Dir < roots[j].Dir })
	return roots
}

// EnrolledProjectSkillRoot returns the project skill folder that path is or
// lies in for a user enrolled on a managed Windows gateway: a folder an
// enrolled connector of that user loads project skills from
// (assetfacts.ProjectSkillDirs), in a project inside the user's home,
// compared lexically (insideHome). The hook guardian lets the gateway read
// one, and removes a quarantined skill from one, as that user after it
// checked that no link leads to it; the gateway watches one that a hook of
// that user registered (GAP-1356).
func EnrolledProjectSkillRoot(cfg *config.Config, path string) (EnrolledWatchRoot, bool) {
	if !watcherUsesEnrolledUserDirs(cfg) {
		return EnrolledWatchRoot{}, false
	}
	authorization, _ := readManagedGuardianAuthorization(cfg.DataDir)
	if authorization == nil {
		return EnrolledWatchRoot{}, false
	}
	return enrolledProjectSkillRootIn(authorization, path)
}

func enrolledProjectSkillRootIn(authorization *managedGuardianAuthorization, path string) (EnrolledWatchRoot, bool) {
	path = strings.TrimSpace(path)
	type enrolledHome struct {
		home, sid  string
		connectors []string
	}
	// The innermost enrolled home that holds path owns it.
	var owner *enrolledHome
	for _, target := range authorization.ProtectedTargets {
		home := strings.TrimSpace(target.UserHome)
		if home == "" && target.Result != nil {
			home = strings.TrimSpace(target.Result.UserHome)
		}
		sid := strings.TrimSpace(target.SID)
		if !target.OK || sid == "" || !filepath.IsAbs(home) || !insideHome(home, path) {
			continue
		}
		home = filepath.Clean(home)
		switch {
		case owner == nil || len(home) > len(owner.home):
			owner = &enrolledHome{home: home, sid: sid}
		case projectRootKey(home) != projectRootKey(owner.home):
			continue
		}
		owner.connectors = append(owner.connectors, managedGuardianTargetConnector(target))
	}
	if owner == nil {
		return EnrolledWatchRoot{}, false
	}
	for dir := filepath.Clean(path); insideHome(owner.home, dir); dir = filepath.Dir(dir) {
		project := filepath.Dir(filepath.Dir(dir))
		if !insideHome(owner.home, project) {
			break
		}
		for _, name := range owner.connectors {
			for _, rel := range assetfacts.ProjectSkillDirs(name) {
				if projectRootKey(filepath.Join(project, rel)) != projectRootKey(dir) {
					continue
				}
				// Spelled from the enrolled home, so the guardian's walk
				// from the folder up to the home meets it.
				if inHome, err := filepath.Rel(owner.home, dir); err == nil {
					dir = filepath.Join(owner.home, inHome)
				}
				return EnrolledWatchRoot{Dir: dir, Home: owner.home, SID: owner.sid}, true
			}
		}
	}
	return EnrolledWatchRoot{}, false
}

// enrolledRootPrecedence orders the connectors whose folder layout the
// watcher interprets itself ahead of the ones that only share a folder.
func enrolledRootPrecedence(connectorName string) int {
	switch connectorName {
	case "claudecode":
		return 0
	case "codex":
		return 1
	case "hermes":
		return 2
	default:
		return 3
	}
}

// addProjectRoots adds the project skill folders the watcher watches to the
// set's roots, each owned by the connector that reported it.
func (e *enrolledWatchSet) addProjectRoots(roots []projectSkillRoot) {
	for _, root := range roots {
		e.consumers = append(e.consumers, watcher.RootConsumer{Kind: "skill", Path: root.Path, Connector: root.Connector})
		if e.roots == nil {
			e.roots = map[string]string{}
		}
		if _, owned := e.roots[root.Path]; !owned {
			e.roots[root.Path] = root.Connector
		}
	}
}

// pollEnrolledWatchSet re-reads the enrolled watch set until ctx ends. A
// changed folder set closes changed (the watcher restarts on it); a changed
// MCP server list asks the running watcher for a rescan. projectRoots are
// the project skill folders the running watcher added to current: the
// re-read set gets them too, or every poll would see a changed set and
// restart the watcher (GAP-1349). A new project folder restarts the watcher
// through its own signal.
func (s *Sidecar) pollEnrolledWatchSet(ctx context.Context, reg *connector.Registry, wcfg config.GatewayWatcherConfig, current enrolledWatchSet, projectRoots []projectSkillRoot, w *watcher.InstallWatcher, changed chan struct{}) {
	ticker := time.NewTicker(enrolledWatchPollInterval)
	defer ticker.Stop()
	dirs, mcp := current.dirsKey(), current.mcpKey()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			next := resolveEnrolledWatchSet(s.currentConfig(), reg, wcfg, serviceHomeDir())
			next.addProjectRoots(projectRoots)
			publishMCPStatesUnreadable(next.mcpUnreadable)
			if next.dirsKey() != dirs {
				close(changed)
				return
			}
			if key := next.mcpKey(); key != mcp {
				mcp = key
				current.live.set(next.mcp)
				if w != nil {
					// Admit a server the user added within this poll, not
					// after the running rescan cycle: every server without a
					// baseline, so a second user adding a server named like
					// another user is admitted too (GAP-0254).
					w.DiscoverAddedMCPServers()
					w.RequestRescan()
				}
			}
		}
	}
}
