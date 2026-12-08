// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed/mcpasuser"
)

// ClaudeMCPSpoolDirName is the folder, beside the identity spool, where the
// managed Windows enumerator publishes the Claude Code MCP servers of each
// enrolled user. Claude Code keeps user-scope and local-scope servers in
// ~/.claude.json, in the profile root, and replaces that file on every save,
// so a read grant for the gateway service account would not last: the
// enumerator, which runs as LocalSystem, reads it and publishes the servers
// where the gateway can read them (GAP-0424).
const ClaudeMCPSpoolDirName = "claude-mcp"

// KiroMCPSpoolDirName is the folder, beside ClaudeMCPSpoolDirName, where the
// managed Windows enumerator publishes the Kiro user MCP servers
// (~/.kiro/settings/mcp.json) of each user it enrolls for Kiro, in the same
// record format. The guardian keeps .kiro at its protected DACL for such a
// user and the inventory grant leaves it alone, so the gateway service cannot
// read the file; the enumerator reads it as LocalSystem (GAP-1468).
const KiroMCPSpoolDirName = "kiro-mcp"

// CodexMCPSpoolDirName is the folder, beside ClaudeMCPSpoolDirName, where the
// managed Windows enumerator publishes, in the same record format, the Codex
// user MCP servers of each user it enrolls for Codex: config.toml under
// ~/.codex and under the account persistent CODEX_HOME. The gateway service
// reads nothing in a profile, so without the record it admitted none of
// these servers and refused none of their tool calls (GAP-0686).
const CodexMCPSpoolDirName = "codex-mcp"

// CursorMCPSpoolDirName is the folder, beside ClaudeMCPSpoolDirName, where the
// managed Windows enumerator publishes, in the same record format, the Cursor
// MCP servers of each user it enrolls for Cursor: ~/.cursor/mcp.json and the
// plugins under ~/.cursor/plugins/cache. Without it a Secure Client gateway,
// which reads nothing in a profile, sent no Cursor MCP inventory.
const CursorMCPSpoolDirName = "cursor-mcp"

// ClaudeMCPSpoolRecordVersion is the record format version.
const ClaudeMCPSpoolRecordVersion = 1

const maxClaudeMCPSpoolRecordBytes = 4 << 20

// ClaudeMCPProjectSkip records one project whose path the enumerator refused.
type ClaudeMCPProjectSkip struct {
	Project string `json:"project"`
	Reason  string `json:"reason"`
}

// ClaudeMCPProjectSkips is a status-only sidecar beside an account's inventory.
type ClaudeMCPProjectSkips struct {
	Key      string                 `json:"key"`
	User     string                 `json:"user,omitempty"`
	Home     string                 `json:"home"`
	Projects []ClaudeMCPProjectSkip `json:"projects"`
	Omitted  int                    `json:"omitted,omitempty"`
}

// Account names the enrolled account in a status warning.
func (s ClaudeMCPProjectSkips) Account() string {
	if strings.TrimSpace(s.User) != "" {
		return s.User
	}
	return s.Home
}

// ClaudeMCPSpoolServer is one server of a record and the project folder
// whose local scope or .mcp.json lists it (empty for the user scope).
type ClaudeMCPSpoolServer struct {
	Server  config.MCPServerEntry `json:"server"`
	Project string                `json:"project,omitempty"`
	// WorkDir and WorkDirRefused are only read, so a record a 1.0.2
	// enumerator wrote still parses while an upgrade replaces it; nothing
	// uses them. The enumerator now checks a server's folder as the user
	// when it starts the server for a scan (#1164). Remove in 1.1.
	WorkDir        string `json:"work_dir,omitempty"`
	WorkDirRefused string `json:"work_dir_refused,omitempty"`
}

// ClaudeMCPSpoolRecord lists the Claude Code MCP servers of one account.
type ClaudeMCPSpoolRecord struct {
	Version int `json:"version"`
	// Key is the SID of the account; it must match the file name.
	Key     string                 `json:"key"`
	Servers []ClaudeMCPSpoolServer `json:"servers"`
	// Unreadable is set when the enumerator could not read or parse the
	// account's Claude Code state; Servers is then empty.
	Unreadable *ClaudeStateUnreadable `json:"unreadable,omitempty"`
}

// ClaudeStateUnreadable is an enrolled account whose Claude Code state
// (~/.claude.json) the enumerator could not read or parse. Its servers are
// unknown, so none of them can be admitted: the gateway refuses that
// account's Claude Code MCP tool calls and status names the account and the
// file until it can be read again (GAP-0829).
type ClaudeStateUnreadable struct {
	User   string `json:"user,omitempty"`
	Home   string `json:"home"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
	// SignedOut is set when the file could not be read because the account
	// is not signed in: its projects are read as the user, with the user's
	// session token. The refusals then say so, not that the file is
	// unreadable (GAP-0643).
	SignedOut bool `json:"signed_out,omitempty"`
}

// Blocked is why the account's MCP servers of the connector label are
// blocked, for status and the gateway's refusal.
func (u ClaudeStateUnreadable) Blocked(label string) string {
	if u.SignedOut {
		return fmt.Sprintf("the %s MCP servers of %s are blocked: %s is not signed in, so the hook enumerator cannot read "+
			"%s as them; they are scanned again once they sign in", label, u.Account(), u.Account(), u.Path)
	}
	return fmt.Sprintf("the %s MCP servers of %s are blocked: the hook enumerator could not read %s (%s); "+
		"give SYSTEM read access to the file again or repair the file so it parses", label, u.Account(), u.Path, u.Reason)
}

// NotCurrent is the status warning for an account whose MCP servers of the
// connector label are published for inventory only: the inventory is not
// current, and no tool call is refused for it.
func (u ClaudeStateUnreadable) NotCurrent(label string) string {
	if u.SignedOut {
		return fmt.Sprintf("the %s MCP server inventory of %s is not current: %s is not signed in, so the hook enumerator cannot read "+
			"%s as them; it is read again once they sign in", label, u.Account(), u.Account(), u.Path)
	}
	return fmt.Sprintf("the %s MCP server inventory of %s is not current: the hook enumerator could not read %s (%s); "+
		"give SYSTEM read access to the file again or repair the file so it parses", label, u.Account(), u.Path, u.Reason)
}

// Account is how status and the refusal name the account.
func (u ClaudeStateUnreadable) Account() string {
	if strings.TrimSpace(u.User) != "" {
		return u.User
	}
	return u.Home
}

// MCPSpoolRecordError is the failure to publish the record of one enrolled
// account and connector; the other records of the folder were published.
type MCPSpoolRecordError struct {
	Connector, SID, Home string
	Err                  error
}

func (e *MCPSpoolRecordError) Error() string { return e.Err.Error() }

func (e *MCPSpoolRecordError) Unwrap() error { return e.Err }

// MCPSpoolRecordFailures splits the error of an MCP spool publication into
// the records it could not publish. whole reports a failure that is not one
// record's (the folder itself could not be written): none of the
// connector's records can then be taken as current, and neither can they
// when an error names no record.
func MCPSpoolRecordFailures(err error) (records []*MCPSpoolRecordError, whole bool) {
	var walk func(error)
	walk = func(err error) {
		switch typed := err.(type) {
		case nil:
		case *MCPSpoolRecordError:
			records = append(records, typed)
		case interface{ Unwrap() []error }:
			for _, inner := range typed.Unwrap() {
				walk(inner)
			}
		default:
			whole = true
		}
	}
	walk(err)
	if err != nil && len(records) == 0 {
		whole = true
	}
	return records, whole
}

// MCPSpoolDir is the folder below the hook guardian authorization folder
// where the enumerator publishes the MCP servers of connector, "" for a
// connector it does not publish (mcpasuser.PublishedConnectors).
func MCPSpoolDir(authorizationDir, connector string) string {
	published, ok := mcpasuser.LookupPublished(connector)
	if !ok || strings.TrimSpace(authorizationDir) == "" {
		return ""
	}
	return filepath.Join(authorizationDir, published.SpoolDir)
}

// ClaudeMCPSpoolDir is the Claude Code spool folder below the hook guardian
// authorization folder.
func ClaudeMCPSpoolDir(authorizationDir string) string {
	return MCPSpoolDir(authorizationDir, "claudecode")
}

// KiroMCPSpoolDir is the Kiro spool folder below the hook guardian
// authorization folder.
func KiroMCPSpoolDir(authorizationDir string) string {
	return MCPSpoolDir(authorizationDir, "kiro")
}

// MarshalClaudeMCPSpoolRecord serializes the record of sid for servers.
func MarshalClaudeMCPSpoolRecord(sid string, servers []config.MCPServerEntry) ([]byte, error) {
	record := ClaudeMCPSpoolRecord{Version: ClaudeMCPSpoolRecordVersion, Key: sid, Servers: []ClaudeMCPSpoolServer{}}
	for _, server := range servers {
		record.Servers = append(record.Servers, ClaudeMCPSpoolServer{
			Server: server, Project: server.Project,
		})
	}
	return json.Marshal(record)
}

// MarshalClaudeMCPSpoolUnreadable serializes the record of sid whose Claude
// Code state could not be read.
func MarshalClaudeMCPSpoolUnreadable(sid string, unreadable ClaudeStateUnreadable) ([]byte, error) {
	return json.Marshal(ClaudeMCPSpoolRecord{
		Version: ClaudeMCPSpoolRecordVersion, Key: sid, Servers: []ClaudeMCPSpoolServer{}, Unreadable: &unreadable,
	})
}

// ReadClaudeMCPSpool returns the Claude Code MCP servers published for sid,
// tagged claudecode, after trust validates the record file, and the marker
// of a state the enumerator could not read.
func ReadClaudeMCPSpool(dir, sid string, trust func(path, label string) error) ([]config.MCPServerEntry, *ClaudeStateUnreadable, error) {
	return ReadMCPSpool(dir, sid, "claudecode", trust)
}

// ReadKiroMCPSpool returns the Kiro user MCP servers published for sid,
// tagged kiro, after trust validates the record file, and the marker of a
// mcp.json the enumerator could not read (GAP-1468).
func ReadKiroMCPSpool(dir, sid string, trust func(path, label string) error) ([]config.MCPServerEntry, *ClaudeStateUnreadable, error) {
	return ReadMCPSpool(dir, sid, "kiro", trust)
}

// ReadMCPSpool returns the MCP servers published in dir for sid, tagged
// connector, after trust validates the record file, and the marker of a
// file the enumerator could not read.
func ReadMCPSpool(dir, sid, connector string, trust func(path, label string) error) ([]config.MCPServerEntry, *ClaudeStateUnreadable, error) {
	servers, unreadable, _, err := ReadMCPSpoolRecord(dir, sid, connector, trust)
	return servers, unreadable, err
}

// MCPSpoolPublication identifies one publication of a record: the file a
// read opened and the bytes it decoded. The enumerator publishes a record by
// renaming a new file over it, so a record published again is another file
// even when its bytes are the same.
type MCPSpoolPublication struct {
	file   os.FileInfo
	digest [sha256.Size]byte
}

// Same reports whether p and other are reads of the same publication.
func (p MCPSpoolPublication) Same(other MCPSpoolPublication) bool {
	return p.file != nil && other.file != nil && os.SameFile(p.file, other.file) &&
		p.file.ModTime().Equal(other.file.ModTime()) && p.digest == other.digest
}

// ReadMCPSpoolRecord is ReadMCPSpool that also returns the publication it
// read, so a caller can tell whether the record was published again between
// two reads.
func ReadMCPSpoolRecord(dir, sid, connector string, trust func(path, label string) error) ([]config.MCPServerEntry, *ClaudeStateUnreadable, MCPSpoolPublication, error) {
	key := strings.ToUpper(strings.TrimSpace(sid))
	if dir == "" || !strings.HasPrefix(key, "S-1-") || !validIdentitySpoolKey(key) {
		return nil, nil, MCPSpoolPublication{}, os.ErrNotExist
	}
	path := filepath.Join(dir, key+".json")
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, MCPSpoolPublication{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxClaudeMCPSpoolRecordBytes {
		return nil, nil, MCPSpoolPublication{}, errors.New("claude mcp spool record is not a regular file within the size limit")
	}
	if trust != nil {
		if err := trust(path, "claude mcp spool record"); err != nil {
			return nil, nil, MCPSpoolPublication{}, err
		}
	}
	file, err := openMCPSpoolFile(path)
	if err != nil {
		return nil, nil, MCPSpoolPublication{}, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, nil, MCPSpoolPublication{}, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxClaudeMCPSpoolRecordBytes+1))
	if err != nil {
		return nil, nil, MCPSpoolPublication{}, err
	}
	if len(data) > maxClaudeMCPSpoolRecordBytes {
		return nil, nil, MCPSpoolPublication{}, errors.New("claude mcp spool record exceeds the size limit")
	}
	var record ClaudeMCPSpoolRecord
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return nil, nil, MCPSpoolPublication{}, fmt.Errorf("parse claude mcp spool record: %w", err)
	}
	if record.Version != ClaudeMCPSpoolRecordVersion {
		return nil, nil, MCPSpoolPublication{}, fmt.Errorf("unsupported claude mcp spool record version %d", record.Version)
	}
	if !strings.EqualFold(record.Key, key) {
		return nil, nil, MCPSpoolPublication{}, errors.New("claude mcp spool record names another account")
	}
	out := make([]config.MCPServerEntry, 0, len(record.Servers))
	for _, server := range record.Servers {
		entry := server.Server
		entry.Connector, entry.Project = connector, server.Project
		out = append(out, entry)
	}
	return out, record.Unreadable, MCPSpoolPublication{file: opened, digest: sha256.Sum256(data)}, nil
}

// ReadClaudeStateUnreadable lists the accounts whose Claude Code state (or,
// for the Kiro spool folder, Kiro mcp.json) the enumerator could not read,
// from the records in dir.
func ReadClaudeStateUnreadable(dir string) []ClaudeStateUnreadable {
	entries, err := os.ReadDir(dir)
	if dir == "" || err != nil {
		return nil
	}
	var out []ClaudeStateUnreadable
	for _, entry := range entries {
		sid, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok {
			continue
		}
		if _, unreadable, err := ReadClaudeMCPSpool(dir, sid, nil); err == nil && unreadable != nil {
			out = append(out, *unreadable)
		}
	}
	return out
}

// ReadClaudeMCPProjectSkips lists per-project path refusals for status. It
// reports only notes beside a readable inventory record for the same SID.
func ReadClaudeMCPProjectSkips(dir string) []ClaudeMCPProjectSkips {
	entries, err := os.ReadDir(dir)
	if dir == "" || err != nil {
		return nil
	}
	var out []ClaudeMCPProjectSkips
	for _, entry := range entries {
		sid, ok := strings.CutSuffix(entry.Name(), ".skipped")
		if !ok || !validIdentitySpoolKey(sid) {
			continue
		}
		if _, unreadable, err := ReadClaudeMCPSpool(dir, sid, nil); err != nil || unreadable != nil {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxClaudeMCPSpoolRecordBytes {
			continue
		}
		file, err := os.Open(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(file, maxClaudeMCPSpoolRecordBytes+1))
		_ = file.Close()
		if readErr != nil || len(data) > maxClaudeMCPSpoolRecordBytes {
			continue
		}
		var note ClaudeMCPProjectSkips
		if json.Unmarshal(data, &note) != nil || !strings.EqualFold(note.Key, sid) || len(note.Projects) == 0 {
			continue
		}
		out = append(out, note)
	}
	return out
}

// claudeMCPWorkDirChecks are the file system checks of a server working
// folder, made by the enumerator while it impersonates the user whose server
// it starts for a scan (#1164).
type claudeMCPWorkDirChecks struct {
	// volume fails for a path that is not on a fixed local volume (UNC,
	// device, mapped or substituted drive).
	volume func(path string) error
	// noLinks fails when any folder of path is a link or reparse point.
	noLinks func(path string) error
	// final opens the folder itself, never what a link names, and returns
	// the path the system reports for it; it fails for a missing folder,
	// a file and a folder that cannot be opened.
	final func(path string) (string, error)
}

// vetClaudeMCPWorkDir is the folder a local stdio server starts in, as its
// agent starts it: the entry cwd when it names one, else the project that
// lists the server, else the user home (a user-scope server). No other
// folder stands in for a refused one: the scan must run the code the agent
// runs, so a cwd that cannot be used refuses the start even when the
// project could be (#1164).
//
// A folder is accepted only when it is absolute, on a fixed local volume,
// inside the project or the user home and in no other user profile, no
// folder of it is a link or reparse point, and the opened folder has the
// same path (no short-name, junction or other alias). The returned folder
// is the opened one; the error names the folder and why it is refused.
func vetClaudeMCPWorkDir(entry config.MCPServerEntry, home string, otherHomes []string, checks claudeMCPWorkDirChecks) (string, error) {
	if entry.Command == "" || entry.URL != "" {
		return "", errors.New("the server is not a local stdio server")
	}
	var roots []string
	for _, root := range []string{entry.Project, home} {
		if root != "" && filepath.IsAbs(root) && !strings.ContainsRune(root, 0) {
			roots = append(roots, filepath.Clean(root))
		}
	}
	candidate := entry.CWD
	if candidate == "" {
		candidate = entry.Project
	}
	if candidate == "" {
		candidate = home
	}
	if candidate == "" {
		return "", errors.New("the server names no folder and the user has no home folder")
	}
	vetted, err := vetClaudeMCPWorkDirCandidate(candidate, home, roots, otherHomes, checks)
	if err != nil {
		return "", fmt.Errorf("%s: %w", candidate, err)
	}
	return vetted, nil
}

func vetClaudeMCPWorkDirCandidate(dir, home string, roots, otherHomes []string, checks claudeMCPWorkDirChecks) (string, error) {
	if !filepath.IsAbs(dir) || strings.ContainsRune(dir, 0) {
		return "", errors.New("the folder is not an absolute path")
	}
	dir = filepath.Clean(dir)
	if checks.volume != nil {
		if err := checks.volume(dir); err != nil {
			return "", err
		}
	}
	if err := claudeMCPWorkDirPlacement(dir, home, roots, otherHomes); err != nil {
		return "", err
	}
	if checks.noLinks != nil {
		if err := checks.noLinks(dir); err != nil {
			return "", err
		}
	}
	if checks.final == nil {
		return "", errors.New("the folder cannot be opened")
	}
	final, err := checks.final(dir)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(filepath.Clean(final), dir) {
		return "", fmt.Errorf("the folder opens as %s (a link, short name or other alias)", final)
	}
	return filepath.Clean(final), nil
}

// claudeMCPWorkDirPlacement fails for a folder outside every root or in
// another user profile: an enrolled user, or any folder beside home in the
// profiles folder.
func claudeMCPWorkDirPlacement(dir, home string, roots, otherHomes []string) error {
	inside := false
	for _, root := range roots {
		if claudeMCPPathWithin(dir, root) {
			inside = true
			break
		}
	}
	if !inside {
		return errors.New("the folder is outside the project and the user home folder")
	}
	if home != "" && claudeMCPPathWithin(dir, home) {
		return nil
	}
	profiles := []string{}
	if home != "" {
		profiles = append(profiles, filepath.Dir(filepath.Clean(home)))
	}
	for _, other := range append(profiles, otherHomes...) {
		if other != "" && claudeMCPPathWithin(dir, filepath.Clean(other)) {
			return errors.New("the folder is in another user profile")
		}
	}
	return nil
}

// claudeMCPPathWithin reports whether path is root or below it. Windows
// paths compare without case.
func claudeMCPPathWithin(path, root string) bool {
	path, root = strings.ToLower(filepath.Clean(path)), strings.ToLower(filepath.Clean(root))
	if path == root {
		return true
	}
	return strings.HasPrefix(path, strings.TrimRight(root, string(filepath.Separator))+string(filepath.Separator))
}
